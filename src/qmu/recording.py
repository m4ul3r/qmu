"""Recordings of a guest that QEMU can replay instruction for instruction.

A recording is a directory:

    recording.json   what ran, what it read, how it ended
    rr.bin           QEMU's replay log (`-icount rr=record`)
    serial.log       the guest console, byte for byte
    qemu.log         QEMU's own stdout and stderr

At replay QEMU checks only the version of the log format. Given another
kernel, initrd or disk it runs that one against the recorded events and says
nothing. So qmu hashes everything the guest was built from when it records,
compares the hashes before it replays, and compares the replay's console and
instruction count with the recorded ones.
"""

from __future__ import annotations

import hashlib
import json
import mmap
import os
import re
import shlex
import shutil
import struct
import subprocess
import time
import zlib
from collections.abc import Iterable, Iterator
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .instance import QMUError, _write_metadata, load_instance, process_running, vm_selector
from .paths import qemu_log_path
from .vm import build_qemu_command

FORMAT_VERSION = 1
MANIFEST = "recording.json"
RR_LOG = "rr.bin"
SERIAL_LOG = "serial.log"
QEMU_LOG = "qemu.log"

STATE_RECORDING = "recording"
STATE_COMPLETE = "complete"
STATE_BROKEN = "broken"

# Manifest keys of the files a guest is built from; null when it had none.
GUEST_FILES = ("kernel", "initrd", "rootfs", "vmlinux")


class RecordingError(QMUError):
    """The directory holds no recording that can be replayed."""


class RecordingMismatch(RecordingError):
    """A file the recorded guest was built from is missing or has changed."""


class ReplayDiverged(QMUError):
    """The replay did not do what the recorded guest did."""


class ReplayHung(QMUError):
    """The replaying QEMU stopped working. That alone says nothing about the recording."""


# ---------------------------------------------------------------------------
# The replay log
# ---------------------------------------------------------------------------

# Event numbers and payloads from QEMU v8.2.2 replay/replay-internal.h and the
# replay_put_* calls in replay/*.c. QEMU changes REPLAY_VERSION whenever they
# change, so a log with any other version is not parsed.
RR_LOG_VERSION = 0xE0200C
# The first and the last QEMU release that write this version.
_QEMU_RELEASES = (7, 2), (10, 2)
_RR_HEADER = struct.Struct(">IQ")

_EV_INPUT = 5
_EV_SHUTDOWN = 10
_EV_END = 39
SHUTDOWN_CAUSES = (
    "none", "host-error", "host-qmp-quit", "host-qmp-system-reset", "host-signal",
    "host-ui", "guest-shutdown", "guest-reset", "guest-panic", "subsystem-reset",
    "snapshot-load",
)
# An instruction count, together with the warp checkpoint that nearly always
# follows it, or one or more other events of a fixed size.
_FIXED_EVENTS = re.compile(
    rb"\x00(.{4})\x1f?"
    rb"|[\x01\x02\x06\x1e-\x26]+"
    rb"|[\x03\x04\x08\x16\x19\x1c\x1d].{8}"
    rb"|\x18.{4}",
    re.DOTALL,
)
# Events that carry a byte array: offset of its 32-bit length in the payload.
_ARRAY_EVENTS = {7: 1, 9: 5, 23: 0, 27: 4}
# Payload sizes of an input event by its kind; a key has a second kind.
_INPUT_SIZES = {1: 9, 2: 16, 3: 16, 4: 36}
_INPUT_KEY_SIZES = {0: 17, 1: 13}


@dataclass(frozen=True)
class ReplayLog:
    """What a replay log says about the run that wrote it."""

    # Instructions in the whole log, and those before its first shutdown.
    icount: int
    ended_at: int
    shutdown: tuple[str, ...]
    # Why QEMU could not replay the log to its end, or None.
    problem: str | None = None


def read_replay_log(path: Path) -> ReplayLog:
    """Walk the whole log: count its instructions and check that it is closed.

    QEMU writes the header last, when it exits. A log without one belongs to
    a QEMU that was killed.
    """
    size = path.stat().st_size
    if size < _RR_HEADER.size:
        return ReplayLog(0, 0, (), f"{path.name} is empty")
    icount = 0
    ended_at: int | None = None
    shutdown: list[str] = []
    with path.open("rb") as stream, mmap.mmap(
        stream.fileno(), 0, access=mmap.ACCESS_READ
    ) as log:
        version, _ = _RR_HEADER.unpack_from(log)
        if version not in (0, RR_LOG_VERSION):
            return ReplayLog(
                0, 0, (), f"{path.name} has log format {version:#x}; qmu reads {RR_LOG_VERSION:#x}"
            )
        pos = _RR_HEADER.size
        problem: str | None = f"{path.name} has no end marker"
        while pos < size:
            fixed = _FIXED_EVENTS.match(log, pos)
            if fixed is not None:
                if fixed[1] is not None:
                    icount += int.from_bytes(fixed[1], "big")
                pos = fixed.end()
                continue
            kind = log[pos]
            if kind == _EV_END:
                trailing = size - pos - 1
                problem = f"{path.name} has {trailing} bytes after its end marker" if trailing else None
                break
            if _EV_SHUTDOWN <= kind < _EV_SHUTDOWN + len(SHUTDOWN_CAUSES):
                shutdown.append(SHUTDOWN_CAUSES[kind - _EV_SHUTDOWN])
                if ended_at is None:
                    ended_at = icount
                pos += 1
                continue
            payload = _payload_size(log, kind, pos + 1)
            if payload is None or pos + 1 + payload > size:
                problem = f"{path.name} breaks off or is damaged at byte {pos} of {size}"
                break
            pos += 1 + payload
        if version == 0:
            problem = f"QEMU was killed before it closed {path.name}"
    return ReplayLog(icount, icount if ended_at is None else ended_at, tuple(shutdown), problem)


def _payload_size(log: mmap.mmap, kind: int, pos: int) -> int | None:
    """Payload bytes of a variable-size event at `pos`; None if unreadable."""

    def dword(offset: int) -> int | None:
        raw = log[pos + offset:pos + offset + 4]
        return int.from_bytes(raw, "big") if len(raw) == 4 else None

    if kind in _ARRAY_EVENTS:
        offset = _ARRAY_EVENTS[kind]
        length = dword(offset)
        return None if length is None else offset + 4 + length
    if kind == _EV_INPUT:
        input_kind = dword(0)
        if input_kind == 0:
            key = _INPUT_KEY_SIZES.get(dword(4))
            return key
        size = _INPUT_SIZES.get(input_kind)
        return size
    return None


# ---------------------------------------------------------------------------
# What the guest was built from
# ---------------------------------------------------------------------------


def describe_file(path: str | Path) -> dict[str, Any]:
    """`{path, size, sha256}` of a file, hashed whole."""
    path = Path(path)
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
            size += len(chunk)
    return {"path": str(path), "size": size, "sha256": digest.hexdigest()}


def disk_files(disk: Path, image_format: str) -> list[Path]:
    """The files a disk keeps its data in, itself first: a qcow2 can build on others."""
    if image_format == "raw":
        return [disk]
    if image_format != "qcow2":
        raise RecordingError(
            f"A disk in {image_format} format cannot be recorded", hint="use raw or qcow2",
        )
    if shutil.which("qemu-img") is None:
        raise RecordingError(
            "qemu-img was not found in PATH. It tells which files a qcow2 disk builds on",
            hint="install it (Debian and Ubuntu: qemu-utils), or use a raw disk",
        )
    listed = subprocess.run(
        ["qemu-img", "info", "-U", "--backing-chain", "--output=json", "-f", "qcow2", str(disk)],
        capture_output=True, text=True, timeout=60,
    )
    if listed.returncode:
        raise RecordingError(listed.stderr.strip(), hint="check [drive] format and the disk")
    files = []
    for image in json.loads(listed.stdout):
        files.append(Path(image["filename"]))
        data_file = image.get("format-specific", {}).get("data", {}).get("data-file")
        if data_file:
            files.append(files[-1].parent / data_file)
    for file in files:
        if not file.is_file():
            raise RecordingError(
                f"{disk} builds on {file}, which is not a file here and so cannot be hashed",
                hint=f"put it all into one file: qemu-img convert -O raw {shlex.quote(str(disk))} disk.img",
            )
    return files


def qemu_version(binary: str) -> str:
    out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=30)
    return out.stdout.partition("\n")[0].strip()


def check_qemu_version(version: str) -> None:
    """Refuse at the start a QEMU whose log could not be read at the end."""
    release = re.search(r"version (\d+)\.(\d+)", version)
    first, last = _QEMU_RELEASES
    if release and not first <= (int(release[1]), int(release[2])) <= last:
        raise RecordingError(
            f"{version} writes a replay log that qmu does not read",
            hint=f"use QEMU {first[0]}.{first[1]} to {last[0]}.{last[1]}",
        )


def firmware_files(
    binary: str, info_roms: str, info_qtree: str, guest_files: Iterable[str]
) -> list[Path]:
    """The BIOS and option ROMs this QEMU loaded, from its own listings.

    The guest executes them, and a distribution updates them without touching
    QEMU, so its version alone does not pin them. `guest_files` are the files
    that were named to QEMU: it lists some of those too.
    """
    names = set(re.findall(r'^(?:fw=genroms/|addr=).*name="([^"]+)"', info_roms, re.MULTILINE))
    names |= set(re.findall(r'romfile = "([^"]+)"', info_qtree))
    # QEMU writes these two itself for an ARM guest, from its command line.
    names -= {"bootloader", "dtb"}
    given = tuple(guest_files)
    listed = subprocess.run([binary, "-L", "help"], capture_output=True, text=True, timeout=30)
    directories = [Path(line) for line in listed.stdout.splitlines() if line]
    found = []
    for name in sorted(names):
        if name.startswith(given):
            continue
        for directory in directories:
            if (directory / name).is_file():
                found.append(directory / name)
                break
        else:
            raise RecordingError(
                f"QEMU loaded firmware {name!r}, which is in none of its directories",
                hint=f"{binary} -L help lists them",
            )
    return found


_GZIP = b"\x1f\x8b\x08"


def _banners(data: bytes | mmap.mmap) -> list[bytes]:
    """What follows each `Linux version ` in a file that can be very large."""
    word = b"Linux version "
    found = []
    at = data.find(word)
    while at >= 0:
        at += len(word)
        found.append(re.split(rb"[\n\0]", data[at:at + 1024], maxsplit=1)[0])
        at = data.find(word, at)
    return found


def _linux_builds(kernel: Path) -> list[bytes]:
    """What a kernel image says it was built from: `<release> (...) #1 SMP <date>`.

    A bzImage has that in its header, an arm64 Image in its data, a zImage and
    an Image.gz in their compressed part. Empty if this is no Linux image.
    """
    with kernel.open("rb") as stream, mmap.mmap(
        stream.fileno(), 0, access=mmap.ACCESS_READ
    ) as image:
        if image[0x202:0x206] == b"HdrS":
            start = 0x200 + struct.unpack_from("<H", image, 0x20E)[0]
            return [image[start:image.find(b"\0", start)]]
        data: Any = image
        zimage = image[0x24:0x28] == b"\x18\x28\x6f\x01"
        if zimage or image[:3] == _GZIP:
            data = _gunzip(image)
            if data is None:
                raise RecordingError(
                    f"{kernel} is not compressed with gzip, so qmu cannot tell which build it is",
                    hint="record without --vmlinux, or build the kernel with CONFIG_KERNEL_GZIP=y",
                )
        elif image[0x38:0x3C] != b"ARM\x64":
            return []
        # A recent kernel links a second banner, without the build stamp.
        return [build for build in _banners(data) if re.search(rb"#\d", build)]


def _gunzip(image: mmap.mmap) -> bytes | None:
    """The first complete gzip stream in a file."""
    at = image.find(_GZIP)
    while at >= 0:
        stream = zlib.decompressobj(31)
        with suppress(zlib.error):
            data = stream.decompress(image[at:])
            if stream.eof:
                return data
        at = image.find(_GZIP, at + 1)
    return None


def check_vmlinux(kernel: Path, vmlinux: Path) -> None:
    """Refuse symbols from another build: they would name the wrong code.

    The kernel image and its vmlinux state the same release and build stamp.
    """
    builds = _linux_builds(kernel)
    if not builds:
        return
    with vmlinux.open("rb") as stream, mmap.mmap(
        stream.fileno(), 0, access=mmap.ACCESS_READ
    ) as image:
        banners = _banners(image)
    for build in builds:
        release, stamp = build.partition(b" ")[0] + b" ", build[build.find(b"#"):]
        if not any(b.startswith(release) and b.endswith(stamp) for b in banners):
            raise RecordingMismatch(
                f"{vmlinux} is not the vmlinux of {kernel} ({build.decode(errors='replace')})",
                hint="pass the vmlinux from the same build as the kernel",
            )


# ---------------------------------------------------------------------------
# The directory
# ---------------------------------------------------------------------------


@dataclass
class Recording:
    directory: Path
    manifest: dict[str, Any]

    @property
    def rr_log(self) -> Path:
        return self.directory / RR_LOG

    @property
    def serial_log(self) -> Path:
        return self.directory / SERIAL_LOG

    @property
    def final_icount(self) -> int:
        """Instructions the recorded guest executed."""
        return self.manifest["final_icount"]

    @property
    def end(self) -> int:
        """The last instruction that every replay reaches.

        A guest that powers off runs on until QEMU's main thread stops it. At
        replay that thread acts as soon as it reads the request from the log,
        so where after `end` a replay stops is a matter of host timing.
        """
        return self.manifest["ended"]["icount"]

    def save(self) -> None:
        _write_metadata(self.directory / MANIFEST, self.manifest)

    def finish(self, *, guest_ended: bool, panicked: bool) -> None:
        """Seal the directory once QEMU has exited: complete, or broken and why.

        `guest_ended` says that the guest had stopped by itself. The log names
        a power-off, but not a reset that -no-reboot turned into a stop.
        """
        log = read_replay_log(self.rr_log)
        problem = log.problem
        if problem is None and not self.serial_log.is_file():
            problem = f"{SERIAL_LOG} is missing, so a replay could not be checked"
        if problem is None and "replay write error" in self._qemu_output():
            problem = f"QEMU could not write all of {RR_LOG} (`replay write error` in {QEMU_LOG})"
        self.manifest["state"] = STATE_BROKEN if problem else STATE_COMPLETE
        self.manifest["problem"] = problem
        self.manifest["rr"] = {
            **describe_file(self.rr_log), "path": RR_LOG, "log_version": f"{RR_LOG_VERSION:#x}",
        }
        if self.serial_log.is_file():
            self.manifest["serial"] = {**describe_file(self.serial_log), "path": SERIAL_LOG}
        reason = next((cause for cause in log.shutdown if cause.startswith("guest-")), None)
        if reason is None and guest_ended:
            reason = "guest-reset"
        if reason is None and log.shutdown:
            reason = log.shutdown[0]
        self.manifest["ended"] = {"reason": reason, "panicked": panicked, "icount": log.ended_at}
        self.manifest["final_icount"] = log.icount
        self.save()

    def _qemu_output(self) -> str:
        try:
            return (self.directory / QEMU_LOG).read_text(errors="replace")
        except FileNotFoundError:
            return ""

    def require_complete(self) -> None:
        state = self.manifest.get("state")
        if state == STATE_RECORDING:
            raise RecordingError(
                f"{self.directory} is still being recorded, or its QEMU died",
                hint=f"finish it first: qmu record stop {shlex.quote(str(self.directory))}",
            )
        if state != STATE_COMPLETE:
            raise RecordingError(
                f"{self.directory} cannot be replayed: {self.manifest.get('problem')}",
                hint="record the guest again",
            )

    def check_inputs(self) -> None:
        """Refuse to replay unless every input is the file that was recorded."""
        manifest = self.manifest
        qemu = manifest["qemu"]
        expected: list[tuple[str, dict[str, Any]]] = [
            ("replay log", {**manifest["rr"], "path": str(self.rr_log)}),
            ("recorded console", {**manifest["serial"], "path": str(self.serial_log)}),
            ("QEMU", qemu),
            *((name, manifest[name]) for name in GUEST_FILES if manifest[name]),
            *(("QEMU firmware", entry) for entry in manifest["firmware"]),
            *(("file", entry) for entry in manifest["extra_files"]),
        ]
        mismatches = []
        for name, entry in expected:
            try:
                actual = describe_file(entry["path"])["sha256"]
            except OSError as exc:
                actual = None
                problem = f"{name} {entry['path']} cannot be read ({exc.strerror})"
            else:
                problem = f"{name} {entry['path']} has changed"
            if actual == entry["sha256"]:
                continue
            if name == "QEMU" and actual is not None:
                problem += f": recorded {qemu['version']!r}, now {qemu_version(entry['path'])!r}"
            mismatches.append({
                "what": name, "path": entry["path"], "problem": problem,
                "recorded_sha256": entry["sha256"], "sha256": actual,
            })
        if mismatches:
            raise RecordingMismatch(
                "Refusing to replay, this is not what was recorded: "
                + "; ".join(m["problem"] for m in mismatches),
                hint="restore the recorded files, or record again with the current ones",
                fields={"recording": str(self.directory), "mismatches": mismatches},
            )

    def console_difference(self, replayed: Path, *, whole: bool) -> dict[str, Any] | None:
        """Where the replay's console leaves the recorded one, or None. Unless
        it has to be the `whole` console, it may be just the start of it."""
        ours = replayed.read_bytes()
        recorded = self.serial_log.read_bytes()
        if recorded.startswith(ours) and (not whole or len(ours) == len(recorded)):
            return None
        offset = next(
            (i for i, (a, b) in enumerate(zip(recorded, ours)) if a != b),
            min(len(recorded), len(ours)),
        )
        line = recorded.count(b"\n", 0, offset) + 1
        start = recorded.rfind(b"\n", 0, offset) + 1

        def line_at(text: bytes) -> str:
            return text[start:].partition(b"\n")[0].decode(errors="replace").rstrip("\r")

        return {"offset": offset, "line": line, "recorded": line_at(recorded), "replayed": line_at(ours)}


def load(directory: str | Path) -> Recording:
    directory = Path(directory).expanduser().resolve()
    path = directory / MANIFEST
    try:
        manifest = json.loads(path.read_text())
        version = manifest["version"]
    except FileNotFoundError:
        raise RecordingError(
            f"No recording in {directory}: it has no {MANIFEST}",
            hint=f"qmu record start {shlex.quote(str(directory))} --kernel <bzImage> ...",
        ) from None
    except (ValueError, KeyError, TypeError) as exc:
        raise RecordingError(f"{path} is not a recording manifest: {exc}") from exc
    if version != FORMAT_VERSION:
        raise RecordingError(
            f"{path} has format version {version}; this qmu reads version {FORMAT_VERSION}",
            hint="replay it with the qmu that recorded it",
        )
    return Recording(directory, manifest)


# How long QEMU gets to close a recording. It writes the end of the replay log
# on its way out, so killed before that the recording is lost.
CLOSE_SECONDS = 60.0


def wait_closed(vm_id: str, pid: int, pid_start: str | None, directory: str | Path) -> None:
    """Wait for a recording QEMU that was told to quit. It is never killed here."""
    deadline = time.monotonic() + CLOSE_SECONDS
    while process_running(pid, pid_start):
        if time.monotonic() >= deadline:
            raise QMUError(
                f"QEMU (pid {pid}) has not exited {CLOSE_SECONDS:g}s after it was told to. It was "
                f"left running, because killing it would lose the recording in {directory}",
                hint="run the same command again to go on waiting; to end it now and lose the "
                     f"recording: qmu kill {vm_selector(vm_id)} --force",
                vm_id=vm_id,
            )
        time.sleep(0.05)
    # qmu removes QEMU's own log along with the VM, and `Recording.finish` looks
    # for write errors in it. By now the name may belong to another VM.
    current = load_instance(vm_id)
    if current is None or (current.pid, current.pid_start) == (pid, pid_start):
        with suppress(FileNotFoundError):
            shutil.copyfile(qemu_log_path(vm_id), Path(directory) / QEMU_LOG)


# ---------------------------------------------------------------------------
# QEMU command lines
# ---------------------------------------------------------------------------


def _optarg(path: str | Path) -> str:
    """A path inside a QEMU option list, where a literal comma is doubled."""
    return str(path).replace(",", ",,")


# The machine type that was seen to record and replay, for each architecture.
MACHINES = {"x86_64": "pc", "aarch64": "virt", "arm": "virt"}

# Arguments that watch a guest without changing its machine.
_OBSERVERS = frozenset({"-plugin", "-d", "-D", "-dfilter", "-trace", "-msg", "-monitor"})

# What else a recording accepts. Its log holds the clocks, the guest's random
# numbers, the serial console and what passes through blkreplay and
# filter-replay. It holds neither the data that another argument brings in nor
# the moment at which a device acts from a bottom half or a thread of its own. So
# QEMU's options are not searched for bad ones: whatever is not known to replay is
# refused.
_SWITCHES = frozenset({"-nodefaults", "-no-acpi", "-no-hpet", "-no-reboot"})
_ARGUMENTS = frozenset({
    "-M", "-machine", "-cpu", "-device", "-drive", "-netdev", "-global", "-bios", "-dtb",
    "-option-rom", "-fw_cfg", "-smbios", "-boot", "-watchdog-action",
})
_DEVICES = frozenset({
    "ide-hd", "virtio-blk", "virtio-blk-device", "virtio-blk-pci",
    "virtio-blk-pci-non-transitional", "virtio-blk-pci-transitional",
    "e1000", "e1000e", "i82557b", "virtio-net", "virtio-net-device", "virtio-net-pci",
    "virtio-net-pci-non-transitional", "virtio-net-pci-transitional",
    "virtio-rng", "virtio-rng-device", "virtio-rng-pci",
    # For edu this means its DMA. Its factorial is computed by a thread.
    "edu", "guest-loader", "i6300esb", "ib700", "isa-debug-exit", "loader", "pci-bridge",
    "pcie-pci-bridge", "pcie-root-port", "pvpanic", "pvpanic-pci",
})
_DRIVE_OPTIONS = frozenset({
    "aio", "cache", "discard", "file", "format", "id", "if", "readonly", "snapshot",
})
# The device that QEMU adds for `-drive if=...`.
_INTERFACES = {"none": None, "ide": "ide-hd", "virtio": "virtio-blk"}


def _arguments(args: Iterable[str]) -> Iterator[tuple[str, str | None]]:
    """QEMU's options and their values, which are None for a switch."""
    rest = iter(args)
    for arg in rest:
        flag = arg[1:] if arg.startswith("--") else arg  # the same to QEMU
        yield flag, None if flag in _SWITCHES else next(rest, "")


def _options(value: str) -> list[tuple[str, str]]:
    """`name,key=value` as QEMU reads it: `,,` is a comma. A bare word has key ''."""
    parts = [part.replace("\0", ",") for part in value.replace(",,", "\0").split(",")]
    pairs = [part.partition("=") for part in parts]
    return [(key, setting) if equals else ("", key) for key, equals, setting in pairs]


def _value(options: Iterable[tuple[str, str]]) -> str:
    """The inverse of `_options`."""
    return ",".join(f"{key}={_optarg(value)}" if key else _optarg(value) for key, value in options)


def _kind(options: list[tuple[str, str]], key: str) -> str:
    """The machine type, device or network that an option value names, all if several."""
    return ", ".join(
        value for i, (name, value) in enumerate(options) if name == key or (i == 0 and not name)
    )


def _drive(value: str) -> dict[str, str]:
    """The options of a `-drive`, where a bare `readonly` means `readonly=on`."""
    return {key or setting: setting if key else "on" for key, setting in _options(value)}


def record_command(rr_log: Path, *, config: Any, **boot: Any) -> list[str]:
    """`build_qemu_command`, with the log between the guest and all its inputs.

    Every disk gets blkreplay and every network filter-replay, whether qmu added
    it or an extra argument did.
    """
    qemu, *given = build_qemu_command(config=config, **boot)
    argv, devices = [qemu], []
    for flag, value in _arguments(given):
        if value is None:
            argv.append(flag)
            continue
        options = _options(value)
        if flag == "-drive":
            drive = _drive(value)
            interface = drive.pop("if", "ide" if config.arch == "x86_64" else "virtio")
            name = drive.pop("id", f"rr-disk{len(devices)}")
            log = {"driver": "blkreplay", "if": "none", "id": name, "image": f"{name}-image"}
            if drive.get("readonly") == "on":
                log["readonly"] = "on"
            else:
                drive["snapshot"] = "on"
            drive |= {"file": os.path.abspath(drive["file"]), "if": "none", "id": log["image"]}
            argv += ["-drive", _value(drive.items()), "-drive", _value(log.items())]
            if device := _INTERFACES[interface]:
                devices += ["-device", f"{device},drive={name}"]
            continue
        if flag == "-device" and _kind(options, "driver").startswith("virtio-net"):
            # By default it sends from a bottom half, and the log does not hold
            # when that ran. The timer runs on the guest's own clock.
            value += ",tx=timer"
        argv += [flag, value]
        if flag == "-netdev" and (network := dict(options).get("id")):
            argv += ["-object", f"filter-replay,id=rr-{network},netdev={network}"]
    # QEMU too creates the device of `-drive if=virtio` after all others.
    argv += devices
    if config.arch == "x86_64":
        # A reboot resets every device. kvmvapic, a help for Windows XP, then waits
        # for the vCPU thread while it holds the replay lock this thread waits for.
        argv += ["-global", "apic-common.vapic=off"]
    elif "-no-reboot" not in argv:
        # A reboot gives `virt` a new random seed. In 1 of 15 the vCPU thread logs
        # a clock between the two, and QEMU breaks off when it replays that.
        argv.append("-no-reboot")
    # With -no-shutdown a guest that powers off or resets leaves QEMU paused,
    # so `record stop` can see that it was the guest that ended the run.
    argv += ["-no-shutdown", "-icount", f"shift=auto,rr=record,rrfile={_optarg(rr_log)}"]
    return argv


def changed_disks(args: Iterable[str]) -> list[str]:
    """Disks that the guest could write to, were it not recorded."""
    drives = [_drive(value or "") for flag, value in _arguments(args) if flag == "-drive"]
    return [
        drive["file"] for drive in drives
        if drive.get("readonly") != "on" and drive.get("snapshot") != "on"
    ]


def check_record_args(args: Iterable[str], arch: str) -> list[Path]:
    """The files that QEMU arguments name (`-bios F`, `loader,file=F`).

    They are part of what the guest is built from, so they are hashed too.
    An argument that the recording could not repeat is refused.
    """
    files: list[Path] = []
    for flag, value in _arguments(args):
        if value is None or flag in _OBSERVERS:
            continue
        if flag not in _ARGUMENTS:
            raise RecordingError(
                f"{flag} cannot be recorded",
                hint=f"these arguments can: {', '.join(sorted(_ARGUMENTS | _SWITCHES | _OBSERVERS))}",
            )
        options = [("file", value)] if flag in ("-bios", "-dtb") else _options(value)
        if flag == "-drive":
            files += _drive_files(value)
            continue
        if flag == "-netdev" and _kind(options, "type") != "user":
            raise RecordingError(
                f"A {_kind(options, 'type')} network cannot be recorded", hint="use a user network",
            )
        for key, setting in options:
            server, _, target = setting.partition("-")
            if key == "guestfwd" and not target.startswith("cmd:"):
                # QEMU opens a character device for it, and logs that by its number.
                # In the replay that number is the guest's serial console.
                raise RecordingError(
                    f"A guestfwd to {target} cannot be recorded",
                    hint="let a command connect for each connection of the guest: "
                         f"guestfwd={server}-cmd:nc {target.removeprefix('tcp:').replace(':', ' ')}",
                )
        if flag in ("-M", "-machine") and (kind := _kind(options, "type")):
            if not re.fullmatch(rf"{MACHINES[arch]}(-i440fx)?(-[\d.]+)?", kind):
                raise RecordingError(
                    f"Machine type {kind} cannot be recorded", hint=f"use -M {MACHINES[arch]}",
                )
        if flag == "-device" and (kind := _kind(options, "driver")) not in _DEVICES:
            raise RecordingError(
                f"-device {kind or value} cannot be recorded",
                hint=f"these devices can: {', '.join(sorted(_DEVICES))}",
            )
        for key, setting in options:
            path = Path(setting)
            if not key or not path.is_file():
                if flag in ("-bios", "-dtb"):
                    raise RecordingError(
                        f"{flag} {value} is not a file here",
                        hint="give the full path, so that the file can be hashed",
                    )
                continue
            if not path.is_absolute():
                raise RecordingError(
                    f"{path} is a relative path, and a replay may start in another directory",
                    hint=f"pass {path.resolve()}",
                )
            files.append(path)
    return files


def _drive_files(value: str) -> list[Path]:
    """The files behind a `-drive`, if the disk can be recorded."""
    drive = _drive(value)
    for option, setting in drive.items():
        if option not in _DRIVE_OPTIONS or (option == "if" and setting not in _INTERFACES):
            raise RecordingError(
                f"-drive {option}={setting} cannot be recorded",
                hint=f"a recorded disk takes {', '.join(sorted(_DRIVE_OPTIONS))}, with if=none, "
                     "if=virtio or if=ide",
            )
    if not os.path.isfile(drive.get("file", "")):
        raise RecordingError(f"-drive {value} names no file here, so it cannot be hashed")
    if "format" not in drive:
        raise RecordingError(
            f"-drive {value} does not say which format the disk has",
            hint="add format=raw or format=qcow2",
        )
    return disk_files(Path(os.path.abspath(drive["file"])), drive["format"])


def check_replay_args(extra: Iterable[str]) -> None:
    """Refuse an extra QEMU argument that would change the recorded machine."""
    accepted = _OBSERVERS | {"-qmp"}
    args = iter(extra)
    for flag in args:
        value = next(args, None)
        if value is None or not (
            flag in accepted or (flag == "-drive" and "if=none" in value.split(","))
        ):
            raise RecordingError(
                f"{flag!r} could change the recorded machine, so it cannot be added to a replay",
                hint=f"a replay takes {', '.join(sorted(accepted))} and -drive ...,if=none",
            )


def replay_command(
    recording: Recording, *, qmp_socket: str, serial_log: str, gdb_port: int | None,
    extra_args: list[str] | None = None, **_boot: Any,
) -> list[str]:
    """The recorded command line, replaying: only the host's side differs."""
    argv = list(recording.manifest["argv"])

    def value_of(flag: str) -> int:
        if argv.count(flag) != 1:
            raise RecordingError(f"The recorded QEMU command line has {argv.count(flag)} {flag}, not one")
        return argv.index(flag) + 1

    icount, found, _ = argv[value_of("-icount")].partition(",rr=record,")
    if not found:
        raise RecordingError("The recorded QEMU command line does not record")
    argv[value_of("-icount")] = f"{icount},rr=replay,rrfile={_optarg(recording.rr_log)}"
    argv[value_of("-serial")] = f"file:{serial_log}"
    argv[value_of("-qmp")] = f"unix:{qmp_socket},server,wait=off"
    for at in [i + 1 for i, argument in enumerate(argv) if argument == "-netdev"]:
        # The replayed guest gets its packets from the log. A forwarded host port
        # would only collide with whoever owns it now, and guestfwd needs a
        # service on this host.
        argv[at] = _value(
            option for option in _options(argv[at]) if option[0] not in ("hostfwd", "guestfwd")
        )
    if "-no-shutdown" not in argv:
        argv.append("-no-shutdown")
    argv.append("-S")
    if gdb_port is not None:
        argv += ["-gdb", f"tcp:127.0.0.1:{gdb_port}"]
    return argv + list(extra_args or ())
