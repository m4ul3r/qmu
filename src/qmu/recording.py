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
import re
import shlex
import shutil
import struct
import subprocess
import time
from collections.abc import Iterable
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


def firmware_files(binary: str, info_roms: str, info_qtree: str) -> list[Path]:
    """The BIOS and option ROMs this QEMU loaded, from its own listings.

    The guest executes them, and a distribution updates them without touching
    QEMU, so its version alone does not pin them.
    """
    names = set(re.findall(r'^(?:fw=genroms/|addr=).*name="([^"/]+)"', info_roms, re.MULTILINE))
    names |= set(re.findall(r'romfile = "([^"/]+)"', info_qtree))
    listed = subprocess.run([binary, "-L", "help"], capture_output=True, text=True, timeout=30)
    directories = [Path(line) for line in listed.stdout.splitlines() if line]
    found = []
    for name in sorted(names):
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


def check_vmlinux(kernel: Path, vmlinux: Path) -> None:
    """Refuse symbols from another build: they would name the wrong code.

    A bzImage and its vmlinux carry the same release and build stamp. A
    kernel in another format has no version string to compare.
    """
    with kernel.open("rb") as stream:
        header = stream.read(1 << 16)
    if header[0x202:0x206] != b"HdrS":
        return
    start = 0x200 + struct.unpack_from("<H", header, 0x20E)[0]
    built = header[start:header.index(b"\0", start)].decode(errors="replace")
    release, _, stamp = built.partition(" ")
    stamp = stamp[stamp.find("#"):]
    with vmlinux.open("rb") as stream, mmap.mmap(
        stream.fileno(), 0, access=mmap.ACCESS_READ
    ) as image:
        # A recent kernel links a second banner, without the build stamp.
        banners = re.findall(rb"Linux version " + re.escape(release.encode()) + rb" [^\n\0]*", image)
    if not any(banner.decode(errors="replace").endswith(stamp) for banner in banners):
        raise RecordingMismatch(
            f"{vmlinux} is not the vmlinux of {kernel} ({built})",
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


# Network cards that were seen to replay, next to virtio-net.
_NETWORK_CARDS = ("e1000", "e1000e", "i82557b")


def check_network(card: str, backend: str) -> None:
    if backend != "user":
        raise RecordingError(
            f"The {backend} network backend cannot be recorded",
            hint="use the default: --net-backend user",
        )
    model = card.partition(",")[0]
    if model not in _NETWORK_CARDS and not model.startswith("virtio-net"):
        raise RecordingError(
            f"A guest with a {model} network card is not known to replay",
            hint=f"use virtio-net-pci, {', '.join(_NETWORK_CARDS)}, or no network (--no-net)",
        )


def record_command(rr_log: Path, *, config: Any, rootfs: str | None, no_net: bool, **boot: Any) -> list[str]:
    """`build_qemu_command`, with every input the guest can see recorded."""
    card = boot.pop("nic_model", None) or config.nic_model
    if card.startswith("virtio-net"):
        # By default it sends from a bottom half, and the log does not hold when
        # that ran. The timer runs on the guest's own clock.
        card += ",tx=timer"
    argv = build_qemu_command(config=config, rootfs=None, no_net=no_net, nic_model=card, **boot)
    if rootfs is not None:
        # The same disk as qmu's implicit x86 drive (IDE, temporary overlay),
        # with blkreplay between it and the controller.
        argv += [
            "-drive",
            f"file={_optarg(rootfs)},format={config.drive_format},if=none,snapshot=on,id=rr-image",
            "-drive", "driver=blkreplay,if=none,image=rr-image,id=rr-disk",
            "-device", "ide-hd,drive=rr-disk",
        ]
    if not no_net:
        argv += ["-object", "filter-replay,id=rr-net,netdev=net0"]
    # A reboot resets every device. kvmvapic, a help for Windows XP, then waits for
    # the vCPU thread while it holds the replay lock that this thread waits for.
    argv += ["-global", "apic-common.vapic=off"]
    # With -no-shutdown a guest that powers off or resets leaves QEMU paused,
    # so `record stop` can see that it was the guest that ended the run.
    argv += ["-no-shutdown", "-icount", f"shift=auto,rr=record,rrfile={_optarg(rr_log)}"]
    return argv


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
    "-M", "-machine", "-cpu", "-device", "-global", "-bios", "-option-rom", "-fw_cfg", "-smbios",
    "-boot", "-watchdog-action",
})
_MACHINE_TYPE = re.compile(r"pc(-i440fx-[\d.]+)?")
# For edu this means its DMA. Its factorial is computed by a thread.
_DEVICES = frozenset({
    "edu", "guest-loader", "i6300esb", "ib700", "isa-debug-exit", "loader", "pci-bridge",
    "pcie-pci-bridge", "pcie-root-port", "pvpanic", "pvpanic-pci",
})


def _options(value: str) -> list[tuple[str, str]]:
    """`name,key=value` as QEMU reads it: `,,` is a comma. A bare word has key ''."""
    parts = [part.replace("\0", ",") for part in value.replace(",,", "\0").split(",")]
    pairs = [part.partition("=") for part in parts]
    return [(key, setting) if equals else ("", key) for key, equals, setting in pairs]


def _kinds(options: list[tuple[str, str]], key: str) -> list[str]:
    """The machine types or device drivers that an option value names."""
    return [
        setting for i, (name, setting) in enumerate(options) if name == key or (i == 0 and not name)
    ]


def check_record_args(args: Iterable[str]) -> list[Path]:
    """The files that extra QEMU arguments name (`-bios F`, `loader,file=F`).

    They are part of what the guest is built from, so they are hashed too.
    An argument that the recording could not repeat is refused.
    """
    files = []
    rest = iter(args)
    for arg in rest:
        flag = arg[1:] if arg.startswith("--") else arg  # the same to QEMU
        if flag in _SWITCHES:
            continue
        if flag not in _ARGUMENTS and flag not in _OBSERVERS:
            raise RecordingError(
                f"{arg} cannot be recorded",
                hint="a recording has one disk (--rootfs) and qmu's own network card, and takes "
                     f"these arguments: {', '.join(sorted(_ARGUMENTS | _SWITCHES | _OBSERVERS))}",
            )
        value = next(rest, "")
        if flag in _OBSERVERS:
            continue
        options = [("file", value)] if flag == "-bios" else _options(value)
        if flag in ("-M", "-machine"):
            for kind in _kinds(options, "type"):
                if not _MACHINE_TYPE.fullmatch(kind):
                    raise RecordingError(
                        f"Machine type {kind} cannot be recorded", hint="use pc, the default",
                    )
        if flag == "-device":
            driver = ", ".join(_kinds(options, "driver"))
            if driver not in _DEVICES:
                raise RecordingError(
                    f"-device {driver or value} cannot be recorded",
                    hint=f"these devices can: {', '.join(sorted(_DEVICES))}",
                )
        for key, setting in options:
            path = Path(setting)
            if not key or not path.is_file():
                if flag == "-bios":
                    raise RecordingError(
                        f"-bios {value} is not a file here",
                        hint="give the full path, so that the firmware can be hashed",
                    )
                continue
            if not path.is_absolute():
                raise RecordingError(
                    f"{path} is a relative path, and a replay may start in another directory",
                    hint=f"pass {path.resolve()}",
                )
            files.append(path)
    return files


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
    if "-netdev" in argv:
        # The replayed guest gets its packets from the log. A forwarded host
        # port would only collide with whoever owns it now.
        netdev = value_of("-netdev")
        argv[netdev] = re.sub(r",hostfwd=[^,]*", "", argv[netdev])
    if "-no-shutdown" not in argv:
        argv.append("-no-shutdown")
    argv.append("-S")
    if gdb_port is not None:
        argv += ["-gdb", f"tcp:127.0.0.1:{gdb_port}"]
    return argv + list(extra_args or ())
