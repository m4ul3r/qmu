"""Recordings: what may be replayed, and when a replay has to be given up.

QEMU replays a log against whatever kernel, disk or firmware it is handed, and
it cannot tell a hang from a slow host. These tests pin the refusals that
stand between that and a wrong answer. Here QEMU is a log built byte by byte;
test_recording_qemu.py runs a real one.
"""

from __future__ import annotations

import gzip
import json
import shutil
import struct
import subprocess
import sys
from contextlib import nullcontext
from pathlib import Path

import pytest

from qmu import cli, recording as R
from qmu.commands import lifecycle, qmp_cmds, record_cmds
from qmu.config import QMUConfig
from qmu.instance import (
    VM_ORPHANED, QMUError, VMInstance, classify_vm, find_orphan_qemus, load_instance, save_instance,
)
from qmu.paths import instances_dir, qemu_log_path
from qmu.qmp import QMPTimeoutError

HEADER = struct.pack(">IQ", R.RR_LOG_VERSION, 0)
CLOCK = b"\x1c" + bytes(8)
WARP = b"\x1f"
QUIT, SIGNAL, POWEROFF, END = b"\x0c", b"\x0e", b"\x10", b"\x27"


def ran(count: int) -> bytes:
    return b"\x00" + struct.pack(">I", count)


def array(kind: int, prefix: bytes, data: bytes) -> bytes:
    return bytes([kind]) + prefix + struct.pack(">I", len(data)) + data


COMPLETE = HEADER + ran(5) + WARP + CLOCK + ran(7) + QUIT + SIGNAL + END


def read(tmp_path: Path, log: bytes) -> R.ReplayLog:
    path = tmp_path / "rr.bin"
    path.write_bytes(log)
    return R.read_replay_log(path)


# ---------------------------------------------------------------------------
# The replay log
# ---------------------------------------------------------------------------


def test_a_closed_log_gives_its_instruction_count_and_shutdowns(tmp_path):
    log = read(tmp_path, COMPLETE)
    assert log == R.ReplayLog(12, 12, ("host-qmp-quit", "host-signal"), None)


def test_a_replay_ends_where_the_log_first_asks_for_a_shutdown(tmp_path):
    # The recorded guest ran on after its power-off, but a replay may not.
    log = read(tmp_path, HEADER + ran(5) + POWEROFF + ran(7) + QUIT + SIGNAL + END)
    assert (log.ended_at, log.icount) == (5, 12)


def test_data_inside_events_is_not_read_as_events(tmp_path):
    # Each payload is itself a run of valid-looking events.
    decoy = ran(1000) + END
    packet = array(9, bytes(5), decoy)
    random = array(27, bytes(4), decoy)
    console_input = array(7, bytes(1), decoy)
    key = b"\x05" + struct.pack(">III", 0, 1, 1000) + b"\x01"
    log = read(tmp_path, HEADER + ran(3) + packet + random + console_input + key + ran(4) + SIGNAL + END)
    assert (log.icount, log.problem) == (7, None)


@pytest.mark.parametrize("log, problem", [
    (b"", "is empty"),
    (bytes(12) + COMPLETE[12:-20], "QEMU was killed before it closed rr.bin"),
    (COMPLETE[:-1], "no end marker"),
    (COMPLETE[:20], "breaks off or is damaged"),
    (HEADER + ran(5) + b"\xee" + ran(7) + END, "breaks off or is damaged"),
    (HEADER + array(9, bytes(5), b"abcdef")[:-3], "breaks off or is damaged"),
    (COMPLETE + b"\x00", "1 bytes after its end marker"),
    (struct.pack(">IQ", 0xE0200D, 0) + COMPLETE[12:], "log format 0xe0200d"),
])
def test_a_log_qemu_could_not_replay_to_its_end_says_why(tmp_path, log, problem):
    assert problem in read(tmp_path, log).problem


# ---------------------------------------------------------------------------
# What may be replayed
# ---------------------------------------------------------------------------


@pytest.fixture
def recording(tmp_path) -> R.Recording:
    """A finished recording of stand-in files, with a stand-in QEMU."""
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    for name in ("kernel", "initrd", "rootfs", "vmlinux", "bios.bin", "option.rom"):
        (inputs / name).write_text(name)
    qemu = inputs / "qemu"
    qemu.write_text("#!/bin/sh\necho QEMU emulator version 8.2.2\n")
    qemu.chmod(0o755)
    directory = tmp_path / "rec"
    directory.mkdir()
    recording = R.Recording(directory, {
        "version": R.FORMAT_VERSION, "state": R.STATE_RECORDING,
        "argv": [
            str(qemu), "-m", "512M", "-netdev",
            "user,id=net0,host=10.0.2.10,hostfwd=tcp:127.0.0.1:10021-:22,guestfwd=tcp:10.0.2.9:80-tcp:127.0.0.1:80",
            "-device", "e1000,netdev=net0", "-serial", "file:/old/serial", "-qmp",
            "unix:/old/qmp,server,wait=off", "-icount", "shift=auto,rr=record,rrfile=/old/rr.bin",
        ],
        "guest": {"arch": "x86_64", "memory": "512M", "cpus": 1, "cmdline": "console=ttyS0"},
        "qemu": {**R.describe_file(qemu), "version": R.qemu_version(str(qemu))},
        **{name: R.describe_file(inputs / name) for name in R.GUEST_FILES},
        "firmware": [R.describe_file(inputs / "bios.bin")],
        "extra_files": [R.describe_file(inputs / "option.rom")],
    })
    recording.rr_log.write_bytes(COMPLETE)
    recording.serial_log.write_bytes(b"one\r\ntwo\r\nthree\r\n")
    recording.finish(guest_ended=False, panicked=False)
    return recording


def test_unchanged_inputs_are_accepted(recording):
    loaded = R.load(recording.directory)
    loaded.require_complete()
    loaded.check_inputs()
    assert (loaded.end, loaded.manifest["ended"]["reason"]) == (12, "host-qmp-quit")


@pytest.mark.parametrize("what, file", [
    ("kernel", "inputs/kernel"), ("initrd", "inputs/initrd"), ("rootfs", "inputs/rootfs"),
    ("vmlinux", "inputs/vmlinux"), ("QEMU firmware", "inputs/bios.bin"), ("QEMU", "inputs/qemu"),
    ("file", "inputs/option.rom"),
    ("replay log", "rec/rr.bin"), ("recorded console", "rec/serial.log"),
])
@pytest.mark.parametrize("gone", [False, True])
def test_a_changed_or_missing_input_is_refused_by_name(recording, tmp_path, what, file, gone):
    path = tmp_path / file
    if gone:
        path.unlink()
    else:
        path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(R.RecordingMismatch) as refused:
        recording.check_inputs()
    assert [m["what"] for m in refused.value.fields["mismatches"]] == [what]
    assert str(path) in str(refused.value)


@pytest.mark.skipif(shutil.which("qemu-img") is None, reason="qemu-img is not installed")
def test_a_qcow2_disk_is_all_the_files_it_builds_on(tmp_path):
    base, data, middle, top = (tmp_path / name for name in ("base", "data", "middle", "top"))

    def create(*args):
        subprocess.run(["qemu-img", "create", "-q", "-f", *map(str, args)], check=True)

    create("raw", base, "1M")
    create("qcow2", "-b", base, "-F", "raw", "-o", f"data_file={data}", middle)
    create("qcow2", "-b", middle, "-F", "qcow2", top)
    assert R.disk_files(top, "qcow2") == [top, middle, data, base]
    assert R.disk_files(top, "raw") == [top]
    base.unlink()
    with pytest.raises(R.RecordingError, match="base"):
        R.disk_files(top, "qcow2")
    with pytest.raises(R.RecordingError, match="vmdk format"):
        R.disk_files(top, "vmdk")


def linux(stamp: str) -> bytes:
    """What a kernel says about itself, between other data."""
    build = f"6.1.0 (me@host) (gcc 12) {stamp}\n"
    return b"\0Linux version 6.1.0 (me@host)\0\1\2Linux version " + build.encode() + b"\0\3"


def image(machine: str, stamp: str) -> bytes:
    """The parts of a kernel image that say which build it is."""
    if machine == "bzImage":
        version = linux(stamp).rpartition(b"Linux version ")[2].replace(b"\n", b"")
        return bytes(0x202) + b"HdrS" + bytes(8) + struct.pack("<H", 0x100) + bytes(0xF0) + version
    if machine == "Image":
        return bytes(0x38) + b"ARM\x64" + linux(stamp)
    packed = gzip.compress(linux(stamp))
    return packed if machine == "Image.gz" else bytes(0x24) + b"\x18\x28\x6f\x01" + b"\x1f\x8b\x08\0" + packed


@pytest.mark.parametrize("machine", ["bzImage", "Image", "Image.gz", "zImage"])
def test_symbols_of_another_build_are_refused(tmp_path, machine):
    kernel, vmlinux = tmp_path / "kernel", tmp_path / "vmlinux"
    vmlinux.write_bytes(b"\x7fELF" + linux("#7 SMP Mon"))
    kernel.write_bytes(image(machine, "#7 SMP Mon"))
    R.check_vmlinux(kernel, vmlinux)
    kernel.write_bytes(image(machine, "#8 SMP Tue"))
    with pytest.raises(R.RecordingMismatch, match="#8 SMP Tue"):
        R.check_vmlinux(kernel, vmlinux)


def test_symbols_that_cannot_be_checked_are_refused(tmp_path):
    kernel = tmp_path / "zImage"
    kernel.write_bytes(bytes(0x24) + b"\x18\x28\x6f\x01" + b"\x28\xb5\x2f\xfd zstd, not gzip")
    with pytest.raises(R.RecordingError, match="not compressed with gzip"):
        R.check_vmlinux(kernel, kernel)


def test_another_qemu_is_refused_with_both_versions(recording, tmp_path):
    qemu = tmp_path / "inputs/qemu"
    qemu.write_text("#!/bin/sh\necho QEMU emulator version 9.1.0\n")
    with pytest.raises(R.RecordingMismatch, match=r"recorded '.* 8\.2\.2', now '.* 9\.1\.0'"):
        recording.check_inputs()


def test_a_log_qemu_failed_to_write_is_not_complete(recording):
    (recording.directory / R.QEMU_LOG).write_text("qemu-system-x86_64: replay write error\n")
    recording.finish(guest_ended=False, panicked=False)
    with pytest.raises(R.RecordingError, match="could not write"):
        recording.require_complete()


@pytest.mark.parametrize("log, guest_ended, reason", [
    (HEADER + ran(1) + POWEROFF + QUIT + SIGNAL + END, True, "guest-shutdown"),
    # -no-reboot turns a reset into a stop that the log does not name.
    (HEADER + ran(1) + QUIT + SIGNAL + END, True, "guest-reset"),
    (HEADER + ran(1) + QUIT + SIGNAL + END, False, "host-qmp-quit"),
    (HEADER + ran(1) + SIGNAL + END, False, "host-signal"),
])
def test_how_the_run_ended(recording, log, guest_ended, reason):
    recording.rr_log.write_bytes(log)
    recording.finish(guest_ended=guest_ended, panicked=False)
    assert recording.manifest["ended"]["reason"] == reason


def test_an_unfinished_recording_is_not_replayed(recording, capsys):
    recording.manifest["state"] = R.STATE_RECORDING
    recording.save()
    assert cli.main(["--format", "json", "replay", str(recording.directory)]) == 1
    envelope = json.loads(capsys.readouterr().out)
    assert "still being recorded" in envelope["error"]
    assert "qmu record stop" in envelope["hint"]


# ---------------------------------------------------------------------------
# Command lines
# ---------------------------------------------------------------------------


def test_a_replay_changes_only_the_hosts_side(recording):
    argv = R.replay_command(
        recording, qmp_socket="/new/qmp", serial_log="/new/serial", gdb_port=1234,
        extra_args=["-plugin", "file=x.so"],
    )
    assert argv[1:] == [
        "-m", "512M", "-netdev", "user,id=net0,host=10.0.2.10", "-device", "e1000,netdev=net0",
        "-serial", "file:/new/serial", "-qmp", "unix:/new/qmp,server,wait=off",
        "-icount", f"shift=auto,rr=replay,rrfile={recording.rr_log}",
        "-no-shutdown", "-S", "-gdb", "tcp:127.0.0.1:1234", "-plugin", "file=x.so",
    ]


@pytest.mark.parametrize("extra", [
    ["-m", "1G"], ["-device", "e1000"], ["-drive", "file=x,if=virtio"], ["-snapshot"], ["-plugin"],
])
def test_an_argument_that_could_change_the_machine_is_refused(extra):
    with pytest.raises(R.RecordingError):
        R.check_replay_args(["-d", "plugin", *extra])


def test_a_file_named_in_an_extra_argument_is_hashed(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    rom, odd, log, disk = (tmp_path / name for name in ("a.rom", "a,b.rom", "qemu.log", "disk.img"))
    for file in (rom, odd, log, disk):
        file.write_text("x")
    args = [
        "-M", "pc", "-nodefaults", "-device", "edu,dma_mask=0xffffffff",
        "-device", f"loader,file={rom},addr=0x1000", "--bios", str(rom),
        "-fw_cfg", f"name=opt/x,file={str(odd).replace(',', ',,')}",
        "-drive", "file=disk.img,format=raw,if=virtio", "-netdev",
        "user,id=lan,restrict=on,guestfwd=tcp:10.0.2.9:80-cmd:nc 127.0.0.1 80",
        "-D", str(log),  # written by QEMU, not read by the guest
    ]
    assert R.check_record_args(args, "x86_64") == [rom, rom, odd, disk]


@pytest.mark.parametrize("args, reason", [
    (["disk.img"], "disk.img cannot"),  # to QEMU a bare word is a disk
    (["-drive", "file=x,format=raw"], "names no file"), (["--drive", "file=a.rom"], "which format"),
    (["-drive", "file=a.rom,format=vmdk"], "vmdk format"),
    (["-drive", "file=a.rom,format=raw,if=pflash"], "if=pflash cannot"),
    (["-drive", "file=a.rom,format=raw,iops=5"], "iops=5 cannot"),
    (["-netdev", "user,id=n,guestfwd=tcp:10.0.2.9:80-tcp:127.0.0.1:80"], "guestfwd to tcp:127.0.0.1:80"),
    (["-nodefaults", "-netdev", "tap,id=n"], "tap network"), (["-nic", "user"], "-nic cannot"),
    (["-readconfig", "x"], "-readconfig cannot"),
    (["-L", "/usr/share/qemu"], "-L cannot"), (["-qmp", "stdio"], "-qmp cannot"), (["-s"], "-s cannot"),
    (["-object", "rng-random,id=r"], "-object cannot"), (["-semihosting"], "-semihosting cannot"),
    (["-device", "virtio-gpu-pci"], "virtio-gpu-pci cannot"),
    (["-device", "host=1:0.0,driver=vfio-pci"], "vfio-pci cannot"),
    (["-device", "edu,driver=vfio-pci"], "vfio-pci cannot"), (["-device", '{"driver": "edu"}'], "cannot"),
    (["-M", "virt-8.2,secure=on", "-M", "raspi3b"], "raspi3b cannot"),
    (["-machine", "accel=tcg,type=pc"], "pc cannot"),
    (["-dtb", "a.rom"], "relative path"), (["-bios", "bios-256k.bin"], "not a file here"),
])
def test_an_argument_the_recording_would_not_hold_is_refused(tmp_path, monkeypatch, args, reason):
    (tmp_path / "a.rom").write_text("rom")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(R.RecordingError, match=reason):
        R.check_record_args(args, "aarch64")


@pytest.mark.parametrize("flags, reason", [
    (["--gdb"], "debugger"), (["--cpus", "2"], "one vCPU"), (["--arch", "i386"], "not i386"),
    (["--nic-model", "rtl8139"], "rtl8139"), (["--net-backend", "passt"], "passt"),
    (["--drive", "file=gone.img,format=raw"], "gone.img"),
])
def test_a_guest_that_could_not_be_replayed_is_not_recorded(tmp_path, capsys, monkeypatch, flags, reason):
    monkeypatch.setattr(record_cmds, "launch_vm", lambda **_: pytest.fail("launched"))
    monkeypatch.setattr(record_cmds.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(R, "qemu_version", lambda _binary: "QEMU emulator version 8.2.2")
    code = cli.main([
        "record", "start", str(tmp_path / "rec"), "--kernel", "k", "--rootfs", "r", *flags,
    ])
    assert code == 1
    assert reason in capsys.readouterr().err
    assert not (tmp_path / "rec").exists()


@pytest.mark.parametrize("version, readable", [
    ("6.2.0", False), ("7.2.0", True), ("8.2.2 (Debian 1:8.2.2+ds)", True), ("10.2.1", True), ("11.0.0", False),
])
def test_a_qemu_with_another_log_format_is_refused_before_it_records(version, readable):
    with nullcontext() if readable else pytest.raises(R.RecordingError, match="does not read"):
        R.check_qemu_version(f"QEMU emulator version {version}")


def test_the_log_sits_between_the_guest_and_every_disk_and_network(tmp_path):
    """qmu's own disk and network, and those that a config adds."""
    config = QMUConfig(arch="aarch64", extra_args=[
        "-M", "virt",
        "-drive", "file=/data,,1.qcow2,if=none,id=data,format=qcow2",
        "-device", "virtio-blk-pci,drive=data,serial=DATA",
        "-drive", "file=/ro.img,if=virtio,format=raw,readonly",
        "-netdev", "user,id=lan,restrict=on", "-device", "driver=virtio-net-device,netdev=lan",
        "-device", "e1000e,netdev=lan2", "-nodefaults",
    ])
    argv = R.record_command(
        Path("rr.bin"), config=config, rootfs="/root.img", no_net=False, kernel="k", cmdline="-drive",
        ssh_port=10022, gdb_port=None, qmp_socket="q", serial_log="s",
    )
    pairs = list(zip(argv, argv[1:]))
    assert [value for flag, value in pairs if flag == "-drive" and "=" in value] == [
        "file=/root.img,format=raw,snapshot=on,if=none,id=rr-disk0-image",
        "driver=blkreplay,if=none,id=rr-disk0,image=rr-disk0-image",
        "file=/data,,1.qcow2,format=qcow2,snapshot=on,if=none,id=data-image",
        "driver=blkreplay,if=none,id=data,image=data-image",
        "file=/ro.img,format=raw,readonly=on,if=none,id=rr-disk2-image",
        "driver=blkreplay,if=none,id=rr-disk2,image=rr-disk2-image,readonly=on",
    ]
    assert [value for flag, value in pairs if flag == "-device"] == [
        "virtio-net-pci,netdev=net0,tx=timer", "virtio-blk-pci,drive=data,serial=DATA",
        "driver=virtio-net-device,netdev=lan,tx=timer", "e1000e,netdev=lan2",
        "virtio-blk,drive=rr-disk0", "virtio-blk,drive=rr-disk2",
    ]
    assert [value for flag, value in pairs if flag == "-object"] == [
        "filter-replay,id=rr-net0,netdev=net0", "filter-replay,id=rr-lan,netdev=lan",
    ]
    assert R.changed_disks(config.extra_args) == ["/data,1.qcow2"]


def test_a_recording_is_never_overwritten(recording, capsys):
    before = recording.rr_log.read_bytes()
    assert cli.main(["record", "start", str(recording.directory), "--harness", "--kernel", "k"]) == 1
    assert "never overwritten" in capsys.readouterr().err
    assert recording.rr_log.read_bytes() == before


# ---------------------------------------------------------------------------
# Watching a replay
# ---------------------------------------------------------------------------


class FakeQEMU:
    """A replaying QEMU: `icounts` are its answers to successive polls, None
    for no answer. It uses `cpu` seconds of CPU per second of clock."""

    def __init__(self, icounts, *, cpu: float, stops: bool = False):
        self.icounts, self.cpu, self.stops, self.now = list(icounts), cpu, stops, 0.0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, command, arguments=None, timeout=None):
        if command == "query-status":
            last = len(self.icounts) == 1
            current = self.icounts[0] if last else self.icounts.pop(0)
            if current is None:
                self.now += timeout
                raise QMPTimeoutError(command, timeout)
            self.icount = current
            return {"running": not (self.stops and last)}
        return {"icount": getattr(self, "icount", 0)}

    def execute_hmp(self, _line):
        return "RIP=1\r\n"


@pytest.fixture
def replaying(recording, tmp_path, monkeypatch):
    def watch(qemu: FakeQEMU, *, console: bytes = b"one\r\n", target: int = 12, timeout: float = 1000):
        log = tmp_path / "replay.serial.log"
        log.write_bytes(console)
        inst = VMInstance(
            vm_id="r", pid=1, qmp_socket="", ssh_port=None, ssh_key=None, gdb_port=None,
            serial_log=str(log), kernel="k", rootfs=None, memory="512M", cpus=1, cmdline="",
            profile="", started_at="", harness=True,
        )
        monkeypatch.setattr(record_cmds, "_qmp_ctx", lambda _inst: qemu)
        monkeypatch.setattr(record_cmds, "instance_alive", lambda _inst: True)
        monkeypatch.setattr(record_cmds, "_cpu_seconds", lambda _pid: qemu.cpu * qemu.now)
        monkeypatch.setattr(record_cmds.time, "monotonic", lambda: qemu.now)
        monkeypatch.setattr(
            record_cmds.time, "sleep", lambda s: setattr(qemu, "now", qemu.now + s)
        )
        return record_cmds._run_to(recording, inst, target, timeout)

    return watch


def test_a_replay_that_reaches_its_target_reports_it(replaying):
    done = replaying(FakeQEMU([3, 12], cpu=1, stops=True), console=b"one\r\ntwo\r\nthree\r\n")
    assert (done["reached"], done["icount"], done["registers"]) == (True, 12, "RIP=1")


@pytest.mark.parametrize("answers", [[3, None], [3]])
def test_a_hung_qemu_is_told_from_a_slow_one_by_its_cpu_time(replaying, answers):
    qemu = FakeQEMU(answers, cpu=0.001)
    with pytest.raises(R.ReplayHung, match="hung at instruction 3 of 12"):
        replaying(qemu)
    assert qemu.now < 45


def test_a_slow_qemu_is_given_its_whole_timeout(replaying):
    qemu = FakeQEMU([3, None], cpu=0.1)
    assert replaying(qemu, timeout=400)["reached"] is False
    assert qemu.now >= 400


def test_a_busy_replay_that_executes_nothing_has_diverged(replaying):
    with pytest.raises(R.ReplayDiverged, match="waiting for an event that is not in the log"):
        replaying(FakeQEMU([3], cpu=1))


def test_a_different_console_ends_the_replay_at_once(replaying):
    qemu = FakeQEMU([3, 5, 7], cpu=1)
    with pytest.raises(R.ReplayDiverged, match="line 2: recorded 'two', replayed 'too'"):
        replaying(qemu, console=b"one\r\ntoo\r\n")
    assert qemu.now == 0


def test_a_console_cut_short_at_the_end_is_a_difference(replaying):
    with pytest.raises(R.ReplayDiverged, match="line 3"):
        replaying(FakeQEMU([12], cpu=1, stops=True), console=b"one\r\ntwo\r\n")


def test_a_replay_that_stops_elsewhere_is_not_accepted(replaying):
    with pytest.raises(QMUError, match="stopped before instruction 12"):
        replaying(FakeQEMU([7], cpu=1, stops=True))


# ---------------------------------------------------------------------------
# Closing a recording
# ---------------------------------------------------------------------------


def recording_vm(pid: int, directory: Path) -> VMInstance:
    return VMInstance(
        vm_id="rec", pid=pid, qmp_socket=str(instances_dir() / "rec.qmp.sock"), ssh_port=None,
        ssh_key=None, gdb_port=None, serial_log=str(directory / R.SERIAL_LOG), kernel="k",
        rootfs=None, memory="512M", cpus=1, cmdline="", profile="", started_at="", harness=True,
        recording=str(directory),
    )


@pytest.fixture
def stuck_qemu(monkeypatch):
    """A process that SIGTERM does not end, with little patience for it."""
    monkeypatch.setattr(R, "CLOSE_SECONDS", 0.2)
    ignore = "signal.signal(signal.SIGTERM, signal.SIG_IGN); print(flush=True); time.sleep(60)"
    with subprocess.Popen(
        [sys.executable, "-c", f"import signal, time; {ignore}"], stdout=subprocess.PIPE
    ) as process:
        process.stdout.readline()
        yield process
        process.kill()


def test_a_recording_that_does_not_close_is_left_running_unless_forced(stuck_qemu, tmp_path, capsys):
    vm = recording_vm(stuck_qemu.pid, tmp_path)
    save_instance(vm)
    assert cli.main(["--format", "json", "kill", "--vm", "rec"]) == 1
    envelope = json.loads(capsys.readouterr().out)
    assert "left running" in envelope["error"]
    assert "qmu kill --vm rec --force" in envelope["hint"]
    assert stuck_qemu.poll() is None
    assert load_instance("rec") == vm

    assert cli.main(["--format", "json", "kill", "--vm", "rec", "--force"]) == 0
    assert json.loads(capsys.readouterr().out)["recording_closed"] is False
    assert stuck_qemu.poll() is not None


def test_pruning_orphans_never_kills_a_recording(stuck_qemu, monkeypatch, capsys):
    orphan = {"pid": stuck_qemu.pid, "serial_log": "/i/rec.serial.log", "recording": "/rec"}
    monkeypatch.setattr(lifecycle, "find_orphan_qemus", lambda: [orphan])
    assert cli.main(["--format", "json", "prune", "--orphans"]) == 1
    envelope = json.loads(capsys.readouterr().out)
    assert (envelope["killed"], [f["recording"] for f in envelope["failed"]]) == ([], ["/rec"])
    assert "qmu kill --vm rec --force" in envelope["hint"]
    assert stuck_qemu.poll() is None


def test_a_recording_vm_without_its_record_is_still_seen_running():
    qemu_log_path("rec").parent.mkdir(parents=True)
    qemu_log_path("rec").write_text("")
    argv = [
        "qemu-system-x86_64", "-c", "read end", "-serial", "file:/a,b/serial.log",
        "-qmp", f"unix:{instances_dir()}/rec.qmp.sock,server,wait=off",
        "-icount", "shift=auto,rr=record,rrfile=/a,,b/rr.bin",
    ]
    with subprocess.Popen(argv, executable="/bin/sh", stdin=subprocess.PIPE) as process:
        orphan, = find_orphan_qemus()
        assert (orphan["pid"], orphan["recording"]) == (process.pid, "/a,b")
        assert classify_vm("rec")["state"] == VM_ORPHANED


@pytest.mark.parametrize("successor", [False, True])
def test_qemus_own_log_is_kept_unless_another_vm_took_the_name(tmp_path, successor):
    qemu_log_path("rec").parent.mkdir(parents=True)
    qemu_log_path("rec").write_text("replay write error")
    if successor:
        save_instance(recording_vm(1, tmp_path / "other"))
    gone = subprocess.Popen(["true"])
    gone.wait()
    R.wait_closed("rec", gone.pid, "0", tmp_path)
    assert (tmp_path / R.QEMU_LOG).exists() is not successor


@pytest.mark.parametrize("command", [
    ["snapshot", "save", "x"], ["snapshot", "load", "x"], ["qmp", "stop"], ["monitor", "savevm x"],
    ["qmp", "human-monitor-command", "--args", '{"command-line": "stop"}'],
])
def test_a_guest_is_not_stopped_while_it_is_recorded(monkeypatch, tmp_path, capsys, command):
    monkeypatch.setattr(qmp_cmds, "_choose_running", lambda _vm, _command: recording_vm(1, tmp_path))
    monkeypatch.setattr(qmp_cmds, "_qmp_ctx", lambda _inst: pytest.fail("contacted QEMU"))
    assert cli.main([*command, "--vm", "rec", "--format", "json"]) == 1
    envelope = json.loads(capsys.readouterr().out)
    assert "is being recorded" in envelope["error"]
    assert f"qmu record stop {tmp_path}" in envelope["hint"]


# ---------------------------------------------------------------------------
# After the first stop
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status, replay_of, force, resumes", [
    ("paused", "/rec", [], False),
    ("debug", "/rec", [], False),
    ("paused", "/rec", ["--force"], True),
    ("prelaunch", "/rec", [], True),  # it has not run yet, so nothing was lost
    ("paused", None, [], True),
])
def test_a_replay_that_has_stopped_is_not_resumed(monkeypatch, capsys, status, replay_of, force, resumes):
    sent = []

    class QMP(FakeQEMU):
        def execute(self, command, arguments=None, timeout=None):
            sent.append(command)
            running = "cont" in sent
            return {"running": running, "status": "running" if running else status}

    inst = VMInstance(
        vm_id="r", pid=1, qmp_socket="", ssh_port=None, ssh_key=None, gdb_port=None,
        serial_log="", kernel="k", rootfs=None, memory="512M", cpus=1, cmdline="",
        profile="", started_at="", harness=True, replay_of=replay_of,
    )
    monkeypatch.setattr(qmp_cmds, "_choose_running", lambda _vm, _command: inst)
    monkeypatch.setattr(qmp_cmds, "_qmp_ctx", lambda _inst: QMP([0], cpu=1))
    code = cli.main(["--format", "json", "cont", "--vm", "r", *force])
    envelope = json.loads(capsys.readouterr().out)
    assert ("cont" in sent, code, envelope["ok"]) == (resumes, 0 if resumes else 1, resumes)
    if not resumes:
        assert "qmu replay /rec --stop-at" in envelope["hint"]
