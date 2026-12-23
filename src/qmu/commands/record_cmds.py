"""`qmu record start|stop` and `qmu replay`: run a guest once, repeat it exactly.

The directory format, the QEMU command lines and every check on a recording
live in :mod:`..recording`; this module boots, waits and reports.
"""

from __future__ import annotations

import argparse
import os
import shlex
import shutil
import signal
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .. import recording as recording_mod
from ..config import QMUConfig
from ..instance import (
    QMUError, VMInstance, instance_alive, load_instance, process_running, vm_selector,
)
from ..paths import cache_home, qemu_log_path
from ..qmp import QMPError
from ..recording import Recording, RecordingError, ReplayDiverged, ReplayHung
from ..serial import has_terminal_panic
from ..vm import inspect_boot_file, launch_vm
from .._cliutil import (
    Result, _PortAction, _TimeoutAction, _add_common_opts, _add_format_opts, _add_launch_opts,
    _kill_vm, _nonnegative_seconds, _qmp_ctx,
)
from . import lifecycle

POLL_SECONDS = 0.5
QMP_SECONDS = 5.0
# A replaying guest that executes nothing for STALL_SECONDS is waiting for an
# event the log does not have. If QEMU hardly uses the CPU meanwhile, its
# threads wait for each other, and HUNG_SECONDS is enough to know: a runnable
# QEMU gets more than that share even on a badly overloaded host.
STALL_SECONDS = 90.0
HUNG_SECONDS = 30.0
HUNG_CPU_SHARE = 0.02
# Where a replay's GDB port is looked for. Debuggers try 1234 on their own, and
# any connection stops the guest, which would use up the replay's one stop.
REPLAY_GDB_PORT = 21234
# A recorded Debian guest took over five minutes to answer SSH on a busy host.
RECORD_SSH_SECONDS = 900
# Printed only by a panic that will not reboot: nothing more will happen.
_PANIC_FOR_GOOD = b"---[ end Kernel panic"


def _add_record(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "record",
        help="Record a guest so that `qmu replay` can repeat it exactly",
        description=(
            "Boot a guest under QEMU's record/replay and keep everything needed to repeat it "
            "in one directory. Recording needs TCG and one vCPU, so it is much slower than KVM."
        ),
    )
    p.set_defaults(group_parser=p)
    ops = p.add_subparsers(dest="record_op")

    start = ops.add_parser("start", help="Boot a guest and record it")
    start.add_argument("recording", metavar="DIR", help="Directory for the recording (new or empty)")
    start.add_argument("--vmlinux", default=None,
                       help="The kernel's vmlinux, for tools that read the recording")
    _add_launch_opts(start, ssh_timeout=RECORD_SSH_SECONDS)
    _add_common_opts(start)
    start.set_defaults(handler=_handle_record_start, trailing_positionals="extra")

    stop = ops.add_parser("stop", help="End a recording, check it and make it ready to replay")
    stop.add_argument("recording", metavar="DIR", help="Directory given to `qmu record start`")
    stop.add_argument("--wait", type=_nonnegative_seconds, default=0.0, metavar="SECONDS",
                      help="First wait this long for the guest to power off, reset or panic")
    _add_format_opts(stop)
    stop.set_defaults(handler=_handle_record_stop)


def _add_replay(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "replay",
        help="Replay a recording and check that the guest did the same thing",
        description=(
            "Replay a recording from `qmu record`. By default it runs to the end, compares the "
            "console and the instruction count with the recorded ones, and removes the VM. With "
            "--stop-at the VM is left stopped at that instruction. A recording whose kernel, "
            "initrd, disk, firmware or QEMU has changed is refused. A replay is only reliable up "
            "to its first stop, breakpoints included: for a later point, start another one."
        ),
    )
    p.add_argument("recording", metavar="DIR", help="Directory written by `qmu record`")
    p.add_argument("--stop-at", type=_stop_point, default=None, metavar="ICOUNT",
                   help="Stop after this many instructions, or at 'end', and keep the VM")
    p.add_argument("--gdb", action="store_true",
                   help="Open a GDB port. Without --stop-at the guest waits at instruction 0")
    p.add_argument("--gdb-port", type=int, action=_PortAction, default=None,
                   help="GDB port (automatic by default)")
    p.add_argument("--name", default=None, help="VM name (default: generated)")
    p.add_argument("--timeout", type=float, action=_TimeoutAction, default=1800.0,
                   help="Seconds to wait for the stop (default: 1800)")
    p.add_argument("extra", nargs="*",
                   help="Extra QEMU arguments that observe the guest, such as -plugin")
    _add_format_opts(p)
    p.set_defaults(handler=_handle_replay, trailing_positionals="extra")


def _stop_point(value: str) -> int | str:
    if value == "end":
        return value
    try:
        icount = int(value, 0)
    except ValueError:
        icount = -1
    if icount < 0:
        raise argparse.ArgumentTypeError("must be an instruction count or 'end'")
    return icount


# ---------------------------------------------------------------------------
# record
# ---------------------------------------------------------------------------


def _handle_record_start(args: argparse.Namespace) -> Result:
    directory = Path(args.recording).expanduser().resolve()
    if args.gdb or args.gdb_port is not None:
        raise RecordingError(
            "A debugger cannot be attached while recording",
            hint="record first, then qmu replay DIR --gdb",
        )
    if args.cpus not in (None, 1):
        raise RecordingError("QEMU can only record a guest with one vCPU", hint="drop --cpus")
    if directory.exists() and (not directory.is_dir() or any(directory.iterdir())):
        raise RecordingError(
            f"{directory} is not empty, and a recording is never overwritten",
            hint="choose another directory",
        )
    args.no_kvm = True
    args.cpus = 1

    recording = Recording(directory, {})

    def launch(*, before_start: Any, **boot: Any) -> VMInstance:
        return _launch_recorded(recording, args.vmlinux, before_start, boot)

    result = lifecycle._handle_launch(args, launch, _guest_is_over)
    result.data["recording"] = str(directory)
    result.text.append(
        f"  Recording: {directory} (finish with: qmu record stop {shlex.quote(str(directory))})"
    )
    return result


def _launch_recorded(
    recording: Recording, vmlinux: str | None, before_start: Any, boot: dict[str, Any]
) -> VMInstance:
    """`launch_vm` under record, leaving a manifest that `record stop` can finish."""
    directory = recording.directory
    config = boot["config"]
    if config.arch not in recording_mod.MACHINES:
        raise RecordingError(
            f"Recording is supported for {', '.join(recording_mod.MACHINES)} guests, not {config.arch}"
        )
    binary = shutil.which(config.qemu_binary())
    if binary is None:
        raise QMUError(f"{config.qemu_binary()} was not found in PATH", hint="qmu doctor")
    recording_mod.check_qemu_version(recording_mod.qemu_version(binary))
    given = [arg for drive in boot["drives"] or () for arg in ("-drive", drive)]
    given += [*config.extra_args, *(boot["extra_args"] or ())]
    network = [] if boot["no_net"] else [
        "-netdev", boot["net_backend"] or config.net_backend,
        "-device", boot["nic_model"] or config.nic_model,
    ]
    extra_files = recording_mod.check_record_args([*given, *network], config.arch)
    for disk in recording_mod.changed_disks(given):
        boot["notes"].append(
            f"a replay needs {disk} as it is now, so what the recorded guest writes to it is "
            "dropped when QEMU exits (snapshot=on)"
        )
    files: dict[str, Any] = {}
    argv: list[str] = []

    def hash_inputs(rootfs: Path | None) -> None:
        # After before_start: --inject has written to the disk by then.
        before_start(rootfs)
        kernel = inspect_boot_file(boot["kernel"]).require("Kernel")
        initrd = boot["initrd"] and inspect_boot_file(boot["initrd"]).require("Initrd")
        symbols = vmlinux and inspect_boot_file(vmlinux).require("vmlinux")
        if symbols:
            recording_mod.check_vmlinux(kernel, symbols)
        for name, path in (("kernel", kernel), ("initrd", initrd), ("vmlinux", symbols), ("rootfs", rootfs)):
            files[name] = recording_mod.describe_file(path) if path else None
        disk = recording_mod.disk_files(rootfs, config.drive_format) if rootfs else []
        files["extra_files"] = [
            recording_mod.describe_file(path) for path in [*extra_files, *disk[1:]]
        ]

    def discard_logs() -> None:
        recording.rr_log.unlink(missing_ok=True)
        recording.serial_log.unlink(missing_ok=True)

    def build(**command: Any) -> list[str]:
        discard_logs()  # of an attempt that lost its port to another process
        argv[:] = recording_mod.record_command(recording.rr_log, **{**command, "qemu_binary": binary})
        return argv

    directory.mkdir(parents=True, exist_ok=True)
    try:
        inst = launch_vm(
            before_start=hash_inputs, build=build, serial_log=recording.serial_log,
            recording=str(directory), **boot,
        )
    except BaseException:
        discard_logs()
        directory.rmdir()
        raise
    try:
        recording.manifest = _manifest(inst, config.arch, binary, argv, files)
        recording.save()
    except BaseException:
        _kill_vm(inst, force=True)
        discard_logs()
        directory.rmdir()
        raise
    return inst


def _manifest(
    inst: VMInstance, arch: str, binary: str, argv: list[str], files: dict[str, Any]
) -> dict[str, Any]:
    given = [files[name]["path"] for name in recording_mod.GUEST_FILES if files[name]]
    given += [entry["path"] for entry in files["extra_files"]]
    with _qmp_ctx(inst) as qmp:
        firmware = recording_mod.firmware_files(
            binary, qmp.execute_hmp("info roms"), qmp.execute_hmp("info qtree"), given
        )
    running = Path(f"/proc/{inst.pid}/exe").resolve()
    if running != Path(binary).resolve():
        # `binary` is a script, and this is the QEMU it started.
        files["extra_files"].append(recording_mod.describe_file(running))
    return {
        "version": recording_mod.FORMAT_VERSION,
        "state": recording_mod.STATE_RECORDING,
        "started_at": inst.started_at,
        "vm": {
            "vm_id": inst.vm_id, "pid": inst.pid, "pid_start": inst.pid_start,
            "cache_dir": str(cache_home()),
        },
        "argv": argv,
        "guest": {
            "arch": arch, "memory": inst.memory, "cpus": inst.cpus, "cmdline": inst.cmdline,
        },
        "qemu": {
            **recording_mod.describe_file(binary), "version": recording_mod.qemu_version(binary),
        },
        **files,
        "firmware": [recording_mod.describe_file(path) for path in firmware],
    }


def _handle_record_stop(args: argparse.Namespace) -> Result:
    recording = recording_mod.load(args.recording)
    manifest = recording.manifest
    if manifest["state"] != recording_mod.STATE_RECORDING:
        raise RecordingError(
            f"{recording.directory} is already finished: its state is {manifest['state']}",
            hint=f"qmu replay {shlex.quote(str(recording.directory))}",
        )
    vm = manifest["vm"]
    if vm["cache_dir"] != str(cache_home()):
        raise QMUError(
            f"VM '{vm['vm_id']}' was started with another cache directory",
            hint=f"set QMU_CACHE_DIR={vm['cache_dir']} and run it again", vm_id=vm["vm_id"],
        )
    inst = load_instance(vm["vm_id"])
    if inst is not None and (inst.pid, inst.pid_start) != (vm["pid"], vm["pid_start"]):
        inst = None
    guest_ended = False
    if inst is not None:
        if args.wait:
            _wait_for_guest_end(inst, args.wait)
        guest_ended = _guest_has_ended(inst)
        _kill_vm(inst, clean=False)
    else:
        if vm["pid_start"] is not None and process_running(vm["pid"], vm["pid_start"]):
            os.kill(vm["pid"], signal.SIGTERM)  # only the VM's record is gone
        recording_mod.wait_closed(vm["vm_id"], vm["pid"], vm["pid_start"], recording.directory)
    manifest["finished_at"] = datetime.now(timezone.utc).isoformat()
    recording.finish(
        guest_ended=guest_ended, panicked=has_terminal_panic(recording.serial_log),
    )
    if inst is not None:
        lifecycle._close_ssh_master(inst)
        _kill_vm(inst)  # QEMU has exited; this removes the VM's record and logs
    recording.require_complete()

    ended = manifest["ended"]
    how = ended["reason"] + (" after a kernel panic" if ended["panicked"] else "")
    if ended["reason"] == "guest-reset" and manifest["guest"]["arch"] != "x86_64":
        how += " (a recording of an ARM guest always ends when it reboots)"
    return Result(
        data={
            "ok": True, "recording": str(recording.directory), "vm_id": vm["vm_id"],
            "ended": ended, "final_icount": recording.final_icount,
            "rr_bytes": manifest["rr"]["size"], "serial_bytes": manifest["serial"]["size"],
        },
        text=[
            f"Recorded {recording.final_icount} instructions in {recording.directory}",
            f"  Ended by:   {how}",
            f"  Replay log: {manifest['rr']['size']} bytes",
            f"  Replay it:  qmu replay {shlex.quote(str(recording.directory))}",
        ],
        stem="record-stop",
    )


def _guest_is_over(inst: VMInstance) -> bool:
    """Whether the guest has powered off, reset or panicked for good."""
    try:
        with _qmp_ctx(inst) as qmp:
            if not qmp.execute("query-status")["running"]:
                return True
    except QMPError:
        pass  # another client holds QMP, or QEMU is slow or gone: look again
    return _PANIC_FOR_GOOD in Path(inst.serial_log).read_bytes()


def _wait_for_guest_end(inst: VMInstance, seconds: float) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and instance_alive(inst) and not _guest_is_over(inst):
        time.sleep(POLL_SECONDS)


def _guest_has_ended(inst: VMInstance) -> bool:
    """Whether the guest stopped by itself. -no-shutdown then leaves QEMU paused."""
    try:
        with _qmp_ctx(inst) as qmp:
            return qmp.execute("query-status")["status"] == "shutdown"
    except QMPError:
        if instance_alive(inst):
            raise
        return False


# ---------------------------------------------------------------------------
# replay
# ---------------------------------------------------------------------------


def _handle_replay(args: argparse.Namespace) -> Result:
    recording = recording_mod.load(args.recording)
    recording.require_complete()
    recording_mod.check_replay_args(args.extra)
    end = recording.end
    gdb = args.gdb or args.gdb_port is not None
    keep = gdb or args.stop_at is not None
    target = args.stop_at
    if target is None:
        target = 0 if gdb else end
    elif target == "end":
        target = end
    if target > end:
        raise QMUError(
            f"The recording ends at instruction {end}, before {target}",
            hint=f"pass --stop-at 0 to {end}, or 'end'",
        )
    recording.check_inputs()

    guest = recording.manifest["guest"]
    initrd = recording.manifest["initrd"]
    config = QMUConfig(
        arch=guest["arch"], memory=guest["memory"], cpus=guest["cpus"], accel="tcg",
        gdb_port_start=REPLAY_GDB_PORT,
    )
    inst = launch_vm(
        config=config, kernel=recording.manifest["kernel"]["path"], cmdline=guest["cmdline"],
        harness=True, initrd=initrd and initrd["path"], no_net=True, gdb=gdb,
        gdb_port=args.gdb_port, name=args.name, extra_args=args.extra,
        build=lambda **command: recording_mod.replay_command(recording, **command),
        before_start=lambda _rootfs: lifecycle._replace_existing_named_vm(args.name, no_replace=True),
        replay_of=str(recording.directory),
    )
    try:
        stopped = _run_to(recording, inst, target, args.timeout)
    except BaseException as exc:
        _kill_vm(inst, clean=False)
        if isinstance(exc, QMUError):
            exc.args = (f"{exc}. {_stopped_note(inst)}",)
            exc.fields.update(_log_paths(inst))
        raise
    if not keep:
        _kill_vm(inst, clean=stopped["reached"])

    data = {
        "ok": stopped["reached"],
        "recording": str(recording.directory),
        "vm_id": inst.vm_id,
        "pid": inst.pid if keep else None,
        "icount": stopped["icount"],
        "end_icount": end,
        "final_icount": recording.final_icount,
        "at_end": stopped["icount"] == end,
        "console_bytes": stopped["console_bytes"],
        "recorded_console_bytes": recording.manifest["serial"]["size"],
        "registers": stopped["registers"],
        "kept": keep,
        "gdb_port": inst.gdb_port,
        **(_log_paths(inst) if keep or not stopped["reached"] else {"serial_log": None, "qemu_log": None}),
    }
    if not stopped["reached"]:
        data.update(
            timed_out=True, error_type="TimeoutError",
            error=f"The replay reached instruction {stopped['icount']} of {target} in {args.timeout:g}s. "
            + (f"VM '{inst.vm_id}' is still running towards it." if keep else _stopped_note(inst)),
            hint="raise --timeout",
        )
        return Result(data=data, text=data["error"], stem="replay", exit_code=124)
    where = f"its end, {end} instructions" if data["at_end"] else f"instruction {target} of {end}"
    text = [
        f"Replayed {recording.directory} to {where}",
        f"  Console: {stopped['console_bytes']} of {data['recorded_console_bytes']} bytes, "
        "identical to the recording",
    ]
    if keep:
        text.append(f"  VM:      {inst.vm_id} (stopped there; remove with: qmu kill {vm_selector(inst.vm_id)})")
    if inst.gdb_port is not None:
        text.append(f"  GDB:     port {inst.gdb_port}")
    result = Result(data=data, text=text, stem="replay")
    if keep:
        result = result.warn(
            "[qmu] Note: this replay is only reliable up to its first stop. For a later point, "
            "start another one with a higher --stop-at.\n"
        )
    return result


def _log_paths(inst: VMInstance) -> dict[str, str]:
    return {"serial_log": inst.serial_log, "qemu_log": str(qemu_log_path(inst.vm_id))}


def _stopped_note(inst: VMInstance) -> str:
    return (
        f"VM '{inst.vm_id}' was stopped and its logs are kept: {inst.serial_log}, "
        f"{qemu_log_path(inst.vm_id)} (remove them with: qmu prune {vm_selector(inst.vm_id)})"
    )


def _run_to(recording: Recording, inst: VMInstance, target: int, timeout: float) -> dict[str, Any]:
    """Run a replay that waits at instruction 0 up to `target` and check it there.

    QEMU itself reports no divergence: the guest runs on with the wrong
    events, stalls, or QEMU exits or hangs. Each of those ends the replay here.
    """
    if target:
        with _qmp_ctx(inst) as qmp:
            qmp.execute("replay-break", {"icount": target})
            qmp.execute("cont")
    console = Path(inst.serial_log)
    now = time.monotonic()
    deadline = now + timeout
    icount, moved_at, moved_cpu = -1, now, 0.0
    while True:
        answered, running, registers = True, True, None
        last_icount = icount
        try:
            with _qmp_ctx(inst) as qmp:
                running = qmp.execute("query-status", timeout=QMP_SECONDS)["running"]
                icount = qmp.execute("query-replay", timeout=QMP_SECONDS)["icount"]
                if not running:
                    registers = _registers(qmp)
        except QMPError:
            # Busy, slow, hung or gone. Its CPU time tells the first three apart.
            answered = False
            if not instance_alive(inst):
                output = qemu_log_path(inst.vm_id).read_text(errors="replace").strip()
                raise _diverged(
                    recording, inst, icount, f"QEMU exited: {output or 'it printed nothing'}"
                ) from None
        finished = answered and not running and icount == recording.final_icount
        difference = recording.console_difference(console, whole=finished)
        if difference is not None:
            raise _diverged(
                recording, inst, icount,
                f"its console differs from the recorded one at line {difference['line']}: recorded "
                f"{difference['recorded']!r}, replayed {difference['replayed']!r}",
                console_difference=difference,
            )
        now = time.monotonic()
        if answered and not running:
            if icount != target:
                raise _diverged(recording, inst, icount, f"it stopped before instruction {target}")
            break
        cpu = _cpu_seconds(inst.pid)
        if icount != last_icount:
            moved_at, moved_cpu = now, cpu
        still = now - moved_at
        if still > HUNG_SECONDS and cpu - moved_cpu < HUNG_CPU_SHARE * still:
            raise ReplayHung(
                f"The replay hung at instruction {icount} of {recording.end}: in {still:.0f}s QEMU "
                f"used {cpu - moved_cpu:.1f}s of CPU and the guest executed nothing",
                hint="a hang can come from the recording, from QEMU or from an argument you added; "
                     "replay it without extra arguments to tell",
                vm_id=inst.vm_id, fields={"recording": str(recording.directory), "icount": icount},
            )
        if answered and still > STALL_SECONDS:
            raise _diverged(
                recording, inst, icount,
                f"it executed nothing for {still:.0f}s, waiting for an event that is not in the log",
            )
        if now > deadline:
            break
        time.sleep(POLL_SECONDS)
    return {
        "reached": answered and not running, "icount": icount, "registers": registers,
        "console_bytes": console.stat().st_size,
    }


def _cpu_seconds(pid: int) -> float:
    """CPU time of all of a process's threads, 0 once it is gone."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
    except OSError:
        return 0.0
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def _registers(qmp: Any) -> str:
    return qmp.execute_hmp("info registers").replace("\r\n", "\n").strip()


def _diverged(
    recording: Recording, inst: VMInstance, icount: int, how: str, **fields: Any
) -> ReplayDiverged:
    return ReplayDiverged(
        f"The replay is not the recorded run. At instruction {icount} of {recording.end}, {how}",
        hint="do not use anything read from this replay",
        vm_id=inst.vm_id, fields={"recording": str(recording.directory), "icount": icount, **fields},
    )
