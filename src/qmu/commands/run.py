"""``qmu run`` — boot a VM, run one guest command, reap it, report once.

The three-command sequence ``launch`` → ``exec`` → ``kill`` is the most common
thing an agent does with qmu, and spending three turns (and three envelopes) on
it is pure overhead when the VM is disposable. ``run`` reports the guest's
original exit status in JSON ``exit_code`` and maps it to qmu's exit codes:

    0    guest command exited 0
    1    guest command exited non-zero, or the VM died before SSH came up
    3    kernel crash corroborated by a fresh serial report
    4    QMP/SSH infrastructure failure
    124  SSH readiness or guest command deadline expired

**Dependency direction.** This module is a leaf: ``cli`` imports it, and nothing
imports it. It is the one place that imports sibling command modules, and it does
so deliberately — the alternative is a second copy of the crash-vs-transport-loss
discrimination (``guest._run_guest_command``) and of the named-VM replacement
(``lifecycle._replace_existing_named_vm``), and divergent copies of exactly those
decisions are the defect class the state-agreement matrix exists to catch. The
DAG stays one-way: ``cli -> run -> {guest, lifecycle} -> _cliutil -> domain``.

**Reaping is conditional on purpose.** A VM is fully removed only when there is
nothing left to look at. If the run produced a crash, timed out waiting for the
guest, or died mid-boot, the QEMU process is stopped but the instance metadata
and ``.serial.log`` are preserved, and the envelope names the follow-up command.
Reaping the evidence of the crash the agent just triggered would make ``run``
strictly worse than the three-command sequence it replaces.
"""

from __future__ import annotations

import argparse
import time
from typing import Any

# `extract_crash` deliberately also matches SURVIVED reports (a WARNING, a KASAN
# splat), because those are worth showing. They are not evidence that the boot
# failed, so the boot-failure classifier needs the stricter, terminal marker —
# `serial.has_terminal_panic`, using the same serial-text discriminator as
# `lifecycle._guest_state` and `wait --pattern`.

from ..instance import QMUError, VMInstance, instance_alive, owns_instance, vm_selector
from ..serial import extract_crash, has_terminal_panic
from ..ssh import PROBE_AUTH_FAILED, SSHAuthError, SSHClient, probe_refused_auth
from ..vm import _lock_vm_name, launch_vm
from .._cliutil import (
    Result,
    _TimeoutAction,
    _add_common_opts,
    _add_launch_opts,
    _auth_refused_error,
    _auth_refused_hint,
    _kill_vm,
    _make_ssh,
)
from .guest import (
    GUEST_COMMAND_HELP,
    _add_user_opt,
    _guest_result,
    _join_exec_command,
    _run_guest_command,
    _stream_sink,
)
from .lifecycle import AUTH_REFUSED_SETTLE_SECONDS, _boot_param_fields, _boot_vm


class _NoHarnessAction(argparse.Action):
    """Reject `--harness` / `--no-wait-ssh` with the reason, not "unrecognized".

    `run` executes a guest command over SSH, so a mode that guarantees no SSH
    cannot run one. Leaving the flags unregistered made the attempt a generic
    top-level usage error that pointed nowhere; this is still exit 2 (a usage
    error, rendered by the same `_UsageError` path), but it names the
    sequence that does what the caller wanted.
    """

    def __init__(self, option_strings, dest, **kwargs):
        kwargs["nargs"] = 0
        kwargs["help"] = argparse.SUPPRESS
        super().__init__(option_strings, dest, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        parser.error(
            f"{option_string} is not accepted: run executes a guest command "
            "over SSH; for boot-and-die kernels use launch --harness + wait + crash"
        )


def _add_run(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "run",
        help="Boot a VM, run one command in the guest, then stop the VM",
        description=(
            "Boot a throwaway VM, run COMMAND in the guest, and stop the VM. "
            "For a completed command, qmu exits 0 for guest exit 0 and 1 for "
            "any nonzero guest exit. Use --format json to read the original "
            "status in exit_code. A kernel crash is exit 3, a transport "
            "failure is 4, and an expired --ssh-timeout or --timeout is 124. "
            "By default, boot failures, timeouts and crash reports leave "
            "the VM stopped with metadata and serial log preserved. "
            "qmu flags may appear before or after COMMAND; quote the guest "
            "command, or put -- before it, when it has its own dash-words "
            "(`qmu run --name x --no-replace -- uname -a`). "
            "Text-mode stdout is the guest's stdout only, exactly as "
            "`qmu exec` prints it. Boot-and-die kernels have no SSH: use "
            "launch --harness + wait + crash instead."
        ),
    )
    _add_launch_opts(p, run_mode=True)
    p.add_argument("--harness", action=_NoHarnessAction)
    p.add_argument("--no-wait-ssh", action=_NoHarnessAction)
    p.add_argument("command", nargs="+", help=GUEST_COMMAND_HELP)
    p.add_argument(
        "--timeout",
        type=float,
        action=_TimeoutAction,
        default=60.0,
        help="Guest command timeout in seconds (default: 60); on expiry the "
             "output produced so far is still reported (exit 124)",
    )
    p.add_argument(
        "--keep",
        action="store_true",
        help="Leave the VM running afterwards instead of stopping it",
    )
    _add_user_opt(p)
    _add_common_opts(p)

    def validate(args: argparse.Namespace) -> None:
        # Both options may appear in either order, even after COMMAND.
        if args.no_net and args.ssh_port is None:
            p.error(
                "run --no-net requires --ssh-port matching your own NIC's host forward. "
                "Drop --no-net for automatic SSH, or use launch for a serial-only guest."
            )

    p.set_defaults(handler=_handle_run, validate_args=validate)


def _wait_for_guest(ssh: SSHClient, inst: VMInstance, timeout: float) -> str:
    """Block until the guest answers SSH. Returns 'ready' / 'died' / 'timeout'
    / 'auth-failed'.

    An SSH readiness loop plus a liveness check, because the failures need
    different exit codes and a VM that died on boot must not burn the
    whole ``--ssh-timeout`` before saying so: a kernel that panics three
    seconds in would otherwise cost a full minute of wall clock per attempt.
    An sshd that keeps refusing the recorded user/key has booted and will
    not change its answer, so that ends the wait as well (#158), on the
    same settle window `launch` uses.
    """
    deadline = time.monotonic() + timeout
    refused_since: float | None = None
    while True:
        if not instance_alive(inst):
            return "died"
        if ssh.is_ready(timeout=2):
            # A positive answer on a recycled port is not our guest.
            return "ready" if instance_alive(inst) else "died"
        now = time.monotonic()
        if probe_refused_auth(ssh):
            if refused_since is None:
                refused_since = now
            if now - refused_since >= AUTH_REFUSED_SETTLE_SECONDS or now >= deadline:
                return "auth-failed"
        else:
            refused_since = None
        # Deadline is checked AFTER a probe, so the guest is always given at
        # least one chance to answer (`--ssh-timeout 0` means "probe once").
        if now >= deadline:
            return "timeout"
        time.sleep(1.0)


def _boot_failure_payload(
    inst: VMInstance,
    outcome: str,
    timeout: float,
    ssh: SSHClient | None = None,
) -> tuple[int, dict[str, Any], list[str]]:
    """Classify a VM that never reached a usable guest.

    A **terminal panic** in the serial log is the discriminator, not merely the
    presence of a report: a kernel that panicked on boot is a crash (3) and the
    agent wants the report, while a guest that merely never started sshd is an
    operational failure (124/1) and must not be dressed up as a panic. A
    survived WARNING or KASAN splat sits between the two — it is reported in the
    envelope (`crash_detected: true`, `crash`, the same keys `exec` and `status`
    use for it) and preserved on disk, but it does not by itself promote a boot
    timeout to a crash exit, because the guest that emitted it is still alive.

    ``start_offset=0`` is the whole log because the VM was launched by this
    command — every byte belongs to this boot.
    """
    report = extract_crash(inst.serial_log, start_offset=0)
    crash = (
        report
        if report and has_terminal_panic(inst.serial_log, start_offset=0)
        else None
    )
    if crash is not None:
        return (
            3,
            {
                "ok": False,
                "ssh_error": True,
                "crash_detected": True,
                "crash": crash,
                "hint": "Kernel crashed before the guest was reachable. "
                        f"Full log: qmu log {vm_selector(inst.vm_id)} --tail 200",
            },
            [
                f"VM '{inst.vm_id}' crashed before the guest became reachable.",
                f"\nCrash from serial log:\n{crash}",
            ],
        )
    # A non-terminal report (survived WARNING / KASAN splat) is still shown and
    # still preserved on disk — it is usually the reason the boot went wrong —
    # but it does not change the exit code, because the guest that printed it
    # did not die of it.
    warned = report is not None
    if outcome == "auth-failed":
        # The guest booted and sshd refused the recorded user/key (#158):
        # the same SSHAuthError class `exec` reports, exit 4, not "booting".
        auth = _auth_refused_error(inst, ssh)
        return (
            4,
            {
                "ok": False,
                "error": str(auth),
                "error_type": "SSHAuthError",
                **auth.envelope_fields(),
                "crash_detected": warned,
                "crash": report,
                "kernel_warning_detected": warned,
                "kernel_warning": report,
                "hint": auth.hint,
            },
            [
                f"VM '{inst.vm_id}' booted, but sshd refused user '{inst.ssh_user}'.",
                str(auth),
            ],
        )
    warning_line = (
        f"\nNon-fatal kernel report from serial log:\n{report}"
        if warned
        else "No crash report in the serial log"
    )
    if outcome == "died":
        return (
            1,
            {
                "ok": False,
                "ssh_error": True,
                "crash_detected": warned,
                "crash": report,
                "kernel_warning_detected": warned,
                "kernel_warning": report,
                "hint": "QEMU exited before the guest was reachable. Check: "
                        f"qmu log {vm_selector(inst.vm_id)} --tail 200",
            },
            [
                f"VM '{inst.vm_id}' exited before the guest became reachable.",
                f"{warning_line} — the kernel may have failed to boot, or the "
                "command line may be wrong.",
            ],
        )
    # Same shape as `launch --ssh-timeout` expiring (#72): both exit 124 and
    # carry `timed_out`/`error_type: TimeoutError`, so a caller branches once.
    # Only the cleanup decision below tells us whether SSH can be retried.
    return (
        124,
        {
            "ok": False,
            "error": f"SSH did not become ready within {timeout:g}s.",
            "error_type": "TimeoutError",
            "timed_out": True,
            "ssh_error": True,
            "crash_detected": warned,
            "crash": report,
            "kernel_warning_detected": warned,
            "kernel_warning": report,
            "hint": "If boot needed longer, increase --ssh-timeout on the next run. "
                    f"Inspect the retained serial log: qmu log {vm_selector(inst.vm_id)} --tail 200",
        },
        [
            f"VM '{inst.vm_id}' did not become reachable within {timeout:g}s.",
            warning_line,
        ],
    )


def _offline_recovery(
    inst: VMInstance, data: dict[str, Any], text: list[str]
) -> tuple[str, list[str]]:
    """Adapt live-only advice after `run` knows what survived (#249).

    The halt and severed-session narratives also give live instructions on
    stderr. Replace those, never the guest's own output or the exit trailer.
    """
    if data.get("ssh_status") == PROBE_AUTH_FAILED:
        return _auth_refused_hint(inst, running=False), text

    if data.get("guest_state") == "paused":
        reason = f"The vCPU halted ({data['qemu_status']}) during the command."
        text = [f"vCPU halted ({data['qemu_status']}) while running: {data['command']}"]
    elif data.get("exit_code") is not None and not data["crash_detected"]:
        reason = f"The guest command exited {data['exit_code']} — see stderr."
    elif data.get("severed_by") and not data["crash_detected"]:
        reason = f"SSH session cut by {data['severed_by']}; the command's exit status is unknown."
        text = [f"{reason} Command: {data['command']}"]
    elif data.get("timed_out") and "timeout" in data:
        reach = "did not answer" if data["ssh_error"] else "answered"
        reason = (
            f"Guest command exceeded --timeout ({data['timeout']:g}s); the guest "
            f"{reach} the SSH probe. Raise --timeout on a future run if needed."
        )
        # The probe happened before cleanup. Keep the diagnostic or crash
        # report, but don't present an earlier SSH reply as current reachability.
        text = [
            f"Guest command timed out after {data['timeout']:g}s "
            f"(guest {reach} the SSH probe): {data['command']}",
            *text[1:],
        ]
    else:
        # Boot, transport and crash diagnostics already point at retained logs.
        return data["hint"], text

    if not data["state_preserved"]:
        return f"{reason} VM reaped. Use --keep on a future run for live inspection.", text
    vm = vm_selector(inst.vm_id)
    inspect = f"qmu crash {vm}" if data["crash_detected"] else f"qmu log {vm} --tail 200"
    return f"{reason} VM stopped. Inspect: {inspect}", text


_LOST_OWNERSHIP_HINT = "Use this run's captured output; the VM name may now refer to another launch."


def _reap_run(inst: VMInstance, *, clean: bool, ssh: SSHClient | None) -> bool:
    """Exclude name handoff while closing the original guest's endpoints."""
    try:
        with _lock_vm_name(inst.vm_id, wait=True):
            if not owns_instance(inst):
                return False
            try:
                if ssh is not None and instance_alive(inst):
                    ssh.close_control_master()
            finally:
                _kill_vm(inst, clean=clean)
            return True
    except (OSError, KeyboardInterrupt):
        # A full cache can prevent even mkdir for the name lock. Only the
        # original process identity is safe here, not QMP or named files.
        if inst.pid_start is not None and instance_alive(inst):
            _kill_vm(inst, force=True, clean=False)
        raise


def _handle_run(args: argparse.Namespace) -> Result:
    config, inst, prep = _boot_vm(args, launch_vm, report_retention=False)

    # Everything after a successful launch runs under this guard: an exception
    # between here and the reap would otherwise leave an untracked QEMU process
    # holding the rootfs, which is the failure `launch --no-replace` was fixed
    # for. State is preserved rather than cleaned, because an unexpected error is
    # exactly when the serial log is worth keeping.
    active_ssh = None
    try:
        prep.report_startup()
        ssh = _make_ssh(inst)
        outcome = _wait_for_guest(ssh, inst, float(args.ssh_timeout))
        if not owns_instance(inst):
            raise QMUError(
                f"VM '{inst.vm_id}' was removed or replaced before command dispatch.",
                vm_id=inst.vm_id, hint=_LOST_OWNERSHIP_HINT,
            )
        boot_params = _boot_param_fields(args, inst, config, ready=outcome == "ready")
        command = _join_exec_command(args.command)
        sink = _stream_sink(args, stem="run")
        if outcome != "ready":
            status, data, text = _boot_failure_payload(
                inst, outcome, float(args.ssh_timeout), ssh
            )
            stdout = ""
            notes: list[str | bytes] = []
        else:
            active_ssh = ssh
            status, data, stdout, text, notes = _run_guest_command(
                ssh, command, inst, timeout=args.timeout, sink=sink,
                user=args.user,
            )
    except BaseException as exc:
        if not args.keep:
            _reap_run(inst, clean=False, ssh=active_ssh)
        if isinstance(exc, SSHAuthError):
            if args.keep and not owns_instance(inst):
                exc.hint = _LOST_OWNERSHIP_HINT
            else:
                exc.hint = _auth_refused_hint(inst, running=args.keep and instance_alive(inst))
        raise

    # Preserve whenever something is still worth reading. An ordinary non-zero
    # guest command (1) is NOT that: the guest already reported it in stdout/
    # stderr, and keeping a VM per failed run would leak instances across a
    # normal edit-run loop.
    # A survived kernel report counts: under the default exploit-dev profile an
    # Oops kills only the faulting task, so a command can trigger a KASAN splat
    # and still exit 0 (`crash_detected: true`). Reaping there would delete the
    # splat the run just produced, which is the whole reason the caller ran it.
    preserve = (
        outcome != "ready"
        or status not in (0, 1)
        or data.get("crash_detected") is True
        or (sink is not None and sink.delivery_error is not None)
    )
    owned = owns_instance(inst) if args.keep else _reap_run(inst, clean=not preserve, ssh=active_ssh)
    running = args.keep and owned and instance_alive(inst)
    if not owned:
        vm_state = "no longer owned"
    elif args.keep:
        # --keep means "do not kill it", which is not the same as "it is up":
        # a VM that died on boot is kept in the sense that qmu did not stop it.
        vm_state = "running" if running else "exited on its own"
    else:
        vm_state = "stopped (state preserved)" if preserve else "reaped"

    data = {
        **data,
        **boot_params,
        "vm_id": inst.vm_id,
        "pid": inst.pid,
        "arch": config.arch,
        "kernel": inst.kernel,
        "profile": inst.profile,
        "serial_log": inst.serial_log if owned else None,
        "command": command,
        "vm_state": vm_state,
        "vm_kept": bool(args.keep and owned),
        "state_preserved": bool(owned and (args.keep or preserve)),
    }
    if prep.warnings:
        data["warnings"] = prep.warnings
    if not owned:
        # The guest's result still belongs to this run. A follow-up by name
        # (especially prune) or by serial path would act on a different VM.
        warning = (
            f"VM '{inst.vm_id}' is no longer owned by this run (pid {inst.pid}); "
            "its record was removed or replaced. No cleanup performed."
        )
        data["warnings"] = [*prep.warnings, warning]
        if not data["ok"]:
            data["hint"] = _LOST_OWNERSHIP_HINT
        text = [warning]
    elif not running and not data["ok"]:
        data["hint"], text = _offline_recovery(inst, data, text)

    followups: list[str] = []
    if data["state_preserved"]:
        # Follow-up hints are stderr notes, like the `[exit code: N]` trailer:
        # text-mode stdout is the guest's stdout only, exactly as `qmu exec`
        # prints it, so an agent can pipe `qmu run` the same way on every
        # path. They follow the outcome text (the cause before the cleanup).
        vm = vm_selector(inst.vm_id)
        followups = [
            f"VM '{inst.vm_id}' {vm_state}. Serial log: {inst.serial_log}",
            f"Inspect: qmu log {vm} --tail 200, or qmu crash {vm}",
        ]
        # A timeout waiting for SSH is distinct from a command timeout, and
        # a terminal panic found at the readiness deadline takes precedence.
        if outcome == "timeout" and status == 124:
            data["error"] += f" VM {vm_state}."
            if running:
                data["hint"] = f"Recheck SSH readiness: qmu status {vm}"
                followups.append(data["hint"])
        if not args.keep:
            followups.append(f"Clean up: qmu prune {vm}")

    return _guest_result(
        data=data, stdout=stdout, stderr=data.get("stderr", ""), text=text,
        notes=notes, followups=followups, stem="run", exit_code=status, sink=sink,
    )
