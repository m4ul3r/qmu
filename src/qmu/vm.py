from __future__ import annotations

import errno
import fcntl
import os
import shutil
import socket
import stat
import subprocess
import time
import uuid
from collections.abc import Callable, Collection, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from difflib import get_close_matches
from pathlib import Path
from typing import Any

from .config import FORWARD_SPEC_HINT, MAX_PORT, QMUConfig, parse_forward_spec
from .instance import (
    QMUError, VMInstance, instance_alive, instance_artifacts_lock, list_instances,
    load_instance, proc_pid_start, remove_instance, save_instance, vm_selector,
)
from .paths import (
    instance_json_path, instances_dir, qmp_socket_path, qemu_log_path,
    serial_epoch_path, serial_log_path,
)
from .qemu import native_passt_problem, probe_qemu_netdevs
from .qmp import QMPBusyError, QMPClient, QMPError


@dataclass(frozen=True)
class BootFile:
    """One filesystem observation shared by launch and doctor. Only regular
    files carry a stat result, reusable for the key permissions check."""

    path: Path
    st: os.stat_result | None = None
    problem: str = ""
    reason: str = ""

    def require(self, label: str, source: str = "") -> Path:
        if self.st is not None:
            return self.path
        if self.reason:
            message = f"{self.problem}: {self.path} ({self.reason})"
            hint = f"ls -l {self.path}; check the path and its permissions"
        elif self.problem == "not found":
            message = f"{self.problem}: {self.path}"
            hint = f"ls -l {self.path}; qmu config show names the file that set it"
        else:
            message = f"is {self.problem}: {self.path}"
            hint = f"ls -l {self.path}; specify a regular file for the {label.lower()}"
        raise QMUError(f"{label} {message}{source}", hint=hint)


def inspect_boot_file(value: str) -> BootFile:
    """Stat the supplied path before resolving symlinks so ELOOP and EACCES
    aren't swallowed by exists()/is_file() or non-strict resolution."""
    path = Path(value)
    try:
        path = path.expanduser().absolute()
        st = path.stat()
        if not stat.S_ISREG(st.st_mode):
            return BootFile(path, problem="not a regular file")
        return BootFile(path.resolve(), st)
    except (FileNotFoundError, NotADirectoryError):
        return BootFile(path, problem="not found")
    except OSError as exc:
        return BootFile(path, problem="not accessible", reason=exc.strerror or str(exc))
    except RuntimeError as exc:
        return BootFile(path, problem="not accessible", reason=str(exc))


def _terminate_and_reap(
    proc: subprocess.Popen,
    *,
    terminate_timeout: float = 1.0,
    kill_timeout: float = 1.0,
) -> None:
    if proc.poll() is None:
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
    try:
        proc.wait(timeout=terminate_timeout)
        return
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    proc.wait(timeout=kill_timeout)


def _validate_qmp(socket_path: Path) -> None:
    qmp = QMPClient(socket_path)
    try:
        qmp.connect()
        qmp.execute("query-status")
    finally:
        qmp.close()


# How long the first QMP connect to a live QEMU is retried before the launch
# is declared failed. QEMU creates the listener before it is ready to accept
# on it, so under host load a concurrent launch saw the very first connect
# reset by peer (ECONNRESET) and was reported as a failed launch — unlike the
# bind race, which already retried. 3 s is generous for a socket that QEMU
# normally serves within milliseconds.
QMP_CONNECT_RETRY_SECONDS = 3.0
_QMP_CONNECT_RETRY_INTERVAL = 0.25

# How long a freshly launched QEMU may take to complete its first QMP
# handshake. A fresh vm_id has no instance record yet, so no `wait`, daemon
# or debugger bridge can be holding the one QMP slot: an accepted connection
# that is not greeted (2 s) or not answered (`qmp_capabilities`, 10 s) means
# QEMU has not reached its main loop yet — host load, a slow TCG start. Two
# lanes booting TCG guests at load 3.5 hit that, were told a phantom client
# held the socket and had the VM rolled back, logs and all, while the same
# command succeeded seconds later (#157). Past this budget the live QEMU is
# retained (see `_validate_qmp_with_retry`), never killed.
QMP_STARTUP_SECONDS = 30.0

# A post-spawn launch failure rolls the attempt back, so the generic
# "qmu status --vm <vm_id>" default would point at a VM that no longer exists.
_ROLLED_BACK_HINT = (
    "VM '{vm}' was rolled back (nothing left of this attempt to inspect): the QEMU output in "
    "the error is the evidence. Relaunch with the same flags; if it repeats, "
    "qmu doctor checks the host"
)


def _transient_qmp_failure(exc: BaseException) -> bool:
    """A connect-time fault worth retrying while QEMU is still alive.

    Reset/refused/aborted/broken-pipe on the socket, or the client's own
    wrappers of those (`Cannot connect`, `closed unexpectedly`). A rejected
    greeting or a QEMU error reply is not transient and is reported at once.
    """
    if isinstance(exc, ConnectionError):
        return True
    if isinstance(exc.__cause__, ConnectionError):
        return True
    if isinstance(exc, QMPError):
        text = str(exc)
        return "Cannot connect" in text or "closed unexpectedly" in text
    return False


def _fault_name(exc: BaseException) -> str:
    """`ECONNRESET`-style name for a transient connect fault, for the note."""
    if isinstance(exc, QMPBusyError):
        return "no QMP answer yet: QEMU still initialising"
    err: BaseException | None = exc
    if not isinstance(err, OSError) and isinstance(exc.__cause__, OSError):
        err = exc.__cause__
    if isinstance(err, OSError) and err.errno is not None:
        return errno.errorcode.get(err.errno, f"errno {err.errno}")
    return type(exc).__name__


def _validate_qmp_with_retry(
    socket_path: Path, proc: subprocess.Popen
) -> tuple[bool, Exception | None, str | None, bool]:
    """Connect to a freshly launched QEMU's QMP socket.

    Returns ``(exited, error, note, pending)``: ``exited`` when QEMU died
    meanwhile (its log carries the reason, so no QMP error is reported), else
    ``error`` is the final non-transient or budget-exhausting failure, or None
    on success. ``note`` names how many retries a successful connect needed
    (`QMP connect retried 2× (ECONNRESET)`) so the retry is observable in
    the launch's `warnings[]` instead of silently absorbed (#76).

    ``pending`` is a live QEMU that still had not completed the handshake
    after `QMP_STARTUP_SECONDS` (`QMPBusyError` on every attempt): not an
    error, because nothing else can hold a fresh VM's QMP slot — QEMU is still
    initialising. The caller retains the VM and says so (#157).
    """
    start = time.monotonic()
    deadline = start + QMP_CONNECT_RETRY_SECONDS
    startup_deadline = start + QMP_STARTUP_SECONDS
    retries = 0
    last_fault: BaseException | None = None
    while True:
        try:
            _validate_qmp(socket_path)
            note = None
            if retries and last_fault is not None:
                note = f"QMP connect retried {retries}×"
                if isinstance(last_fault, QMPBusyError):
                    note += f" over {time.monotonic() - start:.1f}s"
                note += f" ({_fault_name(last_fault)})"
            return False, None, note, False
        except Exception as exc:  # noqa: BLE001 — classified below
            # QEMU creates the QMP listener before it applies -netdev hostfwd
            # rules or opens -drive files, so a failure there (port already
            # taken, a stray word from an unquoted --cmdline parsed as a disk
            # image) leaves the socket on disk and the connect refused. That
            # is a dead QEMU whose reason is in its log, not a QMP problem.
            if proc.poll() is not None:
                return True, None, None, False
            if isinstance(exc, QMPBusyError):
                # A silent greeting already waited out its budget, but a full
                # listen backlog (EAGAIN) fails at once — pace the retries so
                # a QEMU still in its init never sees a connect storm.
                retries += 1
                last_fault = exc
                if time.monotonic() < startup_deadline:
                    time.sleep(_QMP_CONNECT_RETRY_INTERVAL)
                    continue
                if _exits_within(proc, 1.0):
                    return True, None, None, False
                return False, None, None, True
            if _transient_qmp_failure(exc) and time.monotonic() < deadline:
                # Each retry interval is also the grace an exiting QEMU gets:
                # the poll above catches it on the next pass.
                retries += 1
                last_fault = exc
                time.sleep(_QMP_CONNECT_RETRY_INTERVAL)
                continue
            # Give the exit a moment to land before deciding which it was.
            if _exits_within(proc, 1.0):
                return True, None, None, False
            return False, exc, None, False


def _exits_within(proc: subprocess.Popen, grace: float) -> bool:
    """True once `proc` has exited, polling for at most `grace` seconds.

    Polls rather than `wait(timeout=)` so a child that is genuinely still
    running is left alone (nothing is reaped or signalled here).
    """
    deadline = time.monotonic() + grace
    while True:
        if proc.poll() is not None:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def _check_launch_owner(vm_id: str, *, may_replace: bool = False) -> None:
    """Under instance_artifacts_lock, distinguish absent from unreadable."""
    record = instance_json_path(vm_id)
    try:
        mode = record.lstat().st_mode
    except FileNotFoundError:
        return
    except OSError as exc:
        raise QMUError(
            f"Cannot inspect VM '{vm_id}' metadata at {record}: {exc}",
            hint="Check access to the instance directory or choose a different --name.",
            vm_id=vm_id,
        ) from exc
    try:
        owner = load_instance(vm_id) if stat.S_ISREG(mode) else None
    except (OSError, ValueError, RecursionError):
        owner = None
    if owner is None:
        raise QMUError(
            f"Cannot launch VM '{vm_id}': unreadable or malformed metadata at {record}.",
            hint="Repair the instance record before reusing this name, or choose a different --name.",
            vm_id=vm_id,
        )
    if not may_replace and instance_alive(owner):
        raise QMUError(
            f"VM '{vm_id}' is already running (pid={owner.pid}); "
            "it was left alone and nothing was launched.",
            hint=f"Inspect it with qmu status {vm_selector(vm_id)}; choose a different --name.",
            vm_id=vm_id,
        )


@contextmanager
def _lock_vm_name(vm_id: str, *, wait: bool) -> Iterator[Path]:
    """Exclude name handoff, not activity on unrelated VMs.

    A second launch must never queue a replacement behind the first. A
    retiring run, on the other hand, must see which launch owns the name
    after any in-flight launch commits or rolls back (#290).
    """
    if not vm_id or "/" in vm_id or "\x00" in vm_id:
        raise QMUError(
            f"Invalid VM name {vm_id!r}: expected a single non-empty filename component.",
            hint="Choose a name without a directory prefix or slashes.",
        )
    directory = instances_dir().parent / "launch-locks" / f"{instance_json_path(vm_id).stem}.lock"
    with ExitStack() as cleanup:
        while True:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                cleanup.callback(os.close, fd)
                fcntl.flock(fd, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
                # A previous holder can retire the inode between open and
                # flock. Only the holder of the named inode may proceed.
                if os.path.samefile(fd, directory):
                    break
            except (BlockingIOError, FileNotFoundError):
                pass
            if not wait:
                raise QMUError(
                    f"A launch or teardown of VM '{vm_id}' is already in progress.",
                    hint="Wait for it to finish or choose a different --name.",
                    vm_id=vm_id,
                )
            cleanup.close()
        if any(directory.iterdir()):
            raise QMUError(
                f"An interrupted launch of VM '{vm_id}' left retained files in {directory}.",
                hint="Recover those files before reusing this name, or choose a different --name.",
                vm_id=vm_id,
            )
        cleanup.callback(directory.rmdir)
        yield directory


@contextmanager
def _reserve_launch_name(vm_id: str, *, may_replace: bool) -> Iterator[Path]:
    """Keep the name through the callback, retries and final publication."""
    with _lock_vm_name(vm_id, wait=False) as directory:
        if instances_dir().exists():
            with instance_artifacts_lock():
                _check_launch_owner(vm_id, may_replace=may_replace)
        yield directory


@dataclass
class _LaunchAttempt:
    directory: Path
    vm_id: str
    qmp_socket: Path
    serial_log: Path
    qemu_log: Path
    proc: subprocess.Popen | None = None
    _saved: dict[Path, Path] = field(default_factory=dict)
    _finished: bool = False

    def stage(self) -> None:
        # Retire the old record first (#270). A late waiter can still read
        # its pinned log inode, but cannot clean or rewrite our generation.
        with instance_artifacts_lock():
            _check_launch_owner(self.vm_id)
            try:
                for path in (instance_json_path(self.vm_id), self.qmp_socket,
                             serial_epoch_path(self.vm_id), self.serial_log, self.qemu_log):
                    try:
                        mode = path.lstat().st_mode
                    except FileNotFoundError:
                        continue
                    if stat.S_ISDIR(mode):
                        raise QMUError(f"Expected a VM file, found directory: {path}", vm_id=self.vm_id)
                    self._saved[path] = path.rename(self.directory / path.name)
            except BaseException:
                self._restore()
                raise

    def _restore(self) -> None:
        # Re-publish the old record only after its logs are back in place.
        for path, saved in reversed(self._saved.items()):
            saved.replace(path)

    def rollback(self, *, capture_output: bool = False) -> str:
        if self._finished:
            return ""
        self._finished = True
        output = ""
        cleanup_error: BaseException | None = None
        try:
            if self.proc is not None:
                _terminate_and_reap(self.proc)
        except BaseException as exc:
            cleanup_error = exc
        finally:
            if capture_output:
                try:
                    with self.qemu_log.open("rb") as log:
                        log.seek(0, os.SEEK_END)
                        log.seek(max(0, log.tell() - 2000))
                        output = log.read().decode(errors="replace")
                except OSError:
                    pass
            try:
                with instance_artifacts_lock():
                    try:
                        remove_instance(self.vm_id)
                    finally:
                        self._restore()
            except BaseException as unlink_exc:
                if cleanup_error is None:
                    cleanup_error = unlink_exc
        if cleanup_error is not None:
            pid = getattr(self.proc, "pid", "?")
            message = f"Launch cleanup failed for pid {pid}: {cleanup_error}"
            if output:
                message += f"\nQEMU output:\n{output}"
            raise QMUError(message, vm_id=self.vm_id) from cleanup_error
        return output

    def commit(self, inst: VMInstance) -> None:
        with instance_artifacts_lock():
            save_instance(inst)
            self._finished = True
            for saved in self._saved.values():
                saved.unlink()


PORT_LOCK_NAME = "ports.lock"
# Below this the lock wait is normal contention; above it, name it so an
# agent timing 8 parallel launches sees where the seconds went.
PORT_LOCK_WAIT_NOTE_SECONDS = 1.0


class PortAllocationLock:
    """`flock` serialising the probe→bind window of concurrent launches (#113).

    `find_free_port` closes its probe socket before QEMU binds, so N launchers
    probing from the same `ssh_port_start` all pick the same first free port
    and N-1 of them lose the bind race (`Could not set up host forwarding
    rule`). The retry loop re-runs the same deterministic search and loses
    again. Holding this lock from allocation until QEMU has bound — the first
    QMP connect succeeding proves it, QEMU sets up hostfwd before it serves
    QMP — makes the next launcher's probe see the port as taken. Normally that
    window is ~1 s; a QEMU slow to reach its main loop holds it for its whole
    first-handshake wait (up to `QMP_STARTUP_SECONDS` plus one attempt), and
    one retained with the handshake still pending holds it until its instance
    record — which `_recorded_ports` treats as the claim — is saved, so
    siblings on the same cache queue behind it (`Waited Ns for the
    port-allocation lock` in their warnings). flock releases on process death,
    so a launcher killed mid-window cannot wedge its siblings.
    """

    def __init__(self, home: Path) -> None:
        self.path = home / PORT_LOCK_NAME
        self._fd: int | None = None
        self.waited: float = 0.0

    @property
    def held(self) -> bool:
        return self._fd is not None

    def acquire(self) -> None:
        if self._fd is not None:
            return
        # Same mode as the instance records (mkstemp → 0600).
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        started = time.monotonic()
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except BaseException:
            os.close(fd)
            raise
        self.waited += time.monotonic() - started
        self._fd = fd

    def release(self) -> None:
        if self._fd is None:
            return
        fd, self._fd = self._fd, None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def find_free_port(start: int, max_tries: int = 100, exclude: Collection[int] = ()) -> int:
    """Find a free TCP port starting from `start`, skipping `exclude`.

    The probe socket is closed before QEMU binds, so the returned port is not
    a reservation: a foreign listener can still take it in between. Against
    *concurrent qmu launches* that window is closed by `PortAllocationLock`,
    which `launch_vm` holds from this probe until QEMU has bound; callers
    outside the lock must be prepared for a launch-time bind failure.
    Recorded reservations are skipped without spending any of the
    `max_tries` bind attempts. The scan never wraps past port 65535.
    """
    if not 1 <= start <= MAX_PORT:
        raise QMUError(
            f"Invalid starting TCP port: {start}",
            hint=f"choose a port in range 1-{MAX_PORT}",
        )
    port = start - 1
    while port < MAX_PORT and max_tries > 0:
        port += 1
        if port in exclude:
            continue
        max_tries -= 1
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise QMUError(
        f"No free port found in range {start}-{port}",
        hint="check `ss -ltnp` and `qmu list` for claimed ports, or change "
             "[ssh] port_start (SSH and auto forwards) or [gdb] port_start (GDB)",
    )


def resolve_forwards(
    config: QMUConfig, *, no_net: bool = False, harness: bool = False,
    net_backend: str | None = None,
    ssh_port: int | None = None, gdb_port: int | None = None,
) -> list[dict[str, Any]]:
    """Check the effective forward list for launch and doctor without binding.

    The forwards ride qmu's own slirp `-netdev`, so a launch without that NIC
    is refused rather than silently dropping them — a flag that parses and
    does nothing is the failure the caller cannot see. `host_port` stays
    None for a bare GPORT until the attempt loop allocates one.
    """
    if not config.forwards:
        return []
    forwards: list[dict[str, Any]] = []
    for spec in config.forwards:
        try:
            forwards.append(parse_forward_spec(spec))
        except ValueError as exc:
            raise QMUError(str(exc), hint=FORWARD_SPEC_HINT) from exc
    source = config.source_layer("forwards")
    origin = "--forward" if source == "flag" else f"[machine] forwards ({source})"
    if no_net or harness:
        raise QMUError(
            f"{origin} needs qmu's own NIC, but this launch has none "
            f"({'--harness implies --no-net' if harness else '--no-net'}).",
            hint="drop --no-net/--harness, or add the hostfwd to your own -netdev",
        )
    if (net_backend or config.net_backend) == "passt":
        raise QMUError(
            f"{origin} is supported on the default user (slirp) backend only, "
            "not net_backend=passt.",
            hint="launch with --net-backend user, or drop the forwards",
        )
    pinned: set[int] = set()
    for forward in forwards:
        port = forward["host_port"]
        if port is None:
            continue
        if port in pinned:
            raise QMUError(
                f"{origin} names host port {port} twice.",
                hint="give each forward its own host port, or a bare GPORT to auto-allocate",
            )
        pinned.add(port)

    # SSH and bare GPORTs share one non-wrapping range. Check the effective
    # list before replacement, without probing sockets: a CLI pin outside
    # the range can make an otherwise impossible configuration fit.
    needed = len(forwards) - len(pinned) + int(ssh_port is None)
    if ssh_port is not None:
        pinned.add(ssh_port)
    if gdb_port is not None:
        pinned.add(gdb_port)
    start = config.ssh_port_start
    available = MAX_PORT - start + 1 - sum(port >= start for port in pinned)
    if needed > available:
        raise QMUError(
            f"No free port would remain in range {start}-{MAX_PORT} "
            f"([ssh] port_start from {config.source_layer('ssh_port_start')}): "
            f"{available} unpinned, {needed} needed for {origin}"
            f"{' and SSH' if ssh_port is None else ''}.",
            hint="lower [ssh] port_start, remove forwards, or pin host ports below port_start",
        )
    return forwards


def _reserve_forward_ports(forwards: list[dict[str, Any]], taken: set[int]) -> None:
    """Check and reserve every pinned forward before any automatic allocation.

    A pinned port that is already in use is the caller's to change, so it is
    reported by name instead of being retried as a lost allocation race and
    blamed on a foreign listener of the SSH port.
    """
    for forward in forwards:
        port = forward["host_port"]
        if port is None:
            continue
        if port in taken:
            raise QMUError(
                f"--forward {forward['host']}:{port}:{forward['guest_port']} "
                f"collides with a port this launch or a live VM of this "
                f"cache already claims ({port}).",
                hint="pick another host port, or a bare GPORT to auto-allocate",
            )
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((forward["host"], port))
            except OSError as exc:
                raise QMUError(
                    f"--forward {forward['host']}:{port}:{forward['guest_port']}: "
                    f"cannot bind {forward['host']}:{port} ({exc.strerror or exc}).",
                    hint="check `ss -ltnp` for the listener, pick another host "
                         "port, or pass a bare GPORT to auto-allocate",
                ) from exc
        taken.add(port)


def _allocate_forward_ports(
    forwards: list[dict[str, Any]], *, start: int, taken: set[int],
) -> list[dict[str, Any]]:
    """Keep input order and leave the original auto slots empty for retries."""
    return [
        f if f["host_port"] is not None else {**f, "host_port": _allocate_port(start, taken)}
        for f in forwards
    ]


def _recorded_ports() -> set[int]:
    """SSH/gdb/`--forward` host ports recorded by this cache's live VMs.

    `find_free_port` only sees ports something is listening on. A VM retained
    with its first QMP handshake still pending (#157) may not have bound its
    hostfwd/gdb stub yet, so its ports look free to a probe; its record is
    the claim. Called under `PortAllocationLock`.
    """
    taken: set[int] = set()
    for inst in list_instances():
        forward_ports = [f.get("host_port") for f in inst.forwards]
        for port in (inst.ssh_port, inst.gdb_port, *forward_ports):
            if port is not None:
                taken.add(port)
    return taken


def _allocate_port(start: int, taken: set[int]) -> int:
    """Reserve a port for this attempt, skipping live and earlier claims."""
    port = find_free_port(start, exclude=taken)
    taken.add(port)
    return port


def _preflight_native_passt(
    *,
    config: QMUConfig,
    net_backend: str | None,
    no_net: bool,
    harness: bool,
) -> str | None:
    effective_backend = net_backend or config.net_backend
    if no_net or harness or effective_backend != "passt":
        return None

    caps = probe_qemu_netdevs(config.qemu_binary())
    problem = native_passt_problem(caps)
    if problem is not None:
        raise QMUError(problem)

    if shutil.which("passt") is None:
        raise QMUError(
            "net_backend=passt requires the 'passt' binary on PATH "
            "(e.g. 'apt install passt' / 'pacman -S passt'). "
            "Use the default 'user' backend, or --no-net, if passt is unavailable.",
            hint="apt install passt; or set [machine] net_backend = \"user\"",
        )

    assert caps.path is not None
    return caps.path


# Stable id linking the implicit rootfs -drive to its -device on machines
# (arm 'virt') where a bare if=virtio does not auto-instantiate a blk device.
_IMPLICIT_ROOTFS_DRIVE_ID = "rootfs"


def _implicit_rootfs_drive_args(rootfs: str, config: QMUConfig) -> list[str]:
    """QEMU args for the synthesized rootfs drive, made arch-aware.

    On QEMU 'virt' machines the guest only sees /dev/vda through a virtio-blk
    topology; a plain -drive yields no block device and boot panics with
    "VFS: Unable to mount root fs on unknown-block(0,0)".

    - x86 (x86_64/i386): unchanged plain drive — the suite pins this argv.
    - aarch64: if=virtio is enough on qemu-system-aarch64 (per issue #26).
    - arm (arm32 virt): if=virtio alone does NOT create the disk on
      qemu-system-arm; split into an if=none backend drive plus an explicit
      virtio-blk-device (per issue #28).
    """
    fmt = config.drive_format
    if config.arch == "aarch64":
        return ["-drive", f"file={rootfs},if=virtio,format={fmt},snapshot=on"]
    if config.arch == "arm":
        return [
            "-drive",
            f"file={rootfs},if=none,format={fmt},"
            f"id={_IMPLICIT_ROOTFS_DRIVE_ID},snapshot=on",
            "-device",
            f"virtio-blk-device,drive={_IMPLICIT_ROOTFS_DRIVE_ID}",
        ]
    return ["-drive", f"file={rootfs},format={fmt},snapshot=on"]


def build_qemu_command(
    *,
    config: QMUConfig,
    kernel: str,
    rootfs: str | None,
    ssh_port: int | None,
    gdb_port: int | None,
    qmp_socket: str,
    serial_log: str,
    cmdline: str,
    initrd: str | None = None,
    drives: list[str] | None = None,
    no_net: bool = False,
    nic_model: str | None = None,
    net_backend: str | None = None,
    qemu_binary: str | None = None,
    extra_args: list[str] | None = None,
    forwards: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Build the qemu-system command line from config.

    `forwards` are resolved `--forward` entries (host port allocated); they
    become extra `hostfwd=` rules on qmu's own user-mode NIC (#149).
    """
    nic = nic_model or config.nic_model
    backend = net_backend or config.net_backend
    extra_fwd = "".join(
        f",hostfwd=tcp:{f['host']}:{f['host_port']}-:{f['guest_port']}"
        for f in forwards or ()
    )

    cmd = [
        qemu_binary or config.qemu_binary(),
        "-m", config.memory,
        "-smp", str(config.cpus),
        "-kernel", kernel,
        "-append", cmdline,
    ]

    if config.cpu_model:
        cmd.extend(["-cpu", config.cpu_model])

    if initrd:
        cmd.extend(["-initrd", initrd])

    # Drives: explicit --drive specs win and suppress the implicit rootfs drive.
    if drives:
        for spec in drives:
            cmd.extend(["-drive", spec])
    elif rootfs is not None:
        # Configured raw or qcow2 rootfs images sit behind this temporary overlay:
        # in-session checkpoints disappear with QEMU. A durable internal snapshot
        # needs an explicit writable qcow2 drive above, without snapshot=on. The
        # topology is arch-aware so 'virt' machines boot to /dev/vda unassisted.
        cmd.extend(_implicit_rootfs_drive_args(rootfs, config))

    # Networking
    if no_net:
        cmd.extend(["-nic", "none"])
    elif ssh_port is None:
        # No SSH hostfwd, but still provide a NIC (rare: --no-wait-ssh without --no-net).
        cmd.extend(["-nic", f"user,model={nic}{extra_fwd}"])
    elif backend == "passt":
        # Native passt is migration-compatible when the selected QEMU advertises it.
        # Some user/slirp QEMU/build/device combinations restore successfully; others
        # report slirp section/footer errors on loadvm. Capability and external-binary
        # validation happens once in launch_vm before artifacts or process creation.
        cmd.extend([
            "-netdev",
            f"passt,id=net0,address=10.0.2.15,gateway=10.0.2.2,"
            f"tcp-ports=127.0.0.1/{ssh_port}:22,quiet=on",
            "-device", f"{nic},netdev=net0",
        ])
    else:
        cmd.extend([
            "-netdev",
            f"user,id=net0,host=10.0.2.10,hostfwd=tcp:127.0.0.1:{ssh_port}-:22{extra_fwd}",
            "-device", f"{nic},netdev=net0",
        ])

    cmd.extend([
        "-display", "none",
        "-serial", f"file:{serial_log}",
        "-monitor", "none",
        "-qmp", f"unix:{qmp_socket},server,wait=off",
    ])

    if config.use_kvm():
        cmd.append("-enable-kvm")

    # A panicking guest under `panic=N` otherwise reboots into a fresh boot
    # that overwrites the state every post-mortem command reads; boot-and-die
    # harnesses (kernelCTF, syzkaller) rely on QEMU exiting instead. Read
    # from config: `--no-reboot` and `[machine] no_reboot` meet there (#76).
    if config.no_reboot:
        cmd.append("-no-reboot")

    if config.extra_args:
        cmd.extend(config.extra_args)

    if gdb_port is not None:
        # Bind the gdb stub to 127.0.0.1 to match the address find_free_port
        # probes; "tcp::{port}" would bind the wildcard and let the probe pass
        # even when 127.0.0.1:{port} is already taken.
        cmd.extend(["-gdb", f"tcp:127.0.0.1:{gdb_port}"])

    if extra_args:
        cmd.extend(extra_args)

    return cmd


# Dotted boot params qmu itself ships, or that show up constantly in kernel
# exploit-dev cmdlines. A dotted param NEVER appears in the kernel's "Unknown
# kernel command line parameters" line — the kernel routes `foo.bar=x` to the
# module-param path instead — so `kasan.faul=panic` is silently ignored at boot
# and invisible afterwards. This table exists only to catch near-misses of
# names qmu knows about; unrelated dotted params are left alone.
# Harvested from the kernel tree rather than hand-listed:
#   grep -rhoE 'early_param\("[a-z0-9_.]+"' mm/ kernel/ arch/ drivers/
# The kasan.* family matters most: all three built-in profiles enable KASAN, so
# a typo of any of these is both silently ignored at boot and invisible in the
# log. Shipping only kasan.fault left eight of its nine siblings unguarded.
_KNOWN_DOTTED_PARAMS = frozenset({
    # mm/kasan/{report,hw_tags,tags}.c
    "kasan.fault",
    "kasan.mode",
    "kasan.vmalloc",
    "kasan.write_only",
    "kasan.stacktrace",
    "kasan.stack_ring_size",
    "kasan.page_alloc.sample",
    "kasan.page_alloc.sample.order",
    # mm/kfence
    "kfence.fault",
    "kfence.sample_interval",
    # kernel/
    "cpuhp.parallel",
    # frequently used in exploit-dev cmdlines.
    # Undotted names (slub_debug, init_on_alloc, init_on_free) do NOT belong
    # here: suspect_dotted_params only considers tokens containing a dot, so
    # they could never be matched as known — and as get_close_matches
    # candidates they could only ever produce a WRONG suggestion, proposing an
    # undotted name for a dotted param. The kernel's own unknown-parameter line
    # already reports them, which is the mechanism this table exists to cover
    # for precisely because it cannot see dotted params.
    "net.ifnames",
    "rcupdate.rcu_expedited",
    "rcupdate.rcu_cpu_stall_suppress",
    "vsyscall.emulate",
    "kvm.nx_huge_pages",
    "page_alloc.shuffle",
    # drivers/ and arch/ early_params seen in embedded and arm64 work
    "iommu.passthrough",
    "iommu.strict",
    "iommu.forcedac",
    "iommu.debug_pagealloc",
    "irqchip.gicv3_pseudo_nmi",
    "irqchip.gicv2_force_probe",
    "irqchip.gicv3_nolpi",
    "fw_devlink.strict",
    "fw_devlink.sync_state",
    "random.trust_cpu",
    "random.trust_bootloader",
    "clocksource.arm_arch_timer.evtstrm",
})


def suspect_dotted_params(cmdline: str) -> list[tuple[str, str]]:
    """Return (typo, suggestion) for dotted params that near-miss a known name.

    The cutoff is high on purpose: a legitimate dotted param qmu has never
    heard of (say `nvme.io_queue_depth=4`) is nowhere near any known name and
    is correctly left alone.
    """
    suspects: list[tuple[str, str]] = []
    for token in cmdline.split():
        name = token.split("=", 1)[0]
        if "." not in name or name in _KNOWN_DOTTED_PARAMS:
            continue
        close = get_close_matches(name, _KNOWN_DOTTED_PARAMS, n=1, cutoff=0.85)
        if close:
            suspects.append((name, close[0]))
    return suspects


def resolve_cmdline(
    config: QMUConfig,
    *,
    profile: str = "exploit-dev",
    cmdline: str | None = None,
    append: str | None = None,
) -> str:
    """Resolve the kernel command line from profile, override, and extension.

    `cmdline` replaces the profile wholesale; `append` extends whichever of the
    two won. The distinction matters because every built-in profile carries
    `root=`, so a caller who only wants to add one boot parameter must not be
    forced through `--cmdline` — restating the whole line is how `root=` gets
    dropped by accident.
    """
    if cmdline is None:
        cmdline = config.profiles.get(profile)
        if cmdline is None:
            valid = ", ".join(config.profiles)
            raise QMUError(
                f"Unknown profile '{profile}'. Valid: {valid}",
                hint=f"pass one of --profile {valid}, or define [profiles] in qmu.toml",
            )
    if append:
        cmdline = f"{cmdline} {append}".strip()
    return cmdline


def launch_vm(
    *,
    config: QMUConfig,
    kernel: str,
    profile: str = "exploit-dev",
    cmdline: str | None = None,
    append: str | None = None,
    gdb: bool = False,
    name: str | None = None,
    ssh_port: int | None = None,
    gdb_port: int | None = None,
    extra_args: list[str] | None = None,
    ssh_timeout: int = 60,
    initrd: str | None = None,
    drives: list[str] | None = None,
    no_net: bool = False,
    nic_model: str | None = None,
    net_backend: str | None = None,
    harness: bool = False,
    notes: list[str] | None = None,
    report_retention: bool = True,
    before_start: Callable[[Path | None], None] | None = None,
    build: Callable[..., list[str]] | None = None,
    serial_log: Path | None = None,
    recording: str | None = None,
    replay_of: str | None = None,
) -> VMInstance:
    """Launch a QEMU VM and return the instance.

    `notes`, when given, collects what a successful launch wants the caller
    to report alongside the instance (the first-QMP-connect retry note); the
    CLI mirrors it into `warnings[]`. One-shot callers set `report_retention`
    false: their own cleanup decides whether a pending VM will still exist.
    `before_start` receives the resolved implicit disk, if any. Run the
    caller's replacement/injection exactly once after preflight, under
    the name reservation but before handing off the old VM's artifacts.
    `build` makes the QEMU command line in place of `build_qemu_command`,
    from the same arguments (recording and replaying a guest). `serial_log`
    puts the console log elsewhere, out of reach of qmu's own cleanup.
    `recording` or `replay_of` is the directory of the recording this VM
    writes or repeats; the instance names it from the start.
    """
    # Validate files. Provenance only applies when the value is the one the
    # config layer resolved; a caller passing its own string gets no suffix.
    kernel_path = inspect_boot_file(kernel).require(
        "Kernel",
        config.describe_path_source("kernel") if kernel == config.kernel else "",
    )

    # Only the disk QEMU is actually handed is recorded on the instance:
    # `rootfs inject` holder detection and `status.rootfs` both read it, and a
    # --drive launch that recorded the configured image it never attached was
    # reported as holding an image it did not use (and not holding the one it
    # did). Explicit --drive specs replace the implicit rootfs drive entirely;
    # a harness launch WITHOUT --drive may omit rootfs, but a configured
    # disk is still an input (the caller may rely on it for `root=`).
    rootfs_path: Path | None = None
    if not drives:
        if config.rootfs is None and not harness:
            raise QMUError(
                "No rootfs configured. Set [drive] rootfs in qmu.toml or pass --rootfs. "
                "For a boot-and-die kernel (initramfs-only, kernelCTF, syzkaller repro) "
                "pass --harness instead: it needs no rootfs or SSH key and implies "
                "--no-wait-ssh + --no-net.",
                hint="pass --rootfs <image> (or --harness for initramfs-only kernels); "
                     "tools/mkrootfs.sh builds one",
            )
        if config.rootfs is not None:
            rootfs_path = inspect_boot_file(config.rootfs).require(
                "Rootfs image", config.describe_path_source("rootfs")
            )

    key_path: Path | None = None
    if not harness:
        if config.ssh_key is None:
            raise QMUError(
                "No SSH key configured. Set [ssh] key in qmu.toml or pass --ssh-key",
                hint="qmu config init (writes a starter [ssh] key); or pass --ssh-key <key>",
            )
        key_path = inspect_boot_file(config.ssh_key).require(
            "SSH key", config.describe_path_source("ssh_key")
        )

    initrd_path: Path | None = None
    if initrd is not None:
        initrd_path = inspect_boot_file(initrd).require(
            "Initrd",
            config.describe_path_source("initrd") if initrd == config.initrd else "",
        )

    cmdline_override = cmdline is not None
    cmdline = resolve_cmdline(config, profile=profile, cmdline=cmdline, append=append)
    # Before the passt probe: a forward the backend cannot carry is the
    # caller's flag problem, and is refused as such.
    forwards = resolve_forwards(
        config, no_net=no_net, harness=harness, net_backend=net_backend,
        ssh_port=ssh_port, gdb_port=gdb_port,
    )
    resolved_qemu = _preflight_native_passt(
        config=config,
        net_backend=net_backend,
        no_net=no_net,
        harness=harness,
    )

    idir = instances_dir()

    # Resolved NIC recorded on the instance.
    resolved_nic = nic_model or config.nic_model

    # Harness VMs run boot-and-die with no SSH, so never allocate an SSH port.
    # --no-net emits `-nic none`, so qmu binds nothing either: an auto-allocated
    # port would be recorded but never owned by this QEMU, and whichever VM was
    # later handed that port would answer `qmu exec --vm <this>` as if it were
    # this guest (the readiness probe is a bare TCP connect). Only a port the
    # caller pinned (to match their own hostfwd in the extra QEMU args) is kept.
    # Otherwise auto-allocate any port the caller did not pin. find_free_port
    # closes its probe before QEMU binds, so `port_lock` is held from the probe
    # until QEMU has bound (first QMP connect) to keep concurrent launches from
    # picking the same port (#113). The retry below stays as a backstop for a
    # foreign listener taking the port. Pinned ports are never re-allocated.
    if harness:
        ssh_port = None
    auto_ssh = (not harness) and (not no_net) and (ssh_port is None)
    auto_gdb = gdb and gdb_port is None
    auto_fwd = any(f["host_port"] is None for f in forwards)
    resolved_forwards = forwards
    bind_markers = ("Address already in use", "Could not set up host forwarding", "Failed to bind")

    port_lock = PortAllocationLock(idir)
    with ExitStack() as launch:
        launch.callback(port_lock.release)
        reservations: dict[str, Path] = {}

        def reserve(vm_id: str) -> None:
            if vm_id in reservations:
                return
            reservations[vm_id] = launch.enter_context(
                _reserve_launch_name(vm_id, may_replace=bool(name and before_start))
            )
            if len(reservations) == 1 and before_start is not None:
                before_start(rootfs_path)

        # A named replacement must free its ports before allocation. Only
        # an auto-SSH name depends on allocation and can change on retry.
        fixed_id = name
        if fixed_id is None and not auto_ssh:
            if ssh_port is not None:
                fixed_id = f"vm-{ssh_port}"
            else:
                fixed_id = f"vm-{'h' if harness else 'n'}{uuid.uuid4().hex[:8]}"
        if fixed_id is not None:
            reserve(fixed_id)
        idir.mkdir(parents=True, exist_ok=True)

        for attempt_idx in range(3):
            qmp_pending = False
            if auto_ssh or auto_gdb or forwards:
                port_lock.acquire()
                # Rebuild the claims on every retry: only pinned ports carry
                # over. QEMU has not bound any of this attempt's ports yet.
                taken = _recorded_ports()
                if not auto_ssh and ssh_port is not None:
                    taken.add(ssh_port)
                if not auto_gdb and gdb_port is not None:
                    taken.add(gdb_port)
                _reserve_forward_ports(forwards, taken)
                if auto_ssh:
                    ssh_port = _allocate_port(config.ssh_port_start, taken)
                if auto_gdb:
                    gdb_port = _allocate_port(config.gdb_port_start, taken)
                if auto_fwd:
                    resolved_forwards = _allocate_forward_ports(
                        forwards, start=config.ssh_port_start, taken=taken,
                    )

            vm_id = fixed_id or f"vm-{ssh_port}"
            if not fixed_id:
                reserve(vm_id)
            qmp_path = qmp_socket_path(vm_id)
            serial_path = serial_log or serial_log_path(vm_id)
            qemu_log = qemu_log_path(vm_id)

            cmd = (build or build_qemu_command)(
                config=config,
                kernel=str(kernel_path),
                rootfs=str(rootfs_path) if rootfs_path else None,
                ssh_port=ssh_port,
                gdb_port=gdb_port,
                qmp_socket=str(qmp_path),
                serial_log=str(serial_path),
                cmdline=cmdline,
                initrd=str(initrd_path) if initrd_path else None,
                drives=drives,
                no_net=no_net,
                nic_model=nic_model,
                net_backend=net_backend,
                qemu_binary=resolved_qemu,
                extra_args=extra_args,
                forwards=resolved_forwards,
            )

            attempt = _LaunchAttempt(
                directory=reservations[vm_id],
                vm_id=vm_id,
                qmp_socket=qmp_path,
                serial_log=serial_path,
                qemu_log=qemu_log,
            )
            attempt.stage()
            launch.callback(attempt.rollback)
            with qemu_log.open("w") as log_fd:
                proc = attempt.proc = subprocess.Popen(
                    cmd,
                    stdout=log_fd,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    start_new_session=True,
                )
            # Record the kernel start-time of the child immediately so liveness
            # checks can detect PID recycling across host reboots. None on
            # platforms without /proc (pid-only fallback applies there).
            pid_start = proc_pid_start(proc.pid)

            # Wait for the QMP socket to appear (or QEMU to exit immediately).
            deadline = time.monotonic() + 10
            exited = False
            while time.monotonic() < deadline:
                if qmp_path.exists():
                    break
                if proc.poll() is not None:
                    exited = True
                    break
                time.sleep(0.2)
            else:
                primary = QMUError("Timed out waiting for QMP socket to appear")
                try:
                    log_text = attempt.rollback(capture_output=True)
                except QMUError as cleanup_exc:
                    raise cleanup_exc from primary
                if log_text:
                    primary = QMUError(
                        f"{primary}\nCommand: {' '.join(cmd)}\nQEMU output:\n{log_text}"
                    )
                primary.vm_id = vm_id
                primary.hint = _ROLLED_BACK_HINT.format(vm=vm_id)
                raise primary

            qmp_error: Exception | None = None
            if not exited:
                # QMP socket appeared — verify connectivity. A transient reset or
                # refusal on this first connect is retried while QEMU lives; a
                # QEMU that dies meanwhile is reported from its own log.
                exited, qmp_error, qmp_note, qmp_pending = _validate_qmp_with_retry(
                    qmp_path, proc
                )
                if qmp_note is not None and notes is not None:
                    notes.append(qmp_note)
            # QEMU has bound its ports (QMP answered) or is gone: either way a
            # sibling's probe now sees the truth, so stop serialising it. A
            # pending handshake proves neither, so its lock is held until the
            # VM's record claims the ports (released after save below).
            if not qmp_pending:
                port_lock.release()
            if port_lock.waited >= PORT_LOCK_WAIT_NOTE_SECONDS and notes is not None:
                notes.append(
                    f"Waited {port_lock.waited:.1f}s for the port-allocation lock "
                    f"({port_lock.path}) held by a concurrent launch"
                )
                port_lock.waited = 0.0

            if exited:
                # Reap before reading diagnostics so the log is fully flushed.
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
                try:
                    log_text = qemu_log.read_text(errors="replace")
                except OSError:
                    log_text = ""
                bind_failed = any(m in log_text for m in bind_markers)
                auto_ports = auto_ssh or auto_gdb or auto_fwd
                if bind_failed and auto_ports and attempt_idx < 2:
                    attempt.rollback()
                    continue  # lost a port race — retry with freshly allocated ports
                lock_note = ""
                if bind_failed and auto_ports:
                    # Three allocations under the lock all lost: concurrent qmu
                    # launches are excluded, so something outside qmu owns the port.
                    lock_note = (
                        f"\nPort bind failed on all 3 attempts while holding "
                        f"{port_lock.path}; concurrent qmu launches are serialised by "
                        "that lock, so a foreign listener (not qmu) holds the port. "
                        "Check `ss -ltnp` or pass --ssh-port/--gdb-port/--forward "
                        "HPORT:GPORT."
                    )
                raise QMUError(
                    f"QEMU exited immediately (code {proc.returncode})."
                    f"{lock_note}\n"
                    f"Command: {' '.join(cmd)}\n"
                    f"Output:\n{log_text[-2000:]}",
                    vm_id=vm_id,
                    hint=(
                        "QEMU's own reason is in the Output lines of the error; fix "
                        "the flag, path or port it names and relaunch"
                    ),
                )

            if qmp_error is not None:
                primary = QMUError(f"QMP connection failed after launch: {qmp_error}")
                primary.__cause__ = qmp_error
                try:
                    log_text = attempt.rollback(capture_output=True)
                except QMUError as cleanup_exc:
                    raise cleanup_exc from primary
                if log_text:
                    primary = QMUError(
                        f"{primary}\nCommand: {' '.join(cmd)}\nQEMU output:\n{log_text}"
                    )
                primary.vm_id = vm_id
                primary.hint = _ROLLED_BACK_HINT.format(vm=vm_id)
                raise primary from qmp_error

            if qmp_pending and notes is not None:
                note = (
                    "QMP did not complete its handshake within "
                    f"{QMP_STARTUP_SECONDS:g}s of launch, but QEMU (pid {proc.pid}) "
                    "was alive at that point. A fresh VM has no other QMP client, "
                    "so QEMU was still initialising (host load or a slow TCG start)"
                )
                if report_retention:
                    note += (
                        f"; VM '{vm_id}' is retained — `qmu status {vm_selector(vm_id)}` "
                        f"re-checks QMP, `qmu log {vm_selector(vm_id)}` shows the console"
                    )
                notes.append(note)

            # Build and save instance under the attempt transaction.
            inst = VMInstance(
                vm_id=vm_id,
                pid=proc.pid,
                qmp_socket=str(qmp_path),
                ssh_port=ssh_port,
                ssh_key=str(key_path) if key_path else None,
                ssh_user=config.ssh_user,
                gdb_port=gdb_port,
                serial_log=str(serial_path),
                kernel=str(kernel_path),
                arch=config.arch,
                rootfs=str(rootfs_path) if rootfs_path else None,
                memory=config.memory,
                cpus=config.cpus,
                cmdline=cmdline,
                profile=profile,
                cmdline_override=cmdline_override,
                profile_cmdline=config.profiles[profile] if not cmdline_override else None,
                started_at=datetime.now(timezone.utc).isoformat(),
                harness=harness,
                nic_model=resolved_nic,
                pid_start=pid_start,
                # Record the effective acceleration so `qmu gdb` can surface the
                # hardware-watchpoint caveats that apply under KVM (#39) without
                # re-deriving host state that may have changed since launch. This
                # is the same predicate build_qemu_command used to decide
                # -enable-kvm.
                kvm=config.use_kvm(),
                forwards=resolved_forwards,
                recording=recording,
                replay_of=replay_of,
            )
            attempt.commit(inst)
            return inst

    # Unreachable: the loop always returns or raises. Keep mypy happy.
    raise QMUError("VM launch failed after retries")
