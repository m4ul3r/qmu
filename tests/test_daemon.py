"""The qmu daemon (#70): supervision, proxying, waiting, lifecycle.

These are the ONLY tests that run with the daemon layer on. The autouse
`isolate_qmu_env` fixture sets `QMU_DAEMON=off` for the rest of the suite;
here `daemon_env` flips it to `require` and runs a `Daemon` in-process on the
test's isolated cache dir, against a fake QMP server standing in for QEMU.
Nothing here spawns a detached process except the two tests that exercise
autostart, which stop what they start.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from qmu import cli, daemon_client
from qmu.commands import lifecycle
from qmu.daemon import Daemon
from qmu.instance import VMInstance, load_instance, save_instance
from qmu.paths import cache_home, instances_dir


# ---------------------------------------------------------------------------
# fakes
# ---------------------------------------------------------------------------


class FakeQMPServer:
    """A QEMU-shaped QMP endpoint: greeting, `qmp_capabilities`, canned
    replies keyed by command, and events the test injects at will. Serves
    one client at a time, exactly like QEMU."""

    def __init__(self, path: Path):
        self.path = path
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(path))
        self.sock.listen(1)
        self.replies: dict[str, object] = {
            "query-status": {"status": "running", "running": True, "singlestep": False},
        }
        self.requests: list[dict] = []
        self.conn: socket.socket | None = None
        self.connected = threading.Event()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.conn = conn
            self.connected.set()
            try:
                self._session(conn)
            except OSError:
                pass
            finally:
                self.connected.clear()
                try:
                    conn.close()
                except OSError:
                    pass

    def _session(self, conn: socket.socket) -> None:
        self._send(conn, {"QMP": {"version": {"qemu": {"major": 9}}, "capabilities": []}})
        buf = b""
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                return
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if not line.strip():
                    continue
                req = json.loads(line)
                self.requests.append(req)
                cmd = req.get("execute")
                if cmd == "quit":
                    self._send(conn, {"return": {}, "id": req.get("id")})
                    return
                reply = self.replies.get(cmd, {})
                if callable(reply):
                    # A command QEMU runs for a while (savevm): the callable
                    # may emit events and block before its return value.
                    reply = reply(req)
                if isinstance(reply, Exception):
                    self._send(conn, {"error": {"class": "GenericError", "desc": str(reply)}, "id": req.get("id")})
                else:
                    self._send(conn, {"return": reply, "id": req.get("id")})

    def _send(self, conn: socket.socket, msg: dict) -> None:
        with self._lock:
            conn.sendall(json.dumps(msg).encode() + b"\n")

    def emit(self, event: str, data: dict | None = None) -> None:
        assert self.conn is not None, "no client connected"
        self._send(self.conn, {
            "event": event,
            "timestamp": {"seconds": int(time.time()), "microseconds": 0},
            "data": data or {},
        })

    def drop_client(self) -> None:
        if self.conn is not None:
            try:
                self.conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self) -> None:
        self.drop_client()
        try:
            self.sock.close()
        except OSError:
            pass


def _write_instance(vm_id: str, qmp_socket: Path, serial_log: Path, **extra) -> VMInstance:
    inst = VMInstance(
        vm_id=vm_id,
        pid=os.getpid(),
        qmp_socket=str(qmp_socket),
        ssh_port=None,
        ssh_key=None,
        gdb_port=None,
        serial_log=str(serial_log),
        kernel="/k",
        rootfs=None,
        memory="1G",
        cpus=1,
        cmdline="console=ttyS0",
        profile="exploit-dev",
        started_at="now",
        harness=True,
        pid_start=None,
        **extra,
    )
    save_instance(inst)
    return inst


BANNER = "[    0.000000] Linux version 6.8.0 (gcc) #1 SMP\n"


@pytest.fixture
def daemon_env(monkeypatch):
    """An in-process Daemon on the isolated cache dir, with the layer on."""
    monkeypatch.setenv("QMU_DAEMON", "require")
    daemon_client.reset()
    cache = cache_home()
    cache.mkdir(parents=True, exist_ok=True)
    instances_dir().mkdir(parents=True, exist_ok=True)
    daemon = Daemon(cache, idle_exit=0)
    thread = threading.Thread(target=daemon.serve, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5
    while not daemon.socket_path.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert daemon.socket_path.exists()
    yield daemon
    daemon.stop.set()
    thread.join(timeout=5)


@pytest.fixture
def vm(tmp_path):
    """A fake running VM: record + fake QMP server + serial log with one boot."""
    instances_dir().mkdir(parents=True, exist_ok=True)
    log = instances_dir() / "fake-vm.serial.log"
    log.write_text(BANNER + "booting\n")
    server = FakeQMPServer(tmp_path / "vm.qmp.sock")
    inst = _write_instance("fake-vm", server.path, log)
    yield {"inst": inst, "server": server, "log": log}
    server.close()


def _wait_until(predicate, timeout=5.0, what="condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    pytest.fail(f"timed out waiting for {what}")


# ---------------------------------------------------------------------------
# supervision
# ---------------------------------------------------------------------------


def test_watch_connects_once_and_reports_cached_state(daemon_env, vm):
    conn = daemon_client.connect()
    assert conn is not None
    with conn:
        state = conn.request("watch", vm_id="fake-vm", budget=5.0)
        assert state["watched"] is True
        assert state["running"] is True
        assert state["qemu_status"] == "running"
        assert state["boot_offset"] == 0
        assert state["epoch_source"] == "banner"
        again = conn.request("vm_state", vm_id="fake-vm")
    assert again["watched"] is True
    # One QMP connection, negotiated once: capabilities + the initial status.
    commands = [r.get("execute") for r in vm["server"].requests]
    assert commands == ["qmp_capabilities", "query-status"]


def test_reset_advances_the_record_epoch_and_flips_source_to_observed(daemon_env, vm):
    log: Path = vm["log"]
    daemon_client.watch("fake-vm")
    with log.open("a") as f:
        f.write("[   12.000000] Kernel panic - not syncing: boom\n")
    before = log.stat().st_size
    vm["server"].emit("RESET", {"guest": True, "reason": "guest-reset"})
    _wait_until(
        lambda: load_instance("fake-vm").guest_epoch_serial_offset == before,
        what="record epoch to advance",
    )
    record = load_instance("fake-vm")
    assert record.guest_epoch_serial_offset == before
    assert record.guest_epoch_source == "observed"
    # The new boot's banner lands exactly at the epoch: still the observed
    # boot, and the scope starts there.
    with log.open("a") as f:
        f.write(BANNER + "second boot\n")
    _wait_until(
        lambda: daemon_client.vm_state("fake-vm")["log_size"] > before,
        what="banner to be scanned",
    )
    state = daemon_client.vm_state("fake-vm")
    assert state["boot_offset"] == before
    state = daemon_client.vm_state("fake-vm")
    assert state["epoch_source"] == "observed"
    assert state["panicked"] is False
    # `status` reports the same, with the pre-reboot panic out of scope.
    obs = lifecycle._observe_guest(vm["inst"])
    assert obs.epoch_source == "observed"
    assert obs.guest != lifecycle.GUEST_PANICKED
    assert obs.qmp_state == lifecycle.QMP_DAEMON


def test_record_write_on_reset_does_not_clobber_other_fields(daemon_env, vm):
    daemon_client.watch("fake-vm")
    # Another command records a bridge pid after the watch began.
    inst = load_instance("fake-vm")
    inst.gdb_bridge_pid = 424242
    save_instance(inst)
    vm["server"].emit("RESET", {"guest": True})
    _wait_until(lambda: load_instance("fake-vm").guest_epoch_source == "observed", what="epoch")
    assert load_instance("fake-vm").gdb_bridge_pid == 424242


def test_only_a_guest_requested_reset_stamps_the_sessions_it_cut(daemon_env, vm):
    """#221: the daemon is the one guest-unwritable witness of a guest
    reboot (QEMU's RESET `guest: true`); it stamps the record before it
    drops the ControlMaster, so a guest command cut by the reboot is not
    reported as exiting 255. A host reset was stamped by the qmu command
    that issued it, so the daemon leaves it alone."""
    inst = load_instance("fake-vm")
    inst.ssh_port = 10099  # an SSH endpoint; no key, so no real teardown runs
    save_instance(inst)
    daemon_client.watch("fake-vm")
    log: Path = vm["log"]

    vm["server"].emit("RESET", {"guest": False, "reason": "host-qmp-system-reset"})
    _wait_until(lambda: load_instance("fake-vm").guest_epoch_source == "observed", what="epoch")
    assert load_instance("fake-vm").ssh_severed_at is None

    with log.open("a") as f:
        f.write("sysrq: Resetting\n")
    before = time.time()
    vm["server"].emit("RESET", {"guest": True, "reason": "guest-reset"})
    _wait_until(
        lambda: load_instance("fake-vm").ssh_severed_by == "guest reboot", what="stamp"
    )
    assert load_instance("fake-vm").ssh_severed_at >= before


def test_delayed_guest_reset_cannot_stamp_a_replacement(daemon_env, vm, monkeypatch):
    from qmu.daemon import VMWatch
    from qmu.ssh import SSHClient

    first = replace(vm["inst"], harness=False, ssh_port=10099, ssh_key="key")
    old_watch = VMWatch(vm_id=first.vm_id, inst=first)
    second = replace(first, started_at="later")
    save_instance(second)
    monkeypatch.setattr(SSHClient, "close_control_master", lambda self: pytest.fail("cut successor SSH"))
    daemon_env._persist_reset(old_watch, 42, guest_reset=True)
    assert load_instance(first.vm_id) == second
    assert old_watch.inst == first

    # A notification sent after a successful record write can itself arrive late.
    daemon_client.watch(first.vm_id)
    daemon_client.adopt_epoch(first, 10)
    assert daemon_env.vm_state(first.vm_id)["epoch_offset"] == 0
    daemon_client.adopt_epoch(second, 10)
    assert daemon_env.vm_state(first.vm_id)["epoch_offset"] == 10


def test_stop_and_resume_events_update_running(daemon_env, vm):
    daemon_client.watch("fake-vm")
    vm["server"].replies["query-status"] = {"status": "debug", "running": False}
    vm["server"].emit("STOP")
    _wait_until(lambda: daemon_client.vm_state("fake-vm")["qemu_status"] == "debug", what="refresh")
    assert daemon_client.vm_state("fake-vm")["running"] is False
    vm["server"].replies["query-status"] = {"status": "running", "running": True}
    vm["server"].emit("RESUME")
    _wait_until(lambda: daemon_client.vm_state("fake-vm")["running"] is True, what="resume")


def test_qmp_eof_marks_exited_once_the_process_is_gone(daemon_env, vm, monkeypatch):
    import qmu.daemon as daemon_mod

    daemon_client.watch("fake-vm")
    alive = {"v": True}
    monkeypatch.setattr(daemon_mod, "instance_alive", lambda inst: alive["v"])
    reaped: list[str] = []
    monkeypatch.setattr(daemon_mod.debug_mod, "reap_bridge_on_exit", lambda inst: reaped.append(inst.vm_id))
    alive["v"] = False
    vm["server"].drop_client()
    _wait_until(lambda: daemon_env.vm_state("fake-vm").get("exited") is True, what="exit")
    state = daemon_env.vm_state("fake-vm")
    assert state["exit_reason"] == "process_exited"
    _wait_until(lambda: reaped == ["fake-vm"], what="bridge reap")
    # The CLI treats an exited watch as "take the standalone path".
    assert lifecycle._daemon_state(vm["inst"]) is None


# ---------------------------------------------------------------------------
# proxying
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("second_vm", [False, True])
def test_first_qmp_joins_cold_adoption(request, vm, tmp_path, monkeypatch, second_vm):
    """Pause startup after taking the slot but before publishing the watch."""
    server = vm["server"]
    entered, release = threading.Event(), threading.Event()
    running = server.replies["query-status"]

    def initial_status(req):
        entered.set()
        if not release.wait(5):
            return RuntimeError("startup was never released")
        return running

    server.replies["query-status"] = initial_status
    other = None
    try:
        if second_vm:
            other = FakeQMPServer(tmp_path / "other.sock")
            log = tmp_path / "other.log"
            log.write_text(BANNER)
            other_inst = _write_instance("second", other.path, log)
        # Both records must exist before the supervisor begins its sweep.
        daemon = request.getfixturevalue("daemon_env")
        assert entered.wait(3)
        if other is not None:
            # This guest must not queue behind the first guest's handshake.
            with lifecycle._qmp_ctx(other_inst) as qmp:
                assert qmp.execute("query-status") == running

        # Let startup finish exactly when the first client joins adoption.
        lock_for = daemon._adopt_lock

        def join(vm_id):
            if vm_id == "fake-vm":
                release.set()
            return lock_for(vm_id)

        monkeypatch.setattr(daemon, "_adopt_lock", join)
        with lifecycle._qmp_ctx(vm["inst"]) as qmp:
            assert qmp.execute("stop") == {}
        assert [r["execute"] for r in server.requests].count("stop") == 1
        assert [r["execute"] for r in server.requests].count("qmp_capabilities") == 1
    finally:
        release.set()
        if other is not None:
            other.close()


def test_cold_adoption_does_not_mask_an_external_qmp_owner(request, vm, monkeypatch):
    from qmu import daemon as daemon_mod
    from qmu.qmp import QMPBusyError, QMPClient

    monkeypatch.setattr(daemon_mod, "ADOPT_GREETING_TIMEOUT", 0.1)
    with QMPClient(vm["server"].path) as owner:
        request.getfixturevalue("daemon_env")
        client = lifecycle._qmp_ctx(vm["inst"])
        client.greeting_timeout = 0.1
        with pytest.raises(QMPBusyError):
            client.connect()
        assert owner.execute("query-status")["running"]


def test_eight_concurrent_qmp_ops_never_see_busy_and_all_correlate(daemon_env, vm):
    daemon_client.watch("fake-vm")
    vm["server"].replies["query-name"] = {"name": "fake"}
    results: list[object] = []
    errors: list[BaseException] = []

    def worker(n: int) -> None:
        try:
            qmp = lifecycle._qmp_ctx(vm["inst"])
            with qmp:
                assert qmp.via_daemon
                for _ in range(5):
                    out = qmp.execute("query-name")
                    results.append(out)
                    status = qmp.execute("query-status")
                    results.append(status)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert not errors, errors
    assert len(results) == 80
    assert all(r in ({"name": "fake"}, vm["server"].replies["query-status"]) for r in results)
    names = [r for r in results if r == {"name": "fake"}]
    assert len(names) == 40
    # Every request carried a distinct id on the one QMP connection.
    ids = [r["id"] for r in vm["server"].requests if "id" in r]
    assert len(ids) == len(set(ids))


def test_qmp_error_replies_surface_as_the_classes_handlers_catch(daemon_env, vm):
    from qmu.qmp import QMPCommandError

    daemon_client.watch("fake-vm")
    vm["server"].replies["bogus"] = RuntimeError("The command bogus has not been found")
    with lifecycle._qmp_ctx(vm["inst"]) as qmp:
        with pytest.raises(QMPCommandError, match="has not been found") as excinfo:
            qmp.execute("bogus")
    assert excinfo.value.qmp_class == "GenericError"


def test_status_through_the_daemon_reports_observed_scope(daemon_env, vm, monkeypatch, capsys):
    monkeypatch.setattr(lifecycle, "choose_instance", lambda vm_id=None: vm["inst"])
    monkeypatch.setattr(lifecycle, "list_instances", lambda: [vm["inst"]])
    rc = cli.main(["--format", "json", "status", "--vm", "fake-vm"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["qmp"] == "daemon"
    assert payload["guest_epoch_source"] == "banner"
    assert payload["guest_epoch_serial_offset"] == 0
    assert payload["qemu_status"] == "running"


def test_status_with_the_layer_off_has_no_daemon_keys(daemon_env, vm, monkeypatch, capsys):
    monkeypatch.setenv("QMU_DAEMON", "off")
    monkeypatch.setattr(lifecycle, "choose_instance", lambda vm_id=None: vm["inst"])
    rc = cli.main(["--format", "json", "status", "--vm", "fake-vm"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["qmp"] == "connected"
    assert "guest_epoch_source" not in payload
    assert "boot_offset" not in payload


def test_status_during_a_proxied_savevm_is_busy_not_the_debugger_halt(
    daemon_env, vm, monkeypatch, capsys
):
    """#137: `savevm` stops the vCPUs (QMP STOP) and holds QEMU's main loop for
    the whole save. The daemon used to synthesise `paused` from the STOP, so a
    concurrent `status`/`list` showed the debugger-halt signature and its
    `qmu cont` recovery; the standalone path says `qmp: "busy"`."""
    daemon_client.watch("fake-vm")
    started, release = threading.Event(), threading.Event()

    def savevm(req):
        vm["server"].emit("STOP")
        started.set()
        release.wait(10)
        vm["server"].emit("RESUME")
        return ""

    vm["server"].replies["human-monitor-command"] = savevm

    def save() -> None:
        with lifecycle._qmp_ctx(vm["inst"]) as qmp:
            qmp.execute_hmp("savevm s1", timeout=15)

    saver = threading.Thread(target=save)
    saver.start()
    try:
        assert started.wait(5)
        _wait_until(
            lambda: daemon_client.vm_state("fake-vm")["qmp_busy"] is True,
            what="STOP under the proxied savevm",
        )
        monkeypatch.setattr(lifecycle, "choose_instance", lambda vm_id=None: vm["inst"])
        monkeypatch.setattr(lifecycle, "list_instances", lambda: [vm["inst"]])
        assert cli.main(["--format", "json", "status", "--vm", "fake-vm"]) == 0
        status = json.loads(capsys.readouterr().out)
        assert cli.main(["--format", "json", "list"]) == 0
        row = json.loads(capsys.readouterr().out)["vms"][0]
        for payload in (status, row):
            assert payload["qmp"] == "busy"
            assert payload["guest"] != lifecycle.GUEST_PAUSED
        assert status["qemu_status"] == "unknown"
    finally:
        release.set()
        saver.join(timeout=10)
    _wait_until(
        lambda: daemon_client.vm_state("fake-vm")["qemu_status"] == "running",
        what="the run state once the save returned",
    )
    assert daemon_client.vm_state("fake-vm")["qmp_busy"] is False


@pytest.mark.parametrize("argv", [["qmp", "stop"], ["monitor", "stop"]])
def test_status_right_after_a_proxied_stop_is_paused_not_busy(
    argv, daemon_env, vm, monkeypatch, capsys
):
    """#170: the STOP a proxied `stop` causes arrives while the command is in
    flight, which is #137's savevm signature. Unlike a save, the halt is the
    command's whole effect and QEMU answers again at once: a `status` the
    moment `stop` returned (an MCP client's next call) said `qmp: busy`,
    `guest: unknown` and SSH-probed the halted guest."""
    from qmu.commands import qmp_cmds

    daemon_client.watch("fake-vm")
    for module in (lifecycle, qmp_cmds):
        monkeypatch.setattr(module, "choose_instance", lambda vm_id=None: vm["inst"])
    server = vm["server"]

    def halt(req):
        server.replies["query-status"] = {"status": "paused", "running": False, "singlestep": False}
        server.emit("STOP")
        return "" if req["execute"] == "human-monitor-command" else {}

    server.replies["stop"] = halt
    server.replies["human-monitor-command"] = halt

    assert cli.main(["--format", "json", *argv, "--vm", "fake-vm"]) == 0
    capsys.readouterr()
    state = daemon_client.vm_state("fake-vm")
    assert state["qmp_busy"] is False and state["running"] is False, state
    assert state["qemu_status"] == "paused"
    assert cli.main(["--format", "json", "status", "--vm", "fake-vm"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert (status["qmp"], status["qemu_status"], status["guest"]) == (
        "daemon", "paused", lifecycle.GUEST_PAUSED,
    )


def test_snapshot_load_moves_the_daemon_scope_with_the_record(
    daemon_env, vm, monkeypatch, capsys
):
    """#135: `loadvm` emits no QMP RESET. `snapshot load` records the new
    generation, and daemon-backed `status` must scope to it exactly as
    `qmu crash` (which reads the record) does — not go on attributing the
    rewound-away Oops."""
    from qmu.commands import guest, qmp_cmds

    log: Path = vm["log"]
    with log.open("a") as f:
        f.write(
            "[   36.048967] Unable to handle kernel NULL pointer dereference at virtual address 0\n"
            "[   36.054270] Internal error: Oops: 0000000096000044 [#1] PREEMPT SMP\n"
            "[   36.069966] ---[ end trace 0000000000000000 ]---\n"
        )
    daemon_client.watch("fake-vm")
    current = lambda vm_id=None: load_instance("fake-vm")  # noqa: E731
    for module in (lifecycle, qmp_cmds):
        monkeypatch.setattr(module, "choose_instance", current)
    monkeypatch.setattr(guest, "find_instance", current)
    listing = (
        "List of snapshots present on all disks:\n"
        "ID        TAG               VM SIZE                DATE       VM CLOCK     ICOUNT\n"
        "--        s1                486 MiB 2026-05-28 23:11:52 0000:01:01.992\n"
    )
    vm["server"].replies["human-monitor-command"] = lambda req: (
        listing if req["arguments"]["command-line"] == "info snapshots" else ""
    )

    assert cli.main(["--format", "json", "status", "--vm", "fake-vm"]) == 0
    assert json.loads(capsys.readouterr().out)["crash_detected"] is True

    assert cli.main(["--format", "json", "snapshot", "load", "s1", "--vm", "fake-vm"]) == 0
    capsys.readouterr()
    loaded_at = log.stat().st_size

    assert cli.main(["--format", "json", "status", "--vm", "fake-vm"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["crash_detected"] is False
    assert status["guest_epoch_serial_offset"] == loaded_at
    assert status["guest_epoch_source"] == "observed"
    assert cli.main(["--format", "json", "crash", "--vm", "fake-vm"]) == 1
    assert json.loads(capsys.readouterr().out)["crash_detected"] is False


# ---------------------------------------------------------------------------
# ownership (#118, #119): a subscribed wait is never stranded
# ---------------------------------------------------------------------------


def _liveness(monkeypatch, vm):
    """One switch for the fake VM's recorded-PID identity, on every seam."""
    import qmu.daemon as daemon_mod

    alive = {"v": True}
    monkeypatch.setattr(daemon_mod, "instance_alive", lambda inst: alive["v"])
    monkeypatch.setattr(lifecycle, "instance_alive", lambda inst: alive["v"])
    monkeypatch.setattr(lifecycle, "choose_instance", lambda vm_id=None: vm["inst"])
    monkeypatch.setattr(lifecycle, "_CRASH_SETTLE_MAX", 0.2)
    monkeypatch.setattr(daemon_mod.debug_mod, "reap_bridge_on_exit", lambda vm_id: None)
    return alive


def _killable(monkeypatch, vm, alive):
    """Let the REAL `_kill_vm` run against the fake VM (whose pid is this
    process): `quit` rides the real `_qmp_ctx`, and process death is what
    QEMU's would look like — the QMP socket closes and the identity is gone."""
    from qmu import _cliutil

    def die():
        alive["v"] = False
        vm["server"].drop_client()

    def pid_exits(pid, timeout):
        die()
        return True

    def pid_alive(pid):
        die()  # the SIGKILL `--force` would send; no signal reaches the test
        return False

    monkeypatch.setattr(_cliutil, "_wait_pid_exit", pid_exits)
    monkeypatch.setattr(_cliutil, "instance_alive", pid_alive)


class _Waiter(threading.Thread):
    """One in-process `qmu wait` on its own thread (`cli.invoke`, unrendered)."""

    def __init__(self, argv: list[str]):
        super().__init__(daemon=True)
        self.argv = argv
        self.result = None
        self.error: BaseException | None = None
        self.started_at = time.monotonic()
        self.start()

    def run(self) -> None:
        try:
            self.result = cli.invoke(self.argv)
        except BaseException as exc:  # noqa: BLE001 — reported by the test
            self.error = exc

    def finish(self, bound: float = 5.0):
        self.join(bound)
        assert not self.is_alive(), f"wait {self.argv} still running after {bound}s"
        if self.error is not None:
            raise self.error
        self.elapsed = time.monotonic() - self.started_at
        return self.result


def _two_waits(timeout: str | None = "10") -> tuple[_Waiter, _Waiter]:
    budget = [] if timeout is None else ["--timeout", timeout]
    bare = _Waiter(["--format", "json", "wait", "--vm", "fake-vm", "--no-clean", *budget])
    pattern = _Waiter([
        "--format", "json", "wait", "--vm", "fake-vm", "--pattern", "^NEVER_UNIQUE$", *budget,
    ])
    return bare, pattern


@pytest.mark.parametrize("flags", [["--no-clean"], [], ["--force"]], ids=["no-clean", "clean", "force"])
def test_kill_ends_in_flight_bare_and_pattern_waits_promptly(flags, daemon_env, vm, monkeypatch, capsys):
    """#118 (receipts 18/19): both waiters burned their full timeout after
    the kill — `kill` had released the watch first, so nobody owned their
    liveness. Now `quit` rides the daemon's connection and the watch sees
    the exit: bare wait 0/process_exited, pattern wait 1/process_exited."""
    daemon_client.watch("fake-vm")
    alive = _liveness(monkeypatch, vm)
    _killable(monkeypatch, vm, alive)
    bare, pattern = _two_waits()
    time.sleep(0.4)

    rc = cli.main(["--format", "json", "kill", "--vm", "fake-vm", *flags])
    assert rc == 0, capsys.readouterr()

    bare_res, pattern_res = bare.finish(), pattern.finish()
    assert bare_res.exit_code == 0 and bare_res.data["reason"] == "process_exited", bare_res.data
    assert bare_res.data["stopped"] is True and bare_res.data["qmp"] == "daemon"
    assert bare_res.data["console_tail"][-1] == "booting"
    assert pattern_res.exit_code == 1 and pattern_res.data["reason"] == "process_exited", pattern_res.data
    assert pattern_res.data["matched"] is False
    assert "kill --no-clean" in pattern_res.data["hint"]
    assert vm["log"].exists() == ("--no-clean" in flags)
    assert bare.elapsed < 3.0 and pattern.elapsed < 3.0, (bare.elapsed, pattern.elapsed)
    # The watch outlived the kill and saw the exit by PID identity.
    state = daemon_env.vm_state("fake-vm")
    assert state["exited"] is True and state["exit_reason"] == "process_exited"
    sent = [r.get("execute") for r in vm["server"].requests]
    assert ("quit" in sent) is ("--force" not in flags), sent


def test_wait_without_a_timeout_still_ends_on_kill(daemon_env, vm, monkeypatch, capsys):
    """[INFERENCE in #118]: an unlimited waiter could stay forever. Bounded here."""
    daemon_client.watch("fake-vm")
    alive = _liveness(monkeypatch, vm)
    _killable(monkeypatch, vm, alive)
    bare, pattern = _two_waits(timeout=None)
    time.sleep(0.4)
    assert cli.main(["--format", "json", "kill", "--vm", "fake-vm", "--no-clean"]) == 0
    assert bare.finish().data["reason"] == "process_exited"
    assert pattern.finish().exit_code == 1


def test_unwatch_releases_subscribers_to_standalone_liveness(daemon_env, vm, monkeypatch):
    """An explicit `unwatch` under live waits ends their subscriptions with a
    `released` transition; each finishes standalone on PID liveness, says so
    in `warnings[]`, and the daemon does not get the VM handed straight back."""
    daemon_client.watch("fake-vm")
    alive = _liveness(monkeypatch, vm)
    bare, pattern = _two_waits()
    time.sleep(0.4)

    assert daemon_client.unwatch("fake-vm") is True
    assert daemon_env.vm_state("fake-vm") == {"watched": False, "vm_id": "fake-vm"}
    time.sleep(0.6)  # both waiters are now polling standalone against a live VM
    assert bare.is_alive() and pattern.is_alive()
    alive["v"] = False
    vm["server"].drop_client()

    bare_res, pattern_res = bare.finish(), pattern.finish()
    assert bare_res.exit_code == 0 and bare_res.data["reason"] == "process_exited"
    assert bare_res.data["qmp"] != "daemon"  # the standalone loop observed it
    assert pattern_res.exit_code == 1 and pattern_res.data["reason"] == "process_exited"
    for res in (bare_res, pattern_res):
        assert any("released VM 'fake-vm' mid-wait" in w for w in res.warnings), res.warnings
    assert daemon_env.vm_state("fake-vm") == {"watched": False, "vm_id": "fake-vm"}


def test_unwatch_answers_only_once_the_qmp_slot_is_free(daemon_env, vm):
    """#119 (receipts 22/23): `released: true` came back while the daemon's
    reader was still parked in `recv`, so the next standalone client got no
    greeting for 2 s and reported busy. The reader is shut down and joined
    before the answer."""
    from qmu.qmp import QMPClient

    daemon_client.watch("fake-vm")
    assert daemon_client.unwatch("fake-vm") is True
    direct = QMPClient(str(vm["server"].path))
    direct.greeting_timeout = 0.5
    started = time.monotonic()
    greeting = direct.connect()
    assert "QMP" in greeting
    assert time.monotonic() - started < 0.5
    assert direct.execute("query-status")["status"] == "running"
    direct.close()


def test_daemon_shutdown_releases_in_flight_waits(daemon_env, vm, monkeypatch):
    """A stopping daemon (build-id respawn, `daemon stop`) owns nothing any
    more: every in-flight wait is answered `released` before its connection
    is cut and finishes standalone — not exit 4."""
    daemon_client.watch("fake-vm")
    alive = _liveness(monkeypatch, vm)
    monkeypatch.setenv("QMU_DAEMON", "auto")
    monkeypatch.setattr(daemon_client, "autostart_allowed", lambda: False)
    bare, pattern = _two_waits()
    time.sleep(0.4)

    daemon_env.stop.set()
    _wait_until(lambda: not daemon_env.socket_path.exists(), what="daemon stop")
    time.sleep(0.3)
    alive["v"] = False
    vm["server"].drop_client()

    bare_res, pattern_res = bare.finish(), pattern.finish()
    assert bare_res.exit_code == 0 and bare_res.data["reason"] == "process_exited", bare_res.data
    assert pattern_res.exit_code == 1 and pattern_res.data["reason"] == "process_exited"
    for res in (bare_res, pattern_res):
        assert any("released VM 'fake-vm' mid-wait" in w for w in res.warnings), res.warnings


def test_wait_reset_warning_rides_the_result_once(daemon_env, vm, monkeypatch, capsys):
    """#121 (receipt 165): the RESET-under-debugger warning went straight to
    stderr from the event callback and the envelope had no `warnings[]`.
    It is collected once and rendered by `render`: stderr exactly once,
    `warnings[]` carries it."""
    daemon_client.watch("fake-vm")
    monkeypatch.setattr(lifecycle, "choose_instance", lambda vm_id=None: vm["inst"])
    monkeypatch.setattr(lifecycle, "debug_session_present", lambda inst: True)
    monkeypatch.setattr(lifecycle, "save_guest_epoch_serial_offset", lambda inst, off, **kw: inst)

    def reset_twice() -> None:
        # Emit only once the daemon is serving the `wait`: a fixed 0.2 s
        # timer fired before the subscription on a loaded host, and the
        # missed events left the envelope without `warnings[]`.
        deadline = time.monotonic() + 10
        while daemon_env._waits_in_flight == 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.1)
        vm["server"].emit("RESET", {"guest": True, "reason": "guest-reset"})
        time.sleep(0.2)
        vm["server"].emit("RESET", {"guest": True, "reason": "guest-reset"})

    threading.Thread(target=reset_twice, daemon=True).start()
    rc = cli.main(["--format", "json", "wait", "--vm", "fake-vm", "--timeout", "2"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 124 and payload["last_event"] == "RESET"
    assert len(payload["warnings"]) == 1
    assert "was just reset" in payload["warnings"][0]
    assert captured.err.count("was just reset") == 1


# ---------------------------------------------------------------------------
# wait
# ---------------------------------------------------------------------------


def test_pattern_wait_returns_on_append_without_client_polling(daemon_env, vm):
    state = daemon_client.watch("fake-vm")
    conn = daemon_client.connect()
    assert conn is not None
    got: dict = {}

    def waiter() -> None:
        with conn:
            got.update(conn.request(
                "wait", budget=15.0, vm_id="fake-vm", pattern="MARKER", timeout=10.0,
                launch_id=state["launch_id"], log_id=state["log_id"], start_offset=0,
            ))

    t = threading.Thread(target=waiter)
    t.start()
    time.sleep(0.3)
    started = time.monotonic()
    with vm["log"].open("a") as f:
        f.write("=== MARKER ===\n")
    t.join(timeout=5)
    latency = time.monotonic() - started
    assert got["reason"] == "pattern_matched"
    assert got["matched_line"] == "=== MARKER ==="
    assert latency < 1.0
    # The client blocked on the socket: one read for the ping reply and one
    # (maybe two) for the wait reply, not a read per poll interval.
    assert conn.reads <= 4


def test_wait_deadline_is_enforced_by_the_daemon(daemon_env, vm):
    """The `timeout` request field is the wait's deadline — distinct from the
    client's socket budget. A deadline that never reached the daemon made a
    `wait --timeout 12` hang until the socket budget tripped (exit 4)."""
    state = daemon_client.watch("fake-vm")
    conn = daemon_client.connect()
    assert conn is not None
    started = time.monotonic()
    with conn:
        reply = conn.request(
            "wait", budget=10.0, vm_id="fake-vm", pattern="NEVER", timeout=0.4, start_offset=0,
            launch_id=state["launch_id"], log_id=state["log_id"],
        )
    assert reply["reason"] == "timeout"
    assert 0.3 < time.monotonic() - started < 3.0


def test_cli_pattern_wait_goes_through_the_daemon(daemon_env, vm, monkeypatch, capsys):
    monkeypatch.setattr(lifecycle, "choose_instance", lambda vm_id=None: vm["inst"])
    monkeypatch.setattr(lifecycle, "instance_alive", lambda inst: True)
    via_daemon: list[str] = []
    real = lifecycle._pattern_wait_via_daemon

    def spy(*a, **k):
        via_daemon.append("yes")
        return real(*a, **k)

    monkeypatch.setattr(lifecycle, "_pattern_wait_via_daemon", spy)
    threading.Timer(0.3, lambda: vm["log"].open("a").write("RESULT OK\n")).start()
    rc = cli.main(["--format", "json", "wait", "--pattern", "RESULT", "--timeout", "10"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0, payload
    assert payload["matched_line"] == "RESULT OK"
    assert payload["scan_scope"] == "epoch"
    assert via_daemon == ["yes"]


@pytest.mark.parametrize("mode", ["daemon", "standalone"])
@pytest.mark.parametrize("ending", [b"\r\n", b""], ids=["line", "idle-prompt"])
def test_split_utf8_marker_matches_live_and_on_replay(mode, ending, daemon_env, vm, monkeypatch):
    """#271: finish the character only after the waiter has idled mid-byte sequence."""
    from qmu import daemon as daemon_mod

    if mode == "daemon":
        daemon_client.watch("fake-vm")
        backend = daemon_mod
    else:
        monkeypatch.setenv("QMU_DAEMON", "off")
        backend = lifecycle
    log = vm["log"]
    with log.open("ab") as stream:
        stream.write(b"QDF_caf\xc3")
        split = stream.tell()
    scan = backend.scan_for_pattern

    def finish_on_idle(tail, *args, **kwargs):
        result = scan(tail, *args, **kwargs)
        if not result.grew and tail.offset == split:
            with log.open("ab") as stream:
                stream.write(b"\xa9-done" + ending)
        return result

    monkeypatch.setattr(backend, "scan_for_pattern", finish_on_idle)
    argv = ["wait", "--vm", "fake-vm", "--pattern", "QDF_café-done$", "--timeout", "3"]
    live = cli.invoke(argv)
    replay = cli.invoke(argv)
    assert live.exit_code == replay.exit_code == 0
    assert live.data["scan_offset"] == replay.data["scan_offset"]
    assert live.data["matched_line"] == replay.data["matched_line"] == "QDF_café-done"


@pytest.mark.parametrize("marker", ["DONE", "DONE\n"])
def test_daemon_reads_final_marker_even_after_log_cleanup(
    marker, daemon_env, vm, monkeypatch
):
    from qmu import daemon as daemon_mod

    daemon_client.watch("fake-vm")
    alive = _liveness(monkeypatch, vm)
    scan = daemon_mod.scan_for_pattern
    first_scan = threading.Event()
    resume = threading.Event()

    def pause_after_read(*args, **kwargs):
        result = scan(*args, **kwargs)
        first_scan.set()
        assert resume.wait(5)
        return result

    monkeypatch.setattr(daemon_mod, "scan_for_pattern", pause_after_read)
    waiter = _Waiter(["wait", "--vm", "fake-vm", "--pattern", "DONE$", "--timeout", "5"])
    try:
        assert first_scan.wait(3)
        with vm["log"].open("a") as log:
            log.write(marker)
        alive["v"] = False
        vm["server"].drop_client()
        vm["log"].unlink()
    finally:
        resume.set()
    result = waiter.finish()
    assert result.exit_code == 0 and result.data["matched_line"] == "DONE"


@pytest.mark.parametrize("mode", ["daemon", "standalone"])
def test_pattern_wait_on_a_running_vm_whose_log_is_gone_is_inconclusive(
    mode, daemon_env, vm, monkeypatch, capsys
):
    """#216: the log removed from under a running VM is unreadable evidence
    (exit 4, `inconclusive: true`), as on a stopped VM — not a 124 timeout
    spent polling a file that is not there, on either path."""
    if mode == "daemon":
        daemon_client.watch("fake-vm")
    else:
        monkeypatch.setenv("QMU_DAEMON", "off")
    monkeypatch.setattr(lifecycle, "choose_instance", lambda vm_id=None: vm["inst"])
    monkeypatch.setattr(lifecycle, "instance_alive", lambda inst: True)
    vm["log"].unlink()

    started = time.monotonic()
    rc = cli.main(["--format", "json", "wait", "--pattern", "NEVER", "--timeout", "5"])
    payload = json.loads(capsys.readouterr().out)

    assert rc == 4, payload
    assert payload["inconclusive"] is True
    assert payload["ok"] is False
    assert "reason" not in payload
    # Both paths report the read failure the same way, worded once.
    assert payload["error_type"] == "FileNotFoundError"
    assert payload["error"].count("Cannot inspect serial log") == 1
    assert time.monotonic() - started < 3.0


def _debugged_vm(tmp_path, monkeypatch, mode):
    """A `--gdb` VM behind a fake QMP server, served by the daemon or not."""
    from dataclasses import replace

    from qmu import debug

    log = tmp_path / "dbg.serial.log"
    log.write_text(BANNER + "booting\n")
    server = FakeQMPServer(tmp_path / "dbg.qmp.sock")
    inst = replace(_write_instance("dbg-vm", server.path, log), gdb_port=1234)
    save_instance(inst)
    if mode == "daemon":
        daemon_client.watch("dbg-vm")
    else:
        monkeypatch.setenv("QMU_DAEMON", "off")
    monkeypatch.setattr(lifecycle, "choose_instance", lambda vm_id=None: inst)
    monkeypatch.setattr(lifecycle, "instance_alive", lambda inst: True)
    # A client holds the stub: the stop is its debugger's.
    monkeypatch.setattr(debug, "gdb_client_attached", lambda inst: True)
    monkeypatch.setattr(debug, "bridge_holds_stub", lambda inst: False)

    def halt(status: str, settle: bool = True) -> None:
        server.replies["query-status"] = {"status": status, "running": False}
        if mode == "daemon":
            server.emit("STOP")
            if settle:
                _wait_until(
                    lambda: daemon_client.vm_state("dbg-vm")["qemu_status"] == status,
                    what=f"daemon sees {status}",
                )

    return server, halt


@pytest.mark.parametrize("when", ["before", "during"])
@pytest.mark.parametrize("mode", ["daemon", "standalone"])
def test_pattern_wait_ends_at_a_debugger_stop_on_both_paths(
    mode, when, daemon_env, tmp_path, monkeypatch, capsys
):
    """Live (#235): a breakpoint that fired before or during `wait --pattern`
    halts the vCPU with no console output, and the wait burned its whole
    `--timeout` (exit 124, "raise --timeout") though QEMU said `debug`. The
    marker cannot come until the debugger resumes the guest, so the wait
    ends there, as `exec` does: exit 1, the paused envelope, the debugger's
    resume — on the daemon-backed and the standalone path alike."""
    server, halt = _debugged_vm(tmp_path, monkeypatch, mode)
    try:
        if when == "before":
            halt("debug")
        else:
            threading.Timer(0.5, halt, args=("debug", False)).start()
        started = time.monotonic()
        rc = cli.main(["--format", "json", "wait", "--pattern", "NEVER", "--timeout", "10"])
        payload = json.loads(capsys.readouterr().out)
    finally:
        server.close()

    assert rc == 1, payload
    assert payload["reason"] == "debugger_stop" and payload["matched"] is False
    assert payload["guest_state"] == "paused" and payload["qemu_status"] == "debug"
    assert "pry --instance <id> continue --background" in payload["hint"]
    assert "pry --instance <id> wait" in payload["hint"]
    assert "raise --timeout" not in payload["hint"]
    assert time.monotonic() - started < 5.0


@pytest.mark.parametrize("mode", ["daemon", "standalone"])
def test_pattern_wait_timing_out_on_a_halted_guest_names_the_halt(
    mode, daemon_env, tmp_path, monkeypatch, capsys
):
    """A halt that is not a gdbstub stop (`paused`: an attach, an interrupt,
    a QMP `stop`) may be over in a moment — qmu's own drives take one — so
    the wait goes on; but a timeout that ends with the guest halted says so
    instead of "raise --timeout", which cannot help (#235)."""
    server, halt = _debugged_vm(tmp_path, monkeypatch, mode)
    try:
        halt("paused")
        rc = cli.main(["--format", "json", "wait", "--pattern", "NEVER", "--timeout", "1.5"])
        payload = json.loads(capsys.readouterr().out)
    finally:
        server.close()

    assert rc == 124, payload
    assert payload["reason"] == "timeout"
    assert payload["guest_state"] == "paused" and payload["qemu_status"] == "paused"
    assert "raise --timeout" not in payload["hint"]
    assert "Resume with" in payload["hint"]


@pytest.mark.parametrize("mode", ["daemon", "standalone"])
@pytest.mark.parametrize("status", ["running", "paused", "restore-vm", "postmigrate"])
def test_wait_timeout_reports_only_observed_halts_without_a_debugger(
    mode, status, daemon_env, vm, monkeypatch, capsys
):
    server = vm["server"]
    server.replies["query-status"] = {"status": status, "running": status == "running"}
    if mode == "standalone":
        monkeypatch.setenv("QMU_DAEMON", "off")
        daemon_env.unwatch("fake-vm")
    else:
        daemon_client.watch("fake-vm")
        if status != "running":
            server.emit("STOP")
            _wait_until(lambda: daemon_env.vm_state("fake-vm")["qemu_status"] == status)

    for extra in ([], ["--pattern", "MISSING"]):
        args = ["wait", "--vm", "fake-vm", "--timeout", "0", *extra]
        assert cli.main(["--format", "json", *args]) == 124
        result = json.loads(capsys.readouterr().out)
        assert result["reason"] == "timeout"
        if status == "running":
            assert "raise --timeout" in result["hint"]
            assert "qmu cont" not in result["hint"]
            continue
        assert result["guest_state" if extra else "guest"] == "paused"
        assert result["qemu_status"] == status
        assert "raise --timeout" not in result["hint"]
        assert ("qmu cont --vm fake-vm" in result["hint"]) == (status == "paused")
        if status == "restore-vm":
            assert "snapshot load" in result["hint"]
        assert cli.main(args) == 124
        text = capsys.readouterr().out
        assert status in text
        assert ("Resume with: qmu cont" in text) == (status == "paused")


def test_bare_timeout_still_reports_daemon_halt_without_an_optional_log(
    daemon_env, vm, capsys
):
    server = vm["server"]
    server.replies["query-status"] = {"status": "paused", "running": False}
    daemon_client.watch("fake-vm")
    server.emit("STOP")
    _wait_until(lambda: daemon_env.vm_state("fake-vm")["qemu_status"] == "paused")
    vm["log"].unlink()
    assert cli.main(["--format", "json", "wait", "--vm", "fake-vm", "--timeout", "0"]) == 124
    result = json.loads(capsys.readouterr().out)
    assert result["guest"] == "paused" and result["console_tail"] == []
    assert "qmu cont --vm fake-vm" in result["hint"]


def test_bare_wait_ends_on_observed_exit(daemon_env, vm, monkeypatch, capsys):
    import qmu.daemon as daemon_mod

    daemon_client.watch("fake-vm")
    alive = {"v": True}
    monkeypatch.setattr(daemon_mod, "instance_alive", lambda inst: alive["v"])
    monkeypatch.setattr(lifecycle, "choose_instance", lambda vm_id=None: vm["inst"])
    monkeypatch.setattr(lifecycle, "instance_alive", lambda inst: alive["v"])

    def die() -> None:
        vm["server"].emit("SHUTDOWN", {"guest": True, "reason": "guest-shutdown"})
        time.sleep(0.05)
        alive["v"] = False
        vm["server"].drop_client()

    threading.Timer(0.3, die).start()
    rc = cli.main(["--format", "json", "wait", "--timeout", "10", "--no-clean"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0, payload
    assert payload["stopped"] is True
    assert payload["reason"] == "process_exited"
    assert payload["last_event"] == "SHUTDOWN"
    assert payload["qmp"] == "daemon"


@pytest.mark.parametrize("pattern", [False, True])
def test_name_reused_between_log_pin_and_subscription(daemon_env, vm, monkeypatch, pattern):
    """The socket request, not just the preceding state lookup, must identify A."""
    first = vm["inst"]
    name = first.vm_id
    second = replace(first, started_at="later")
    daemon_client.watch(name)
    subscribe = lifecycle._daemon_wait_request

    def reuse(*args, **kwargs):
        assert daemon_env.unwatch(name)
        vm["log"].unlink()
        vm["log"].write_text(BANNER + "successor\nKernel panic - not syncing: test\n")
        save_instance(second)
        assert daemon_env.watch(name)["panicked"]
        monkeypatch.setattr(lifecycle, "instance_alive", lambda inst: inst.started_at == "later")
        return subscribe(*args, **kwargs)

    monkeypatch.setattr(lifecycle, "_daemon_wait_request", reuse)
    extra = ["--pattern", "successor"] if pattern else []
    result = cli.invoke(["wait", "--vm", name, "--timeout", "1", *extra])
    assert result.exit_code == (1 if pattern else 0)
    assert result.data["reason"] == "process_exited" and not result.data["crash"]
    if pattern:
        assert not result.data["matched"]
    else:
        assert not result.data["cleaned"]
        assert result.data["console_tail"] == [BANNER.rstrip(), "booting"]
    assert load_instance(name) == second
    assert lifecycle._daemon_state(second)["panicked"]


@pytest.mark.parametrize("exited", [False, True], ids=["active-watch", "cached-exit"])
@pytest.mark.parametrize("final,expected", [
    ("", 1), ("A-ONLY", 0), ("Kernel panic - not syncing: A panic\n", 3),
])
def test_delayed_subscription_never_matches_an_unwatched_successor(
    daemon_env, vm, monkeypatch, exited, final, expected
):
    """A's launch_id still matches the watch when B starts with the daemon off."""
    first = vm["inst"]
    second = replace(first, started_at="next launch")
    name = first.vm_id
    daemon_client.watch(name)
    watch = daemon_env.watches[name]
    subscribe = lifecycle._daemon_wait_request

    def reuse(*args, **kwargs):
        # The client has already acquired both its descriptor and A's
        # daemon state. Only that descriptor will retain A's final bytes.
        with vm["log"].open("a") as log:
            log.write(final)
        monkeypatch.setattr(lifecycle, "instance_alive", lambda inst: inst == second)
        if exited:
            daemon_env._mark_exited(watch, "process_exited")
        vm["log"].unlink()
        vm["log"].write_text("B-ONLY\nKernel panic - not syncing: B panic\n")
        save_instance(second)
        return subscribe(*args, **kwargs)

    monkeypatch.setattr(lifecycle, "_daemon_wait_request", reuse)
    monkeypatch.setattr(lifecycle, "_CRASH_SETTLE_MAX", 0)
    result = cli.invoke(["wait", "--vm", name, "--pattern", "^[AB]-ONLY$", "--timeout", "0"])
    assert result.exit_code == expected
    assert result.data["matched_line"] == ("A-ONLY" if expected == 0 else None)
    assert result.data["crash"] == (final if expected == 3 else None)
    if expected == 1:
        assert result.data["reason"] == "process_exited"
    assert "B-ONLY" not in json.dumps(result.data) and load_instance(name) == second


def test_bare_wait_cannot_inherit_the_next_console_while_exit_is_pending(
    daemon_env, vm, monkeypatch
):
    """The supervisor's tick may run between a name handoff and the QMP EOF."""
    first = vm["inst"]
    name = first.vm_id
    daemon_client.watch(name)
    watch = daemon_env.watches[name]
    subscribe = lifecycle._daemon_wait_request

    def reuse(*args, **kwargs):
        vm["log"].unlink()
        vm["log"].write_text("other\n" + BANNER + "Kernel panic - not syncing: B panic\n")
        save_instance(replace(first, started_at="next launch"))
        daemon_env._scan(watch)
        daemon_env._mark_exited(watch, "process_exited")
        monkeypatch.setattr(lifecycle, "instance_alive", lambda inst: inst != first)
        return subscribe(*args, **kwargs)

    monkeypatch.setattr(lifecycle, "_daemon_wait_request", reuse)
    result = cli.invoke(["wait", "--vm", name, "--timeout", "0"])
    assert result.exit_code == 0 and result.data["reason"] == "process_exited"
    assert result.data["console_tail"] == [BANNER.rstrip(), "booting"]
    assert not result.data["crash"] and not result.data["cleaned"]


@pytest.mark.parametrize("successor", [None, "stopped", "running"])
def test_daemon_harness_wait_only_cleans_its_own_launch(
    successor, daemon_env, vm, monkeypatch
):
    """Hold the daemon's exit reply until the old name has been reused (#270)."""
    daemon_client.watch("fake-vm")
    alive = _liveness(monkeypatch, vm)
    subscribed = threading.Event()
    release = threading.Event()
    wait_bare = daemon_env._wait_bare

    def hold_reply(*args, **kwargs):
        subscribed.set()
        reply = wait_bare(*args, **kwargs)
        assert release.wait(5)
        return reply

    monkeypatch.setattr(daemon_env, "_wait_bare", hold_reply)
    waiter = _Waiter(["wait", "--vm", "fake-vm", "--timeout", "5"])
    try:
        assert subscribed.wait(3)
        alive["v"] = False
        vm["server"].drop_client()
        _wait_until(lambda: daemon_env.vm_state("fake-vm")["exited"], what="old VM exit")
        if successor:
            vm["log"].unlink()
            vm["log"].write_text("second VM\n")
            second = replace(
                vm["inst"], pid=0 if successor == "stopped" else os.getpid(), started_at="later",
            )
            save_instance(second)
    finally:
        release.set()
    result = waiter.finish()
    assert result.exit_code == 0 and result.data["reason"] == "process_exited"
    assert result.data["qmp"] == "daemon"
    assert result.data["console_tail"] == [BANNER.rstrip(), "booting"]
    assert result.data["cleaned"] is (successor is None)
    if successor:
        assert load_instance("fake-vm") == second
        assert vm["log"].read_text() == "second VM\n"
    else:
        assert load_instance("fake-vm") is None
        assert not vm["log"].exists()


def test_bare_wait_terminal_panic_exits_three(daemon_env, vm, monkeypatch, capsys):
    daemon_client.watch("fake-vm")
    monkeypatch.setattr(lifecycle, "choose_instance", lambda vm_id=None: vm["inst"])
    monkeypatch.setattr(lifecycle, "_CRASH_SETTLE_MAX", 0.2)
    threading.Timer(0.3, lambda: vm["log"].open("a").write(
        "[   10.0] BUG: KASAN: boom\n[   10.1] Kernel panic - not syncing: Fatal exception\n"
    )).start()
    rc = cli.main(["--format", "json", "wait", "--timeout", "10"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 3, payload
    assert payload["reason"] == "terminal_panic"
    assert payload["guest"] == "panicked"
    assert "Kernel panic" in (payload["crash"] or "")


# ---------------------------------------------------------------------------
# lifecycle: idle exit, stale socket, build id
# ---------------------------------------------------------------------------


def test_idle_exit_stops_a_daemon_with_no_vm_and_no_client(monkeypatch):
    monkeypatch.setenv("QMU_DAEMON", "require")
    daemon_client.reset()
    cache = cache_home()
    cache.mkdir(parents=True, exist_ok=True)
    daemon = Daemon(cache, idle_exit=0.3)
    thread = threading.Thread(target=daemon.serve, daemon=True)
    thread.start()
    _wait_until(lambda: daemon.socket_path.exists(), what="socket")
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert not daemon.socket_path.exists()
    assert not daemon_client.record_path(cache).exists()


def test_stale_socket_and_record_are_removed_and_respawned(monkeypatch):
    """A socket file left by a dead daemon must not block autostart."""
    monkeypatch.setenv("QMU_DAEMON", "require")
    daemon_client.reset()
    cache = cache_home()
    cache.mkdir(parents=True, exist_ok=True)
    stale_sock = daemon_client.default_socket_path(cache)
    stale_sock.write_text("")  # a plain file where a socket should be
    daemon_client.record_path(cache).write_text(json.dumps({
        "pid": 2**22 - 1, "pid_start": "1", "build_id": "old", "socket": str(stale_sock),
    }))
    spawned: list[str] = []

    def fake_spawn(cache_dir=None):
        spawned.append(str(cache_dir))
        d = Daemon(cache, idle_exit=0)
        threading.Thread(target=d.serve, daemon=True).start()
        monkeypatch.setattr(daemon_client, "_running", d, raising=False)
        return 1

    monkeypatch.setattr(daemon_client, "spawn_daemon", fake_spawn)
    conn = daemon_client.connect(cache)
    assert conn is not None
    with conn:
        info = conn.request("ping")
    assert spawned == [str(cache)]
    assert info["build_id"] == daemon_client.build_id()
    daemon_client._running.stop.set()  # type: ignore[attr-defined]


def test_build_id_mismatch_shuts_down_and_respawns(daemon_env, monkeypatch):
    """A daemon serving older code is retired by the first client that notices."""
    daemon_env.build_id = "stale-build"
    spawned: list[int] = []
    replacement: dict = {}

    def fake_spawn(cache_dir=None):
        spawned.append(1)
        d = Daemon(cache_home(), idle_exit=0)
        replacement["d"] = d
        threading.Thread(target=d.serve, daemon=True).start()
        return 1

    monkeypatch.setattr(daemon_client, "spawn_daemon", fake_spawn)
    conn = daemon_client.connect()
    assert conn is not None
    with conn:
        info = conn.request("ping")
    assert spawned == [1]
    assert info["build_id"] == daemon_client.build_id()
    assert daemon_env.stop.is_set()
    replacement["d"].stop.set()


def test_build_id_changes_when_a_source_file_is_touched(monkeypatch):
    before = daemon_client.build_id()
    pkg = Path(daemon_client.__file__).parent
    target = pkg / "__init__.py"
    st = target.stat()
    try:
        # `touch` sets "now", newer than every other source; mirror that.
        os.utime(target, ns=(st.st_atime_ns, time.time_ns() + 10**9 * 60))
        assert daemon_client.build_id() != before
    finally:
        os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert daemon_client.build_id() == before


def test_require_mode_errors_when_no_daemon_can_be_reached(monkeypatch):
    from qmu.instance import QMUError

    monkeypatch.setenv("QMU_DAEMON", "require")
    daemon_client.reset()
    monkeypatch.setattr(daemon_client, "spawn_daemon", lambda cache_dir=None: 1)
    with pytest.raises(QMUError, match="QMU_DAEMON=require"):
        daemon_client.connect(spawn_wait=0.1)


def test_require_stays_strict_when_autostart_disabled(monkeypatch):
    from qmu.instance import QMUError

    monkeypatch.setenv("QMU_DAEMON", "require")
    monkeypatch.setattr(daemon_client, "autostart_allowed", lambda: False)
    with pytest.raises(QMUError, match="QMU_DAEMON=require"):
        daemon_client.connect()


def test_off_mode_never_touches_the_socket_or_spawns(monkeypatch, capsys):
    """The autouse fixture's `QMU_DAEMON=off` keeps the suite daemon-free."""
    assert os.environ["QMU_DAEMON"] == "off"
    monkeypatch.setattr(daemon_client, "spawn_daemon", lambda cache_dir=None: pytest.fail("spawned"))
    rc = cli.main(["list"])
    assert rc == 0
    assert not (cache_home() / "daemon.sock").exists()
    assert not (cache_home() / "daemon.json").exists()
    assert daemon_client.connect() is None
    capsys.readouterr()
    assert cli.main(["--format", "json", "daemon", "start"]) == 1
    assert "QMU_DAEMON=off" in json.loads(capsys.readouterr().out)["error"]


def test_daemon_status_command_without_a_daemon(monkeypatch, capsys):
    monkeypatch.setenv("QMU_DAEMON", "auto")
    daemon_client.reset()
    rc = cli.main(["--format", "json", "daemon", "status"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["running"] is False
    assert payload["reason"] == "not running"
    assert not daemon_client.socket_path_for(None).exists()


def test_daemon_status_command_with_a_daemon(daemon_env, vm, capsys):
    daemon_client.watch("fake-vm")
    rc = cli.main(["--format", "json", "daemon", "status"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["running"] is True
    assert payload["pid"] == os.getpid()
    assert payload["build_current"] is True
    assert [v["vm_id"] for v in payload["vms"]] == ["fake-vm"]
    rc = cli.main(["daemon", "status"])
    text = capsys.readouterr().out
    assert rc == 0
    assert "Daemon: running" in text and "fake-vm" in text


@pytest.mark.parametrize("mode", ["auto", "require"])
def test_daemon_start_and_stop_spawn_and_reap_a_real_process(mode, monkeypatch, capsys):
    """Explicit lifecycle operations on a real `python -m qmu daemon run` on the
    isolated cache dir, stopped before the test ends."""
    monkeypatch.setenv("QMU_DAEMON", mode)
    daemon_client.reset()
    rc = cli.main(["--format", "json", "daemon", "start"])
    started = json.loads(capsys.readouterr().out)
    assert rc == 0, started
    pid = started["pid"]
    try:
        assert started["started"] is True
        assert daemon_client.record_alive(daemon_client.read_record())
        rc = cli.main(["--format", "json", "daemon", "start"])
        again = json.loads(capsys.readouterr().out)
        assert again["already_running"] is True and again["pid"] == pid
    finally:
        rc = cli.main(["--format", "json", "daemon", "stop"])
        stopped = json.loads(capsys.readouterr().out)
    assert rc == 0, stopped
    assert stopped["stopped"] is True
    assert not daemon_client.socket_path_for(None).exists()
    log = daemon_client.log_path().read_text()
    assert "serving" in log and "stopped" in log
    assert cli.main(["--format", "json", "daemon", "stop"]) == 0
    again = json.loads(capsys.readouterr().out)
    assert not again["running"] and not again["stopped"]


@pytest.mark.parametrize("mode", ["daemon", "standalone"])
def test_a_newline_less_marker_written_before_the_debugger_stop_still_matches(
    mode, daemon_env, tmp_path, monkeypatch, capsys
):
    """Review of #235, live: `printf MARKER > /dev/ttyS0; sync -f /` hit the
    breakpoint with the marker on the console as a trailing fragment, and
    the wait answered `debugger_stop` before the idle-fragment scan ever
    offered it. A halted guest writes nothing more, so the fragment is
    final: it matches."""
    server, halt = _debugged_vm(tmp_path, monkeypatch, mode)
    try:
        with (tmp_path / "dbg.serial.log").open("a") as log:
            log.write("R37_FRAGMENT")
        halt("debug")
        rc = cli.main(["--format", "json", "wait", "--pattern", "R37_FRAGMENT$", "--timeout", "10"])
        payload = json.loads(capsys.readouterr().out)
    finally:
        server.close()

    assert rc == 0, payload
    assert payload["reason"] == "pattern_matched"
    assert payload["matched_line"].endswith("R37_FRAGMENT")
