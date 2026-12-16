"""What `launch_vm` records on the instance, and what it blames on failure.

Three audit findings share a root: the instance record (and the error) said
something QEMU was never told.

- `--no-net` without `--ssh-port` recorded an auto-allocated SSH port qmu
  never bound; whichever VM was later handed that port answered
  `qmu exec --vm <this>` (crossarch P0).
- `--drive` launches recorded the configured rootfs they did not attach, so
  `rootfs inject` named the wrong holder and `status.rootfs` lied (harness P1).
- QEMU dying during `-netdev` setup — after the QMP socket exists — was
  reported as "QMP connection failed … Connection refused" with QEMU's own
  one-line reason discarded (crossarch/harness P2).
"""

from __future__ import annotations

import json
import fcntl
import os
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from qmu import cli, vm as vm_module
from qmu.config import QMUConfig, resolve_config
from qmu.instance import QMUError, load_instance
from qmu.paths import instance_json_path, qemu_log_path, qmp_socket_path, serial_log_path
from qmu.vm import launch_vm


class FakeProcess:
    def __init__(self, *, pid: int, returncode: int | None = None):
        self.pid = pid
        self.returncode = returncode
        self.calls: list[tuple[str, float | None]] = []

    def poll(self):
        return self.returncode

    def terminate(self):
        self.calls.append(("terminate", None))
        if self.returncode is None:
            self.returncode = -15

    def kill(self):
        self.calls.append(("kill", None))
        self.returncode = -9

    def wait(self, timeout=None):
        self.calls.append(("wait", timeout))
        if self.returncode is None:
            self.returncode = -15
        return self.returncode


class FakeQMP:
    def __init__(self, socket_path, *, fail: bool = False):
        self.fail = fail

    def connect(self):
        if self.fail:
            raise OSError("[Errno 111] Connection refused")
        return {"QMP": {}}

    def execute(self, command, arguments=None, timeout=30.0):
        return {"status": "running"}

    def close(self):
        pass


@pytest.fixture
def boot_files(tmp_path):
    kernel = tmp_path / "bzImage"
    rootfs = tmp_path / "rootfs.img"
    key = tmp_path / "id_ed25519"
    for path in (kernel, rootfs, key):
        path.write_bytes(b"")
    return {"kernel": kernel, "rootfs": rootfs, "key": key}


def _config(boot_files) -> QMUConfig:
    return QMUConfig(
        rootfs=str(boot_files["rootfs"]), ssh_key=str(boot_files["key"])
    )


@pytest.fixture
def qemu_argv(monkeypatch):
    """Popen/QMP doubles for a launch that commits, with the real allocator."""
    spawned: list[list[str]] = []

    def fake_popen(cmd, **kwargs):
        spawned.append(list(cmd))
        vm_id = Path(cmd[cmd.index("-qmp") + 1].split("unix:", 1)[1].split(",")[0]).name
        vm_id = vm_id.removesuffix(".qmp.sock")
        qmp_socket_path(vm_id).parent.mkdir(parents=True, exist_ok=True)
        qmp_socket_path(vm_id).write_text("sock")
        return FakeProcess(pid=4242)

    monkeypatch.setattr(vm_module.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(vm_module, "proc_pid_start", lambda pid: f"start-{pid}")
    monkeypatch.setattr(vm_module, "QMPClient", FakeQMP)
    return spawned


@pytest.fixture
def healthy_qemu(monkeypatch, qemu_argv):
    allocated: list[int] = []

    def fake_find_free_port(start, max_tries=100, exclude=()):
        allocated.append(start)
        return start + 5

    monkeypatch.setattr(vm_module, "find_free_port", fake_find_free_port)
    return {"spawned": qemu_argv, "allocated": allocated}


@pytest.mark.parametrize("generated", [False, True])
@pytest.mark.parametrize("bad", [b"\xff", b"[]", b"{}", {"vm_id": "other"}, {"pid": "bad"}])
def test_invalid_ownership_blocks_replacement_before_callback(
    boot_files, healthy_qemu, generated, bad
):
    # The unnamed networked path derives its identity from the allocated port.
    args = dict(
        config=_config(boot_files), kernel=str(boot_files["kernel"]),
        name=None if generated else "retained",
    )
    name = launch_vm(**args).vm_id
    record = instance_json_path(name)
    if isinstance(bad, dict):
        bad = json.dumps({**json.loads(record.read_text()), **bad}).encode()
    record.write_bytes(bad)
    serial_log_path(name).write_text("old console")
    qemu_log_path(name).write_text("old diagnostics")
    before = {p: p.read_bytes() for p in record.parent.iterdir()}

    with pytest.raises(QMUError, match="malformed metadata") as error:
        launch_vm(
            **args,
            before_start=lambda _: pytest.fail("mutated the image before checking metadata"),
        )
    assert error.value.vm_id == name and str(record) in str(error.value)
    assert "Repair" in error.value.hint
    assert len(healthy_qemu["spawned"]) == 1
    assert {p: p.read_bytes() for p in before} == before


def test_unreadable_record_cannot_be_treated_as_absent(boot_files, healthy_qemu, monkeypatch):
    record = instance_json_path("unreadable")
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_bytes(b"retained metadata")
    read_text = Path.read_text

    def denied(path, *args, **kwargs):
        if path == record:
            raise PermissionError("unreadable record")
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", denied)
    with pytest.raises(QMUError, match="unreadable") as error:
        launch_vm(
            config=QMUConfig(), kernel=str(boot_files["kernel"]), harness=True,
            name="unreadable", before_start=lambda _: pytest.fail("ran the replacement"),
        )
    assert error.value.vm_id == "unreadable" and error.value.hint
    assert record.read_bytes() == b"retained metadata"
    assert not healthy_qemu["spawned"]


def test_launch_rechecks_metadata_after_the_callback(boot_files, healthy_qemu):
    record = instance_json_path("changed")
    record.parent.mkdir(parents=True, exist_ok=True)
    with pytest.raises(QMUError, match="malformed metadata"):
        launch_vm(
            config=QMUConfig(), kernel=str(boot_files["kernel"]), harness=True, name="changed",
            before_start=lambda _: record.write_bytes(b"\xff"),
        )
    assert record.read_bytes() == b"\xff"
    assert healthy_qemu["spawned"] == []


@pytest.mark.parametrize("override", [False, True])
def test_retained_wait_uses_the_launch_profile_not_the_current_project(
    boot_files, healthy_qemu, tmp_path, monkeypatch, capsys, override
):
    profile = "console=ttyS0 inherited=71"
    alternate = tmp_path / "alternate.toml"
    alternate.write_text(f'[profiles.special]\ncmdline = "{profile}"\n')
    argv = [
        "launch", "--name", "origin", "--no-replace", "--harness",
        "--kernel", str(boot_files["kernel"]), "--config", str(alternate),
        "--profile", "special", "--append", "appended=73",
    ]
    if override:
        argv += ["--cmdline", profile]
    assert cli.main(argv) == 0
    capsys.readouterr()
    serial_log_path("origin").write_text(
        '[ 0.1] Unknown kernel command line parameters "inherited=71 appended=73", '
        'will be passed to user space.\nREADY\n'
    )
    alternate.unlink()
    monkeypatch.chdir(tmp_path)
    # The same profile name now credits exactly the wrong parameter.
    (tmp_path / "qmu.toml").write_text('[profiles.special]\ncmdline = "appended=73"\n')
    for extra in ([], ["--pattern", "READY"]):
        assert cli.main(["--format", "json", "wait", "--vm", "origin", "--timeout", "0", *extra]) == 0
        captured = capsys.readouterr()
        assert json.loads(captured.out)["unknown_kernel_params_by_source"] == {
            "operator": ["inherited=71", "appended=73"] if override else ["appended=73"],
            "profile": [] if override else ["inherited=71"],
        }
        assert "appended=73" in captured.err
        assert ("inherited=71" in captured.err) == override


# ---------------------------------------------------------------------------
# --no-net never records an SSH port qmu did not bind
# ---------------------------------------------------------------------------


def test_no_net_without_ssh_port_records_no_ssh_endpoint(boot_files, healthy_qemu):
    inst = launch_vm(
        config=_config(boot_files),
        kernel=str(boot_files["kernel"]),
        name="nonet",
        no_net=True,
    )

    assert inst.ssh_port is None
    assert inst.harness is False
    # No port was even looked for: there is nothing for one to describe.
    assert healthy_qemu["allocated"] == []
    cmd = healthy_qemu["spawned"][0]
    assert cmd[cmd.index("-nic") + 1] == "none"
    assert not any("hostfwd" in part for part in cmd)
    assert load_instance("nonet").ssh_port is None


def test_no_net_with_explicit_ssh_port_keeps_it(boot_files, healthy_qemu):
    """The arm32 recipe pins --ssh-port to its own hostfwd in extra args."""
    inst = launch_vm(
        config=_config(boot_files),
        kernel=str(boot_files["kernel"]),
        name="nonet-pinned",
        no_net=True,
        ssh_port=10099,
    )

    assert inst.ssh_port == 10099
    assert healthy_qemu["allocated"] == []


def test_no_net_unnamed_vm_id_is_not_labelled_harness(boot_files, healthy_qemu):
    inst = launch_vm(
        config=_config(boot_files), kernel=str(boot_files["kernel"]), no_net=True
    )

    assert inst.vm_id.startswith("vm-n")
    assert inst.harness is False


def test_networked_launch_still_allocates_an_ssh_port(boot_files, healthy_qemu):
    inst = launch_vm(
        config=_config(boot_files), kernel=str(boot_files["kernel"]), name="net"
    )

    assert inst.ssh_port == 10021 + 5
    assert healthy_qemu["allocated"] == [10021]


@pytest.mark.parametrize("via_cli", [False, True])
@pytest.mark.parametrize("pinned_first", [False, True])
def test_launch_reserves_pinned_forwards_before_all_auto_ports(
    boot_files, qemu_argv, monkeypatch, capsys, tmp_path, via_cli, pinned_first
):
    monkeypatch.chdir(tmp_path)
    probes = []
    monkeypatch.setattr(socket.socket, "bind", lambda sock, addr: probes.append(addr))
    specs = ["80", "0.0.0.0:26451:81", "26453:82", "26455:83"]
    expected = [
        ("127.0.0.1", 26456, 80), ("0.0.0.0", 26451, 81),
        ("127.0.0.1", 26453, 82), ("127.0.0.1", 26455, 83),
    ]
    if pinned_first:
        specs.reverse()
        expected.reverse()
    # An overriding flag list must also be usable to bypass duplicate config pins.
    configured = ["26451:80", "26451:81"] if via_cli else specs
    (tmp_path / "qmu.toml").write_text(
        '[boot]\nkernel = "bzImage"\n[drive]\nrootfs = "rootfs.img"\n'
        '[ssh]\nkey = "id_ed25519"\nport_start = 26451\n[gdb]\nport_start = 26453\n'
        f'[machine]\nforwards = {json.dumps(configured)}\n'
    )
    argv = ["launch", "--name", "fwd", "--no-replace", "--no-wait-ssh", "--gdb"]
    if via_cli:
        for spec in specs:
            argv.extend(["--forward", spec])
    assert cli.main(["--format", "json", *argv]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ssh_port"] == 26452 and payload["gdb_port"] == 26454
    assert payload["forwards"] == load_instance("fwd").forwards == [
        {"host": host, "host_port": port, "guest_port": guest} for host, port, guest in expected
    ]
    cmd, = qemu_argv
    assert cmd[cmd.index("-netdev") + 1].split(",hostfwd=")[1:] == [
        "tcp:127.0.0.1:26452-:22", *(f"tcp:{h}:{p}-:{g}" for h, p, g in expected)
    ]
    assert ("0.0.0.0", 26451) in probes


@pytest.mark.parametrize("options, ssh, mappings", [
    (["--ssh-port", "1"], 1, [(65534, 80), (65535, 81)]),
    (["--forward", "65534:82"], 65535, [(65534, 82)]),
])
def test_launch_can_override_an_exhausted_forward_range(
    boot_files, qemu_argv, monkeypatch, tmp_path, capsys, options, ssh, mappings
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "qmu.toml").write_text(
        '[boot]\nkernel = "bzImage"\n[drive]\nrootfs = "rootfs.img"\n'
        '[ssh]\nkey = "id_ed25519"\nport_start = 65535\n'
        '[machine]\nforwards = ["65534:80", "81"]\n'
    )
    probes = []
    monkeypatch.setattr(socket.socket, "bind", lambda sock, addr: probes.append(addr[1]))
    argv = ["--format", "json", "launch", "--name", "edge", "--no-wait-ssh", *options]
    assert cli.main(argv) == 0
    assert probes == [65534, 65535]
    payload = json.loads(capsys.readouterr().out)
    inst = load_instance("edge")
    assert payload["ssh_port"] == inst.ssh_port == ssh
    assert payload["forwards"] == inst.forwards
    assert [(f["host_port"], f["guest_port"]) for f in inst.forwards] == mappings
    cmd, = qemu_argv
    assert cmd[cmd.index("-netdev") + 1].split(",hostfwd=")[1:] == [
        f"tcp:127.0.0.1:{ssh}-:22", *(f"tcp:127.0.0.1:{h}-:{g}" for h, g in mappings)
    ]


def test_impossible_forwards_spare_the_old_vm_and_allow_cleanup(
    boot_files, monkeypatch, tmp_path, capsys
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "qmu.toml").write_text(
        '[drive]\nrootfs = "rootfs.img"\n[ssh]\nkey = "id_ed25519"\nport_start = 65535\n'
        '[machine]\nforwards = ["65535:80", "81"]\n'
    )
    log = serial_log_path("edge")
    log.parent.mkdir(exist_ok=True, parents=True)
    log.write_text("retained console")
    with pytest.raises(QMUError, match="65535-65535"):
        launch_vm(
            config=resolve_config(), kernel=str(boot_files["kernel"]), name="edge",
            before_start=lambda _: pytest.fail("replaced before checking capacity"),
        )
    assert log.read_text() == "retained console"
    assert cli.main(["--format", "json", "prune", "--vm", "edge"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] and not log.exists()


@pytest.mark.parametrize("claim", ["ssh", "gdb", "live"])
def test_pinned_forward_cannot_displace_explicit_or_live_claims(
    boot_files, healthy_qemu, monkeypatch, claim
):
    config = _config(boot_files)
    config.forwards = ["80", "26451:81"]
    if claim == "live":
        monkeypatch.setattr(vm_module, "_recorded_ports", lambda: {26451})
    with pytest.raises(QMUError, match="26451.*collides"):
        launch_vm(
            config=config, kernel=str(boot_files["kernel"]), name="claimed",
            ssh_port=26451 if claim == "ssh" else None,
            gdb=True, gdb_port=26451 if claim == "gdb" else None,
        )
    assert not healthy_qemu["spawned"]


# ---------------------------------------------------------------------------
# rootfs is recorded only when it was attached
# ---------------------------------------------------------------------------


def test_drive_launch_records_no_rootfs(boot_files, healthy_qemu):
    inst = launch_vm(
        config=_config(boot_files),
        kernel=str(boot_files["kernel"]),
        name="drives",
        drives=["file=./other.img,format=raw,snapshot=on"],
    )

    assert inst.rootfs is None
    cmd = healthy_qemu["spawned"][0]
    assert str(boot_files["rootfs"]) not in " ".join(cmd)
    assert "file=./other.img,format=raw,snapshot=on" in cmd


def test_harness_drive_launch_records_no_rootfs(boot_files, healthy_qemu):
    inst = launch_vm(
        config=_config(boot_files),
        kernel=str(boot_files["kernel"]),
        name="harness-drives",
        harness=True,
        drives=["file=./other.img,format=raw"],
    )

    assert inst.rootfs is None


def test_harness_without_drive_records_the_attached_config_rootfs(
    boot_files, healthy_qemu
):
    """Harness mode without --drive DOES attach the configured rootfs; the
    record must say so, because `root=` in the cmdline depends on it."""
    inst = launch_vm(
        config=_config(boot_files),
        kernel=str(boot_files["kernel"]),
        name="harness-cfg",
        harness=True,
    )

    assert inst.rootfs == str(boot_files["rootfs"].resolve())
    cmd = healthy_qemu["spawned"][0]
    assert any(str(boot_files["rootfs"].resolve()) in part for part in cmd)


def test_harness_without_drive_or_rootfs_records_none(tmp_path, healthy_qemu):
    kernel = tmp_path / "bzImage"
    kernel.write_bytes(b"")

    inst = launch_vm(config=QMUConfig(), kernel=str(kernel), name="bare", harness=True)

    assert inst.rootfs is None
    assert "-drive" not in healthy_qemu["spawned"][0]


@pytest.mark.parametrize("drive", [False, True])
def test_cli_harness_overrides_keep_their_provenance(
    tmp_path, healthy_qemu, monkeypatch, capsys, drive
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "Image").touch()
    (tmp_path / "qmu.toml").write_text(
        '[boot]\nkernel = "Image"\nprofile = "unused"\ncmdline = ""\n'
        '[ssh]\nkey = "missing"\n'
    )
    argv = [
        "launch", "--harness", "--name", "override", "--format", "json", "--append", "quiet",
    ]
    if drive:
        (tmp_path / "disk").touch()
        argv += ["--drive", "file=disk,format=raw", "--rootfs", str(tmp_path)]

    assert cli.main(argv) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["profile"] == "unused" and not payload["profile_applied"]
    assert payload["cmdline"] == "quiet"
    inst = load_instance("override")
    assert inst.cmdline_override and inst.rootfs is None and inst.ssh_key is None
    assert inst.profile_cmdline is None
    cmd = healthy_qemu["spawned"][0]
    assert ("file=disk,format=raw" in cmd) is drive


# ---------------------------------------------------------------------------
# A QEMU that dies after creating its QMP socket is reported as QEMU dying
# ---------------------------------------------------------------------------


def test_qemu_exit_after_qmp_socket_reports_qemu_output_not_qmp(
    boot_files, monkeypatch
):
    """-netdev hostfwd is applied after the QMP listener exists, so a taken
    port kills QEMU with the socket already on disk; the connect is then
    refused. The error must carry QEMU's reason, not blame QMP."""
    proc = FakeProcess(pid=777)

    def fake_popen(cmd, **kwargs):
        qmp_socket_path("dying").parent.mkdir(parents=True, exist_ok=True)
        qmp_socket_path("dying").write_text("sock")
        qemu_log_path("dying").write_text(
            "qemu-system-x86_64: -netdev user,id=net0,hostfwd=tcp:127.0.0.1:10021-:22: "
            "Could not set up host forwarding rule 'tcp:127.0.0.1:10021-:22'\n"
        )
        return proc

    def fake_qmp(path):
        # QEMU exits between the socket appearing and the connect attempt.
        proc.returncode = 1
        return FakeQMP(path, fail=True)

    monkeypatch.setattr(vm_module.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(vm_module, "proc_pid_start", lambda pid: "1")
    monkeypatch.setattr(vm_module, "QMPClient", fake_qmp)

    with pytest.raises(QMUError) as exc:
        launch_vm(
            config=_config(boot_files),
            kernel=str(boot_files["kernel"]),
            name="dying",
            no_net=True,
            ssh_port=10021,  # pinned: never retried on a bind failure
        )

    message = str(exc.value)
    assert message.startswith("QEMU exited immediately (code 1)")
    assert "Could not set up host forwarding rule" in message
    assert "QMP connection failed" not in message
    # The attempt is rolled back like every other startup failure.
    assert not qmp_socket_path("dying").exists()
    assert not qemu_log_path("dying").exists()
    assert load_instance("dying") is None


def test_qmp_failure_with_live_qemu_is_still_a_qmp_error(boot_files, monkeypatch):
    proc = FakeProcess(pid=778)

    def fake_popen(cmd, **kwargs):
        qmp_socket_path("alive").parent.mkdir(parents=True, exist_ok=True)
        qmp_socket_path("alive").write_text("sock")
        return proc

    monkeypatch.setattr(vm_module.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(vm_module, "proc_pid_start", lambda pid: "1")
    monkeypatch.setattr(vm_module, "QMPClient", lambda path: FakeQMP(path, fail=True))
    monkeypatch.setattr(vm_module, "_exits_within", lambda proc, grace: False)

    with pytest.raises(QMUError, match="QMP connection failed after launch"):
        launch_vm(
            config=_config(boot_files),
            kernel=str(boot_files["kernel"]),
            name="alive",
            harness=True,
        )

    assert ("terminate", None) in proc.calls


def test_exits_within_returns_promptly_for_a_dead_child():
    proc = FakeProcess(pid=1, returncode=1)
    assert vm_module._exits_within(proc, 5.0) is True


def test_exits_within_gives_up_after_grace():
    proc = FakeProcess(pid=1)
    assert vm_module._exits_within(proc, 0.05) is False
    assert proc.calls == []  # polled only; never signalled or reaped


# ---------------------------------------------------------------------------
# Boot-file errors name the resolved path and the config that set it
# ---------------------------------------------------------------------------


def test_missing_kernel_error_names_resolved_path_and_config_source(tmp_path):
    cfg = QMUConfig(kernel="./bzImage")
    cfg._path_sources["kernel"] = f"project: {tmp_path / 'qmu.toml'}"

    with pytest.raises(QMUError) as exc:
        launch_vm(config=cfg, kernel=cfg.kernel, harness=True)

    message = str(exc.value)
    assert message.startswith(f"Kernel not found: {Path.cwd() / 'bzImage'}")
    assert f"(from [boot] kernel in project: {tmp_path / 'qmu.toml'})" in message


def test_missing_kernel_from_a_flag_carries_no_config_source(tmp_path):
    with pytest.raises(QMUError) as exc:
        launch_vm(config=QMUConfig(), kernel=str(tmp_path / "nope"), harness=True)

    assert str(exc.value) == f"Kernel not found: {tmp_path / 'nope'}"


def test_missing_rootfs_and_key_errors_name_resolved_path_and_source(tmp_path):
    kernel = tmp_path / "bzImage"
    kernel.write_bytes(b"")
    cfg = QMUConfig(
        kernel=str(kernel),
        rootfs=str(tmp_path / "missing.img"),
        ssh_key=str(tmp_path / "missing_key"),
    )
    cfg._path_sources["rootfs"] = "global: /home/me/.config/qmu/config.toml"
    cfg._path_sources["ssh_key"] = "config: /work/cfg.toml"

    with pytest.raises(QMUError) as exc:
        launch_vm(config=cfg, kernel=cfg.kernel)
    assert str(exc.value) == (
        f"Rootfs image not found: {tmp_path / 'missing.img'} "
        "(from [drive] rootfs in global: /home/me/.config/qmu/config.toml)"
    )

    (tmp_path / "missing.img").write_bytes(b"")
    with pytest.raises(QMUError) as exc:
        launch_vm(config=cfg, kernel=cfg.kernel)
    assert str(exc.value) == (
        f"SSH key not found: {tmp_path / 'missing_key'} "
        "(from [ssh] key in config: /work/cfg.toml)"
    )


@pytest.mark.parametrize(
    "argv, probes",
    [
        (["launch"], [65535]),
        (["run", "--", "true"], [65535]),
        (["launch", "--gdb"], [65535]),
        (["launch", "--forward", "80"], []),  # impossible even before probing
        (["launch", "--ssh-port", "65535", "--forward", "80"], []),
        (["launch", "--ssh-port", "1", "--gdb-port", "65535", "--forward", "80"], []),
        (["launch", "--ssh-port", "65535", "--gdb"], []),
        (["launch", "--gdb", "--gdb-port", "65535"], []),
    ],
)
def test_last_port_busy_or_claimed_is_operational_exhaustion(
    tmp_path, boot_files, monkeypatch, capsys, argv, probes
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "qmu.toml").write_text(
        '[boot]\nkernel = "bzImage"\n[drive]\nrootfs = "rootfs.img"\n'
        '[ssh]\nkey = "id_ed25519"\nport_start = 65535\n[gdb]\nport_start = 65535\n'
    )
    attempted = []

    def bind(sock, address):
        attempted.append(address[1])
        # With GDB, SSH gets the port and the second allocation must see
        # that claim even before QEMU has bound it.
        if "--gdb" not in argv:
            raise OSError("Address already in use")

    monkeypatch.setattr(socket.socket, "bind", bind)
    monkeypatch.setattr(
        vm_module.subprocess, "Popen", lambda *a, **kw: pytest.fail("unexpected spawn")
    )
    rc = cli.main(["--format", "json", *argv])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1 and payload["ok"] is False
    assert payload["error_type"] == "QMUError"
    assert "No free port" in payload["error"] and "65535-65535" in payload["error"]
    assert "port_start" in payload["hint"]
    assert attempted == probes


def test_port_scan_includes_last_port_but_skips_live_claims(monkeypatch):
    attempted = []

    def bind(sock, address):
        attempted.append(address[1])
        if address[1] == 65534:
            raise OSError("Address already in use")

    monkeypatch.setattr(socket.socket, "bind", bind)
    assert vm_module.find_free_port(65534) == 65535
    assert attempted == [65534, 65535]
    attempted.clear()
    with pytest.raises(QMUError, match="65534-65535"):
        vm_module._allocate_port(65534, {65535})
    assert attempted == [65534]


def test_recorded_reservations_do_not_consume_bind_attempts(monkeypatch):
    attempted = []

    def bind(sock, address):
        port = address[1]
        attempted.append(port)
        if port != 65535:
            raise OSError("Address already in use")

    monkeypatch.setattr(socket.socket, "bind", bind)
    assert vm_module._allocate_port(65435, {65435}) == 65535
    assert attempted == list(range(65436, 65536))

    attempted.clear()
    with pytest.raises(QMUError, match="65531-65534"):
        vm_module.find_free_port(65531, max_tries=2, exclude={65531, 65533})
    assert attempted == [65532, 65534]


# ---------------------------------------------------------------------------
# Concurrent launches allocate distinct ports (#113)
#
# find_free_port closes its probe before QEMU binds, so eight launchers probing
# from the same ssh_port_start all picked the same port and seven lost the
# bind. PortAllocationLock holds `<instances_dir>/ports.lock` across the
# probe→bind window so the next probe sees the port taken.
# ---------------------------------------------------------------------------


def test_eight_concurrent_allocators_under_the_lock_get_distinct_ports(tmp_path):
    lock_home = tmp_path / "instances"
    lock_home.mkdir()
    start = 28100
    ports: list[int] = []
    bound: list[socket.socket] = []
    errors: list[BaseException] = []
    go = threading.Barrier(8)
    record = threading.Lock()

    def allocate() -> None:
        lock = vm_module.PortAllocationLock(lock_home)
        try:
            go.wait()
            lock.acquire()
            try:
                port = vm_module.find_free_port(start)
                # The window a real launch spends between probe and QEMU's
                # bind; without the lock every thread lands on `start` here.
                time.sleep(0.05)
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.bind(("127.0.0.1", port))
                with record:
                    ports.append(port)
                    bound.append(sock)
            finally:
                lock.release()
        except BaseException as exc:  # pragma: no cover - reported below
            with record:
                errors.append(exc)

    threads = [threading.Thread(target=allocate) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    try:
        assert errors == []
        assert sorted(ports) == list(range(start, start + 8))
    finally:
        for sock in bound:
            sock.close()
    lock_path = lock_home / vm_module.PORT_LOCK_NAME
    assert stat.S_IMODE(lock_path.stat().st_mode) == 0o600


def test_port_lock_is_released_when_its_holder_dies(tmp_path):
    """flock, not a lock file: a launcher killed mid-window frees its siblings."""
    lock_home = tmp_path / "instances"
    lock_home.mkdir()
    holder = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys, time\n"
            "from pathlib import Path\n"
            "from qmu.vm import PortAllocationLock\n"
            f"lock = PortAllocationLock(Path({str(lock_home)!r}))\n"
            "lock.acquire()\n"
            "print('held', flush=True)\n"
            "time.sleep(60)\n",
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "held"
        lock = vm_module.PortAllocationLock(lock_home)
        probe = os.open(lock.path, os.O_RDWR)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(probe)
        holder.kill()
        holder.wait(timeout=10)
        lock.acquire()
        assert lock.held
        lock.release()
        assert not lock.held
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.wait(timeout=10)


def test_launch_releases_the_port_lock_once_qmp_answers(boot_files, healthy_qemu):
    inst = launch_vm(
        config=_config(boot_files),
        kernel=str(boot_files["kernel"]),
        name="locked",
    )
    assert inst.ssh_port == QMUConfig().ssh_port_start + 5
    lock_path = vm_module.instances_dir() / vm_module.PORT_LOCK_NAME
    assert stat.S_IMODE(lock_path.stat().st_mode) == 0o600
    fd = os.open(lock_path, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # free: launch let go
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def test_launch_reports_a_long_wait_for_the_port_lock(boot_files, healthy_qemu, monkeypatch):
    monkeypatch.setattr(vm_module, "PORT_LOCK_WAIT_NOTE_SECONDS", 0.0)
    notes: list[str] = []
    launch_vm(
        config=_config(boot_files),
        kernel=str(boot_files["kernel"]),
        name="waited",
        notes=notes,
    )
    assert len(notes) == 1
    assert notes[0].startswith("Waited ")
    assert "port-allocation lock" in notes[0]
    assert str(vm_module.instances_dir() / vm_module.PORT_LOCK_NAME) in notes[0]
