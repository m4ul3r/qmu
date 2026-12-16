"""Push/pull transport classification and crash-attribution contracts.

Drives `cli.main` for push/pull with a fake SSH transfer seam that can append
serial bytes during the operation and raise structured `SSHError` evidence.
"""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest

from qmu import cli
from qmu.commands import guest
from qmu.instance import VMInstance
from qmu.ssh import SCPFileError, SSHAborted, SSHError


PANIC_LOG = (
    "[    3.111] general protection fault: 0000 [#1] PREEMPT SMP\n"
    "[    3.112] Kernel panic - not syncing: Fatal exception\n"
    "[    3.113] RIP: 0010:do_the_bad_thing+0x40/0x80\n"
)


def _fake_instance(serial_log: str) -> VMInstance:
    return VMInstance(
        vm_id="xfer-vm",
        pid=4242,
        qmp_socket="/tmp/xfer-vm.qmp.sock",
        ssh_port=10099,
        ssh_key="/tmp/xfer-vm.key",
        gdb_port=None,
        serial_log=serial_log,
        kernel="/boot/bzImage",
        rootfs="/var/rootfs.img",
        memory="4G",
        cpus=2,
        cmdline="console=ttyS0",
        profile="exploit-dev",
        started_at="2026-05-29T00:00:00Z",
        harness=False,
    )


class FakeTransferSSH:
    def __init__(self, serial_path, *, append_text="", failure=None):
        self.serial_path = serial_path
        self.append_text = append_text
        self.failure = failure
        self.calls = []

    def _perform(self, operation, first, second):
        self.calls.append((operation, first, second))
        if self.append_text:
            with open(self.serial_path, "a", encoding="utf-8") as stream:
                stream.write(self.append_text)
        if self.failure is not None:
            raise self.failure

    def push(self, local, remote, **kwargs):
        self._perform("push", local, remote)

    def pull(self, remote, local, **kwargs):
        self._perform("pull", remote, local)


def _install_transfer(
    monkeypatch,
    tmp_path,
    *,
    operation: str,
    initial_serial: str = "boot ok\n",
    append_text: str = "",
    failure: SSHError | SCPFileError | None = None,
    forbid_extract: bool = False,
):
    serial = tmp_path / "xfer-vm.serial.log"
    serial.write_text(initial_serial)
    inst = _fake_instance(str(serial))
    fake = FakeTransferSSH(str(serial), append_text=append_text, failure=failure)
    monkeypatch.setattr(guest, "choose_instance", lambda vm=None: inst)
    monkeypatch.setattr(guest, "_make_ssh", lambda i: fake)
    monkeypatch.setattr(guest, "_preflight_ssh_guest", lambda *a, **kw: None)
    if forbid_extract:
        monkeypatch.setattr(
            guest,
            "extract_crash",
            lambda *a, **kw: (_ for _ in ()).throw(
                AssertionError("extract_crash must not be called")
            ),
        )
    return fake, inst, serial


def _run_transfer(operation: str, fmt: str, local: str, remote: str) -> int:
    if operation == "push":
        argv = ["--format", fmt, "push", local, remote]
    else:
        argv = ["--format", fmt, "pull", remote, local]
    return cli.main(argv)


@pytest.mark.parametrize("operation", ["push", "pull"])
@pytest.mark.parametrize("fmt", ["text", "json", "ndjson"])
def test_transfer_success_preserves_paths_and_status(
    monkeypatch, tmp_path, capsys, operation, fmt
):
    local = str(tmp_path / "payload.bin")
    remote = "/root/payload.bin"
    (tmp_path / "payload.bin").write_bytes(b"data")
    _install_transfer(monkeypatch, tmp_path, operation=operation)

    rc = _run_transfer(operation, fmt, local, remote)
    out = capsys.readouterr().out

    assert rc == 0
    if fmt == "text":
        if operation == "push":
            assert out.strip() == f"Pushed {local} -> guest:{remote}"
        else:
            assert out.strip() == f"Pulled guest:{remote} -> {local}"
    else:
        if fmt == "ndjson":
            assert len(out.splitlines()) == 1
        payload = json.loads(out)
        assert payload == {
            "ok": True, "vm_id": "xfer-vm", "local": local, "remote": remote,
        }


@pytest.mark.parametrize("fmt", ["text", "json", "ndjson"])
@pytest.mark.parametrize(
    "case", ["implicit", "explicit", "directory", "symlink", "dangling", "hardlink", "dir-link"]
)
def test_pull_refuses_receipt_alias_before_transfer(
    monkeypatch, tmp_path, capsys, fmt, case
):
    monkeypatch.chdir(tmp_path)
    fake, inst, _ = _install_transfer(monkeypatch, tmp_path, operation="pull")
    filename = "run[1].bin"
    dest = tmp_path / filename
    receipt = dest
    local = []
    if case == "explicit":
        dest = tmp_path / "renamed"
        local = [str(dest)]
        receipt = Path("renamed")
    elif case in ("directory", "dir-link"):
        directory = tmp_path / "results"
        directory.mkdir()
        dest = directory / filename
        receipt = dest
        if case == "dir-link":
            Path("link").symlink_to(directory, target_is_directory=True)
            local = ["link"]
        else:
            local = ["results/"]
    elif case in ("symlink", "dangling", "hardlink"):
        receipt = tmp_path / "receipt"
        if case == "hardlink":
            dest.write_bytes(b"previous")
            receipt.hardlink_to(dest)
        else:
            if case == "symlink":
                dest.write_bytes(b"previous")
            receipt.symlink_to(filename)
    previous = dest.read_bytes() if dest.exists() else None

    rc = cli.main([
        "--format", fmt, "pull", "--vm", inst.vm_id, f"/tmp/{filename}", *local,
        "--out", str(receipt),
    ])
    captured = capsys.readouterr()
    assert rc == 1
    assert fake.calls == []
    assert (dest.read_bytes() if dest.exists() else None) == previous
    if fmt == "text":
        assert not captured.out
        assert "--out" in captured.err and "pull destination" in captured.err
    else:
        result = json.loads(captured.out)
        assert result["ok"] is False and result["error_type"] == "SCPFileError"
        assert result["vm_id"] == inst.vm_id
        assert "--out" in result["error"] and "pull destination" in result["error"]
        assert "separate" in result["hint"]


def test_pull_protects_destination_even_from_config_error(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "qmu.toml").write_text("[invalid")
    dest = tmp_path / "protected"
    dest.write_bytes(b"previous")
    Path("download").symlink_to(dest)

    rc = cli.main(["--format", "json", "--out", str(dest), "pull", "/tmp/file", "download"])
    assert rc == 1
    assert json.loads(capsys.readouterr().out)["error_type"] == "SCPFileError"
    assert dest.read_bytes() == b"previous"


@pytest.mark.parametrize("case", ["bind-parent", "different-case", "temp-root", "config-error"])
def test_pull_refuses_missing_alias_before_creating_any_files(
    monkeypatch, tmp_path, capsys, case
):
    monkeypatch.chdir(tmp_path)
    fake, inst, _ = _install_transfer(monkeypatch, tmp_path, operation="pull")
    results = tmp_path / "results"
    receipt = results / "report.bin"
    if case == "bind-parent":
        results.mkdir()
        alias = tmp_path / "alias"
        alias.mkdir()
        # A bind mount has a distinct realpath but the same directory inode.
        stat = Path.stat

        def bound(path, *a, **kw):
            return stat(results if path == alias else path, *a, **kw)

        monkeypatch.setattr(Path, "stat", bound)
        receipt = alias / "report.bin"
    elif case == "different-case":
        results.mkdir()
        receipt = results / "REPORT.bin"
    else:
        monkeypatch.setenv("QMU_TEMP_DIR", str(results))
        if case == "config-error":
            Path("qmu.toml").write_text("[invalid")

    rc = cli.main([
        "--format", "json", "pull", "--vm", inst.vm_id, "/tmp/report.bin", "results",
        "--out", str(receipt),
    ])
    assert rc == 1
    assert json.loads(capsys.readouterr().out)["error_type"] == "SCPFileError"
    assert not fake.calls and not receipt.exists()
    if case in ("temp-root", "config-error"):
        assert not results.exists()


@pytest.mark.parametrize("case", ["success", "partial", "preflight", "uncheckable"])
def test_pull_rechecks_receipt_before_rendering(monkeypatch, tmp_path, capsys, case):
    fake, inst, _ = _install_transfer(monkeypatch, tmp_path, operation="pull")
    dest = tmp_path / "download"
    receipt = tmp_path / "receipt"
    dest.write_bytes(b"previous")

    def download(source, local, **kwargs):
        Path(local).write_bytes(b"guest bytes")
        if case == "uncheckable":
            receipt.symlink_to(receipt)
        else:
            receipt.hardlink_to(dest)
        if case == "partial":
            raise SCPFileError("transfer incomplete")

    def refuse(*a, **kw):
        receipt.hardlink_to(dest)
        raise SCPFileError("refused")

    monkeypatch.setattr(fake, "pull", download)
    if case == "preflight":
        monkeypatch.setattr(guest, "_preflight_ssh_guest", refuse)
    rc = cli.main([
        "--format", "json", "pull", "--vm", inst.vm_id, "/tmp/report.bin", str(dest),
        "--out", str(receipt),
    ])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["error_type"] == "SCPFileError" and "--out" in payload["error"]
    assert dest.read_bytes() == (b"previous" if case == "preflight" else b"guest bytes")


@pytest.mark.parametrize("fmt", ["text", "json", "ndjson"])
def test_pull_separate_receipt_preserves_download(monkeypatch, tmp_path, capsys, fmt):
    monkeypatch.chdir(tmp_path)
    fake, inst, _ = _install_transfer(monkeypatch, tmp_path, operation="pull")
    dest = tmp_path / "run[1].bin"
    receipt = tmp_path / "run1.bin"
    remote = f"/tmp/{dest.name}"

    def download(source, local, **kwargs):
        (Path(local) / Path(source).name).write_bytes(b"\xffpayload\x00")

    monkeypatch.setattr(fake, "pull", download)
    rc = cli.main(["--out", str(receipt), "pull", "--vm", inst.vm_id, remote, "--format", fmt])
    assert rc == 0
    assert dest.read_bytes() == b"\xffpayload\x00"
    assert str(receipt) in capsys.readouterr().out
    if fmt == "text":
        assert receipt.read_text().strip() == f"Pulled guest:{remote} -> ."
    else:
        assert json.loads(receipt.read_text()) == {
            "ok": True, "vm_id": inst.vm_id, "remote": remote, "local": ".",
        }


@pytest.mark.parametrize("fmt", ["text", "json", "ndjson"])
def test_transfer_local_validation_is_exit1_without_crash_claim(
    monkeypatch, tmp_path, capsys, fmt
):
    """A missing local file is the caller's error (1), never transport (4).

    Measured live: `push nonexistent.bin` exited 4 `SSHError` — the class an
    agent reads as "guest unreachable, retry/relaunch", looping on a typo.
    """
    missing = tmp_path / "missing.bin"
    failure = SCPFileError(
        f"Local file not found: {missing}",
        hint=f"Check the local path: ls -l -- {missing}",
    )
    _install_transfer(
        monkeypatch,
        tmp_path,
        operation="push",
        failure=failure,
        forbid_extract=True,
    )

    rc = cli.main(["--format", fmt, "push", str(missing), "/root/"])
    captured = capsys.readouterr()

    assert rc == 1
    if fmt == "text":
        assert captured.out == ""
        assert captured.err == (
            f"[qmu] Error: Local file not found: {missing}\n"
            f"[qmu] Hint: Check the local path: ls -l -- {missing}\n"
        )
        return
    if fmt == "ndjson":
        assert len(captured.out.splitlines()) == 1
    payload = json.loads(captured.out)
    assert payload["ok"] is False
    assert payload["error_type"] == "SCPFileError"
    assert payload["error"] == f"Local file not found: {missing}"
    assert payload["hint"] == f"Check the local path: ls -l -- {missing}"
    # #159: a caller error still names the VM, as the success envelope does.
    assert payload["vm_id"] == "xfer-vm"
    assert "crash" not in payload
    assert "crash_detected" not in payload
    assert "ssh_error" not in payload


def _guest_argv(suggestion, vm_id):
    """Follow a hint through the host shell, qmu's parser and the guest shell."""
    command = shlex.split(suggestion[suggestion.index("qmu exec "):])
    args = cli.build_parser().parse_args(command[1:])
    assert args.vm == vm_id
    return shlex.split(guest._join_exec_command(args.command))


@pytest.mark.parametrize(
    ("operation", "reason", "remote", "target"),
    [
        ("push", "No such file or directory", "/tmp/Jo's folder/", "/tmp/Jo's folder"),
        ("push", "No such file or directory", "--out/sample", "--out"),
        ("push", "No such file or directory", "~/Jo's folder/--out/", "./Jo's folder/--out"),
        ("push", "No such file or directory", "~/payload", "."),
        ("push", "No such file or directory", "~", "."),
        ("push", "No such file or directory", "/tmp/~/payload", "/tmp/~"),
        ("push", "Permission denied", "/root/payload.bin", "/root"),
        ("push", "Not a directory", "bare name", "."),
        ("pull", "No such file or directory", "/tmp/Jo's résumé", "/tmp/Jo's résumé"),
        ("pull", "No such file or directory", "~/Jo's $(date)/--help", "./Jo's $(date)/--help"),
        ("pull", "Permission denied", "~", "."),
        ("pull", "Permission denied", "~//--out", ".//--out"),
        ("pull", "Permission denied", "--help", "--help"),
        ("pull", "Is a directory", "open local sample", "open local sample"),
    ],
)
@pytest.mark.parametrize("fmt", ["json", "ndjson"])
def test_transfer_remote_filesystem_failure_is_operational_exit1(
    monkeypatch, tmp_path, capsys, operation, reason, remote, target, fmt
):
    """scp's file-level refusal on a working connection keeps its wording."""
    local = str(tmp_path / "payload.bin")
    stderr = f'scp: open remote "{remote}": {reason}'
    (tmp_path / "payload.bin").write_bytes(b"data")
    message = f"SCP {operation} failed: {stderr}"
    failure = SCPFileError(message, returncode=1, stderr=stderr)
    _, inst, _ = _install_transfer(
        monkeypatch,
        tmp_path,
        operation=operation,
        initial_serial=PANIC_LOG,
        failure=failure,
        forbid_extract=True,
    )

    inst.vm_id = "-Sam's guest" if operation == "push" else "daily check"
    paths = [local, remote] if operation == "push" else [remote, local]
    rc = cli.main(["--format", fmt, operation, f"--vm={inst.vm_id}", "--", *paths])
    payload = json.loads(capsys.readouterr().out)
    hint = payload.pop("hint")
    assert rc == 1
    assert payload == {
        "ok": False,
        "vm_id": inst.vm_id,
        "error": message,
        "error_type": "SCPFileError",
    }
    inspect, _, followup = hint.partition("; ")
    mode = "-ld" if operation == "push" else "-l"
    assert _guest_argv(inspect, inst.vm_id) == ["ls", mode, "--", target]
    if reason == "Permission denied":
        assert "ownership/mode" in inspect
    if operation == "push" and reason == "No such file or directory":
        assert _guest_argv(followup, inst.vm_id) == ["mkdir", "-p", "--", target]
    elif operation == "pull" and reason != "Is a directory":
        assert "local destination" in followup


@pytest.mark.parametrize(
    ("operation", "local", "reason"),
    [
        ("pull", "./Jo's results/", "Is a directory"),
        ("pull", "--out", "Permission denied"),
        ("pull", "./missing folder/out", "No such file or directory"),
        ("push", "-Jo's input", "Permission denied"),
    ],
)
def test_open_local_points_at_host_not_guest(
    monkeypatch, tmp_path, capsys, operation, local, reason
):
    remote = "/tmp/guest sample"
    stderr = f'scp: open local "{local}": {reason}'
    failure = SCPFileError(f"SCP {operation} failed: {stderr}", returncode=1, stderr=stderr)
    _, inst, _ = _install_transfer(monkeypatch, tmp_path, operation=operation, failure=failure)
    paths = [local, remote] if operation == "push" else [remote, local]
    rc = cli.main(["--format", "json", operation, "--", *paths])
    payload = json.loads(capsys.readouterr().out)

    assert rc == 1
    assert payload["error_type"] == "SCPFileError"
    assert payload["vm_id"] == inst.vm_id
    assert payload["error"] == str(failure)
    hint = payload["hint"]
    assert "qmu exec" not in hint and remote not in hint
    assert ("local destination" if operation == "pull" else "local source") in hint
    mode = "-ld" if operation == "pull" else "-l"
    assert shlex.split(hint.split(": ", 1)[1]) == ["ls", mode, "--", local]


@pytest.mark.parametrize("operation", ["push", "pull"])
def test_transfer_protocol_failure_stays_exit4_even_when_fresh_crash_exists(
    monkeypatch, tmp_path, capsys, operation
):
    local = str(tmp_path / "payload.bin")
    remote = "/root/payload.bin"
    (tmp_path / "payload.bin").write_bytes(b"data")
    failure = SSHError(
        f"SCP {operation} failed: protocol error",
        returncode=1,
        stderr="protocol error",
    )
    _install_transfer(
        monkeypatch,
        tmp_path,
        operation=operation,
        append_text=PANIC_LOG,
        failure=failure,
        forbid_extract=True,
    )

    rc = _run_transfer(operation, "json", local, remote)
    payload = json.loads(capsys.readouterr().out)

    assert rc == 4
    assert payload["ok"] is False
    assert payload["error_type"] == "SSHError"
    assert "crash" not in payload
    assert "crash_detected" not in payload


@pytest.mark.parametrize("operation", ["push", "pull"])
def test_transfer_rc255_without_marker_is_ordinary_exit4(
    monkeypatch, tmp_path, capsys, operation
):
    local = str(tmp_path / "payload.bin")
    remote = "/root/payload.bin"
    (tmp_path / "payload.bin").write_bytes(b"data")
    stderr = "scp: Connection closed"
    failure = SSHError(
        f"SCP {operation} failed: {stderr}",
        returncode=255,
        stderr=stderr,
    )
    _install_transfer(
        monkeypatch,
        tmp_path,
        operation=operation,
        append_text=PANIC_LOG,
        failure=failure,
        forbid_extract=True,
    )

    rc = _run_transfer(operation, "json", local, remote)
    payload = json.loads(capsys.readouterr().out)

    assert rc == 4
    assert payload["ok"] is False
    assert payload["error_type"] == "SSHError"
    assert "crash" not in payload
    assert "crash_detected" not in payload


@pytest.mark.parametrize("operation", ["push", "pull"])
def test_transfer_timeout_is_exit4_without_crash_claim(
    monkeypatch, tmp_path, capsys, operation
):
    local = str(tmp_path / "payload.bin")
    remote = "/root/payload.bin"
    (tmp_path / "payload.bin").write_bytes(b"data")
    if operation == "push":
        message = f"SCP push timed out after 30s: {local} -> {remote}"
    else:
        message = f"SCP pull timed out after 30s: {remote} -> {local}"
    failure = SSHError(message)
    _install_transfer(
        monkeypatch,
        tmp_path,
        operation=operation,
        failure=failure,
        forbid_extract=True,
    )

    rc = _run_transfer(operation, "json", local, remote)
    payload = json.loads(capsys.readouterr().out)

    assert rc == 4
    assert payload["ok"] is False
    assert payload["error_type"] == "SSHError"
    assert "crash" not in payload
    assert "crash_detected" not in payload


@pytest.mark.parametrize("operation", ["push", "pull"])
@pytest.mark.parametrize("fmt", ["json", "ndjson"])
def test_transfer_transport_loss_with_fresh_crash_is_exit3(
    monkeypatch, tmp_path, capsys, operation, fmt
):
    local = str(tmp_path / "payload.bin")
    remote = "/root/payload.bin"
    (tmp_path / "payload.bin").write_bytes(b"data")
    failure = SSHError(
        f"SCP {operation} failed: mux failed: Broken pipe",
        returncode=255,
        stderr="mux failed: Broken pipe",
    )
    _install_transfer(
        monkeypatch,
        tmp_path,
        operation=operation,
        initial_serial="boot ok\n",
        append_text=PANIC_LOG,
        failure=failure,
    )

    rc = _run_transfer(operation, fmt, local, remote)
    out = capsys.readouterr().out
    if fmt == "ndjson":
        assert len(out.splitlines()) == 1
    payload = json.loads(out)

    assert rc == 3
    assert payload["ok"] is False
    assert payload["ssh_error"] is True
    assert payload["crash_detected"] is True
    assert payload["operation"] == operation
    assert payload["local"] == local
    assert payload["remote"] == remote
    assert "panic" in payload["crash"].lower()
    assert "qmu crash" in payload["hint"]


@pytest.mark.parametrize("operation", ["push", "pull"])
@pytest.mark.parametrize("fmt", ["json", "ndjson"])
def test_transfer_transport_loss_without_fresh_crash_is_exit4(
    monkeypatch, tmp_path, capsys, operation, fmt
):
    local = str(tmp_path / "payload.bin")
    remote = "/root/payload.bin"
    (tmp_path / "payload.bin").write_bytes(b"data")
    failure = SSHError(
        f"SCP {operation} failed: mux failed: Broken pipe",
        returncode=255,
        stderr="mux failed: Broken pipe",
    )
    _install_transfer(
        monkeypatch,
        tmp_path,
        operation=operation,
        initial_serial="boot ok\n",
        append_text="",
        failure=failure,
    )

    rc = _run_transfer(operation, fmt, local, remote)
    out = capsys.readouterr().out
    payload = json.loads(out)

    assert rc == 4
    assert payload["ok"] is False
    assert payload["ssh_error"] is True
    assert payload["crash_detected"] is False
    assert payload["crash"] is None
    assert "qmu log --vm xfer-vm --tail 100" in payload["hint"]


@pytest.mark.parametrize("operation", ["push", "pull"])
def test_transfer_transport_loss_ignores_stale_precommand_crash(
    monkeypatch, tmp_path, capsys, operation
):
    local = str(tmp_path / "payload.bin")
    remote = "/root/payload.bin"
    (tmp_path / "payload.bin").write_bytes(b"data")
    failure = SSHError(
        f"SCP {operation} failed: mux failed: Broken pipe",
        returncode=255,
        stderr="mux failed: Broken pipe",
    )
    _install_transfer(
        monkeypatch,
        tmp_path,
        operation=operation,
        initial_serial=PANIC_LOG,
        append_text="",
        failure=failure,
    )

    rc = _run_transfer(operation, "json", local, remote)
    out = capsys.readouterr().out
    payload = json.loads(out)

    assert rc == 4
    assert payload["ok"] is False
    assert payload["ssh_error"] is True
    assert payload["crash_detected"] is False
    assert payload["crash"] is None
    assert "panic" not in out.lower()
    assert "Fatal exception" not in out


@pytest.mark.parametrize("operation", ["push", "pull"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_watcher_abort_on_a_fresh_panic_is_exit3_with_the_report(
    monkeypatch, tmp_path, capsys, operation, fmt
):
    """Measured live (#89): a sysrq panic 0.8 s into a 2 GiB push aborted scp
    within a second — and `push` exited 4 `SSHAborted` with no report, while
    the concurrent `exec` was 3 and `qmu crash` returned the panic. The
    watcher's exception carries no returncode, and the handler only knew the
    rc-255-plus-marker shape of a lost transport."""
    local = str(tmp_path / "payload.bin")
    remote = "/root/payload.bin"
    (tmp_path / "payload.bin").write_bytes(b"data")
    failure = SSHAborted(f"SCP {operation} aborted by qmu: {local} -> {remote}")
    _install_transfer(
        monkeypatch, tmp_path, operation=operation, append_text=PANIC_LOG, failure=failure,
    )

    rc = _run_transfer(operation, fmt, local, remote)
    captured = capsys.readouterr()

    assert rc == 3
    if fmt == "text":
        assert f"SCP transport lost during {operation}" in captured.out
        assert "Kernel panic - not syncing" in captured.out
        return
    payload = json.loads(captured.out)
    assert payload["ok"] is False
    assert payload["ssh_error"] is True
    assert payload["crash_detected"] is True
    assert "Kernel panic - not syncing" in payload["crash"]
    assert payload["operation"] == operation
    assert payload["vm_id"] == "xfer-vm"
    assert "qmu crash" in payload["hint"]


@pytest.mark.parametrize("operation", ["push", "pull"])
def test_watcher_abort_on_a_halted_vcpu_is_the_paused_envelope(
    monkeypatch, tmp_path, capsys, operation
):
    local = str(tmp_path / "payload.bin")
    remote = "/root/payload.bin"
    (tmp_path / "payload.bin").write_bytes(b"data")
    failure = SSHAborted(f"SCP {operation} aborted by qmu: {local} -> {remote}")
    _install_transfer(monkeypatch, tmp_path, operation=operation, failure=failure)
    monkeypatch.setattr(guest, "_qmp_stopped_status", lambda inst: "debug")

    rc = _run_transfer(operation, "json", local, remote)
    payload = json.loads(capsys.readouterr().out)

    assert rc == 1
    assert payload["guest_state"] == "paused"
    assert payload["qemu_status"] == "debug"
    assert payload["crash_detected"] is False
    assert payload["ssh_error"] is False
    assert payload["operation"] == operation


@pytest.mark.parametrize("operation", ["push", "pull"])
def test_watcher_abort_with_a_stale_panic_only_stays_infra(
    monkeypatch, tmp_path, capsys, operation
):
    """No returncode, a vCPU that runs, and no panic since the transfer
    started: nothing explains the abort, so it is the infra class, not a
    crash claim built on a pre-transfer report."""
    local = str(tmp_path / "payload.bin")
    remote = "/root/payload.bin"
    (tmp_path / "payload.bin").write_bytes(b"data")
    failure = SSHAborted(f"SCP {operation} aborted by qmu: {local} -> {remote}")
    _install_transfer(
        monkeypatch, tmp_path, operation=operation, initial_serial=PANIC_LOG,
        failure=failure, forbid_extract=True,
    )

    rc = _run_transfer(operation, "json", local, remote)
    payload = json.loads(capsys.readouterr().out)

    assert rc == 4
    assert payload["error_type"] == "SSHAborted"
    assert "crash_detected" not in payload


@pytest.mark.parametrize("operation", ["push", "pull"])
def test_transfer_json_ndjson_semantic_parity(monkeypatch, tmp_path, capsys, operation):
    local = str(tmp_path / "payload.bin")
    remote = "/root/payload.bin"
    (tmp_path / "payload.bin").write_bytes(b"data")

    cases = [
        ("success", "", None),
        (
            "ordinary",
            "",
            SSHError(
                f"SCP {operation} failed: No such file or directory",
                returncode=1,
                stderr="No such file or directory",
            ),
        ),
        (
            "transport_crash",
            PANIC_LOG,
            SSHError(
                f"SCP {operation} failed: Broken pipe",
                returncode=255,
                stderr="Broken pipe",
            ),
        ),
        (
            "transport_no_crash",
            "",
            SSHError(
                f"SCP {operation} failed: Broken pipe",
                returncode=255,
                stderr="Broken pipe",
            ),
        ),
    ]

    for name, append_text, failure in cases:
        payloads = {}
        rcs = {}
        for fmt in ("json", "ndjson"):
            # Fresh fixture per format
            sub = tmp_path / f"{operation}-{name}-{fmt}"
            sub.mkdir()
            local_fmt = str(sub / "payload.bin")
            (sub / "payload.bin").write_bytes(b"data")
            _install_transfer(
                monkeypatch,
                sub,
                operation=operation,
                append_text=append_text,
                failure=failure,
            )
            rcs[fmt] = _run_transfer(operation, fmt, local_fmt, remote)
            out = capsys.readouterr().out
            if fmt == "ndjson":
                assert len(out.splitlines()) == 1
            payloads[fmt] = json.loads(out)
            assert (rcs[fmt] == 0) is payloads[fmt]["ok"]

        # Normalize local paths which differ per format fixture
        for fmt in ("json", "ndjson"):
            if "local" in payloads[fmt]:
                payloads[fmt] = {**payloads[fmt], "local": "<local>"}
        assert payloads["json"] == payloads["ndjson"]
        assert rcs["json"] == rcs["ndjson"]
