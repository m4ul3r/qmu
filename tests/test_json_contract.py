"""The universal JSON result contract (task contract).

When --format != text, EVERY command's result is a JSON OBJECT containing
"ok": <bool>:

  * success  -> {"ok": true, ...}
  * error    -> {"ok": false, "error": "<message>", "error_type": "<ExcClass>"}
               emitted to STDOUT, with the exit code from the one-true map.

Text mode is unchanged: errors stay on STDERR as "[qmu] Error: ...".

These tests are deliberately VM-free. The error-envelope tests trigger a real
QMUError on the common path (`qmu status` with no running VM -> choose_instance
raises QMUError); the autouse isolate_qmu_env fixture (conftest.py) guarantees
there are no instances. The universal-ok test parametrizes representative
commands that produce a JSON SUCCESS result without a VM.

Findings exercised: H3 (JSON error contract) / universal-ok / M2.
"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from qmu import cli, output
from qmu.commands import lifecycle
from qmu.instance import QMUError


# --- error envelope: QMUError under --format json --------------------------

def test_qmu_error_json_emits_ok_false_envelope_on_stdout(capsys):
    """`qmu status --format json` with no VM -> QMUError -> a parseable JSON
    object on STDOUT with ok:false/error/error_type, exit 1.

    (Per the map, an operation failure such as 'no VM' is exit 1. The point of
    this test is the JSON ENVELOPE shape on the common error path, which the old
    code emitted as plain text + exit 2 even under --format json.)"""
    rc = cli.main(["--format", "json", "status"])
    captured = capsys.readouterr()
    # stdout must be a JSON object, not the plain "[qmu] Error" text.
    payload = json.loads(captured.out)
    assert payload["ok"] is False
    assert payload["error_type"] == "QMUError"
    assert payload["error"]  # non-empty message
    assert "No running VMs" in payload["error"]
    # the JSON envelope goes to stdout; stderr is not the carrier under json mode
    assert "{" not in captured.err
    assert rc != 0


def test_qmu_error_text_mode_goes_to_stderr(capsys):
    """Text mode keeps the existing behavior: '[qmu] Error: ...' on STDERR, and
    stdout is NOT a JSON envelope."""
    rc = cli.main(["status"])
    captured = capsys.readouterr()
    assert "[qmu] Error:" in captured.err
    assert "No running VMs" in captured.err
    # no JSON envelope on stdout in text mode
    assert captured.out.strip() == "" or "ok" not in captured.out
    assert rc != 0


def test_qmp_error_json_carries_error_type(monkeypatch, capsys):
    """A QMPError escaping a handler under --format json -> ok:false envelope
    with error_type 'QMPError'."""
    from qmu.qmp import QMPError

    def boom(vm=None):
        raise QMPError("qmp socket vanished")

    monkeypatch.setattr(lifecycle, "choose_instance", boom)
    rc = cli.main(["--format", "json", "status"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["error_type"] == "QMPError"
    assert "qmp socket vanished" in payload["error"]
    assert rc != 0


def test_ssh_error_json_carries_error_type(monkeypatch, capsys):
    """An SSHError escaping a handler under --format json -> ok:false envelope
    with error_type 'SSHError'."""
    from qmu.ssh import SSHError

    def boom(vm=None):
        raise SSHError("ssh transport gone")

    monkeypatch.setattr(lifecycle, "choose_instance", boom)
    rc = cli.main(["--format", "json", "status"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["error_type"] == "SSHError"
    assert "ssh transport gone" in payload["error"]
    assert rc != 0


# --- universal ok on the SUCCESS path --------------------------------------

# Representative commands that produce a JSON success result WITHOUT a VM. Each
# must emit a JSON object carrying "ok" (the single success predicate an agent
# can rely on across every command).
_UNIVERSAL_OK_CMDS = [
    pytest.param(["--format", "json", "list"], id="list-empty"),
    pytest.param(["--format", "json", "config", "show"], id="config-show"),
    pytest.param(["--format", "json", "config", "path"], id="config-path"),
    pytest.param(["--format", "json", "version"], id="version"),
    pytest.param(["--format", "json", "doctor"], id="doctor"),
]


@pytest.mark.parametrize("argv", _UNIVERSAL_OK_CMDS)
def test_success_json_results_carry_ok(argv, capsys):
    """Every representative --format json SUCCESS result is a JSON object with an
    'ok' key. These run with no VM so they are deterministic."""
    cli.main(argv)
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert isinstance(payload, dict), f"{argv} did not emit a JSON object: {out!r}"
    assert "ok" in payload, f"{argv} result missing 'ok': {payload!r}"
    assert isinstance(payload["ok"], bool)


def test_qmu_error_ndjson_is_one_false_record(capsys):
    rc = cli.main(["--format", "ndjson", "status"])
    lines = capsys.readouterr().out.splitlines()

    assert rc == 1
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["ok"] is False
    assert payload["error_type"] == "QMUError"


def test_qmu_error_forced_out_envelope_preserves_false_status(tmp_path, capsys):
    out = tmp_path / "error.json"

    rc = cli.main(["--format", "json", "--out", str(out), "status"])

    envelope = json.loads(capsys.readouterr().out)
    stored = json.loads(out.read_text())
    assert rc == 1
    assert envelope["ok"] is False
    assert stored["ok"] is False
    assert stored["error_type"] == "QMUError"


def test_qmu_error_ndjson_spill_envelope_preserves_false_status(monkeypatch, capsys):
    def boom(vm=None):
        raise QMUError("x" * 50000)

    monkeypatch.setattr(lifecycle, "choose_instance", boom)
    rc = cli.main(["--format", "ndjson", "status"])

    lines = capsys.readouterr().out.splitlines()
    assert rc == 1
    assert len(lines) == 1
    envelope = json.loads(lines[0])
    assert envelope["ok"] is False
    stored = json.loads(Path(envelope["artifact_path"]).read_text())
    assert stored["ok"] is False


@pytest.mark.parametrize("fmt", ["json", "ndjson"])
@pytest.mark.parametrize("argv, operation_exit", [
    (["version"], 0),
    (["status", "--vm", "missing"], 1),
])
def test_directory_out_reports_original_outcome_inline(
    fmt, argv, operation_exit, tmp_path, capsys
):
    rc = cli.main(["--format", fmt, "--out", str(tmp_path), *argv])

    captured = capsys.readouterr()
    assert rc == 4
    assert "Traceback" not in captured.err
    if fmt == "ndjson":
        assert len(captured.out.splitlines()) == 1
    failure = json.loads(captured.out)
    assert failure["ok"] is False
    assert failure["error_type"] == "OutputDeliveryError"
    assert str(tmp_path) in failure["error"]
    assert "--out" in failure["hint"] and "before retrying" in failure["hint"]
    assert failure["dispatched"] is True
    assert failure["operation_exit"] == operation_exit
    assert "artifact_path" not in failure
    if operation_exit:
        assert failure["operation_error_type"] == "QMUError"
        assert "missing" in failure["operation_error"]
        assert failure["operation_hint"]


def test_invalid_out_parent_preserves_pre_dispatch_config_failure(tmp_path, capsys):
    config = tmp_path / "bad.toml"
    config.write_text("[invalid\n")
    rc = cli.main([
        "status", "--config", str(config), "--format", "json", "--out", str(config / "result"),
    ])

    assert rc == 4
    failure = json.loads(capsys.readouterr().out)
    assert failure["error_type"] == "OutputDeliveryError"
    assert failure["dispatched"] is False
    assert failure["operation_exit"] == 1
    assert failure["operation_error_type"] == "ConfigError"
    assert "bad.toml" in failure["operation_error"]
    assert config.read_text() == "[invalid\n"


def test_transient_write_failure_does_not_overwrite_report_with_error(
    monkeypatch, tmp_path, capsys
):
    out = tmp_path / "report.json"
    out.write_text("last good report")
    write_bytes = Path.write_bytes
    failed = False

    def fail_once(path, data):
        nonlocal failed
        if path == out and not failed:
            failed = True
            raise OSError("write failed")
        return write_bytes(path, data)

    monkeypatch.setattr(Path, "write_bytes", fail_once)
    rc = cli.main(["version", "--format", "json", "--out", str(out)])

    assert rc == 4
    failure = json.loads(capsys.readouterr().out)
    assert "write failed" in failure["error"]
    assert failure["operation_exit"] == 0
    assert out.read_text() == "last good report"


@pytest.mark.parametrize("fmt", ["json", "ndjson"])
def test_stderr_failure_keeps_one_pointer_and_original_artifact(fmt, tmp_path, monkeypatch, capsys):
    class FailedStderr(io.StringIO):
        def write(self, text):
            raise OSError("cannot write warning")

    monkeypatch.setenv("QMU_CONFIG_DIR", str(tmp_path))
    (tmp_path / "config.toml").write_text("[invalid\n")
    out = tmp_path / "result"
    with monkeypatch.context() as patch:
        patch.setattr(sys, "stderr", FailedStderr())
        rc = cli.main(["--format", fmt, "--out", str(out), "status", "--vm", "missing"])

    assert rc == 4
    pointer = json.loads(capsys.readouterr().out)
    assert pointer["artifact_path"] == str(out)
    stored = json.loads(out.read_text())
    assert stored["error_type"] == pointer["error_type"] == "QMUError"
    assert "missing" in stored["error"]
    assert stored["warnings"][0].startswith("ignoring global config:")


@pytest.mark.parametrize("fmt", ["json", "ndjson"])
@pytest.mark.parametrize("command, operation_exit", [("version", 0), ("status", 1)])
def test_rejected_spill_marker_keeps_original_outcome(
    fmt, command, operation_exit, monkeypatch, tmp_path, capsys
):
    # Force both small results to spill outside the marker's allowed root,
    # as when a date directory points elsewhere.
    monkeypatch.setenv("QMU_TEMP_DIR", str(tmp_path))
    outside = tmp_path / "outside"
    monkeypatch.setattr(output, "spill_root", lambda: outside)
    monkeypatch.setattr(output, "_estimate_tokens", lambda rendered: 50000)

    rc = cli.main(["--format", fmt, command])

    captured = capsys.readouterr()
    assert rc == 4
    assert "Traceback" not in captured.err
    if fmt == "ndjson":
        assert len(captured.out.splitlines()) == 1
    failure = json.loads(captured.out)
    assert failure["ok"] is False
    assert failure["error_type"] == "OutputDeliveryError"
    assert "spill artifact must be under" in failure["error"]
    assert failure["operation_exit"] == operation_exit
    assert "artifact_path" not in failure
    assert not any(path.is_file() for path in outside.rglob("*"))
    if operation_exit:
        assert failure["operation_error_type"] == "QMUError"
        assert "No running VMs" in failure["operation_error"]


def test_failed_automatic_spill_bounds_error_and_keeps_warnings(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("QMU_TEMP_DIR", str(tmp_path))
    (tmp_path / "spills").write_text("not a directory")
    monkeypatch.setenv("QMU_CONFIG_DIR", str(tmp_path))
    (tmp_path / "config.toml").write_text("[invalid\n")

    def boom(vm=None):
        raise QMUError("operation failed: " + "x" * 50000, vm_id="lost", hint="y" * 50000)

    monkeypatch.setattr(lifecycle, "choose_instance", boom)
    rc = cli.main(["--format", "ndjson", "status"])

    captured = capsys.readouterr()
    assert rc == 4
    assert len(captured.out) < 4096
    failure = json.loads(captured.out)
    assert failure["error_type"] == "OutputDeliveryError"
    assert "QMU_TEMP_DIR" in failure["hint"]
    assert failure["operation_error"].startswith("operation failed: ")
    assert failure["operation_hint"].startswith("y")
    assert failure["vm_id"] == "lost"
    assert failure["warnings"][0].startswith("ignoring global config:")
    assert captured.err.count("ignoring global config:") == 1
    assert "Traceback" not in captured.err


@pytest.mark.parametrize("fmt", ["json", "ndjson"])
def test_writable_out_keeps_success_pointer_and_full_artifact(fmt, tmp_path, capsys):
    out = tmp_path / "new" / f"version.{fmt}"
    rc = cli.main(["--format", fmt, "--out", str(out), "version"])

    assert rc == 0
    pointer = json.loads(capsys.readouterr().out)
    assert pointer["ok"] is True
    assert pointer["artifact_path"] == str(out)
    stored = json.loads(out.read_text())
    assert stored["ok"] is True and stored["version"]
