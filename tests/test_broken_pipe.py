"""A closed stdout reader is not an operation failure (#208).

`qmu … | head -1` with the reader gone used to print `[qmu] Error: [Errno 32]
Broken pipe` and exit 4 (infra) after the command had done its work. These
run the real CLI in a subprocess whose stdout is a pipe with no reader, the
only way to get a real EPIPE on fd 1.
"""

from __future__ import annotations

import errno
import json
import os
import subprocess
import sys

import pytest


def _run_into_widowed_pipe(*argv: str) -> subprocess.CompletedProcess:
    read_end, write_end = os.pipe()
    os.close(read_end)
    try:
        return subprocess.run(
            [sys.executable, "-m", "qmu", *argv],
            stdout=write_end, stderr=subprocess.PIPE, timeout=60,
        )
    finally:
        os.close(write_end)


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_success_keeps_exit_zero_and_writes_no_error(fmt):
    proc = _run_into_widowed_pipe("--format", fmt, "version")
    assert proc.returncode == 0
    assert proc.stderr == b""


def test_a_failed_operation_keeps_its_own_code_not_infra():
    proc = _run_into_widowed_pipe("--format", "json", "status", "--vm", "no-such-vm")
    assert proc.returncode == 1
    assert b"Broken pipe" not in proc.stderr


def test_a_usage_error_keeps_exit_2_without_a_traceback():
    proc = _run_into_widowed_pipe("--format", "json", "status", "--bogus")
    assert proc.returncode == 2
    assert b"Traceback" not in proc.stderr


def test_closed_reader_does_not_mask_failed_artifact_write(tmp_path):
    proc = _run_into_widowed_pipe("--format", "json", "--out", str(tmp_path), "version")
    assert proc.returncode == 4
    assert proc.stderr == b""


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="requires /dev/full")
@pytest.mark.parametrize("unbuffered", [False, True])
@pytest.mark.parametrize("fmt, argv", [
    ("text", ["version"]),
    ("json", ["version"]),
    ("ndjson", ["version"]),
    ("json", ["status", "--vm", "missing"]),
    ("ndjson", ["status", "--vm", "missing"]),
])
def test_full_stdout_preserves_completed_artifact(tmp_path, unbuffered, fmt, argv):
    # Buffered Python fails at flush; -u fails at write. Neither may retry
    # the pointer, overwrite the file or fail again at interpreter shutdown.
    out = tmp_path / "result"
    env = os.environ.copy()
    env.pop("PYTHONUNBUFFERED", None)
    cmd = [sys.executable]
    if unbuffered:
        cmd.append("-u")
    with open("/dev/full", "wb") as full:
        proc = subprocess.run(
            [*cmd, "-m", "qmu", "--format", fmt, "--out", str(out), *argv],
            stdout=full, stderr=subprocess.PIPE, env=env, timeout=10,
        )

    assert proc.returncode == 4
    assert len(proc.stderr.splitlines()) == 1
    assert b"stdout" in proc.stderr and os.fsencode(out) in proc.stderr
    assert f"Errno {errno.ENOSPC}".encode() in proc.stderr
    if fmt == "text":
        assert out.read_text().startswith("qmu ")
    else:
        stored = json.loads(out.read_text())
        if argv == ["version"]:
            assert stored["ok"] is True and stored["version"]
        else:
            assert stored["ok"] is False and stored["error_type"] == "QMUError"
            assert "missing" in stored["error"] and stored["hint"]


def test_closed_stdout_preserves_completed_error_artifact(tmp_path):
    out = tmp_path / "result"
    proc = _run_into_widowed_pipe(
        "--format", "json", "--out", str(out), "status", "--vm", "missing",
    )
    assert proc.returncode == 1
    assert proc.stderr == b""
    assert json.loads(out.read_text())["error_type"] == "QMUError"
