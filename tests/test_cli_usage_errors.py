"""Usage errors (exit 2) honor --format like every other error path.

`qmu --help` promises that every error path emits `{"ok": false, ...}` under
--format json|ndjson, but argparse printed usage text to stderr and left
stdout empty — the one error class an agent branching on the envelope could
not parse. The parser now raises instead of exiting, and `cli.main` renders
the usage error per format while keeping argparse's exit (SystemExit 2) and
its text-mode output.
"""

from __future__ import annotations

import json
import threading

import pytest

from qmu import cli


def _run(argv, capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(argv)
    out, err = capsys.readouterr()
    return exit_info.value.code, out, err


@pytest.mark.parametrize("argv", [
    ["wait", "--vm", "absent"],
    ["wait", "--vm", "absent", "--pattern", "done"],
    ["exec", "--vm", "absent", "true"],
    ["run", "--name", "absent", "--no-replace", "true"],
    ["compile", "--vm", "absent", "--run", "missing.c"],
])
@pytest.mark.parametrize("limit", ["nan", "inf", "-inf", "-1", "1e100", str(threading.TIMEOUT_MAX)])
def test_unusable_timeout_cannot_dispatch_or_truncate_output(argv, limit, tmp_path, capsys):
    dest = tmp_path / "previous"
    dest.write_bytes(b"preserved")
    code, out, err = _run([*argv, "--out", str(dest), f"--timeout={limit}", "--format=json"], capsys)
    assert code == 2 and not err
    data = json.loads(out)
    assert data["error_type"] == "UsageError" and "--timeout" in data["error"]
    assert dest.read_bytes() == b"preserved"


@pytest.mark.parametrize("command", [["launch"], ["run", "true"]])
@pytest.mark.parametrize("limit", ["-1", "9" * 400])
def test_unusable_ssh_deadline_is_a_usage_error(command, limit, capsys):
    code, out, _ = _run(["--format=json", *command, "--ssh-timeout", limit], capsys)
    assert code == 2 and "--ssh-timeout" in json.loads(out)["error"]


@pytest.mark.parametrize("argv", [
    ["cache", "du"], ["cache", "ls"], ["prune", "--runtime"],
    ["prune", "--vm", "absent", "--dry-run"], ["prune", "--build-residue", "--dry-run"],
])
@pytest.mark.parametrize("age", ["nan", "inf", "-inf", "1e999"])
def test_nonfinite_age_rejected_at_parse_time(argv, age, capsys):
    code, out, err = _run(["--format=ndjson", *argv, f"--older-than={age}"], capsys)
    assert code == 2 and not err
    data = json.loads(out)
    assert data["error_type"] == "UsageError" and "--older-than" in data["error"]


@pytest.mark.parametrize("argv", [
    ["--out", "", "--version"], ["--out=", "version"], ["version", "--out", ""],
    ["exec", "--vm", "missing", "--out=", "true"],
    ["dmesg", "--vm", "missing", "--out", ""],
    ["run", "--out", "", "--no-replace", "--name", "missing", "true"],
    ["compile", "--run", "missing.c", "--out="], ["config", "init", "--out="],
    ["prune", "--vm", "missing", "--out="], ["cache", "du", "--ou="],
])
@pytest.mark.parametrize("fmt", ["text", "json", "ndjson"])
def test_empty_output_is_never_an_implicit_stdout(argv, fmt, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out, err = _run(["--format", fmt, *argv], capsys)
    assert code == 2 and not (tmp_path / "qmu.toml").exists()
    if fmt == "text":
        assert not out and "--out" in err and "non-empty" in err
    else:
        data = json.loads(out)
        assert not err and data["error_type"] == "UsageError"
        assert "--out" in data["error"] and "non-empty" in data["error"]


def test_text_mode_usage_error_is_unchanged(capsys):
    code, out, err = _run(["launch", "--bogus"], capsys)

    assert code == 2
    assert out == ""
    assert err.startswith("usage: qmu")
    assert err.rstrip().endswith("qmu: error: unrecognized arguments: --bogus")


@pytest.mark.parametrize("fmt", ["json", "ndjson"])
def test_usage_error_emits_envelope_under_json_formats(fmt, capsys):
    code, out, err = _run(["launch", "--bogus", "--format", fmt], capsys)

    assert code == 2
    assert err == ""
    payload = json.loads(out)
    assert payload == {
        "ok": False,
        "error": "unrecognized arguments: --bogus",
        "error_type": "UsageError",
        "usage": payload["usage"],
        # #74: every ok:false envelope carries a hint; a usage error with no
        # specific one points at the subcommand's help.
        "hint": "qmu launch --help",
    }
    assert payload["usage"].startswith("usage: qmu")
    if fmt == "ndjson":
        assert out.count("\n") == 1


def test_subparser_usage_error_names_the_subcommand(capsys):
    """Errors raised by a subparser (missing required flag) carry that
    subparser's usage, not the root's."""
    code, out, _ = _run(["--format", "json", "kbase"], capsys)

    assert code == 2
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["error_type"] == "UsageError"
    assert "--symbols" in payload["error"]
    assert payload["usage"].startswith("usage: qmu kbase")


def test_format_after_subcommand_and_in_equals_form_are_both_seen(capsys):
    code, out, _ = _run(["version", "--bogus", "--format=json"], capsys)

    assert code == 2
    assert json.loads(out)["error_type"] == "UsageError"


@pytest.mark.parametrize("argv", [
    ["log", "--f", "--format=json"],
    ["--format=json", "launch", "--fo", "text"],
    ["--format=text", "--fo=json", "launch", "--fo=text"],
    ["--f=json", "rootfs", "rm", "--fo=text"],
    ["log", "--f=text", "--fo", "ndjson"],
    ["launch", "--fo", "--format", "json", "--", "--format=text"],
])
def test_ambiguous_prefix_neither_selects_nor_hides_the_renderer(argv, capsys):
    code, out, err = _run(argv, capsys)
    assert code == 2 and not err
    payload = json.loads(out)
    assert payload["error_type"] == "UsageError"
    assert "ambiguous option" in payload["error"]
    assert "--format" in payload["error"]


def test_ambiguous_format_prefix_alone_keeps_text(capsys):
    code, out, err = _run(["log", "--f=json"], capsys)
    assert code == 2 and not out
    assert "ambiguous option" in err


def test_format_after_double_dash_is_a_guest_argument(capsys):
    """`run ... -- cmd --format json` hands --format to the guest; a usage
    error there must stay text."""
    code, out, err = _run(
        ["run", "--bogus", "--", "true", "--format", "json"], capsys
    )

    assert code == 2
    assert out == ""
    assert "qmu: error: unrecognized arguments: --bogus" in err


def test_push_help_explains_directory_and_filename_destinations(capsys):
    code, out, err = _run(["push", "--help"], capsys)
    assert code == 0 and not err
    help_text = " ".join(out.split())
    assert "with or without a trailing slash" in help_text
    assert "a trailing slash requires a directory" in help_text
    assert "To rename the file" in help_text


def test_guest_command_dash_words_get_a_hint_in_text_and_json(capsys):
    """`qmu exec uname -a` is "unrecognized arguments: -a"; the hint names the
    two working forms. Other subcommands' usage errors fall back to the
    `<prog> --help` default (#74) and print no hint line in text mode."""
    code, out, err = _run(["exec", "--vm", "x", "uname", "-a"], capsys)
    assert code == 2
    assert "Hint: quote the guest command" in err and "qmu exec -- uname -a" in err
    hint = err.splitlines()[-1]
    assert out == ""
    assert err.rstrip().endswith(f"qmu: error: unrecognized arguments: -a\n{hint}")

    code, out, _ = _run(["--vm", "x", "exec", "uname", "-a", "--format", "json"], capsys)
    assert code == 2
    payload = json.loads(out)
    assert payload["error"] == "unrecognized arguments: -a"
    assert payload["hint"] == hint

    code, out, err = _run(["launch", "--bogus", "--format", "json"], capsys)
    assert code == 2
    assert json.loads(out)["hint"] == "qmu launch --help"
    code, out, err = _run(["kbase", "--format", "json"], capsys)
    assert code == 2
    assert json.loads(out)["hint"] == "qmu kbase --help"
    code, _, err = _run(["launch", "--bogus"], capsys)
    assert code == 2
    assert "Hint" not in err and "--help" not in err.splitlines()[-1]


@pytest.mark.parametrize("verb", ["exec", "run"])
@pytest.mark.parametrize("flag,value", [("--timeout", "3"), ("--user", "nobody")])
def test_interleaved_guest_flag_error_explains_placement(verb, flag, value, capsys):
    code, out, err = _run(["--format", "json", verb, "printf", flag, value, "hello"], capsys)
    assert code == 2 and not err
    data = json.loads(out)
    assert data["error_type"] == "UsageError" and "hello" in data["error"]
    assert "before or after the whole command" in data["hint"]
    assert "not between its arguments" in data["hint"]
    assert f"qmu {verb} -- uname -a" in data["hint"]


def test_missing_subcommand_under_json_is_an_envelope(capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--format", "json"])
    out, _ = capsys.readouterr()

    assert exit_info.value.code == 2
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["error_type"] == "UsageError"
    assert payload["error"] == "a subcommand is required"


@pytest.mark.parametrize("group", ["config", "snapshot", "rootfs", "cache", "daemon", "mcp", "skill"])
def test_missing_group_action_uses_that_groups_help(group, capsys):
    code, help_text, err = _run(["--format", "json", group, "--help"], capsys)
    assert code == 0 and err == "" and help_text.startswith(f"usage: qmu {group} ")
    assert cli.main([group]) == 2
    assert capsys.readouterr() == ("", help_text)
    for fmt in ("json", "ndjson"):
        code, out, err = _run(["--format", fmt, group], capsys)
        assert code == 2 and not err
        payload = json.loads(out)
        assert payload["ok"] is False and payload["error_type"] == "UsageError"
        assert payload["hint"] == f"qmu {group} --help"
        assert help_text.startswith(payload["usage"])
        if fmt == "ndjson":
            assert len(out.splitlines()) == 1


@pytest.mark.parametrize(("argv", "hint"), [
    (["--fo", "ndjson", "config", "bogus"], "qmu config --help"),
    (["--fo=json", "config", "bogus"], "qmu config --help"),
    (["--ou", "result.json", "--format=json", "config", "bogus"], "qmu config --help"),
    (["--o=exec", "--f=json", "confgi"], "qmu --help"),
    (["--format=json", "confgi"], "qmu --help"),
    (["confgi", "--fo", "json"], "qmu --help"),
    (["confgi", "--format", "--format=json"], "qmu --help"),
    (["config", "bogus", "--format=json"], "qmu config --help"),
    (["version", "--bogus", "--for=json"], "qmu version --help"),
    (["--fo=json", "status", "--bogus", "--", "--fo=text"], "qmu status --help"),
])
def test_usage_error_keeps_renderer_and_only_suggests_real_commands(argv, hint, capsys):
    code, out, err = _run(argv, capsys)
    assert code == 2 and err == ""
    payload = json.loads(out)
    assert payload["error_type"] == "UsageError"
    assert payload["hint"] == hint
    assert _run(hint.split()[1:], capsys)[0] == 0


def test_missing_subcommand_in_text_prints_help(capsys):
    rc = cli.main([])
    out, _ = capsys.readouterr()

    assert rc == 2
    assert out.startswith("usage: qmu")


def test_help_still_exits_zero(capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["launch", "--help", "--format", "json"])

    assert exit_info.value.code == 0
    assert capsys.readouterr().out.startswith("usage: qmu launch")


# ---------------------------------------------------------------------------
# `qmu --version` was an exit-2 "unrecognized arguments"; every CLI answers it.
# ---------------------------------------------------------------------------


def test_top_level_version_flag_matches_the_version_subcommand(capsys):
    from qmu.version import VERSION

    code, out, err = _run(["--version"], capsys)
    assert code == 0
    assert err == ""
    assert out == f"qmu {VERSION}\n"

    assert cli.main(["version"]) == 0
    assert capsys.readouterr().out == out


@pytest.mark.parametrize("fmt", ["json", "ndjson"])
def test_top_level_version_flag_honors_a_preceding_format(fmt, capsys):
    from qmu.version import VERSION

    code, out, err = _run(["--format", fmt, "--version"], capsys)
    assert code == 0
    assert json.loads(out) == {"ok": True, "version": VERSION}


@pytest.mark.parametrize("fmt", ["text", "json", "ndjson"])
@pytest.mark.parametrize("attached", [False, True])
def test_version_flag_honors_preceding_output_like_subcommand(tmp_path, capsys, fmt, attached):
    dest = tmp_path / "version result"
    opts = ["--format", fmt, *([f"--out={dest}"] if attached else ["--out", str(dest)])]
    code, out, err = _run([*opts, "--version"], capsys)
    assert code == 0 and not err
    artifact = dest.read_bytes()
    assert cli.main(["--format", fmt, "version"]) == 0
    assert artifact == capsys.readouterr().out.encode()
    assert cli.main([*opts, "version"]) == 0
    assert capsys.readouterr().out == out
    if fmt == "text":
        assert f"Output written to {dest}" in out
    else:
        assert json.loads(out)["artifact_path"] == str(dest)


@pytest.mark.parametrize("fmt", ["json", "ndjson"])
def test_version_flag_reports_failed_output_inline(fmt, tmp_path, capsys):
    # --version exits inside argparse, but still owes the same receipt as
    # the version subcommand when the artifact destination is a directory.
    code, out, err = _run(["--format", fmt, "--out", str(tmp_path), "--version"], capsys)
    assert code == 4 and not err
    failure = json.loads(out)
    assert failure["error_type"] == "OutputDeliveryError" and not failure["ok"]
    assert failure["operation_exit"] == 0 and failure["dispatched"]
    assert failure["hint"] and "artifact_path" not in failure


def test_launch_help_documents_no_reboot_and_ssh_timeout_expiry(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    epilog = " ".join(capsys.readouterr().out.split())
    assert "'launch' keeps the VM; 'run' stops it unless --keep is set" in epilog
    assert "Both keep metadata and logs" in epilog

    with pytest.raises(SystemExit) as exc:
        cli.main(["launch", "--help"])
    assert exc.value.code == 0
    text = capsys.readouterr().out
    assert "--no-reboot" in text
    assert "RETAINS the VM" in " ".join(text.split())
    assert "no-console-output" in text

    with pytest.raises(SystemExit) as exc:
        cli.main(["run", "--help"])
    assert exc.value.code == 0
    text = capsys.readouterr().out
    assert "--no-reboot" in text
    timeout_help = " ".join(text.split()).split("--ssh-timeout SSH_TIMEOUT")[-1]
    assert "exits 124 and stops the VM unless --keep is set" in timeout_help
    assert "metadata and serial log are preserved" in timeout_help
    description = " ".join(text.split())
    assert "exits 0 for guest exit 0 and 1 for any nonzero guest exit" in description
    assert "--format json" in description and "exit_code" in description
