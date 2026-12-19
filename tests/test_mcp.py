"""The MCP façade (#70): argparse leaves as tools, the CLI envelope as the result.

Everything here runs in-process over the SDK's memory transport
(`mcp.Client(server)`), with the daemon off (the autouse fixture), so what is
pinned is the façade's own contract: tool derivation from the real parser,
kwargs -> argv, the envelope + `qmu_exit` rule, errors as results, the two
resources, and the progress relay.
"""

from __future__ import annotations

import argparse
import json

import anyio
from mcp import Client

from qmu import daemon_client, mcp_server, paths
from qmu._cliutil import Result
from qmu.cli import build_parser
from qmu.commands import lifecycle
from qmu.version import VERSION


def run(coro_fn):
    """Drive one client session against a fresh server; `coro_fn(client)`."""

    async def main():
        async with Client(mcp_server.build_server()) as client:
            return await coro_fn(client)

    return anyio.run(main)


def _tools():
    return run(lambda c: c.list_tools())


# --- derivation -------------------------------------------------------------


def test_tool_list_contains_the_expected_tools():
    names = {t.name for t in _tools().tools}
    for name in ("qmu_version", "qmu_status", "qmu_exec", "qmu_snapshot_save", "qmu_argv"):
        assert name in names, name
    # Excluded on purpose: the server itself, the foreground daemon, host
    # mutation, an interactive shell.
    for name in ("qmu_mcp_serve", "qmu_daemon_run", "qmu_skill_install", "qmu_rootfs_shell"):
        assert name not in names, name


def _leaves(parser, path=()):
    subs = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    if not subs:
        yield path, parser
        return
    for action in subs:
        seen = set()
        for name, sub in action.choices.items():
            if id(sub) in seen:
                continue
            seen.add(id(sub))
            yield from _leaves(sub, path + (name,))


def _leaf_paths(parser):
    return (path for path, _ in _leaves(parser))


def test_every_argparse_leaf_has_a_tool():
    """Walk the real parser independently of the façade: a new subcommand is
    a new tool, or this fails — it can never be forgotten."""
    expected = {
        "qmu_" + "_".join(path)
        for path in _leaf_paths(build_parser())
        if path and not mcp_server._excluded(path)
    }
    names = {t.name for t in _tools().tools}
    assert names == expected | {"qmu_argv"}


def test_exec_schema_requires_command_and_types_timeout_as_number():
    tool = next(t for t in _tools().tools if t.name == "qmu_exec")
    schema = tool.input_schema
    assert schema["required"] == ["command"]
    assert schema["properties"]["timeout"]["type"] == "number"
    assert "format" not in schema["properties"] and "out" not in schema["properties"]
    assert schema["properties"]["vm"]["type"] == "string"
    # One sentence, from the argparse help.
    assert tool.description == "Run command in guest"


def test_schema_maps_flags_choices_and_repeatables():
    by_name = {t.name: t for t in _tools().tools}
    launch = by_name["qmu_launch"].input_schema["properties"]
    assert launch["no_replace"] == {"type": "boolean", "description": "Don't kill existing VM with same name (default: replace)"}
    assert launch["net_backend"]["enum"] == ["user", "passt"]
    assert launch["injects"]["type"] == "array"
    assert launch["cpus"]["type"] == "integer"
    assert "required" not in by_name["qmu_launch"].input_schema
    save = by_name["qmu_snapshot_save"].input_schema
    assert save["required"] == ["name"] and save["properties"]["name"]["type"] == "string"
    assert save["properties"]["timeout"]["type"] == "number"
    assert by_name["qmu_snapshot_list"].input_schema["properties"]["timeout"]["type"] == "number"


def test_descriptions_are_whole_sentences_and_name_their_flag():
    """#131: a description is never cut at `e.g.` or inside parentheses, and a
    property whose name is an argparse dest (`cpu_model`) names its flag."""
    assert mcp_server.first_sentence("Arch (e.g. x86_64; aarch64). More.") == "Arch (e.g. x86_64; aarch64)."
    assert mcp_server.first_sentence("QEMU -cpu model, e.g. 'host'. More.") == "QEMU -cpu model, e.g. 'host'."
    for tool in mcp_server.build_tools(build_parser()):
        props = tool.schema["properties"]
        for text in [tool.description] + [p.get("description", "") for p in props.values()]:
            assert text.count("(") == text.count(")"), (tool.name, text)
            assert not text.endswith(("e.g.", "i.e.")), (tool.name, text)
        for action in tool.options:
            flag = mcp_server._long_flag(action.option_strings)
            if flag.lstrip("-").replace("-", "_") != action.dest:
                assert props[action.dest]["description"].startswith(flag), (tool.name, action.dest)


def test_argv_for_keeps_the_guest_command_as_one_token():
    tools = {t.name: t for t in mcp_server.build_tools(build_parser())}
    assert mcp_server.argv_for(tools["qmu_exec"], {"command": "uname -a", "timeout": 5, "vm": "x"}) == [
        "exec", "--timeout=5", "--vm=x", "--", "uname -a",
    ]
    assert mcp_server.argv_for(tools["qmu_launch"], {
        "name": "v", "no_replace": True, "gdb": False, "injects": ["a:/b", "c:/d"],
    }) == ["launch", "--name=v", "--inject=a:/b", "--inject=c:/d", "--no-replace"]
    assert mcp_server.argv_for(tools["qmu_rootfs_ls"], {"image": "r.img", "path": "/root"}) == [
        "rootfs", "ls", "--", "r.img", "/root",
    ]


def test_argv_for_encodes_dash_leading_option_values(tmp_path):
    """#125: `--qemu-arg=-M` is one token, so the value is never read as a flag."""
    tools = {t.name: t for t in mcp_server.build_tools(build_parser())}
    argv = mcp_server.argv_for(tools["qmu_run"], {"extra": ["-M", "pc"], "command": "true"})
    assert argv == ["run", "--qemu-arg=-M", "--qemu-arg=pc", "--", "true"]
    args = build_parser().parse_args(argv)
    assert args.extra == ["-M", "pc"] and args.command == ["true"]
    env = _call("qmu_run", {
        "name": "x", "no_replace": True, "kernel": str(tmp_path / "missing-bzImage"),
        "command": "true", "extra": ["-M", "pc"],
    }).structured_content
    assert env["qmu_exit"] == 1 and env["error_type"] != "UsageError", env


def test_required_sets_match_the_parser_for_every_tool():
    """#124: `required` covers required options (`kbase --symbols`), not only
    positionals, for every tool."""
    by_name = {t.name: t.input_schema for t in _tools().tools}
    checked = 0
    for path, leaf in _leaves(build_parser()):
        name = "qmu_" + "_".join(path)
        if name not in by_name:
            continue
        expected = [
            a.dest for a in leaf._actions
            if not isinstance(a, argparse._HelpAction) and a.help != argparse.SUPPRESS
            and (a.required if a.option_strings else a.nargs not in ("?", "*"))
        ]
        assert by_name[name].get("required", []) == expected, name
        checked += 1
    assert checked > 30
    assert by_name["qmu_kbase"]["required"] == ["symbols"]


def test_schema_cost_stays_under_budget():
    cost = mcp_server.schema_cost()
    assert cost["tools"] == len(_tools().tools)
    assert cost["tokens"] < 12_000, cost


# --- calls ------------------------------------------------------------------


def _call(name, arguments=None, progress_callback=None):
    return run(lambda c: c.call_tool(name, arguments or {}, progress_callback=progress_callback))


def test_version_returns_the_envelope_with_exit_code():
    result = _call("qmu_version")
    assert result.is_error is False
    assert result.structured_content == {"ok": True, "version": VERSION, "qmu_exit": 0}
    assert result.content[0].text.startswith("ok=true qmu_exit=0\n")


def test_operational_error_is_a_result_not_a_protocol_error():
    result = _call("qmu_status", {"vm": "nope"})
    env = result.structured_content
    assert result.is_error is True
    assert env["ok"] is False and env["qmu_exit"] == 1
    assert env["error_type"] == "QMUError"
    assert env["error"] and env["hint"]
    assert "QMUError" in result.content[0].text and "hint:" in result.content[0].text


def test_argv_bad_flag_is_a_usage_error_result():
    env = _call("qmu_argv", {"argv": ["status", "--bogus"]}).structured_content
    assert env["ok"] is False
    assert env["error_type"] == "UsageError"
    assert env["qmu_exit"] == 2
    assert "unrecognized arguments: --bogus" in env["error"]
    assert env["hint"] == "qmu status --help"
    assert env["usage"].startswith("usage: qmu")
    overridden = _call("qmu_argv", {
        "argv": ["--format=text", "status", "--bogus"],
    }).structured_content
    assert overridden == env


def test_argv_ambiguous_prefix_keeps_managed_usage_error():
    env = _call("qmu_argv", {"argv": ["launch", "--fo", "text", "--format=text"]}).structured_content
    assert env["qmu_exit"] == 2 and env["error_type"] == "UsageError"
    assert "ambiguous option" in env["error"]


def test_missing_command_keeps_a_managed_usage_error():
    env = _call("qmu_argv", {"argv": ["--format", "text"]}).structured_content
    assert env["qmu_exit"] == 2 and env["error_type"] == "UsageError"
    assert env["error"] == "a subcommand is required"
    assert env["usage"].startswith("usage: qmu")


def test_argv_managed_options_are_forced_after_parsing(tmp_path):
    """#123: `--format`/`--out` are overridden on the parsed namespace, so
    argparse abbreviations cannot switch the renderer or write a file."""
    out = tmp_path / "bypass.txt"
    for argv in (
        ["version", "--format", "text"],
        ["version", "--for=text"],
        ["version", "--ou", str(out)],
        ["version", "--out=" + str(out)],
    ):
        env = _call("qmu_argv", {"argv": argv}).structured_content
        assert env == {"ok": True, "version": VERSION, "qmu_exit": 0}, argv
    assert not out.exists()


def test_invalid_budgets_and_empty_output_are_usage_errors_over_mcp():
    async def exercise(client):
        for name, arguments, option in (
            ("qmu_wait", {"vm": "absent", "timeout": 1e100}, "--timeout"),
            ("qmu_argv", {"argv": ["exec", "--timeout=nan", "true"]}, "--timeout"),
            ("qmu_argv", {"argv": ["cache", "du", "--older-than=inf"]}, "--older-than"),
            ("qmu_argv", {"argv": ["--out=", "--version"]}, "--out"),
        ):
            result = await client.call_tool(name, arguments)
            data = result.structured_content
            assert result.is_error and data["qmu_exit"] == 2
            assert data["error_type"] == "UsageError" and option in data["error"]

    run(exercise)


def test_argv_abbreviations_of_other_options_still_work():
    short = _call("qmu_argv", {"argv": ["status", "--v", "nope"]}).structured_content
    full = _call("qmu_argv", {"argv": ["status", "--vm", "nope"]}).structured_content
    assert short == full and short["error_type"] == "QMUError" and short["qmu_exit"] == 1


def test_argv_help_is_a_success_with_stdout_and_no_error_fields():
    """#126: `--help` exits 0 with text; that is a success, not a NoEnvelope error."""
    env = _call("qmu_argv", {"argv": ["--help"]}).structured_content
    assert set(env) == {"ok", "qmu_exit", "stdout"}
    assert env["ok"] is True and env["qmu_exit"] == 0
    assert env["stdout"].startswith("usage: qmu")


def test_non_envelope_nonzero_output_keeps_the_error_fallback():
    env = mcp_server.envelope_from("garbage\n", 4, ["x"])
    assert env["ok"] is False and env["qmu_exit"] == 4
    assert env["error_type"] == "NoEnvelope" and env["stdout"] == "garbage\n"
    assert "exit_code" not in env
    env = mcp_server.envelope_from("", 2, ["x"])
    assert env["error_type"] == "UsageError" and "stdout" not in env


def test_guest_exit_code_is_never_overwritten(monkeypatch):
    """#122: `exit_code` is the guest command's (37 here, null on a guest
    timeout); the qmu process code rides separately as `qmu_exit`."""
    from qmu.commands import guest

    def fake_exec(args):
        return Result(data={"ok": False, "exit_code": 37, "stdout": "x"}, text="x", exit_code=1)

    monkeypatch.setattr(guest, "_handle_exec", fake_exec)
    env = _call("qmu_exec", {"vm": "v", "command": "exit 37"}).structured_content
    assert env["exit_code"] == 37 and env["qmu_exit"] == 1 and env["ok"] is False

    def fake_timeout(args):
        return Result(data={"ok": False, "exit_code": None, "timed_out": True}, text="x", exit_code=124)

    monkeypatch.setattr(guest, "_handle_exec", fake_timeout)
    env = _call("qmu_exec", {"vm": "v", "command": "sleep 9"}).structured_content
    assert env["exit_code"] is None and env["timed_out"] is True and env["qmu_exit"] == 124


def test_argv_group_without_subcommand_is_a_usage_error():
    for group in ("config", "snapshot", "rootfs", "cache", "daemon", "mcp", "skill"):
        env = _call("qmu_argv", {"argv": [group]}).structured_content
        assert env["ok"] is False and env["qmu_exit"] == 2
        assert env["error_type"] == "UsageError"
        assert env["usage"].startswith(f"usage: qmu {group} ")
        assert env["hint"] == f"qmu {group} --help"


def test_argv_usage_errors_keep_managed_format_and_actual_group(tmp_path):
    path = tmp_path / "result.json"
    for opts in (["--fo", "ndjson"], ["--fo=text"], ["--ou", str(path)], [f"--ou={path}"]):
        env = _call("qmu_argv", {"argv": [*opts, "config", "bogus"]}).structured_content
        assert env["qmu_exit"] == 2 and env["error_type"] == "UsageError"
        assert env["usage"].startswith("usage: qmu config ")
        assert env["hint"] == "qmu config --help"
    assert not path.exists()


def test_unknown_tool_is_a_usage_error_result():
    env = _call("qmu_nope").structured_content
    assert env["error_type"] == "UsageError" and env["qmu_exit"] == 2


def test_version_via_argv_matches_the_tool(tmp_path):
    """#255: --version exits in argparse, but still uses the managed format."""
    expected = _call("qmu_version").structured_content
    dest = tmp_path / "managed output"
    for argv in (
        ["version"],
        ["--version"],
        ["--format", "text", "--version"],
        ["--format=text", "--version"],
        ["--for=text", "--version"],
        ["--out", str(dest), "--version"],
        [f"--out={dest}", "--format", "text", "--version"],
        ["--ou", str(dest), "--fo=ndjson", "--version"],
        [f"--ou={dest}", "--version"],
        ["--format=text", "version"],
    ):
        assert _call("qmu_argv", {"argv": argv}).structured_content == expected, argv
    assert not dest.exists()


def _retain_logs(*vm_ids):
    paths.instances_dir().mkdir(exist_ok=True)
    for vm_id in vm_ids:
        paths.serial_log_path(vm_id).write_text(f"boot: {vm_id}\n")


def test_integer_tool_arguments_accept_whole_numbers_without_rounding():
    paths.instances_dir().mkdir(exist_ok=True)
    paths.serial_log_path("colors").write_text("red\nblue\ngreen\n")

    async def exercise(client):
        spec = next(t for t in (await client.list_tools()).tools if t.name == "qmu_log")
        for key, extra, expected in (
            ("tail", {}, "green\n"),
            ("context", {"grep": "blue"}, "red\nblue\ngreen\n"),
        ):
            assert spec.input_schema["properties"][key]["type"] == "integer"
            for value, code in ((1, 0), (1.0, 0), (1.5, 2), (True, 2), ("1.0", 2)):
                result = await client.call_tool("qmu_log", {"vm": "colors", key: value, **extra})
                env = result.structured_content
                assert env["qmu_exit"] == code
                if code == 0:
                    assert env["log"] == expected
                else:
                    assert env["error_type"] == "UsageError"
        raw = await client.call_tool("qmu_argv", {"argv": ["log", "--vm", "colors", "--tail", "1.0"]})
        assert raw.structured_content["qmu_exit"] == 2

    run(exercise)


def test_endpoint_tools_keep_integer_ports_and_reject_invalid_pins(tmp_path):
    async def exercise(client):
        tools = {t.name: t for t in (await client.list_tools()).tools}
        for name, extra in (("qmu_launch", {}), ("qmu_run", {"command": "true"})):
            props = tools[name].input_schema["properties"]
            assert props["ssh_port"]["type"] == props["gdb_port"]["type"] == "integer"
            args = {
                **extra, "config": str(tmp_path / "missing.toml"), "no_net": True,
                "ssh_port": 1.0, "gdb_port": 65535.0,
            }
            # Both whole numbers must pass argparse and reach the config gate.
            env = (await client.call_tool(name, args)).structured_content
            assert env["qmu_exit"] == 1 and env["error_type"] == "ConfigError"
            for key, value in (("ssh_port", 0.0), ("gdb_port", 1.5)):
                env = (await client.call_tool(name, {**args, key: value})).structured_content
                assert env["qmu_exit"] == 2 and env["error_type"] == "UsageError"
                assert "--" + key.replace("_", "-") in env["error"]

    run(exercise)


def test_empty_config_is_not_omission_on_typed_or_raw_tools(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "qmu.toml").write_text("[machine]\ncpus = 3\n")
    assert _call("qmu_config_show").structured_content["machine"]["cpus"] == 3
    for name, arguments in (
        ("qmu_config_show", {"config": ""}),
        ("qmu_argv", {"argv": ["config", "show", "--config", ""]}),
    ):
        result = _call(name, arguments)
        failure = result.structured_content
        assert result.is_error and failure["qmu_exit"] == 1
        assert failure["error_type"] == "ConfigError" and "empty" in failure["error"]


def test_boolean_tool_arguments_require_json_booleans():
    paths.instances_dir().mkdir(exist_ok=True)
    paths.serial_log_path("colors").write_text("red\nblue\n")

    async def exercise(client):
        args = {"vm": "colors", "tail": 1.0}
        for flags, expected in (({}, "blue\n"), ({"full": False}, "blue\n"), ({"full": True}, "red\nblue\n")):
            result = await client.call_tool("qmu_log", {**args, **flags})
            assert result.structured_content["qmu_exit"] == 0
            assert result.structured_content["log"] == expected

        for value in ("false", "true", "", 0, 1, 1.0, [], [False], {}, None):
            result = await client.call_tool("qmu_log", {**args, "full": value})
            env = result.structured_content
            assert result.is_error and env["ok"] is False, value
            assert env["qmu_exit"] == 2 and env["error_type"] == "UsageError"
            assert "--full" in env["error"] and env["usage"].startswith("usage: qmu log")
            assert env["hint"] == "qmu log --help"
        raw = await client.call_tool("qmu_argv", {"argv": ["log", "--vm", "colors", "--full=false"]})
        assert raw.structured_content["qmu_exit"] == 2

    run(exercise)


def test_invalid_prune_flags_are_refused_before_removing_logs():
    _retain_logs("retained")
    for flags, flag in (({"dry_run": True, "keep_logs": "false"}, "--keep-logs"),
                        ({"dry_run": None}, "--dry-run")):
        result = _call("qmu_prune", {"vm": "retained", **flags})
        env = result.structured_content
        assert result.is_error and env["qmu_exit"] == 2 and env["error_type"] == "UsageError"
        assert flag in env["error"] and env["hint"] == "qmu prune --help"
        assert paths.serial_log_path("retained").read_text() == "boot: retained\n"


def test_raw_prune_cannot_override_a_vm_with_global_cleanup():
    from qmu.runtime import mark_spill_artifact

    spill = paths.spill_root() / "unrelated.txt"
    spill.write_text("another VM's output")
    mark_spill_artifact(spill, created_at=1.0)
    argv = ["--vm", "missing", "prune", "--runtime", "--older-than", "0"]
    result = _call("qmu_argv", {"argv": argv})
    env = result.structured_content
    assert result.is_error and env["qmu_exit"] == 2 and env["error_type"] == "UsageError"
    assert "--runtime" in env["error"] and "--vm" in env["error"]
    assert spill.read_text() == "another VM's output"


def test_list_tool_filters_retained_vms_by_exact_id():
    _retain_logs("daily", "daily check")
    all_vms = _call("qmu_list").structured_content
    assert sorted(row["vm_id"] for row in all_vms["vms"]) == ["daily", "daily check"]
    selected = _call("qmu_list", {"vm": "daily"}).structured_content
    assert selected["ok"] is True and selected["qmu_exit"] == 0
    assert [row["vm_id"] for row in selected["vms"]] == ["daily"]
    missing = _call("qmu_list", {"vm": "absent"}).structured_content
    assert missing == {"ok": True, "vms": [], "qmu_exit": 0}


# --- resources --------------------------------------------------------------


def test_vms_resource_is_the_list_envelope():
    result = run(lambda c: c.read_resource("qmu://vms"))
    env = json.loads(result.contents[0].text)
    assert env == {"ok": True, "vms": [], "qmu_exit": 0}
    assert result.contents[0].mime_type == "application/json"


def _log_resource(component):
    result = run(lambda c: c.read_resource(f"qmu://vm/{component}/log"))
    return json.loads(result.contents[0].text)


def test_vm_log_resource_decodes_one_component_once():
    """#254: escaped characters and literal percent sequences name distinct guests."""
    names = {
        "ordinary": "ordinary",
        "daily%20check": "daily check",
        "daily%2520check": "daily%20check",
        "back%5Cslash": r"back\slash",
        "back%255Cslash": "back%5Cslash",
        "literal%252Fslash": "literal%2Fslash",
        "-caf%C3%A9+test": "-café+test",
    }
    _retain_logs(*names.values())
    for component, vm_id in names.items():
        env = _log_resource(component)
        assert env == _call("qmu_log", {"vm": vm_id, "tail": 200}).structured_content
        assert env["ok"] is True and env["qmu_exit"] == 0
        assert env["vm_id"] == vm_id and env["log"] == f"boot: {vm_id}\n"


def test_vm_log_resource_rejects_invalid_components():
    for component in ("a/b", "a%2Fb", "a%00b", "a%FFb", "a%ZZ"):
        env = _log_resource(component)
        assert env["ok"] is False and env["error_type"] == "UsageError" and env["qmu_exit"] == 2


def test_vm_log_resource_routes_through_the_log_handler():
    env = _log_resource("missing%20guest")
    assert env["ok"] is False and env["error_type"] == "QMUError" and env["qmu_exit"] == 1
    assert "'missing guest' not found" in env["error"]


def test_resource_listing():
    resources = run(lambda c: c.list_resources()).resources
    templates = run(lambda c: c.list_resource_templates()).resource_templates
    assert [r.uri for r in resources] == ["qmu://vms"]
    assert [t.uri_template for t in templates] == ["qmu://vm/{vm_id}/log"]


# --- progress ---------------------------------------------------------------


def test_progress_sink_is_a_noop_without_a_caller():
    daemon_client.report_progress(1.0, 2, "nothing listens")  # must not raise


def test_wait_progress_reaches_the_mcp_client(monkeypatch):
    """The handler calls `daemon_client.report_progress` (as the daemon-backed
    wait does on each daemon `progress` event); the façade relays each call
    as a `notifications/progress` to the client that supplied a token."""

    def fake_wait(args):
        daemon_client.report_progress(0.5, 100, "waiting on v")
        daemon_client.report_progress(1.5, 250, "waiting on v")
        return Result(data={"ok": True, "vm_id": "v", "stopped": False}, text=["x"], stem="wait")

    monkeypatch.setattr(lifecycle, "_handle_wait", fake_wait)
    seen = []

    async def on_progress(progress, total, message):
        seen.append((progress, total, message))

    env = _call("qmu_wait", {"vm": "v", "timeout": 1}, progress_callback=on_progress).structured_content
    assert env == {"ok": True, "vm_id": "v", "stopped": False, "qmu_exit": 0}
    assert seen == [
        (0.5, None, "waiting on v (100 B scanned)"),
        (1.5, None, "waiting on v (250 B scanned)"),
    ]


def test_daemon_wait_request_forwards_progress_events(monkeypatch):
    """The client-side daemon wait path: a streamed `progress` event becomes
    a sink call with (elapsed, scanned, note); a QMP event is relayed too."""

    class FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def request(self, op, *, budget, on_event, **params):
            assert op == "wait" and params["vm_id"] == "v"
            on_event({"kind": "progress", "elapsed": 2.0, "scanned": 4096})
            on_event({"kind": "qmp_event", "name": "STOP", "data": None, "boot_offset": 10})
            return {"stopped": True, "reason": "process_exited", "elapsed": 2.5}

    monkeypatch.setattr(daemon_client, "connect", lambda: FakeConn())
    monkeypatch.setattr(lifecycle, "debug_session_present", lambda inst: False)
    calls = []
    token = daemon_client.progress_sink.set(lambda e, s, n: calls.append((e, s, n)))
    try:
        inst = argparse.Namespace(vm_id="v", pid=42, pid_start="7", started_at="now", harness=False)
        args = argparse.Namespace(timeout=None, ignore_crash=False)
        reply = lifecycle._daemon_wait_request(args, inst)
    finally:
        daemon_client.progress_sink.reset(token)
    assert reply["reason"] == "process_exited"
    assert calls[0] == (2.0, 4096, "waiting on v")
    assert calls[1][1:] == (10, "QMP STOP on v")


def test_serve_subcommand_parses():
    args = build_parser().parse_args(["mcp", "serve"])
    assert args.subcommand == "mcp" and args.mcp_op == "serve"
