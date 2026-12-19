"""`qmu compile --host` — build on the host, push the artifact, run it.

The point of the flag is that the GUEST needs no toolchain: a minimal rootfs
(kernelCTF's, most vendor images, the one qmu-linux-rootfs builds) ships no gcc,
and an emulated cross-arch guest compiles orders of magnitude slower than the
host cross-compiler. So the contract these tests pin is:

  * no `gcc` is ever invoked in the guest on the --host path;
  * the pushed binary is made executable (scp does not preserve the mode, and a
    non-executable artifact would fail --run with a bare "Permission denied"
    that reads like a guest problem);
  * the JSON keys are the SAME as the in-guest path, with `compiled_on`
    recording which one ran, so a consumer need not branch;
  * a host compile failure renders as the ordinary "Compilation failed"
    envelope and exit 1, not as an infrastructure error.
"""

from __future__ import annotations

import argparse
import json
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from qmu import cli
from qmu.commands import guest
from qmu.instance import QMUError, VMInstance
from qmu.ssh import SSHAborted, SSHClient, SSHError


def _fake_instance(serial_log: str, arch: str | None = "x86_64") -> VMInstance:
    return VMInstance(
        vm_id="hostcc-vm",
        pid=5150,
        qmp_socket="/tmp/hostcc-vm.qmp.sock",
        ssh_port=10111,
        ssh_key="/tmp/hostcc-vm.key",
        gdb_port=None,
        serial_log=serial_log,
        kernel="/boot/bzImage",
        arch=arch,
        rootfs="/var/rootfs.img",
        memory="4G",
        cpus=2,
        cmdline="console=ttyS0",
        profile="exploit-dev",
        started_at="2026-08-17T00:00:00Z",
        harness=False,
    )


class FakeSSH:
    """Records guest-side traffic. `run_results` is consumed per run() call."""

    def __init__(
        self,
        run_results=None,
        *,
        ready=True,
        serial_path=None,
        append_on_run="",
        push_raises=None,
    ):
        self.pushes: list[tuple[str, str]] = []
        self.runs: list[str] = []
        self._run_results = list(run_results or [])
        self.ready = ready
        self.serial_path = serial_path
        self.append_on_run = append_on_run
        self.push_raises = push_raises

    def _panic(self):
        if self.append_on_run and self.serial_path is not None:
            with open(self.serial_path, "a", encoding="utf-8") as stream:
                stream.write(self.append_on_run)

    def is_ready(self, timeout=2):
        return self.ready

    def push(self, local, remote, **kwargs):
        self.pushes.append((local, remote))
        if self.push_raises is not None:
            self._panic()
            raise self.push_raises

    def run(self, command, timeout=None, **kwargs):
        if command.startswith(("mkdir -m 700 ", "rm -rf ")):
            return 0, "", ""
        self.runs.append(command)
        self._panic()
        if self._run_results:
            return self._run_results.pop(0)
        return 0, "", ""


@pytest.fixture
def wired(monkeypatch, tmp_path):
    """Wire choose_instance/_make_ssh/preflight; return (install, state)."""
    serial = tmp_path / "hostcc-vm.serial.log"
    serial.write_text("[    0.000] Linux version 6.9.0\n")
    state: dict = {"serial": serial}

    def _install(*, arch="x86_64", run_results=None, **ssh_kw):
        inst = _fake_instance(str(serial), arch=arch)
        ssh = FakeSSH(run_results=run_results, serial_path=serial, **ssh_kw)
        monkeypatch.setattr(guest, "choose_instance", lambda vm=None: inst)
        monkeypatch.setattr(guest, "_make_ssh", lambda instance: ssh)
        monkeypatch.setattr(
            guest, "_preflight_ssh_guest", lambda instance, *, stem: None
        )
        state["inst"] = inst
        state["ssh"] = ssh
        return ssh

    return _install, state


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "exploit.c"
    path.write_text("int main(void) { return 0; }\n")
    return path


# --- the host path ---------------------------------------------------------

@pytest.fixture
def shell_guest(wired, tmp_path):
    """Execute the actual build/run shell lines against an isolated guest tree."""
    install, _ = wired
    ssh = install()
    root = tmp_path / "guest"
    root.mkdir()

    def push(local, remote, **kwargs):
        assert remote.startswith("/root/")
        shutil.copyfile(local, root / remote.removeprefix("/root/"))

    def run(command, timeout, **kwargs):
        proc = subprocess.run(
            ["sh", "-c", command.replace("/root/", "./")],
            cwd=root, capture_output=True, text=True, timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr

    ssh.push = push
    ssh.run = run
    return ssh, root


@pytest.mark.parametrize("run", [False, True])
def test_private_build_finds_headers_pushed_next_to_the_source(shell_guest, source, run):
    _, root = shell_guest
    (root / "defs.h").write_text('#define MESSAGE "guest header"\n')
    other = root / "other"
    other.mkdir()
    (other / "defs.h").write_text('#error wrong search order\n')
    source.write_text(
        '#include "defs.h"\n#include <stdio.h>\n'
        'int main(void) { puts(MESSAGE); return 0; }\n'
    )
    args = ["--format", "json", "compile", "--cflags=-iquote other", str(source)]
    result = cli.invoke([*args, *(["--run"] if run else [])])
    assert result.exit_code == 0, result.data
    if run:
        assert result.data["run_stdout"] == "guest header\n"
    else:
        assert subprocess.check_output([root / source.stem]) == b"guest header\n"


@pytest.mark.parametrize("host", [False, True])
def test_install_refuses_an_existing_directory(shell_guest, source, host):
    _, root = shell_guest
    target = root / source.stem
    target.mkdir()
    args = ["--format", "json", "compile", "--cflags=-O0", str(source)]
    result = cli.invoke([*args, *(["--host"] if host else [])])
    assert result.exit_code == 1 and result.data["compile_exit"] != 0
    assert not list(target.iterdir())
    assert not list(root.glob(".qmu-compile-*"))


@pytest.mark.parametrize("host", [False, True])
@pytest.mark.parametrize("overlap", ["after upload", "before run"])
def test_overlapping_compiles_run_their_own_program(shell_guest, tmp_path, host, overlap):
    """Interleave B deterministically while A has uploaded or is blocked before exec."""
    ssh, root = shell_guest
    args = ["--format", "json", "compile", "--cc=cc", "--cflags=-O0", "--run"]
    if host:
        args.append("--host")

    def build(label):
        source = tmp_path / label / "-Jo's marker.c"
        source.parent.mkdir()
        source.write_text(
            '#include <stdio.h>\nint main(int n, char **v) {'
            f'printf("{label}: %s %s\\n", v[1], v[2]); return 0; }}\n'
        )
        result = cli.invoke([*args, str(source), "--", "-flag", "Jo's words"])
        assert result.exit_code == 0, result.data
        return result.data["run_stdout"]

    second = []
    if overlap == "after upload":
        push = ssh.push

        def interleave(*a, **kw):
            push(*a, **kw)
            ssh.push = push
            second.append(build("B"))

        ssh.push = interleave
    else:
        run = ssh.run

        def interleave(*a, **kw):
            if kw.get("detach_to") is not None:
                ssh.run = run
                second.append(build("B"))
            return run(*a, **kw)

        ssh.run = interleave

    assert build("A") == "A: -flag Jo's words\n"
    assert second == ["B: -flag Jo's words\n"]
    assert not list(root.iterdir())


@pytest.mark.parametrize("host", [False, True])
@pytest.mark.parametrize("flag", ["-fsyntax-only", "-c"])
def test_only_a_fresh_executable_can_run_or_replace_an_install(shell_guest, source, host, flag):
    _, root = shell_guest
    args = ["--format", "json", "compile", "--cc=cc", str(source)]
    if host:
        args.append("--host")
    source.write_text('int main(void) { return 7; }\n')
    installed = cli.invoke([*args, "--cflags=-O0"])
    assert installed.exit_code == 0, installed.data
    binary = root / source.stem
    assert subprocess.run([binary], cwd=root).returncode == 7
    expected = {binary}
    if not host:
        published = root / source.name
        assert published.read_bytes() == source.read_bytes()
        expected.add(published)

    source.write_text("int main(void) { return 0; }\n")
    for mode in (["--run"], []):
        failure = cli.invoke([*args, f"--cflags={flag}", *mode])
        assert failure.exit_code == 1, failure.data
        assert not failure.data.get("compiled") and "run_exit" not in failure.data
        assert failure.data["compile_exit"] != 0
        assert "no usable executable" in failure.data["compile_stderr"]
        assert failure.data["compiled_on"] == ("host" if host else "guest")
        assert set(root.iterdir()) == expected
        assert subprocess.run([binary], cwd=root).returncode == 7


def test_detached_run_owns_its_files_until_the_guest_exits(shell_guest, source, tmp_path):
    ssh, root = shell_guest
    run = ssh.run
    pending = []

    def stop(command, timeout, **kwargs):
        if kwargs.get("detach_to") is not None:
            pending.append(command)
            raise SSHAborted("halted", detached_output=tmp_path / "detached")
        return run(command, timeout, **kwargs)

    ssh.run = stop
    source.write_text('int main(void) { return 7; }\n')
    result = cli.invoke(["--format", "json", "compile", "--run", "--cflags=-O0", str(source)])
    assert result.exit_code == 1 and result.data["detached_output"]
    # Resume the command only after qmu has returned to its caller.
    assert run(pending.pop(), 5) == (7, "", "")
    assert not list(root.iterdir())


@pytest.mark.parametrize("phase", ["guest-build", "host-install", "guest-run", "host-run"])
@pytest.mark.parametrize("timeout", [False, True])
def test_unstarted_shell_does_not_strand_private_files(shell_guest, source, phase, timeout, capsys):
    ssh, root = shell_guest
    run = ssh.run
    sentinel = root / source.stem
    sentinel.write_bytes(b"previous install")
    push = ssh.push
    before_run = phase.endswith("run")

    def upload(*args, **kwargs):
        push(*args, **kwargs)
        ssh.run = interrupt

    def interrupt(command, **kwargs):
        if before_run == ("detach_to" in kwargs):
            ssh.run = run  # allow the cleanup connection through
            if timeout:
                raise SSHError("SSH command timed out")
            ssh.last_client_log = "Connection timed out during banner exchange"
            return 255, "", ssh.last_client_log
        return run(command, **kwargs)

    ssh.push = upload
    args = ["--format", "json", "compile", "--run", "--cflags=-O0", str(source)]
    if phase.startswith("host"):
        args.append("--host")
    assert cli.main(args) == (124 if timeout and before_run else 4)
    result = json.loads(capsys.readouterr().out)
    assert not result["ok"] and result.get("run_exit") is None
    if before_run:
        assert result["compiled"] and (result["timed_out"] if timeout else result["ssh_error"])
    assert list(root.iterdir()) == [sentinel]
    assert sentinel.read_bytes() == b"previous install"


def test_timeout_preserves_a_running_program_until_its_shell_exits(shell_guest, source):
    ssh, root = shell_guest
    run = ssh.run
    source.write_text(
        '#include <stdio.h>\nint main(void) { puts("started"); fflush(stdout); '
        'getchar(); return 0; }\n'
    )
    running = []

    def interrupt(command, **kwargs):
        if "detach_to" not in kwargs:
            return run(command, **kwargs)
        proc = subprocess.Popen(
            ["sh", "-c", command.replace("/root/", "./")],
            cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        )
        running.append(proc)
        assert proc.stdout.readline() == b"started\n"
        raise SSHError("SSH command timed out", stdout="started\n")

    ssh.run = interrupt
    try:
        result = cli.invoke(["--format", "json", "compile", "--run", "--cflags=-O0", str(source)])
        assert result.exit_code == 124 and result.data["run_stdout"] == "started\n"
        assert next(root.iterdir()).joinpath(source.stem).is_file()
    finally:
        for proc in running:
            proc.communicate(timeout=5)
    assert not list(root.iterdir())


def test_failed_upload_cleans_only_the_new_build(shell_guest, source):
    ssh, root = shell_guest
    sentinel = root / source.stem
    sentinel.write_bytes(b"installed")
    push = ssh.push

    def fail_after_copy(local, remote, **kwargs):
        push(local, remote, **kwargs)
        raise SSHError("SCP push timed out")

    ssh.push = fail_after_copy
    with pytest.raises(SSHError, match="SCP push timed out"):
        cli.invoke(["--format", "json", "compile", "--run", str(source)])
    assert list(root.iterdir()) == [sentinel]
    assert sentinel.read_bytes() == b"installed"


@pytest.mark.parametrize("host", [False, True])
def test_user_runs_the_private_program_outside_root(wired, source, host):
    install, _ = wired
    ssh = install()
    args = ["--format", "json", "compile", "--run", "--user", "nobody"]
    result = cli.invoke([*args, *(["--host"] if host else []), str(source)])
    assert result.exit_code == 0 and result.data["run_as"] == "nobody"
    remote = Path(ssh.pushes[0][1]).with_name(source.stem)
    assert remote.parent.parent == Path("/tmp")
    assert "runuser -u nobody" in ssh.runs[-1] and str(remote) in ssh.runs[-1]


def test_host_build_never_invokes_gcc_in_the_guest(wired, source, capsys):
    install, _state = wired
    ssh = install()

    rc = cli.main(["compile", "--host", str(source)])

    assert rc == 0, capsys.readouterr().out
    assert not any("gcc " in cmd for cmd in ssh.runs), ssh.runs


def test_host_build_pushes_the_binary_and_makes_it_executable(wired, source):
    """scp has no -p, so the artifact lands 0644 and --run would fail with a
    bare 'Permission denied'. chmod is part of delivering a runnable binary."""
    install, _state = wired
    ssh = install()

    rc = cli.main(["compile", "--host", str(source)])

    assert rc == 0
    assert len(ssh.pushes) == 1
    local, remote = ssh.pushes[0]
    assert local.endswith("/exploit")        # the built binary, not the .c
    assert remote.endswith("/exploit")
    assert f"chmod +x {remote}" in ssh.runs[0]


def test_guest_path_still_pushes_source_and_compiles_in_guest(wired, source):
    """Without --host, the guest gets the source rather than a binary."""
    install, _state = wired
    ssh = install()

    rc = cli.main(["compile", str(source)])

    assert rc == 0
    [(local, remote)] = ssh.pushes
    assert local == str(source) and remote.endswith("/exploit.c")
    assert "gcc " in ssh.runs[0] and remote in ssh.runs[0]


@pytest.mark.parametrize("mode", ["push", "guest", "host"])
@pytest.mark.parametrize("separator", [False, True])
def test_dash_leading_local_operands(monkeypatch, wired, tmp_path, capsys, mode, separator):
    """Exercise both CLI spellings through scp argv and the actual host compiler."""
    monkeypatch.chdir(tmp_path)
    name = "-Jo's flags.c"
    source = tmp_path / name
    source.write_text("int main(void) { return 0; }\n")
    install, _ = wired
    ssh = install()
    client = SSHClient(port=10022, key_path="/tmp/test-key")
    transfers = []

    def scp(cmd, **kwargs):
        transfers.append(cmd[-2:])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(client, "_scp", scp)
    monkeypatch.setattr(ssh, "push", client.push)
    operands = ["--", name] if separator else ["./" + name]
    # A dash-leading program argument also needs -- unless the source
    # already followed it.
    program_args = ["-arg"] if separator else ["--", "-arg"]
    if mode == "push":
        argv = ["push", *operands, "/tmp/"]
    else:
        argv = ["compile", "--run", "--cflags=-O0"]
        if mode == "host":
            argv += ["--host", "--cc=cc"]
        argv += [*operands, *program_args]

    rc = cli.main(["--format", "json", *argv])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0, payload
    [(local, remote)] = transfers
    assert not local.startswith("-")
    if mode != "host":
        assert source.samefile(local)
    if mode == "push":
        assert remote == "root@localhost:/tmp/"
        assert payload["local"] == operands[-1]
    else:
        uploaded = remote.removeprefix("root@localhost:")
        remote_bin = str(Path(uploaded).with_name(source.stem))
        if mode == "host":
            assert uploaded == remote_bin
            assert source.samefile(shlex.split(payload["compile_cmd"])[-1])
        else:
            assert Path(uploaded).name == name
            assert shlex.split(payload["compile_cmd"])[-2:] == [remote_bin, uploaded]
        assert shlex.join([remote_bin, "-arg"]) in ssh.runs[-1]


@pytest.mark.parametrize(
    "argv,expected",
    [(["compile", "--host"], "host"), (["compile"], "guest")],
)
def test_compiled_on_records_which_path_ran(wired, source, capsys, argv, expected):
    install, _state = wired
    install()

    rc = cli.main([*argv, "--format", "json", str(source)])

    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["compiled_on"] == expected
    # Same key names on both paths so a consumer need not branch.
    for key in ("source", "compile_cmd", "compile_exit", "compile_stderr", "ok"):
        assert key in payload


def test_compiler_is_selected_from_the_guest_arch(monkeypatch, wired, source, capsys):
    """The instance's arch drives selection — not the host's. A host-arch binary
    on a cross-arch guest fails to exec with a much worse error."""
    install, _state = wired
    install(arch="aarch64")
    seen: dict = {}

    def _fake_resolve(arch, override):
        seen["arch"] = arch
        seen["override"] = override
        return ["aarch64-linux-gnu-gcc"]

    def _fake_compile(src, out, cflags, cc, timeout=120.0):
        out.write_bytes(b"\x7fELF fake")
        out.chmod(0o755)
        return 0, "", "", [*cc, "-o", str(out), str(src)]

    monkeypatch.setattr(guest, "resolve_host_cc", _fake_resolve)
    monkeypatch.setattr(guest, "host_compile", _fake_compile)

    rc = cli.main(["compile", "--host", "--format", "json", str(source)])

    assert rc == 0
    assert seen == {"arch": "aarch64", "override": None}
    payload = json.loads(capsys.readouterr().out)
    assert payload["compiler"] == "aarch64-linux-gnu-gcc"
    assert payload["guest_arch"] == "aarch64"


def test_cc_flag_reaches_the_resolver(monkeypatch, wired, source):
    install, _state = wired
    install()
    seen: dict = {}

    def _fake_resolve(arch, override):
        seen["override"] = override
        return ["cc"]

    monkeypatch.setattr(guest, "resolve_host_cc", _fake_resolve)
    cli.main(["compile", "--host", "--cc", "clang -target x", str(source)])

    assert seen["override"] == "clang -target x"


def test_cc_flag_is_honored_by_the_guest_compile_too(wired, source, capsys):
    """`--cc` without `--host` was accepted and silently ignored (measured:
    `compile_cmd` showed plain `gcc`). It now names the guest compiler."""
    install, _state = wired
    ssh = install()

    rc = cli.main(["compile", "--format", "json", "--cc", "gcc -O2", str(source)])

    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["compiled_on"] == "guest"
    assert shlex.split(payload["compile_cmd"])[:2] == ["gcc", "-O2"]
    assert payload["compile_cmd"] in ssh.runs[0]


@pytest.mark.parametrize("fmt", ["json", "ndjson"])
@pytest.mark.parametrize("code,override", [(127, ["--cc", "no-such-cc"]), (1, [])])
def test_guest_compile_failure_recommends_the_default_host_toolchain(
    wired, source, capsys, fmt, code, override
):
    install, _ = wired
    install(run_results=[(code, "", "build failed")])
    assert cli.main([
        "--format", fmt, "compile", "--vm", "hostcc-vm", *override, "--run", str(source),
    ]) == 1
    failure = json.loads(capsys.readouterr().out)
    assert failure["compile_exit"] == code and failure["compile_stderr"] == "build failed"
    hint = failure["hint"]
    assert "compile_stderr" in hint and "without --cc" in hint
    assert "no-such-cc" not in hint
    host_flag = next(word for word in shlex.split(hint) if word.startswith("--host"))
    retry = cli.build_parser().parse_args([
        "compile", "--vm", "hostcc-vm", host_flag, "--run", str(source),
    ])
    assert retry.host_build and retry.cc is None


# --- failure paths ---------------------------------------------------------

@pytest.mark.parametrize("host", [False, True])
@pytest.mark.parametrize("mode", ["compile", "run", "out", "json", "ndjson"])
def test_compile_failure_keeps_both_diagnostics_out_of_program_output(
    monkeypatch, wired, source, capsys, tmp_path, host, mode
):
    install, _ = wired
    failure = (7, "compiler listing", "exploit.c:1:1: error: nope\n")
    ssh = install(run_results=[failure])
    argv = ["compile", str(source)]
    if host:
        argv.append("--host")
        monkeypatch.setattr(guest, "resolve_host_cc", lambda arch, override: ["cc"])
        monkeypatch.setattr(guest, "host_compile", lambda *args: (*failure, ["cc"]))
    if mode != "compile":
        argv.append("--run")
    if mode == "out":
        dest = tmp_path / "program.bin"
        dest.write_bytes(b"stale output")
        argv += ["--out", str(dest)]
    if mode in ("json", "ndjson"):
        argv += ["--format", mode]

    assert cli.main(argv) == 1
    captured = capsys.readouterr()
    assert len(ssh.runs) == len(ssh.pushes) == (0 if host else 1)
    if mode in ("json", "ndjson"):
        assert captured.err == ""
        payload = json.loads(captured.out)
        assert payload["ok"] is False and "run_exit" not in payload
        assert payload["compiled_on"] == ("host" if host else "guest")
        assert (payload["compile_exit"], payload["compile_stdout"], payload["compile_stderr"]) == failure
    else:
        where = "on the host" if host else "in the guest"
        assert captured.err == f"Compilation failed {where}:\n{failure[1]}\n{failure[2]}"
        if mode == "out":
            assert dest.read_bytes() == b""
            assert captured.out == f"[qmu] Output written to {dest} (0 bytes, failed)\n"
        else:
            assert captured.out == ""


def test_missing_toolchain_is_an_operational_error_not_a_traceback(
    monkeypatch, wired, source, capsys
):
    install, _state = wired
    install(arch="aarch64")

    def _boom(arch, override):
        raise QMUError("No host compiler found for guest arch 'aarch64'.")

    monkeypatch.setattr(guest, "resolve_host_cc", _boom)

    rc = cli.main(["compile", "--host", str(source)])

    assert rc == 1
    assert "No host compiler found" in capsys.readouterr().err


def test_chmod_failure_is_reported_as_a_compile_failure(
    monkeypatch, wired, source, capsys
):
    """A pushed-but-unrunnable binary is not a success: --run would fail later
    with an error that points at the guest instead of at the transfer."""
    install, _state = wired
    install(run_results=[(1, "", "chmod: Read-only file system")])

    def compile_with_warning(src, out, cflags, cc):
        out.write_bytes(b"#!/bin/sh\nexit 0\n")
        out.chmod(0o755)
        return 0, "", "compiler warning\n", [*cc, "-o", str(out), str(src)]

    monkeypatch.setattr(guest, "host_compile", compile_with_warning)

    rc = cli.main(["compile", "--host", "--format", "json", str(source)])

    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["compile_exit"] == 1
    assert "compiler warning" in payload["compile_stderr"]
    assert "could not make it executable" in payload["compile_stderr"]


PANIC = (
    "[    4.100] BUG: unable to handle page fault for address: ffffffff81000000\n"
    "[    4.101] Kernel panic - not syncing: Fatal exception\n"
)


def test_panic_during_delivery_chmod_is_a_crash_not_a_compile_failure(
    wired, source, capsys
):
    """rc=255 from chmod is both a legal exit code and what ssh returns when a
    panic drops the transport. Reporting the panic as 'compilation failed' with
    ssh_error:false would bury the very thing the caller is looking for."""
    install, _state = wired
    install(
        run_results=[(255, "", "")],
        ready=False,              # liveness probe confirms the guest is gone
        append_on_run=PANIC,
    )

    rc = cli.main(["compile", "--host", "--format", "json", str(source)])

    assert rc == 3
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["ssh_error"] is True
    assert payload["crash_detected"] is True
    assert "Kernel panic" in payload["crash"]


def test_transport_loss_delivering_the_binary_without_a_crash_is_exit_4(
    wired, source, capsys
):
    """Same discrimination push/pull use: no fresh crash report means the guest
    is merely unreachable (4), never the kernel-crash class (3)."""
    install, _state = wired
    install(run_results=[(255, "", "")], ready=False)

    rc = cli.main(["compile", "--host", "--format", "json", str(source)])

    assert rc == 4
    payload = json.loads(capsys.readouterr().out)
    assert payload["crash_detected"] is False


def test_scp_transport_failure_during_delivery_is_classified(wired, source, capsys):
    install, _state = wired
    install(
        push_raises=SSHError(
            "SCP push failed: Connection reset by peer",
            returncode=255,
            stderr="Connection reset by peer",
        ),
        append_on_run=PANIC,
    )

    rc = cli.main(["compile", "--host", "--format", "json", str(source)])

    assert rc == 3
    payload = json.loads(capsys.readouterr().out)
    assert payload["crash_detected"] is True


@pytest.mark.parametrize("host", [False, True])
def test_failed_compile_transfer_keeps_program_stdout_empty(wired, source, capsys, host):
    install, _ = wired
    install(push_raises=SSHAborted("transfer aborted"), append_on_run=PANIC)
    args = ["--host"] if host else []
    assert cli.main(["compile", "--run", *args, str(source)]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Kernel panic - not syncing" in captured.err


def test_non_transport_scp_failure_still_surfaces_as_infra(wired, source):
    """A plain scp error (not a transport marker) must not be dressed up as a
    guest crash — it stays the infrastructure class."""
    install, _state = wired
    install(
        push_raises=SSHError(
            "SCP push failed: No such file or directory",
            returncode=1,
            stderr="No such file or directory",
        )
    )

    assert cli.main(["compile", "--host", str(source)]) == 4


def test_quoted_cflags_survive_on_the_host_path(wired, source, capsys):
    """The in-guest path interpolates --cflags into a guest shell, so a quoted
    flag works there; splitting on bare whitespace would break it on --host only."""
    install, _state = wired
    install()

    rc = cli.main([
        "compile", "--host", "--format", "json",
        "--cflags", "-O0 -DMSG='hello world'", str(source),
    ])

    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    # One argv entry, not two: the shell's quoting work done by shlex.
    assert "-DMSG=hello world" in payload["compile_cmd"]


# --- --run composition -----------------------------------------------------

def test_host_build_then_run_executes_the_pushed_binary(wired, source, capsys):
    install, _state = wired
    ssh = install(run_results=[(0, "", ""), (0, "pwned\n", "")])

    rc = cli.main(["compile", "--host", "--run", str(source)])

    assert rc == 0
    remote = ssh.pushes[0][1]
    assert f"chmod +x {remote}" in ssh.runs[0]
    assert remote in shlex.split(ssh.runs[-1])
    assert "pwned" in capsys.readouterr().out


@pytest.mark.parametrize("form", [
    ["--host", "--run", "{src}", "--", "/tmp/target", "-1", "two words"],
    ["--vm", "hostcc-vm", "{src}", "--host", "--run", "--", "/tmp/target", "-1", "two words"],
    ["--vm", "hostcc-vm", "{src}", "--host", "--run", "/tmp/target", "--", "-1", "two words"],
    ["{src}", "/tmp/target", "--host", "--run", "--", "-1", "two words"],
])
def test_run_passes_program_arguments_one_token_each(wired, source, capsys, form):
    """#155: a PoC that takes argv (`write_anything TARGET OFFSET DATA`)
    could not run through `compile --run`; each ARG is one argv entry, in
    every documented order (before Python 3.12 argparse left ARGs not
    adjacent to SOURCE unrecognized; `cli` absorbs them)."""
    install, _state = wired
    ssh = install(run_results=[(0, "", ""), (0, "done\n", "")])
    argv = [str(source) if word == "{src}" else word for word in form]

    rc = cli.main(["--format", "json", "compile", *argv])

    assert rc == 0
    assert shlex.join([ssh.pushes[0][1], "/tmp/target", "-1", "two words"]) in ssh.runs[-1]
    payload = json.loads(capsys.readouterr().out)
    assert payload["run_args"] == ["/tmp/target", "-1", "two words"]


def test_leftover_args_before_python_312_are_absorbed_or_refused():
    """The 3.10/3.11 parse of `compile poc.c --run -- /tmp/t 1` leaves
    `-- /tmp/t 1` (or `a b` without `--`) as extras: they join the ARG list;
    an unknown option among them is still the argparse usage error."""
    parser = cli.build_parser()
    args = argparse.Namespace(trailing_positionals="program_args", program_args=["a"])
    cli._absorb_trailing_positionals(parser, args, ["b", "--", "-x", "--"])
    assert args.program_args == ["a", "b", "-x", "--"]

    with pytest.raises(cli._UsageError, match="unrecognized arguments: c --bogus"):
        cli._absorb_trailing_positionals(parser, args, ["c", "--bogus"])
    with pytest.raises(cli._UsageError, match="unrecognized arguments: x"):
        cli._absorb_trailing_positionals(parser, argparse.Namespace(), ["x"])


@pytest.mark.parametrize("host", [False, True])
@pytest.mark.parametrize("cflags", ["-O2", "-static -O2", "-DMSG='hello world'"])
def test_program_arguments_without_run_are_refused_before_compiling(wired, source, capsys, host, cflags):
    install, _state = wired
    ssh = install()

    program_args = ["hello", "-x", "two words", "Jo's file"]
    rc = cli.main([
        "--format", "json", "compile", str(source), "--vm", "hostcc-vm",
        *(["--host"] if host else []), f"--cflags={cflags}", "--cc=gcc",
        "--timeout", "120", "--user", "nobody", "--", *program_args,
    ])

    assert rc == 1
    assert ssh.runs == [] and ssh.pushes == []
    command, *argv = shlex.split(json.loads(capsys.readouterr().out)["hint"])
    assert command == "qmu"
    retry = cli.build_parser().parse_args(argv)
    assert retry.subcommand == "compile" and retry.run
    assert retry.source == str(source) and retry.program_args == program_args
    assert retry.vm == "hostcc-vm" and retry.host_build is host
    assert retry.cflags == cflags and retry.cc == "gcc"
    assert retry.timeout == 120 and retry.user == "nobody"


def test_compile_retry_preserves_option_like_values_and_source(capsys):
    assert cli.main([
        "--format", "json", "compile", "--vm=-vm", "--cc=-cc", "--user=-user",
        "--", "-demo.c", "--help",
    ]) == 1
    retry = cli.build_parser().parse_args(shlex.split(json.loads(capsys.readouterr().out)["hint"])[1:])
    assert (retry.vm, retry.cc, retry.user) == ("-vm", "-cc", "-user")
    assert retry.run and retry.source == "-demo.c" and retry.program_args == ["--help"]


@pytest.mark.parametrize("host", [False, True])
def test_missing_source_points_to_the_exact_local_file(wired, host, capsys, tmp_path, monkeypatch):
    install, _ = wired
    ssh = install()
    monkeypatch.chdir(tmp_path)
    missing = "-Jo's missing file.c"
    rc = cli.main([
        "--format", "json", "compile", "--vm", "hostcc-vm",
        *(["--host"] if host else []), "--", missing,
    ])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1 and payload["error_type"] == "QMUError"
    assert payload["vm_id"] == "hostcc-vm" and missing in payload["error"]
    assert shlex.split(payload["hint"].split(": ", 1)[1]) == ["ls", "-l", "--", missing]
    assert not ssh.pushes and not ssh.runs


@pytest.mark.parametrize("host", [False, True])
def test_output_open_failure_does_not_claim_execution(wired, source, tmp_path, capsys, host):
    install, _ = wired
    install()
    args = ["compile", "--run", "--out", str(tmp_path), str(source)]
    if host:
        args.append("--host")

    assert cli.main(args) == 4
    captured = capsys.readouterr()
    assert not captured.out
    assert "Compiled exploit.c" in captured.err and "[qmu] Error:" in captured.err
    assert "and ran" not in captured.err
    assert str(tmp_path) in captured.err


def test_run_text_mode_stdout_is_the_program_output_only(wired, source, capsys):
    """`compile --run ... > out.txt` must hold only what the program printed:
    the banner, the program's stderr and the `[exit code]` trailer are stderr,
    with the banner FIRST (it used to trail the output as a stderr note, so a
    terminal showed the header after the body)."""
    install, _state = wired
    install(run_results=[(0, "", ""), (3, "sizeof(void*)=8\n", "warn\n")])

    rc = cli.main(["compile", "--host", "--run", str(source)])

    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == "sizeof(void*)=8\n"
    assert captured.err == "Compiled exploit.c; preparing to run.\nwarn\n[exit code: 3]\n"


@pytest.mark.parametrize("guest_exit", [0, 7])
def test_run_text_out_reports_the_program_exit(wired, source, tmp_path, capsys, guest_exit):
    install, _state = wired
    output = "x" * 50_000
    install(run_results=[(0, "", ""), (guest_exit, output, "")])
    dest = tmp_path / "out.bin"

    rc = cli.main(["compile", "--host", "--run", "--out", str(dest), str(source)])

    assert rc == (1 if guest_exit else 0)
    assert dest.read_bytes() == output.encode()
    assert capsys.readouterr().out == (
        f"[qmu] Output written to {dest} (50000 bytes, exit {guest_exit})\n"
    )


def test_run_phase_streams_the_program_output_but_not_compile_diagnostics(
    wired, source, capsys
):
    """#71(a): only the program-run phase relays output live (`on_chunk`);
    the compile/chmod step gets no callback, so its diagnostics stay in the
    envelope. A chunk relayed by the run step is on stdout before the step
    returns, and is not printed again afterwards."""
    install, _state = wired
    ssh = install(run_results=[(0, "", ""), (0, "sizeof(void*)=8\n", "")])
    callbacks: dict[str, object] = {}
    original = ssh.run

    def run(command, timeout=None, **kwargs):
        callbacks[command] = kwargs.get("on_chunk")
        if kwargs.get("detach_to") is not None:
            kwargs["on_chunk"]("stdout", b"sizeof(void*)=8\n")
            callbacks["seen_live"] = sys.stdout.getvalue()
        return original(command, timeout, **kwargs)

    ssh.run = run

    rc = cli.main(["compile", "--host", "--run", str(source)])

    captured = capsys.readouterr()
    assert rc == 0
    assert callbacks[ssh.runs[0]] is None
    assert callbacks["seen_live"] == "sizeof(void*)=8\n"
    assert captured.out == "sizeof(void*)=8\n"
    assert captured.err == "Compiled exploit.c; preparing to run.\n"


def test_compile_without_run_keeps_stdout_empty_in_text_mode(wired, source, capsys):
    """Same split without --run: the `Compiled ...` banner is a stderr note, so a
    redirect of `compile` collects nothing but program output on every path."""
    install, _state = wired
    install(run_results=[(0, "", "")])

    rc = cli.main(["compile", "--host", str(source)])

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out == ""
    assert captured.err.startswith("Compiled exploit.c -> /root/exploit")


def test_compile_json_envelope_is_unchanged_by_the_stream_split(wired, source, capsys):
    install, _state = wired
    install(run_results=[(0, "", ""), (0, "pwned\n", "")])

    rc = cli.main(["--format", "json", "compile", "--host", "--run", str(source)])

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["run_stdout"] == "pwned\n"
    assert payload["run_exit"] == 0


def test_host_build_then_run_propagates_a_non_zero_guest_exit(wired, source):
    install, _state = wired
    install(run_results=[(0, "", ""), (42, "", "boom")])

    assert cli.main(["compile", "--host", "--run", str(source)]) == 1


def test_scp_timeout_during_delivery_with_a_live_guest_stays_infra(wired, source, capsys):
    """An scp subprocess timeout carries no returncode and no transport marker:
    with nothing in the serial log it is an infra failure (4), never a guest
    crash, exactly as push/pull classify it."""
    install, _state = wired
    install(push_raises=SSHError("SCP push timed out after 30s: /tmp/x -> /root/x"))

    rc = cli.main(["--format", "json", "compile", "--host", str(source)])

    assert rc == 4
    payload = json.loads(capsys.readouterr().out)
    assert payload["error_type"] == "SSHError"
    assert "crash_detected" not in payload


@pytest.mark.parametrize("failure", [
    SSHAborted("SCP push aborted by qmu: /tmp/x -> /root/x"),
    SSHError("SCP push timed out after 30s: /tmp/x -> /root/x"),
])
def test_panic_appended_during_delivery_is_the_crash_class(wired, source, capsys, failure):
    """The watcher stops scp when the serial log shows a terminal panic
    (`SSHAborted`, no returncode); a timeout that coincides with the panic is
    the same outcome. Both are the kernel-crash class with the report — the
    bare `SSHAborted` used to escape as exit 4 with no report while the
    concurrent `exec` and the next `qmu crash` both returned the panic."""
    install, _state = wired
    install(push_raises=failure, append_on_run=PANIC)

    rc = cli.main(["--format", "json", "compile", "--host", str(source)])

    assert rc == 3
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["ssh_error"] is True
    assert payload["crash_detected"] is True
    assert "Kernel panic - not syncing" in payload["crash"]
    assert payload["operation"] == "push"
    assert "qmu crash" in payload["hint"]


def test_compile_cmd_is_rendered_as_a_reusable_command(wired, source, capsys):
    """A quoted flag that shlex.split correctly kept as ONE argv entry must not
    be rendered back as two: the reported command should be runnable as shown."""
    install, _state = wired
    install()

    rc = cli.main([
        "compile", "--host", "--format", "json",
        "--cflags", "-O0 -DMSG='hello world'", str(source),
    ])

    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert "'-DMSG=hello world'" in payload["compile_cmd"]
    # Round-trips: splitting the rendered command recovers the exact argv.
    assert "-DMSG=hello world" in shlex.split(payload["compile_cmd"])
