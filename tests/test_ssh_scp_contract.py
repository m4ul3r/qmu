from __future__ import annotations

import json
import shlex
import shutil
from pathlib import Path

import pytest

from qmu.instance import QMUError
from qmu.ssh import SCPFileError, SSHAborted, SSHClient, SSHError, is_transport_failure


@pytest.fixture
def client():
    return SSHClient(port=10022, key_path="/tmp/test-key")


def _stub_scp(monkeypatch, client, tmp_path, *, rc=0, stderr="", sleep=0.0):
    """Replace the scp argv with a shell stub that records its arguments,
    prints `stderr`, optionally sleeps and exits `rc`. The transfer arguments
    (`local`, `user@host:remote`) land in $1/$2 exactly as scp would see
    them, so argument order is still observable."""
    record = tmp_path / "argv.json"
    script = (
        f"printf '%s' {shlex.quote(stderr)} >&2; "
        f"python3 -c 'import json,sys; json.dump(sys.argv[2:], open(sys.argv[1], \"w\"))' "
        f"{shlex.quote(str(record))} \"$@\"; "
        f"sleep {sleep}; exit {rc}"
    )
    monkeypatch.setattr(client, "_scp_base", lambda: ["sh", "-c", script, "scp-stub"])
    return lambda: json.loads(record.read_text()) if record.exists() else None


@pytest.mark.parametrize(
    ("operation", "returncode", "stderr", "error_class", "transport"),
    [
        # scp's own file handling on a working connection: caller errors.
        ("push", 1, "No such file or directory", SCPFileError, False),
        ("pull", 1, "Permission denied", SCPFileError, False),
        ("push", 1, "protocol error", SCPFileError, False),
        # ssh itself failed (255): transport class, with evidence retained.
        # (A bare `scp: Connection closed` is the SFTP-refusal signature and
        # is retried with `scp -O` first: test_guest_reach.py.)
        ("pull", 255, "ssh: Could not resolve hostname guest: Name or service not known", SSHError, False),
        ("push", 255, "mux failed: Broken pipe", SSHError, True),
        ("pull", 255, "Connection timed out during banner exchange", SSHError, True),
    ],
)
def test_scp_nonzero_maps_exit_code_to_error_class(
    monkeypatch, tmp_path, client, operation, returncode, stderr, error_class, transport
):
    source = tmp_path / "source.bin"
    source.write_bytes(b"data")
    _stub_scp(monkeypatch, client, tmp_path, rc=returncode, stderr=stderr)

    with pytest.raises(error_class) as raised:
        if operation == "push":
            client.push(str(source), "/root/source.bin")
        else:
            client.pull("/root/source.bin", str(tmp_path / "dest.bin"))

    assert raised.value.__class__ is error_class
    assert raised.value.returncode == returncode
    assert raised.value.stderr == stderr
    # The scp wording is preserved so the reason stays visible to the caller.
    assert str(raised.value) == f"SCP {operation} failed: {stderr}"
    if error_class is SSHError:
        assert is_transport_failure(raised.value.returncode, raised.value.stderr) is transport


def test_scp_file_error_is_operational_not_transport():
    """exit 1 (`QMUError`), never the infra class an agent retries on."""
    assert issubclass(SCPFileError, QMUError)
    assert not issubclass(SCPFileError, SSHError)


def test_push_missing_local_source_does_not_spawn_scp(monkeypatch, tmp_path, client):
    def forbidden(*args, **kwargs):
        raise AssertionError("scp must not run for a missing local source")

    monkeypatch.setattr("qmu.ssh.subprocess.Popen", forbidden)
    monkeypatch.chdir(tmp_path)
    missing = "-Jo's missing file"

    with pytest.raises(SCPFileError, match=f"Local file not found: {missing}") as raised:
        client.push(missing, "/root/")

    assert raised.value.returncode is None
    assert raised.value.stderr == ""
    assert shlex.split(raised.value.hint.split(": ", 1)[1]) == ["ls", "-l", "--", missing]


def test_push_directory_is_refused_before_scp(monkeypatch, tmp_path, client):
    def forbidden(*args, **kwargs):
        raise AssertionError("scp must not run for a directory")

    monkeypatch.setattr("qmu.ssh.subprocess.Popen", forbidden)
    directory = tmp_path / "Jo's directory"
    directory.mkdir()

    with pytest.raises(SCPFileError, match="single files only") as raised:
        client.push(str(directory), "/root/")

    assert str(directory) in str(raised.value)
    archive = shlex.split(raised.value.hint.split(";", 1)[0])
    assert archive[archive.index("-C") + 1] == str(directory)


@pytest.mark.parametrize("operation", ["push", "pull"])
def test_scp_timeout_has_no_positive_transport_evidence(
    monkeypatch, tmp_path, client, operation
):
    source = tmp_path / "source.bin"
    source.write_bytes(b"data")
    _stub_scp(monkeypatch, client, tmp_path, sleep=5)
    monkeypatch.setattr(client, "scp_timeout", 0.3)

    with pytest.raises(SSHError, match=f"SCP {operation} timed out after 0.3s") as raised:
        if operation == "push":
            client.push(str(source), "/root/source.bin")
        else:
            client.pull("/root/source.bin", str(tmp_path / "dest.bin"))

    assert not isinstance(raised.value, SSHAborted)
    assert raised.value.returncode is None
    assert raised.value.stderr == ""


@pytest.mark.parametrize("operation", ["push", "pull"])
def test_scp_is_aborted_when_the_watcher_fires(monkeypatch, tmp_path, client, operation):
    """A transfer is an ssh session: a breakpoint armed on a syscall sshd's
    login path makes halts the vCPU under scp, and an unwatched transfer sat
    out its whole budget before a bare timeout. `abort_when` is polled every
    0.5 s like `run`'s and stops the child with the aborted class."""
    source = tmp_path / "source.bin"
    source.write_bytes(b"data")
    _stub_scp(monkeypatch, client, tmp_path, sleep=5)
    monkeypatch.setattr(client, "scp_timeout", 10.0)
    polls: list[int] = []

    def halted() -> bool:
        polls.append(1)
        return True

    with pytest.raises(SSHAborted, match=f"SCP {operation} aborted by qmu"):
        if operation == "push":
            client.push(str(source), "/root/source.bin", abort_when=halted)
        else:
            client.pull("/root/source.bin", str(tmp_path / "dest.bin"), abort_when=halted)

    assert polls == [1]


@pytest.mark.parametrize("operation", ["push", "pull"])
def test_scp_success_returns_none_and_keeps_argument_direction(
    monkeypatch, tmp_path, client, operation
):
    source = tmp_path / "source.bin"
    source.write_bytes(b"data")
    dest = tmp_path / "dest.bin"
    argv = _stub_scp(monkeypatch, client, tmp_path)

    if operation == "push":
        result = client.push(str(source), "/root/source.bin")
        assert result is None
        assert argv() == [str(source), "root@localhost:/root/source.bin"]
    else:
        result = client.pull("/root/source.bin", str(dest))
        assert result is None
        assert argv() == ["root@localhost:/root/source.bin", str(dest)]


@pytest.fixture(params=["sftp", "legacy"])
def local_scp(request, client, monkeypatch, tmp_path):
    """Use real OpenSSH globbing and strict filename checks without a VM.

    Replace only ssh with a local transport: run an SFTP subsystem, or
    refuse it and let scp -O's command go through the usual remote shell.
    """
    if not shutil.which("scp"):
        pytest.skip("requires OpenSSH scp")
    if request.param == "sftp":
        server = shutil.which("sftp-server") or shutil.which(
            "sftp-server", path="/usr/lib/openssh:/usr/libexec/openssh:/usr/lib/ssh:/usr/libexec"
        )
        if not server:
            pytest.skip("requires a local OpenSSH sftp-server")
        subsystem = f"exec {shlex.quote(server)}"
    else:
        subsystem = "echo 'subsystem request failed' >&2; exit 255"
    transport = tmp_path / "transport"
    transport.write_text(
        "#!/bin/sh\n"
        "for command do :; done\n"
        f'if [ "$command" = sftp ]; then {subsystem}; fi\n'
        'exec sh -c "$command"\n'
    )
    transport.chmod(0o700)
    base = client._scp_base
    monkeypatch.setattr(client, "_scp_base", lambda: [*base(), "-S", str(transport)])
    guest = tmp_path / "guest"
    guest.mkdir()
    monkeypatch.chdir(guest)
    return client, request.param


def test_push_preserves_literal_destinations_after_protocol_selection(local_scp, tmp_path):
    client, protocol = local_scp
    source = tmp_path / "my source.c"
    source.write_bytes(b"\xffsource\x00")
    directory = Path("Jo's builds")
    directory.mkdir()
    for name in ("guest's program.c", "host's binary"):
        client.push(str(source), f"~/{directory}/{name}")
        assert (directory / name).read_bytes() == b"\xffsource\x00"
    assert client.scp_legacy == (protocol == "legacy")


def test_push_directory_and_explicit_filename(local_scp, tmp_path):
    client, _ = local_scp
    source = tmp_path / "input.bin"
    directory = Path("existing")
    directory.mkdir()
    for destination, target in (
        ("existing", directory / source.name),
        ("existing/", directory / source.name),
        ("renamed.bin", Path("renamed.bin")),
    ):
        source.write_bytes(destination.encode() + b"\x00\xff")
        client.push(str(source), destination)
        assert target.read_bytes() == source.read_bytes()
    with pytest.raises(SCPFileError):
        client.push(str(source), "absent/")
    assert not Path("absent").exists()


@pytest.mark.parametrize("kind", ["symlink", "dangling", "hardlink"])
def test_pull_updates_the_local_referent(local_scp, tmp_path, kind):
    client, _ = local_scp
    Path("sample").write_bytes(b"download")
    target = tmp_path / "target"
    dest = tmp_path / "link"
    if kind != "dangling":
        target.write_bytes(b"old")
    if kind == "hardlink":
        dest.hardlink_to(target)
    else:
        dest.symlink_to(target)
    client.pull("sample", str(dest))
    assert target.read_bytes() == b"download"
    assert dest.samefile(target)
    assert dest.is_symlink() == (kind != "hardlink")


@pytest.mark.parametrize(
    ("remote", "sibling"),
    [
        ("run[1].txt", "run1.txt"),
        ("run*.txt", "run1.txt"),
        ("run?.txt", "run1.txt"),
        ("run[1]/out", "run1/out"),
        (r"run\[1].txt", r"run\1.txt"),
        ("{one,two}", "one"),
        ("Jo's $(printf file); [a]", "Jo's file; a"),
        ("-sample", "sample"),
    ],
)
def test_pull_downloads_only_the_literal_file(local_scp, tmp_path, remote, sibling):
    client, protocol = local_scp
    for path in (Path(remote), Path(sibling)):
        path.parent.mkdir(exist_ok=True)
    Path(remote).write_bytes(b"\xffliteral\x00")
    Path(sibling).write_bytes(b"sibling")
    dest = tmp_path / "dest"
    dest.mkdir()

    client.pull(remote, str(dest))
    assert {p.name: p.read_bytes() for p in dest.iterdir()} == {Path(remote).name: b"\xffliteral\x00"}
    assert client.scp_legacy == (protocol == "legacy")
    # Repeat with the selected protocol and an explicit local filename.
    client.pull(f"~/{remote}", "-result:bytes")
    assert Path("-result:bytes").read_bytes() == b"\xffliteral\x00"


def test_pull_missing_literal_never_substitutes_a_match(local_scp, tmp_path):
    client, _ = local_scp
    Path("run1.txt").write_bytes(b"sibling")
    dest = tmp_path / "out"
    dest.write_bytes(b"previous")
    with pytest.raises(SCPFileError):
        client.pull("run[1].txt", str(dest))
    assert dest.read_bytes() == b"previous"


def test_legacy_pull_rejects_unrequested_filename(monkeypatch, client, tmp_path):
    if not shutil.which("scp"):
        pytest.skip("requires OpenSSH scp")
    monkeypatch.chdir(tmp_path)
    Path("run1.txt").write_bytes(b"sibling")
    transport = tmp_path / "transport"
    transport.write_text("#!/bin/sh\nexec scp -f run1.txt\n")
    transport.chmod(0o700)
    client.scp_legacy = True
    base = client._scp_base
    monkeypatch.setattr(client, "_scp_base", lambda: [*base(), "-S", str(transport)])

    dest = tmp_path / "out"
    with pytest.raises(SCPFileError, match="filename does not match request"):
        client.pull("run[1].txt", str(dest))
    assert not dest.exists()


@pytest.mark.parametrize("legacy_selected", [False, True])
@pytest.mark.parametrize("directory", [False, True])
def test_legacy_pull_rejects_verbatim_escaped_name(
    monkeypatch, client, tmp_path, legacy_selected, directory
):
    """A non-shell scp peer can return the request's literal backslashes."""
    if not shutil.which("scp"):
        pytest.skip("requires OpenSSH scp")
    monkeypatch.chdir(tmp_path)
    escaped = r"run\[1\].txt"
    Path(escaped).write_bytes(b"wrong file")
    transport = tmp_path / "transport"
    transport.write_text(
        "#!/bin/sh\n"
        "for command do :; done\n"
        'if [ "$command" = sftp ]; then echo "subsystem request failed" >&2; exit 255; fi\n'
        f"exec scp -f {shlex.quote(escaped)}\n"
    )
    transport.chmod(0o700)
    client.scp_legacy = legacy_selected
    base = client._scp_base
    monkeypatch.setattr(client, "_scp_base", lambda: [*base(), "-S", str(transport)])
    dest = tmp_path / "destination"
    dest.mkdir()
    requested = dest / "run[1].txt"
    requested.write_bytes(b"previous")
    with pytest.raises(SCPFileError, match="filename does not match request"):
        client.pull("~/run[1].txt", str(dest if directory else requested))
    assert {p.name: p.read_bytes() for p in dest.iterdir()} == {"run[1].txt": b"previous"}


def test_pull_does_not_fold_newline_into_a_different_name(monkeypatch, client, tmp_path):
    _stub_scp(monkeypatch, client, tmp_path)
    with pytest.raises(SCPFileError, match="newline"):
        client.pull("one\ntwo", str(tmp_path))
