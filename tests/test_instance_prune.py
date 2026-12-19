from __future__ import annotations

import json
import os
import select
import socket
import subprocess
import time
from pathlib import Path

import pytest

from qmu import cli
import qmu.instance as instance_module
from qmu.commands import lifecycle
from qmu.instance import (
    InstanceArtifacts,
    VMInstance,
    discover_instance_artifacts,
    list_prunable_instance_ids,
    proc_pid_start,
    remove_instance,
    save_instance,
)
from qmu.paths import instances_dir, spill_root, ssh_control_dir
from qmu.runtime import mark_spill_artifact


@pytest.fixture(autouse=True)
def short_isolated_roots(tmp_path, monkeypatch):
    """Keep real Unix socket paths short and every artifact per-test."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("QMU_CACHE_DIR", "cache")
    monkeypatch.setenv("QMU_TEMP_DIR", "runtime")


def _touch(vm_id: str, suffix: str, *, mtime: float = 1.0) -> Path:
    path = instances_dir() / f"{vm_id}{suffix}"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x")
    os.utime(path, (mtime, mtime))
    return path


def _instance(
    vm_id: str,
    *,
    pid: int = 999_999_999,
    pid_start: str | None = None,
) -> VMInstance:
    return VMInstance(
        vm_id=vm_id,
        pid=pid,
        qmp_socket=str(instances_dir() / f"{vm_id}.qmp.sock"),
        ssh_port=None,
        ssh_key=None,
        ssh_user="root",
        gdb_port=None,
        serial_log=str(instances_dir() / f"{vm_id}.serial.log"),
        kernel="/boot/bzImage",
        rootfs=None,
        memory="1G",
        cpus=1,
        cmdline="console=ttyS0",
        profile="exploit-dev",
        started_at="2026-07-09T00:00:00Z",
        harness=True,
        nic_model=None,
        pid_start=pid_start,
    )


def _stale_qmp(vm_id: str, *, mtime: float = 1.0) -> Path:
    path = instances_dir() / f"{vm_id}.qmp.sock"
    path.parent.mkdir(parents=True, exist_ok=True)
    control = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        control.bind(str(path))
    finally:
        control.close()
    os.utime(path, (mtime, mtime))
    return path


@pytest.fixture
def sleeper():
    proc = subprocess.Popen(["sleep", "30"])
    try:
        yield proc
    finally:
        if proc.returncode is None:
            proc.terminate()
            proc.wait()


def test_discover_instance_artifacts_groups_only_known_suffixes():
    json_path = _touch("failed", ".json")
    qmp = _touch("failed", ".qmp.sock")
    serial = _touch("failed", ".serial.log")
    qemu = _touch("failed", ".qemu.log")
    _touch("failed", ".unknown")

    assert discover_instance_artifacts() == [
        InstanceArtifacts(
            vm_id="failed",
            instance=None,
            invalid_json=True,
            json_path=json_path,
            qmp_socket=qmp,
            serial_log=serial,
            qemu_log=qemu,
        )
    ]


def test_qemu_log_only_remnant_is_discoverable_and_age_gated():
    _touch("failed", ".qemu.log", mtime=900.0)
    assert [item.vm_id for item in discover_instance_artifacts()] == ["failed"]
    assert list_prunable_instance_ids(
        older_than_seconds=100.0, now=1000.0
    ) == ["failed"]
    assert list_prunable_instance_ids(
        older_than_seconds=100.1, now=1000.0
    ) == []


def test_qmp_only_remnant_is_discoverable():
    qmp = _touch("qmp-only", ".qmp.sock")
    assert discover_instance_artifacts() == [
        InstanceArtifacts(
            vm_id="qmp-only",
            instance=None,
            invalid_json=False,
            json_path=None,
            qmp_socket=qmp,
            serial_log=None,
            qemu_log=None,
        )
    ]


def test_live_qmp_only_bundle_is_not_prunable():
    path = instances_dir() / "live-qmp.qmp.sock"
    path.parent.mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        listener.listen()
        os.utime(path, (1.0, 1.0))
        assert list_prunable_instance_ids(
            older_than_seconds=0.0, now=1000.0
        ) == []
        assert path.exists()


def test_stale_qmp_only_bundle_is_prunable_at_age_boundary():
    _stale_qmp("stale-qmp", mtime=900.0)
    assert list_prunable_instance_ids(
        older_than_seconds=100.0, now=1000.0
    ) == ["stale-qmp"]


def test_indeterminate_qmp_probe_is_not_prunable(monkeypatch):
    path = _stale_qmp("uncertain-qmp", mtime=1.0)
    monkeypatch.setattr(
        instance_module, "probe_unix_socket", lambda _path: "indeterminate"
    )
    assert list_prunable_instance_ids(
        older_than_seconds=0.0, now=1000.0
    ) == []
    assert path.exists()


@pytest.mark.skipif(not os.path.isdir("/proc"), reason="live identity needs /proc")
def test_parseable_live_instance_is_never_prunable(sleeper):
    start = proc_pid_start(sleeper.pid)
    assert start is not None
    save_instance(_instance("live", pid=sleeper.pid, pid_start=start))
    _touch("live", ".qemu.log", mtime=1.0)

    assert list_prunable_instance_ids(
        older_than_seconds=0.0, now=1000.0
    ) == []


def test_parseable_stopped_instance_retains_immediate_prune_behavior():
    save_instance(_instance("stopped"))
    assert list_prunable_instance_ids(
        older_than_seconds=1_000_000.0, now=1000.0
    ) == ["stopped"]


def test_serial_only_orphan_retains_immediate_prune_behavior():
    _touch("serial-only", ".serial.log", mtime=999.9)
    assert list_prunable_instance_ids(
        older_than_seconds=1_000_000.0, now=1000.0
    ) == ["serial-only"]


def test_malformed_json_without_serial_is_skipped_conservatively():
    json_path = _touch("invalid", ".json", mtime=1.0)
    json_path.write_text("{not-json")
    _touch("invalid", ".qemu.log", mtime=1.0)

    bundles = discover_instance_artifacts()
    assert [(bundle.vm_id, bundle.invalid_json) for bundle in bundles] == [
        ("invalid", True)
    ]
    assert list_prunable_instance_ids(
        older_than_seconds=0.0, now=1000.0
    ) == []


def test_refusal_reasons_distinguish_age_from_malformed_metadata(monkeypatch):
    """A malformed `.json` is refused at ANY age; a young qemu-log remnant is
    refused by the cutoff; a parseable record whose QMP socket still answers
    is refused for that. `classify_vm` must name which (#109)."""
    json_path = _touch("invalid", ".json", mtime=1.0)
    json_path.write_text("{not-json")
    _touch("invalid", ".qemu.log", mtime=1.0)
    young = _touch("young", ".qemu.log", mtime=999.0)
    save_instance(_instance("busy"))
    busy_sock = _stale_qmp("busy")
    monkeypatch.setattr(
        instance_module, "probe_unix_socket",
        lambda path: "alive" if path == busy_sock else "stale",
    )
    monkeypatch.setattr(instance_module, "find_orphan_qemus", lambda: [])

    refused = instance_module.prune_refusals(older_than_seconds=0.0, now=1000.0)
    assert refused == {
        "invalid": (instance_module.HELD_MALFORMED_METADATA, json_path),
        "busy": (instance_module.HELD_QMP_BUSY, busy_sock),
    }
    refused = instance_module.prune_refusals(older_than_seconds=100.0, now=1000.0)
    assert refused["young"] == (instance_module.HELD_AGE, young)
    assert set(refused) == {"invalid", "young", "busy"}
    assert list_prunable_instance_ids(older_than_seconds=100.0, now=1000.0) == []

    monkeypatch.setattr(instance_module.time, "time", lambda: 1000.0)
    invalid = instance_module.classify_vm("invalid", older_than_seconds=0.0)
    assert (invalid["state"], invalid["held_reason"], invalid["held_path"]) == (
        instance_module.VM_HELD_BACK, "malformed-metadata", str(json_path)
    )
    assert instance_module.classify_vm("young", older_than_seconds=100.0)["held_reason"] == "age"
    assert instance_module.classify_vm("young", older_than_seconds=0.0)["held_reason"] is None
    assert instance_module.classify_vm("busy", older_than_seconds=0.0)["held_reason"] == "qmp-busy"
    assert instance_module.held_back_vms(older_than_seconds=100.0) == [
        {"vm_id": "busy", "reason": "qmp-busy", "path": str(busy_sock)},
        {"vm_id": "invalid", "reason": "malformed-metadata", "path": str(json_path)},
        {"vm_id": "young", "reason": "age", "path": str(young)},
    ]


def test_discovery_ignores_unknown_suffixes_nested_content_and_unrelated_files():
    real = _touch("real", ".qemu.log")
    _touch("unknown", ".other")
    nested = instances_dir() / "nested"
    nested.mkdir()
    (nested / "nested.qemu.log").write_text("nested")
    directory = instances_dir() / "directory.qemu.log"
    directory.mkdir()
    symlink = instances_dir() / "symlink.qemu.log"
    symlink.symlink_to(real.resolve())

    assert [bundle.vm_id for bundle in discover_instance_artifacts()] == ["real"]


def test_remove_instance_is_idempotent_for_qemu_log_and_qmp_only_bundle():
    qemu = _touch("failed", ".qemu.log")
    qmp = _touch("failed", ".qmp.sock")

    remove_instance("failed")
    remove_instance("failed")

    assert not qemu.exists()
    assert not qmp.exists()


@pytest.mark.parametrize("keep", [False, True])
@pytest.mark.parametrize("successor", ["live", "stopped", "log-only", "busy"])
@pytest.mark.parametrize("all_vms", [False, True])
def test_delayed_prune_never_removes_a_successor(
    monkeypatch, capsys, keep, successor, all_vms
):
    from contextlib import ExitStack
    from qmu import vm

    old = _instance("same", pid=0)
    if successor != "log-only":
        save_instance(old)
    serial = _touch("same", ".serial.log")
    other = _touch("unrelated", ".serial.log")
    scan = lifecycle._unmanaged_cache
    with ExitStack() as pending:
        def handoff():
            if successor == "busy":
                pending.enter_context(vm._lock_vm_name("same", wait=False))
            else:
                serial.rename(serial.with_suffix(".previous"))
                serial.write_text("second launch")
                if successor != "log-only":
                    new = _instance("same", pid=os.getpid() if successor == "live" else 0)
                    new.started_at = "next launch"
                    save_instance(new)
            return scan()

        monkeypatch.setattr(lifecycle, "_unmanaged_cache", handoff)
        selector = ["--all"] if all_vms else ["--vm", "same"]
        flags = ["--keep-logs"] if keep else []
        rc = cli.main(["--format", "json", "prune", *selector, *flags])
    result = json.loads(capsys.readouterr().out)
    assert rc == 1 and not result["ok"]
    assert result["held_back"] == ["same"] and result["hint"]
    assert result["pruned"] == (["unrelated"] if all_vms else [])
    assert other.exists() == (keep or not all_vms)
    assert serial.read_text() == ("x" if successor == "busy" else "second launch")
    now = instance_module.load_instance("same")
    if successor == "log-only":
        assert now is None
    else:
        assert now.started_at == (old.started_at if successor == "busy" else "next launch")


def test_kept_epoch_follows_only_its_original_log():
    inst = _instance("scope", pid=0)
    inst.guest_epoch_serial_offset = len("old\n")
    save_instance(inst)
    serial = _touch("scope", ".serial.log")
    serial.write_text("old\nnew\n")
    for _ in range(2):
        assert cli.main(["prune", "--vm", "scope", "--keep-logs"]) == 0
        assert instance_module.find_instance("scope").guest_epoch_serial_offset == 4
    serial.rename(serial.with_suffix(".previous"))
    serial.write_text("now\nnew\n")
    assert cli.main(["wait", "--vm", "scope", "--pattern", "^now$"]) == 0
    assert cli.main(["prune", "--vm", "scope"]) == 0
    assert not list(instances_dir().glob("scope.serial.epoch"))


@pytest.mark.parametrize("damage", [
    "mtime", "size", "identity", "negative", "zero", "past-eof", "boolean", "missing",
    "encoding", "oversized", "nested",
])
def test_kept_epoch_rejects_untrustworthy_boundaries(damage, capsys):
    inst = _instance("scope", pid=0)
    serial = _touch("scope", ".serial.log")
    serial.write_text("discarded\n")
    inst.guest_epoch_serial_offset = serial.stat().st_size
    save_instance(inst)
    remove_instance("scope", keep_logs=True)
    wait = ["--format", "json", "wait", "--vm", "scope", "--pattern", "discarded"]
    # Exactly EOF is a valid restore with no new console output.
    assert cli.main(wait) == 1
    assert json.loads(capsys.readouterr().out)["scan_offset"] == inst.guest_epoch_serial_offset

    epoch = serial.with_suffix(".epoch")
    scope = json.loads(epoch.read_text())
    if damage in ("mtime", "size"):
        mtime = serial.stat().st_mtime_ns
        if damage == "size":
            serial.write_text("discarded\nmore\n")
        else:
            mtime += 2_000_000_000
        os.utime(serial, ns=(mtime, mtime))
    elif damage == "encoding":
        epoch.write_bytes(b"\xff")
    elif damage == "oversized":
        epoch.write_text(json.dumps(scope) + " " * 65536)
    elif damage == "nested":
        epoch.write_text("[" * 1500 + "]" * 1500)
    else:
        if damage == "identity":
            scope["log"][1] = True  # Not proof of a different file.
        elif damage == "missing":
            del scope["offset"]
        else:
            scope["offset"] = {
                "boolean": True, "negative": -1, "zero": 0, "past-eof": serial.stat().st_size + 1,
            }[damage]
        epoch.write_text(json.dumps(scope))

    assert cli.main(wait) == 4
    result = json.loads(capsys.readouterr().out)
    assert result["inconclusive"] is True and "matched" not in result
    assert epoch.name in result["error"]


def test_failed_epoch_publication_does_not_drop_metadata(monkeypatch):
    inst = _instance("scope", pid=0)
    inst.guest_epoch_serial_offset = 2
    save_instance(inst)
    serial = _touch("scope", ".serial.log")
    serial.write_text("a\nb\n")

    def disk_full(*args):
        raise OSError("disk full")

    monkeypatch.setattr(instance_module.os, "replace", disk_full)
    assert cli.main(["prune", "--vm", "scope", "--keep-logs"]) == 4
    assert instance_module.load_instance("scope") == inst
    assert serial.read_text() == "a\nb\n"


def test_prune_all_removes_aged_qemu_log_only_bundle(capsys):
    qemu = _touch("old-log", ".qemu.log", mtime=1.0)

    rc = cli.main(
        ["prune", "--all", "--older-than", "100", "--format", "text"]
    )

    assert rc == 0
    assert not qemu.exists()
    assert "old-log" in capsys.readouterr().out


def test_prune_all_holds_back_young_qemu_log_only_bundle(capsys):
    """#104: the age gate withholding it is an outcome `prune` must disclose,
    not silence — the remnant is on disk and `--older-than 0` removes it."""
    qemu = _touch("young-log", ".qemu.log", mtime=1.0)

    rc = cli.main(
        ["prune", "--all", "--older-than", "1e20", "--format", "json"]
    )

    assert rc == 0
    assert qemu.exists()
    payload = json.loads(capsys.readouterr().out)
    assert payload["pruned"] == [] and payload["held_back"] == ["young-log"]


def test_qemu_log_only_remnant_is_seen_by_every_command(capsys):
    """#104: `prune --older-than 0` removed a `.qemu.log`-only remnant that
    `list` omitted, `prune --dry-run` called absent, and `status`/`kill`
    answered with exit 1 "No running VMs". One discovery feeds them all."""
    qemu = _touch("rev-17", ".qemu.log", mtime=time.time())
    found = {}

    assert cli.main(["list", "--format", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)["vms"]
    found["list"] = [r for r in rows if r["vm_id"] == "rev-17"]
    assert found["list"] and found["list"][0]["status"] == "stopped"
    assert found["list"][0]["logs_retained"] is False

    assert cli.main(["status", "--vm", "rev-17", "--format", "json"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["status"] == "held_back"
    assert status["qemu_log"] == str(qemu) and status["serial_log"] is None

    assert cli.main(["prune", "--vm", "rev-17", "--dry-run", "--format", "json"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["found"] is True and preview["held_back"] == ["rev-17"]
    assert preview["would_prune"] == [] and qemu.exists()

    assert cli.main(["kill", "--vm", "rev-17", "--format", "json"]) == 0
    killed = json.loads(capsys.readouterr().out)
    assert killed["already_stopped"] is True and killed["logs_retained"] is False
    assert qemu.exists(), "kill on a stopped remnant preserves it"

    assert cli.main(
        ["prune", "--vm", "rev-17", "--dry-run", "--older-than", "0", "--format", "json"]
    ) == 0
    assert json.loads(capsys.readouterr().out)["would_prune"] == ["rev-17"]
    assert cli.main(["prune", "--vm", "rev-17", "--older-than", "0", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["pruned"] == ["rev-17"]
    assert not qemu.exists()


def test_stale_qmp_only_remnant_is_classified_not_absent():
    _stale_qmp("stale-only", mtime=1.0)
    info = instance_module.classify_vm("stale-only", older_than_seconds=1e20)
    assert info["state"] == instance_module.VM_HELD_BACK
    assert instance_module.classify_vm("stale-only", older_than_seconds=0)["state"] == (
        instance_module.VM_STOPPED
    )


def test_list_only_probes_matching_qmp_remnants(monkeypatch, capsys):
    """#256: both remnant discovery and the held-reason check can connect."""
    monkeypatch.setattr(lifecycle, "find_orphan_qemus", lambda: [])
    monkeypatch.setattr(instance_module, "find_orphan_qemus", lambda: [])
    save_instance(_instance("stopped", pid=0))
    _touch("young", ".qemu.log", mtime=time.time())
    _stale_qmp("stale")

    def inventory(*args):
        assert cli.main(["list", "--format", "json", *args]) == 0
        rows = json.loads(capsys.readouterr().out)["vms"]
        return sorted((row["vm_id"], row["held_reason"]) for row in rows)

    path = instances_dir() / "busy.qmp.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        listener.listen()
        # Old enough to reach the socket probe in prune_refusal, not just discovery.
        os.utime(path, (1.0, 1.0))
        assert inventory("--vm", "absent") == []
        assert inventory("--vm", "stopped") == [("stopped", None)]
        assert inventory("--vm", "young") == [("young", "age")]
        assert inventory("--vm", "stale") == [("stale", None)]
        assert not select.select([listener], [], [], 0)[0]

        # A listening socket alone isn't a stopped VM; a stale one still is.
        assert inventory("--vm", "busy") == []
        assert select.select([listener], [], [], 0)[0]
        assert inventory() == [("stale", None), ("stopped", None), ("young", "age")]


def test_prune_all_skips_live_qmp_only_bundle(capsys):
    path = instances_dir() / "live-cli.qmp.sock"
    path.parent.mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        listener.listen()
        os.utime(path, (1.0, 1.0))

        rc = cli.main(
            ["prune", "--all", "--older-than", "0", "--format", "text"]
        )

        assert rc == 0
        assert path.exists()
        assert capsys.readouterr().out == "No stopped VMs to prune.\n"


def test_prune_vm_removes_stale_qmp_only_bundle(capsys):
    path = _stale_qmp("stale-cli", mtime=1.0)

    rc = cli.main(
        [
            "prune",
            "--vm",
            "stale-cli",
            "--older-than",
            "0",
            "--format",
            "text",
        ]
    )

    assert rc == 0
    assert not path.exists()
    assert "stale-cli" in capsys.readouterr().out


def test_prune_keep_logs_preserves_both_logs_for_orphan_bundle(capsys):
    serial = _touch("forensics", ".serial.log")
    qemu = _touch("forensics", ".qemu.log")
    qmp = _touch("forensics", ".qmp.sock")

    rc = cli.main(
        [
            "prune",
            "--all",
            "--older-than",
            "0",
            "--keep-logs",
            "--format",
            "json",
        ]
    )

    assert rc == 0
    assert json.loads(capsys.readouterr().out) == {
        "ok": True,
        # Disclosed on EVERY prune branch, from one helper: prune reaches
        # instances/ and runtime_root() only, so a caller must be able to see
        # that kernels/, targets/ and rootfs/ were not covered. Empty here
        # because the isolated test cache has no such subtrees.
        "unmanaged_cache": {
            "subtrees": [],
            "hint": "qmu cache du",
            "reclaim_hint": "qmu prune --build-residue --dry-run",
        },
        # Explicitly False, never absent: a caller must be able to tell that a
        # --dry-run request was honored as a real prune vs. silently dropped.
        "dry_run": False,
        "pruned": ["forensics"],
        # Always present, so a script gating on `pruned` being empty cannot
        # conclude the cache is clean while `qmu list` still shows a remnant.
        "held_back": [],
        "refused": [],
        "keep_logs": True,
    }
    assert serial.exists()
    assert qemu.exists()
    assert not qmp.exists()


def test_prune_instance_is_idempotent(capsys):
    qemu = _touch("once", ".qemu.log", mtime=1.0)

    first = cli.main(
        ["prune", "--all", "--older-than", "0", "--format", "text"]
    )
    capsys.readouterr()
    second = cli.main(
        ["prune", "--all", "--older-than", "0", "--format", "text"]
    )

    assert first == second == 0
    assert not qemu.exists()
    assert capsys.readouterr().out == "No stopped VMs to prune.\n"


def test_prune_runtime_json_result_shape(capsys):
    artifact = spill_root() / "old.txt"
    artifact.write_text("owned")
    mark_spill_artifact(artifact, created_at=1.0)
    control_path = ssh_control_dir() / "cm-live"

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(control_path))
        listener.listen()
        os.utime(control_path, (1.0, 1.0))

        rc = cli.main(
            [
                "prune",
                "--runtime",
                "--older-than",
                "86400",
                "--format",
                "json",
            ]
        )

        assert rc == 0
        assert json.loads(capsys.readouterr().out) == {
            "ok": True,
            "unmanaged_cache": {
                "subtrees": [],
                "hint": "qmu cache du",
                "reclaim_hint": "qmu prune --build-residue --dry-run",
            },
            "runtime": {
                "older_than_seconds": 86400.0,
                "removed": [{"kind": "spill", "path": str(artifact)}],
                "skipped_live": [
                    {"kind": "ssh-control", "path": str(control_path)}
                ],
                "skipped_indeterminate": [],
            },
        }
        assert not artifact.exists()
        assert control_path.exists()


def test_prune_runtime_ndjson_is_one_valid_object_line(capsys):
    rc = cli.main(
        [
            "prune",
            "--runtime",
            "--older-than",
            "0",
            "--format",
            "ndjson",
        ]
    )
    lines = capsys.readouterr().out.splitlines()

    assert rc == 0
    assert len(lines) == 1
    assert json.loads(lines[0]) == {
        "ok": True,
        "unmanaged_cache": {
            "subtrees": [],
            "hint": "qmu cache du",
            "reclaim_hint": "qmu prune --build-residue --dry-run",
        },
        "runtime": {
            "older_than_seconds": 0.0,
            "removed": [],
            "skipped_live": [],
            "skipped_indeterminate": [],
        },
    }


def test_prune_runtime_text_reports_counts(capsys):
    artifact = spill_root() / "old.txt"
    artifact.write_text("owned")
    mark_spill_artifact(artifact, created_at=1.0)

    rc = cli.main(
        ["prune", "--runtime", "--older-than", "0", "--format", "text"]
    )

    assert rc == 0
    assert capsys.readouterr().out == (
        "Pruned 1 qmu-owned runtime artifact(s); "
        "skipped 0 live and 0 indeterminate.\n"
    )
    assert not artifact.exists()


def test_prune_runtime_rejects_keep_logs(capsys):
    rc = cli.main(
        [
            "prune",
            "--runtime",
            "--older-than",
            "0",
            "--keep-logs",
            "--format",
            "text",
        ]
    )

    assert rc == 1
    assert "--keep-logs applies only to instance pruning." in capsys.readouterr().err


def _option_help(subcommand: str, flag: str) -> str:
    """The real argparse help string for one option of one subcommand.

    Read off cli.build_parser() rather than mirrored here, so the assertion
    cannot pass against a hand-copied string that has since drifted.
    """
    import argparse

    from qmu.cli import build_parser

    for action in build_parser()._actions:
        if isinstance(action, argparse._SubParsersAction):
            for option in action.choices[subcommand]._actions:
                if flag in option.option_strings:
                    return option.help or ""
    raise AssertionError(f"no {flag} option on `qmu {subcommand}`")


def test_older_than_help_states_where_it_does_and_does_not_gate(capsys):
    """F10: the help read as a blanket age gate on "remnant" pruning, but a
    stopped VM that still has its instance record prunes at ANY age — measured
    below. `qmu status` on a stopped VM prescribes `--older-than 0`, so a
    caller who cross-checks that advice against `--help` concluded the advice
    was wrong (or the flag a no-op) instead of learning which artifacts the
    cutoff actually covers.
    """
    save_instance(_instance("recorded"))
    _touch("recorded", ".serial.log", mtime=time.time())

    # Default cutoff is 86400s and the artifacts are seconds old, yet the
    # record-backed VM is still eligible: the cutoff never applied here.
    rc = cli.main(["prune", "--vm", "recorded", "--dry-run", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert payload["would_prune"] == ["recorded"]
    assert payload["held_back"] == []

    help_text = _option_help("prune", "--older-than")
    assert "--vm/--all" in help_text, "the VM-record path is unmentioned"
    assert "metadata-free remnants" in help_text
    assert "prune at any age" in help_text
    assert "--older-than 0" in help_text
