"""save_instance must write atomically: no truncated .json, no leftover temps.

A crash mid-write previously left a partial file that readers silently skip,
making a live VM vanish from `qmu list`. These tests pin the atomic-replace
behavior. The autouse isolate_qmu_env fixture (conftest.py) points
QMU_CACHE_DIR at a per-test tmp dir, so instances_dir() is disposable here.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from qmu.instance import (
    VMInstance,
    list_stopped_instances,
    load_instance,
    remove_instance,
    save_guest_epoch_serial_offset,
    save_instance,
)
from qmu.paths import instances_dir


def _make(vm_id: str, **overrides) -> VMInstance:
    kw = dict(
        vm_id=vm_id,
        pid=4242,
        qmp_socket="/tmp/qmp.sock",
        ssh_port=10022,
        ssh_key="/home/u/.ssh/id_rsa",
        arch="x86_64",
        gdb_port=None,
        serial_log="/tmp/serial.log",
        kernel="/boot/bzImage",
        rootfs="/var/rootfs.img",
        memory="4G",
        cpus=2,
        cmdline="console=ttyS0",
        profile="exploit-dev",
        started_at="2026-05-05T00:00:00Z",
    )
    kw.update(overrides)
    return VMInstance(**kw)


def test_save_load_roundtrip():
    inst = _make("vm-10022", arch="aarch64")
    path = save_instance(inst)
    assert path.exists()
    loaded = load_instance("vm-10022")
    assert loaded == inst
    assert loaded is not None and loaded.arch == "aarch64"


def test_load_legacy_instance_without_arch_uses_unknown_architecture():
    path = save_instance(_make("legacy", arch="x86_64"))
    payload = json.loads(path.read_text())
    payload.pop("arch")
    path.write_text(json.dumps(payload) + "\n")

    loaded = load_instance("legacy")
    assert loaded is not None
    assert loaded.arch is None


def test_orphan_serial_log_does_not_invent_guest_architecture():
    instances_dir().mkdir(parents=True)
    (instances_dir() / "orphan.serial.log").write_text("guest output")

    stopped = list_stopped_instances()

    assert len(stopped) == 1
    assert stopped[0].vm_id == "orphan"
    assert stopped[0].arch is None


def test_guest_epoch_offset_roundtrips():
    inst = _make("vm-10022", guest_epoch_serial_offset=4096)
    save_instance(inst)
    assert load_instance("vm-10022") == inst


def test_save_guest_epoch_offset_returns_new_persisted_record():
    original = _make("vm-10022", guest_epoch_serial_offset=7)
    save_instance(original)

    updated = save_guest_epoch_serial_offset(original, 99)

    assert original.guest_epoch_serial_offset == 7
    assert updated.guest_epoch_serial_offset == 99
    assert load_instance("vm-10022") == updated


@pytest.mark.parametrize(
    ("offset", "expected_error"),
    (
        pytest.param(-1, ValueError, id="negative"),
        pytest.param(True, TypeError, id="bool"),
        pytest.param(1.5, TypeError, id="float"),
        pytest.param("99", TypeError, id="string"),
        pytest.param(None, TypeError, id="none"),
    ),
)
def test_save_guest_epoch_offset_rejects_invalid_without_persisting(
    offset, expected_error
):
    original = _make("vm-10022", guest_epoch_serial_offset=7)
    record = save_instance(original)
    original_json = record.read_bytes()

    with pytest.raises(expected_error):
        save_guest_epoch_serial_offset(original, offset)

    assert original.guest_epoch_serial_offset == 7
    assert record.read_bytes() == original_json
    assert load_instance("vm-10022") == original
    assert list(instances_dir().glob("*.tmp")) == []


def test_failed_epoch_replace_preserves_old_record_and_caller(monkeypatch):
    original = _make("vm-10022", guest_epoch_serial_offset=7)
    save_instance(original)

    def fail_replace(src, dst):
        raise OSError("replace failed")

    monkeypatch.setattr("qmu.instance.os.replace", fail_replace)
    with pytest.raises(OSError, match="replace failed"):
        save_guest_epoch_serial_offset(original, 99)

    assert original.guest_epoch_serial_offset == 7
    assert load_instance("vm-10022") == original
    assert list(instances_dir().glob("*.tmp")) == []


@pytest.mark.parametrize("replacement", [False, True])
def test_late_writers_cannot_recreate_or_modify_a_reused_record(replacement, monkeypatch):
    from qmu import debug
    from qmu.commands import qmp_cmds

    original = _make("old-vm", gdb_port=1234)
    save_instance(original)
    remove_instance(original.vm_id)
    current = replace(original, started_at="later", gdb_bridge_pid=777) if replacement else None
    if current is not None:
        save_instance(current)

    def wrong_guest(*args, **kwargs):
        pytest.fail("touched a different launch")

    monkeypatch.setattr(qmp_cmds.daemon_client, "adopt_epoch", wrong_guest)
    monkeypatch.setattr(qmp_cmds, "_drop_ssh_master", wrong_guest)
    monkeypatch.setattr(debug, "reap_bridge", wrong_guest)
    qmp_cmds._persist_epoch(original, 90)
    qmp_cmds._sever_sessions(original, "system_reset")
    debug.mark_debugger_epoch(original, 90)
    assert not debug.reap_bridge_on_exit(original)
    assert load_instance(original.vm_id) == current


def test_epoch_write_holds_ownership_until_publication(monkeypatch):
    import fcntl
    import os
    from qmu import instance

    original = _make("same-vm")
    save_instance(replace(original, gdb_bridge_pid=77))
    publish = os.replace
    flock = fcntl.flock

    def publish_while_locked(src, dst):
        with monkeypatch.context() as probe:
            probe.setattr(fcntl, "flock", lambda fd, op: flock(fd, op | fcntl.LOCK_NB))
            with pytest.raises(BlockingIOError), instance.instance_artifacts_lock():
                pytest.fail("handoff overlapped publication")
        publish(src, dst)

    monkeypatch.setattr(os, "replace", publish_while_locked)
    save_guest_epoch_serial_offset(original, 19)
    updated = load_instance(original.vm_id)
    assert updated.gdb_bridge_pid == 77 and updated.guest_epoch_serial_offset == 19


def test_no_leftover_temp_files():
    save_instance(_make("vm-10022"))
    leftovers = list(instances_dir().glob("*.tmp"))
    assert leftovers == [], f"stray temp files remain: {leftovers}"


def test_overwrite_replaces_existing():
    save_instance(_make("vm-10022", pid=1))
    save_instance(_make("vm-10022", pid=2))

    loaded = load_instance("vm-10022")
    assert loaded is not None and loaded.pid == 2
    # A single record file, and no temp debris from the second write.
    assert list(instances_dir().glob("vm-10022.json*")) == [
        instances_dir() / "vm-10022.json"
    ]


def test_pretty_printed_with_trailing_newline():
    path = save_instance(_make("vm-10022"))
    text = path.read_text()
    assert text.endswith("\n")
    assert "\n  " in text  # indent=2 pretty printing


def _touch(vm_id: str, suffix: str) -> None:
    (instances_dir() / f"{vm_id}{suffix}").write_text("x")


def test_remove_instance_clears_qemu_log_by_default():
    save_instance(_make("vm-10022"))
    # launch_vm writes a <vm_id>.qemu.log alongside the serial log; a default
    # kill/prune must not orphan it.
    _touch("vm-10022", ".serial.log")
    _touch("vm-10022", ".qemu.log")
    _touch("vm-10022", ".qmp.sock")

    remove_instance("vm-10022")

    idir = instances_dir()
    assert not (idir / "vm-10022.json").exists()
    assert not (idir / "vm-10022.qmp.sock").exists()
    assert not (idir / "vm-10022.serial.log").exists()
    assert not (idir / "vm-10022.qemu.log").exists()


def test_remove_instance_keep_logs_preserves_both_logs():
    save_instance(_make("vm-10022"))
    _touch("vm-10022", ".serial.log")
    _touch("vm-10022", ".qemu.log")
    _touch("vm-10022", ".qmp.sock")

    remove_instance("vm-10022", keep_logs=True)

    idir = instances_dir()
    assert not (idir / "vm-10022.json").exists()
    assert not (idir / "vm-10022.qmp.sock").exists()
    assert (idir / "vm-10022.serial.log").exists()
    assert (idir / "vm-10022.qemu.log").exists()
