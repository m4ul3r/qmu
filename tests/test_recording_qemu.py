"""`qmu record` and `qmu replay` on a real QEMU.

QEMU's record/replay is what these commands rely on, and no double can say
whether a replay really repeats a guest. The guest is built here: it needs no
kernel, no disk and well under a second. It reads two clocks and mixes them into
its memory, so a second run that is not a replay prints other numbers and leaves
other RAM behind.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path

import pytest

from qmu import cli
from qmu.instance import find_orphan_qemus, list_instances
from qmu.paths import instance_json_path

QEMU = "qemu-system-x86_64"
RAM = 16 << 20
GUEST = r"""
typedef unsigned int u32;
typedef unsigned char u8;

/* A multiboot header, so that `-kernel` accepts this file. */
__asm__(
    ".text\n"
    ".long 0x1badb002, 0, -0x1badb002\n"
    ".globl _start\n"
    "_start: mov $stack + 4096, %esp\n"
    "push %ebx\n"
    "call guest\n");

u8 stack[4096];
u32 memory[1 << 14];

static void outb(unsigned short port, u8 value)
{
    __asm__ volatile("outb %0, %1" :: "a"(value), "Nd"(port));
}

static u8 inb(unsigned short port)
{
    u8 value;
    __asm__ volatile("inb %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

static void print(const char *text)
{
    while (*text)
        outb(0x3f8, *text++);
}

static void print_hex(u32 value)
{
    for (int shift = 28; shift >= 0; shift -= 4)
        outb(0x3f8, "0123456789abcdef"[value >> shift & 15]);
}

/* The command line ends in the number of rounds: one digit, 0 for no end. */
void guest(const u32 *boot)
{
    const char *cmdline = (const char *)boot[4];
    while (cmdline[1])
        cmdline++;
    u32 rounds = *cmdline - '0';

    for (u32 round = 1; ; round++) {
        u32 cycles;
        __asm__ volatile("rdtsc" : "=a"(cycles) :: "edx");
        outb(0x70, 0);  /* seconds of the real-time clock */
        u32 seconds = inb(0x71);
        for (u32 i = 0; i < sizeof memory / sizeof *memory; i++)
            memory[i] = memory[i] * 31 + (cycles ^ i) + seconds;
        print("round ");
        print_hex(round);
        print(" clocks ");
        print_hex(seconds);
        print(" ");
        print_hex(cycles);
        print("\n");
        if (round == rounds)
            outb(0x64, 0xfe);  /* reset */
    }
}
"""


@pytest.fixture(scope="module")
def guest(tmp_path_factory) -> Path:
    if shutil.which(QEMU) is None:
        pytest.skip(f"{QEMU} is not installed")
    if shutil.which("gcc") is None:
        pytest.skip("gcc is not installed")
    directory = tmp_path_factory.mktemp("guest")
    source, kernel = directory / "guest.c", directory / "guest.elf"
    source.write_text(GUEST)
    built = subprocess.run(
        ["gcc", "-m32", "-O1", "-ffreestanding", "-fno-pic", "-fno-stack-protector",
         "-fno-toplevel-reorder", "-nostdlib", "-static", "-Wl,-Ttext=0x100000,-n,--build-id=none",
         "-o", str(kernel), str(source)],
        capture_output=True, text=True,
    )
    if built.returncode:
        pytest.skip(f"gcc cannot build a 32-bit x86 guest: {built.stderr.strip()}")
    return kernel


@pytest.fixture
def qmu(capsys):
    """Run one qmu command: its exit code and its JSON result."""

    def run(*argv: object) -> tuple[int, dict]:
        code = cli.main(["--format", "json", *map(str, argv)])
        return code, json.loads(capsys.readouterr().out)

    yield run
    for pid in [vm.pid for vm in list_instances()] + [orphan["pid"] for orphan in find_orphan_qemus()]:
        os.kill(pid, signal.SIGKILL)


@pytest.fixture
def record(qmu, guest, tmp_path):
    """Start recording the guest as VM 'rec'. With 0 rounds it runs until it is stopped."""

    def start(rounds: int, *, reboot: bool = False) -> Path:
        directory = tmp_path / "rec"
        code, started = qmu(
            "record", "start", directory, "--harness", *([] if reboot else ["--no-reboot"]),
            "--kernel", guest, "--cmdline", rounds, "--memory", f"{RAM >> 20}M", "--name", "rec",
        )
        if "does not read" in started.get("error", ""):
            pytest.skip(started["error"])
        assert code == 0, started
        eventually(lambda: b"round 00000002" in (directory / "serial.log").read_bytes())
        return directory

    return start


@pytest.fixture
def finish(qmu):
    """`qmu record stop`, which has to succeed."""

    def stop(directory: Path) -> dict:
        code, stopped = qmu("record", "stop", directory)
        assert code == 0, stopped
        return stopped

    return stop


def eventually(condition) -> None:
    deadline = time.monotonic() + 60
    while not condition():
        assert time.monotonic() < deadline, "the guest took over a minute"
        time.sleep(0.05)


def state(qmu, vm: str, dump: Path) -> tuple[str, str]:
    """Registers of a stopped VM and a hash of all its RAM."""
    code, registers = qmu("monitor", "info registers", "--vm", vm)
    assert code == 0, registers
    arguments = {"val": 0, "size": RAM, "filename": str(dump)}
    code, saved = qmu("qmp", "pmemsave", "--vm", vm, "--args", json.dumps(arguments))
    assert code == 0, saved
    return registers["output"], hashlib.sha256(dump.read_bytes()).hexdigest()


def test_a_replay_is_the_recorded_guest_again(qmu, record, finish, tmp_path):
    directory = record(rounds=9)
    eventually(lambda: qmu("qmp", "query-status", "--vm", "rec")[1]["result"]["status"] == "shutdown")
    recorded = state(qmu, "rec", tmp_path / "ram")
    stopped = finish(directory)
    assert stopped["ended"]["reason"] == "guest-reset"

    code, replayed = qmu("replay", directory, "--stop-at", "end", "--name", "rep")
    assert code == 0, replayed
    assert replayed["icount"] == stopped["final_icount"] > 0
    assert state(qmu, "rep", tmp_path / "ram") == recorded
    console = (directory / "serial.log").read_bytes()
    assert console.count(b"round") == 9
    assert Path(replayed["serial_log"]).read_bytes() == console


def test_a_recording_goes_on_when_the_guest_reboots(qmu, record, finish):
    directory = record(rounds=2, reboot=True)
    console = directory / "serial.log"
    eventually(lambda: console.read_bytes().count(b"round 00000001") > 2)
    stopped = finish(directory)
    code, replayed = qmu("replay", directory)
    assert (code, replayed["icount"]) == (0, stopped["ended"]["icount"]), replayed


def test_the_qemu_behind_a_wrapper_script_is_hashed_too(record, tmp_path, monkeypatch):
    qemu = Path(shutil.which(QEMU)).resolve()
    wrapper = tmp_path / "bin" / QEMU
    wrapper.parent.mkdir()
    wrapper.write_text(f'#!/bin/sh\nexec {qemu} "$@"\n')
    wrapper.chmod(0o755)
    monkeypatch.setenv("PATH", f"{wrapper.parent}:{os.environ['PATH']}")
    manifest = json.loads((record(rounds=9) / "recording.json").read_text())
    assert manifest["qemu"]["path"] == str(wrapper)
    assert [extra["path"] for extra in manifest["extra_files"]] == [str(qemu)]


def test_a_stopped_replay_and_a_changed_kernel_are_refused(qmu, record, finish, guest):
    directory = record(rounds=9)
    finish(directory)
    code, replayed = qmu("replay", directory, "--stop-at", 1_000_000, "--name", "rep")
    assert (code, replayed["icount"]) == (0, 1_000_000)
    code, refused = qmu("cont", "--vm", "rep")
    assert (code, refused["guest_state"]) == (1, "paused")
    assert f"qmu replay {directory} --stop-at" in refused["hint"]

    original = guest.read_bytes()
    try:
        guest.write_bytes(original + b"\0")
        code, refused = qmu("replay", directory)
    finally:
        guest.write_bytes(original)
    assert (code, refused["error_type"]) == (1, "RecordingMismatch")
    assert [mismatch["what"] for mismatch in refused["mismatches"]] == ["kernel"]


@pytest.mark.parametrize("way, frozen", [
    # QEMU does nothing for longer than any other VM would get to exit.
    ("kill", 3), ("replaced", 3), ("orphan-kill", 1), ("orphan-prune", 1), ("orphan-stop", 1),
])
def test_a_recording_survives_every_way_its_vm_ends(qmu, record, finish, guest, way, frozen):
    directory = record(rounds=0)
    pid = json.loads((directory / "recording.json").read_text())["vm"]["pid"]
    if way.startswith("orphan"):
        instance_json_path("rec").unlink()
        assert [vm["status"] for vm in qmu("list")[1]["vms"]] == ["orphaned"]
    os.kill(pid, signal.SIGSTOP)
    threading.Timer(frozen, os.kill, (pid, signal.SIGCONT)).start()

    if way in ("kill", "orphan-kill"):
        code, ended = qmu("kill", "--vm", "rec")
        assert code == 0, ended
        assert (ended["recording"], ended["recording_closed"]) == (str(directory), True)
    elif way == "orphan-prune":
        code, ended = qmu("prune", "--orphans")
        assert code == 0, ended
        assert ended["recordings_closed"] == [{"pid": pid, "recording": str(directory)}]
    elif way == "replaced":
        code, ended = qmu(
            "launch", "--harness", "--kernel", guest, "--cmdline", 0, "--memory", "16M", "--name", "rec",
        )
        assert (code, ended["replaced"]["pid"]) == (0, pid), ended
        assert any(f"qmu record stop {directory}" in warning for warning in ended["warnings"])

    stopped = finish(directory)
    assert (directory / "qemu.log").is_file()
    code, replayed = qmu("replay", directory)
    assert (code, replayed["icount"]) == (0, stopped["ended"]["icount"]), replayed


def test_a_forced_kill_says_that_the_recording_is_lost(qmu, record):
    directory = record(rounds=0)
    code, killed = qmu("kill", "--vm", "rec", "--force")
    assert (code, killed["recording_closed"]) == (0, False)
    assert any("is lost" in warning for warning in killed["warnings"])
    code, stopped = qmu("record", "stop", directory)
    assert code == 1
    assert "killed before it closed" in stopped["error"]
