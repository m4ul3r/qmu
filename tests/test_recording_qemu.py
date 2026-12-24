"""`qmu record` and `qmu replay` on a real QEMU.

QEMU's record/replay is what these commands rely on, and no double can say
whether a replay really repeats a guest. The guest is built here: it needs no
kernel, no disk and well under a second. It reads two clocks and mixes them into
its memory, so a second run that is not a replay prints other numbers and leaves
other RAM behind.
"""

from __future__ import annotations

import functools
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

from qmu import cli, ssh
from qmu.instance import find_orphan_qemus, list_instances
from qmu.paths import instance_json_path

QEMU = "qemu-system-x86_64"
RAM = 16 << 20
GUEST = r"""
typedef unsigned int u32;
typedef unsigned char u8;

u8 stack[4096] __attribute__((aligned(16)));
u32 memory[1 << 14];

#ifdef __i386__

/* A multiboot header, so that `-kernel` accepts this file. */
__asm__(
    ".text\n"
    ".long 0x1badb002, 0, -0x1badb002\n"
    ".globl _start\n"
    "_start: mov $stack + 4096, %esp\n"
    "push 16(%ebx)\n"  /* the command line */
    "call guest\n");

static void outb(unsigned short port, u8 value)
{
    __asm__ volatile("outb %0, %1" :: "a"(value), "Nd"(port));
}

static void put(char character)
{
    outb(0x3f8, character);
}

static u32 cycles(void)
{
    u32 low;
    __asm__ volatile("rdtsc" : "=a"(low) :: "edx");
    return low;
}

static u32 seconds(void)
{
    u8 value;
    outb(0x70, 0);
    __asm__ volatile("inb $0x71, %0" : "=a"(value));
    return value;
}

static void reset(void)
{
    outb(0x64, 0xfe);
}

#else  /* the `virt` machine: QEMU puts a device tree at the start of its RAM */

#ifdef __aarch64__
#define FIRST "x0"
__asm__(".text\n.globl _start\n_start: ldr x0, =stack + 4096\nmov sp, x0\n"
        "ldr x0, =0x40000000\nbl guest\n.ltorg\n");
#else
#define FIRST "r0"
__asm__(".arch_extension virt\n.text\n.globl _start\n_start: ldr sp, =stack + 4096\n"
        "ldr r0, =0x40000000\nbl guest\n.ltorg\n");
#endif

static void put(char character)
{
    *(volatile u32 *)0x09000000 = character;
}

static u32 cycles(void)
{
#ifdef __aarch64__
    unsigned long low;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(low));
#else
    u32 low, high;
    __asm__ volatile("mrrc p15, 1, %0, %1, c14" : "=r"(low), "=r"(high));
#endif
    return low;
}

static u32 seconds(void)
{
    return *(volatile u32 *)0x09010000;
}

static void reset(void)
{
    register u32 call __asm__(FIRST) = 0x84000009;  /* PSCI SYSTEM_RESET */
    __asm__ volatile("hvc #0" : "+r"(call));
}

#endif

static void print(const char *text)
{
    while (*text)
        put(*text++);
}

static void print_hex(u32 value)
{
    for (int shift = 28; shift >= 0; shift -= 4)
        put("0123456789abcdef"[value >> shift & 15]);
}

/* What follows `rounds=` on the command line: one digit, 0 for no end, and a
   `p` for a guest that ends in a panic instead of a reset. */
static const char *after_rounds(const char *text)
{
    for (;; text++) {
        const char *word = "rounds=", *at = text;
        while (*word && *word == *at)
            word++, at++;
        if (!*word)
            return at;
    }
}

void guest(const char *cmdline)
{
    const char *option = after_rounds(cmdline);
    u32 rounds = *option - '0';

    for (u32 round = 1; ; round++) {
        u32 clock = cycles(), date = seconds();
        for (u32 i = 0; i < sizeof memory / sizeof *memory; i++)
            memory[i] = memory[i] * 31 + (clock ^ i) + date;
        print("round ");
        print_hex(round);
        print(" clocks ");
        print_hex(date);
        print(" ");
        print_hex(clock);
        print("\n");
        if (round == rounds && option[1] == 'p') {
            print("Kernel panic - not syncing: out of rounds\n"
                  "---[ end Kernel panic - not syncing: out of rounds ]---\n");
            for (;;)
                ;
        }
        if (round == rounds)
            reset();
    }
}
"""
COMPILERS = {
    "x86_64": ["gcc", "-m32", "-Wl,-Ttext=0x100000"],
    "aarch64": [
        "aarch64-linux-gnu-gcc", "-mgeneral-regs-only", "-mstrict-align", "-Wl,-Ttext=0x40200000",
    ],
    "arm": [
        "arm-linux-gnueabihf-gcc", "-marm", "-mgeneral-regs-only", "-mno-unaligned-access",
        "-Wl,-Ttext=0x40200000",
    ],
}
MACHINES = {
    "x86_64": [],
    "aarch64": ["--cpu", "cortex-a57", "--", "-M", "virt"],
    "arm": ["--cpu", "cortex-a15", "--", "-M", "virt"],
}
every_arch = pytest.mark.parametrize("arch", COMPILERS, indirect=True)


@pytest.fixture
def arch(request) -> str:
    """The guest's architecture: x86_64, unless a test asks for `every_arch`."""
    return getattr(request, "param", "x86_64")


@pytest.fixture(scope="module")
def build(tmp_path_factory):
    directory = tmp_path_factory.mktemp("guest")

    @functools.cache
    def compile_guest(arch: str) -> Path:
        for tool in (f"qemu-system-{arch}", COMPILERS[arch][0]):
            if shutil.which(tool) is None:
                pytest.skip(f"{tool} is not installed")
        source, kernel = directory / "guest.c", directory / f"{arch}.elf"
        source.write_text(GUEST)
        built = subprocess.run(
            [*COMPILERS[arch], "-O1", "-ffreestanding", "-fno-pic", "-fno-stack-protector",
             "-fno-toplevel-reorder", "-nostdlib", "-static", "-Wl,-n,--build-id=none",
             "-o", str(kernel), str(source)],
            capture_output=True, text=True,
        )
        if built.returncode:
            pytest.skip(f"{COMPILERS[arch][0]} cannot build the guest: {built.stderr.strip()}")
        return kernel

    return compile_guest


@pytest.fixture
def guest(build, arch) -> Path:
    return build(arch)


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
def record(qmu, guest, arch, tmp_path):
    """Start recording the guest as VM 'rec'. With 0 rounds it runs until it is stopped."""

    def start(rounds: int, *, reboot: bool = False) -> Path:
        directory = tmp_path / "rec"
        code, started = qmu(
            "record", "start", directory, "--harness", *([] if reboot else ["--no-reboot"]),
            "--kernel", guest, "--cmdline", f"rounds={rounds}", "--memory", f"{RAM >> 20}M",
            "--name", "rec", "--arch", arch, *MACHINES[arch],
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


@pytest.fixture
def state(qmu, arch, tmp_path):
    """Registers of a stopped VM and a hash of all its RAM."""

    def read(vm: str) -> tuple[str, str]:
        dump = tmp_path / "ram"
        code, registers = qmu("monitor", "info registers", "--vm", vm)
        assert code == 0, registers
        start = 0 if arch == "x86_64" else 0x4000_0000
        arguments = {"val": start, "size": RAM, "filename": str(dump)}
        code, saved = qmu("qmp", "pmemsave", "--vm", vm, "--args", json.dumps(arguments))
        assert code == 0, saved
        return registers["output"], hashlib.sha256(dump.read_bytes()).hexdigest()

    return read


@every_arch
def test_a_replay_is_the_recorded_guest_again(qmu, record, finish, state):
    directory = record(rounds=9)
    eventually(lambda: qmu("qmp", "query-status", "--vm", "rec")[1]["result"]["status"] == "shutdown")
    recorded = state("rec")
    stopped = finish(directory)
    assert stopped["ended"]["reason"] == "guest-reset"

    code, replayed = qmu("replay", directory, "--stop-at", "end", "--name", "rep")
    assert code == 0, replayed
    assert replayed["icount"] == stopped["final_icount"] > 0
    assert state("rep") == recorded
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


@pytest.mark.parametrize("arch", ["aarch64", "arm"], indirect=True)
def test_a_reboot_ends_a_recording_on_arm(qmu, record, finish):
    directory = record(rounds=2, reboot=True)
    eventually(lambda: qmu("qmp", "query-status", "--vm", "rec")[1]["result"]["status"] == "shutdown")
    for command in (["cont"], ["wait", "--pattern", "round 00000003", "--timeout", "0.5"]):
        code, refused = qmu(*command, "--vm", "rec")
        assert code != 0
        assert f"Finish the recording: qmu record stop {directory}." in refused["hint"]
    assert finish(directory)["ended"]["reason"] == "guest-reset"
    assert (directory / "serial.log").read_bytes().count(b"round 00000001") == 1


@every_arch
@pytest.mark.parametrize("rounds, code, after, reason", [
    ("2", 1, "", "guest-reset"),
    ("2p", 3, " after a kernel panic", "host-qmp-quit"),  # it hangs, and QEMU runs on
])
def test_record_start_does_not_wait_for_a_guest_that_has_ended(
    qmu, guest, arch, finish, tmp_path, monkeypatch, rounds, code, after, reason,
):
    monkeypatch.setattr(ssh, "EMULATED_PROBE_SECONDS", 1)
    directory, disk, key = (tmp_path / name for name in ("rec", "disk", "key"))
    disk.write_bytes(bytes(1 << 20))
    key.touch(mode=0o600)
    before = time.monotonic()
    exit_code, started = qmu(
        "record", "start", directory, "--no-reboot", "--ssh-timeout", 300, "--ssh-key", key,
        "--rootfs", disk, "--kernel", guest, "--cmdline", f"rounds={rounds}",
        "--memory", f"{RAM >> 20}M", "--name", "rec", "--arch", arch, *MACHINES[arch],
    )
    assert (exit_code, started.get("ssh_status")) == (code, "guest-ended"), started
    assert time.monotonic() - before < 60
    assert f"has ended{after}," in started["error"]
    assert f"qmu record stop {directory}" in started["hint"]
    assert finish(directory)["ended"]["reason"] == reason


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
