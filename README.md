# qmu

Agent-friendly QEMU VM management CLI for kernel research.

## Install

```bash
uv tool install -e .
qmu skill install
```

`qmu skill install` symlinks the bundled skills into `~/.claude/skills/`. It also installs into `~/.codex/skills/` when `~/.codex/` exists and into `~/.agents/skills/` when an OMP/agents install is detected (`~/.agents/`, `~/.omp/agent/`, or an explicit `AGENTS_HOME`). `CLAUDE_HOME`, `CODEX_HOME`, and `AGENTS_HOME` relocate the corresponding root. Restart your agent to pick up the new skills.

Re-running is a no-op on links that already point at this checkout: they are left untouched and reported as `current`. A link that pointed at a *different* checkout is reported as `relinked` together with the target it replaced — the signal that an agent has been reading a stale copy of the skills. `--format json` returns the per-link status and a tally.

## Quick Start

```bash
qmu config init                            # Drop a starter qmu.toml here, then edit the three `# CHANGE ME` lines
qmu doctor                                 # Verify kernel / rootfs / SSH key / QEMU all resolve
if qmu launch --name demo --no-replace; then
    qmu exec --vm demo "uname -a"
    qmu kill --vm demo
fi
```

Run `qmu --help` for full usage.

`launch` normally waits for SSH. If `--ssh-timeout` expires, qmu exits
**124** and keeps the VM and its serial log. With `--format json`, look for
`ok: false`, `error_type: "TimeoutError"`, `timed_out: true`, `ssh_error: true`
and `ssh_status: "timeout"`. Run `qmu status --vm demo` to recheck SSH or
`qmu log --vm demo --tail 50` to inspect the boot.

An SSH login refusal (`auth-failed`) or a silent console (`no-console-output`)
is a different failure: exit **4**. `--no-wait-ssh` and `--harness` skip
the readiness check. Even when SSH answers, check the application separately.

## MCP server

```bash
claude mcp add qmu -- qmu mcp serve
```

`qmu mcp serve` exposes the same commands as MCP tools over stdio, one per
subcommand (`qmu_launch`, `qmu_exec`, `qmu_snapshot_save`, … — derived from
the argparse tree, so a new subcommand is a new tool) plus `qmu_argv` for a
raw argv. Every tool returns the `--format json` envelope with
`qmu_exit` (the qmu process exit code) added — domain keys such as the guest's
`exit_code` are untouched — errors included (`ok: false`, `error_type`, `hint`), never a protocol
error; `qmu://vms` and `qmu://vm/{vm_id}/log` are resources; `qmu_wait`
streams progress. Generic stdio config:
`{"mcpServers": {"qmu": {"command": "qmu", "args": ["mcp", "serve"]}}}`.
The server's working directory is where `qmu.toml` is found. Details and
limits (no byte streaming, spilled results come back as pointers):
`skills/qmu/reference/mcp.md`.

## One-shot runs

`qmu run` boots a VM, runs a guest command, then stops the VM unless you pass
`--keep`. When the command finishes, qmu exits **0** for guest exit 0 and
**1** for any nonzero guest exit. Read the original status from `exit_code`
with `--format json`.

```bash
qmu run --name check --no-replace -- 'uname -r'
qmu run --name example --no-replace --format json -- 'exit 7'  # qmu exits 1; exit_code is 7
```

If the command did not finish, check qmu's exit code and the JSON `hint`:
**1** can also mean the VM exited before SSH was ready, **3** indicates a
kernel crash confirmed by a fresh serial report, **4** a transport or
infrastructure failure, and **124** an expired `--ssh-timeout` or `--timeout`.

By default, `run` removes the VM after an ordinary command exit, including a
nonzero one. If the kernel printed a crash report (even one the guest survived),
the command timed out, or the guest failed to boot, `run` stops the VM but keeps
the metadata and serial log for `qmu log --vm ID` or `qmu crash --vm ID`.

`run` takes launch's boot flags, minus `--harness`/`--no-wait-ssh` (it needs
SSH), and carries QEMU passthrough as a repeatable `--qemu-arg` because the
positional is the guest command: `--qemu-arg=-M --qemu-arg=virt`.

## Building on the host

`qmu compile --host` builds with a host toolchain for the *guest* arch and
pushes the binary, so the guest needs no gcc:

```bash
qmu compile exploit.c --host --run
qmu compile exploit.c --host --cc 'clang --target=aarch64-linux-gnu'
```

Worth it whenever the rootfs ships no compiler (kernelCTF, vendor firmware,
minimal Debian) or the guest is emulated — measured on the bundled sample
against an emulated aarch64 guest: 1.2s on the host vs 6.3s in the guest.
The compiler is chosen from the instance's recorded arch (`aarch64` →
`aarch64-linux-gnu-gcc`), never the host's.

## Harness mode (boot-and-die VMs)

For kernelCTF judge envs, syzkaller reproducers, and other VMs that boot from
kernel + initramfs + read-only rootfs, run a one-shot `init=` script, and halt:

```bash
qmu launch --harness \
  --name kctf-test \
  --kernel ./bzImage \
  --initrd ./ramdisk.img \
  --drive 'file=./rootfs.img,if=virtio,readonly,cache=none,aio=native,format=raw,discard=on' \
  --drive 'file=./flag,if=virtio,format=raw,readonly' \
  --cmdline 'console=ttyS0 root=/dev/vda1 rootfstype=ext4 ro init=/home/user/run.sh' \
  --memory 3.5G

qmu wait --vm kctf-test --timeout 60
qmu log  --vm kctf-test --tail 100
qmu crash --vm kctf-test                 # current guest epoch only
qmu crash --vm kctf-test --full-history  # retained-log forensics
```

`--harness` implies `--no-wait-ssh` and `--no-net`, and skips the rootfs/SSH
key requirements. SSH-using commands (`push`, `pull`, `exec`, `compile`,
`dmesg`) error out with a clear message; serial-only commands (`log`, `crash`,
`wait`, `qmp`, `monitor`, `kill`) work as usual.

`qmu wait` retains QMP `RESET`/`STOP`/`SHUTDOWN`/`POWERDOWN` events and
non-running QEMU states as observations, but reports `stopped:true` and exits
`0` only after the recorded QEMU process identity has exited. If `--timeout`
elapses while that process is still alive, it exits `124` with
`stopped:false` and preserves the latest QMP observation.

With `--pattern` and explicit `--vm`, `wait` also checks retained serial logs
after a short-lived probe has stopped. It preserves logs/metadata and uses the
recorded guest epoch or later kernel boot banner: exit `0` means the pattern
matched; `3` requires terminal-panic evidence before the match. A VM that exits
without a match returns `1` when no terminal panic was observed, even if it
previously survived an Oops/KASAN report. Such a report remains diagnostic
context, not proof that the kernel died. Missing/unreadable evidence is an error
rather than a negative experiment. Pattern waiting without an explicit selector
still selects running VMs only.

`qmu crash` searches only the current guest epoch by default. A successful
`snapshot load` or an observed guest reset advances that epoch, so an older
panic retained in the serial log is not presented as current. Use
`--full-history` only for forensics across previous epochs. JSON/NDJSON results
identify the selected `scope` (`current` or `history`) and report detection in
`crash_detected`.

## Runtime cleanup

```bash
qmu prune --runtime --older-than 86400
```

Idempotent, age-gated cleanup of **qmu-owned** runtime artifacts only (marked
automatic output spills and stale SSH ControlMaster sockets under the
centralized runtime root). It never scans arbitrary `/tmp/qmu-*` names. See
the qmu skill for ownership markers, root precedence (`QMU_TEMP_DIR` /
`XDG_RUNTIME_DIR` / platform temp), and safety boundaries.

## Rootfs injection (no root needed)

For read-only rootfs images, inject files via libguestfs (`apt install
libguestfs-tools` or `dnf install libguestfs-tools-c`):

```bash
qmu rootfs inject ./rootfs.img ./run.sh:/home/user/ ./exploit:/root/
qmu rootfs shell  ./rootfs.img --partition 1   # interactive guestfish
```

`GUEST` is interpreted as a directory; the local filename is preserved.
`--partition 0` selects the whole disk for unpartitioned images.

## Record and replay

```bash
qmu record start ./rec --name demo --no-replace   # boot a guest and record it
qmu exec --vm demo './trigger'                    # use it as usual
qmu record stop ./rec
qmu replay ./rec                                  # the same run again, checked against the recording
qmu replay ./rec --stop-at 1500000000 --name r1   # ... stopped at one instruction
```

A replay executes the same instructions as the recorded guest, so you can look at
a crash from any moment before it, as often as you need. **A replay is only
reliable up to its first stop**: for a later point, start another one. It works
for x86_64, arm64 and arm32 guests with one vCPU and without KVM, and it is
refused if the kernel, disk, firmware or QEMU has changed. Limits and debugger
use: `skills/qmu/reference/record-replay.md`.

## Snapshots

```bash
qmu snapshot save clean
qmu snapshot list
qmu snapshot load clean
qmu snapshot delete clean
```

**Ephemeral in-session rewind.** By default qmu attaches the configured rootfs
through a temporary `snapshot=on` COW overlay. HMP `savevm`/`loadvm` checkpoints
can therefore provide in-session rewind with a raw or qcow2 base. The base stays
unchanged, and the checkpoints disappear when the QEMU process exits.

**Durable internal snapshots.** Attach a writable qcow2 drive without
`snapshot=on`, for example:

```bash
qemu-img convert -O qcow2 rootfs.img rootfs.qcow2
qmu launch --kernel ./bzImage \
  --drive 'file=./rootfs.qcow2,format=qcow2'
```

Changing `[drive] format` alone is not durable because qmu still places the
configured rootfs behind its temporary overlay.

**Migration/loadvm networking compatibility.** The default user/slirp backend
often restores in-session checkpoints successfully. If `loadvm` reports slirp
section/footer errors for a particular QEMU/build/device combination, use native
passt only when the selected QEMU advertises it, or manually manage an external
passt process with QEMU's `stream` backend. Native passt is documented since
QEMU 10.1 but may be build-optional; qmu probes the capability instead of using
the version as the decision. qmu does not manage an external passt process.
