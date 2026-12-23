# Record and replay

Companion to `skill://qmu`. `qmu record` runs a guest once and logs what reaches
it from outside: clocks, interrupts, disk and network data. `qmu replay` runs it
again from that log, instruction for instruction, with the same console, the same
registers and the same memory. Use it to look at any moment before a crash as
often as you need, also when the crash comes up in only some boots.

## What a replay cannot do

- **Stop more than once.** A replay is exact up to its first stop, and anything
  that halts the guest is a stop: `--stop-at`, a breakpoint, `pry interrupt`,
  `qmu qmp stop`, and any connection to the GDB port, even one that hangs up at
  once. QEMU can lose events there: packets it holds for a network card
  that is not ready, and a clock adjustment due at that very instruction. Resumed,
  the guest may stall much later, or differ from the recording without any error.
  For a later point start another replay with a higher `--stop-at`. `qmu cont`
  refuses a replay that has stopped (`--force` overrides). It cannot refuse a
  debugger's `continue`: do not send a second one.
- **Show a bug that needs two CPUs or exact timing.** Recording needs one vCPU
  and TCG (no KVM), so such a bug may not happen in the recording at all.
- **Skip idle time.** Both run at TCG speed, and a guest that slept for 100 s
  takes about 100 s to replay.
- **Use other files.** qmu hashes the kernel, initrd, disks (with the files a qcow2
  disk builds on), firmware, files named in extra QEMU arguments, and QEMU itself.
  If one has changed, the replay is refused. Keep a copy of a kernel you are going
  to rebuild.
- **Cover every guest.** x86_64 (`-M pc`, the default), arm64 and arm32 (`-M virt`).
  Other machines are refused, and so are devices that are not known to replay, such
  as displays and USB. A debugger cannot attach while recording.

## Record

```bash
qmu record start ./rec --name X --no-replace   # flags and qmu.toml as for `qmu launch`
qmu exec --vm X "./trigger"                    # use the guest as usual
qmu record stop ./rec                          # end QEMU, check the log, make it replayable
```

The guest boots under TCG, so `record start` waits up to 900 s for SSH. If the guest
powers off, resets or panics first, it says so at once (`ssh_status: "guest-ended"`,
exit 3 after a panic, else 1). A boot-and-die guest needs no SSH; let `record stop`
wait for its end instead:

```bash
qmu record start ./rec --name X --no-replace --harness --no-reboot --kernel ./bzImage --initrd ./rd.img
qmu record stop ./rec --wait 120               # until it powers off, resets or panics
```

`./rec` holds `recording.json` (what ran, with hashes), `rr.bin` (QEMU's log),
`serial.log` (the console) and `qemu.log`. JSON of `record stop`: `final_icount`
(instructions executed), `ended` (`reason`, e.g. `guest-reset` or `host-qmp-quit`,
`panicked`, and `icount`, where every replay ends), `rr_bytes`, `serial_bytes`.

- **ARM** takes the same flags as `qmu launch` (`cross-arch.md`), for example
  `--arch aarch64 --cmdline "console=ttyAMA0 root=/dev/vda rw" -- -M virt -cpu cortex-a57`.
  For arm32 add `--nic-model virtio-net-device`: most of its kernels cannot reach a
  PCI card.
- **Disks** from `--rootfs`, `--drive` and `extra_args` are all recorded: raw or
  qcow2, with `if=virtio`, `if=ide`, or `if=none` and a virtio-blk or `ide-hd` device.
  A replay needs them as they were, so what the guest writes is dropped when QEMU
  exits, also with `snapshot=off` (qmu says so).
- **Networks** have to be user networks (not passt), with a virtio-net, e1000, e1000e
  or i82557b card. A recorded virtio-net card sends from a timer (`tx=timer`), so each
  packet leaves up to 0.15 ms later than usual. A `guestfwd` needs a command, which
  runs for each connection: `guestfwd=tcp:IP:PORT-cmd:nc HOST PORT`.
- **Ending the VM another way.** QEMU closes the log as it exits, so `qmu kill`, a
  `launch` that replaces the VM and `prune --orphans` wait up to 60 s for that
  (JSON `recording_closed: true`, `recordings_closed[]` for `prune`); then run
  `qmu record stop ./rec`. If QEMU needs longer they exit 1 and leave it running:
  run the command again. `kill --force`, a SIGKILL or a host crash loses the
  recording.
- **Nothing may pause the guest while it is recorded.** The same events could get
  lost, so `qmu snapshot save`, `qmu snapshot load` and `qmu qmp stop` are refused.
- **When the guest reboots,** an x86_64 recording goes on. An ARM recording ends
  there, because QEMU cannot always replay a reboot of that machine.
- **Extra QEMU arguments** (after `--`, or `extra_args` in qmu.toml) are accepted
  only if they are known to replay; the error lists them. Among them are `-cpu`,
  `-bios` and `-dtb` with a full path, `-fw_cfg`, `-device virtio-rng-pci`,
  `-device edu` (its DMA, not its factorial, which a thread computes), `-device
  loader,...` and `-plugin`. Others could feed the guest data that the recording does
  not have, so they are refused.

## Replay

```bash
qmu replay ./rec                                # to the end, compare, remove the VM
qmu replay ./rec --stop-at 1500000000 --name R  # stop there and keep the VM
qmu monitor "info registers" --vm R
qmu kill --vm R
```

Exit 0 means that the console and the instruction count were the recorded ones.
An instruction count (`icount`) names the same moment in every replay. `--stop-at`
takes 0 to `end_icount`, or `end`. A device that writes to memory at instruction N
has done so when a replay stops at N+1, not yet at N.

Under a debugger the first breakpoint is the one stop. `nokaslr` in the recorded
command line (qmu's default profile has it) lets symbols work from the start:

```bash
qmu replay ./rec --gdb --name R                 # waits at instruction 0
qmu gdb --vm R --symbols vmlinux
pry --instance qmu-R break set do_exit
pry --instance qmu-R continue                   # read here, and do not continue again
qmu qmp query-replay --vm R                     # the icount of this stop
```

`qmu replay ./rec -- -plugin file=./trace.so` adds QEMU arguments that only watch
the guest (`-plugin`, `-d`, `-D`, `-dfilter`, `-trace`, `-msg`, `-monitor`, `-qmp`).
Others are refused.

## When a replay fails

| `error_type` | Meaning | Do |
|---|---|---|
| `RecordingMismatch` (exit 1) | a recorded file is gone or has changed; `mismatches[]` names it | restore it, or record again |
| `RecordingError` (1) | the recording is unfinished or cannot be replayed; `error` says why | run the `hint` |
| `ReplayDiverged` (1) | another console or instruction count, or the guest waits for an event the log does not have | use nothing read from that replay |
| `ReplayHung` (1) | QEMU itself stopped working, which says nothing about the recording | replay without extra arguments |
| `TimeoutError` (124) | `--timeout` (1800 s) was too short | raise it |

A failed replay keeps its logs (`serial_log`, `qemu_log`) until `qmu prune --vm R`.
qmu reads the replay log of QEMU 7.2 to 10.2 and is tested with 8.2.2; `record
start` refuses any other version.
