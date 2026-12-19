# Guest commands: `exec`, `run`, `compile`, `push`/`pull`, `dmesg`, `rootfs`

Companion to `skill://qmu`. The one-line forms are in the main skill; this
file is the argv rules, the envelope keys, the crash/timeout behaviour, and
the offline `rootfs` tools.

## Command argv (`exec`, `run`)

One positional argument is handed to the guest shell verbatim — quote it to
use pipes and redirects. Several arguments are shell-quoted and joined
(`qmu exec --vm X echo hi` runs `echo hi`). Keep the guest command and
its arguments together. Put qmu flags before or after the whole command:
`qmu exec --vm X --timeout 3 printf hello` and
`qmu exec --vm X printf hello --timeout 3` work, but
`qmu exec --vm X printf --timeout 3 hello` exits 2.
Put all qmu flags before a bare `--`: everything after it goes to the guest.

```bash
qmu exec --vm X 'cat /proc/slabinfo | grep kmalloc-192'
qmu exec --vm X -- uname -a
qmu exec --vm X "./exploit" --timeout 120 --format json
```

## Running as an unprivileged user (`--user`)

"Can an unprivileged user do X" is answered with `--user NAME` on `exec`,
`run` and `compile --run`: qmu logs in as the VM's SSH user (keep it `root`)
and drops to NAME with `runuser -u NAME -- sh -c '<command>'` (`su -s /bin/sh
NAME -c …` on a BusyBox guest without `runuser`), starting in NAME's home
directory (`/` if it has none). The exit status is the command's (`exit 7` →
`exit_code: 7`); wherever an envelope carries `command` (`run`, a timeout, a
lost session) it is the command as given, not the wrapper; `run_as` names the
account on every path (it is the SSH user when `--user` is absent). `compile
--run --user NAME` uses a temporary directory under `/tmp/` instead of
`/root/` (unreadable to NAME); `--user` without `--run` is exit 1.
The account must exist in the image (`runuser: user NAME does not exist` is
the guest's own stderr, exit 1).

```bash
qmu exec --vm X --user nobody -- id                     # uid=65534(nobody) …
qmu compile --vm X poc.c --run --user ubuntu --timeout 60
```

Do not set `[ssh] user` to an unprivileged account for this: it is fixed at
launch, and an account sshd refuses ends `launch` with `ssh_status:
"auth-failed"` (below).

## `exec` result

JSON keys present on **every** path that started the command: `vm_id`,
`exit_code` (null when the command did not finish), `ssh_error`,
`crash_detected`, `run_as` (the account the command ran as: `--user`, else
the SSH user). The rest depend on the path (the preflight refusals are
below):

| path | qmu exit | extra keys |
|---|---|---|
| command finished (any guest code) | 0 / 1 | `stdout`, `stderr`, `crash` (the kernel report the command provoked — a *survived* KASAN/WARNING/Oops — or `null`; `crash_detected` says which), the legacy `kernel_warning_detected`/`kernel_warning` carrying the same report, `hint` only when non-zero |
| `--timeout` expired | 124 | `timed_out: true`, `timeout`, `command`, `crash` (report or `null`), partial `stdout`/`stderr`, `hint`; `ssh_error: false` when the guest still answers SSH, `true` when it no longer does (a report flood or a hang wedged it — still 124, not 3) |
| transport lost / terminal panic | 3 (fresh report) / 4 | `command`, `crash` (report or `null`), `hint`, partial `stdout`/`stderr` |
| vCPU halted mid-command | 1 | `command`, `guest_state: "paused"`, `qemu_status`, `hint`, partial `stdout`/`stderr`, and `detached_output` (the file the still-running command's further output is appended to) when qmu left its session open |

Branch on `crash_detected`: on the finished, timeout and transport-lost
paths it is `true` with the report in `crash` whenever the kernel printed
one during the command, whether the guest survived it or not. The
vCPU-halted envelope is the exception: `crash_detected` is always `false`
there and it has no `crash` key — check `qmu crash --vm X` after a halt.
`timed_out` and `command` are absent from a finished
command's envelope (read `env.get("timed_out")`); `detached_output` is absent
unless the halted command was left running. `stdout_lossy`/
`stderr_lossy: true` appear only when invalid UTF-8 was replaced.

qmu's own exit is **not** the guest's: it is 0 when the guest command
exited 0 and 1 when it exited non-zero, with the guest's code preserved only
in `exit_code` (`exit 255` → qmu exit 1, `exit_code: 255`, `ok: false`,
`ssh_error: false`, `crash_detected: false` — not a crash; 3 always needs a
fresh serial report). The reserved codes 2/3/4/124 are never guest values.
A kernel report printed while the command ran — on every path, including a
completed command whose guest survived an Oops — is `crash_detected: true`
with the report in `crash`: the same event `status` calls `crashed` and `qmu
crash` returns (the command's exit stays 0/1 when it completed). A completed
command (and `run`'s boot failure) also keeps the older `kernel_warning` /
`kernel_warning_detected` keys, carrying the same report.

- Output is **streamed**: in text mode guest stdout/stderr reach the host's
  stdout/stderr as the guest writes them (`for i in 1 2 3; do echo $i; sleep
  1; done` prints one line per second, not three after 3 s), byte-exact, with
  `[exit code: N]` after the command ends; `--format ndjson` emits
  `{"event": "chunk", "stream": …, "data": …}` lines before the final
  envelope; `--format json` buffers. Partial output on `--timeout` / a panic
  is therefore already on the terminal when the 124 / 3 narrative arrives on
  stderr (stdout stays guest bytes only).
  Detail, `--out` and the spill cut-over: `output-contract.md` → *Streaming*.
- `exec`, `run`, and `compile --run` accept finite, non-negative `--timeout`
  values in seconds, including fractions. Out-of-range budgets are usage
  errors (exit 2) before launch, compilation or opening an output file.
- `--timeout` (default 30 s; `run` 60 s): on expiry the envelope keeps the
  `stdout`/`stderr` captured so far, `exit_code: null`, `timed_out: true`,
  exit 124 — whether or not the guest still answers. One readiness probe
  (≤2.25 s, the one `status` runs) sets `ssh_error: true` and the hint when
  it does not (a `kasan_multi_shot` report flood wedges the console, a hang),
  and `crash` carries the newest report the command provoked; only a terminal
  panic (3) or a halted vCPU (1) outranks the timeout. A held QMP
  slot (debugger bridge, another command) does not defeat the deadline: the
  watcher's QMP probe runs off the deadline thread, so the result is 124
  within ~N+0.3 s of the command starting (the pre-command QMP preflight may
  itself spend its 2 s busy budget first), plus that probe. The budget wins outright: a guest
  command that finishes *after* the deadline — even while that bounded probe
  was blocked — is still 124, `timed_out: true`, never a late `ok: true`.
- The deadline kills the guest command's session: the command dies of
  SIGPIPE on its next stdout/stderr write (a command that stays silent, or a
  child it backgrounded, survives). A debugger stop does **not** (below).
  Detach anything that must outlive the step regardless: `qmu exec --vm X
  'setsid nohup ./poc > /root/poc.log 2>&1 < /dev/null &'`, then read
  `/root/poc.log`.
- A kernel panic while the command runs is reported as exit 3 as soon as the
  serial log shows `Kernel panic - not syncing` (sub-second), with the partial
  `stdout`/`stderr` on the crash envelope — without waiting on ssh or a
  re-probe.
- A dropped transport with no fresh crash report is exit 4 (`ssh_error:
  true`, `crash_detected: false`). So is qmu's own ssh never reaching the
  guest at all (`Connection timed out during banner exchange` right after a
  boot or reboot): `exit_code: null`, text `SSH could not connect; the
  command was not started`, safe to re-run — never "the guest command exited
  255". qmu's ssh client logs apart from the guest's stderr, so a guest
  command that itself runs `ssh`, fails to connect and exits 255 is exit 1,
  `exit_code: 255`, `ssh_error: false` like any other 255.
- A session cut under the command by qmu itself — another `qmu snapshot
  load` (of a tag that exists)/`save` or a raw `loadvm`/`savevm`/
  `system_reset` tears the VM's SSH ControlMaster down — or by a guest
  reboot (`echo b > /proc/sysrq-trigger`, a watchdog: QEMU's RESET stamped
  by the daemon, or with `QMU_DAEMON=off` a guest kernel whose
  `/proc/uptime` is younger than the command) is exit 4, `ssh_error: true`,
  `exit_code: null`, `severed_by: "snapshot load"` (… `"guest reboot"`) and
  a hint naming the cause, even though the restored or rebooted guest
  answers SSH; with a fresh crash report it carries `crash`, and a reboot
  after one is exit 3. The signal is qmu's own record or the guest kernel's
  clock, never the command's output or the console: a `dmesg` replayed to
  the console is not a reboot. A reboot the guest is still in the middle of
  (sshd not back) is the ordinary dropped-transport exit 4. After a load
  cut, check its result: a refused one (`restore_state: "none"`) rewound
  nothing, and the command may still be running.
- A guest that stops answering without a panic or a halt (wedged) holds the
  command until `--timeout` (124); ssh itself never gives up on silence.
- qmu logs in with its key only (`BatchMode=yes`; never a password prompt,
  with or without a terminal). sshd refusing the VM's recorded `[ssh]
  user`/key (`Permission denied (publickey,…)`) is exit 4 within a few
  seconds, `error_type: "SSHAuthError"` with `ssh_status: "auth-failed"`,
  `vm_id`, `ssh_user`, `ssh_key` and a relaunch `hint` — on `exec`,
  `compile`, `dmesg`, `push`/`pull` alike — never "unreachable".
- Against a `panicked` or `paused` guest (any QMP `running: false` state) the
  command refuses in under a second: exit 1, `guest_state: "panicked" |
  `"paused"`, `hint` naming `qmu crash --vm X` / `qmu kill --vm X` or `qmu cont
  --vm X` (for `qemu_status: "restore-vm"` the hint is a known-good `snapshot
  load` or `kill` + relaunch instead — never `cont`; for a stop a debugger
  holds, `pry --instance <id> continue --background`; for `debug` with no
  debugger attached, a breakpoint a dead debugger left, `qmu gdb --vm X
  --symbols <vmlinux>` then `pry --instance qmu-X continue --background`,
  `reference/debugging.md`). A debugger stop that
  fires mid-command returns within ~1 s with the same `paused` envelope —
  never a keepalive wait — and the output that reached the host
  before the stop (bytes the guest wrote just before it may still be in the
  guest). For `exec`, `run` and `compile --run` the command is **left
  running**: qmu keeps its SSH session open (`text`: `vCPU halted while
  running (command left running)`) and a detached helper appends its further
  output to the file named by `detached_output`, so the trigger continues
  after `pry continue` / `qmu cont` (measured with a 130 s halt; the
  connection stays up however long the vCPU is stopped, at most 16 MiB of output is
  kept). What still ends it is the SSH connection going away: `snapshot
  load`, a reset and `kill` drop the ControlMaster — use the `setsid nohup`
  form for a trigger that must survive those. `compile`'s gcc step,
  `dmesg` and `kbase`'s kallsyms read are aborted (their session closed;
  `kbase` keeps stdout empty, so `eval` stays a no-op).
- Text mode: `reference/output-contract.md` → *Guest-command text mode*.

## `run`

`qmu run` collapses `launch` → `exec` → `kill`; it takes every `launch` flag
(`--name`/`--no-replace`/`--forward` included) plus `--timeout`, `--keep`, `--user`, and
`--qemu-arg` (repeatable; `--qemu-arg=-M --qemu-arg=virt` for dash-leading
values). `--harness`/`--no-wait-ssh` are exit 2: `--harness is not accepted:
run executes a guest command over SSH; for boot-and-die kernels use launch
--harness + wait + crash`.
`run --no-net` requires a matching `--ssh-port` for your manual NIC;
omitting the port is a usage error (exit 2) before boot. Use `launch --no-net`
for a guest without SSH.

| Exit | Meaning |
|---|---|
| `0` | guest command exited 0 |
| `1` | guest command non-zero, or the VM died before SSH came up |
| `3` | terminal kernel panic (same discrimination as `exec`) |
| `4` | sshd answered and refused the `[ssh] user`/key (`error_type: "SSHAuthError"`, `ssh_status: "auth-failed"`; within ~5 s, not after `--ssh-timeout`) |
| `124` | guest never answered SSH within `--ssh-timeout`, or the command outran `--timeout` |

Boot warnings, including parameters dropped by `--profile`, appear in
`warnings[]` even if boot fails. They are not part of the guest's `stderr`.

A clean run prints exactly what `exec` prints. An ordinary guest exit, even
non-zero, leaves no VM (`vm_state: "reaped"`). Check `exit_code` and `stderr`;
use `--keep` on a future run for live inspection. With `--keep`, check
`vm_state` before using `exec`: `"running"` means QEMU is still up, while
`"exited on its own"` leaves only offline diagnostics such as `qmu log --vm X`.
`--keep` still leaves the guest alone if output delivery fails (exit 4).
Check the guest before retrying: the command may already have completed.

If the record was removed or the name reused before cleanup, `run` reports
`vm_state: "no longer owned"`, `state_preserved: false` and `serial_log: null`.
Use this run's captured output. A subsequent `log`, `kill` or `prune` by name
could target a different VM.

Without `--keep`, anything left to inspect — a
crash, a *survived* report (`crash_detected: true`, `crash`, exit unchanged),
a guest that never answered, a boot failure, a timeout — keeps the metadata
and `.serial.log` and prints on stderr `VM 'X' stopped (state preserved)…`,
`Inspect: qmu log --vm X --tail 200, or qmu crash --vm X`, `Clean up: qmu
prune --vm X`. Exit 3 requires a terminal panic; a boot that only logged a
WARNING and never started sshd is 124 with `crash_detected: true` and the
report in `crash`. `run -- id` ≈ 7 s end to end.

## `compile`

```bash
qmu compile --vm X exploit.c                        # push + gcc in the guest
qmu compile --vm X exploit.c --run --timeout 120
qmu compile --vm X exploit.c --cflags "-static -lpthread -DDEBUG=1"
qmu compile --vm X exploit.c --cflags '-static -DMSG=\"hello\"'   # string define, both paths
qmu compile --vm X exploit.c --host --run           # host cross toolchain, push the binary
qmu compile --vm X poc.c --run -- /tmp/target 1 DATA  # argv for the program
qmu compile --vm X exploit.c --host --cc 'clang --target=aarch64-linux-gnu'
```

For a single dash-leading flag, use `--cflags=-O2`. The source must exist
on the host even when compiling in the guest. For a dash-leading filename,
use `qmu compile --vm X --run ./-flags.c` or
`qmu compile --vm X --run -- -flags.c` (also with `--host`). If you supply
program arguments without `--run`, the error's `hint` gives a corrected command.

Without `--run`, `compile` installs the executable at `/root/<stem>` (for
example, `/root/exploit`); an in-guest build also leaves `/root/exploit.c`.
`--run` instead runs a private copy and removes its build directory when
the program exits, including after a debugger stop. Overlapping builds of
the same filename do not replace each other's programs. In-guest builds
still search `/root/` (or `/tmp/` when dropping privileges) for quoted
headers you pushed separately.

To rerun a program without rebuilding, compile without `--run`. Before
using `exec --user`, install the binary somewhere the account can traverse.
Stop on any error so a failed build cannot lead to running a previous copy:

```bash
qmu compile --vm X hello.c
qmu exec --vm X -- install -m 755 /root/hello /usr/local/bin/hello
qmu exec --vm X --user nobody -- /usr/local/bin/hello arg1
```

Both toolchains must produce a new, nonempty executable. Flags such as
`--cflags=-fsyntax-only` or `--cflags=-c` therefore fail the build (exit 1,
`compile_stderr`, no `run_exit`), even if the compiler itself exited 0.
An older installed program is neither run nor replaced on that failure.

Default CFLAGS `-static -lpthread`. `--cflags` is spliced verbatim into the
remote `gcc` line (guest shell word-splits it, so `\"` reaches gcc as `"`);
the `--host` path splits it with `shlex`. A define whose value contains a
space (`-DMSG="hello world"`) survives neither. `--host` picks a cross
toolchain from the guest arch recorded on the instance — the only path when
the guest has no gcc, and several times faster than compiling inside a TCG
guest (`cross-arch.md`). Arguments after the source (put `--` first when one
starts with a dash) are the program's argv under `--run`, **one argument
each** (shell-quoted, so `'two words'` stays one); they are refused (exit 1)
without `--run`. JSON: `compile_cmd`, `compile_exit`, `compiled`,
`compiled_on`, `run_exit`, `run_stdout`, `run_stderr`, `run_args`,
`crash_detected`; the host path adds `compiler`, `guest_arch`. `--timeout`
bounds the **run**: on
expiry the exit is 124 (not 4) with `timed_out: true`, `run_exit: null`, the
partial `run_stdout`/`run_stderr`, `ssh_error` from one readiness probe, and a
`hint` (`Guest command exceeded --timeout (Ns) but the guest is still
answering SSH …` when it is). A report the run provoked is `crash_detected`/
`crash` exactly as for `exec`. A lost transport during
`--run` likewise keeps `run_exit: null` with the partial streams
(`run_stdout_lossy` when bytes were replaced). Text mode announces the
completed build on stderr, before execution. Only the program's stdout goes
to stdout, byte-exact and streamed. If compilation fails, both compiler streams go to
stderr in text mode; stdout stays empty, or `--out` writes a zero-byte
program file and prints its pointer. JSON keeps `compile_exit`,
`compile_stdout` and `compile_stderr` separate from the run fields.

After **any** suspected panic, including a bare `[exit code: 255]`, confirm
with `qmu crash --vm X`. A `panic=N` guest reboots instead of staying down;
the crash is still exit 3 with the report, but later output belongs to a new
boot.

## `push` / `pull`

```bash
qmu push --vm X exploit.c                  # → /root/
qmu push --vm X exploit.c /tmp/new.c       # rename the file
qmu push --vm X exploit.c /tmp             # existing directory → /tmp/exploit.c
qmu push --vm X exploit.c /tmp/            # require an existing directory
qmu push --vm X -- -dash /tmp/            # same local file as ./-dash
qmu pull --vm X /root/output.txt           # → CWD
qmu pull --vm X /root/output.txt ./results/
qmu pull --vm X '/tmp/run[1].bin' ./results/ --format json --out receipt.json
```

`pull` takes **one literal guest file**, not a glob. Quote the name once for
the host shell; `*`, `?`, brackets, braces and backslashes are filename
characters on both SFTP and legacy scp. `~/` still means the guest login
directory. Rename or archive paths containing newlines before pulling them.
Omit the local path for the current directory, give an existing directory
to keep the guest basename, or give a file path to rename the download.
`--out` saves the **receipt**, not guest bytes. Use a separate name, not
a link to the download or a name differing only in case. `pull` checks
before transferring and again before writing the receipt. If the paths
collide or cannot be checked, it skips the receipt (exit 1, `SCPFileError`).
A missing local path may become a directory during setup, so keep `--out`
clear of both that path and the guest basename under it.

`push` transfers ONE regular file (archive directories first). A caller error
— missing local file, a directory, missing remote directory, permission
denied, any scp exit ≠ 255 — is exit 1 with `error_type: "SCPFileError"`, so
exit 4 keeps meaning the transport dropped or timed out. A terminal panic
appended to the serial log since the step began is that step's outcome:
exit 3 with `crash`, exactly as for `exec` — a sysrq panic in the middle of
a multi-GiB `push` aborts scp within a second and returns the report, not a
bare `SSHAborted`/exit 4. The same rule covers every watched SSH step of
`compile` (source push, in-guest `gcc`, host-build delivery and `chmod`). An
scp *timeout* with no fresh panic stays 4 `SSHError`; a halted vCPU is the
paused envelope, exit 1. All carry `vm_id`.
If `pull` reports `open local`, check the destination on the host. For
guest-side failures, the suggested `qmu exec` command preserves pathnames
containing spaces and apostrophes. Quote `~` and `~/…` on the host to refer
to the guest login directory; the suggested commands use `.` for that directory.

A guest with no SFTP server (Dropbear/BusyBox firmware: `sh:
/usr/libexec/sftp-server: No such file or directory`; an OpenSSH sshd whose
`sftp-server` is missing, which the client reports only as a bare `scp:
Connection closed`; an sshd without `Subsystem sftp`) is retried once in the
legacy protocol (`scp -O`), which such guests speak; nothing to configure.
Quote upload paths once for the host shell, even with spaces and apostrophes.
Legacy downloads are staged and only installed if the guest returned the
exact requested basename. A missing or mismatched file leaves the local
destination untouched.
A dropped or refused connection names itself and is not retried. Only when
the retry fails too is it an error, naming both attempts (exit 1
`SCPFileError` when the guest has no `scp` either, with a hint to inject one).

## `dmesg`

`qmu dmesg --vm X [--tail N]` reads the guest's dmesg over SSH; text prints
`(empty dmesg)` / `[dmesg failed, exit N] …` on stderr. With no SSH read the
serial console instead: `qmu log --vm X --tail N` (`--grep`/`--context`/
`--full` too).

## `log`

`qmu log --vm X` prints the serial console's last 50 lines (`--tail N`,
`--full`); `--grep RE [--context N]` searches the whole log unless `--tail`
is explicit. Exit 0 whenever the VM is known, also when the log is gone. The
JSON envelope is `{ok, vm_id, log, available, empty}`, plus `grep`,
`matches`, `scope` (`full` · `last N lines`) under `--grep`. `available` and
`empty` describe the **log file**, never the filtered response: `available`
— the file exists and was read; `empty` — it holds no bytes (`true` when it
is not there either). So a `--grep` that matched nothing, or `--tail 0`, on
a populated log is `available: true, empty: false` with `log: ""` (and
`matches: 0`), while a missing log is `available: false` under `--grep`
too — never an ordinary no-match. Text: the selected lines; else `Serial
log is missing or unreadable: <path>` · `Serial log is empty.` · `No lines
in <scope> matched /RE/.` · `--tail 0 selected no lines of the serial log.`

## Offline rootfs editing (`qmu rootfs`, libguestfs)

When SSH is not up, this — not `sudo mount`/`cp`/`umount` — is how files get
into the guest. It needs libguestfs; `qmu doctor` checks it
(`troubleshooting.md` → *libguestfs prerequisite*).

```bash
qmu rootfs inject ./rootfs.img ./exploit:/root ./run.sh:/      # LOCAL:GUEST, GUEST is a DIRECTORY
qmu rootfs inject ./rootfs.img ./exploit:/root --partition 0   # whole-disk image (mkrootfs, cloud images)
qmu rootfs inject ./rootfs.img ./exploit:/new/dir --mkdir      # create GUEST if absent
qmu rootfs ls   ./rootfs.img /root                             # verify what landed
qmu rootfs cat  ./rootfs.img /root/run.sh                      # byte-exact
qmu rootfs rm   ./rootfs.img /root/marker                      # GUEST_PATH is the file itself
qmu rootfs rm   ./rootfs.img /tmp/workdir --recursive
qmu rootfs rm   ./rootfs.img /root/maybe --force               # tolerate a missing path
qmu rootfs shell ./rootfs.img                                  # interactive guestfish
```

- `inject`: GUEST is a directory (with or without trailing `/`); the local
  filename is kept, so `./exploit:/root` lands at `/root/exploit`. Exactly
  the paths this injection copied are re-owned to root (`0:0`) with `lchown`
  — a symlink is re-owned itself, never its target, so a dangling link or a
  link to an existing guest file is fine — and each non-link path then gets
  its source mode back, **special bits included** (a `6755` fixture lands as
  `6755`, not `0755`). Files already in the destination from the image or an
  earlier inject keep their owner. JSON `injected[]` items carry `path`
  (landed path) and `owner`; text `LOCAL -> /landed/path (owner 0:0)`. Exit
  1 — nothing written — when the image, a LOCAL file, or (without `--mkdir`)
  the GUEST directory does not exist, or a running VM holds the image. A
  silent `mkdir` would turn `./exploit:/rooot` into a reported success while
  the stale binary stays in place: **verify after every inject** with
  `ls`/`cat`.
- `ls`: text is `mode uid gid size mtime name [-> target]` per entry (no
  `total` line), sorted by name; JSON `entries[]` of `{name, type, mode, uid,
  gid, size, mtime, target?, name_bytes_b64?, target_bytes_b64?}`. Names and
  link targets are exact bytes end to end — newlines, carriage returns,
  quotes, backslashes, non-ASCII and a target such as `/etc/passwd` all come
  back as written (a CR-named and an LF-named file are two distinct
  entries, never merged or duplicated). When a name/target is not valid
  UTF-8, `name`/`target` is a lossy U+FFFD decode and `name_bytes_b64` /
  `target_bytes_b64` carries the exact bytes; both keys are absent
  otherwise. Text mode escapes control characters (`\r`, `\n`, `\t`, else
  `\xNN`) and shows U+FFFD for non-UTF-8.
- `cat`: text is the file's exact bytes (no added newline; binary passes
  through; large output spills to a `.bin`); JSON `content`, `size`,
  `encoding` (`utf-8` or `base64`).
- `rm`: exit 1 on a missing path unless `--force` (reported under `missing`),
  or a directory without `--recursive`.
- `ls`/`cat` are read-only and work while a VM runs; `inject`/`rm`/`shell`
  refuse an image a running VM holds and name the VM to kill. `ls` is one
  guestfish session (~1.5 s: the appliance boot is the whole cost; it used
  to boot twice).
- `--partition N` defaults to `1`; images from `tools/mkrootfs.sh`,
  `qmu-linux-rootfs` and Debian cloud images are whole-disk ext4 →
  `--partition 0`. A wrong value errors naming the partitions found.

`qmu launch --inject LOCAL:/guest/dir` runs the same injection against the
configured rootfs right before boot (repeatable; `--partition`/`--mkdir`
apply; targets are validated before any running VM is replaced).

## mkrootfs images and SSH

Images from `tools/mkrootfs.sh` accept root over SSH **by key only**
(`PermitRootLogin prohibit-password`, `PasswordAuthentication no`, root
password locked); only the generated or `--ssh-key` key is authorized. The
serial console auto-logs in as root. The image carries `/etc/qmu-rootfs.json`
(`sshd_policy: "key-only"`) and the build stamp `sshd_policy=key-only`. A
cached image built before that policy is permissive: rerun
`tools/mkrootfs.sh` (an unstamped legacy image needs `--no-cache`).
`qmu doctor` checks the configured `[drive] rootfs` when libguestfs works,
by measurement rather than by the stamp alone: `[~] rootfs sshd policy:
permissive — root's password is empty and sshd_config sets
PermitEmptyPasswords yes and PermitRootLogin yes, …` (JSON `sshd_policy:
"permissive"`, non-blocking) is the legacy setup — **any** key then logs in
as root, so a sibling VM's key reaches your guest. A current image is `[+]
key-only`; a `tools/mktarget.sh` target (`/etc/qmu-target.json`) is `[+]
key-only (tools/mktarget.sh target, …)`; an image neither tool built is
`[i] unknown — no qmu stamp …`, with no claim either way. `--emit-guest-setup
PATH` writes the guest setup script for inspection.
