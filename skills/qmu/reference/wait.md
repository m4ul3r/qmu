# `qmu wait`: harness exit semantics and `--pattern` scoping

Companion to `skill://qmu`. The launch recipe and the one-line forms are in the
main skill; this file is the exact exit semantics of `qmu wait` without
`--pattern`, the auto-clean rule, the disk/`-no-reboot` details, and the
line/scope rules that decide whether `--pattern` can ever match.

Both waits accept finite, non-negative `--timeout` values in seconds,
including fractions. Omit it for an unlimited wait. A budget outside the
host's supported range is a usage error (exit 2) in either daemon mode.

## `--pattern` matching rules

`--pattern` is a Python regex matched per **complete line**:

- **Anchor the tail, make the marker distinctive.** An unanchored marker
  (`--pattern "results"`) also matches the kernel's echo of the command line
  (`[    0.000000] Command line: … run=results` — verified live: that is the
  line an unanchored wait matched) and any log line that mentions the word.
  Use `--pattern '=+ results =+$'` (or `'=+ QMU-BOOT-DONE =+$'` for the
  firmware probe template). Do **not** add `^` unless the marker is
  guaranteed to start its own console line: a marker written to
  `/dev/kmsg` is prefixed by the printk timestamp (`[  279.195305] ===== …`),
  and the first line printed after boot is prefixed by the newline-less
  getty prompt (`localhost login: ===== …`), so a `^`-anchored pattern never
  matches and the wait burns its whole `--timeout` (124) on a marker that is
  in the log (measured: `'^=+ XARCH MARKER =+$'` → 124, the same marker
  with the head anchor dropped → exit 0 in 2.7 s).
- **Fragments match only once the console idles.** A complete line is
  offered to the matcher as soon as its newline arrives. A trailing fragment
  with no newline (`login:`, a `printf` without `\n`) is withheld while the
  console is still being written and offered only after one idle poll
  (0.25 s) — measured: `printf NOEOL-MARKER >/dev/ttyS0` then `wait --pattern
  'NOEOL-MARKER$'` → exit 0 with `matched_line: "localhost login:
  NOEOL-MARKER"`. Prefer `echo` with a newline so the match does not depend
  on console idleness. On a stopped VM (explicit `--vm`), the final
  unterminated line is flushed and can match. UTF-8 markers match even when
  the console delivers a character across multiple reads.
- **Scan scope.** The scan starts at the later of the recorded guest epoch and
  the latest timestamped kernel boot banner (`serial.current_boot_offset`),
  so earlier-boot evidence is excluded even when the reboot was not observed
  over QMP. The result names that boundary — `scan_offset` and `scan_scope`
  (`boot-banner` or `epoch`) in JSON on every match, crash, exit and timeout
  (not on the exit-4 `inconclusive` error, which scanned nothing), "scanned
  from byte N" in text on every non-match outcome (timeout, crash, process
  exit) — so a marker that fell before it is never a silent miss. One thing moves the
  boundary that is not a reboot: a guest that replays `dmesg` to the console
  reproduces the timestamped banner verbatim — print your marker *after* any
  such dump, or start the wait before it. The boundary is fixed at the start
  of the wait; it is not a live reboot monitor.
- **Stopped VMs.** With explicit `--vm`, pattern waiting also inspects
  retained stopped logs (including log-only remnants) and returns the same
  match/no-match outcomes without auto-cleaning them. A missing/unreadable
  retained log is an inconclusive error, not evidence the operation failed.
  `prune --keep-logs` preserves the snapshot/reset boundary of the retained
  console. If the saved boundary is unreadable or invalid, or the same
  log has changed since it was kept, both forms of `wait` and default
  `crash` return **4** (`inconclusive: true`) rather than scanning discarded
  history. `status` and `list` still describe that VM, with `crash_detected:
  null`, `inconclusive: true` and `scope_error`. Use `log --full` or
  `crash --full-history` to inspect all timelines. A replacement log or
  a legacy log with no saved boundary still uses the latest boot banner.
  Without a selector, only running instances are candidates, so an old
  stopped VM cannot silently satisfy a new wait.
- **Debugged VMs.** Never poll a debugged VM by re-attaching pry
  (`pry launch --connect` in a loop) — every attach halts the guest.
  `qmu wait --pattern` and `qmu log --grep` never touch the gdbstub. A
  breakpoint, watchpoint or step that halts the guest (QEMU `debug`) before
  or during a `--pattern` wait **ends it at once**, as it ends an `exec`:
  exit **1**, `reason: "debugger_stop"`, `guest_state: "paused"`,
  `qemu_status: "debug"`, and a `hint` naming `pry --instance <id> wait`
  (shows the stop) and the debugger's resume (`pry --instance <id> continue
  --background`; the `qmu gdb` + `pry continue` attach when no debugger owns
  the stop) — no marker reaches the console until the guest runs again
  (#235). A newline-less marker already on the console when the stop comes
  is final — the halted guest writes nothing more — so it is released and
  still matches (exit 0), as on a VM that exited. Rerun the wait after the
  resume: it rescans from the boot boundary,
  so a marker printed meanwhile still matches. Any other halt (`paused`: an
  attach, an interrupt, a QMP `stop`, qmu's own stop around a save or a
  re-sync) can be over in a moment, so the wait goes on; a timeout that ends
  with the guest still halted carries `guest_state`/`qemu_status` and a
  recovery `hint` instead of "raise --timeout". This includes ordinary VMs
  paused by `qmp stop`, even without `--gdb`. The daemon uses its cached
  run state. Standalone, only `--gdb` VMs are probed during the scan (once
  a second, off-thread); others get one bounded probe at timeout. A busy
  slot is not a pause, and `restore-vm` needs a known-good load or relaunch.

## Harness mode

`--harness` implies `--no-wait-ssh` and `--no-net` and skips the rootfs/SSH-key
requirement. It does **not** boot without a disk: a config `[drive] rootfs` is
still attached unless you pass `--drive`/`--rootfs`, and the launch note
names which (`Harness mode: attached rootfs <p> (from --rootfs; …)` / `(from
[drive] rootfs in project <qmu.toml>; …)`). Prefer `--harness --rootfs ./rootfs.img` when the image is a plain
rootfs — it stays tracked (holder checks for `rootfs inject`, `status.rootfs`);
an explicit `--drive` image is not recorded as the VM's rootfs. The implicit/
`--rootfs` disk is `/dev/sda` on x86_64 and `/dev/vda` on aarch64/arm; a
whole-disk image (mkrootfs, cloud) takes no partition suffix, so the cmdline
is `root=/dev/sda ro init=/run.sh`. SSH commands (`push`/`pull`/`exec`/
`compile`/`dmesg`/`kbase`) error immediately on a harness VM; serial/QMP
commands (`log`/`crash`/`wait`/`qmp`/`monitor`/`kill`) work.

`--no-reboot` does not change how a panic is reported: bare `wait` returns 3
(`terminal_panic`, `crash` populated) at the panic line with or without it,
and before any `panic=N` timer fires. It decides what happens *next*: with
`--no-reboot` QEMU exits once the timer expires (a second `wait` reports
`already_stopped` with the same `crash`); without it the guest reboots into
a fresh boot whose banner moves the scan scope past the report, so a `wait`
started *after* the reboot sees a healthy boot and ends in `124` with `crash:
null`. Pass it for every `panic=N` kernel. After exit 3 on a running VM:
`qmu kill --vm X` (report kept) then `qmu prune --vm X`; a `--pattern` wait
on a stopped VM's retained log that finds the panic has nothing to kill and
its `hint` names `qmu prune --vm X` alone. A `--no-clean` remnant is also
removed by `qmu prune --vm X`.

## `qmu wait` without `--pattern`

When the daemon watches the VM (the default — `reference/daemon.md`), bare
`wait` and `--pattern` both block on the daemon's socket. A bare wait
observes QMP events (`qmp: "daemon"`, `event_data.source: "qmp"`); `SHUTDOWN`
alone does not prove exit. The daemon's
100 ms serial tick wakes a `--pattern` wait — the client never polls, and a
marker is matched ~0.1 s after it lands instead of ~0.25 s. Standalone
(`QMU_DAEMON=off`, or no daemon reachable), bare `wait` holds no QMP
connection: it polls every 0.5 s with one short-lived `query-status` plus a
PID-liveness check, so it never occupies QEMU's single QMP slot. Every
result carries `vm_id`, `reason`, `stopped`,
`crash`, `console_tail` (the last 20 lines of the scanned scope, on every
outcome), `guest`, `guest_detail`, `qmp` (`daemon` · `connected` · `busy` ·
`unreachable` · null if not observed), `qemu_status`, `last_event`,
`event_data`, `elapsed`, `cleaned`. `guest` is `serving` while a running
harness guest has console output in this boot and `null` once QEMU has
exited (never `"unknown"` for an exited VM). Text mode prints the tail under
`Console tail:` when QEMU exited without a crash — that, or `matched_line`
from a `--pattern` wait, is the receipt for a successful harness run.
Both waits keep the original console open. A concurrent clean `kill` can
remove the file but not the wait's final scan, report or tail. A replacement
VM with the same name cannot supply a match, even if the daemon starts
serving the wait after the replacement. If the original log was lost before
it could be opened, `--pattern` is inconclusive (4); a bare wait can still
report process exit without a console. For later `log` or `crash` commands,
use `kill --no-clean`.

| Exit | `reason` | Meaning |
|---|---|---|
| `0` | `process_exited` | the recorded QEMU process identity exited during the wait; `crash` carries the terminal crash (null if none; text prints `Crash from serial log:`, otherwise `Console tail:`); `guest: null` |
| `0` | `already_stopped` | QEMU had exited before the wait began (explicit `--vm`); `crash` and `console_tail` are read from the retained log scoped to its last boot; `guest: null`; **never auto-cleaned** (`cleaned: false`, even for a harness VM): another command already decided what stays, and earlier boots in the log were never in this payload. Remove it with `qmu prune --vm X` |
| `3` | `terminal_panic` | `Kernel panic - not syncing` while QEMU still runs: `stopped: false`, `guest: "panicked"`, `crash` populated. `qmu kill --vm X` preserves the report for `qmu crash --vm X` |
| `124` | `timeout` | `--timeout` elapsed with the process alive; `ok: false`, `stopped: false` |
| `4` | — | `QMPError`: QMP unreachable for more than 1 s with the pid alive (EOF alone is never success; a persistent failure never cleans the live VM) |
| `4` | — | `inconclusive: true`: the retained console's saved scope cannot be verified; no crash or console tail is inferred |

- Use `stopped` and `reason` for liveness, **not `qmp`**. On `process_exited`
  the wait keeps the last QMP observation, e.g. `connected` standalone or
  `daemon` under supervision. A new wait on that retained VM reports
  `already_stopped` and `qmp: null` in either mode: it never probed QMP.
- Standalone, QMP events are not observed. `last_event` reports status **transitions**
  under the event name QEMU would have sent (`SHUTDOWN`, `STOP`,
  `GUEST_PANICKED`, `RUNNING`) with `event_data: {"source": "query-status",
  "from", "to"}`. A guest-initiated reboot is observed via the serial boot
  banner: `last_event: "RESET"`, `event_data: {"source": "boot-banner",
  "offset": N}`. Non-running states (`paused`, `postmigrate`,
  `guest-panicked`) are observations, not proof that QEMU exited.
- Under QMP contention the wait continues with `qmp: "busy"`, `qemu_status:
  "unknown"` (text: `QMP: busy (held by another client — another qmu command
  such as wait/status, or a debugger bridge), so QEMU's status was not
  observed.`); each busy poll costs the 2 s greeting timeout, so `--timeout`
  can overshoot by up to 2 s, and `--timeout 0` under a held slot is 124.
  A `savevm` still running after `snapshot save` exited 124 is the other
  source of `busy` (QEMU greets, then holds `qmp_capabilities` for up to the
  10 s floor); `124` means the same thing on every command — the window
  closed, the operation is not disproved (`snapshots.md`; `launch`/`run`
  `--ssh-timeout` expiring is the same class, `launch.md`).
  The reported `qemu_status` describes the **last** probe: once that probe
  was busy it is `unknown`, never a `running` carried over from an earlier
  connected poll. Before returning `timeout`, the wait rescans the serial log
  once more, so a panic that lands during the final (possibly 2 s busy) probe
  is still exit 3 `terminal_panic` with `crash`, not 124 with the report
  buried in `console_tail`.
- **A VM killed while it is being waited on is a process exit, whoever owns
  the wait** (#118): bare `wait` returns **0 / `process_exited`** and
  `--pattern` **1 / `process_exited`** promptly after the `kill` — with or
  without `--no-clean`, with `--force`, and with no `--timeout`. An in-flight
  pattern wait can still read the last bytes after cleanup. A log missing
  before the first read or lost while the VM lives remains inconclusive (4).
  `kill` quits *through* the daemon so the daemon's watch sees the exit; a daemon that
  gives a VM up while it lives (explicit `unwatch`, `daemon stop`, build-id
  respawn) answers every subscribed wait `released` and the wait finishes
  standalone on PID liveness for the rest of its deadline — same verdicts,
  `warnings[]` gains `Note: the daemon released VM 'X' mid-wait …`, `qmp`
  reports what the standalone poll observed. A wait is never left to burn
  its timeout on a dead VM (`reference/daemon.md`, *Ownership rule*).
- A RESET under an attached debugger (`qmu gdb` + `qmp system_reset`, or a
  guest reboot) adds the debugger-coherence warning to the **wait's own
  result** — `warnings[]` in json/ndjson, stderr once in every mode, never
  twice and never dropped — on both the daemon-backed and the standalone
  path (#121). That counts as the announcement: the next command on the VM
  does not repeat it (a reboot no wait saw is announced by the next command
  instead, #184). Re-arm per `reference/debugging.md` before trusting a
  breakpoint again.
- Every failed verdict carries `hint`: `timeout` → raise `--timeout` or check
  `qmu status --vm X; qmu log --vm X --tail 50` (when QEMU confirms a
  halt, inspect the halt and its recovery instead); `terminal_panic` → `qmu
  crash --vm X` then `qmu kill --vm X`; a `--pattern` crash → `qmu crash
  --vm X` then `qmu kill --vm X` while QEMU runs, `qmu prune --vm X` once it
  has stopped; after a `--pattern` `process_exited`, use `qmu log --vm X --tail 100`
  then `qmu prune --vm X` **only if logs were kept under the original name**.
  A `--pattern` `debugger_stop` → `pry wait` and the debugger's resume,
  then the wait again.
- **Name reuse:** those recovery commands apply only while the name still
  identifies the same VM and evidence. If the name changed hands or the
  evidence disappeared, keep the original verdict and use the wait's own
  captured output. Do not resume, debug, kill or prune a successor based
  on this result. A bare wait can still advise how to resume the same VM
  when its optional console was unavailable from the start.
- No command prints the profile-sourced unknown-parameter note; `launch`
  keeps it in JSON only. Operator-param warnings still appear on `launch`.

**`wait` auto-cleans harness VMs only when the wait itself saw the recorded
QEMU process identity exit** (`process_exited`) and that launch still owns
the name. If another command removed the record or reused the name, even
for a VM that has since stopped, `cleaned: false` means this wait removed
nothing. Use `wait --no-clean` to keep the original record and logs after
exit. A live-PID timeout, a terminal panic, and a VM that had already
stopped before the wait began
(`already_stopped` — kept by `kill --no-clean`, an earlier `wait
--no-clean`, or a crash `kill` kept) never auto-clean. After a witnessed exit
read the terminal crash and `console_tail` from `wait`'s own output rather
than a later `qmu crash`/`qmu log` — the log may already be gone.
Non-harness VMs are never auto-cleaned by `wait`. `wait --help` documents
only the `--pattern` codes; the bare-wait table above is the contract.

## `--pattern` outcomes

| Exit | Meaning |
|---|---|
| `0` | matched; `matched_line`, `scan_offset`, `scan_scope` |
| `3` | a terminal panic appeared first (`crash`); a *survived* Oops does not abort; `--ignore-crash` suppresses even the terminal abort |
| `1` | the VM exited without the pattern and without terminal-panic evidence (a survived report stays in `crash`); or `reason: "debugger_stop"`: the guest halted at a breakpoint/watchpoint/step stop (QEMU `debug`), with `guest_state: "paused"`, `qemu_status` and the resume `hint` |
| `124` | `--timeout` elapsed while QEMU was alive. An observed halt, with or without `--gdb`, adds `guest_state: "paused"`, `qemu_status` and a recovery `hint`. |
| `4` | `inconclusive: true`: the serial log is missing or unreadable, or its retained scope cannot be verified (`error`, `error_type`, `serial_log`; text error on stderr). Never the exit 1 of a genuine no-match, nor a `124` timeout |
