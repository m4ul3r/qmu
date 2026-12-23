# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`qmu` is an agent-friendly QEMU VM management CLI for kernel research (exploit
dev, kernelCTF, syzkaller repros). It wraps `qemu-system-*`, QMP, and system
`ssh`/`scp` behind a single command whose every output can be rendered as a
machine-readable JSON envelope. The consumer is usually another AI agent, so the
exit-code contract and the `{"ok": ...}` JSON shape are load-bearing, not
cosmetic — preserve them when changing handlers.

## Commands

```bash
uv tool install -e .            # editable install; the `qmu` entry point is qmu.cli:main
uv sync                         # install dev deps (pytest) into .venv

.venv/bin/python -m pytest -q               # full suite
.venv/bin/python -m pytest tests/test_x.py -q          # one file
.venv/bin/python -m pytest tests/test_x.py::test_y -q  # one test

qmu skill install               # symlink skills/* into ~/.claude/skills (and ~/.codex / ~/.agents if present); re-run from the checkout you work in — links pointing at another checkout are reported `relinked` with their old target, links already right as `current` (untouched)
```

There is no lint/format config; match surrounding style. `pyproject.toml`
sets `addopts = "--ignore=tests/assets"` and `norecursedirs` for
`tests/assets`/`tests/eval-report` because vendored kernel trees under there
ship their own `test_*.py` — never let those get collected.

The editable install resolves `qmu` through a `.pth` pointing at `src/`, so
source edits take effect immediately with no reinstall; dogfood with
`.venv/bin/qmu ...`.

## Architecture

### CLI is a command package with a strict one-way dependency DAG

```
mcp_server.py  ->  cli.py  ->  commands/{lifecycle,guest,qmp_cmds,record_cmds,meta,daemon_cmds,mcp_cmds}  ->  _cliutil.py  ->  domain modules
```

- `cli.py` is *only* `invoke()`/`main()`: it builds the argparse tree (calling
  each module's `_add_*` registrar in display order), dispatches, renders the
  returned `Result` and maps handler exceptions to exit codes. No handlers
  live here.
- `commands/lifecycle.py` — launch, kill, prune, wait, list, status, doctor.
- `commands/guest.py` — push, pull, exec, compile, dmesg, crash, log (SSH- and
  serial-facing).
- `commands/qmp_cmds.py` — snapshot, gdb, cont, qmp (raw), monitor (HMP).
- `commands/record_cmds.py` — record start/stop, replay.
- `commands/meta.py` — config, rootfs, skill, version.
- `commands/daemon_cmds.py` — daemon run/start/stop/status.
- `commands/mcp_cmds.py` — `mcp serve` (runs `mcp_server.serve_stdio`).
- `mcp_server.py` — the MCP façade, *above* `cli.py` (see below).
- `_cliutil.py` — shared helpers (`Result`/`render`, `_kill_vm`, arg-option
  registrars, config resolution, QMP/SSH context). Bottom of the DAG; never
  imports `cli` or `commands.*`.

Each command module imports its collaborators (`choose_instance`, `_make_ssh`,
`launch_vm`, `save_snapshot`, …) **directly into its own namespace**. This is
what makes them patchable: tests patch the *owning* command module, e.g.
`monkeypatch.setattr(lifecycle, "choose_instance", ...)` for `status`, or
`guest._make_ssh` for `exec` — not `cli.*`. Patching works because each
`_add_*` looks up the handler name at `main()`-call time, so a test that patches
a module attribute before calling `cli.main([...])` is seen by dispatch.

### MCP façade (`mcp_server.py`, `commands/mcp_cmds.py`)

`qmu mcp serve` is a renderer substitute over the CLI, not a second command
layer, and two rules keep it that way: **it never renders and it never
re-implements a handler.** The tool list is walked out of `cli.build_parser()`
at startup — one tool per argparse leaf, `qmu_<sub>` / `qmu_<group>_<sub>`,
schema from the actions (`type`/`choices`/`nargs`/store-true, `help` first
sentence), `--format`/`--out` omitted — so a new `_add_*` leaf is a new tool
with no edit in `mcp_server.py` (`tests/test_mcp.py` walks the parser
independently and diffs). Excluded on purpose: `mcp`, `daemon run`, `skill
install`, `rootfs shell`. A call becomes argv (options, then `--`, then
positionals in order — one string is one token, the `exec`/`run` rule) and
runs `cli.main(["--format", "json", *argv])` with `sys.stdout` captured
per worker thread (`_ThreadStdout`); the captured JSON, parsed back and
given `qmu_exit` (the qmu process exit code; `exit_code` stays the guest
command's, #122), is the result. That is why the envelope, the `UsageError`
shape, spill pointers and `warnings[]` are byte-identical to the CLI's:
they *are* the CLI's. Errors are results (`isError` mirrors `ok`), never
protocol errors. `qmu_argv` passes a raw argv through (refusing the managed
`--format`/`--out`); `qmu://vms` and `qmu://vm/{id}/log` are `list` and
`log --tail 200` through the same path. Tool calls run concurrently in
worker threads, which is why `instance._autoselected_vm` and
`config._global_config_warnings` are `ContextVar`s, not module globals.
Progress: `daemon_client.progress_sink` (a ContextVar, default no-op) is
set per call; the daemon-backed `wait` (`lifecycle._daemon_wait_request`)
calls `daemon_client.report_progress(elapsed, scanned, note)` on each
daemon `progress` (≤1/s) or QMP event, and the façade relays it as
`notifications/progress`. Keep tool descriptions to one sentence
(`first_sentence` does not break at `e.g.`/`i.e.` or inside parentheses;
a dest-named property such as `cpu_model` leads with its flag, `--cpu: …`):
`mcp_server.schema_cost()` measures the serialised `tools/list` (~7.5k
tokens for 41 tools); trim descriptions, never tools, if it grows past ~12k.

### Exit-code contract (see the epilog in `cli.py:main`)

`0` success · `1` operation failed (guest non-zero, doctor unhealthy, snapshot
failed, no crash found, operational QMUError) · `2` usage/argparse ONLY · `3`
guest kernel crash · `4` infra/internal (QMP/SSH failures, unexpected errors,
`wait --pattern` on an unreadable log → `inconclusive: true`, launch
`no-console-output`) · `124` timeout (`wait`, `launch`/`run` `--ssh-timeout`
expiring before the guest answered SSH — **both** 124 with one envelope shape
(`timed_out: true`, `ssh_error: true`, `error_type: "TimeoutError"`, `hint`);
`launch` retains the VM, `ssh_status: "timeout"` (#72: it used to be the
transport class 4 while `run` said 124) — a guest command outrunning
`--timeout`, whether or not the guest still answers (one ≤2.25 s probe sets
`ssh_error`; #142: it used to probe twice and take the 3/4 lost-transport
path, 7 s late), `snapshot save` outrunning its budget —
result unknown, `may_have_landed: true`). `QMUError -> 1`,
`QMPError`/`SSHError -> 4`, the catch-all `-> 4`. Never let a raw traceback
escape to the agent.

**Every exception-path `ok: false` envelope carries `hint`** (#74).
`QMUError(msg, hint="…")` (and every subclass) carries the raise site's
recovery; `_emit_error` writes it, else the `error_type` default from
`_cliutil._DEFAULT_HINTS` (MRO walk, `qmu doctor` catch-all; usage errors get
`qmu <sub> --help` in `cli._emit_usage_error`). Text mode prints `[qmu]
Hint:` only for a site-specific hint so text stays quiet. Give a new `raise
QMUError(` a hint when the SKILL.md recovery table has a matching row.
An error about a known VM also sets `vm_id=` (the envelope's `vm_id`, as the
success path carries it — `SCPFileError` from push/pull, #159), and
`exc.warnings` rides as `warnings[]` (`QMUError.envelope_fields`): `launch`
attaches its lint there when `launch_vm` raises (#157), because the lint is
usually why the boot failed. Every envelope keys the VM `vm_id` — `crash`/
`log` once said `vm` (#160).

**Exit `3` requires a corroborating fresh serial crash report.** A dropped SSH
or scp connection alone is `4` (guest merely unreachable — a VM running no sshd
produces one on every `exec`). `exec`, `push`, and `pull` apply this
discrimination identically; they used to disagree, which reported a missing
daemon in the kernel-crash class that callers branch on to mean "the exploit
crashed the kernel".

`qmu wait --pattern` maps its terminal states onto the same codes: match
`-> 0`, **terminal-panic**-before-match `-> 3`, VM-died-before-match `-> 1`,
a **debugger stop** (QEMU `debug`) before the match `-> 1` (`reason:
"debugger_stop"`, the paused envelope's `guest_state`/`qemu_status`/resume
`hint`, #235), timeout `-> 124`. A survived crash does not abort — the guest still runs, so
the marker can still arrive, and aborting on it made callers paste
`--ignore-crash` onto every wait, which is how a real panic gets missed.
It exists so agents stop hand-rolling `until grep -q ... serial.log; do sleep;
done`, which cannot terminate on a panic, a dead VM or a debugger stop.

### Output rendering (`_cliutil.Result`, `_cliutil.render`, `output.py`)

Handlers never write stdout. Every handler **returns** a frozen
`Result(data=<dict>, text=<str|list>, stem=..., exit_code=...)`; `cli.main`
renders it with `render(args, result) -> int`, which owns the one `--format`
fork. `cli.invoke(argv) -> Result` is parse + config gate + dispatch with no
rendering and handler exceptions propagating — the seam for in-process
callers (MCP façade, daemon); `main` = `invoke` + `render` + the
exception→exit-code mapping. The byte-exact paths (`exec`/`run`/`dmesg`/
`rootfs cat`) set `raw=<bytes>` instead of `text`; refusals (`refusal=True`,
built by `_refusal`) put `text` on stderr as `[qmu] Error:` lines with
nothing on stdout; `notes` are text-mode stderr trailers (guest stderr, `[exit
code: N]`); `warnings` are stderr text written after the output in every
mode (debugger-coherence warnings, follow-up hints — `result.warn(...)`) AND,
under json/ndjson, the envelope's `warnings: [str]` (#74) — prefix-stripped
(`envelope_warning`), merged with any `warnings` the handler put in `data`
(launch's), deduplicated. A warning that fires outside the handler's Result —
the broken-global-config notice in the dispatch gate, a guest reboot the VM's
debugger was not told about (found while the VM is resolved, #184) — is
recorded (`config.global_config_warnings()`, `debug.coherence_warnings()`,
never written there) and attached by `cli._dispatch` (`result.warn(...)`) or
`_emit_error` on the failure path, both through `_cliutil.dispatch_warnings`,
so `invoke()` callers get it on the Result and nothing is lost to stderr-only.
Debugger-coherence warnings on the raw `qmp`/`monitor` routes travel the same
way (`_after_mutation(..., warnings)`); never `sys.stderr.write` a warning
from a handler. `Result.silent_exit(n)` renders nothing (group help, `rootfs
shell`, `skill install`). Work that must precede the output (reaping, epoch
persistence) happens before the `return`; text that must follow it rides in
`warnings`. Text mode renders `text`; `json`/`ndjson` render `data` as a
`{"ok": bool, ...}` envelope. Results whose estimated size exceeds
`DEFAULT_SPILL_TOKEN_LIMIT` (~10k tokens, chars/4) are spilled to a file under
the spill root (`$QMU_TEMP_DIR/spills`, else XDG/platform temp). json/ndjson
stdout becomes an artifact-pointer envelope; text stdout becomes `[qmu] Output
spilled to <path> (~N tokens)` plus the first 40 lines, never JSON, because
`--format text` promises text. `--out` forces a file: json/ndjson print the
pointer envelope, text prints one line `[qmu] Output written to <path> (<N>
bytes, exit <code>)` (`output.text_out_pointer`, #71b — it used to print the
JSON envelope). A pointer's `ok`/exit is the **operation's** result, not "the
artifact was written": a failed guest command rendered through text `--out`
says `exit 7` exactly as the JSON path says `ok: false` + `exit_code` (#108)
— never let a byte-artifact helper default to success. A json/ndjson pointer
(spill or `--out`) also repeats the result's scalar outcome keys
(`output.POINTER_OUTCOME_KEYS`: `exit_code`, `run_exit`, `timed_out`,
`crash_detected`, `ssh_error`, `error_type`, `hint`, …) next to the artifact
keys (#156): the spill fires on exactly the noisy commands whose exit class
matters, and the discriminators used to be readable only inside the file.

**Streamed guest output (#71a) is the one sanctioned exception to "handlers
never write stdout".** `SSHClient.run(..., on_chunk=)` relays every drained
read (`ssh._watch_child`, raw bytes, no line assembly, the post-kill drain
included so a timeout/abort still relays its partial output). `guest.
_stream_sink(args, stem)` picks the relay for the format: `_TextStreamSink`
writes stdout chunks to `sys.stdout.buffer` and stderr chunks to
`sys.stderr.buffer` as they arrive (`--out` streams into the file; past
`STREAM_SPILL_BYTES` the remainder is diverted to a spill file that holds
the whole output, pointer + `Preview … streamed above` trailer last);
`_NdjsonStreamSink` prints `{"event":"chunk","stream","data"}` lines
(surrogateescape) before the ordinary envelope; json gets `None` (buffered).
`_run_guest_command(..., sink=)` threads it to `run` and keeps guest stderr
out of `notes` when the sink already relayed it; `_guest_result(...,
sink=)` appends the crash/timeout/halt `text` to the stderr `notes` (on
every path, streamed or not — #172: it used to follow the guest's bytes on
stdout), calls `sink.finish` (un-relayed remainder — nothing for the real
client, everything for a fake that never called `on_chunk` — then the
pointer; the `--out`/spill file holds guest stdout only) and returns
`Result(streamed=True)`, which `render` honours by skipping stdout and
still writing `notes`/`warnings`.
Only the exec phase streams: `compile`'s gcc/chmod steps and `dmesg` pass no
sink. Fakes keep working because `run(**kwargs)` may ignore `on_chunk`; a
test that asserts *liveness* must relay chunks itself (`StreamingSSH` in
`tests/test_exec_command.py`, `_StreamingServingSSH` in the matrix).

**A closed consumer is not a failure (#208).** `qmu … | head -1` used to end
in `[qmu] Error: [Errno 32] Broken pipe`, exit 4, after the work was done.
`render`, `_emit_error` and the stream sinks (`guest._relay`) catch
`BrokenPipeError` and call `output.release_closed_streams()`, which points
the fd of whichever of stdout/stderr polls POLLERR/POLLHUP (its reader is
gone) at `/dev/null` — so the interpreter's exit flush cannot raise again —
and the exit code stays the operation's; a streamed guest command runs to
its own end with the rest discarded. An EPIPE on a stream whose reader is
still there (a socket) re-raises; one reaching `run_parsed` from any other
write is 141.

### Instance lifecycle & PID-recycling guard (`instance.py`, `vm.py`)

A `VMInstance` (dataclass) is persisted as JSON under `~/.cache/qmu/instances/`
alongside `<vm_id>.qmp.sock`, `<vm_id>.serial.log`, and `<vm_id>.qemu.log`.
Writes are atomic (tempfile + `os.replace`). Liveness uses `instance_alive()`,
which compares the process's `/proc/<pid>/stat` start-time (`pid_start`, captured
at launch) against the recorded value so a recycled PID after a reboot is not
mistaken for a live VM — prefer it over bare `is_pid_alive()` anywhere a stale
instance JSON might name a reused PID. `list_stopped_instances()` also
synthesizes records from orphan `.serial.log` files. `launch_vm()` auto-allocates
free ports under `vm.PortAllocationLock` — an `flock` on
`<instances_dir>/ports.lock` held from `find_free_port` until QEMU has bound
(first QMP connect) — so concurrent launchers probing from the same
`ssh_port_start` cannot pick the same port (#113). The 3× retry on a bind
failure stays as a backstop for a foreign listener; its exhaustion message
names the lock so the reader does not blame qmu's own concurrency.

The first QMP handshake of a fresh VM can never be contention — no record
exists yet, so no `wait`, daemon or bridge can hold the slot — so a
`QMPBusyError` there means QEMU has not reached its main loop (host load, a
slow TCG start). `_validate_qmp_with_retry` waits for it (paced, up to
`QMP_STARTUP_SECONDS`) and past that **retains** the live VM with a warning;
the SSH wait then decides the exit. It used to roll the VM back, exit 1, and
blame "another qmu command such as `wait`" (#157). Post-spawn failures that
do roll back carry `vm_id` and a hint saying the VM is gone. QEMU creates the
QMP listener *before* it binds `-netdev hostfwd`, so a pending VM has not
proved it owns its ports: `launch_vm` keeps `ports.lock` until its record is
saved, and `_recorded_ports` makes every allocation skip ports a live record
claims — otherwise a sibling took the same port, this QEMU died on `Could not
set up host forwarding rule`, and its launch said `ready` off the sibling's
sshd. The cost: siblings on that cache wait behind a slow handshake.

### VM state has TWO orthogonal axes

Never collapse them into one enum.

- **Existence** — `instance.classify_vm(vm_id)` → `running` / `orphaned` /
  `held_back` / `stopped` / `absent`. Answers "is there a record and/or a
  process". This is the single authority; a command that answers about a
  `vm_id` must route through it. `status`/`kill` once used `choose_instance`
  (running-only) while `list`/`log` used `find_instance`, which is why
  "not found" kept being reported for VMs `qmu list` was displaying.
  `held_back` carries a `held_reason` (`age` / `malformed-metadata` /
  `qmp-busy`; `null` elsewhere) because only `age` is cleared by
  `--older-than 0`: an unparseable `.json` with no serial log is refused at
  every age (prune reports it under `refused[]`) and the fix is a hand
  repair/delete of the file — advertising the age hint there sent the reader
  in a loop (#109).
- **Guest usability** — `lifecycle._guest_state(inst)` → `serving` / `paused` /
  `crashed` / `panicked` / `unknown`. The predicate is **usability**, never
  "is a crash retrievable" — those diverge, and conflating them is a bug that
  shipped once. Precedence, in order:
  - `panicked` — `serial.has_terminal_panic()` found `Kernel panic - not
    syncing`; the guest is gone and reaping is correct. SSH is not probed.
  - `paused` — QMP `running:false`; where `qmu gdb` leaves every VM until
    it is resumed. The axis is coarse on purpose; `qemu_status` carries QEMU's
    own word, and one value is load-bearing: **`restore-vm`** is a `snapshot
    load` that failed mid-restore (#87, disks rewound, devices not). `qmu
    cont` refuses it (exit 1, `guest_state: "paused"`, `qemu_status`,
    recovery hint) unless `--force`; the SSH-command refusal and the skill's
    recovery table hand out the same two recoveries (known-good load, or
    kill + relaunch), never `cont` (#110). Add a `restore-vm` row to the
    matrix for any new command that answers about a paused guest.
  - `crashed` — a report is retrievable AND the guest still serves. Under the
    default `exploit-dev` profile (deliberately no `oops=panic`) an Oops kills
    only the faulting task, so this is the common outcome of a trigger. It is
    neither `serving` (a report is waiting) nor `panicked` (**do not reap it**).
  - `serving` — **positive evidence only**: sshd answered, or (no SSH endpoint
    / not probed) the current boot wrote to its console. A vCPU that merely
    runs is not evidence — an aarch64 guest booted with an x86 cmdline runs
    forever, writes nothing, and was reported `serving` for exactly that reason.
  - `unknown` — nothing positive; `guest_detail` names what was checked
    (`SSH down, 0 bytes of console output`).

  The guest axis is defined for a running QEMU only: once the process has
  exited (`status` on a stopped VM, bare `wait` after `process_exited`/
  `already_stopped`) the key is `null`, never `"unknown"`. A running harness
  guest with console bytes is `serving` — bare `wait` reports it the same way
  `status` does. The SSH probe is also skipped when
  `debug.debug_session_present(inst)` (`ssh: "skipped (debugger attached)"`):
  the probe runs `uname` in the guest, which trips a `__x64_sys_newuname`
  breakpoint with no trigger from the operator. Readiness probes run with
  `ControlMaster=no` so `list`/`status`/`launch` never leave a mux master
  behind; `kill` closes the VM's master before signalling QEMU.

  Both crash reads are scoped to `max(recorded epoch,
  serial.last_boot_offset())`. `guest_epoch_serial_offset` only advances on an
  **observed** QMP RESET, so a guest-initiated reboot between two commands is
  invisible to it and a previous-boot panic would otherwise label a healthy
  guest as gone — instructing a destructive action on working state. The
  kernel's own boot banner is the log-local ground truth.

  All three readers — the guest axis, `qmu crash`, and `wait --pattern` —
  share `serial.current_boot_offset(log_path, epoch_offset)` as the one
  scope primitive (`qmu crash --full-history` scans from 0), and
  `wait --pattern` reports the boundary it used (`scan_offset`/`scan_scope`).
  The one residual blind spot is a `dmesg` replay echoed to the console,
  which reproduces the timestamped banner and moves the boundary past any
  marker printed before it.

The cross product is real — orphaned+panicked is the everyday outcome of a
triggered crash on a VM whose metadata was lost — so adding `paused`/`panicked`
as existence-enum values would force `orphaned+panicked`, `stopped+…` and grow
combinatorially. `list` must report both; it used to consult neither QMP nor
crash detection and presented a panicked VM identically to a healthy one.
`list` marks a stopped VM whose report is still on disk `[stopped — crash
report retained]` and reports `qmp: "skipped"` (never null) when it did not
consult QMP.

**A non-running VM is described, not refused.** `status --vm X` on a
stopped/orphaned-remnant/held-back VM is exit 0 with `status`, `guest: null`,
`pid_alive`, `logs_retained`, `crash_detected`; `kill --vm X` on a stopped VM
is exit 0 with `already_stopped: true`. Only an absent name goes through
`describe_non_running()` → exit 1.

**Auto-selection is never silent.** Every command that falls back to the
single running VM prints `[qmu] Auto-selected the only running VM 'X' (pass
--vm to pin it).` on stderr and sets JSON `autoselected: true`; with
`QMU_REQUIRE_VM=1` in the environment it is exit 1 instead (`--vm is
required: QMU_REQUIRE_VM is set`). No message anywhere recommends `prune
--all`; the no-running-VM hints for `log`/`crash` name `qmu prune --vm <id>`
(and `--all --dry-run` only as a preview).

### Crash vs. transport-loss disambiguation (`guest.py`, `ssh.py`, `serial.py`)

`ssh` exits 255 both for a legitimate guest `exit(255)` and for a dropped
transport (kernel panic). Handlers disambiguate with `_transport_lost()` (a
liveness re-probe, retried once) plus `extract_crash()` on the serial log. Only
emit the strong "kernel may have crashed" wording (exit 3) when a crash report
was actually extracted; otherwise report "unreachable" and exit 4. A 255
whose **client log** holds only ssh's own pre-session failure
(`ssh.never_connected`: `Connection timed out during banner exchange`,
`kex_exchange_identification:`, `ssh: connect to host …`) never ran the
command and skips the probe — `guest._never_started` makes it exit 4 "the
command was not started" on exec/dmesg/compile's chmod; an sshd that came up
during the probe window used to turn it into "the guest command exited 255"
(#177). The client log is `SSHClient.run`'s `ssh -E` file
(`last_client_log`, read through `ssh.client_log`; appended to the returned
stderr for the reader), never the guest's stderr: a guest command whose
inner `ssh` fails prints the same words there and exits 255 itself, and
reading stderr called a command that ran "not started, safe to re-run"
(#199). Never let the 255 heuristic classify on bytes the guest can write.

A 255 from a session **qmu itself cut** is the same class (#221): `snapshot
load`/`save` and the raw `loadvm`/`savevm`/`system_reset` routes tear the
ControlMaster down through `qmp_cmds._sever_sessions`, which first stamps
the record (`ssh_severed_at`/`ssh_severed_by`) — before the teardown, so
the severed command cannot read the record first — and returns the stamped
instance, which a caller that persists again must carry. `snapshot load`
severs only once its tag passed the pre-check (`load_snapshot(...,
before_restore=)`): a refused name mutates nothing and cut an exec whose
process then ran on. A guest-requested QMP RESET (`"guest": true`) is
stamped `"guest reboot"` by the daemon's `_persist_reset`, before it drops
the master. `guest._severed_by` (checked in `_ssh_255_payload` after
`_never_started`, before the probe and once after it) reads that stamp at or
after the command's start — never console bytes: a boot banner is not a
reboot, `dmesg > /dev/console` reprints it with the session intact and the
guest command's 255 genuine. With the daemon off nothing stamps a guest
reboot, so when the probe answers, `_booted_since` reads the guest kernel's
`/proc/uptime` (CLOCK_BOOTTIME, unsettable from the guest): shorter than
the time since the command started means a new boot ran under it
(`"guest reboot"`). `_severed_payload` answers exit 4,
`ssh_error: true`, `exit_code: null`, `severed_by` (3 only for a reboot after
a fresh report). The restored or rebooted guest answers the probe, which is
why this used to be "the guest command exited 255" with a hint at an empty
stderr. The mux client logs nothing when its master is told to exit, so the
client log cannot carry this signal.

A third answer exists and is neither (#158): sshd answered and **refused the
login** (`Permission denied (publickey,…)`). Every ssh/scp runs with
`BatchMode=yes` (`ssh._BATCH_OPTS`): qmu logs in by key only, so a refused
account fails in ~2 s instead of prompting for a password under a TTY (#195).
`SSHClient.probe()` returns
`ready` / `auth-failed` / `down` and leaves it on `last_probe` (read through
`ssh.probe_refused_auth`, because `_make_ssh` doubles only answer
`is_ready`). The client log naming the refusal, or else `_transport_lost`,
raises `SSHAuthError` (exit 4, envelope
`ssh_status: "auth-failed"`, `vm_id`, `ssh_user`, `ssh_key`, relaunch `hint`
from `_cliutil._auth_refused_error`) instead of calling the guest unreachable;
scp's 255 with that marker raises it from `_raise_scp_failure`; launch/run
end the SSH wait with `auth-failed` once the refusal has persisted
`AUTH_REFUSED_SETTLE_SECONDS` (5 s), carrying the same keys; `status`/`list` say `ssh:
"auth-failed"` with `guest: "serving"` (sshd answering is positive
evidence). Never let it fall back to "still booting" (124) — a longer wait
cannot change the account. `launch`/`status`/`list` report `ssh_user`.

Two more reachability rules live in `ssh.py`/`guest.py`. `SSHClient._transfer`
retries a transfer once with `scp -O` when the first attempt shows the guest
could not start an SFTP server (`ssh.sftp_unavailable`: `sftp-server` /
`subsystem request failed`, or rc 255 with nothing but `scp: Connection
closed` — all OpenSSH sshd says when its sftp-server binary is missing) and
stays on `-O` for the client's lifetime (#148); a transport marker is never
retried, and only a failed retry is an error, naming both attempts. `--user NAME` on
`exec`/`compile --run`/`run` wraps only the wire command (`guest._as_user`:
`runuser -u NAME -- sh -c …`, `su` fallback, `cd "$HOME"`); an envelope's
`command` stays the command as given and every one carries `run_as` (#150). Extra guest ports are
`--forward` / `[machine] forwards` (#149): resolved in `vm._resolve_forwards`
(refused without qmu's own slirp NIC — `--no-net`/`--harness`/`passt` — never
dropped), host ports allocated or bind-checked under the port lock, emitted
as extra `hostfwd=` rules, recorded on `VMInstance.forwards` and reported by
`launch`/`status`/`list`.

`serial.extract_crash` walks backward to the *last* crash event and deliberately
keeps interior end-markers (a `panic_on_warn` epilogue) from truncating the
report. A soft end — `---[ end trace ]---` or a sanitizer report's closing
`=====` rule — stays interior only while every line between it and a
following fatal panic is itself die() epilogue (register re-dump, `Modules
linked in:`, `note: … exited`, the taint notice); ordinary kernel output in
between proves the first event ended, so a resumed WARNING is never bridged
into a later unrelated panic. The rule is also what splits a
`kasan_multi_shot` flood into its reports, so only the newest is returned
(#142) — the newest *complete* one when the last is still being printed. A
report starts at the event's headline — `CRASH_HEADLINES`
carries arm's `Unable to handle kernel`, `kernel BUG at`, and `_DIE_HEADER`
the die-header shape `<what>: <hex> [#N]` (`int3: 0000 [#1]`) because the
abort decode and the faulting address precede the generic `Oops:` (#140).
A headline (`Kernel panic - not syncing` too, so `has_terminal_panic`) is
the kernel's own text in the kernel's own case, and counts only where a
printk message starts (`_at_message_start`: line start, after the printk
timestamp/caller field, behind a getty `login:` prompt, or behind a shell
prompt `# `/`$ ` on a console without timestamps). Case-insensitive
substrings made console text a crash (#219): a module named `oops` taints
the kernel with `oops: loading out-of-tree module…` right above its fault
headline, and `myapp: oops:` / `selftest: no kernel panic expected` written
to `/dev/kmsg` set `guest: crashed`. No bare `Oops:` and no bug-type words:
the die header and `BUG: KASAN:` already head every real report. The
userspace-fault line `traps: <proc>[pid] general protection fault ip:…` is
no longer a crash either (it never was a kernel fault). Residual: without
printk timestamps, a headline behind arbitrary newline-less userspace output
is not recognised. The lead check looks back at most `_LEAD_WINDOW` (64)
characters, never to the line start: a guest's one long newline-free line
full of headline words made every reader quadratic (13 s `status` on a
220 KB line) — keep every per-hit check bounded. What a panic's
kernel prints right after its own `---[ end Kernel panic` banner (the SMP
`native_smp_send_reschedule` WARNING) is noise, never "the last crash" —
only that adjacent splat (`_post_panic_noise`: its headline right after the
banner, at most `cut here`/`sched: Unexpected reschedule` before it, within
1 s on the banner's printk clock, AND the reschedule signature in its lead or
headline, through its end marker), NOT "the rest of the log" and not
position + clock alone: a `snapshot load` prints no boot banner, and the
restored guest can crash on the very next line 0.22 s later on the guest
clock (measured), which an unsigned rule hid from `crash --full-history`.

A report printed while a guest command ran is attributed through the same
keys on every path: `crash_detected: true` + `crash`, also when the command
completed and the guest survived (#136; it used to be `kernel_warning` with
`crash_detected: false` while `status` said `crashed` — `kernel_warning`/
`kernel_warning_detected` stay on that path and `run`'s boot failure as the
same report, for consumers of the old keys). The exit code stays
the guest command's then — 3 still needs a terminal panic or a dropped
transport.

Every guest command passes `abort_when=panicked` to `SSHClient.run`, a serial
watcher polled while the child runs: a terminal panic raises `SSHAborted` with
the output collected so far, so exec/compile/dmesg/run report exit 3 within a
second instead of waiting on ssh. A halted vCPU
(debugger stop) aborts too, but `_run_guest_command` passes `detach_to` (#143):
the ssh child is NOT killed, `ssh._spawn_drainer` hands its pipe read ends to
a detached helper that appends the rest of the output to a spill file
(`detached_output`, capped at 16 MiB, then discarded), so the remote command
keeps its session and survives `pry continue`. Killing the mux client closed
the channel and the command died of SIGPIPE on its next write. The session
lives in the ControlMaster, so the master's keepalive decides how long a
halt it survives: `ssh._KEEPALIVE_OPTS` (every ssh/scp, so whichever command
opens the master) sends one every 5 s but sets `ServerAliveCountMax` to
INT_MAX — a reset (a guest that rebooted under an idle master) still ends it,
silence never does. `CountMax=3` dropped the master, the trigger's output and
its exit status 15 s into a breakpoint stop (#182; a 130 s halt measured
since). Silence is qmu's to judge — the watcher sees panic/halt, `--timeout`
bounds a wedged guest (124). `snapshot load`/reset/`kill` tearing the
ControlMaster down still end the session. The timeout path still kills. Text mode
(`_run_guest_command`) prints guest stdout only on stdout; guest stderr,
`[exit code: N]` (non-zero only) and the lost/timeout/halt narrative go to
stderr so pipelines see guest bytes.

### Serial-pattern waiting (`serial.SerialTail`, `lifecycle._wait_for_pattern`)

`SerialTail` is an offset-carrying line reader over a log QEMU is still writing.
It withholds a trailing fragment with no newline so a matcher never sees half a
line; `peek_fragment()` exposes it on an idle poll (so a `login:` prompt can
match once the console goes quiet) and `flush()` releases it for the final
pass. `_wait_for_pattern` takes *one extra scan* after `instance_alive()` goes
false (the `saw_dead` flag): the guest can print its marker and exit between a
scan and the liveness check, and dropping that line would turn a success into
a spurious exit 1. A missing/unreadable log is exit 4 with `inconclusive:
true`, never the exit 1 of a genuine no-match — on a running VM too:
`read_lines` raises on a missing file (a recorded VM's QEMU created it before
the record existed), so a log removed from under a running VM is no longer
a 124 timeout on the daemon and standalone paths alike (#216). On a `--gdb`
VM the wait also ends at a gdbstub stop (QEMU `debug`: no marker can come
until a debugger resumes the guest, #235): the daemon from its cached run
state (`daemon._at_debugger_stop`, QEMU's own `query-status` word after a
STOP, never under `status_stale`), the standalone loop from
`lifecycle._RunStateWatch` — one `query-status` a second on a daemon
thread joined for at most 0.2 s, so a held QMP slot never stalls the scan.
Any other halt (`paused`) can be qmu's own drive stop or a save, so the wait
goes on; a timeout that ends halted names the halt and its resume hint
instead of "raise --timeout".

### Bare `wait` and QMP contention (`lifecycle._query_qmp`, `qmp.QMPBusyError`)

QEMU serves one QMP client. A `wait` that held the socket for its whole
duration made every concurrent `status`/`kill` hang or lie, so bare `wait`
polls every 0.5 s with one short-lived `query-status` (`_query_qmp`) plus a
PID-liveness check; QMP *events* are not observed and `last_event` reports
status transitions under the event name QEMU would have sent (a guest reboot
is seen through the serial boot banner as `RESET`). `_QMPProbe.state` is
`connected` / `busy` (accepted but never greeted — `QMPBusyError`) /
`unreachable`; anything not `connected` claims nothing QMP-derived
(`qemu_status: "unknown"`). `kill` under a held socket skips the graceful
`quit` after 1 s and signals. Bare `wait` exits `3` (`reason:
"terminal_panic"`) when the serial log shows a terminal panic while QEMU still
runs, and `0` with `reason: "already_stopped"` when the pid had already gone.

### Config resolution (`config.py`)

Layered: built-in defaults < global (`~/.config/qmu/config.toml`) < project
(nearest `qmu.toml` walking up from CWD, or `--config`) < CLI flags. A broken
*global* config warns and is skipped; a broken *project/explicit* config is
fatal. Validation collects **every** schema problem of a file before raising:
`ConfigError` carries `errors` (`[{source, key, message, hint}]`) and the
envelope mirrors the first problem as `source`/`key`/`hint`, so an agent fixes
the file in one round trip instead of one key per run. Profiles (kernel
cmdlines) from config extend/override the built-in
`exploit-dev`/`trigger-test`/`exploit-test`. `use_kvm()` only enables `-enable-kvm`
when guest arch == host arch and `/dev/kvm` exists.

The `[boot]` table (`kernel`/`initrd`/`cmdline`/`profile`) means a project
`qmu.toml` can describe an entire boot, so repeated launches need no flags.
Those four flow through the *same* `_resolve_config_from_args` flag_map as
`rootfs`/`memory`/etc., so flag-beats-config layering is uniform — `_handle_launch`
must read `config.kernel`/`config.initrd`/`config.cmdline`/`config.profile`, never
`args.*`, or the config layer is silently skipped. `_MIGRATION_DESTINATIONS`
carries hints for the wrong guesses (`[vm]`, bare `kernel`, `append`). An
explicit CLI `--profile` clears a config `[boot] cmdline` (otherwise the flag is
a silent no-op) and names the params that drop out — `nokaslr` especially, whose
loss moves every kernel address.

Every launch flag has a config key. Boolean flags (`--no-kvm` → `accel=tcg`,
`--no-reboot` → `[machine] no_reboot`) cannot ride the value `flag_map` —
copying a store_true's `False` would shadow a `true` in qmu.toml — so
`_resolve_config_from_args` adds them as overrides only when set. A plain
boolean key needs the negative flag too, or the project layer is terminal:
`--reboot` (mutually exclusive with `--no-reboot`) overrides
`no_reboot = true` with `False` (#151), and launch notes a config-sourced
`-no-reboot` in `warnings[]`. The schema
kind for such keys is `boolean` (`_validate_value`).

### Launch warnings and `doctor` taxonomy (`lifecycle.py`)

`_prepare_boot` accumulates every launch-time warning in a `_BootPrep`
(`warnings`, `config_sources`, `replaced`) via `_note()`; stderr keeps the
lines for text readers and the launch envelope mirrors them as `warnings[]`,
because an agent in `--format json` otherwise had to regex the other stream to
learn that `--profile` dropped `nokaslr`. New launch-time lints go through
`_note`, never a bare `sys.stderr.write`. `_warn_arch_cmdline_mismatch` is the
arch/`console=`/`root=` lint; the SSH wait fails early with
`ssh_status: "no-console-output"` when the serial log is still empty
~10 s after QMP first said the vCPUs run (`_vcpus_started`), since a
wrong-arch guest otherwise runs forever and answers nobody. A QEMU retained
before its main loop (#157) has written nothing because nothing ran: its
window does not open until QMP answers, and a wait that ends first is 124
naming QEMU's slow start, never a `console=` verdict (#176).

`doctor` rows are `_doctor_row(check, status, detail)` with `status` in
`ok|fail|warn|info` → glyph `[+] [!] [~] [i]`; `blocking` is `status == "fail"`
and nothing else, and `ok` ⇔ no `fail` row. Choose the status by consequence:
`fail` only when launch cannot work (missing configured kernel/initrd/rootfs/key,
invalid global config); `warn` for optional capabilities (libguestfs, cross
toolchains, key permissions, a rootfs whose sshd lets root in with an empty
password — *measured* by `rootfs.read_sshd_evidence` + `root_login_without_key`,
one guestfish `--ro` session reading both qmu stamps, root's shadow entry and
the sshd config); `info` for cache/pry/skills, for what could not be decided
(an image with no qmu stamp and no open path is `unknown`, never a key
claim — a missing stamp means "not built by a qmu tool", #145) and checks
that could not run (`not checked (<reason>)`). Test the capability, not one of
its inputs: an unreadable `/boot` kernel only starts one appliance probe
(`rootfs.probe_appliance`) — a cached appliance works without it (#146), and
the sshd row is skipped only when that probe positively failed.

### The daemon layer (`daemon.py`, `daemon_client.py`, `commands/daemon_cmds.py`)

QEMU serves one QMP client, so per-command connections contended (`busy`) and
nobody was connected long enough to see events. `qmu daemon run` is a
per-cache-dir supervisor: one QMP connection + reader thread per watched VM
(`RESET` → persist the observed epoch through a re-read record,
`guest_epoch_source: "observed"`, drop the SSH ControlMaster; `STOP`/`RESUME`
→ cached `running`; socket EOF confirmed by PID identity → `exited` +
`debug.reap_bridge_on_exit`; `GUEST_PANICKED` → `panicked`), one 100 ms serial
tick that scans only on
growth and wakes `wait` subscribers, and a newline-JSON protocol (`ping`,
`watch`, `unwatch`, `vm_state`, `epoch`, `qmp`, `wait`, `shutdown`; streaming ops send
`{"id", "event"}` lines first). The client (`daemon_client.connect`) discovers
it via `<cache>/daemon.json` (pid + /proc start-time, build id, socket path),
autostarts it detached unless `QMU_DAEMON=off` or `[daemon] autostart=false`,
and falls back to the standalone path silently on any failure (`require`
errors instead). **Every handler path keeps working with the layer off** —
that is the contract, and `tests/test_state_agreement_matrix.py` pins that
`QMU_DAEMON=off` output carries none of the daemon-only keys. `off` keeps
*this process* off the layer; a daemon an earlier command autostarted still
holds the QMP slot of every VM it watches (#207). So under `off`,
`daemon_client.probe()` still reports a live `daemon.json` record (pid +
start-time, no connect: `running: true`, `used: false`), `daemon stop`
SIGTERMs it (its graceful stop), and `_qmp_ctx` returns
`daemon_client.StandaloneQMP`, a `QMPClient` whose `QMPBusyError` names that
daemon with the way out (`hint`: unset `QMU_DAEMON`, or `qmu daemon stop`);
`status`/bare `wait` carry the same hint in `warnings[]` (`_QMPProbe.hint`).

- `_cliutil._qmp_ctx` returns a `DaemonQMP` whose `connect()` proxies through
  the daemon when it watches the VM (and that watch is not `qmp_lost`) and is
  a plain `QMPClient` otherwise; tests that patch `_qmp_ctx` are unaffected.
  `lifecycle._daemon_state` is the one seam `status`/`list`/`wait` read cached
  state through (`qmp: "daemon"`, `_QMPProbe.daemon`); `launch` calls
  `_watch_in_daemon` after `launch_vm`.
- **The daemon's run state and scope must match the standalone readers.**
  `loadvm` emits no RESET, so `snapshot load` (and a raw `loadvm`/
  `system_reset`) persist the new epoch through `qmp_cmds._persist_epoch`,
  which also sends it to the daemon (`epoch` op → `Daemon.adopt_epoch`,
  forward-only within the current log); without it daemon-backed `status`/
  `list` kept the pre-load scope while `crash` used the record (#135). A STOP
  that arrives while a client's command is proxied through the watch
  (`qmp_inflight`, e.g. `savevm`) marks the run state `status_stale`:
  `vm_state` reports `qmp_busy: true`, `running: null`, `qemu_status:
  "unknown"` and `_probe_from_daemon` turns that into the standalone
  `qmp: "busy"` probe until a `query-status` answers (re-armed while it
  fails). Synthesising `paused` there handed concurrent readers the
  debugger-halt signature and its `qmu cont` recovery for a whole save (#137).
  The window ends with the command: once QEMU answers it, `op_qmp` asks
  `query-status` itself before replying, so a proxied `qmp stop`/`monitor
  stop` — whose STOP is the halt it asked for — reads `paused` the moment it
  returns; settling one tick later let an MCP client's next `status` say
  `qmp: busy` and SSH-probe the halted guest (#170). A command that outran
  its budget is still running in QEMU and stays stale.
- **Ownership rule (#118, #119): a subscribed `wait` is never stranded, and
  release is complete when answered.** The daemon keeps a watch until the
  recorded PID identity is gone — `instance_alive` is the only authority for
  `exited`; a QMP `SHUTDOWN` alone never is. `kill` therefore does **not**
  unwatch first: `_kill_vm`'s `quit` rides the daemon's connection via
  `_qmp_ctx`, the EOF-then-PID check in `_on_qmp_closed` marks the watch
  `exited`, and every in-flight bare/pattern wait gets `process_exited`
  (0 / 1). `kill` once released the watch before signalling and both
  waiters burned their whole timeout (124) on a dead VM. When ownership ends
  while the process lives — `unwatch` (`_release_from_daemon`, used by the
  `--replace` launch) or the daemon stopping (`_cleanup` drains
  `_waits_in_flight` for `SHUTDOWN_RELEASE_SECONDS`) — the watch is marked
  `released`, each `wait` op answers `reason: "released"` after a
  `{"kind": "released"}` event, and the client (`_daemon_wait_request` raises
  `_WaitReleased`) finishes the wait in `_wait_standalone` /
  `_pattern_wait_standalone` with the original `start`/`deadline`, after
  `daemon_client.mark_released` so the same process cannot re-adopt the VM.
  `unwatch` answers only after `_EventQMP.close()` has `shutdown(SHUT_RDWR)`
  + joined the reader (`QMPClient.close()` shuts down too): a `close()` while
  a reader is parked in `recv` keeps the fd — and QEMU's one slot — open until
  the reader wakes, so a fresh client got no greeting for 2 s (`QMPBusyError`).
- **Warnings observed mid-wait ride the Result (#121).** The RESET
  debugger-coherence warning seen by `_daemon_wait_request.on_event` or the
  standalone `scan_console` is appended once to a `warnings` list and
  attached via `_finish_wait(..., warnings=)` → `Result.warn`, so `render`
  writes it to stderr exactly once and the json/ndjson envelope carries it in
  `warnings[]`; never `sys.stderr.write` from inside a wait loop.
- **Build id respawn**: the daemon reports `sha256(package dir + newest *.py
  mtime)[:16]`; a client that sees a different id sends `shutdown` and
  respawns, because editable installs change under a long-lived process.
  Expect `qmu daemon status` to show a new pid after any source edit.
- **Test isolation rule**: `tests/conftest.py` sets `QMU_DAEMON=off` and calls
  `daemon_client.reset()` for every test. Only `tests/test_daemon*.py` run
  the layer, in-process (`Daemon(cache, idle_exit=0)` against a fake QMP
  server) except one real `daemon start`/`stop` round trip. A test that
  needs daemon behaviour must set `QMU_DAEMON=require` itself — never leave
  a detached daemon behind.
- The per-process memos (`_spawn_failed`, `_unwatchable`) exist because one
  command calls `_qmp_ctx`/`_observe_guest` several times; without them a
  failed spawn cost 2 s per call and a busy adoption 1 s per call.

### Harness mode

`--harness` = boot-and-die VMs (kernelCTF/syzkaller): implies `--no-wait-ssh` +
`--no-net`, skips the rootfs/SSH-key requirement, allocates no SSH port. SSH
commands (`push`/`pull`/`exec`/`compile`/`dmesg`) then error via `_require_ssh`;
serial/QMP commands (`log`/`crash`/`wait`/`qmp`/`monitor`/`kill`) work. `qmu wait`
polls `query-status` + PID liveness (see *Bare `wait`* above) and auto-cleans a
harness VM only when the wait itself saw the exit (`process_exited`, the
recorded pid positively gone). `already_stopped` never cleans (#214): some
other command (`kill --no-clean`, a crash `kill`) already decided what
stays, and the payload is scoped to the last boot, so deleting the log lost
a `panic=N` guest's earlier panics for good. Every bare-`wait`
result carries `console_tail` (last 20 lines of the scanned scope) so a
successful run whose log is about to be auto-cleaned still has a receipt;
text prints it under `Console tail:` when QEMU exited without a crash. A
panic is exit 3 at the panic line regardless of `--no-reboot`; the flag only
keeps a `panic=N` kernel from rebooting over its own report afterwards.
`--no-reboot` and `[machine] no_reboot` meet on `config.no_reboot` (the flag
is a store_true, so like `--no-kvm` it becomes an override only when set) and
`build_qemu_command` reads it from the config, never from a kwarg (#76). The
launch note names the disk's source (`from --rootfs` vs `from [drive] rootfs
in project <qmu.toml>`).

### Recording and replay (`recording.py`, `commands/record_cmds.py`)

`qmu record` and `qmu replay` drive QEMU's own record/replay (`-icount rr=`).
`recording.py` owns the directory format, the command lines and every check;
`record_cmds.py` boots, waits and reports. `record start` is `launch` with
another launcher (`lifecycle._handle_launch`), so a new launch flag works there
too, and has to be thought about there. What is easy to break:

- **QEMU checks no input.** Given another kernel, disk or firmware it runs that
  one against the recorded events and says nothing. `check_inputs` compares the
  hash of everything the guest was built from. A flag that brings in another
  file has to be hashed (`check_record_args`; `disk_files` for what a qcow2
  builds on) or refused.
- **A replay is exact up to its first stop.** At a stop QEMU drops the packets it
  holds for a NIC (`net_vm_change_state_handler`) and skips a clock adjustment
  due there (`icount_adjust`), in 8.2.2 as in its master of 2026-12. So
  nothing in qmu may stop a replay and let it go on: `_run_to` sets one
  `replay-break`, and `cont` refuses a VM with `replay_of`. A stop while recording
  loses the same events, so `qmp_cmds._refuse_while_recording` refuses every
  command that causes one.
- **QEMU's log does not cover every device.** It holds the clocks, and of the
  callbacks that a device schedules for later only those of the block layer, IDE
  and a few others. A guest with another device runs differently in the replay and
  mostly stalls. That is why `check_record_args` accepts arguments and devices by
  list, and why `record_command` puts blkreplay behind every `-drive` and
  filter-replay behind every `-netdev`, and gives virtio-net `tx=timer`: its default
  callback is covered only since QEMU 9.1. Extend the list after a guest that uses
  the device has replayed to its end.
- **The log names character devices by number.** One that exists only while
  recording shifts the others, and the replayed guest gets its data typed into the
  serial console. A `guestfwd` to a TCP service is one, so it is refused.
- **A reboot resets every device under the replay lock.** On x86_64 that hangs
  QEMU in kvmvapic, which `record_command` switches off. On ARM it draws a random
  seed that the replay does not always find, so the recording ends there.
- **Killing QEMU loses the recording,** because it completes the log on its way
  out. `VMInstance.recording` names the directory from launch on, and every path
  that ends such a VM ends in `recording.wait_closed`, which never sends SIGKILL.
  A new path that ends VMs has to as well.
- **A recorded guest that powers off or resets leaves QEMU in `shutdown`,** and
  nothing resumes it. `_cliutil.recorded_guest_ended` recognises that, so that
  `list`, `wait`, `cont` and the SSH commands name `record stop`, not `cont`, and
  `record start` gives up on SSH (`_guest_is_over`).
- **`read_replay_log` parses QEMU's log,** since QEMU itself does not report a
  truncated one. The event numbers are those of `REPLAY_VERSION` 0xe0200c (QEMU
  7.2 to 10.2). Any other version is refused, never guessed at.

### Debugger↔VM coherence (`debug.py`)

The QEMU gdbstub protocol never tells an attached client that the machine
changed underneath it, so qmu operations that mutate VM reality make the
debugger's view silently diverge — the same wrong-answer-with-no-error class as
the crash/transport and state-axis bugs above. qmu owns the lifecycle events and
knows a VM has a stub (`gdb_port is not None`), so `debug.py` enforces the half
of the contract the protocol doesn't. For the bridge **qmu itself spawned**,
while it is the attached client (`qmu_bridge_attached`), it acts after a load
or a reset qmu issued: rebase with `pry kbase` on a KASLR guest, re-sync with
`pry resync`, or tear down and say why (#187, #200); and around a savevm of a
running KVM guest it stops the bridge and resumes it (#201). Everything else
it **invalidates loudly** and never drives; the one other thing it asks the
bridge is `pry status`, below.
Every recovery a warning names was run as written against a live bridge,
under KVM and TCG, because they differ (#183). Under KVM a breakpoint is an
`int3` in guest RAM: a load or reset takes it out while GDB still counts it
inserted, and GDB's lift-at-stop / insert-on-resume cycle (`pry interrupt` →
`pry continue --background`) puts it back. Under TCG breakpoints live in
QEMU keyed by virtual address: a load or a `nokaslr` reset leaves them
firing, so those warnings say "nothing to re-arm" (`debug._tcg`, `kvm:
false`; a pre-#39 `kvm: null` record is treated as KVM). A KASLR move strands
them either way — a reboot re-slides the kernel, and a load restores the base
of the boot the image was saved in, which qmu does not track per tag (#200)
— so on a KASLR guest the load and reset warnings never claim the addresses
held: `pry kbase` (no SSH, validated against `linux_banner`, rebases the
loaded vmlinux, pry #66) → `pry resync`, or `qmu kbase` → `pry resync --base`
(both stop a running target themselves since pry #61). These recoveries are
claims about pry's behaviour: re-run them against pry main when pry changes
(#193, #203). A recovery names `qmu-<vm>` only while the bridge `qmu
gdb` recorded is the attached client — `bridge_holds_stub` matches the
client-end socket inode in `/proc/net/tcp` against the bridge's
`/proc/<pid>/fd`; a live recorded bridge alone is not enough, it may have
disconnected while a hand-started client took the stub (`_bridge_ref`, the
`qmu gdb` refusal, `kill`'s stranded-client note, #186).

- **Owned bridge (#187).** `qmp_cmds` checks `qmu_bridge_attached(inst)` after
  a successful `snapshot load` and in `_after_mutation` (raw `loadvm`/
  `system_reset` routes), and calls `debug.drive_bridge_after_loadvm` /
  `drive_bridge_after_reset`. The returned `BridgeDrive` becomes the
  envelope's `debugger` object (`action:
  resynced|torn_down|not_resynced|stopped_for_save`; `resync` and `kbase` are
  pry's `--format json` reports verbatim — never reshape them), text-mode
  stderr notes (the receipt; stdout stays the command's own) and warnings
  only when there is something to act on (not-armed locations, a teardown, a
  skipped re-sync, a trap pry's resync wrote over — `resync.stray_traps[]`,
  each address named in text and `warnings[]` because that is kernel text
  rewritten, #230; `elf_match: false` is only a note, since the symbols sit at
  the kernel's base — nokaslr, or the base `pry kbase` just validated). The
  operation's exit code never changes. Every re-sync goes through
  `_resync_at_stop`, at a stop qmu holds: `pry interrupt --hold`, on a KASLR
  guest `pry kbase`, `pry resync`, then `pry continue --release` (which
  resumes the target only if pry stopped it), plus `pry continue
  --background` for a stale stop the release did not resume
  (`debug._end_stop`). Never let `pry kbase`/`pry resync` stop a running
  target themselves there: pry resumes whatever happened, and under KVM that
  resume re-inserts every breakpoint at the bridge's current, possibly stale,
  base — a failed `pry kbase` armed exactly what it was meant to prevent,
  under a warning saying nothing was armed (review of #200). A base `pry
  kbase` cannot validate keeps the stop (`_left_stopped_unrebased`:
  `not_resynced`, `interrupted`, `resumed: false`, no breakpoint in guest
  RAM, one warning with both rebase routes; a hold whose release would
  resume the target stays in place, `pry continue --release` being the
  resume the warning names). **Whose stop it is comes from
  QEMU, never from pry alone (#226):** `debug.BridgeStop` reads the run state
  right before and right after the interrupt (`run_state`, a fresh QMP read
  `qmp_cmds._run_state_reader` hands in; the save reads it on its own
  connection), and the stop is qmu's (`taken`) when pry interrupted (under
  the hold: `run_state.will_resume`) or QEMU
  said `running` before and is not at `debug` after (`stale`). pry's
  answer is GDB's belief: after `qmu gdb` → `qmu cont` GDB
  thinks the target stopped while QEMU runs it, its first packet halts the
  guest (`paused`), and trusting pry left a running guest halted after a
  save, a load and a KASLR reset. A stale stop is resumed through the bridge
  (`stale_stop: true`), which re-inserts the breakpoints set since `qmu gdb`;
  only `debug` after a running `before` (a breakpoint hit in between) is
  the operator's stop, left there with a `warnings[]` entry naming the
  resume. A load is re-synced at
  once. A reset is re-synced only when QEMU reports `running` right after it
  (the `_status_after_mutation` read), and only once the new boot's console
  shows the end of kernel init or a getty's `login:` prompt
  (`serial.kernel_init_done`, bounded by `RESET_KERNEL_WAIT_SECONDS`): the
  banner is too early, because the kernel
  still patches its own text (alternatives, return thunks) and a breakpoint
  on a patched site makes `apply_returns` WARN, which qmu then reports as a
  crash it caused. The prompt is what a `quiet` (or `loglevel=` ≤ 6) console
  still prints; waiting for the init lines alone cost every quiet reset the
  full 30 s and armed nothing (#205; `serial.init_lines_hidden` names the
  parameter in the reason). Neither in time, or no `pry` on qmu's
  PATH: `not_resynced`, the bridge is left alone with the manual recovery —
  never tear down a healthy bridge for a qmu-side reason. That recovery
  waits for the boot too: under KVM a re-arm run right after a reset is
  overwritten by the boot even on a nokaslr kernel (#204), so the nokaslr
  reset warning is `qmu wait --pattern 'login:'` → `pry resync`.
  A reset at a debugger stop (`prelaunch`; GDB cannot even resume it) is
  torn down, listing `breakpoints_dropped` (a KASLR reset used to be torn
  down too, when its base was readable only over SSH; `pry kbase` reads it
  through the IDT). A load that failed mid-restore drives nothing and gets
  `loadvm_failed_restore_warning` instead of the re-arm recovery: a
  continue, a resync or a detach can resume the half-restored machine (#87).
  A failed `pry resync` tears down — except two failures that say nothing
  about the bridge's view. One that only ran out of the budget qmu gives it
  (`PRY_RESYNC_TIMEOUT`, 120 s = pry's own op limit; the scan of a 7.0
  KASAN vmlinux took 19–23 s on a loaded host, and the old 20 s tore
  healthy bridges down, #233) is `not_resynced`, `timed_out: true`: the
  bridge is kept, qmu's stop resumed (its symbols already sit at the
  kernel's base), and the warning names `pry resync --timeout` — read off
  the clock (`_pry_resync`), never pry's wording. And QEMU exiting under
  the drive (`_qemu_gone`: a step failed, QMP no longer answers, the pid
  identity goes within `_QEMU_EXIT_GRACE` — a big KVM guest closes its
  sockets well before its pid goes) is `torn_down` with `qemu_exited:
  true`, pointing at `status`/`crash`/`log`, never at a reattach (#236).
  After a rebase (`_rebase_slides`) qmu reads `pry break list` at its stop:
  a raw-address (`*0x…`) breakpoint does not follow the symbols, and the
  warning names its new address (pry's `rebased_address`, else old −
  previous slide + slide) with the delete/set commands (#238); breakpoints
  set by symbol or file:line re-resolve, and only those texts say so.
- **Save under the owned bridge (#201).** `qmp_cmds._SaveStop` brackets
  every savevm route (`snapshot save`, raw `savevm` through `_raw_mutation`):
  with QEMU `running`, KVM and the owned bridge attached,
  `debug.stop_bridge_for_save` runs `pry interrupt --hold`, the run state is
  re-read (it completes the `BridgeStop`), the save runs at that stop,
  `breakpoints_in_image` is classified
  BEFORE `resume_bridge_after_save` gives the bridge back (`pry continue
  --release`; the `pry status` read must see the stop), and every save route reports
  `breakpoints_in_image`/`breakpoints_lifted` (`_SaveStop.image_keys`; the raw
  routes used to carry neither, #227). A target that stopped by itself (QEMU
  `debug` after the interrupt) is not resumed (the release leaves it) and a
  warning says so; a save
  that outran its budget (124) leaves the bridge
  stopped and held and warns with the release, since resuming would put int3s back into RAM QEMU may
  still be saving; a failed save resumes it; any other exception leaving a
  save route (dedicated or raw) resumes it and records the drive's warnings
  through `_SaveStop.record_on_failure` → `debug.note_coherence_warnings`.
- **qmu's stops are holds (#228).** Every drive stop is `pry interrupt
  --hold` (pry #108): an operator's in-flight `pry wait`/foreground `pry
  continue` sits it out and returns the next real stop; the public `pry
  interrupt` ended it with a `reason: signal SIGINT` stop qmu then resumed.
  A hold is always given back (`_end_stop`: `pry continue --release`, also
  at the operator's own stop, where it resumes nothing) — a held bridge
  refuses every other resume. A pry without the hold (its CLI or the
  bridge an older pry spawned answers `unrecognized arguments: --hold` /
  `Unknown op: 'hold'`, `debug._hold_unsupported`) falls back to the public
  `pry interrupt` / `pry continue --background` bracket, `held: false` in
  the `debugger` object and the SIGINT receipt (`_waiters_note`); any other
  refusal of the hold is a failed stop, never retried as the public
  interrupt.
- `debug_session_present(inst)` is the gate for divergences a *live* client
  would see: true when `gdb_port` is set AND `gdb_client_attached()` cannot
  positively rule out a connected client. The attach probe parses
  `/proc/net/tcp{,6}` for an ESTABLISHED socket on the gdb port; it returns
  `None` (can't tell → treated as present, fail-safe) rather than `False` on
  any read failure, because a missed divergence is the whole bug. The same
  probe is what makes `qmu gdb` refuse (exit 1, naming the bridge pid) instead
  of spawning a second bridge against an occupied stub — on a positive `True`
  only; `None` falls through so an unreadable `/proc` never locks the debugger
  out.
- `snapshot save` deliberately uses the weaker `debug_stub_present(inst)`
  (`gdb_port` alone): a debugger that detached uncleanly can have left `int3`
  bytes behind, and the save captures them whether or not anyone is attached
  now — do not "fix" it by switching that call to the session gate. What it
  reports is decided by QEMU's run state read **before and after** the save
  (#188, `debug.savevm_breakpoint_state` → `breakpoints_in_image`): `never`
  under TCG (silent); `lifted` only when both reads show the same debugger
  stop — `debug`, or `paused` AND the recorded bridge, as the attached
  client, says `stopped` in `pry status` (a `[qmu] Note:`); else `possible`
  (the warning, recovery: save at a `pry interrupt` stop). The before-read is
  load-bearing: savevm resumes a running guest before it returns, and a
  breakpoint hit in that gap made an after-only read report an image with
  `int3`s in it as `lifted` (reproduced through to an int3 panic on load).
  `paused` alone proves nothing qmu can check: a QMP `stop` is reported to
  the client as SIGINT and an attached GDB lifts its breakpoints then too,
  but only the client knows it took that stop. So `paused` held across the
  save with no stop qmu could confirm stays `possible` but gets its own
  warning (#229): if the reader's debugger took that stop the image is clean,
  and `pry resync` after a load repairs a trap left anyway — never the
  save-at-a-stop recovery, which is the save just taken. `pry status` is asked only
  while QEMU is already paused — a pry command against a target GDB believes
  stopped halts a running VM.
- **Resuming a debugger's stop (#225).** `qmu cont` resumes QEMU behind
  GDB's back: GDB keeps believing the target stopped, with every breakpoint
  lifted, and its next command (`pry status` included) halts the guest
  again. So where a debugger holds the stop (`debug.debugger_resume`: QEMU
  `debug`, or `paused` under the owned bridge) the paused refusal's `hint`
  (`_cliutil._stopped_guest_payload`) leads with `pry --instance <ref>
  continue --background`, `qmu gdb` names that resume, and `qmu cont` there
  carries a warning. qmu's own stops (the drives above) are holds
  (`pry interrupt --hold`), which an operator's in-flight `pry wait` sits
  out (#228). A `debug` stop with
  positively no client on the stub (`debug.orphaned_breakpoint_stop`) is a
  dead debugger's int3 still in RAM and in QEMU's gdbstub list: `qmu cont`
  re-runs it and QEMU is back in `debug` at once, so `cont` reads the run
  state after itself (one 0.25 s settle from `debug`) and answers exit 1,
  `resumed: false` for any halt there; `status`/`list` (`guest_detail`,
  `_GuestObservation.orphaned_stop`), the paused refusal and `cont` name
  the case and what clears it — `qmu gdb` (QEMU drops a gone client's
  breakpoints when a new one connects) then `pry continue` (#237).
- Guest reboots nobody issued (#184): `VMInstance.debugger_epoch_offset`/
  `_banners` record the generation the debugger was last told about (`qmu
  gdb` attach, a reset — whose own banner is still to come, so `banners=1` —
  a load, a `wait` that reported a RESET). `check_unwarned_reboot` runs where
  a running VM is resolved (`_choose_running` in guest/qmp_cmds, `exec`,
  `status`, `wait`): one more boot banner past that point is a reboot, warned
  once through `coherence_warnings()` and the epoch moved past it — also
  silently when no client is attached, so a later attach is not told about a
  boot it saw. Banner-based, so it works the same with the daemon off.
- Warnings fire on exactly the mutation events, via `Result.warn(...)` — stderr
  in every mode plus the envelope's `warnings[]` under json/ndjson (#74), so
  the stdout JSON stays one object: `snapshot save` (#45, baked-in `int3`s),
  `snapshot load` (#44, stale stop reason, breakpoints gone from RAM under
  KVM), `qmp`/`monitor system_reset` (#46/#231, software breakpoints' int3s
  overwritten by the new boot under KVM while hardware breakpoints and
  watchpoints stay armed at their addresses, stranded by KASLR either way;
  with QEMU's post-reset run state — a reset at
  a debugger stop leaves the vCPU in `prelaunch`, which `pry continue` does
  not start, so the warning says `qmu cont` first), a guest reboot (#184),
  and `kill` (#40, stranded pry bridge). The
  KVM-watchpoint warning (#39) is the exception: it rides in the `qmu gdb`
  **stdout** payload next to the existing symbol warnings, keyed on the recorded
  `VMInstance.kvm`, so `gdb`'s clean-stderr contract holds.
- KVM opt-out (#39): `config.accel` (`auto`/`kvm`/`tcg`) gates `use_kvm()`; the
  `--no-kvm` launch flag maps to `accel=tcg` through the same `_resolve_config_
  from_args` layering as every other flag. `VMInstance.kvm` records the effective
  decision at launch so `gdb` warns without re-deriving host state.

A warning keyed on `gdb_port` alone would be noisy on the snapshot-rewind fast
path when no debugger is attached; the attach probe is what keeps it quiet in
that common case while still warning whenever a client is (or might be) present.
This is the qmu side of umbrella #48: the owned bridge is driven (#187);
guest-initiated reboots stay warn-only, as qmu did not issue them.
`exec`/`compile`/`push`/`pull`/`dmesg`/`kbase` watch QMP while the SSH command
runs and abort within ~1 s of `running:false` (a breakpoint stop), emitting the
same paused envelope the preflight uses (exit 1) instead of waiting out the SSH
keepalive; `kbase` borrows `guest`'s watcher (a lazy import) and keeps stdout
empty (#234).

## Gotchas

- **Snapshots work out of the box with the default raw rootfs and slirp.**
  qmu's `snapshot=on` overlay is itself a qcow2, so HMP `savevm`/`loadvm`
  store in-session checkpoints there (verified on QEMU 8.2.2: save ≈2.5s,
  load 1–4s, no slirp warning); they vanish with the QEMU process. Durable
  snapshots need an explicit writable qcow2 `--drive` without `snapshot=on`.
  `net_backend=passt` is an opt-in for QEMU builds whose slirp state fails
  to restore, gated on a capability probe — not a prerequisite. `snapshot
  load` tears down the SSH ControlMaster so the first post-load `exec` does
  not stall on the rewound connection.
- **A `snapshot save` that outran its budget is an UNKNOWN result, never a
  failure.** HMP `savevm` runs synchronously on QEMU's main loop; when the
  client gives up, QEMU keeps writing and the tag usually lands minutes later
  with every QMP command queued behind it (#73). The default budget is
  `snapshot.savevm_timeout()`: 60 s + 20 s per GiB of guest RAM, ≥ 3× the
  measured loaded cost (4 GiB fully-dirty RAM under dd + CPU load: 22 s;
  into a 19 GB qcow2 with five snapshots: ≈60 s); `--timeout` overrides it.
  On expiry the handler returns **124** with `may_have_landed: true` and a
  hint naming `snapshot list --vm X --timeout N` — not 4, which claims the
  transport broke, and not 1, which claims the save failed. Three
  `QMPClient` properties make the follow-up safe and must stay: `execute`
  closes the socket on timeout (`QMPTimeoutError`); every command carries a
  client-unique `id` and `_recv_response` drops a reply tagged with another
  client's id — QEMU delivers the abandoned `savevm` reply to whichever
  client holds the socket next, which made `query-status` return `{}` and
  `snapshot list` say "No snapshots." (audit D7); and the handshake budget
  covers `qmp_capabilities`, which a wedged main loop holds after greeting
  at once (`QMPBusyError`, not a raw socket timeout). `snapshot list
  --timeout` raises `greeting_timeout` before connecting so the named
  follow-up outlasts the save.
- **The SSH readiness probe's cap is `ConnectTimeout + PROBE_GRACE_SECONDS`
  (2.5 s), and `status`/`list` report it as `ssh_probe_ms`.** OpenSSH bounds
  the banner exchange by `ConnectTimeout`, but not the key exchange after a
  banner: a listener that sends `SSH-2.0-…` and then hangs holds `ssh` for
  60 s+, so the subprocess cap is the only bound there (#77). The old
  `timeout + 3` made every such port cost `list`/`status` 5 s per VM. The
  budget is accel-aware: `_make_ssh` marks a `kvm: false` record `emulated`
  and `is_ready` floors it at `EMULATED_PROBE_SECONDS` (8 s) — an emulated
  sshd takes 4–6 s to log in on a loaded host, and the KVM budget reported a
  serving TCG guest `ssh: down` / `guest: unknown` (#161). `kvm: null` (a
  pre-#39 record) keeps the KVM budget. The probe passes its budget as
  `_ssh_base(connect_timeout=)`, never as an appended `-o`: OpenSSH keeps the
  FIRST value of a repeated option (`ssh -G` shows it), so an appended
  `ConnectTimeout=8` behind the base `=5` was silently a 5 s banner wait.
- **`rootfs inject` treats GUEST as a directory** (with or without a trailing
  slash); the local filename is preserved. A missing GUEST directory is an
  ERROR unless `--mkdir` — silently creating it turns a typo'd destination into
  a reported success while the stale binary stays put. It shells out to
  `guestfish`; if libguestfs can't build its appliance (e.g. mode-600 `/boot`
  kernels), point it at a readable kernel via `SUPERMIN_KERNEL` or
  `LIBGUESTFS_PATH`. `qmu doctor` checks the binary and, when no kernel is
  readable, starts the appliance once. A supermin failure — libguestfs only
  prints `supermin exited with error status 1` without `LIBGUESTFS_DEBUG` —
  carries `rootfs.SUPERMIN_ENV_HINT` as the envelope `hint` when the host has
  no readable kernel; every guestfish failure path takes its hint from
  `rootfs.Diagnosis` (#147). Ownership normalization is `lchown` over exactly the paths the
  injection landed (enumerated from the *source* tree), followed by a `chmod`
  back to the source mode on every non-link — `chown` follows symlinks and
  clears setuid/setgid, and a merge must not re-own pre-existing guest files
  (#95/#96/#97). Generated guestfish scripts quote with
  `rootfs.guestfish_quote`, never `shlex.quote`: guestfish's tokenizer is not
  a POSIX shell (#98), and `ls` output is NUL-framed so names/targets
  containing the old separator or newlines come back exact (#99). The
  guestfish transport is **bytes-only** (`rootfs._invoke`): never add
  `text=True` to a guestfish call — universal newlines fold `\r` into `\n`
  before the NUL framing is split, which merged a CR-named and an LF-named
  file into one duplicated entry (#111). Non-UTF-8 names decode lossily with
  `name_bytes_b64`/`target_bytes_b64` carrying the exact bytes.
- **A failed `loadvm` is not always resumable.** QEMU reverts the block layer
  before it loads the vmstate, so a load that fails *after* restoration began
  (`snapshot.loadvm_restore_state` → `partial`/`unknown`) leaves pre-snapshot
  devices over post-snapshot disks; `qmu cont` there runs an inconsistent
  machine (#87). Only a pre-restore refusal (`none`: missing tag, bad name) is
  resumed; the others are deliberately left paused with `guest_paused: true`
  and a hint that excludes `cont`. Every `loadvm` route settles through
  `snapshot.settle_loadvm`: the raw `monitor`/`qmp human-monitor-command`
  ones have no tag pre-check, so `hmp_loadvm` stops a running guest
  (`restore-vm`) before refusing a missing tag, and leaving it there sent
  the reader to a `qmu cont` that refuses `restore-vm` (#206); their
  `QMUError` carries `restore_state`/`resumed`/`guest_paused`
  (`QMUError(fields=)`) and the `snapshot load` hint (`_loadvm_failure_hint`;
  a stuck pause names `qmu cont --force`). An HMP parse error (`loadvm` with
  no tag: `loadvm: string expected`) is `none` with a usage hint, and so is
  any text the tables cannot place when QEMU said `running` both before and
  after the failed `loadvm` — it stops a running guest before restoring
  anything (#239). Every `SnapshotError` envelope (`save`/`load`/`delete`,
  the save timeout) carries `vm_id` (#240). HMP failure detection (`qmp.hmp_failed`)
  anchors QEMU's error frames to the start of a line, so error words inside
  data (a tag named `Error:checkpoint`, a register dump) are not failures
  (#86). Mutation bookkeeping (epoch persist) runs *before* the success
  envelope is written, so a persistence failure never follows `ok:true` with a
  second JSON object (#88).
- **Guest streams are bytes.** `exec`/`run`/`compile --run`/`dmesg` text mode
  writes guest stdout through `sys.stdout.buffer` exactly as captured (no
  decode, no added newline); JSON carries the lossy decode plus
  `stdout_lossy`/`stderr_lossy: true` only when U+FFFD replaced something
  (#80). The text spill preview is bounded by `TEXT_SPILL_HEAD_LINES` **and**
  `TEXT_SPILL_HEAD_BYTES` — a single 200 000-byte line is one "line" (#100).
  `_classify_transfer_failure` routes the SCP watcher's `SSHAborted` through
  the same panic/paused/transport split as `exec`, so a panic mid-`push` is
  exit 3 with the report, not 4 (#89).
- **A stopped `status` omits `qmp`/`qemu_status`/`ssh`** rather than
  emitting `null` (bare `wait` does emit `qmp: null`); `list` keeps the coarse
  existence word `stopped` for every non-running record while `status`/`prune`
  refine a metadata-free `.qemu.log`/`.qmp.sock` remnant to `held_back` —
  pinned by the matrix, documented in the skill; do not "unify" one side to
  match the other without changing both and the rows (#104/#106).
- When editing handlers, keep behavior verbatim-stable unless intentionally
  changing it — the suite pins the exit codes, the JSON envelope keys, and the
  crash/transport wording.
- **A flag that promises not to act must not act, on every path it accepts.**
  `prune --dry-run` was implemented for `--orphans` only and silently ignored
  by `--vm`/`--all`, which then deleted the `.serial.log` files `kill
  --no-clean` exists to preserve. When adding a mode-scoped flag, either
  implement it for every mode the parser accepts it on or reject it explicitly
  — never let it fall through to the destructive path.
- **Never report "not found" for something another command displays.** This
  class recurred across `prune --vm`, `prune --all`, `kill`, `status`, `wait`,
  and `exec`, each time sending the reader to `rm` in the cache directory for a
  VM `qmu list` was showing them. `status`/`kill` describe a non-running VM
  with exit 0; only an absent name uses `lifecycle.describe_non_running()`.
- **`prune --vm` is not age-gated for anything `kill` preserved.** A stopped
  VM with its record, and a serial-log-only remnant, prune at any age; only a
  metadata-free `.qemu.log`/`.qmp.sock` remnant is `held_back` by
  `--older-than`. Docs that say `--older-than 0` for kill-preserved logs are
  wrong, not the tool.
- **stderr is for the operator, JSON is for scripts.** The profile-sourced
  unknown-kernel-param note (`apparmor=0` from `exploit-dev`) lives only in
  `unknown_kernel_params_by_source.profile`; `compile --run`'s `Compiled and
  ran …` banner goes to stderr so stdout is the program's stdout (as `exec`).
  `SnapshotError` and every `doctor` row carry a machine-readable `hint`; the
  `doctor` skills row prints a one-line `summary` (JSON `detail` keeps the
  paths; `detail_paths` splits installed/missing/stale).
- **`tests/test_state_agreement_matrix.py` is the guard for that whole class.**
  Seven rounds of dogfooding produced the same defect shape — a fix improves one
  path's message and leaves its siblings contradicting it — always on one of
  four axes: preview vs real, branch vs branch, text vs JSON, subcommand vs
  subcommand. Per-fix rules do not catch it; the matrix does. Adding an
  observable state, or a command that reports on one, means adding a row. Its
  fixtures must include a *decoy running VM*: without one the invariant
  assertion never exercises the "VM 'X' not found. Running: <decoy>" listing
  the real CLI produces on a shared box. The empty-running-set branch has its
  own row: `choose_instance(vm_id)` names the VM there too and only a bare
  (no `--vm`) lookup answers "No running VMs" (#144). A name `list` shows
  (stopped/orphaned remnant) gets the one `describe_non_running` answer,
  `vm_id` included, from every command that needs a live VM — exec/wait up
  front, the rest via `_choose_running` (guest/qmp_cmds) when the
  running-only lookup misses — never "not found".

## Tests

The autouse `isolate_qmu_env` fixture (`tests/conftest.py`) redirects
`QMU_CACHE_DIR`/`QMU_CONFIG_DIR`/`TMPDIR` at per-test temp dirs so the suite
never touches the developer's real state. When adding a test that patches a CLI
collaborator, patch it on the command module that owns the handler under test
(see the DAG note above), not on `cli`.

`tests/test_recording_qemu.py` runs a real QEMU: record/replay cannot be checked
against a double. It compiles its own guest for x86_64, arm64 and arm32, takes
about 40 s, and skips an architecture whose `qemu-system-*` or gcc is missing.

Unit doubles cannot see two whole classes of defect: anything that depends on
live QMP state, and anything that depends on a real panicking guest. Both
produced findings that a green suite had missed — verify state/exit-code changes
against a real VM as well as the seams.
