# Boot command lines: `--append`, `--cmdline`, profiles, and the unknown-parameter lint

Companion to `skill://qmu`.

## Precedence

- `--cmdline` REPLACES the whole resolved command line; every built-in profile
  carries `root=/dev/sda`, and a replacement that omits it boots into an
  emergency shell with no obvious cause (qmu warns on stderr when a `--cmdline`
  without `root=` is paired with an attached rootfs). `--append` ADDs parameters
  onto whichever line won the resolution below.
- A `[boot] cmdline` in `qmu.toml` is a full override and normally beats the
  default profile (the profile then contributes nothing, so `--append` lands on
  the config line).
- An explicit CLI `--profile` beats that config cmdline — otherwise `--profile
  exploit-test` would be a silent no-op in any project whose config sets a
  cmdline — and names the file that supplied `[boot] cmdline` on stderr and
  in `warnings[]`. For example, with an alternate config:

```
[qmu] --profile exploit-test overrides the [boot] cmdline from --config /work/custom.toml for this launch.
[qmu]   dropped: nokaslr rw init=/init.sh
[qmu]   note: 'nokaslr' is gone — every kernel address changes; hardcoded offsets will be wrong
[qmu]   note: 'rw' is gone — it requested a read-write initial root mount; userspace can remount it
[qmu]   note: 'init=/init.sh' is gone — the guest runs its default init, not your harness script
[qmu]   re-add any you still need with --append.
```

  Restore needed parameters with `--append` in the same launch. `rw` and `ro`
  request an initial root mount mode, not the final state. Check the current
  options in the guest with `findmnt -no OPTIONS /`.
- CLI `--cmdline` wins over both. When a full override applies, `qmu status`
  text marks the profile `(NOT applied — cmdline was overridden)` and JSON
  carries the bare `profile` name with `profile_applied: false`.

## The unknown-parameter lint

`launch` and `run` check boot parameters once SSH is ready. `wait` also
checks the serial log. JSON reports the parameters the kernel did not claim
in `unknown_kernel_params`. An empty list means none were found; `null`
means the check did not run (for example, `launch --no-wait-ssh` or a boot
timeout). `status` does not check; use `wait --vm X --timeout 1` to check later.

This catches the silent class of bug where a cmdline parameter looks right and
does nothing — `panic_on_oops=1` is a sysctl, not a boot parameter, so a
profile built on it never panics and a kernel-corrupting exploit reads as a
clean run. The boot form is `oops=panic`.

Three deliberate exclusions keep the warning worth reading:

- **Init-consumed** params (`root=`, `init=`, `console=`) always appear in the
  kernel's list and are never actionable.
- **Pre-parse** params are honored *before* the kernel's parameter table
  exists, so the kernel reports them as unknown while acting on them. **This is
  arch-specific and qmu gates it on the VM's arch.** On x86, `nokaslr` is read
  by the decompressor with no `__setup` entry to claim it — there it works, and
  you should not remove it on the strength of that kernel line; the same goes
  for `no5lvl`, `acpi*`, `earlyprintk`, `forcepae`, `edd`, and `mem_encrypt`.
  On **arm32 the opposite is true**: `arch/arm/` has no KASLR at all, so
  `nokaslr` there really does nothing and qmu reports it. arm64 never lists it
  (a do-nothing `early_param` claims it). An instance with no recorded arch
  suppresses only `quiet`/`debug`, so an unknown arch never hides a real dud.
- **Profile-supplied** params appear only in JSON under
  `unknown_kernel_params_by_source.profile`. Only operator-supplied params
  produce a warning on stderr.

JSON keeps the same split: `unknown_kernel_params_by_source.operator` is the
key to gate a script on — `unknown_kernel_params` stays as the flat list for
back-compat, but it includes the perpetual profile noise.
`wait` uses the profile recorded at launch, even from another project or
after an alternate `--config` was removed. Older records without the profile
command line use the current configuration for this attribution.

**Dotted params are a blind spot.** The kernel routes `foo.bar=x` to the
module-param path, so a dotted param never appears in that unknown-parameter
line at all — `kasan.faul=panic` is silently ignored at boot and invisible
afterwards. `launch` and `run` spell-check dotted params against the names
qmu knows and warn on a near-miss; unrelated dotted params are left alone.

**`earlyprintk=serial` on ARM** is reported as unknown because arm64 does not
implement it; drop it from ARM cmdlines (the x86 profiles carry it because x86
does).
