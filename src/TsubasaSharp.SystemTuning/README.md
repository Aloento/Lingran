# TsubasaSharp.SystemTuning

**Explicit-administrator Linux TCP autotuning with a typed plan, ownership journal and exact restore.**

This small class library implements the product operation behind `tsubasa network-tuning`. It is Linux-only, never runs at startup, never modifies a host as a side effect of inspection, and is never invoked by `check-config` or `run`.

## Scope

- The only managed sysctl keys are `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem`, read from `/proc/sys/net/ipv4/tcp_wmem` and `/proc/sys/net/ipv4/tcp_rmem` by default.
- The target keeps the current minimum and default and raises only the maximum to 32 MiB (`33554432` bytes). If the current maximum is already larger, it is kept. No value is ever lowered by planning or apply.
- `net.core.*` is never read or written. The measured TCP autotuning result on Linux does not require `net.core.rmem_max`/`wmem_max`, and those limits are not network-namespace scoped. Separately, high-throughput deployments of the thin QUIC DATAGRAM exit on Linux need the operator to set `net.core.rmem_max >= 32 MiB`; MsQuic sets `SO_RCVBUF` itself and the product documents this requirement only, never mutating `net.core.*`.
- The effect is **host-global for the current Linux network namespace**: every TCP socket in that namespace can use the new autotuning maxima, not only TsubasaSharp. Raise requires an explicit administrator decision.
- Only the running process's network namespace view is changed. This library does not create, enter or select a namespace; operators who want an isolated network namespace must start the command there themselves.

## Safety contract

`TcpAutotuneManager.Apply` and `Restore` require all of: explicit `consent: true`, a Linux environment, effective-root (`IsAdministrator`), valid absolute paths, current vectors that parse strictly, a readable journal with a matching integrity checksum, and owned drop-in content that matches byte-for-byte. Non-Linux, non-root, missing consent, read-only filesystems, malformed current values, corrupt journals, foreign edits and conflicts all fail closed without overwriting foreign state.

The manager uses typed results, not exceptions, for expected outcomes. `TcpAutotuneCodes` values are stable machine-readable codes. Expected failures use sanitized messages and never include secrets, raw file contents, arbitrary path strings or exception text.

### Apply

1. Read and validate both current vectors.
2. Plan the target (`TcpAutotunePolicy.Plan`); only the maximum can change.
3. Create the state directory; atomically write a SHA-256-sealed `journal.json` with the exact baseline, target, owner id, persistence mode and drop-in path before any host mutation. Read it back and decode-check it.
4. With `persist: true`, atomically write the owned drop-in, read it back and compare bytes exactly. An existing drop-in at the managed path without a valid ownership journal is a `dropin_conflict`; the manager never adopts, overwrites or deletes it.
5. Write the procfs values in place (procfs cannot be atomically renamed), parse the read-back for each, and compare with the target.
6. Finalize the journal phase to `Applied`.

The journal is written via a same-directory temporary file, flushed, renamed over the target and read back. `WriteInPlace` exists specifically for procfs. The production backend uses direct file APIs; there is no shell, process runner, command interpolation, external `sysctl` binary or arbitrary sysctl table.

Any failure or cancellation after the journal exists triggers a verified rollback: restore the recorded previous `tcp_wmem`/`tcp_rmem` with read-back checks, remove only the exact owned drop-in and the journal, and verify their absence. A rolled-back apply returns `Succeeded=false`, `RolledBack=true` and the root-cause code. If rollback cannot be verified, the journal is retained and the result is `rollback_failed`; use `restore`.

### Journal and phases

The journal lives at `/var/lib/tsubasa-sharp/tcp-autotune/journal.json` and records:

- phase: `applying`, `applied` or `restoring`
- random 128-bit owner id (32 lowercase hex), used in the drop-in ownership marker
- exact previous and desired vectors for both keys
- whether persistence was requested
- the managed drop-in path and UTC creation time
- a SHA-256 integrity seal over the canonical fields; unknown JSON fields are rejected

It has no credentials. A journal in `applying`/`restoring` makes `Inspect` return `apply_interrupted`/`restore_interrupted`; `restore` can resume from either phase. `restore` writes the `restoring` phase first, deletes and verifies absence of the owned drop-in, writes the previous values with read-back verification, then removes and verifies absence of the journal. It never rolls a restore back to the desired values: on any failure or cancellation the journal stays for a retry.

A persistent drop-in is exactly the managed file `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf`, with a clear owner id and only these two keys:

```text
# TsubasaSharp tcp-autotune drop-in (managed; do not edit)
# owner-id: <32 lowercase hex>
# Revert with: tsubasa network-tuning restore --consent
net.ipv4.tcp_wmem = <minimum default maximum>
net.ipv4.tcp_rmem = <minimum default maximum>
```

Only an exact owned drop-in (owner id and both vectors) is ever deleted. A missing or modified drop-in after an applied persistent transaction, or a drop-in unexpected for the journal's persistence flag, is refused as a tamper/conflict. A current sysctl value that is neither the recorded previous nor recorded target is a `journal_conflict`; the manager does not overwrite it. Manually removing the journal while leaving an owned drop-in makes the path foreign to a fresh manager: restore refuses and apply refuses.

### Status and idempotence

`Inspect()` is strictly read-only: it reads current vectors, the journal and the drop-in and returns `TcpAutotuneInspection`. It never creates the state directory, writes a journal or changes a sysctl.

- `ready`: a raise is planned and no transaction exists.
- `already_at_target`: both maxima are already at least 32 MiB and no raise is required.
- `applied`: an owned journal and host values match the desired target.
- `applied_inactive`: an owned journal exists but the current values equal the recorded baseline (for example after reboot of a runtime-only apply). Re-running apply with the **same persistence flag** reactivates the desired values; restore returns the baseline. A persistence-flag mismatch is `journal_conflict`.
- `apply_interrupted`, `restore_interrupted`: recovery is required via `restore`.
- `journal_corrupt`, `journal_conflict`, `dropin_tampered`, `dropin_conflict`: error outcomes that require operator action; do not mutate.

`Apply(consent: true, persist: false)` is idempotent while the owned journal is active: a second call returns `Succeeded=true, Changed=false, Code=already_applied` without a write. An apply when both values are already at target and no journal exists is `already_at_target` with no mutation. Repeating `restore` when no journal exists is a successful `nothing_to_restore` no-op, unless a foreign drop-in is present, which is a conflict.

## Persistence and reboot boundary

Persistence is opt-in with `persist: true` / `--persist`, which installs the owned drop-in under `/etc/sysctl.d`. A distribution's boot-time sysctl loader may then reapply it after reboot; this library does not install services, modify boot configuration or claim that every distribution does so.

A runtime-only apply is not reapplied after reboot. The journal remains and `Inspect` reports `applied_inactive`; either run `apply` again or `restore` to finish with the saved baseline. There is no automatic restore at reboot, shutdown, logout or process exit, for either mode. `restore` is an explicit administrator command. The system's sysctl loader may log a missing file after restore if its unit scans the directory; commands rely on the OS loader as-is.

## Public API

```csharp
using TsubasaSharp.SystemTuning;

TcpAutotuneManager manager = TcpAutotuneManager.CreateLinux();
TcpAutotuneInspection preview = manager.Inspect();             // read-only
TcpAutotuneOperationResult applied = manager.Apply(consent: true, persist: false);
TcpAutotuneOperationResult restored = manager.Restore(consent: true);

TcpAutotuneTarget target = TcpAutotunePolicy.Plan(currentWmem, currentRmem);
TcpAutotuneVector raised = TcpAutotunePolicy.RaiseMaximum(currentWmem);
```

Key types in `TsubasaSharp.SystemTuning`:

- `TcpAutotuneVector(minimum, middle, maximum)`, `TryParse`, `ToCanonicalString`, `TcpAutotunePolicy`, `TcpAutotuneTarget`
- `TcpAutotuneManager`: `CreateLinux()`, `Inspect()`, `Apply(bool consent, bool persist = false, CancellationToken cancellationToken = default)`, `Restore(bool consent, CancellationToken cancellationToken = default)`
- `TcpAutotuneEnvironment`: injectable `IsLinux`, `IsAdministrator`, `ITcpAutotuneFileSystem`, `TcpAutotunePaths`, `TimeProvider`
- `ITcpAutotuneFileSystem`: `Read`, `WriteAtomic`, `WriteInPlace`, `Delete`, `CreateDirectory`, all status-returning
- `TcpAutotuneInspection`, `TcpAutotuneOperationResult`, `TcpAutotuneCodes`, `TcpAutotuneJournal`, `TcpAutotunePhase`, `TcpAutotuneIoStatus`, `TcpAutotuneFileRead`
- `TcpAutotunePlatform.CreateCurrent()`: Linux/effective-root probe and the direct-file production backend

Production gates: `Environment.IsPrivilegedProcess` must be true; the process must have permission for `/proc/sys/net/ipv4`, `/var/lib/tsubasa-sharp/tcp-autotune` and the optional `/etc/sysctl.d` drop-in. Kernel capabilities, LSM policy and file-system permissions are still enforced by the OS and are reported as bounded failures. There is no privilege escalation, sudo invocation or helper process.

### Testing seam

`TcpAutotuneEnvironment` is the full seam: unit tests use an in-memory `ITcpAutotuneFileSystem`, a fixed `TimeProvider` and `IsLinux`/`IsAdministrator` flags. Tests never access a host procfs, sysctl configuration or state directory. The library's tests cover planning, consent/platform/admin gates, runtime and persistent apply, read-back mismatch, partial write failures, rollback failure, cancellation in both directions, journal corruption, tampering, foreign values and conflict refusal.

## Limits

- No cross-process lock is provided. Only one administrator should issue tuning commands at a time; concurrent writers can race and are only partially detectable through conflict checks. This is deliberately a small, explicit operation, not a daemon.
- Reading `/proc/sys/net/ipv4` reflects the caller's network namespace. The manager does not switch namespaces.
- Journal writes are atomic via same-directory rename and read-back on the production backend. A power loss between a procfs write and its journal update is recoverable via the journal's allowed-baseline/target states, but power-loss durability of procfs contents or the boot loader's timing is an OS property, not something this library can guarantee.
- `status` may be run without root where procfs and state are readable. Apply/restore require effective root. Non-Linux hosts are rejected.
- This module manages only the two TCP autotune vectors. It does not change TCP congestion control, net.core limits, routes, firewall, DNS, interface settings, or unrelated sysctl keys.
- No real-host sysctl test is part of the automated suite; the production file adapter is exercised only through its direct-file code path if an administrator chooses it. No measured network benefit or production performance claim is made here.

## See also

- [CLI README](../../src/TsubasaSharp.Cli/README.md) — user-facing `network-tuning` commands.
