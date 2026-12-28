# TsubasaSharp.V1.Diagnostics

Pure diagnostic orchestration, evidence judgement and reporting for the independent v1 line. The
library owns structured check definitions, bounded execution of injected probes, report models,
localized export with redaction, optional in-memory retention, DNS evidence judgement, and a
leak-prevention policy decision. It never probes the network, changes a system setting, installs
a route or firewall rule, or executes a remediation by itself.

It has no package or project references. All built-in text is bilingual (English and Simplified
Chinese) and is addressed by stable message keys.

## Boundaries and integration seams

- **Probes are injected.** `DiagnosticRegistry.CreateDefault()` contains the 25 built-in
  definitions and no probes. Running those definitions without registered probes produces
  `Unavailable` / `Indeterminate` results with a limitation; it does not fall back to a real
  probe. A host adds an `IDiagnosticProbe` with `RegisterProbe`, or a custom definition and probe
  with `Register`. Implementations that inspect sockets, DNS, certificates, interfaces or local
  configuration belong in a separate host adapter and must obey that host's scope, privacy and
  consent rules. This library has no socket, DNS, HTTP, process or file system I/O path.
- **The leak policy is a decision, not an executor.** `StrictLeakPreventionPolicy.Evaluate` is a
  pure function. `StrictLeakPreventionPolicy.IsKernelEnforcement` is `false` and
  `EnforcementSeam` names the required platform egress adapter. That adapter must enforce a
  `Blocked` decision (and any missing, unknown or failed decision) by denying the outbound path.
  A decision here does not itself block a socket, driver, browser API or IPv6 route. If the
  adapter cannot enforce, the caller must fail closed; it must not report enforcement success.
- **Remediations are inert proposals.** `RemediationProposal` carries preview, affected-connections,
  backup and rollback message keys plus `RequiresConfirmation`, `IsPreviewOnly` and `CanRollback`.
  Nothing in this library applies one. A host may present the preview and only then ask the user
  to confirm an explicitly listed local change; the host owns the backup, rollback and connection
  disruption handling. A proposal is not an instruction to change policy.
- **Reports do not persist by default.** `DiagnosticEngine` returns an in-memory object and never
  calls the store. Retention exists only through an explicit `DiagnosticReportStore.Retain`.
- **DNS judgement makes no queries.** `DnsEvidenceJudge.Judge` consumes a caller-supplied fixed
  plan and observations. It never resolves names and never generates random targets. The host
  chooses and bounds the vectors and must label only a genuinely verified local listener as a
  `VerifiedLocalControl`; the library cannot verify that claim.

## Built-in definitions

Configuration checks (`DiagnosticCatalog.Configuration`, 11):

- `config.tun-driver` — TUN driver, permissions and ownership
- `config.system-routing` — system routing and endpoint bypass
- `config.dns-fake-ip` — DNS and Fake-IP conflicts
- `config.encrypted-dns` — encrypted DNS certificate and bootstrap
- `config.rules-snapshot` — rules v5 and snapshot integrity
- `config.ts1-auth` — TS1 authentication, certificate and clock
- `config.carrier-reachability` — carrier reachability
- `config.local-ports-acl` — local 7890/7891 ports and ACL
- `config.system-proxy` — system proxy settings
- `config.firewall-cleanup` — firewall state and cleanup history
- `config.data-integrity` — data version, disk and update signatures

Network checks (`DiagnosticCatalog.Network`, 14):

- `net.interface-route` — physical interface and routes
- `net.tun-split-route` — TUN and split routing
- `net.dns-encrypted-response` — encrypted DNS and responses
- `net.dns-leak` — DNS pollution and leak evidence
- `net.ipv4-egress-geo` — IPv4 egress and geography
- `net.ipv6-bypass` — IPv6 and route bypass
- `net.webrtc-stun` — WebRTC and STUN
- `net.tcp-tls` — TCP, TLS certificate and clock
- `net.quic-udp` — QUIC and UDP
- `net.udp-blocked-t1` — fallback path when UDP is blocked
- `net.mtu-fragment` — MTU and fragmentation
- `net.latency-loss-jitter` — latency, loss and jitter
- `net.local-proxy` — local SOCKS and HTTP proxy
- `net.lan-sharing` — LAN sharing, source/authentication and NAT return path

Each definition has `Id`, `Group`, `TitleKey`, `ClaimKey` and `RemediationKey`. Its built-in keys
are `check.<id>.title`, `check.<id>.claim` and `check.<id>.remediation`. A custom definition may
use other keys; add matching English and Chinese entries to a `DiagnosticMessageCatalog` before
export. `DiagnosticMessageCatalog.Get` returns the key itself when a translation is missing.
`NormalizeLocale` maps any `zh*` locale to `zh-CN` and everything else to `en`.

## Running a diagnosis

```csharp
using TsubasaSharp.V1.Diagnostics;

var registry = DiagnosticRegistry.CreateDefault();
// registry.RegisterProbe("net.tcp-tls", new HostTlsProbe());
var engine = new DiagnosticEngine(registry);

var report = await engine.RunAsync(new DiagnosticRunRequest
{
    CheckIds = ["config.rules-snapshot", "net.tcp-tls"],
    Context = new DiagnosticRunContext(
        Target: "probe-a.example",
        Network: "sample network"),
    Options = new DiagnosticRunOptions
    {
        MaxConcurrency = 2,
        PerCheckTimeout = TimeSpan.FromSeconds(10),
        MaxEvidenceItems = 32,
        MaxEvidenceBytes = 64 * 1024,
    },
}, cancellationToken);
```

A run is explicit and user-triggered: there are no timers, background jobs or schedulers. The
request names a non-empty finite list of check ids and one explicit target/network context. Unknown
ids throw `ArgumentException` before work starts; repeated ids are de-duplicated in first-seen
order. No wildcard or unbounded target set exists. The engine snapshots the registry when the run
starts.

Defaults and hard caps (`DiagnosticRunOptions`):

| Setting | Default | Accepted range |
| --- | --- | --- |
| `MaxConcurrency` | 4 | 1–64 |
| `PerCheckTimeout` | 20 s | greater than 0, up to 10 min |
| `MaxEvidenceItems` | 32 | 1–4096, per result |
| `MaxEvidenceBytes` | 64 KiB | 1 byte–16 MiB, per result |

Results are returned in request order. The semaphore bounds concurrently running probes. A
probe receives a `DiagnosticProbeContext` with the definition, target/network context, its own
start time and the evidence budgets. Each probe gets its own timeout. On caller cancellation
`RunAsync` returns a report with `Status == Cancelled` rather than throwing: started probes get
`diagnostic.cancelled` and never-started items get `diagnostic.cancelled-before-start`. A timed
out probe gets an `Unavailable` result with `diagnostic.timed-out`; the rest of the run completes.
The linked token is signalled, but .NET cannot forcibly stop a non-cooperative probe: an adapter
must honour cancellation, and work that continues after a timeout is the adapter's responsibility.

### State and conclusion are deliberately separate

`MeasurementState`: `Measured` (a fresh observation), `Cached` (a previously observed value,
which requires `ObservedAt`), `Unavailable` (could not probe), `Unsupported` (the probe or host
does not support this check). `EvidenceConclusion`: `Supported`, `NotSupported`, `Indeterminate`,
always relative to the definition's claim.

The engine normalizes every probe result before it reaches the report:

- `Unavailable` and `Unsupported` can never carry a supported/not-supported conclusion; a supplied
  conclusion is replaced by `Indeterminate` and `diagnostic.conclusion-discarded` is recorded.
- A `Cached` result needs `ObservedAt`; otherwise its conclusion becomes `Indeterminate`.
- Evidence with an empty key is discarded. Empty evidence on a `Measured`/`Cached` result changes
  the state to `Unavailable`, the conclusion to `Indeterminate`, and adds a limitation. A
  timeout, exception, missing probe, truncation or sampling gap is never reported as safe.
- A probe exception becomes `Unavailable` / `Indeterminate` with `diagnostic.probe-failed`; only
  the exception type name is recorded, not its message. A null result from a probe behaves the
  same way with `null-result`.
- Evidence is bounded by count and by UTF-8 bytes across key, value and metadata. If anything is
  omitted, `diagnostic.evidence-truncated` is added and the conclusion is downgraded to
  `Indeterminate`. If all evidence is lost, the state becomes `Unavailable` and
  `diagnostic.no-evidence-retained` is added.
- Invalid remediation proposals (missing id, title or preview key) are dropped and
  `diagnostic.invalid-remediation` is recorded. If none remain, the engine emits a default
  proposal with id `default:<checkId>`, title key `remediation.default.title` and the definition's
  remediation key as preview. Defaults for affected connections, backup and rollback are also
  provided.
- Every result records `StartedAt`, `CompletedAt`, the same `Context`, a title/claim key, its state
  and conclusion, evidence, limitations and at least one remediation preview. All results carry
  `diagnostic.limitation.point-in-time`: a diagnostic is evidence at one time, not a guarantee.

Built-in state, conclusion and limitation messages exist in both languages, including
`state.measured`, `state.cached`, `state.unavailable`, `state.unsupported`,
`conclusion.supported`, `conclusion.not-supported`, `conclusion.indeterminate`, and the
`diagnostic.limitation.*` keys used above. Message keys are plain lookup identifiers; a caller
can add more through `DiagnosticMessageCatalog.Add`.

## DNS pollution and leak evidence

`DnsEvidenceJudge.Judge` is a conservative, reproducible combiner. A plan is a fixed, bounded set
of 1–16 `DnsDiagnosticVector` entries (id, question, record type) with unique ids. The host obtains
observations for those exact vectors; an observation names the vector, resolver role, resolver
reference, outcome, answers and any raw metadata (time, elapsed, network, resolver pool). Raw
observations are returned on the diagnosis. No random targets, broad scan or public query is part
of this library.

`DnsResolverRole.TrustedEncrypted` and `VerifiedLocalControl` act as controls. A local control must
be verified by the host first; `LocalLoopback` and `SystemDefault` alone are candidates, not
controls. Controls are only usable when their outcome is an answer set or NXDOMAIN. Answers are
canonicalized for comparison (trim, collapsed whitespace, trailing dot, case, order, duplicates).

Per vector: no usable control gives `NoTrustedControl`; conflicting usable controls give
`ControlConflict`; a usable control with no usable candidate gives `Insufficient`; any usable
candidate differing from the control gives `Mismatch`; all usable candidates agreeing gives
`Consistent`. Missing observations, timeouts, errors, empty answers and unusable controls are
limitations, not clean results.

Overall conclusion:

- `Supported` — at least two vectors show a mismatch against a usable control and there is no
  control conflict.
- `NotSupported` — there is no mismatch and at least two vectors, every planned vector is
  `Consistent`, and every vector is covered.
- `Indeterminate` — everything else, including a single anomalous answer, missing coverage, a
  timeout/error, no trusted control, conflicting controls, or any control conflict even when
  two mismatches were seen.

A supplier NXDOMAIN or one suspicious reply is never enough to declare pollution. The diagnosis
always records which limitations applied, for example `dns.limitation.fixed-vectors-only`,
`dns.limitation.single-anomaly`, `dns.limitation.insufficient-coverage`, `dns.limitation.control-conflict`,
`dns.limitation.no-trusted-control` and `dns.limitation.incomplete-observations`. (See the message
catalog for the exact defined keys; `DnsDiagnosis.Limitations` is authoritative.)

## Leak-prevention policy decision

`StrictLeakPreventionPolicy.Evaluate` classifies one proposed egress action. It is fail-closed: an
unknown category/path, an unverified policy snapshot, unsupported rule facts or an incomplete
consent decision blocks. Categories `Dns`, `Ipv6`, `WebRtc` and `Stun` are never allowed on
`Direct`, even with direct-keep-internet consent. A verified tunnel path is allowed for the
non-`ProtectedLocal` known categories only when the policy snapshot is verified and no unsupported rule facts remain;
invalid/unrecognised cases block. `ProtectedLocal` is allowed only via
`ProtectedLocalBypass`, which is a local safety exception and not an external leak path; using that
path for anything else blocks.

The sole direct-internet exception is `General` traffic with an explicit
`DirectKeepInternetConsent` whose user-enabled, warning-acknowledged and continuously-active-
warning flags are all true. The decision then has `RequiresOngoingWarning == true` and a log key;
losing any condition blocks. Missing consent blocks, and partial consent produces the distinct
incomplete-consent block reason. A blocked decision has `IsFailClosed == true`. The decision
points at message keys for both languages. The adapter, not this function, must enforce it and
must keep the warning visible for the lifetime of the exception.

## Report export and redaction

`DiagnosticReportExporter.CreatePreviewEnvelope(report, locale, messages)` returns a fully redacted
export DTO. `ExportJson` and `ExportText` additionally require
`DiagnosticExportOptions.UserConfirmed == true`; without that they throw
`DiagnosticExportNotConfirmedException`. This makes export/share an explicit user action. The
same envelope is used for both formats, so JSON and text tell the same story with localized
labels (`zh*` → `zh-CN`, otherwise English) as well as stable message keys. Export never mutates
the report.

Redaction is applied before output: the target and network context, evidence values, metadata keys
and values, limitation details and remediation ids. A `Personal` or `Secret` evidence value always
becomes the localized placeholder (for example `[redacted]` / `[已脱敏]`); public values are still
passed through the heuristic scrubber. `DiagnosticRedactor.Scrub` replaces credential-shaped
content, URLs, e-mail addresses, IP addresses, MAC addresses, host names and user-profile paths.
It is a best-effort safety net, not a proof: probes must label classifications honestly, avoid
putting personal data into message keys or structural identifiers (those stay stable so callers
can look them up), and the user decides whether to save or share the confirmed result. A redacted
preview is not permission to expose other local data.

## Optional short-lived store

`DiagnosticReportStore` is an in-memory, opt-in retention area. `Retain(report, retention)` accepts
a positive duration no longer than `MaxRetention` (24 hours); expired entries are removed on
access, and `PurgeExpired()` reports the number removed. The store holds at most 32 entries
(the earliest-expiring entry is evicted when full). `TryGet`, `List`, `Remove`, `ClearAll` and
`Count` complete the local cleanup surface. The engine does not call it, and nothing is written to
disk. `TimeProvider` is injectable for deterministic tests and host-controlled lifetimes.

## Tests

The test project uses only synthetic data, documentation/example names, loopback values and fake
injected probes. It covers the 11/14 catalog and dual-language keys, registry extension, all
normalization and failure paths, concurrency/timeout/cancellation, export redaction and
confirmation, store expiry and clearing, every leak-policy decision branch, and DNS evidence
combinations. No test contacts a real network, node, domain or credential.
