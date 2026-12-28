# TsubasaSharp.Diagnostics

**A pure diagnostic core: definitions, bounded execution, evidence normalization, redaction and policy decisions — without performing I/O.**

`TsubasaSharp.Diagnostics` defines the diagnostic catalog and executes caller-supplied probes under explicit limits. It normalizes evidence, localizes reports in English and Simplified Chinese, produces redaction-first exports, keeps an optional in-memory report store, judges DNS evidence and evaluates a strict fail-closed leak-prevention policy. The library itself opens no sockets, reads no configuration and changes no system state.

> [!IMPORTANT]
> **Definitions are not implementations.** `DiagnosticRegistry.CreateDefault()` contains 25 definitions and no probes. Every check without a registered probe reports `Unavailable` / `Indeterminate` with `diagnostic.probe-unavailable`. A bounded host adapter can supply probes for 8 of the 25 checks; a clean report does not prove that all checks ran, that a leak is absent, or that a policy has been enforced.

## At a glance

| | |
| --- | --- |
| Built-in definitions | 25: 11 configuration and 14 network |
| Built-in probes | None |
| I/O | None; probes are injected by the host |
| Scheduling | Host calls `RunAsync`; no timers or background jobs |
| Locales | `en`, `zh-CN` (other locales normalize to `en`) |
| Report storage | None by default; optional in-memory `DiagnosticReportStore` |
| Export | Redacted preview always; JSON/text export requires recorded user confirmation |
| Host adapter | [TsubasaSharp.Diagnostics.Host](../TsubasaSharp.Diagnostics.Host/README.md) |

## Built-in catalog

Each `DiagnosticCheckDefinition` has an `Id`, a `Group`, and message keys for its title, claim and remediation. Built-in keys are `check.<id>.title`, `.claim` and `.remediation`. Custom definitions must supply translations through `DiagnosticMessageCatalog`; a missing key returns the key itself as a visible gap, not an exception.

| Group | Check ids |
| --- | --- |
| Configuration (11) | `config.tun-driver`, `config.system-routing`, `config.dns-fake-ip`, `config.encrypted-dns`, `config.rules-snapshot`, `config.ts1-auth`, `config.carrier-reachability`, `config.local-ports-acl`, `config.system-proxy`, `config.firewall-cleanup`, `config.data-integrity` |
| Network (14) | `net.interface-route`, `net.tun-split-route`, `net.dns-encrypted-response`, `net.dns-leak`, `net.ipv4-egress-geo`, `net.ipv6-bypass`, `net.webrtc-stun`, `net.tcp-tls`, `net.quic-udp`, `net.udp-blocked-t1`, `net.mtu-fragment`, `net.latency-loss-jitter`, `net.local-proxy`, `net.lan-sharing` |

`DiagnosticMessageCatalog.NormalizeLocale` maps `zh*` to `zh-CN` and everything else to `en`. The default catalog covers both languages for built-in keys and the engine's state, conclusion and limitation messages.

## Running checks

```csharp
using TsubasaSharp.Diagnostics;

var registry = DiagnosticRegistry.CreateDefault();
registry.RegisterProbe("net.tcp-tls", new MyTcpTlsProbe()); // host-provided IDiagnosticProbe
var engine = new DiagnosticEngine(registry);

DiagnosticReport report = await engine.RunAsync(new DiagnosticRunRequest
{
    CheckIds = ["net.tcp-tls", "config.ts1-auth"],
    Context = new DiagnosticRunContext(Target: "probe-a.example", Network: "sample network"),
    Options = new DiagnosticRunOptions
    {
        MaxConcurrency = 2,
        PerCheckTimeout = TimeSpan.FromSeconds(10),
        MaxEvidenceItems = 32,
        MaxEvidenceBytes = 64 * 1024,
    },
}, cancellationToken);
```

Add a custom definition with `registry.Register(definition, probe)`, or attach a probe to an existing definition with `registry.RegisterProbe(checkId, probe)`. `DiagnosticRegistry` is snapshotted at the start of a run, so later registrations do not affect an in-flight report.

## Execution model

`DiagnosticRunRequest` requires a non-empty finite `CheckIds` list. Unknown ids raise `ArgumentException` before any probe runs. Duplicates are removed in first-seen order; results appear in request order. Probes run concurrently behind a semaphore bounded by options:

| Option | Default | Accepted range |
| --- | --- | --- |
| `MaxConcurrency` | 4 | 1–64 |
| `PerCheckTimeout` | 20 s | greater than 0, at most 10 min |
| `MaxEvidenceItems` | 32 | 1–4,096 |
| `MaxEvidenceBytes` | 64 KiB | 1 B–16 MiB |

Each probe receives a `DiagnosticProbeContext` containing its definition, the run context, start time and evidence budgets. The engine owns the limits and clock. A probe timeout produces `Unavailable` / `Indeterminate` with `diagnostic.timed-out`. Caller cancellation ends the run with a `DiagnosticReport` whose `Status` is `Cancelled`, using `diagnostic.cancelled` or `diagnostic.cancelled-before-start` entries; it does not throw. .NET cannot forcibly stop a non-cooperative probe, so probe implementations must observe cancellation.

### State and conclusion

| Value | Meaning |
| --- | --- |
| `Measured` | The probe returned an observation within the run budget |
| `Cached` | An earlier observation, which must carry `ObservedAt` |
| `Unavailable` | No usable measurement exists |
| `Unsupported` | The probe or adapter does not support the check |
| `Supported` | Retained evidence supports the check's claim |
| `NotSupported` | Retained evidence contradicts the claim |
| `Indeterminate` | Evidence is missing, partial or inconsistent |

Normalization is deliberately conservative:

- A missing probe becomes `Unavailable` / `Indeterminate` with `diagnostic.probe-unavailable`.
- `Unavailable` and `Unsupported` can never carry a definite conclusion; a supplied `Supported` / `NotSupported` is replaced with `Indeterminate` plus `diagnostic.conclusion-discarded`.
- `Cached` requires `ObservedAt`; `Measured` or `Cached` without evidence becomes `Unavailable` / `Indeterminate`. Empty evidence keys are dropped.
- A probe exception becomes `diagnostic.probe-failed` with only the exception type; a null result becomes `diagnostic.null-result`.
- Evidence dropped by the item or byte budget produces `diagnostic.evidence-truncated` and an `Indeterminate` conclusion. If all evidence is lost the result becomes `Unavailable` with `diagnostic.no-evidence-retained`.
- An invalid remediation is dropped and replaced with the default remediation. Every result ends with `diagnostic.limitation.point-in-time`.

Remediations are inert previews. `RemediationProposal` carries localized preview keys, `RequiresConfirmation`, `IsPreviewOnly` and `CanRollback`, but nothing in this library applies, schedules or rolls back a change.

## DNS evidence judgement

`DnsEvidenceJudge.Judge` compares caller-supplied observations; it never sends a DNS query. A `DnsDiagnosticPlan` has 1–16 vectors with unique ids. Each observation identifies the vector, resolver and result (`Answers`, `NxDomain`, `Timeout` or `Error`) with optional timing and network metadata.

- `TrustedEncrypted` and `VerifiedLocalControl` are control roles. A control is usable only with an answer or `NXDOMAIN`; `LocalLoopback` and `SystemDefault` are only candidates and never serve as the reference.
- Answers are canonicalized before comparison. Per-vector findings are `NoTrustedControl`, `ControlConflict`, `Insufficient`, `Mismatch` or `Consistent`.
- Overall `Supported` requires at least two vectors that mismatch a usable control and no conflict between controls.
- `NotSupported` requires no mismatch, at least two vectors, full coverage and a `Consistent` finding for every planned vector. Every other combination is `Indeterminate`.

The judgement is evidence-based and point-in-time; it does not establish the absence of leaks, validate an encrypted channel or prove future behaviour. Its limitations use `dns.limitation.*` keys.

## Strict leak-prevention policy

`StrictLeakPreventionPolicy.Evaluate(LeakPreventionRequest)` returns a pure `LeakPreventionDecision`. It is a fail-closed policy evaluator, not an enforcement mechanism: `StrictLeakPreventionPolicy.IsKernelEnforcement` is `false`, `EnforcementSeam` is `"platform-egress-adapter"`, and that adapter must enforce an allow decision or fail closed before every egress.

- Unknown or unverified snapshots, unsupported rule facts and incomplete consent make the decision blocked and fail-closed.
- Categories such as DNS, IPv6, WebRTC and STUN are never allowed on a Direct path. A verified tunnel path is allowed only for known categories other than `ProtectedLocal`, with a verified snapshot. `ProtectedLocal` traffic requires the explicit `ProtectedLocalBypass` path.
- Only `General` traffic with an explicit `DirectKeepInternetConsent` — user-enabled, warning-acknowledged and continuously-active-warning all true — may go Direct. That decision sets `RequiresOngoingWarning`; the warning must stay for the connection's lifetime, and losing a condition blocks the decision.
- A blocked decision sets `IsFailClosed = true`. The library never edits route, DNS, firewall or proxy state.

## Report export and redaction

```csharp
DiagnosticExportEnvelope preview = DiagnosticReportExporter.CreatePreviewEnvelope(report, "en");
string json = DiagnosticReportExporter.ExportJson(report, new DiagnosticExportOptions
{
    Locale = "en",
    UserConfirmed = true,
});
```

- `CreatePreviewEnvelope` is always redacted and safe to show in the application. `ExportJson` and `ExportText` use the same redacted envelope and require `DiagnosticExportOptions.UserConfirmed == true`; otherwise they throw `DiagnosticExportNotConfirmedException`.
- The target, network, evidence values, metadata keys and values, limitation detail and remediation ids are removed or replaced. Evidence classified `Personal` or `Secret` becomes a localized placeholder (`[redacted]` / `[已脱敏]`).
- `DiagnosticRedactor.Scrub` also applies best-effort heuristics to public content: credential-shaped text, URLs, email addresses, IP addresses, MAC addresses, host names and profile paths. These heuristics are not a proof of anonymity.
- Export covers only the report data the host supplies. Probe authors must classify evidence honestly and must not place secrets in evidence, limitation detail or remediation ids in the first place.

## Optional in-memory retention

`DiagnosticReportStore` is an opt-in history for the current process. The engine never retains a report automatically.

- `Retain(report, retention)` requires a positive retention up to `MaxRetention` (24 h). The store keeps at most 32 reports and evicts the earliest-expiring entry; expired entries are removed on access and by `PurgeExpired()`.
- `TryGet`, `List`, `Remove`, `ClearAll` and `Count` manage contents. A `TimeProvider` may be injected. Nothing is written to disk and no timer is created.

## Extending and using probes

`IDiagnosticProbe` is the only extension seam. An implementation returns a `DiagnosticProbeResult` with a state, conclusion, optional `ObservedAt`, evidence, limitations and inert remediations. It must:

- treat `DiagnosticRunContext.Target` and other inputs as untrusted data and never use them to broaden a scan;
- use only finite, explicit targets and bounded resources when its host has supplied network or system access;
- honour the cancellation token and evidence budgets;
- never change policy, configuration or network state from inside a probe;
- report missing observations as `Unavailable` or `Indeterminate`, never as a positive conclusion.

Probe implementations with real I/O live in host adapters. [TsubasaSharp.Diagnostics.Host](../TsubasaSharp.Diagnostics.Host/README.md) provides the bounded reference adapters for `net.tcp-tls`, `net.local-proxy`, the built-in rule snapshot and five configuration-derived checks. The other 17 definitions remain available for a host to implement.

## Verification and current limits

```sh
dotnet test tests/TsubasaSharp.Diagnostics.Tests/TsubasaSharp.Diagnostics.Tests.csproj -c Release
```

Tests use synthetic reports, documentation addresses, fake probes and generated data only; they perform no network checks. Coverage includes the 11/14 catalog split and bilingual keys, registry extension, state and conclusion normalization, concurrency and timeouts, cancellation, evidence truncation, export confirmation and redaction, the in-memory store, DNS evidence findings and the branches of the fail-closed policy.

Not provided: automatic scheduling, built-in network probes, real configuration readers, OS enforcement, persistent report history, omnibus telemetry or metrics, translation management, signed reports or a certification that traffic is leak-free. `DiagnosticReportStore` is volatile; any persistence is the caller's responsibility.

## Related documentation

- [TsubasaSharp.Diagnostics.Host](../TsubasaSharp.Diagnostics.Host/README.md) — bounded real host probes for 8 of 25 checks.
- [TsubasaSharp.Dns](../TsubasaSharp.Dns/README.md) — DNS engine and evidence-producing diagnostics.
- [Security model](../../docs/en/security.md) — repository-wide trust boundaries.
- [Project status](../../docs/en/status.md) — what is implemented and what is not.
