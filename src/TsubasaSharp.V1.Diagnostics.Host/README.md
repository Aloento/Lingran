# TsubasaSharp.V1.Diagnostics.Host

This project adapts a small, explicitly configured set of host probes to the probe contracts in
`TsubasaSharp.V1.Diagnostics`. The core library remains pure: it still owns the 25 check definitions,
engine, evidence normalisation, report model and leak policy decision, but performs no I/O. Nothing
in this adapter runs automatically; the caller constructs it, registers its probes and invokes
`DiagnosticEngine.RunAsync` with a finite `CheckIds` list.

The host adapter is intentionally not a complete implementation of P-03 and does not perform kernel
or system changes. It never installs a route, firewall rule, certificate, service or background job.

## Explicit wiring

```csharp
using System.Net;
using TsubasaSharp.V1.Diagnostics;
using TsubasaSharp.V1.Diagnostics.Host;

var registration = HostProbeRegistration.Create(
    new TcpTlsProbeOptions { Host = "example.com", Port = 443 },
    new LocalProxyProbeOptions { Address = IPAddress.Loopback, Port = 1080 });

var registry = registration.CreateRegistry();   // default 25 definitions plus these probes
var engine = new DiagnosticEngine(registry);
```

`HostProbeRegistration.Create()` with no arguments registers only `config.rules-snapshot`; network
probes exist only when their options are supplied. `Register(registry)` adds only the probes this
registration owns to a registry you already have. `CreateRegistry()` returns a fresh
`DiagnosticRegistry.CreateDefault()` with those probes added. A check with no registered probe
stays `Unavailable` / `Indeterminate` with the core `diagnostic.probe-unavailable` limitation.

Calling a probe is an explicit action with real network side effects. There is no discovery, scheduled
run, default target, port scan or retry loop outside the per-probe address and timeout budgets below.
Each registration holds at most one TCP/TLS target and one local-proxy endpoint.

## Covered checks

Only these three check ids have host probes:

| Check id | Registered when | What is actually observed |
| --- | --- | --- |
| `config.rules-snapshot` | Always | The embedded built-in RuleSets catalog loads and its public metadata is consistent. |
| `net.tcp-tls` | A `TcpTlsProbeOptions` is supplied | One explicit hostname:port resolves, pins an eligible address, connects and completes a real TLS handshake. |
| `net.local-proxy` | A `LocalProxyProbeOptions` is supplied | One explicit loopback listener accepts a connection and answers a bounded SOCKS5 greeting or HTTP `OPTIONS` request. |

The other 22 definitions in `DiagnosticCatalog.All` have no probe here. In particular, this project
does not cover TUN or route state, DNS or encrypted-DNS evidence, WebRTC, QUIC or UDP, MTU, latency,
LAN sharing, interface checks, system proxy or firewall state, credentials, clock inspection,
data-integrity or update signatures. It does not verify forwarding, outbound paths or leak prevention,
and it does not execute `StrictLeakPreventionPolicy`. A green result here is not a P-03 or 25-check
completion claim.

### `config.rules-snapshot`

`RuleSetSnapshotDiagnosticProbe` opens the fixed embedded built-in catalog through
`BuiltinRuleSets.OpenDefault()`. The RuleSets.Builtin loader performs its all-or-nothing manifest
and resource checks, including pinned lengths, SHA-256 values and aggregates, then compiles all 16
sets. The probe verifies the expected release id (`v20261227`), set count (16), metadata shape and
uniqueness, and that each public `TryGet` lookup yields a compiled set whose rule count matches its
metadata and whose totals are internally consistent. It also uses the public encoding profiles.

- All checks pass: `Measured` / `Supported` with public metadata only (`validated` state, release,
  rule format, set counts, rule/condition/entry counts and encoding profiles). No path or
  temporary location is included.
- A load rejection or inconsistency: `Unsupported` / `Indeterminate`, with `validation=failed`,
  a stable error code and the release id. For a `BuiltinRuleSetLoadException` only its public
  `Code` is recorded; messages, fields and inner exception text are not copied because they may
  contain local paths.
- The probe validates only the shipped built-in catalog. It does not read an active, edited,
  downloaded or user-supplied snapshot, cannot establish signature trust and makes no legal-review
  claim. It does not check online updates. The limitation is
  `config.rules-snapshot.builtin-only`.

### `net.tcp-tls`

`TcpTlsDiagnosticProbe` is configured with one ASCII DNS hostname and port; URL syntax, wildcard
hosts, IP literals and port zero are rejected when the object is constructed. The single system
resolver call is bounded by `ResolveTimeout`. Up to `MaxAddresses` distinct answers (default 4,
hard maximum 16) are considered. Every considered address must pass the default public-unicast
policy before a socket is opened: loopback, private, link-local, multicast, unspecified, CGNAT,
documentation, benchmarking, IETF-special, reserved, mapped or scoped IPv6 and other non-global
addresses are rejected. A rejection returns `Unavailable` / `Indeterminate` with
`outcome=address-rejected`, the count and safe policy category names only. It does not silently
fall back to a private address. If DNS returns a mixed set, any rejected considered address rejects
the probe.

Allowed addresses are tried sequentially, at most `MaxAddresses` times and within all stage and
total budgets. The connector creates one socket pinned to the chosen numeric endpoint and verifies
its remote endpoint; it does not resolve again for the connection, which avoids DNS rebinding
between policy and use. There is no proxy, environment-variable or HTTP fallback and no HTTP
request, ALPN or application data is sent. The only network payload after TCP is the TLS handshake
to the requested host:port.

The handshake uses `SslStream` with the target hostname for SNI and hostname validation, and the
system certificate trust chain and platform validity check. Production code never disables
certificate validation. `SslProtocols.None` leaves protocol selection to the platform with its
normal preference (TLS 1.3 where available), and only the actually negotiated `SslProtocol` is
reported. Certificate revocation is not checked (`X509RevocationMode.NoCheck`), and there is no
OCSP, CRL, certificate-transparency or certificate-stapling probe. That limitation is also stated
in every result (`net.tcp-tls.handshake-only`).

| Observation | State / conclusion | Stable evidence |
| --- | --- | --- |
| Valid certificate and negotiated TLS 1.3 | `Measured` / `Supported` | `outcome=handshake-succeeded`, `protocol=tls13`, `certificate=valid` |
| Valid certificate, TLS 1.2 or another non-1.3 protocol | `Measured` / `NotSupported` | `outcome=tls13-not-negotiated`, actual `protocol`, `certificate=valid` |
| Platform validation rejects the certificate (name, trust chain, validity or unavailable certificate) | `Measured` / `NotSupported` | `outcome=certificate-validation-failed`, `certificate=invalid`, `certificate-errors` category names |
| DNS, connect or handshake failure/timeout, or address-policy rejection | `Unavailable` / `Indeterminate` | `outcome`, `stage`, error type or policy categories; never labelled a bad certificate |

Times out at the declared stage (`resolve`, `connect`, `handshake` or `total`) with `error-type`
when available. A valid non-1.3 handshake takes precedence over a certificate failure from another
address; a TLS 1.3 success stops the address loop. The probe tries the considered addresses in
order until one succeeds with TLS 1.3. If none does, it selects the first valid non-1.3 session,
then the first certificate rejection, otherwise the last attempt result. `attempts` and
`addresses-considered` show what actually happened. Socket error names, when present, are enum
names rather than arbitrary exception text.

Limits: `ResolveTimeout`, `ConnectTimeout` and `HandshakeTimeout` default to 5 s, 5 s and 8 s and
are bounded to 1 ms through 60 s. `TotalTimeout` defaults to 15 s and is bounded to 120 s. These
limits include cancellation through the supplied `CancellationToken`; a directly called probe
propagates caller cancellation, while the core engine owns its per-check timeout and report
conversion.

### `net.local-proxy`

`LocalProxyDiagnosticProbe` accepts only an explicitly supplied numeric loopback IPv4 or IPv6
address and port (`IPAddress.Loopback` is a valid example; hostnames and non-loopback addresses are
rejected). It opens exactly one TCP connection to that endpoint and applies `ConnectTimeout`,
`ResponseTimeout` and `TotalTimeout`. It never enumerates ports, discovers a proxy, connects to a
requested destination, sends credentials or changes any system setting.

- `LocalProxyProtocol.Socks5` (the default) writes the three-byte no-auth greeting
  `05 01 00` and reads the two-byte server method selection. A nothing-authentication selection
  gives `outcome=greeting-accepted` and `socks5-method=no-auth`. Other selections give
  `no-acceptable-method` with only the method category; a non-SOCKS reply gives
  `unexpected-protocol`. It does not send a SOCKS request to any target.
- `LocalProxyProtocol.Http` sends exactly the asterisk-form request line `OPTIONS * HTTP/1.1` with
  `Host: localhost` and `Connection: close`, then reads only the first response line up to
  `MaxResponseBytes`. A valid status line gives `outcome=http-response` and `http-status`.
  Header values (including any proxy-authentication challenge), bodies and other response bytes
  are not recorded.

Any response is only proof that this listener accepted a connection and returned a matching
protocol attempt at one point in time. It is always `Measured` / `Indeterminate` with the
`net.local-proxy.listener-only` limitation: a compatible listener is not proof of forwarding,
authentication configuration, outbound routing or leak prevention. Connect or response failures
and timeouts are `Unavailable` / `Indeterminate` with `outcome` and `stage` evidence. Evidence
contains only status and classification names, counts, and .NET exception/socket enum names; raw
or unknown bytes and header values are never copied into a result.

Defaults are 3 s connect, 3 s response and 5 s total, with stage maxima of 30 s and total maximum
of 60 s. `MaxResponseBytes` defaults to 1024 and is bounded to 8192. Caller cancellation is
honoured; the core engine still owns the per-check timeout and report state.

## Evidence, conclusion and budget rules

This adapter returns raw `DiagnosticProbeResult` objects using the core types and does not replace
the core judgement. `DiagnosticEngine` applies the options' evidence count and UTF-8 byte budgets,
adds `diagnostic.evidence-truncated` and downgrades the conclusion to `Indeterminate` when evidence
is omitted, and discards a conclusion for `Unavailable` or `Unsupported` results. A probe exception
becomes `diagnostic.probe-failed` with only its type name. Do not read a probe result directly as
a report; run it through the engine as shown above. The host probe's own outcome limitations and
point-in-time engine limitation remain in the report. Neither the host adapter nor the engine
executes remediation or changes kernel, firewall, routing or proxy settings.

## Test notes

Tests live in `tests/TsubasaSharp.V1.Diagnostics.Host.Tests` and run with:

```text
dotnet test tests/TsubasaSharp.V1.Diagnostics.Host.Tests/TsubasaSharp.V1.Diagnostics.Host.Tests.csproj -c Release
```

The TLS tests use real local `SslStream` listeners and self-signed test certificates with an
isolated test trust root. Only those tests inject a resolver, connector or chain policy; the
production constructor uses the system resolver, socket path, system trust and hostname validation.
The TLS 1.3 success test is enabled on Linux, where the positive handshake is exercised in Ubuntu CI.
It is skipped on Windows test hosts because this project has not validated a successful positive
TLS 1.3 handshake there; the other loopback tests still exercise TLS 1.2 and negative cases. Run the
suite on a TLS 1.3-capable platform (for example the Ubuntu CI environment) to
exercise that path. No test uses real credentials, a real public target or a released snapshot
path.
