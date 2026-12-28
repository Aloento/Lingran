# TsubasaSharp.Diagnostics.Host

**Explicit host probes for the diagnostics core: one built-in rule snapshot, bounded network handshakes and config-derived checks.**

`TsubasaSharp.Diagnostics.Host` is the optional I/O adapter for [`TsubasaSharp.Diagnostics`](../TsubasaSharp.Diagnostics/README.md). It registers probes for **8 of the 25 catalog checks** behind one explicit object, `HostProbeRegistration`. Nothing is scheduled or applied, and no operating-system setting, resolver or proxy is changed.

> [!IMPORTANT]
> **Partial coverage by design.** `HostProbeRegistration.Create()` registers only `config.rules-snapshot`. The other 17 catalog definitions remain without probes and report `Unavailable` / `Indeterminate` with `diagnostic.probe-unavailable`. A successful probe is a bounded observation — a TCP/TLS handshake, a local proxy greeting or a comparison against caller-supplied facts — not proof of connectivity, absence of leaks or enforcement.

## At a glance

| | |
| --- | --- |
| Probes | 8 of the 25 built-in check definitions |
| Default registration | `config.rules-snapshot` only |
| Network probes | Opt-in `net.tcp-tls` and `net.local-proxy` |
| Config-derived probes | Opt-in `config.dns-fake-ip`, `config.encrypted-dns`, `config.ts1-auth`, `config.local-ports-acl`, `config.system-proxy` |
| Scheduling | None; the caller invokes `DiagnosticEngine.RunAsync` |
| Side effects | No OS changes; network probes open only their one configured target |
| Evidence | Normalized and redacted by the core library |

## Probe map

| Check id | Registered when | What it evaluates |
| --- | --- | --- |
| `config.rules-snapshot` | Always | The embedded built-in rule catalog validates and compiles |
| `config.dns-fake-ip` | `ConfigDiagnosticProbeOptions` supplied | Fake-IP configuration plan and caller-supplied occupied prefixes |
| `config.encrypted-dns` | `ConfigDiagnosticProbeOptions` supplied | Custom DNS pools and caller-supplied validation facts |
| `config.ts1-auth` | `ConfigDiagnosticProbeOptions` supplied | Default exit pool and caller-supplied credential reference facts |
| `config.local-ports-acl` | `ConfigDiagnosticProbeOptions` supplied | Local proxy and LAN share listener plan against caller-supplied binding facts |
| `config.system-proxy` | `ConfigDiagnosticProbeOptions` supplied | System proxy plan against caller-supplied applied-state facts |
| `net.tcp-tls` | `TcpTlsProbeOptions` supplied | One TLS handshake to one explicitly named host and port |
| `net.local-proxy` | `LocalProxyProbeOptions` supplied | One local SOCKS5 or HTTP proxy listener greeting |

All other definitions are left untouched. Requesting one of them yields the core's normal missing-probe result; it is not an error.

## Usage

```csharp
using System.Net;
using TsubasaSharp.Diagnostics;
using TsubasaSharp.Diagnostics.Host;

HostProbeRegistration registration = HostProbeRegistration.Create(
    tcpTls: new TcpTlsProbeOptions { Host = "example.com", Port = 443 },
    localProxy: new LocalProxyProbeOptions { Address = IPAddress.Loopback, Port = 1080 },
    config: ConfigDiagnosticProbeOptions.ParseClient(clientJson));

DiagnosticRegistry registry = registration.CreateRegistry();
DiagnosticReport report = await new DiagnosticEngine(registry).RunAsync(
    new DiagnosticRunRequest
    {
        CheckIds = ["config.rules-snapshot", "net.tcp-tls", "net.local-proxy"],
        Context = new DiagnosticRunContext(Target: "example.com", Network: "sample network"),
    },
    cancellationToken);
```

`HostProbeRegistration.Create(tcpTls = null, localProxy = null, config = null)` accepts any subset. `CreateRegistry()` builds a fresh `DiagnosticRegistry.CreateDefault()` and registers the probes; `Register(registry)` adds them to an existing registry. Probe budgets, timeouts, evidence truncation and conclusion normalization are owned by `DiagnosticEngine`.

## Configuration-derived checks

`ConfigDiagnosticProbeOptions` carries a validated `ClientConfig Client` plus five fact bundles. `FromClient(client)` validates the configuration and throws `ConfigValidationException` on errors. `ParseClient(json)` strictly parses the document and validates it. These probes perform no I/O and read no certificate, clock or secret; they compare the validated plan with facts the caller observed.

Nullable booleans mean **not observed**, never `false`. All fact bundles describe caller attestations, not results the library verified.

### `config.dns-fake-ip`

Uses `FakeIpPlanFacts.OccupiedPrefixes` (valid CIDR strings, up to 256 entries).

| Condition | Result |
| --- | --- |
| `dns.fakeIp.enabled` is false | `Measured` / `Supported`, outcome `fake-ip-disabled` |
| Enabled, but the configured prefix is missing or invalid | `Unavailable` / `Indeterminate`, `invalid-config-prefix` |
| Facts contain malformed prefixes or more than 256 entries | `Unavailable` / `Indeterminate`, `invalid-facts` |
| Enabled with valid config but no occupied prefixes supplied | `Measured` / `Indeterminate`, `occupied-ranges-required` |
| Valid facts do not overlap the configured plan | `Measured` / `Supported`, `no-overlap` |
| Valid facts overlap | `Measured` / `NotSupported`, `overlap-detected` and `overlap-count` |

Limitation: `config-and-facts-only`.

### `config.encrypted-dns`

Evaluates the validated `dns.mode`. A `system` mode is `Unsupported` / `Indeterminate` with `not-configured`. A `custom` mode reports counts across pools: encrypted DoH/DoT upstreams and plaintext UDP/TCP upstreams, with evidence keys for `dns-mode`, `encrypted-upstream-count`, `doh-upstream-count`, `dot-upstream-count`, `plaintext-upstream-count`, certificate validation, bootstrap resolution and plaintext fallback.

`Measured` / `Supported` requires at least one encrypted upstream, zero plaintext upstreams and favorable `EncryptedDnsFacts` (`AllCertificatesValidated`, `AllBootstrapsResolved`, `PlaintextFallbackObserved == false`). Otherwise findings are emitted in this order: `plaintext-only` (`NotSupported`), `no-upstreams` (`Indeterminate`), `plaintext-upstream-configured`, `plaintext-fallback-observed`, `certificate-validation-failed`, `bootstrap-resolution-failed` (`NotSupported`), or `observations-missing` (`Indeterminate`). The probe does not contact an upstream or validate a certificate.

### `config.ts1-auth`

Examines the default exit pool using `Policy.DefaultPool` and `Nodes`. A missing default pool is `Unavailable` / `default-pool-missing`; an empty pool or unknown node is `default-pool-invalid`. A missing credential reference is `NotSupported` / `credential-reference-missing`. With a reference present, the probe evaluates `Ts1AuthFacts` in order: `certificate-identity-mismatch`, `authentication-material-invalid`, `clock-outside-validity-window`. An unobserved fact is `Indeterminate` / `observations-missing`; all true is `Supported` / `validated`. The only fact about the credential is that the reference is non-null — its contents are never resolved or read.

### `config.local-ports-acl`

Builds a listener plan from `LocalProxy` and `LanShare`: loopback binding with a valid port 1–65535; for an enabled LAN share, a valid IP address and port; `Authentication=None` requires `AcknowledgeUnauthenticatedRisk=true`, and a non-loopback bind requires allowed sources. An unsafe plan is `Measured` / `NotSupported` with `config-plan-unsafe`. Otherwise the probe checks in order `local-proxy-binding-mismatch`, `lan-share-listener-mismatch` (only when LAN sharing is enabled) and `access-control-mismatch`; any failure there is `NotSupported`. Missing observations are `Indeterminate` / `observations-missing`; all true is `validated`. Fact types are `LocalPortsAclFacts`; no raw addresses or CIDRs are included in the report.

### `config.system-proxy`

Compares `SystemProxy.Enabled` and its local proxy plan with `SystemProxyFacts.AppliedState` and `BypassOrStaleConfigurationPresent`. An undefined enum value is `Unavailable` / `invalid-facts`; an invalid local proxy plan is `NotSupported` / `config-plan-unsafe`; observed bypass or stale configuration is `NotSupported` / `bypass-or-stale-present`. `AppliedState == Unknown` is `Indeterminate` / `applied-state-unknown`; a still-unobserved bypass fact is `Indeterminate` / `bypass-state-unknown`.

| Configured plan | Observed state | Result |
| --- | --- | --- |
| Enabled | `PointsToConfiguredLocalProxy` and no bypass | `Supported` / `verified` |
| Enabled | `Disabled` | `NotSupported` / `proxy-not-applied` |
| Enabled | `PointsElsewhere` | `NotSupported` / `points-elsewhere` |
| Disabled | `Disabled` | `Supported` / `verified` |
| Disabled | Any enabled state | `NotSupported` / `proxy-not-disabled` |

Limitation: the check is plan-and-facts-only. Nothing reads or changes operating-system proxy settings.

## Network probes

Both network probes require an explicit finite target and own their bounds. They do not scan, enumerate or fall back to another target.

### `net.tcp-tls`

`TcpTlsProbeOptions` requires an ASCII DNS `Host` and a `Port`. A URL, wildcard, IP literal or port 0 is rejected at construction. Defaults: `MaxAddresses = 4` (maximum 16), 5 s resolve, 5 s connect, 8 s handshake, 15 s total; stage timeouts cap at 60 s and the total at 120 s.

1. One bounded system resolver call runs for the host.
2. **Every** returned address must pass the public-unicast policy: loopback, private, link-local, multicast, unspecified, CGNAT, documentation, benchmarking, IETF protocol, reserved, IPv4-mapped and scoped IPv6 ranges are rejected. A set with any rejected address fails as a whole (`Unavailable` / `Indeterminate`, `address-rejected`); there is no fallback to an unchecked address.
3. Allowed addresses are tried sequentially. The socket connects to the checked numeric endpoint and verifies the remote endpoint; there is no second resolve and no proxy, environment or HTTP fallback.
4. The only application protocol is a TLS handshake to `host:port`. No HTTP request, ALPN protocol or application data is sent. `SslStream` uses the target host name for SNI and hostname validation with system trust, `SslProtocols.None` (platform default) and no certificate revocation check (no OCSP, CRL, CT or stapling). Validation is never disabled.
5. The result reports only the negotiated protocol. TLS 1.3 produces `Measured` / `Supported`, outcome `handshake-succeeded`, `protocol=tls13`, `certificate=valid`. A valid TLS 1.2 (or other) handshake produces `Measured` / `NotSupported`, `tls13-not-negotiated` with the actual protocol and `certificate=valid`. Certificate validation failure produces `Measured` / `NotSupported`, `certificate-validation-failed`, `certificate=invalid` and certificate-error category names. DNS, connect, handshake, timeout or address-policy failures produce `Unavailable` / `Indeterminate` with outcome, stage and error type.

TLS 1.3 success stops immediately; otherwise the first valid non-1.3 handshake, first certificate rejection, or last failed attempt determines the result. Evidence contains attempts and addresses considered. The check always carries `net.tcp-tls.handshake-only`; it does not test the application endpoint, server policy or the route beyond the handshake.

### `net.local-proxy`

`LocalProxyProbeOptions` accepts only a numeric loopback IPv4 address (`127.0.0.0/8`) or IPv6 `::1` and a port. `Protocol` is `Socks5` (default) or `Http`. Defaults: 3 s connect, 3 s response, 5 s total; stage cap 30 s, total cap 60 s; `MaxResponseBytes` default 1,024 (maximum 8,192).

One TCP connection is opened to the explicit endpoint. For SOCKS5, the probe writes `05 01 00` and reads the two-byte method response: a no-authentication method yields `greeting-accepted` with `socks5-method=no-auth`; another method yields `no-acceptable-method`; a reply that is not SOCKS5 yields `unexpected-protocol`. The probe never sends a SOCKS request. For HTTP, it writes exactly `OPTIONS * HTTP/1.1`, `Host: localhost`, `Connection: close` and reads the first response line up to the limit, reporting `http-response` and `http-status`. No header values or bodies are recorded.

The probe never enumerates ports, discovers proxies, sends credentials or opens a destination. A readable result always stays `Measured` / `Indeterminate` with `net.local-proxy.listener-only`; failures are `Unavailable`.

## Bounds, tests and limits

```sh
dotnet test tests/TsubasaSharp.Diagnostics.Host.Tests/TsubasaSharp.Diagnostics.Host.Tests.csproj -c Release
```

Tests use a real loopback `SslStream` with generated test certificates, and real loopback sockets for the local proxy probe. Only tests inject a resolver or connector. The positive TLS 1.3 case is enabled only on Linux; it is skipped on the recorded Windows 10 host where TLS 1.3 is unavailable. Configuration tests are offline and synthetic, with no real credentials or public targets. The engine applies its own concurrency, timeout, evidence-budget and conclusion rules to all probes.

Not provided here: automatic scheduling, a general port scanner, traceroute/latency/loss measurement, MTU, DNS-leak or WebRTC probing, real system-setting readers, remediation execution, or any assertion that all 25 checks ran or that the machine is leak-free. `net.tcp-tls` resolves through the system resolver; it performs no DoH/DoT check. The config checks establish only consistency between the validated configuration plan and facts supplied by the caller.

## Related documentation

- [TsubasaSharp.Diagnostics](../TsubasaSharp.Diagnostics/README.md) — definitions, engine, normalization, export and policy.
- [TsubasaSharp.Dns](../TsubasaSharp.Dns/README.md) — DNS evidence sources and the DNS engine.
- [Security model](../../docs/en/security.md) — repository-wide trust boundaries.
- [Project status](../../docs/en/status.md) — current implementation scope.
