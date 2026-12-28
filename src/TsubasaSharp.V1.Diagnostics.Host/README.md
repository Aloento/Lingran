# TsubasaSharp.V1.Diagnostics.Host

This project adapts a small, explicitly configured set of host probes to the probe contracts in
`TsubasaSharp.V1.Diagnostics`. The core library remains pure: it still owns the 25 check definitions,
engine, evidence normalisation, report model and leak policy decision, but performs no I/O. Nothing
in this adapter runs automatically; the caller constructs it, registers its probes and invokes
`DiagnosticEngine.RunAsync` with a finite `CheckIds` list.

The host adapter is intentionally only a small slice of the diagnostic catalog and does not perform
kernel or system changes. It never installs a route, firewall rule, certificate, service or background job.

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

`HostProbeRegistration.Create()` with no arguments registers only `config.rules-snapshot`. Each
family is opt-in: network probes exist only when their options are supplied, and config-derived
probes exist only when `ConfigDiagnosticProbeOptions` is supplied as `config:`. Those five checks
share one validated client configuration and explicit caller facts. `Register(registry)` adds only
the probes this registration owns to a registry you already have. `CreateRegistry()` returns a
fresh `DiagnosticRegistry.CreateDefault()` with those probes added. A check with no registered probe
stays `Unavailable` / `Indeterminate` with the core `diagnostic.probe-unavailable` limitation.

The TCP/TLS and local-proxy probes perform real network I/O when explicitly run. The config-derived
probes do no I/O: they inspect the already parsed configuration object and supplied fact values.
There is no discovery, scheduled run, default target, port scan or retry loop outside the per-probe
address and timeout budgets below. Each registration holds at most one TCP/TLS target, one
local-proxy endpoint and one validated client configuration with its explicit facts.

## Covered checks

Eight check ids can have host probes. The other 17 definitions in `DiagnosticCatalog.All` stay
unregistered and are reported as `Unavailable` / `Indeterminate` by the engine.

| Check id | Registered when | What is actually observed |
| --- | --- | --- |
| `config.rules-snapshot` | Always | The embedded built-in RuleSets catalog loads and its public metadata is consistent. |
| `config.dns-fake-ip` | Config-derived options are supplied | Fake-IP plan checked against caller-supplied occupied CIDR ranges. |
| `config.encrypted-dns` | Config-derived options are supplied | Validated DNS upstream counts and explicit encrypted-DNS observations. |
| `config.ts1-auth` | Config-derived options are supplied | Default-pool credential references and explicit authentication observations. |
| `config.local-ports-acl` | Config-derived options are supplied | Local listener plan and explicit binding/access-control observations. |
| `config.system-proxy` | Config-derived options are supplied | System-proxy plan compared with an explicit applied-state observation. |
| `net.tcp-tls` | A `TcpTlsProbeOptions` is supplied | One explicit hostname:port resolves, pins an eligible address, connects and completes a real TLS handshake. |
| `net.local-proxy` | A `LocalProxyProbeOptions` is supplied | One explicit loopback listener accepts a connection and answers a bounded SOCKS5 greeting or HTTP `OPTIONS` request. |

The remaining 17 definitions have no host probe: configuration checks
`config.tun-driver`, `config.system-routing`, `config.carrier-reachability`,
`config.firewall-cleanup` and `config.data-integrity`; network checks
`net.interface-route`, `net.tun-split-route`, `net.dns-encrypted-response`, `net.dns-leak`,
`net.ipv4-egress-geo`, `net.ipv6-bypass`, `net.webrtc-stun`, `net.quic-udp`,
`net.udp-blocked-t1`, `net.mtu-fragment`, `net.latency-loss-jitter` and `net.lan-sharing`.

This adapter does not inspect TUN or route state, live DNS or encrypted-DNS behaviour, WebRTC,
QUIC or UDP, MTU, latency, interface state, LAN sharing observations, live system proxy or firewall
state, credential contents or a clock, and does not implement a separate data-integrity check,
carrier/firewall cleanup or update signatures. The config-derived checks compare only supplied
configuration and facts as described below; neither they nor the snapshot probe prove forwarding,
outbound paths or leak absence. `StrictLeakPreventionPolicy` is not executed. A green result here
is not a 25-check completion claim.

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

## Config-derived probes

`ConfigDiagnosticProbes` creates five stateless `IDiagnosticProbe` instances: `DnsFakeIp`,
`EncryptedDns`, `Ts1Auth`, `LocalPortsAcl` and `SystemProxy`. `ConfigDiagnosticProbes.Create(options)`
validates the client configuration, normalizes omitted fact records and exposes these probes plus
the normalized `Options`. `ConfigDiagnosticProbes.Register(registry)` registers exactly those five
check ids. `HostProbeRegistration.Create(config: options)` builds the same set together with the
always-present snapshot probe; if `config:` is omitted, no config-derived probe is registered.
`ConfigDiagnosticProbeOptions.FromClient(client)` accepts an in-memory `ClientConfig` after
`ConfigValidator` accepts it; `ParseClient(json)` strictly parses and validates a client document.
Both throw `ConfigValidationException` for invalid configuration.

All five probes share the same validated `ClientConfig` and consume only caller-supplied facts:
`FakeIp`, `EncryptedDns`, `Ts1Auth`, `LocalPortsAcl` and `SystemProxy` on the options record.
Their fact types are `FakeIpPlanFacts`, `EncryptedDnsFacts`, `Ts1AuthFacts`, `LocalPortsAclFacts`
and `SystemProxyFacts`. A nullable boolean means not observed, not false; `Unknown` means no
applied-state observation. These are attestations from the caller, not observations made by this
project. None of the five probes opens a socket, resolves a name, reads a file, reads a clock,
inspects a certificate or native OS setting, or changes any state. They evaluate only one
already validated object plus the supplied facts. They hold no static mutable state, honor caller
cancellation and reject a context for a different check id.

Evidence records only stable outcome words, classification words and counts, with keys below
prefixed by the check id plus a dot. Raw occupied or configured CIDRs, bind addresses, URLs and
credential contents are never copied into evidence, limitations or messages. The credential check
tests only whether a `Credential` reference is non-null; it does not resolve or reveal the
`SecretReference`. Every result includes a limitation stating that its conclusion follows only
from configuration and caller facts (`config-and-facts-only`, or `plan-and-facts-only` for
`config.system-proxy`). A supported result says the configuration plus those facts are consistent,
not that a live system, connection, DNS answer or rule match behaves that way.

### `config.dns-fake-ip`

Disabled Fake-IP is `Measured` / `Supported` with `outcome=fake-ip-disabled` and no range check.
When enabled, every configured prefix must be a valid IP CIDR. If enabled without configured
prefixes or with a malformed prefix, the result is `Unavailable` / `Indeterminate` with
`outcome=invalid-config-prefix` and the `invalid-config` limitation.

`FakeIpPlanFacts.OccupiedPrefixes` lists caller-known occupied CIDRs (IPv4 or IPv6, up to 256);
include every local resolver, loopback service and other occupied range whose overlap matters.
With no occupied ranges the probe returns `Measured` / `Indeterminate`
`outcome=occupied-ranges-required` plus that limitation. Malformed caller prefixes, or more than
256, return `Unavailable` / `Indeterminate` `outcome=invalid-facts` plus the `invalid-facts`
limitation. With valid facts the state is `Measured`: `outcome=no-overlap` is `Supported` and
`outcome=overlap-detected` is `NotSupported`. `overlap-count` counts fake-IP prefixes overlapping
at least one supplied range; the counts never include the actual address text. The check does not
enumerate listeners, routes or interfaces and issues no DNS query.

### `config.encrypted-dns`

In `system` DNS mode the result is `Unsupported` / `Indeterminate` with
`outcome=not-configured` and the `not-configured` limitation: there is no encrypted upstream
configuration to evaluate. In `custom` mode the state is `Measured`. The probe counts DoH and DoT
upstreams as encrypted and UDP and TCP upstreams as plaintext across configured DNS pools.
Evidence reports `dns-mode`, `encrypted-upstream-count`, `doh-upstream-count`,
`dot-upstream-count`, `plaintext-upstream-count`, and the words `certificate-validation`,
`bootstrap-resolution` and `plaintext-fallback` derived from the nullable facts.

`outcome=validated` is `Supported` only with encrypted upstreams, no configured plaintext
upstream, `AllCertificatesValidated=true`, `AllBootstrapsResolved=true` and
`PlaintextFallbackObserved=false`. Otherwise the first matching result is: plaintext-only =>
`NotSupported` / `plaintext-only`; an empty custom pool => `Indeterminate` / `no-upstreams`; any
plaintext upstream => `NotSupported` / `plaintext-upstream-configured`; observed fallback =>
`NotSupported` / `plaintext-fallback-observed`; certificate validation false => `NotSupported` /
`certificate-validation-failed`; bootstrap resolution false => `NotSupported` /
`bootstrap-resolution-failed`; any missing observation => `Indeterminate` /
`observations-missing` with that limitation. The probe performs no DNS query, TLS handshake,
trust-store lookup, certificate check or live fallback test; the facts attest those outcomes.

### `config.ts1-auth`

The probe resolves the canonical distinct node ids in the default exit pool (`Policy.DefaultPool`)
against `Nodes`. A missing default pool gives `Unavailable` / `Indeterminate`
`outcome=default-pool-missing`; an empty member set or a member id without a node gives
`outcome=default-pool-invalid`; both add `invalid-config`. Otherwise the state is `Measured` and
evidence reports `node-count`, `credential-reference-count`, `missing-credential-reference-count`,
plus `certificate-identity`, `authentication-material` and `clock` classifications from the facts.

Any missing credential reference gives `NotSupported` / `credential-reference-missing`. Otherwise
the first matching observation is `NotSupported`: `certificate-identity-mismatch`,
`authentication-material-invalid`, or `clock-outside-validity-window`. If any required fact is
still unknown, the result is `Indeterminate` / `observations-missing` with that limitation; all
three true gives `Supported` / `validated`. The three `Ts1AuthFacts` observations apply to every
node in the default pool. Presence of a non-null `Credential` reference is the entire secret-related
check: the reference is never resolved, logged or classified as valid by this probe.

### `config.local-ports-acl`

The probe builds a local-listener plan from `LocalProxy` and `LanShare`. The local proxy bind must
be loopback with a port from 1 through 65535. When LAN sharing is enabled, its bind must be a
parseable IP address, its port valid, `Authentication=None` requires
`AcknowledgeUnauthenticatedRisk=true`, and a non-loopback bind requires at least one allowed
source. Any issue gives `Measured` / `NotSupported` `outcome=config-plan-unsafe`.
Otherwise false observations give, in order, `NotSupported`: `LocalProxyBoundToLoopback=false` =>
`local-proxy-binding-mismatch`; enabled LAN sharing with `LanShareListenerMatchesPlan=false` =>
`lan-share-listener-mismatch`; `ListenerAccessControlMatchesIntent=false` =>
`access-control-mismatch`. Missing required facts => `Indeterminate` / `observations-missing`;
all true => `Supported` / `verified`. LAN listener observation is required only when LAN sharing is
enabled. Evidence reports `config-plan`, `plan-issue-count`, `local-proxy-loopback-config`,
`lan-share-enabled`, `lan-share-authentication`, `allowed-source-count`, `local-proxy-binding`,
`lan-share-listener` and `access-control`. It reports no actual bind address or source CIDR and
does not enumerate sockets, firewall rules, OS ACLs, processes, users or reachability.

### `config.system-proxy`

The probe compares the configured `SystemProxy.Enabled` plan with
`SystemProxyFacts.AppliedState` and `BypassOrStaleConfigurationPresent`. Evidence reports
`config-plan` (valid local proxy loopback bind and port), `system-proxy-plan`, `applied-state` and
`bypass-or-stale`. An undefined `AppliedState` enum value gives `Unavailable` / `Indeterminate`
`outcome=invalid-facts` plus the `invalid-facts` limitation. Other outcomes are `Measured`: an
invalid local proxy plan => `NotSupported` / `config-plan-unsafe`; a present bypass or stale entry
=> `NotSupported` / `bypass-or-stale-present`; `AppliedState=Unknown` => `Indeterminate` /
`applied-state-unknown`; an unobserved bypass fact after that => `Indeterminate` /
`bypass-state-unknown`.

With the proxy plan enabled, `PointsToConfiguredLocalProxy` and bypass absent gives `Supported` /
`verified`; `Disabled` gives `NotSupported` / `proxy-not-applied`; `PointsElsewhere` gives
`NotSupported` / `points-elsewhere`. With the plan disabled, observed `Disabled` gives `Supported`
/ `verified`, while any enabled observation gives `NotSupported` / `proxy-not-disabled`. The probe
never reads, compares or changes operating-system proxy settings, PAC files or environment
variables; all such information comes from the explicit facts.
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

The config-derived probes are tested offline with deterministic in-memory DTOs, documentation-only
names and address ranges, and a meaningless synthetic credential sentinel. Those tests cover all
stable outcome branches, missing and malformed facts, unobserved facts, missing pool members,
pre-cancellation, the core item and byte evidence caps, isolation of one failing probe, credential
non-disclosure and Host registration/availability. No config-derived test opens a network
connection, reads a real credential or inspects an operating-system setting.
