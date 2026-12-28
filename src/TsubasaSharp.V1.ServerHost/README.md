# TsubasaSharp.V1.ServerHost

A bounded development host slice that turns an explicit, strictly validated `ServerConfig` into a real
Kestrel HTTPS `CoverServer`. It adds configuration loading, certificate-material policy, secret
resolver seams and a `serve` / `check-config` executable; it is not a complete product host. It can
also compose one explicit, opt-in authenticated HTTP lane on the same public HTTPS listener. A separate opt-in library setting composes a Go quic-go HTTP/3 sidecar and its authenticated TS1 runtime seam; it is never enabled by the CLI or configuration file.

## Commands

```text
TsubasaSharp.V1.ServerHost serve --config <server.json> [host options]
TsubasaSharp.V1.ServerHost check-config --config <server.json> [host options]
```

There is no implicit config discovery and no plaintext or upstream fallback. The config path is
required and is never echoed in diagnostics.

| Host option | Effect |
|---|---|
| `--allow-external-certificate-files` | Explicit opt-in for `manualPem`/`manualPfx` certificate material, whether referenced by path or by secret. Required even when a secret resolver would return a path. |
| `--secret-file-root <directory>` | Enables `SecretReferenceKind.File` with a resolver rooted at this directory. Without it the file resolver is not configured. |
| `--tls12-compatibility` | Adds TLS 1.2 to the otherwise TLS 1.3-only public transport for legacy/test use. It is reported as a warning and is not anti-detection eligible. |
| `--ephemeral-ports-for-testing` | Maps every configured listener port to 0 for loopback tests. Not for deployment. |

`check-config` validates the schema, host policy and certificate material without binding any
listener. It reports planned effective listeners (including port 0 when overridden) and the
certificate preflight status. Acceptance does not reserve ports, guarantee later bind success,
or mean production readiness; warnings (including self-signed and TLS 1.2 warnings) remain
visible. On failure both subcommands print sanitized diagnostics to stderr and a rejected line
to stdout, then exit 1. Usage errors exit 2; help exits 0.

`serve` starts the real `CoverServer`, prints the actual bound listener(s), TLS protocol set,
mode and certificate status, and blocks until cancellation. On Ctrl+C it stops Kestrel, prints
`serve: stopping` / `serve: stopped`, and returns 0. A startup or bind failure is reported with
a host diagnostic; the partially started server is stopped and a listener is not left bound.

## Config-to-cover mapping

- Loads at most `ConfigLimits.MaxDocumentBytes` (262,144 bytes) from the explicit file, parses
  with `ConfigCodec.ParseServer`, and runs `ConfigValidator.Validate` again before host policy.
  Unknown, duplicate, malformed or out-of-range input, invalid UTF-8 and oversize files fail closed.
- Maps the three configured cover modes directly to the existing `CoverServer`: `welcome`
  (configured brand/tagline/description/contact/language, remaining welcome defaults), `static`
  (configured root directory), and `mirror` (configured absolute HTTPS upstream). It never
  substitutes a different mode or upstream content.
- Every configured listener is explicit (address and port, including non-default ports). Both
  HTTP/1.1 and HTTP/2 are enabled. Listener port 0 in the config is rejected by the schema;
  port 0 is produced only by the explicit testing override.
- The management status port is not exposed by this host slice (`ManagementPort = null`).
- `acme` configuration is accepted only with explicit consent: an HTTPS directory URL, a
  SecretReference to an ES256 (P-256) PKCS#8 account key, `termsOfServiceAgreed: true`,
  `allowIssuance: true`, an absolute private state directory, at least one challenge method and a
  renewal interval. Nothing contacts a CA or binds a challenge listener during `CreateAsync` or
  `check-config`. Missing flags, invalid URLs, bad bind/port values and missing Cloudflare
  credentials fail closed with host diagnostics. The account key is never generated or logged.
- An ACME host reads a previously issued certificate from its state directory on check/start.
  Startup performs one renewal check only when explicitly started; a valid stored certificate starts
  without contacting the CA. Near-expiry/expired or missing certificates cause an explicit renewal
  attempt. Missing state, unresolved keys, unreachable CAs or failed challenges leave the listener
  stopped with a sanitized diagnostic and never fall back to plaintext or a self-signed certificate.
  Use `host.AcmeStatus`, `RunAcmeRenewalAsync`, `RenewAcmeNowAsync`,
  `ResumeAcmeManualDnsAsync` and `DiscardAcmePendingOrderAsync` for typed status and manual DNS-01
  continuation. A resumed order needs an explicit confirmation after adding the displayed TXT record;
  cleanup notices are retained in `AcmeStatus.ManualDnsCleanups`. No ACME command-line control is
  exposed yet. The state directory contains plaintext private key material: keep it private to the
  service account. Renewal checks run after the HTTPS listener is serving and use the persistent
  renewal runner and lease; a rejected reload rolls back to the previous certificate.
  The host wiring tests cover configured loopback HTTP-01 and TLS-ALPN-01 challenge responders,
  manual DNS-01 continuation across new host instances, explicit discard of stale pending state,
  and the Cloudflare DNS-01 path through the real host provider with a fake Cloudflare HTTP API
  that feeds the local mock CA. They also cover real-time background renewal of a short-lived
  synthetic certificate, shutdown of the renewal loop and challenge listeners, and persistence of
  rate-limit backoff and failure counts across a new host instance. Lease contention keeps the
  old certificate, leaves the durable state unchanged, and reports `AlreadyRunning` without erasing the host's last attempt or retry schedule. A throwaway local Pebble validates the
  configured TLS-ALPN-01 responder; all other coverage uses in-memory synthetic certificates.
- An unsupported or unmappable configuration is rejected; there is no fallback to old upstream
  protocols, plaintext HTTP, a default certificate or a default site.

## Certificate material

`manualPem` and `manualPfx` require the host opt-in above. By default the provider resolves
`path` or `secret` references and optional password/passphrase secret references into Cover's
existing `ManualCertificateSource`; it never logs, formats or diagnoses resolved values or
resolved paths. Paths must be fully qualified; control characters and invalid paths are
rejected. The Cover source keeps its private-file permission checks and its validation of
certificate/key pairs, SANs and validity. The source is configured with file-change watching
enabled; a failed background reload keeps the previous active certificate. The host also exposes
explicit `ReloadCertificateAsync`, which requires a running server.

`selfSigned` is accepted only with config `acknowledgeRisk: true` (otherwise
`host.self_signed_not_acknowledged`) and uses Cover's existing in-memory self-signed source.
It remains HIGH RISK and is not a publicly trusted or anti-detection certificate. Acceptance
always prints the Cover warning. This is a local-development placeholder, not production TLS.

The default public transport is TLS 1.3 only. TLS 1.2 exists only behind the explicit
compatibility flag, which adds a warning and marks `AntiDetectionEligible` false. On the
Windows 10 19045 validation machine Schannel rejected TLS 1.3 with native error 0x80090331;
loopback and child-process tests there use TLS 1.2 in compatibility mode as a functional
smoke test only and are not evidence of TLS 1.3 support or production readiness. The default
TLS 1.3-only path is still exercised by tests that accept a platform TLS 1.3-unsupported
handshake result instead of claiming a successful TLS 1.3 connection.

### Resolver seams

- `IEnvironmentSecretResolver` / `EnvironmentSecretResolver` reads the environment variable
  named by an environment reference. `InMemorySecretResolver` implements both environment and
  file seams for tests and embedding.
- `IFileSecretResolver` / `FileSecretResolver(rootDirectory)` accepts only a bare file name
  under its root, rejects traversal, separators, reparse points, oversized files (4096 bytes)
  and invalid UTF-8, and refuses files accessible to group/other (Unix) or to non-owner
  principals other than SYSTEM, Built-in Administrators and CREATOR OWNER (Windows).
- `SecretReferenceKind.Store` is not implemented and reports unsupported. Missing or unconfigured
  resolvers report distinct `host.secret_*` diagnostics without echoing names or values.
- `SecretValue.Reveal()` is used only when a resolver needs the handle name or a password is
  passed to Cover at load time. Resolved values never appear in diagnostics, output, logging or
  `ServerHost` properties. There are no raw tokens in `ServerConfig`.
- `ICertificateMaterialProvider` receives a validated certificate config, domains, the opt-in
  bit and the host secret dispatcher. A custom provider can supply any Cover `ICertificateSource`;
the returned source's kind must match the configured kind. The host owns and disposes the source.

## HTTP lane hosting

Set `ServerHostOptions.HttpLane` to explicitly host one TS1 HTTP lane beside the cover site. The
default (`null`) is cover-only. The lane is not configured by `ServerConfig` or the command-line
options; it is a library composition point.

```csharp
var created = await ServerHost.CreateAsync(config, new ServerHostOptions
{
    HttpLane = new ServerHostHttpLaneOptions
    {
        Handler = applicationHandler,
        BearerTokenStore = callerOwnedStore,
        LaneOptions = new HttpLaneServerOptions { Path = "/api/stream" },
    },
});
```

`Handler` and `BearerTokenStore` are required. `LaneOptions` defaults to the lane defaults
(path `/api/stream`, packet size 16384, up to 4 concurrent lanes and outbound queue capacity 32).
The host copies the path, packet-size, concurrency and queue settings. `RequireHttps` must be
true and `OnLaneStartedAsync` must be null: `HttpLaneSessionServer` owns that callback. Setting
`AllowTls12Compatibility` together with `HttpLane` is rejected; omit `HttpLane` to use the
cover-only TLS 1.2 compatibility opt-in.

The host creates one `HttpLaneSessionServer` and passes its `Lane.TryHandleAsync` to Cover as the
request preprocessor. It registers the supplied store instance as the singleton `IBearerTokenStore`
and the opaque bearer authentication services in the cover application. A request reaches
`Handler` only after an HTTPS HTTP/2 lane on TLS 1.3 has passed opaque bearer authentication and
`HttpLaneSessionServer` has created its `Ts1Session`. The handler receives that session, the lane
identity and a cancellation token; it is the application exit. Unauthenticated requests receive a 401
`Bearer` challenge and never invoke the handler. No h2c or TLS 1.2 fallback is enabled by these
host options. The HTTP lane libraries cannot detect or disable server TLS 0-RTT; this host does
not enforce an early-data policy, so a deployment must reject 0-RTT or not expose protected
routes unless early data is disabled at the host or front end.

The caller owns the `IBearerTokenStore` (for example an `InMemoryBearerTokenStore` issued through
`BearerTokenService` for tests) and all bearer token lifecycle. This host never mints, persists,
logs or prints bearer tokens; it does not expose them in status or diagnostics. Do not log
caller-issued secrets either.

Bearer authentication happens when the lane request is admitted, and the lane's bound credential is
revalidated while active. Built-in Auth stores signal committed local revocation, rotation and
device revocation; every lane also polls `BearerTokenService.GetActiveAsync` at
`TokenRevalidationInterval` (default one second, allowed from 50 milliseconds to five minutes) and
no later than the token's expiry. A revoked, rotated, device-revoked, expired or missing credential
hard-closes the lane with `TokenInvalidated`; the host releases its active-lane counts and the cover
site keeps serving. Custom stores without invalidation notifications and cross-process changes are
detected by polling rather than instantly. Store failures fail closed. A handler that blocks
synchronous cleanup can delay teardown; the handler remains responsible for any additional
host-owned authorization and cooperative cancellation.

`HttpLaneEnabled`, `ActiveHttpLaneSessions` and `ActiveHttpLanes` expose safe composition and
activity state. Lane exceptions are confined to that lane; they do not stop the cover site.
`StopAsync` and disposal stop and dispose the lane sessions before Kestrel, and a failed listener
start disposes the lane server as part of rollback. The host has no application-level traffic
shutdown semantics beyond that disposal and the handler cancellation token. ACME is independent of the HTTP lane and the handler does not create a TUN device, firewall rule or VPN data plane.

Invalid opt-in settings fail closed before certificate material is requested or a listener is
bound, with `host.http_lane_handler_required`, `host.http_lane_bearer_token_store_required`,
`host.http_lane_options_invalid` (field paths identify the rejected setting) or
`host.http_lane_tls12_conflict`. `ServerHostCheck.CheckAsync` applies the same validation.

## HTTP/3 sidecar hosting

`ServerHostOptions.H3` (default `null`) is an explicit library-only opt-in. There is no config-file
or command-line switch for it. It starts the externally built `TsubasaSharp.V1.Edge.H3` executable as
a child and exposes a second public transport for the same cover content plus the authenticated TS1
endpoint. The child owns the only HTTP/3 UDP socket. Kestrel's experimental HTTP/3 Datagram API is
not used. This is integration evidence, not a production or security qualification.

```csharp
var created = await ServerHost.CreateAsync(config, new ServerHostOptions
{
    H3 = new ServerHostH3Options
    {
        EdgeExecutablePath = "/absolute/path/to/h3-edge",
        ListenerId = "primary",
        Handler = applicationHandler,
        BearerTokenStore = callerOwnedStore,
    },
});
```

`Handler` and `BearerTokenStore` are required. `EdgeExecutablePath` must be an existing absolute
path; it is passed as an executable with argument-list entries, never through a shell. `ListenerId`
must name exactly one configured listener whose bind is an IP literal. By default the UDP socket
reuses that listener's bound TCP port number (the same numeric port on a different transport);
`Port` can select a distinct fixed UDP port from 1 to 65535. The sidecar listens on the selected
listener's bind, not on an unrelated hard-coded interface. `BoundH3Port` reports the bound UDP port
after a successful start, and `H3Enabled` is true when composed.

Limits default to 64 connections, 32 concurrent TS1 lanes and a 1200-byte max TS1 datagram payload,
with 1-second bearer revalidation. Validated ranges are 1..1024, 1..512, 1200..2048 and
50 ms..5 min respectively. The launcher sets the child's incoming HTTP/3 stream allowance from the
lane cap (bounded to 64..512). It also fixes the ordinary request-body limit at 64 KiB to match the
controlled cover origin; this is not currently a `ServerHostH3Options` property.

When `StartAsync` is called, the host first starts its normal HTTPS cover and optional HTTP lane.
It then takes the already accepted Cover certificate snapshot, writes a certificate PEM and its
PKCS#8 private-key PEM into a fresh per-launch private temporary directory, and starts a private
cleartext HTTP/1.1 Kestrel origin on `127.0.0.1:0`. That origin serves the real configured Welcome,
Static or Mirror handler and the same 64 KiB body/header/Kestrel timeout policy as the public cover
listener. Its loopback URL is the child's only ordinary reverse-proxy upstream; a client cannot
choose another origin. The origin, the loopback h2c introspection endpoint and the loopback Fabric
listener are started and stopped by this host composition. The h2c and Fabric sockets are literal
loopback only.

A fresh 32-byte local trust key is generated per launch and shared only in memory with the .NET
`H3LocalTrust` used by `BearerIntrospectionServer` and `FabricListener`, and with the child through
`H3_EDGE_LOCAL_TRUST_KEY` in its process environment. It is not an argument, config value, file or
log field, and the launcher's byte buffer is zeroed after child start. String/process-environment
copies cannot be securely erased; a process-environment reader or same-user memory access remains
inside the trust boundary. The introspection/fabric handshakes use the existing HMAC-SHA256 local
trust contract and the caller's real `BearerTokenService` over `BearerTokenStore`; the H3 child
does not parse the bearer. Revocation, rotation and expiry are polled by the Go sidecar as documented
in the Edge.H3 protocol. The host never disposes or owns the caller's token store.

An admitted Fabric lane is wrapped by `H3LaneCarrierConnection`, implementing the existing
`ITs1CarrierConnection`, and passed to `Ts1ServerSession.Create`. Thus `Handler` receives the real
existing `Ts1Session` (for example its PING/PONG and reliable/lane machinery), not a second TS1
implementation. It also receives `ServerHostH3LaneContext` with the lane id and verified subject,
token id and datagram bound. The carrier's `Tls13Authenticated` evidence denotes the authenticated
local sidecar provenance, not direct inspection of the .NET socket's TLS state. `Handler` is the
application exit: it must consume/own the session as needed and honor cancellation. Returning ends
the lane cleanly; an exception aborts it. Handler failures and closures affect only that lane.
There is no built-in application echo or business handler, and a successful control exchange says
nothing about an application protocol or a VPN data plane.

Invalid settings fail before certificate material is requested or a socket is bound:
`host.h3_handler_required`, `host.h3_bearer_token_store_required`, `host.h3_options_invalid`,
`host.h3_tls12_conflict` and `host.h3_acme_conflict`. HTTP/3 currently requires TLS 1.3 and cannot
be combined with the TLS 1.2 compatibility option or ACME in this snapshot. The accepted
certificate snapshot is copied for the child; Cover certificate hot reload does not update the
already running sidecar. Restart the composition to pick up a different certificate. The files
are written with best-effort restricted permissions on Unix; on Windows they inherit the current
user's temporary-directory ACL. Teardown tries to delete them, but a crash or deletion failure can
leave the private-key file in the operating-system temporary directory. Do not place the temp path
on a shared or untrusted volume.

On a sidecar startup/listener collision failure, the host disposes the H3 services and origin,
stops any ACME/HTTP-lane work started by this attempt, and stops the Cover listener, then throws a
sanitized `ServerHostStartException` with `host.h3_startup_failed`. On `StopAsync` or disposal it
first closes the child's stdin and waits up to 5 seconds, then kills the child process tree if
needed, stops the private servers and origin and best-effort removes the temp directory. Ordered
host teardown also stops the HTTP lane and public cover. There is no post-start child liveness
monitor, automatic restart, certificate/config reload, or guarantee that cleanup exceptions
inside this best-effort H3 teardown are surfaced. A child crash after readiness is not currently
reflected by `H3Enabled`/`BoundH3Port`.

Tests: `tests/TsubasaSharp.V1.ServerHost.Tests/H3OptionsTests.cs` covers option validation and
opt-in behavior. `tests/TsubasaSharp.V1.ServerHost.H3Probe` is a synthetic loopback executable
driving the actual `ServerHost` with real Auth services and the existing TS1 runtime. The Go
`TestServerHostH3RealProcessIntegration` launches it from
`src/TsubasaSharp.V1.Edge.H3/integration-serverhost.sh` and uses a real standards-only quic-go
HTTP/3 client (0x33 SETTINGS, ALPN `h3`, no 0-RTT). It checks cover GET, unknown-token denial,
TS1 PING/PONG handled by the existing runtime, revocation, rotation, expiry, handler cleanup,
occupied-UDP startup rollback and TCP/UDP port release after graceful stop. These are bounded
loopback checks, not load, anti-detection, public-CA or security-audit evidence.

## Library entry points

```csharp
var created = await ServerHost.CreateFromFileAsync(
    explicitConfigPath, new ServerHostOptions { AllowExternalCertificateFiles = true });
if (!created.Succeeded) { /* inspect created.Diagnostics; messages are value-free */ }
await using var host = created.Host!;
await host.StartAsync(); // ServerHostStartException carries a sanitized HostDiagnostic
// host.BoundPort, host.BoundListeners, host.GetStatus(), host.CertificateStatus
var status = await host.ReloadCertificateAsync();
await host.StopAsync();
```

`ServerHostCheck.CheckAsync(config, options)` is the read-only preflight used by `check-config`.
`ServerHostCommandLine.RunAsync(args, stdout, stderr, ct)` is the testable command composition.
`ServerHostConfigurationLoader.LoadAsync(path, ct)` validates an explicit file before creation.
`ServerHostPlanBuilder`, `CertificateMaterialPolicy` and the default material provider implement
the fail-closed policy: validated config -> HTTP lane opt-in validation -> ACME or external-file
certificate material -> Cover option mapping. Errors carry
`HostDiagnostic(Code, Path, Message)`
and the stable `HostErrorCodes` constants; exception messages include only the exception type
name, not OS text or input values.

Certificate status, fingerprint, trust level, HIGH RISK state, warnings and reload failures come
from Cover and remain visible through `host.CertificateStatus` and `GetStatus()`. Kestrel logs
and Cover console warnings go through the optional `LoggerFactory` / default stderr logger.

## Boundaries

- ACME is available only through the validated host lifecycle above (no standalone daemon or CLI
  control). Host options cover persistent order/renewal state and leases, HTTP-01, TLS-ALPN-01,
  manual and Cloudflare DNS-01 flows, stored-certificate adoption, a renewal loop and certificate
  hot reload/rollback through Cover. Loopback host tests validate TLS-ALPN-01 through the configured
  port against both the in-process mock CA and a throwaway local Pebble. Cloudflare DNS-01 uses a
  synthetic token and a fake Cloudflare HTTPS handler wired to the local challenge store; there is
  no live Cloudflare, public DNS, public CA or public-port evidence. Public-trust chains and live
  CA/DNS behavior have not been validated by this slice; use an isolated mock CA or Pebble for
  tests and never apply for certificates on real nodes.
- The optional HTTP lane and HTTP/3 sidecar provide authenticated session admission,
  active-lane credential checks and a caller-supplied handler only. Neither is a VPN data plane
  and neither includes a TUN, firewall modification, user/account system, OS service/installer,
  GUI, tunnel integration or application exit. No real node, public certificate or credential
  is needed.
- No configuration hot reload. Only certificate material can be reloaded; this host slice does
  not build a full certificate-reload control protocol beyond Cover's status/source API.
- The management HTTP status listener from Cover is not enabled; public mode handlers are wired
  exactly through the validated cover section.
- Tests use synthetic certificates, loopback sockets, RFC 2606/5737 placeholders and temporary
  directories only. They cover config policy, secret seams, real Kestrel TLS loopback through
  host APIs and through a child CLI process, reload, failure diagnostics and port release.
  No external service, real credential or production host is contacted.
- The opt-in lane requires TLS 1.3 exactly. Its positive real-host tests are skipped on Windows 10
  Schannel (which cannot negotiate TLS 1.3), remain enabled on TLS 1.3-capable platforms such as
  Ubuntu CI, and never substitute TLS 1.2 or h2c for the lane handshake. CI at ce2eadc passed all jobs in both push and pull-request workflows, including the new Ubuntu `HTTP/3 client integration checks` job; its Ubuntu job ran bounded real-host TLS 1.3 HTTP/2 tests for this lane, five
  loopback numeric TCP exit end-to-end tests and three compiled CLI child-process end-to-end tests. This is limited test
  evidence, not production qualification; local Windows 10 runs provide no live TLS 1.3 lane
  handshake evidence.

## Verify

```sh
dotnet build src/TsubasaSharp.V1.ServerHost/TsubasaSharp.V1.ServerHost.csproj -c Release
dotnet test tests/TsubasaSharp.V1.ServerHost.Tests/TsubasaSharp.V1.ServerHost.Tests.csproj -c Release
# From src/TsubasaSharp.V1.Edge.H3, with Go 1.27.5 and .NET SDK 11 available:
./integration-serverhost.sh
```
