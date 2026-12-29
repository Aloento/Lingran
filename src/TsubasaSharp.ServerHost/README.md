# TsubasaSharp.ServerHost

**A config-driven Kestrel HTTPS cover server with opt-in authenticated HTTP/2 exit lanes.**

TsubasaSharp.ServerHost turns an explicit, strictly validated `ServerConfig` into a real Kestrel
HTTPS `CoverServer`. It adds configuration loading, certificate-material policy, secret-resolver
seams and a `serve` / `check-config` executable. It is not a complete product host: the default is a
cover-only site, and any HTTP exit lane must be explicitly configured or supplied by the caller.

## Overview

### At a glance

| Area | Detail |
| --- | --- |
| Executable | `TsubasaSharp.ServerHost` — `serve`, `check-config` and `token` commands |
| Public listener | Kestrel HTTPS; HTTP/1.1 and HTTP/2; TLS 1.3 by default |
| Cover modes | `welcome`, `static` and `mirror`, mapped directly from configuration |
| Optional lane | One authenticated HTTP/2 TS1 lane per configured listener, with an explicit numeric allowlist for TCP exit and optional UDP exit |
| Certificates | Manual PEM/PFX (opt-in), acknowledged self-signed, or host-managed ACME |
| Not included | An always-on VPN, TUN, firewall, account system, installer, GUI, OS service or management status port |

> [!IMPORTANT]
> There is no implicit configuration discovery, plaintext fallback, default certificate, default
> site or allow-all exit. Missing configuration, credentials, certificate material or exit
> carriers fail closed with a sanitized diagnostic.

## Capabilities

- **Strict configuration loading.** Reads one explicit document into `ServerConfig`, runs schema
  and semantic validation, then applies host policy before any certificate material is requested
  or a listener is bound.
- **Real cover APIs.** Hosts the configured welcome, static or mirror cover site on one or more
  explicit listeners, with the existing Cover mode handlers and certificate warnings.
- **Explicit TLS policy.** TLS 1.3 only by default; a warning-marked compatibility flag can add
  TLS 1.2 for legacy or test interoperability.
- **Authenticated HTTP/2 lane.** Opt-in configuration can compose a bearer-protected TS1 lane on
  the same HTTPS listener and certificate. The lane can serve allowlisted numeric TCP exit and,
  only when separately opted in, bounded UDP exit.
- **Operator credential CLI.** `token issue`, `list`, `revoke` and `rotate` manage local bearer
  records through `TsubasaSharp.Auth`.
- **ACME lifecycle.** Explicit consent-gated configuration supports stored-certificate adoption,
  challenge responders, renewal and certificate rollover through Cover.
- **Read-only preflight.** `check-config` applies the same plan, certificate preflight and lane
  store validation without binding a listener.

## Usage

### Commands

```text
TsubasaSharp.ServerHost serve --config <server.json> [host options]
TsubasaSharp.ServerHost check-config --config <server.json> [host options]
TsubasaSharp.ServerHost token issue --store <directory> --label <label> [--lifetime-days <1-90>] [--output <file>]
TsubasaSharp.ServerHost token list --store <directory>
TsubasaSharp.ServerHost token revoke --store <directory> --id <token-id>
TsubasaSharp.ServerHost token rotate --store <directory> --id <token-id> [--lifetime-days <1-90>] [--output <file>]
```

The configuration path is always explicit and is never echoed in diagnostics. Host options:

| Option | Effect |
| --- | --- |
| `--allow-external-certificate-files` | Explicit opt-in for `manualPem` and `manualPfx` certificate material, whether referenced by path or by secret. Required even when a secret resolver would return a path. |
| `--secret-file-root <directory>` | Enables `SecretReferenceKind.File` with a resolver rooted at this directory. Without it, the file resolver is not configured. |
| `--tls12-compatibility` | Adds TLS 1.2 to the otherwise TLS 1.3-only public transport for legacy or test use. Reported as a warning; not anti-detection eligible and incompatible with the configured HTTP lane. |
| `--ephemeral-ports-for-testing` | Maps every configured listener port to 0 for loopback tests. Not for deployment. |

`check-config` validates the schema, host policy and certificate material without binding a
listener. It reports the planned effective listeners (including port 0 when overridden) and the
certificate preflight status. Acceptance does not reserve ports, guarantee a later bind, or mean
production readiness; warnings such as self-signed and TLS 1.2 warnings remain visible. On failure,
both subcommands print sanitized diagnostics to stderr and a rejected line to stdout, then exit 1.
Usage errors exit 2; help exits 0.

`serve` starts the real `CoverServer`, prints the actual bound listeners, TLS protocol set, mode
and certificate status, and blocks until cancellation. On Ctrl+C it stops Kestrel, prints
`serve: stopping` and `serve: stopped`, and returns 0. A startup or bind failure is reported with
a host diagnostic; the partially started server is stopped and no listener is left bound.

### Operator token commands

The `token` commands manage local bearer credentials with `TsubasaSharp.Auth`
`BearerTokenService` and `JsonFileBearerTokenStore`. They are not a login center or account
system. `--store` must be one fully qualified, dedicated local directory; it is for one host's
local file system, not a shared or network store. `issue` initializes the explicit directory if
needed and tightens it to owner-only access; `list`, `revoke` and `rotate` require an existing
directory.

Use a non-sensitive `--label`. `--id` is the token identifier shown by `issue`, `list` and
`rotate`. The lifetime defaults to 30 days and `--lifetime-days` accepts 1–90. A successful
`revoke` invalidates the credential; an unknown or already revoked ID exits 1. A successful
`rotate` invalidates the old credential (its `replacedBy` relation is shown by `list`) and issues
its successor.

`issue` and `rotate` display the opaque bearer token on stdout once, with a once-only note, unless
`--output <file>` is supplied. That file must have an absolute path and must not already exist.
The CLI creates a new file with Unix mode 0600, or a protected Windows ACL for the current user and
built-in Administrators/LocalSystem, writes and flushes the token and never prints the plaintext.
On a write or permission failure it exits 1, tries to remove the new file and revokes the
just-issued credential so the undelivered secret does not remain usable. An existing output path is
rejected before issuance. On success, stdout only confirms that the requested protected file was
written. A lost plaintext cannot be recovered from the digest-only `bearer-tokens.json` snapshot;
issue or rotate another credential.

The store contains SHA-256 token digests and lifecycle metadata, never a token in plaintext. The
CLI passes no token through argv or configuration and never includes the plaintext in error output.
Keep stdout and any `--output` file private to the operator, and do not log tokens from a client.
A running `serve` process notices revocation, rotation or expiry through its credential
revalidation poll (default one second) and closes the lane. Usage errors exit 2 and operational
failures exit 1; `token --help` shows exact options.

## How it works

### Configuration to cover

- The loader reads at most `ConfigLimits.MaxDocumentBytes` (262,144 bytes) from the explicit file,
  parses with `ConfigCodec.ParseServer` and runs `ConfigValidator.Validate` before host policy.
  Unknown, duplicate, malformed or out-of-range input, invalid UTF-8 and oversize files fail closed.
- The three configured cover modes map directly to the existing `CoverServer`: `welcome` (brand,
  tagline, description, contact and language, with remaining welcome defaults), `static` (a
  configured root directory) and `mirror` (a configured absolute HTTPS upstream). No different
  mode or upstream content is substituted.
- Every configured listener is explicit (address and port). Both HTTP/1.1 and HTTP/2 are enabled.
  Listener port 0 in the configuration is rejected by the schema; port 0 only comes from the
  testing override. The management status port is not exposed (`ManagementPort = null`).
- An unsupported or unmappable configuration is rejected. There is no fallback to legacy upstream
  protocols, plaintext HTTP, a default certificate or a default site.

### Certificate material

`manualPem` and `manualPfx` require `--allow-external-certificate-files`. By default the provider
resolves `path` or `secret` references and optional password or passphrase secret references into
Cover's `ManualCertificateSource`. Resolved values and paths are never logged, formatted or
diagnosed. Paths must be fully qualified; control characters and invalid paths are rejected. Cover
keeps its private-file permission checks and validation of certificate and key pairs, SANs and
validity. The source watches for file changes; a failed background reload keeps the previous active
certificate. `ReloadCertificateAsync` is explicit and requires a running server.

`selfSigned` is accepted only with config `acknowledgeRisk: true`, otherwise validation reports
`host.self_signed_not_acknowledged`. It uses Cover's existing in-memory self-signed source and
remains **high risk**: it is not publicly trusted or anti-detection certified, and acceptance always
prints the Cover warning. Treat it as a local-development placeholder.

The default public transport is TLS 1.3 only. TLS 1.2 exists only behind
`--tls12-compatibility`, which adds a warning and marks `AntiDetectionEligible` false. Some Windows
hosts — including Windows 10 19045 with Schannel — cannot negotiate TLS 1.3; loopback and
child-process tests there use TLS 1.2 compatibility only as a functional smoke test. That is not
evidence of TLS 1.3 support or production readiness. Tests on such platforms accept the platform
TLS 1.3 rejection; the positive TLS 1.3 loops remain enabled on capable platforms such as Linux CI.

### Secret resolver seams

- `IEnvironmentSecretResolver` / `EnvironmentSecretResolver` reads the environment variable named
  by an environment reference. `InMemorySecretResolver` implements both environment and file seams
  for tests and embedding.
- `IFileSecretResolver` / `FileSecretResolver(rootDirectory)` accepts only a bare file name under
  its root. It rejects traversal, separators, reparse points, files over 4096 bytes and invalid
  UTF-8. On Unix it refuses files accessible to group or other; on Windows it refuses access for
  non-owner principals other than SYSTEM, Built-in Administrators and CREATOR OWNER.
- `SecretReferenceKind.Store` is not implemented and reports unsupported. Missing or unconfigured
  resolvers produce distinct `host.secret_*` diagnostics without echoing names or values.
- `SecretValue.Reveal()` is used only when a resolver needs the handle name or a password is
  passed to Cover at load time. Resolved values never appear in diagnostics, output, logging or
  `ServerHost` properties. `ServerConfig` contains no raw tokens.
- `ICertificateMaterialProvider` receives a validated certificate configuration, domains, the
  opt-in bit and the host secret dispatcher. A custom provider can supply any Cover
  `ICertificateSource`; the returned source kind must match the configured kind. The host owns and
  disposes the source.

### ACME lifecycle

`acme` configuration is accepted only with explicit consent: an HTTPS directory URL, a
`SecretReference` to an ES256 (P-256) PKCS#8 account key, `termsOfServiceAgreed: true`,
`allowIssuance: true`, an absolute private state directory, at least one challenge method and a
renewal interval. Nothing contacts a CA or binds a challenge listener during `CreateAsync` or
`check-config`. Missing flags, invalid URLs, bad bind or port values and missing Cloudflare
credentials fail closed. The account key is never generated or logged.

An ACME host reads a previously issued certificate from its state directory on check or start.
A valid stored certificate starts without contacting the CA; near-expiry, expired or missing
certificates cause an explicit renewal attempt. Missing state, unresolved keys, unreachable CAs or
failed challenges leave the listener stopped with a sanitized diagnostic. There is no fallback to
plaintext or a self-signed certificate.

Use `host.AcmeStatus`, `RunAcmeRenewalAsync`, `RenewAcmeNowAsync`,
`ResumeAcmeManualDnsAsync` and `DiscardAcmePendingOrderAsync` for typed status and manual DNS-01
continuation. Resuming an order requires explicit confirmation after adding the displayed TXT
record; cleanup notices remain in `AcmeStatus.ManualDnsCleanups`. There is no ACME command-line
control. The state directory contains plaintext private key material; keep it private to the
service account. Renewal checks run after the HTTPS listener is serving and use the persistent
renewal runner and lease. A rejected reload rolls back to the previous certificate.

### HTTP lane: configured exit

There are two explicit ways to host one TS1 lane beside the cover site: a strict `httpLane` section
in `ServerConfig`, or the library `ServerHostOptions.HttpLane` composition point with a
caller-supplied handler and store. Do not set both: `ServerHost.CreateAsync` rejects the
combination. The default is cover-only.

Add the optional `httpLane` member to the server document. It requires all members except the
optional path:

```json
"httpLane": {
  "path": "/api/stream",
  "tokenStoreDirectory": "/srv/tsubasa/example-tokens",
  "allow": [
    { "cidr": "127.0.0.1/32", "ports": [8443] }
  ]
}
```

Use real absolute paths in a document. `path` is optional and defaults to `/api/stream`; when
present it must begin with `/` and contain no query, fragment, backslash or control character. The
lane shares the HTTPS listener and certificate of the cover site. `tokenStoreDirectory` must be an
existing, readable, absolute directory when `serve` or `check-config` runs; these commands do not
create a missing store. Prepare it with `token issue --store` first. An unreadable or corrupt
store, a non-absolute path or a missing directory fails `ServerHost.CreateAsync` /
`ServerHostCheck` before certificate material is requested or a listener is bound.

The `allow` allowlist is mandatory with no implicit or wildcard default. It accepts 1–32 rules,
each with a numeric canonical CIDR (no host bits set, prefix length not 0, IPv4 or IPv6) and a
non-empty `ports` array of up to 64 distinct TCP ports in 1–65535. Duplicate CIDRs and ports are
rejected. A destination must match both an address in the prefix and a listed port; unmatched
destinations are denied. Only numeric destination IP addresses are accepted by the TCP exit
protocol: there is no domain lookup or DNS path, and the destination is authorized before any
connector or socket attempt.

UDP exit is optional and independently default-deny. Add a nested `udpExit` member inside
`httpLane` with its own required `allow` list in the same strict CIDR/port shape, for example
`"udpExit": { "allow": [ { "cidr": "127.0.0.1/32", "ports": [8444] } ] }`. Omitting `udpExit`
keeps TCP-only behavior. Ports in `allow` never authorize UDP, and ports in `udpExit.allow` never
authorize TCP. Unknown members inside `udpExit`, including tuning fields, and a missing `allow`
are rejected.

With `httpLane` present, `ServerHost.CreateAsync` opens the digest-only
`JsonFileBearerTokenStore`, reads it, and composes the TCP policy from `allow` using
`HttpLaneTcpExitAllowlistAuthorizer` and the real `SocketTcpExitConnector`. Without `udpExit` it
uses `TcpExitHttpLaneSessionHandler`. With `udpExit` it uses `TcpUdpExitHttpLaneSessionHandler`,
adding `HttpLaneUdpExitAllowlistAuthorizer` built solely from `udpExit.allow` and the real
`SocketUdpExitConnector`. Both single-use services are constructed before either accepts flows on
the one admitted `Ts1Session`. TCP uses reliable-bytes flows; UDP uses the existing UDP exit
protocol over TS1 unreliable messages.

Authentication is the existing opaque bearer flow from `TsubasaSharp.Auth` and the same
`HttpLaneSessionServer` hosting path: only an HTTPS HTTP/2 lane on TLS 1.3 that passed bearer
authentication reaches the handler. The configured lane requires TLS 1.3; combining `httpLane` with
`--tls12-compatibility` (or `ServerHostOptions.AllowTls12Compatibility`) is rejected before a
listener starts. The handler serves `TcpExitProtocol` requests (numeric address and port), refuses
denied destinations through the protocol and relays bytes only after a successful upstream
connection.

Service defaults are 64 concurrent exit flows per authenticated lane, 5 seconds to read a request
header, 10 seconds for the upstream connect, 5 seconds for cleanup and 16 KiB relay buffers. When
`udpExit` is present, the UDP service accepts existing UDP exit protocol flows on TS1 unreliable
messages using `UdpExitServiceOptions` defaults, sends numeric datagrams only to destinations
allowed by `udpExit.allow`, and stays bound to that same authenticated session. If either service
exits, is cancelled, is disposed or faults, both are cancelled and awaited. No new protocol,
allow-all fallback or open relay is introduced.

Startup validation is fail-closed, with no handler, store or permission fallback. In addition to
ordinary config diagnostics, a rejected configured lane reports
`host.http_lane_credential_store_unavailable` for an unusable store,
`host.http_lane_tls12_conflict` for the TLS 1.2 conflict, `host.http_lane_options_invalid`, or
the library handler/store diagnostics. `ServerHostCheck.CheckAsync` runs the same plan and store
read without binding. Once started, a revoked, rotated, expired or otherwise invalidated credential
hard-closes that lane; a denied destination never reaches the connector. There is no runtime switch
to an open proxy, a domain connector, a less restrictive authorizer or an unauthenticated
application handler. The separate public cover site continues to serve.

### HTTP lane: library composition

Set `ServerHostOptions.HttpLane` instead of a configured `httpLane` section when the application
supplies its own handler and token store. The default (null) is cover-only.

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

`Handler` and `BearerTokenStore` are required. `LaneOptions` defaults to the lane defaults:
path `/api/stream`, packet size 16384, up to 4 concurrent lanes, outbound queue capacity 256 and write-batch target 256 KiB.
The host copies the path, packet-size, concurrency, queue and write-batch settings; when HttpLane is wired, Cover also opts the shared listener into 32 MiB HTTP/2 stream and 64 MiB connection receive windows. Cover-only serving leaves Kestrel's normal windows unchanged. `RequireHttps` must be true
and `OnLaneStartedAsync` must be null, because `HttpLaneSessionServer` owns that callback.
`AllowTls12Compatibility` with `HttpLane` is rejected; omit `HttpLane` to use the cover-only TLS 1.2
compatibility opt-in. Do not set both the options object and `httpLane` in config.

Programmatic `ServerHostHttpLaneOptions.BondOptions` opts into the experimental grouped host
instead of the ordinary single-lane composition. It accepts `LaneCount` values 2, 4 or 8; `LaneOptions`
must allow at least that many concurrent lanes, and the host sets the grouped-lane admission requirements.
The policy is forwarded unchanged: inbound window defaults are 8192 packets / 16 MiB (limits 65536 / 64 MiB),
`GapExpiryMs` defaults to 0 (strict fail-closed) and `RetireFailedLanes` is off. Setting a positive gap expiry
allows skips only of absent sequence numbers after expiry; enabling retirement also requires a positive gap
expiry and retires only a transport-failed or timed-out member while another lane remains healthy.
Authentication, protocol and caller-cancellation faults remain terminal; the last lane failure closes the bond.
Invalid policy is reported as `host.http_lane_options_invalid` (for example `$.httpLane.bondOptions` or
`$.httpLane.laneOptions.maxConcurrentLanes`) before certificate material is requested. `BondOptions` is not
available in the `httpLane` config document or CLI.

For a library-composed lane that wants both exits, assign a
`TcpUdpExitHttpLaneSessionHandler(tcpAuthorizer, tcpConnector, udpAuthorizer, udpConnector).HandleAsync`
method group to `ServerHostHttpLaneOptions.Handler`. The host treats that as caller-supplied policy
and never infers UDP permission from the TCP allowlist.

The host creates one `HttpLaneSessionServer` (or one `HttpLaneBondSessionServer` when `BondOptions` is set)
and passes its `Lane.TryHandleAsync` to Cover as the request preprocessor. It registers the supplied store as the singleton `IBearerTokenStore` and the
opaque bearer authentication services in the cover application. A request reaches `Handler` only
after an HTTPS HTTP/2 lane on TLS 1.3 has passed opaque bearer authentication and
`HttpLaneSessionServer` has created its `Ts1Session`. The handler receives that session, the lane
identity and a cancellation token; it is the application exit. Unauthenticated requests receive a
401 `Bearer` challenge and never invoke the handler. No h2c or TLS 1.2 fallback is enabled.

HTTP lane libraries cannot detect or disable server TLS 0-RTT. This host does not enforce an
early-data policy, so a deployment must reject 0-RTT or must not expose protected routes unless
early data is disabled at the host or front end.

In the library-composed path the caller owns the `IBearerTokenStore` (for example an
`InMemoryBearerTokenStore` issued through `BearerTokenService` for tests) and all token lifecycle.
The handler is responsible for destination authorization. The host does not mint, persist, log or
print bearer tokens in this path and does not expose them in status or diagnostics.

Bearer authentication happens when the lane request is admitted, and the bound credential is
revalidated while active. Built-in Auth stores signal committed local revocation, rotation and
device revocation. Every lane also polls `BearerTokenService.GetActiveAsync` at
`TokenRevalidationInterval` (default one second, allowed 50 ms to five minutes) and no later than
the token's expiry. A revoked, rotated, device-revoked, expired or missing credential hard-closes
the lane with `TokenInvalidated`; active-lane counts are released and the cover site keeps
serving. Custom stores without invalidation notifications and cross-process changes are detected by
polling rather than instantly. Store failures fail closed. A handler that blocks synchronous
cleanup can delay teardown; it remains responsible for additional authorization and cooperative
cancellation.

`HttpLaneEnabled`, `ActiveHttpLaneSessions` and `ActiveHttpLanes` expose safe composition and
activity state. For the grouped host, `HttpLaneGroupedEnabled`, `HttpLaneBondOptions`,
`PendingHttpLaneGroups` and the redacted `ActiveHttpLaneBondStatuses` snapshots expose it explicitly. Lane exceptions are confined to that lane and do not stop the cover site.
`StopAsync` and disposal stop and dispose lane sessions before Kestrel, and a failed listener start
disposes the lane server as part of rollback. There is no application-level traffic shutdown
semantics beyond disposal and the handler cancellation token. ACME is independent of the lane, and
the handler does not create a TUN device, firewall rule or VPN data plane.

Invalid opt-in settings fail before certificate material is requested or a listener is bound, with
`host.http_lane_handler_required`, `host.http_lane_bearer_token_store_required`,
`host.http_lane_options_invalid` (field paths identify the rejected setting),
`host.http_lane_tls12_conflict` or `host.http_lane_credential_store_unavailable`.
`ServerHostCheck.CheckAsync` applies the same validation.

### Library entry points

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
`ServerHostPlanBuilder`, `CertificateMaterialPolicy` and the default material provider implement the
fail-closed policy: validated config, then HTTP lane opt-in validation, then ACME or external-file
certificate material, then Cover option mapping. Errors carry `HostDiagnostic(Code, Path, Message)`
and stable `HostErrorCodes` constants; exception messages include only the exception type name,
not OS text or input values.

Certificate status, fingerprint, trust level, high-risk state, warnings and reload failures come
from Cover and remain visible through `host.CertificateStatus` and `GetStatus()`. Kestrel logs and
Cover warnings use the optional `LoggerFactory` or the default stderr logger.

## Security and boundaries

- **Not a VPN or full server.** There is no TUN device, firewall or WFP modification, account
  system, OS service or installer, GUI, general IP forwarding, tunnel integration or default VPN
  policy. The HTTP lane is an explicit authenticated exit path, not a full network stack.
- **HTTP/3 is not implemented and the native candidate is not wired here.** There is no HTTP/3
  listener, no h3 option, and no alternative protocol substituted for it. The standalone
  experimental `TsubasaSharp.MsQuic` library is not composed into ServerHost. HTTP/2 over TLS 1.3
  remains the only wired carrier for authenticated lanes.
- **TLS and certificate limits.** The configured lane requires TLS 1.3 exactly; no h2c or TLS 1.2
  fallback exists. The TLS 1.2 compatibility flag is for legacy or test use only and is not
  anti-detection eligible. Self-signed material is high risk and not publicly trusted.
- **ACME is not validated against public infrastructure.** No public CA, live DNS, real Cloudflare
  credential or public-port challenge has been exercised; local mock CAs and a throwaway local
  Pebble cover the verified paths. Do not apply for certificates on real nodes from these tests.
- **No runtime reload beyond certificates.** Configuration is loaded once; only certificate
  material can be reloaded. The Cover management status listener is not enabled. There is no
  watchdog or automatic restart.
- **Lane revalidation.** Revocation, rotation or expiry closes the lane; cross-process or custom
  store changes rely on polling. Deployments that accept TLS 0-RTT must reject early data or not
  expose protected routes.
- **Credentials stay local.** The token store is a single-host local directory, not a network
  service. Plaintext is shown once and is never recoverable from the digest-only store. Keep
  stdout, `--output` files, secret values and private key state private to the operator.

## Verification and current status

```bash
dotnet build src/TsubasaSharp.ServerHost/TsubasaSharp.ServerHost.csproj -c Release
dotnet test tests/TsubasaSharp.ServerHost.Tests/TsubasaSharp.ServerHost.Tests.csproj -c Release
```

Tests use synthetic certificates, loopback sockets, reserved documentation addresses and temporary
directories only. They cover configuration policy, secret seams, real Kestrel TLS loopback through
host APIs and a child CLI process, certificate reload, failure diagnostics and port release.
Configured-lane policy, missing or corrupt token-store startup failures and the credential CLI have
unit coverage. The HTTP lane's TLS 1.3 loopback path covers authentication, TS1 and TCP exit, and
an explicitly configured TCP plus UDP exit path with independent allowlists on one admitted
session where the TLS 1.3 gate is available. The lane requires TLS 1.3 and never substitutes TLS 1.2
or h2c; positive lane tests are skipped on Windows hosts whose Schannel cannot negotiate TLS 1.3 and
remain enabled on capable platforms such as Linux CI.

Tests also cover loopback HTTP-01 and TLS-ALPN-01 challenge responders, manual DNS-01 continuation
across host instances, explicit discard of stale pending state, and the Cloudflare DNS-01 path
through the real host provider with a fake Cloudflare HTTP API feeding a local mock CA. Additional
coverage includes real-time renewal of a short-lived synthetic certificate, shutdown of renewal
loops and challenge listeners, persistence of rate-limit backoff and failure counts, and lease
contention that keeps the old certificate while reporting `AlreadyRunning`. A throwaway local
Pebble validates the configured TLS-ALPN-01 responder; other coverage uses in-memory synthetic
certificates. No external service, real credential or production host is contacted. Live Windows
TLS 1.3 negotiation is not claimed from hosts where Schannel refuses it.

## Related documentation

- [TsubasaSharp.Config](../TsubasaSharp.Config/README.md) — server configuration schema.
- [TsubasaSharp.Cover](../TsubasaSharp.Cover/README.md) — cover modes and certificate sources.
- [TsubasaSharp.Auth](../TsubasaSharp.Auth/README.md) — bearer token store and revalidation.
- [TsubasaSharp.Acme](../TsubasaSharp.Acme/README.md) — ACME state and challenge machinery.
- [TsubasaSharp.HttpLane.Hosting](../TsubasaSharp.HttpLane.Hosting/README.md) — HTTP lane session host.
- [TsubasaSharp.Exit.Hosting](../TsubasaSharp.Exit.Hosting/README.md) — numeric TCP/UDP exit services.
- [Architecture](../../docs/en/architecture.md) and [documentation index](../../docs/en/index.md).
