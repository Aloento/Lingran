# TsubasaSharp.ServerHost

A bounded development host slice that turns an explicit, strictly validated `ServerConfig` into a real
Kestrel HTTPS `CoverServer`. It adds configuration loading, certificate-material policy, secret
resolver seams and a `serve` / `check-config` executable; it is not a complete product host. It can
also compose one explicit, authenticated HTTP lane on the same public HTTPS listener. A strict optional
`httpLane` section wires that lane to a bounded authenticated TCP exit and an operator-managed token
file; the default remains cover-only. An explicit nested `udpExit` policy can additionally opt the same
lane into the separate bounded UDP exit. An optional `h3` section, or the library-only `ServerHostOptions.H3`
setting, can compose a Go quic-go HTTP/3 sidecar with its own token store and bounded TCP exit policy
(and its own explicit `udpExit` opt-in when needed).
The CLI has no H3 switch, but `serve` and `check-config` honor an explicit `h3` section in the file.

## Commands

```text
TsubasaSharp.ServerHost serve --config <server.json> [host options]
TsubasaSharp.ServerHost check-config --config <server.json> [host options]
TsubasaSharp.ServerHost token issue --store <directory> --label <label> [--lifetime-days <1-90>] [--output <file>]
TsubasaSharp.ServerHost token list --store <directory>
TsubasaSharp.ServerHost token revoke --store <directory> --id <token-id>
TsubasaSharp.ServerHost token rotate --store <directory> --id <token-id> [--lifetime-days <1-90>] [--output <file>]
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

## Operator token commands

`token` subcommands manage local bearer credentials with the existing `TsubasaSharp.Auth`
`BearerTokenService` and `JsonFileBearerTokenStore`; they are not a login center or an account system.
`--store` must be one fully qualified, dedicated local directory path. `token issue` initializes that
explicit directory if needed and tightens it to owner-only access; `list`, `revoke` and `rotate` require
an existing directory. The store is for one host's local filesystem, not a shared or network store.
Use a non-sensitive `--label`; `--id` is the token identifier shown by `issue`, `list` and `rotate`.
The lifetime defaults to 30 days when omitted and `--lifetime-days` accepts 1 through 90. A successful
`revoke` invalidates the credential; an unknown or already revoked id exits 1. A successful `rotate`
invalidates the old credential (its `replacedBy` relation is shown by `list`) and issues its successor.

`issue` and `rotate` display the new opaque bearer token on stdout once, together with a once-only
note, unless `--output <file>` is supplied. That file must have an absolute path and must not already
exist: the CLI creates a new file with Unix mode 0600, or a protected Windows ACL for the current
user and built-in Administrators/LocalSystem, writes the token and flushes it, and never prints the
plaintext. On a write or permission failure it exits 1, attempts to remove the new file, and revokes
the just-issued credential so the undelivered secret does not remain usable. An existing output path
is rejected before issuance. On success, stdout only confirms that the requested protected file was
written. A lost plaintext cannot be recovered from the digest-only `bearer-tokens.json` snapshot;
issue or rotate another credential.

The store contains SHA-256 token digests and lifecycle metadata, never a token in plaintext. The
CLI passes no token through argv or config; the plaintext is never included in error output. Keep
stdout and any `--output` file private to the operator, and do not log tokens from a client. A running
`serve` process notices revocation, rotation or expiry through its credential revalidation poll (default
one second) and closes the lane. Usage errors exit 2 and operational failures exit 1; `token --help`
shows the exact options.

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

## HTTP lane hosting and TCP/UDP exit

There are two explicit ways to host one TS1 lane beside the cover site: a strict `httpLane` section in
`ServerConfig`, which wires the built-in authenticated TCP exit (plus UDP exit only when explicitly opted
in), or the library `ServerHostOptions.HttpLane`
composition point with a caller-supplied handler and store. Do not set both: `ServerHost.CreateAsync`
rejects the combination. The default is cover-only.

### Configured authenticated TCP exit, with optional UDP exit

Add the optional `httpLane` member to the server document. It requires all three members except the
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

Use real absolute paths in a document. `path` is optional and defaults to `/api/stream`; when present it
must begin with `/` and contain no query, fragment, backslash or control character. The lane is on the
same HTTPS listener and certificate as the cover site. `tokenStoreDirectory` must be an existing,
readable absolute directory when `serve` or `check-config` runs; these commands do not create a missing
store. Use `token issue --store` with that same dedicated directory first. An unreadable or corrupt
store, a non-absolute path or a missing directory fails `ServerHost.CreateAsync` / `ServerHostCheck`
before certificate material is requested or any listener is bound.

The `allow` allowlist is mandatory and must have no implicit or wildcard default. It accepts 1 through 32
rules, each with a numeric canonical CIDR (no host bits set, prefix length not 0, IPv4 or IPv6) and a
non-empty `ports` array of up to 64 distinct TCP ports in 1 through 65535. Duplicate CIDRs and ports are
rejected. A CIDR permits only the listed destination ports, and a destination must match both an address
in the prefix and a listed port; unmatched destinations are denied. Only numeric destination IP addresses
are accepted by the TCP exit protocol: there is no domain lookup or DNS path, and the address is
authorized before any connector or socket attempt. UDP exit is optional and independently default-deny.
Add a nested `udpExit` member inside `httpLane` with its own required `allow` list in the same strict
CIDR/port shape (for example `"udpExit": { "allow": [ { "cidr": "127.0.0.1/32", "ports": [8444] } ] }`).
Omitting `udpExit` keeps the TCP-only behavior. UDP destinations are authorized only by this nested
list: ports in `allow` never authorize UDP, and ports in `udpExit.allow` never authorize TCP. Unknown
members inside `udpExit` (including tuning fields) and a missing `allow` are rejected.

With `httpLane` present, `ServerHost.CreateAsync` opens the existing digest-only
`JsonFileBearerTokenStore`, reads it, and composes the TCP policy from `allow` using
`HttpLaneTcpExitAllowlistAuthorizer` and the real `SocketTcpExitConnector`. Without `udpExit` that is the
`TcpExitHttpLaneSessionHandler`. With `udpExit` it instead uses `TcpUdpExitHttpLaneSessionHandler` with
that TCP policy plus `HttpLaneUdpExitAllowlistAuthorizer` built solely from `udpExit.allow` and the real
`SocketUdpExitConnector`. Both single-use services are constructed before either accepts flows on the
one admitted `Ts1Session`; TCP uses reliable-bytes flows and UDP uses the existing UDP exit protocol over
TS1 unreliable messages. Authentication is the existing
opaque bearer flow from `TsubasaSharp.Auth` and the same `HttpLaneSessionServer` hosting path: only an
HTTPS HTTP/2 lane on TLS 1.3 that passed bearer authentication reaches the handler. The configured lane
requires TLS 1.3: combining `httpLane` with `--tls12-compatibility` (or
`ServerHostOptions.AllowTls12Compatibility`) is rejected before a listener starts. The platform TLS 1.3
limitations described under Certificate material still apply.

The handler serves TS1 reliable-bytes flows using the existing `TcpExitProtocol` request (numeric address
and port), refuses denied destinations through the protocol, and relays bytes only after a successful
upstream connection. It uses the service defaults: at most 64 concurrent exit flows per authenticated
lane, 5 seconds to read a request header, 10 seconds for the upstream connect, 5 seconds for cleanup and
16 KiB relay buffers. When `udpExit` is present, the UDP service accepts existing UDP exit protocol
flows on TS1 unreliable messages using `UdpExitServiceOptions` defaults, sends numeric datagrams only
to destinations allowed by `udpExit.allow`, and stays bound to that same authenticated session. If
either service exits, is cancelled, is disposed or faults, both are cancelled and awaited. No new
protocol, allow-all fallback or open relay is introduced; these are separately opt-in transports.
`httpLane` never puts H3 lanes behind its allowlist or path. H3 is independently selected by its own
`h3` section or `ServerHostOptions.H3`; its bearer store and exit allowlists are separate and are never
inherited from `httpLane`.

Startup validation is fail-closed, with no handler, store or permission fallback. In addition to the
ordinary config diagnostics, a rejected configured lane reports `host.http_lane_credential_store_unavailable`
for an unusable store, `host.http_lane_tls12_conflict` for the TLS 1.2 conflict, `host.http_lane_options_invalid`,
or the library-required-handler/store diagnostics. `ServerHostCheck.CheckAsync` runs the same plan and
store read but binds no listener. Once started, a revoked, rotated, expired or otherwise invalidated
credential hard-closes that lane; a denied destination never reaches the connector. There is no runtime
switch to an open proxy, a direct or domain-name connector, a less restrictive authorizer or an
unauthenticated application handler. The separate public cover site continues to serve.

### Library-composed HTTP lane

Set `ServerHostOptions.HttpLane` instead of a configured `httpLane` section when the application supplies
its own handler and token store. The default (`null`) is cover-only.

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
cover-only TLS 1.2 compatibility opt-in. Do not set both the options object and `httpLane` in config.

For a library-composed lane that wants both exits without a configured `httpLane`, assign a
`TcpUdpExitHttpLaneSessionHandler(tcpAuthorizer, tcpConnector, udpAuthorizer, udpConnector).HandleAsync`
method group to `ServerHostHttpLaneOptions.Handler`; the host treats it as caller-supplied policy and
never infers UDP permission from the TCP allowlist. A library H3 host can call the same handler's
`RunAsync` from its own `ServerHostH3Options.Handler`.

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

In this library-composed path the caller owns the `IBearerTokenStore` (for example an
`InMemoryBearerTokenStore` issued through `BearerTokenService` for tests) and all bearer token lifecycle;
the library handler is also responsible for any destination authorization. The host does not mint,
persist, log or print bearer tokens in this path and does not expose them in status or diagnostics.
Do not log caller-issued secrets either.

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
`host.http_lane_options_invalid` (field paths identify the rejected setting),
`host.http_lane_tls12_conflict` or `host.http_lane_credential_store_unavailable` for the configured
lane's unusable store. `ServerHostCheck.CheckAsync` applies the same validation.

## HTTP/3 sidecar hosting

HTTP/3 is off by default. An optional `h3` section in `ServerConfig`, or the library
`ServerHostOptions.H3` setting, starts the externally built `TsubasaSharp.Edge.H3` executable as a
child and exposes a second public transport for the same cover content plus the authenticated TS1
endpoint. The child owns the only HTTP/3 UDP socket. Kestrel's experimental HTTP/3 Datagram API is
not used. The CLI has no separate H3 flag: `serve` and `check-config` honor an explicit `h3` section in
the supplied file. This is integration evidence, not a production or security qualification.

### Configured HTTP/3 TS1/TCP or TCP/UDP exit

Add an optional `h3` member with an operator-built executable and an explicit TCP exit allowlist (an optional nested `udpExit` can opt the same H3 lane into the separate UDP exit):

```json
"h3": {
  "edgeExecutablePath": "/absolute/path/to/h3-edge",
  "listenerId": "primary",
  "port": 0,
  "tokenStoreDirectory": "/srv/tsubasa/example-h3-tokens",
  "allow": [
    { "cidr": "127.0.0.1/32", "ports": [8443] }
  ]
}
```

`edgeExecutablePath`, `listenerId`, `tokenStoreDirectory` and `allow` are required; `port` is optional
and defaults to `0`. Zero reuses the selected listener's numeric TCP port on UDP; `1..65535` selects
that fixed UDP port. `listenerId` must name a configured listener whose bind is a literal IP address.
`edgeExecutablePath` must be an existing fully qualified file path; the host never searches `PATH`,
downloads or bundles the helper. `tokenStoreDirectory` must already exist and contain a readable
`JsonFileBearerTokenStore` snapshot; a missing, unreadable or corrupt store fails before certificate
material is requested or a socket is bound. `check-config` runs the same plan and store read without
binding.

The `allow` member uses the same strict rules as `httpLane.allow`: 1–32 numeric canonical CIDRs,
each with 1–64 distinct destination TCP ports in 1..65535, default-deny, no wildcard or domain name.
Without `udpExit`, the configured `h3` path runs `TcpExitHttpLaneSessionHandler` with
`HttpLaneTcpExitAllowlistAuthorizer` and `SocketTcpExitConnector`; only after the H3 signed local
authentication and TS1 session admission can a numeric TCP flow reach that handler. If `udpExit`
(same required nested `allow` shape) is present, it instead uses `TcpUdpExitHttpLaneSessionHandler`
with that TCP policy plus the independent `HttpLaneUdpExitAllowlistAuthorizer` and real
`SocketUdpExitConnector` on the admitted H3 `Ts1Session`. `h3.allow` never authorizes UDP and
`h3.udpExit.allow` never authorizes TCP. There is no application echo and no built-in VPN policy. `httpLane` and `h3` may both appear,
but each has its own token store object, allowlist, transport and credential instance. Selecting the
same existing `tokenStoreDirectory` is the explicit way to use the same persisted token records on
both paths; each path applies its own allowlist, and neither allowlist is shared or inherited. Omit
`h3` for the previous cover-only default. Supplying both `h3` in the file and `ServerHostOptions.H3`
is rejected with `host.h3_options_invalid`.

### Library-composed HTTP/3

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

The config-driven path additionally reports `host.h3_credential_store_unavailable` for an unusable
store directory. Its settings are strict: unknown or duplicate members and wrong types fail config
parsing. The config schema does not expose connection/lane/datagram/revalidation tuning; it uses the
documented defaults, and `port` is the only optional tuning field. This slice does not validate a
helper executable by running it before startup; a missing executable, early child exit or listener
collision is reported as `host.h3_startup_failed` with best-effort rollback of the started host; a
missing or non-file helper path instead fails planning with `host.h3_options_invalid`.
Configuration is loaded once per process; use a new host to pick up changed H3 settings. The same
TLS 1.3 snapshot, no-0-RTT, ACME exclusion and private-key temporary-file residuals described here
apply to configured H3.

Config-driven tests are `ServerH3ConfigTests` (strict model, round-trip and validation),
`ServerHostH3ConfigurationTests` (real handler/store mapping, plan propagation and conflicts) and
`TestServerHostH3ConfigRealProcessIntegration` via `./integration-config.sh` from the Edge.H3
directory. The tagged test drives `ServerHost.H3Probe config <file>` and the real CLI `check-config`
with an actual `ServerConfig` file, the real Go `h3-edge` child, real bearer-token store/service,
real TCP exit allowlist and connector, and a real quic-go client. It covers configured cover GET,
unknown-token 401, valid bearer TS1 flows echoing over real loopback TCP exit connections, real
revocation closing lanes and sockets and denying re-admission, stop cleanup and TCP/UDP port release,
and CLI acceptance plus TLS-1.2 conflict rejection. That H3 integration exercises TCP exit only. These
are bounded local checks, not UDP exit (H3 UDP opt-in is covered by handler-plan wiring tests only),
throughput, public-network, ACME or production qualification.

On a sidecar startup/listener collision failure, the host disposes the H3 services and origin,
stops any ACME/HTTP-lane work started by this attempt, and stops the Cover listener, then throws a
sanitized `ServerHostStartException` with `host.h3_startup_failed`. On `StopAsync` or disposal it
first closes the child's stdin and waits up to 5 seconds, then kills the child process tree if
needed, stops the private servers and origin and best-effort removes the temp directory. Ordered
host teardown also stops the HTTP lane and public cover. There is no post-start child liveness
monitor, automatic restart, certificate/config reload, or guarantee that cleanup exceptions
inside this best-effort H3 teardown are surfaced. A child crash after readiness is not currently
reflected by `H3Enabled`/`BoundH3Port`.

Tests: `tests/TsubasaSharp.ServerHost.Tests/H3OptionsTests.cs` covers option validation and
opt-in behavior. `tests/TsubasaSharp.ServerHost.H3Probe` is a synthetic loopback executable
driving the actual `ServerHost` with real Auth services and the existing TS1 runtime. The Go
`TestServerHostH3RealProcessIntegration` launches it from
`src/TsubasaSharp.Edge.H3/integration-serverhost.sh` and uses a real standards-only quic-go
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
- The configured `httpLane` and `h3` sections compose the bounded authenticated TS1 exits described
  above. TCP exit is always enabled by the top-level `allow`; UDP exit is separately opt-in through
  `udpExit.allow` and independently default-deny. The library-composed HTTP lane and HTTP/3 sidecar
  still require a caller-supplied handler (the library compositor can supply both exits). No exit
  allowlist applies to another path, and none of these slices is a VPN data plane or includes a TUN, firewall modification, user/account system, OS
  service/installer, GUI, general IP forwarding or tunnel integration. No real node, public
  certificate or credential is needed.
- No configuration hot reload. Only certificate material can be reloaded; this host slice does
  not build a full certificate-reload control protocol beyond Cover's status/source API.
- The management HTTP status listener from Cover is not enabled; public mode handlers are wired
  exactly through the validated cover section.
- Tests use synthetic certificates, loopback sockets, RFC 2606/5737 placeholders and temporary
  directories only. They cover config policy, secret seams, real Kestrel TLS loopback through
  host APIs and through a child CLI process, reload, failure diagnostics and port release.
  No external service, real credential or production host is contacted. Configured-lane policy,
  missing/corrupt token-store startup failures and the local credential CLI have unit coverage;
  `ServerHostHttpLaneTcpExitEndToEndTests.cs` covers the TLS 1.3 loopback Auth/TS1/TCP-exit path
  and a configured TCP plus UDP exit path on the same session on platforms where the TLS 1.3 gate is
  enabled. The latest recorded all-green CI is 56bfff3: all five jobs in both push and pull-request workflows and both privacy gates succeeded. Its predecessor 743c182 passed all five jobs in both workflows and both privacy gates; fab6c1d recorded the named positive TCP plus UDP exit test passing on both Ubuntu and Windows with a test-only lifecycle fixture. Configured H3 UDP opt-in has plan-level handler wiring tests only, with no real H3 child-to-UDP end-to-end evidence or performance/AD/UDP TUN claim.
- The opt-in lane requires TLS 1.3 exactly. Its positive real-host tests are skipped on local Windows 10 Schannel, which cannot negotiate TLS 1.3, and remain enabled on TLS 1.3-capable platforms such as Ubuntu CI. No test substitutes TLS 1.2 or h2c for the lane handshake. The fab6c1d run recorded the named positive test `ServerHostHttpLaneTcpExitEndToEndTests.Configured_http_lane_tls13_serves_tcp_and_udp_exit_on_one_session_with_independent_policies_and_releases_port` passing on both Ubuntu and Windows with a test-only lifecycle fixture; that fixture uses wildcard Bind before and after close and does not query the OS listener list. Configured H3 UDP opt-in has plan-level handler wiring tests only; no real H3 child-to-UDP end-to-end evidence exists. When a UDP OPEN timeout expires, UdpExitService makes one final receive check before reporting Timeout. That check calls a queued TS1 receive operation; it can wait behind an earlier actor operation for at most CleanupTimeout, and its own deadline cancels the queued receive only if the actor has not started it. If the deadline cancels the check or it returns no message, the outcome is Timeout; once the actor has started the check, its committed result is awaited and processed like any other accepted flow. A message sent only after the deadline when the actor is available receives Timeout. This is bounded cleanup, not interruptibility of an already committed actor operation.

## Verify

```sh
dotnet build src/TsubasaSharp.ServerHost/TsubasaSharp.ServerHost.csproj -c Release
dotnet test tests/TsubasaSharp.ServerHost.Tests/TsubasaSharp.ServerHost.Tests.csproj -c Release
# From src/TsubasaSharp.Edge.H3, with Go 1.27.5 and .NET SDK 11 available:
./integration-serverhost.sh
```
