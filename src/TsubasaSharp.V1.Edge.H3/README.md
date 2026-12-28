# TsubasaSharp.V1.Edge.H3

`h3-edge` is the Go sidecar for the independent Tsubasa-Sharp v1 implementation in progress. It owns one UDP socket and serves two HTTP/3 request classes on that same listener: an ordinary HTTP/3 reverse proxy to a controlled local site, and an authenticated TS1 extended CONNECT lane whose opaque payloads travel as RFC 9297 HTTP Datagrams over a locally authenticated, loopback-only Fabric IPC connection.

This Go module is an experimental HTTP/3 sidecar for the v1 rewrite. It is not production-ready and has not been security-audited or evaluated for performance or anti-detection properties. The included tests run on loopback with the quic-go client and a synthetic H3/SETTINGS-only client view; there is no cross-vendor client run, no load test and no real-network test. Repository CI runs its Go check script on Ubuntu.

The .NET 11 experimental Kestrel HTTP/3 Datagram/WebTransport path was evaluated separately and is not used here. Its server advertised draft codepoints instead of RFC 9297 `SETTINGS_H3_DATAGRAM` (`0x33`), so a standards-only client did not receive a standard Datagram lane. The chosen stack is [quic-go](https://github.com/quic-go/quic-go) v0.67.0 (MIT) pinned by `go.mod`/`go.sum`. The module speaks only HTTP/3 with ALPN `h3`: no draft codepoints, custom ALPN, DTLS or hand-written QUIC framing.

## Responsibilities and boundaries

- Ordinary HTTP/3 requests are reverse-proxied to exactly one configured cleartext HTTP/1.1 loopback origin. Method, Host, path, query, headers, request body and status/response headers are preserved as described in [PROTOCOL.md](PROTOCOL.md); hop-by-hop headers and inbound forwarding headers are handled by Go's `httputil.ReverseProxy` rewrite policy. Response flushing supports streaming, and request bodies are bounded. The origin is never selected from the request; a public client cannot use this proxy to reach an arbitrary local service.
- A TS1 request is an extended CONNECT (`:protocol ts1`) on the same connection. It is considered only when the client's HTTP/3 SETTINGS advertise `0x33`; otherwise it receives the same generic not-found response as other unsupported requests, with no authentication attempt or Fabric connection. The sidecar requires one syntactically valid `Authorization: Bearer ...` field and a signed challenge-plus-authenticate local introspection exchange with the controlled loopback h2c endpoint. The client proves knowledge of the per-launch local trust key and verifies the server's challenge before sending the credential. Only an active record with a valid subject, token id and single-use fabric capability opens a Fabric lane.
- Open lanes are periodically revalidated against the same signed local endpoint (default every 1 s, configurable `-revalidate-interval` 50 ms..5 min). One worker per verified subject/token group polls with the retained bearer; revocation, rotation, expiry, or any failure to confirm the token closes the affected lane(s) with `H3_REQUEST_CANCELLED` and Fabric CLOSE. A token-specific rejection closes every lane for that token; a transport/protocol failure closes every group. Revalidation issues no new capability. This is polling: detection is not an instantaneous revocation guarantee and the serialized introspection gate can delay a check; see [PROTOCOL.md](PROTOCOL.md) section 5.4.
- The Fabric dial then performs a mutual HMAC-SHA256 HELLO/CHALLENGE handshake and sends one authenticated OPEN carrying that capability. The listener verifies the capability is single-use, unexpired and bound to the OPEN subject/token before any lane handler runs. The bearer value never enters the Fabric link. This authenticates local peers that lack OS process isolation; it does not encrypt either loopback hop or close the same-user trust-boundary risk.
- After authentication, TS1 application payloads are opaque datagrams. quic-go handles the RFC 9297 quarter-stream-id variable-length integer; this sidecar neither constructs nor parses it and forwards only the application payload: HTTP/3 DATAGRAM payload to Fabric DATA frames, and Fabric DATA frames to `SendDatagram`. The sidecar never interprets TS1 bytes.
- All listeners are deliberately narrow: the public side is one UDP socket and the three dependencies (origin, introspection, Fabric) are literal loopback addresses validated at startup. The binary is a foreground process with static configuration and graceful SIGINT/SIGTERM shutdown.

The .NET bridge components are in [`TsubasaSharp.V1.H3Bridge`](../TsubasaSharp.V1.H3Bridge/README.md), which implements the signed introspection endpoint, shared `H3LocalTrust` state and Fabric listener over the existing bearer-token service. `TsubasaSharp.V1.H3Bridge.IntegrationHost` is the small test-only bridge fixture. The opt-in ServerHost composition in [`TsubasaSharp.V1.ServerHost`](../TsubasaSharp.V1.ServerHost/README.md) accepts either a strict server-config `h3` section or library `ServerHostOptions.H3` and launches this real child with a fresh trust key, a controlled loopback origin serving configured cover handlers, real Auth services and an adapter into the existing `Ts1Session` runtime. The configured `h3` form independently wires a file-backed bearer store and a default-deny TCP exit allowlist; an optional nested `h3.udpExit.allow` independently selects UDP exit on the same admitted session with its own allowlist authorizer and real socket connector. TCP permissions never authorize UDP. H3 UDP has handler-plan wiring tests only, not a real H3 child-to-UDP end-to-end run. The configured lane is not enabled unless the document explicitly contains `h3`. The server config is loaded once at process start, with no config reload. This remains a bounded integration candidate, not a production default or a completed application data plane. This Go module itself contains no certificate issuance, ACME client or .NET runtime implementation.

## Build and check

Requirements: Go 1.27.5 (pinned in `go.mod`); no C compiler or CGO is needed to build. The six linked modules are resolved from `go.sum` and are not vendored. Run these from this directory:

```sh
./build.sh          # CGO_ENABLED=0, -trimpath; writes bin/h3-edge (bin/h3-edge.exe on Windows)
./check.sh          # gofmt check, go vet ./..., go test ./... -count=1
go test ./... -count=1 -v
```

`build.sh` and `check.sh` honour `GO`, and otherwise use `go` from `PATH`. The default check uses an in-process signed local-introspection peer and synthetic Fabric handshake keys; it does not run the .NET test project. See [Tests and validated behavior](#tests-and-validated-behavior) for what those tests cover and the separately run cross-language check.

### Real .NET bridge integration check

With .NET SDK 11.0.101 available, `./integration.sh` builds the test-only `TsubasaSharp.V1.H3Bridge.IntegrationHost`, then runs `go test -tags integration ./internal/edge -run '^TestDotnetHost' -count=1 -v`, which executes both real cross-language tests. The host creates an ephemeral token/trust key, starts the real Kestrel h2c introspection endpoint and C# Fabric listener with the Auth library, and reports only synthetic connection data on a private pipe. The Go client is a real TLS 1.3 / QUIC / HTTP/3 quic-go client on loopback. Use `DOTNET=/path/to/dotnet ./integration.sh` on systems where dotnet is not on `PATH`; `GO` selects the Go tool. `H3_DOTNET` can override the .NET executable used by the Go test, and `H3_DOTNET_HOST` can point at an already built host DLL.

`TestDotnetHostTS1DatagramIntegration` covers an ordinary HTTP/3 GET, an unknown Bearer receiving the uniform 401 after signed introspection, a valid Bearer opening TS1 and echoing 1, 8, 1000 and 1200-byte datagrams through HTTP/3 -> Go -> Fabric -> the C# `OpenedLane` handler -> back, two simultaneous lanes with the same validated token using distinct single-use capabilities, and clean stream closure. `TestDotnetHostRevalidationRevokesRotatesAndExpiresActiveLane` runs at a 100 ms interval and drives the real .NET `BearerTokenService` over the host's private control pipe: `RevokeAsync` closes two open lanes and denies a new admission with 401; `RotateAsync` closes the old lane and rejects the old bearer while the new bearer opens and echoes; a short-lived token opens and echoes until its real expiry closes the lane and denies re-admission. Both are real TLS 1.3/QUIC/HTTP/3 quic-go clients against the real Go sidecar and C# introspection/Fabric components. They do not replace the unit suites, a security audit or production readiness.

### Real ServerHost composition check

With Go 1.27.5 and .NET SDK 11 available, run `./integration-serverhost.sh` from this directory.
It builds `h3-edge` and the synthetic `tests/TsubasaSharp.V1.ServerHost.H3Probe` Release executable,
then runs `go test -tags integration ./internal/edge -run '^TestServerHostH3RealProcessIntegration$' -count=1 -v`.
The probe is a child process driving the actual `ServerHost.CreateAsync`/`StartAsync`/dispose path
with the real `BearerTokenService`, `InMemoryBearerTokenStore`, signed introspection/Fabric
services, an injected handler and the existing TS1 server session runtime. Its ephemeral loopback
bearer is passed only over its private stdin/stdout pipe so the test can call the real
`BearerTokenService.RevokeAsync`/`RotateAsync` and issue a short-lived token. It is not a tracked
credential or production fixture. The test's real quic-go client verifies the exact leaf pin from
`ServerHost.CertificateStatus`, ALPN `h3`, TLS 1.3 with no 0-RTT, QUIC datagrams and an RFC-only
SETTINGS set. It reads the configured Welcome cover through ordinary HTTP/3, receives the uniform
401 for an unknown token, and opens two valid TS1 lanes whose PING datagrams produce matching
PONGs from the existing .NET runtime. It observes revocation closing both lanes, rotation closing
the old lane while its successor reconnects, and real time-based expiry closing another lane,
with re-admission denied by the real token service. It also checks handler counts and cleanup,
graceful child/host stop with TCP and UDP ports rebindable, and an occupied-UDP start failure
rolling back the already started TCP listener. `DOTNET`/`GO` override tool lookup and
`H3_DOTNET` overrides the .NET executable passed to the Go test. See the ServerHost README for
the exact launcher settings, bounds and residual risks.

`./integration-config.sh` is a second optional check for the configured path. It builds the actual
ServerHost CLI plus the probe and runs `go test -tags integration ./internal/edge -run
'^TestServerHostH3ConfigRealProcessIntegration$' -count=1 -v`. The probe loads a generated strict
`ServerConfig` with the `h3` section through the real config parser and `ServerHost.CreateAsync`; it
does not inject an H3 handler or bypass config validation. The real quic-go client reads the
configured cover through HTTP/3, is denied without a token, sends two TS1 flows (using peer-initiated
even reliable-flow ids) that echo through actual loopback TCP exit sockets allowed by the configured
CIDR/port rule, and sees a real token revocation close the lanes, TCP sockets and re-admission. It
also checks stop/port release and that the real CLI `check-config` accepts the file and rejects
`--tls12-compatibility` with `host.h3_tls12_conflict`. The script uses the same `GO`, `DOTNET`, and
`H3_DOTNET` overrides as the other checks. It requires built/operator output only under ignored build
directories; no helper binary is committed.

## Run

```sh
export H3_EDGE_LOCAL_TRUST_KEY='<43-character canonical base64url of a fresh 32-byte random key>'
./bin/h3-edge \
  -listen 127.0.0.1:4433 \
  -cert /path/to/test-fullchain.pem \
  -key /path/to/test-private-key.pem \
  -origin http://127.0.0.1:8080 \
  -introspect http://127.0.0.1:8081/introspect \
  -fabric 127.0.0.1:9000
```

`H3_EDGE_LOCAL_TRUST_KEY` is required in the environment: 43 characters of canonical unpadded base64url encoding of 32 non-zero random bytes. There is no default or flag for it. Generate one fresh key per launch and deliver the same key to the .NET introspection endpoint and Fabric listener (`.NET H3LocalTrust.FromBase64Url` or byte constructor). Do not put a real key in shell history, scripts, logs or repository files. A missing, padded or malformed key fails startup. `-h` names the environment requirement.

The certificate, key and the origin, introspection and Fabric addresses are required. Direct CLI invocation is for diagnostics and isolated experiments; A strict optional `h3` section in ServerConfig or `ServerHostOptions.H3` is an opt-in .NET composition that supplies scoped loopback services, a fresh per-launch key and these files. Use a test/operator-issued certificate valid for the names/IPs clients dial; the binary never generates a certificate. `-listen 0.0.0.0:4433` or `[::]:4433` binds one wildcard UDP socket for a public endpoint; an empty host such as `:4433` is also accepted. The address must be an IP literal. This process never listens on TCP, so any TCP HTTP/1.1 or HTTP/2 cover is a separate service on another socket. Do not bind another QUIC stack to the same UDP port: this process is the only owner of that port.

The origin must be a controlled literal-loopback HTTP endpoint (127.0.0.0/8 or ::1); the introspection endpoint and Fabric must also be on literal loopback addresses. They are plaintext local interfaces. The local trust key authenticates the edge to the two .NET endpoints and authorizes single-use Fabric capabilities, but does not encrypt these hops: a local principal able to read the key, environment or process memory, or capture loopback traffic, is inside the residual trust boundary. Keep these interfaces off public networks and do not share the host with untrusted users. The certificate and key are read once at startup; replace and restart to rotate. SIGINT or SIGTERM stops admission, closes tracked QUIC connections with `H3_NO_ERROR`, joins lane goroutines, releases the UDP socket and closes idle origin/auth connections. With `-shutdown-on-eof`, closing stdin requests the same graceful shutdown; EOF after the supervisor has died releases the socket rather than leaving an orphan. Startup failures are printed without secrets and exit with status 1.

### Flags and environment

| Flag or variable | Default | Meaning |
| --- | --- | --- |
| `H3_EDGE_LOCAL_TRUST_KEY` | required (environment) | Canonical unpadded base64url of 32 non-zero random bytes; shared per-launch key authenticating both loopback hops. Never a flag. |
| `-listen` | `127.0.0.1:4433` | Single UDP listen address, IP literal and port (port `0` requests an ephemeral port; the chosen address is logged). |
| `-cert` | required | PEM TLS 1.3 certificate chain. |
| `-key` | required | PEM private key matching the certificate. |
| `-origin` | required | Controlled loopback HTTP origin for the ordinary HTTP/3 reverse proxy. |
| `-introspect` | required | Controlled loopback h2c URL for signed challenge and Bearer introspection. |
| `-fabric` | required | Controlled loopback TCP address of the per-lane Fabric adapter. |
| `-max-connections` | 64 | Concurrent admitted QUIC connections. |
| `-max-proxy-requests` | 128 | Concurrent ordinary reverse-proxy requests. |
| `-max-auth-requests` | 32 | Concurrent bearer introspection requests. |
| `-max-lanes` | 32 | Concurrent authenticated TS1 lanes. |
| `-revalidate-interval` | 1s | Polling interval for revalidating every open TS1 lane's bearer. Zero selects 1s; accepted range 50ms..5min. |
| `-shutdown-on-eof` | false | Close stdin to request the same graceful shutdown as SIGINT/SIGTERM. Used by the ServerHost launcher; manual runs keep running until a signal. |
| `-max-incoming-streams` | 64 | Client-initiated bidirectional streams allowed per connection by QUIC transport parameters. |
| `-max-datagram-payload` | 1200 | TS1 application payload bound in bytes; also placed in the Fabric OPEN record. |
| `-max-request-body` | 1 MiB (1048576) | Ordinary request body bound in bytes. |
| `-idle-timeout` | 30s | QUIC maximum idle timeout. |
| `-handshake-timeout` | 5s | QUIC handshake idle timeout. |
| `-log-level` | info | `debug`, `info`, `warn` or `error`; text logs go to stderr. |

Zero numeric values choose the documented default; negative values are rejected. Validated ceilings are: connections 1024, proxy requests 1024, auth requests 512, lanes 512, incoming streams 512, datagram payload 2048 (the Fabric frame maximum), request body 64 MiB, idle timeout 5m, handshake timeout 30s. Timeouts must be at least 1s. `-h` prints the flag summary and the key environment requirement.

Fixed bounds include: HTTP/3 request header bytes 16 KiB; 10 s header read window; QUIC stream receive windows 64 KiB initial / 256 KiB maximum; connection receive window 256 KiB initial / 1 MiB maximum; 16 incoming unidirectional streams; 3 s origin dial timeout; 10 s origin response-header timeout; 32 KiB origin response headers; 3 s combined introspection timeout; a 3 s Fabric TCP connect timeout plus a separate 3 s post-connect handshake/OPEN deadline; 15 s TCP keepalive on origin and Fabric connections. The signed h2c exchange uses 32-byte nonces/proofs, a 5 s single-use challenge (one outstanding per HTTP/2 connection), a 30 s default single-use Fabric capability (1 s to 5 min), and at most 4096 pending challenges / 1024 unredeemed capabilities per .NET trust object. The Go Fabric connection sets a separate 3 s write deadline on each DATA frame after OPEN, so a stalled local peer cannot hold a revalidation fence indefinitely. Revalidation retains one bearer value per active verified token group in memory (a Go string; clearing drops the reference but does not explicitly zeroize its immutable backing bytes, and it is never logged or forwarded to Fabric) and sends at most one signed exchange per group per interval through the same serialized introspection client. Counts are bounded by semaphores and transport limits; there is no process-wide heap accounting. The Go introspection client's gate serializes exchanges, so `-max-auth-requests` is an admission bound, not parallel introspection throughput.

## Tests and validated behavior

`internal/edge/harness_test.go` creates a self-signed ECDSA P-256 certificate in a temporary directory, an in-process signed h2c introspection peer, a synthetic loopback HTTP origin and a loopback Fabric handshake peer, then runs a real TLS 1.3 / QUIC / HTTP/3 quic-go client against a bound `edge.Server`. Only synthetic tokens, ephemeral local trust keys, RFC 5737/3849 documentation addresses and loopback are used.

- **HTTP/3 transport**: the server SETTINGS parsed by the client advertise datagram `0x33` and extended CONNECT enabled, with no additional/draft settings; ALPN is `h3`; QUIC datagram support is negotiated both ways; a wrong ALPN offer fails the handshake. Server 0-RTT is disabled and TLS session tickets are disabled; a client with a session cache and 0-RTT enabled never resumes or uses 0-RTT.
- **Ordinary cover proxy**: GET/POST bodies and headers, Host and query preservation, spoofed forwarding headers removed, origin status/headers preserved, first streamed response bytes delivered before the origin completes, known-length and unknown-length request-body limits, 413 without forwarding an over-limit declared body, 504 on origin header timeout, 502 on unavailable origin, and 503 when the proxy request slots are exhausted.
- **Authentication and denial paths**: missing, malformed, oversized or duplicate `Authorization` values and wrong schemes return one uniform 401 without calling introspection or Fabric. The signed local client refuses wrong keys, verifies server challenges before sending the credential, serializes exchanges, and never includes the credential in errors. Syntax-valid unknown, inactive, unavailable and malformed-backend cases fail closed (401 for negative decisions; 503 for unavailable/invalid backend), never dial Fabric, do not leak the credential into response bodies or logs, and leave the connection usable. Slot limits for introspection and lanes return a uniform 503. Go tests cover missing/wrong/tampered local proofs client-side; the C# bridge unit suite covers local rejection and token-service failures against the real endpoint, and the tagged Go/.NET integration check covers a valid signed exchange and an unknown-token 401.
- **TS1 lane**: a client that offers HTTP/3 datagrams but does not advertise `0x33` gets 404 before introspection or Fabric. A valid Bearer completes the signed exchange, obtains a one-time fabric capability, completes the Fabric keyed handshake and forwards `sub`/`jti` in the authenticated OPEN subject/token fields. Client-to-Fabric and Fabric-to-client datagrams of 1, 8, 1000, 1100 and 1200 bytes round-trip exactly and in order on loopback. Empty and above-limit client datagrams are dropped without ending the lane; a chained-limits test sends a Fabric frame within the configured 2048-byte limit but too large for the QUIC layer and observes it skipped while a later sentinel arrives. A Fabric DATA frame above the lane's OPEN limit fails the lane. Client FIN cleans up the Fabric connection with CLOSE; Fabric CLOSE ends the client response stream cleanly; client stream bytes fail the lane with `H3_REQUEST_CANCELLED` and release its slot; a replacement lane then works. The separate tagged integration test covers real C# capability redemption, datagram echo and concurrent lanes as described above.
- **Lifecycle**: the connection cap rejects an extra connection with `H3_EXCESSIVE_LOAD` while the admitted connection remains usable; server Close ends an active lane, sends Fabric CLOSE, joins and releases the UDP port for rebinding; Close is idempotent; configuration validation covers defaults, IPv6 loopback/wildcard forms, invalid addresses, ranges and ceilings. Fabric tests cover missing/wrong trust, a wrong server proof preventing capability disclosure, wrong-key/capability peers, handshake/OPEN rejections and shutdown. The C# bridge unit suite covers signed local proof vectors, challenge/capability expiry and bounds, connection binding, single-use redemption, wrong subject/token and handler isolation.

Go tests also cover open-lane revalidation: four lanes of one token are all closed after the in-process introspection peer starts rejecting it, slots are released for replacements, an introspection outage closes a lane, and a stalled outage invalidates two distinct token groups without waiting one full timeout per queued group. The Fabric suite includes a blocked-peer regression proving a DATA write returns a bounded timeout. The tagged integration test exercises real .NET revocation, rotation and expiry as described above. The C# bridge tests cover the signed three-field revalidate response with no capability, inactive/revoked/rotated/expired rejection, and revalidate proof-domain separation. The tests are not a security audit and do not measure throughput, tail latency, datagram loss under congestion, memory under adversarial load, anti-detection properties or behavior against a different QUIC/HTTP/3 implementation. The race detector was not run on the Windows host. See [PROTOCOL.md](PROTOCOL.md) for the exact contracts and error mappings.

## Observability, privacy and known gaps

- Application logs are structured `slog` text on stderr. At debug level the only per-lane fields are a random 32-hex lane id and a generic outcome; warnings name only the failing dependency. Request paths, query strings, headers, bearer tokens, subjects, token ids, local trust keys, capabilities, nonces and peer addresses are not logged by this module. Response bodies are fixed generic strings and never reflect input.
- qlog is **off**: no `Tracer` is installed on the QUIC configuration, so no qlog files are produced or written. The quic-go `http3.Server` logger is explicitly discarded, so library-side diagnostics do not go to stderr; only this module's own `slog` logger is configured. There is no capture toggle, log redaction pipeline or packet-capture feature in this slice. If capture is added later it must remain opt-in and redacted; that is not implemented or tested here.
- Bearer values are held in request memory and sent over h2c on loopback only after the edge has verified the endpoint's keyed challenge reply. The sidecar checks `Bearer` syntax but never parses the token and never writes a bearer value into Fabric. Authenticated Fabric OPEN carries the introspected `sub`/`jti`, a random lane id, the payload limit and a single-use 32-byte capability; the capability is authorization for one lane, not a bearer token. Loopback links and environment-delivered keys are not encrypted and are not an OS process identity; local principals with the key or process access stay inside the residual trust boundary. Q-009 is mitigated, not fully closed.
- Admission authentication happens once per TS1 stream before Fabric capability redemption and HTTP 200. There is no per-datagram re-authentication, token cache or capability persistence; open lanes are instead polled by bounded signed revalidation (section 5.4 of PROTOCOL.md). The bearer value is retained only in the active per-token group, cleared when the last lane leaves, and never logged or sent to Fabric. Closing the lane, closing the connection, the idle timeout or server shutdown ends it. A failed or timed-out introspection exchange never falls back to the old unauthenticated contract and revalidation fails closed. This polling is not proof of instantaneous revocation: an already-admitted datagram may still be delivered near detection, and serialized introspection load can extend detection beyond one interval.
- The opt-in ServerHost composition is implemented and tested as described above. `serve` and `check-config` enable it only when the loaded document contains an `h3` section (`httpLane` alone still does not enable HTTP/3); it is not the default host, and it has no post-start child liveness watchdog or automatic restart. The Go module itself does not implement HTTP/1.1 or HTTP/2 cover traffic, ACME or certificate hot reload into a running child; multiple origins, introspection endpoints or Fabric targets; public-origin reverse proxy; UDP proxying other than authenticated TS1; connection migration controls beyond library defaults; metrics/tracing; load shedding beyond the listed slots; a cross-platform release build; or a performance/anti-detection evaluation. The static listener is one UDP port only.
- A Fabric peer that violates the frame contract may get a TCP reset instead of an orderly CLOSE, because the connection can be closed with unread bytes. This fails the lane and does not affect other lanes.

## Layout and governance

| Path | Contents |
| --- | --- |
| `cmd/h3-edge/main.go` | Flag parsing, required trust-key environment loading, logger, signal/stdin-EOF handling and process lifecycle. |
| `integration-serverhost.sh` | Optional real ServerHost probe plus real Go child/client integration check. |
| `integration-config.sh` | Optional config-driven ServerHost/CLI plus real Go child/client/TCP-exit integration check. |
| `internal/edge/` | Single-socket `Server`, HTTP/3 handler, cover reverse proxy, TS1 auth/lane code, limits, integration tests. |
| `internal/introspect/` | Sidecar h2c signed-challenge introspection client with single-use capability handling. |
| `internal/localtrust/` | Domain-separated HMAC-SHA256 proofs, strict nonce/proof/capability encoding and synthetic vectors. |
| `internal/fabric/` | Strict local frame codec, keyed HELLO/CHALLENGE handshake, authenticated OPEN validation and lane connection. |
| `PROTOCOL.md` | Public HTTP/3 behavior, local trust/introspection contract and authenticated Fabric wire contract. |
| `licenses/`, `THIRD-PARTY-NOTICES.md`, `SBOM.md`, `sbom.cdx.json` | Provenance, license texts and the dependency inventory for the six linked Go modules. |
| `build.sh`, `check.sh`, `integration.sh` | Local build, default verification and optional real .NET bridge integration entry points. |

TsubasaSharp.V1.Edge.H3 is part of Tsubasa-Sharp and is distributed under AGPL-3.0-only; see the repository root `LICENSE`. Third-party modules retain their own licenses; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
