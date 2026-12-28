# TsubasaSharp.V1.Edge.H3

`h3-edge` is the Go sidecar for the independent Tsubasa-Sharp v1 implementation in progress. It owns one UDP socket and serves two HTTP/3 request classes on that same listener: an ordinary HTTP/3 reverse proxy to a controlled local site, and an authenticated TS1 extended CONNECT lane whose opaque payloads travel as RFC 9297 HTTP Datagrams over a local, loopback-only Fabric IPC connection.

This Go module is an experimental HTTP/3 sidecar for the v1 rewrite. It is not production-ready and has not been security-audited or evaluated for performance or anti-detection properties. The included tests run on loopback with the quic-go client and a synthetic H3/SETTINGS-only client view; there is no cross-vendor client run, no load test and no real-network test. Repository CI runs its Go check script on Ubuntu.

The .NET 11 experimental Kestrel HTTP/3 Datagram/WebTransport path was evaluated separately and is not used here. Its server advertised draft codepoints instead of RFC 9297 `SETTINGS_H3_DATAGRAM` (`0x33`), so a standards-only client did not receive a standard Datagram lane. The chosen stack is [quic-go](https://github.com/quic-go/quic-go) v0.67.0 (MIT) pinned by `go.mod`/`go.sum`. The module speaks only HTTP/3 with ALPN `h3`: no draft codepoints, custom ALPN, DTLS or hand-written QUIC framing.

## Responsibilities and boundaries

- Ordinary HTTP/3 requests are reverse-proxied to exactly one configured cleartext HTTP/1.1 loopback origin. Method, Host, path, query, headers, request body and status/response headers are preserved as described in [PROTOCOL.md](PROTOCOL.md); hop-by-hop headers and inbound forwarding headers are handled by Go's `httputil.ReverseProxy` rewrite policy. Response flushing supports streaming, and request bodies are bounded. The origin is never selected from the request; a public client cannot use this proxy to reach an arbitrary local service.
- A TS1 request is an extended CONNECT (`:protocol ts1`) on the same connection. It is considered only when the client's HTTP/3 SETTINGS advertise `0x33`; otherwise it receives the same generic not-found response as other unsupported requests, with no authentication attempt or Fabric connection. The sidecar then requires one syntactically valid `Authorization: Bearer ...` field and delegates the decision to a controlled loopback h2c introspection endpoint. Only an active record with a valid subject and token id opens a Fabric lane.
- After authentication, TS1 application payloads are opaque datagrams. quic-go handles the RFC 9297 quarter-stream-id variable-length integer; this sidecar neither constructs nor parses it and forwards only the application payload: HTTP/3 DATAGRAM payload to Fabric DATA frames, and Fabric DATA frames to `SendDatagram`. The sidecar never interprets TS1 bytes.
- All listeners are deliberately narrow: the public side is one UDP socket and the three dependencies (origin, introspection, Fabric) are literal loopback addresses validated at startup. The binary is a foreground process with static configuration and graceful SIGINT/SIGTERM shutdown.

The .NET introspection endpoint and the .NET Fabric lane adapter are separate integration work. This module contains only the Go sidecar, the sidecar-side h2c client, and the local frame codec. It does not contain an HTTP/2 or HTTP/1.1 public cover listener, certificate issuance, an ACME client or a .NET adapter.

## Build and check

Requirements: Go 1.27.5 (pinned in `go.mod`); no C compiler or CGO is needed to build. The six linked modules are resolved from `go.sum` and are not vendored. Run these from this directory:

```sh
./build.sh          # CGO_ENABLED=0, -trimpath; writes bin/h3-edge (bin/h3-edge.exe on Windows)
./check.sh          # gofmt check, go vet ./..., go test ./... -count=1
go test ./... -count=1 -v
```

`build.sh` and `check.sh` honour `GO`, and otherwise use `go` from `PATH`. Last local validation (2026-12-27, Windows, Go 1.27.5, quic-go v0.67.0, loopback only): `check.sh` passed; `internal/edge` passed 23 top-level tests in 2.116 s, `internal/fabric` in 0.432 s, and `internal/introspect` in 1.334 s. An earlier `go test ./internal/edge -count=3` passed in 6.780 s. The race detector was not run on the Windows host. See the test list below for what those tests do and do not cover.

## Run

```sh
./bin/h3-edge \
  -listen 127.0.0.1:4433 \
  -cert /path/to/test-fullchain.pem \
  -key /path/to/test-private-key.pem \
  -origin http://127.0.0.1:8080 \
  -introspect http://127.0.0.1:8081/introspect \
  -fabric 127.0.0.1:9000
```

All five endpoint flags and both PEM files are required. Use a test/operator-issued certificate valid for the names/IPs clients dial; the binary never generates a certificate. `-listen 0.0.0.0:4433` or `[::]:4433` binds one wildcard UDP socket for a public endpoint; an empty host such as `:4433` is also accepted. The address must be an IP literal. This process never listens on TCP, so any TCP HTTP/1.1 or HTTP/2 cover is a separate service on another socket. Do not bind another QUIC stack to the same UDP port: this process is the only owner of that port.

The origin must be a controlled literal-loopback HTTP endpoint (127.0.0.0/8 or ::1); the introspection endpoint and Fabric must also be on literal loopback addresses. They are plaintext and are trusted-host interfaces: keep them off public interfaces and do not share the host with untrusted users. The certificate and key are read once at startup; replace and restart to rotate. SIGINT or SIGTERM stops admission, closes tracked QUIC connections with `H3_NO_ERROR`, joins lane goroutines, releases the UDP socket and closes idle origin/auth connections. Startup failures are printed without secrets and exit with status 1.

### Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `-listen` | `127.0.0.1:4433` | Single UDP listen address, IP literal and port (port `0` requests an ephemeral port; the chosen address is logged). |
| `-cert` | required | PEM TLS 1.3 certificate chain. |
| `-key` | required | PEM private key matching the certificate. |
| `-origin` | required | Controlled loopback HTTP origin for the ordinary HTTP/3 reverse proxy. |
| `-introspect` | required | Controlled loopback h2c URL that validates the opaque `Authorization` header. |
| `-fabric` | required | Controlled loopback TCP address of the per-lane Fabric adapter. |
| `-max-connections` | 64 | Concurrent admitted QUIC connections. |
| `-max-proxy-requests` | 128 | Concurrent ordinary reverse-proxy requests. |
| `-max-auth-requests` | 32 | Concurrent bearer introspection requests. |
| `-max-lanes` | 32 | Concurrent authenticated TS1 lanes. |
| `-max-incoming-streams` | 64 | Client-initiated bidirectional streams allowed per connection by QUIC transport parameters. |
| `-max-datagram-payload` | 1200 | TS1 application payload bound in bytes; also placed in the Fabric OPEN record. |
| `-max-request-body` | 1 MiB (1048576) | Ordinary request body bound in bytes. |
| `-idle-timeout` | 30s | QUIC maximum idle timeout. |
| `-handshake-timeout` | 5s | QUIC handshake idle timeout. |
| `-log-level` | info | `debug`, `info`, `warn` or `error`; text logs go to stderr. |

Zero numeric values choose the documented default; negative values are rejected. Validated ceilings are: connections 1024, proxy requests 1024, auth requests 512, lanes 512, incoming streams 512, datagram payload 2048 (the Fabric frame maximum), request body 64 MiB, idle timeout 5m, handshake timeout 30s. Timeouts must be at least 1s. `-h` prints the flag summary.

Fixed bounds are: HTTP/3 request header bytes 16 KiB; 10 s header read window; QUIC stream receive windows 64 KiB initial / 256 KiB maximum; connection receive window 256 KiB initial / 1 MiB maximum; 16 incoming unidirectional streams; 3 s origin dial timeout; 10 s origin response-header timeout; 32 KiB origin response headers; 3 s introspection timeout; 3 s Fabric dial and OPEN write; 15 s TCP keepalive on origin and Fabric connections. Counts are bounded by semaphores and transport limits; there is no process-wide heap accounting.

## Tests and validated behavior

`internal/edge/harness_test.go` creates a self-signed ECDSA P-256 certificate in a temporary directory, an h2c introspection server, a synthetic loopback HTTP origin and a loopback Fabric listener, then runs a real TLS 1.3 / QUIC / HTTP/3 quic-go client against a bound `edge.Server`. Only synthetic tokens (`test-valid-token` and similar), RFC 5737/3849 documentation addresses and loopback are used.

- **HTTP/3 transport**: the server SETTINGS parsed by the client advertise datagram `0x33` and extended CONNECT enabled, with no additional/draft settings; ALPN is `h3`; QUIC datagram support is negotiated both ways; a wrong ALPN offer fails the handshake. Server 0-RTT is disabled and TLS session tickets are disabled; a client with a session cache and 0-RTT enabled never resumes or uses 0-RTT.
- **Ordinary cover proxy**: GET/POST bodies and headers, Host and query preservation, spoofed forwarding headers removed, origin status/headers preserved, first streamed response bytes delivered before the origin completes, known-length and unknown-length request-body limits, 413 without forwarding an over-limit declared body, 504 on origin header timeout, 502 on unavailable origin, and 503 when the proxy request slots are exhausted.
- **Authentication and denial paths**: missing, malformed, oversized or duplicate `Authorization` values and wrong schemes return one uniform 401 without calling introspection or Fabric. Syntax-valid unknown, inactive, unavailable and malformed-backend cases fail closed (401 for negative decisions; 503 for unavailable/invalid backend), never dial Fabric, do not leak the credential into response bodies or logs, and leave the connection usable. Slot limits for introspection and lanes return a uniform 503.
- **TS1 lane**: a client that offers HTTP/3 datagrams but does not advertise `0x33` gets 404 before introspection or Fabric. A valid Bearer opens a lane and forwards `sub`/`jti` as Fabric OPEN subject/token id. Client-to-Fabric and Fabric-to-client datagrams of 1, 8, 1000, 1100 and 1200 bytes round-trip exactly and in order on loopback. Empty and above-limit client datagrams are dropped without ending the lane; a chained-limits test sends a Fabric frame within the configured 2048-byte limit but too large for the QUIC layer and observes it skipped while a later sentinel arrives. A Fabric DATA frame above the lane's OPEN limit fails the lane. Client FIN cleans up the Fabric connection with CLOSE; Fabric CLOSE ends the client response stream cleanly; client stream bytes fail the lane with `H3_REQUEST_CANCELLED` and release its slot; a replacement lane then works.
- **Lifecycle**: the connection cap rejects an extra connection with `H3_EXCESSIVE_LOAD` while the admitted connection remains usable; server Close ends an active lane, sends Fabric CLOSE, joins and releases the UDP port for rebinding; Close is idempotent; configuration validation covers defaults, IPv6 loopback/wildcard forms and invalid addresses, ranges and ceilings.

The tests are not a security audit and do not measure throughput, tail latency, datagram loss under congestion, memory under adversarial load, anti-detection properties or behavior against a different QUIC/HTTP/3 implementation. See [PROTOCOL.md](PROTOCOL.md) for the exact contracts and error mappings.

## Observability, privacy and known gaps

- Application logs are structured `slog` text on stderr. At debug level the only per-lane fields are a random 32-hex lane id and a generic outcome; warnings name only the failing dependency. Request paths, query strings, headers, bearer tokens, subjects, token ids and peer addresses are not logged by this module. Response bodies are fixed generic strings and never reflect input.
- qlog is **off**: no `Tracer` is installed on the QUIC configuration, so no qlog files are produced or written. The quic-go `http3.Server` logger is explicitly discarded, so library-side diagnostics do not go to stderr; only this module's own `slog` logger is configured. There is no capture toggle, log redaction pipeline or packet-capture feature in this slice. If capture is added later it must remain opt-in and redacted; that is not implemented or tested here.
- Bearer values are held only in request memory and forwarded verbatim to introspection over h2c on loopback; the sidecar checks the `Bearer` syntax but never parses the token and never writes it to Fabric OPEN. The OPEN record carries only the introspected `sub`/`jti` identities, a random lane id and the payload limit. Do not expose the loopback interfaces to other hosts.
- Authentication happens once, before Fabric dial and before HTTP 200. There is no per-datagram re-authentication, no live revocation of an open lane and no token cache. Closing the lane, closing the connection, the idle timeout or server shutdown ends it.
- Not implemented in this module: the .NET introspection endpoint and .NET Fabric adapter; HTTP/1.1 or HTTP/2 cover traffic; ACME/certificate reload; multiple origins, introspection endpoints or Fabric targets; public-origin reverse proxy; UDP proxying other than authenticated TS1; connection migration controls beyond library defaults; metrics/tracing; load shedding beyond the listed slots; or a cross-platform release build. The static listener is one UDP port only.
- A Fabric peer that violates the frame contract may get a TCP reset instead of an orderly CLOSE, because the connection can be closed with unread bytes. This fails the lane and does not affect other lanes.

## Layout and governance

| Path | Contents |
| --- | --- |
| `cmd/h3-edge/main.go` | Flag parsing, logger, signal handling and process lifecycle. |
| `internal/edge/` | Single-socket `Server`, HTTP/3 handler, cover reverse proxy, TS1 auth/lane code, limits, and integration tests. |
| `internal/introspect/` | Sidecar h2c introspection client and tests. |
| `internal/fabric/` | Strict local frame codec, OPEN validation and lane connection, with tests. |
| `PROTOCOL.md` | Public HTTP/3 behavior and the local introspection/Fabric contracts. |
| `licenses/`, `THIRD-PARTY-NOTICES.md`, `SBOM.md`, `sbom.cdx.json` | Provenance, license texts and the dependency inventory for the six linked Go modules. |
| `build.sh`, `check.sh` | Local build and verification entry points. |

TsubasaSharp.V1.Edge.H3 is part of Tsubasa-Sharp and is distributed under AGPL-3.0-only; see the repository root `LICENSE`. Third-party modules retain their own licenses; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
