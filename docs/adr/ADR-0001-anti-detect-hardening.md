# ADR-0001: Anti-detection hardening of QUIC-STREAM/1

- **Status:** Slice A accepted and implemented; Slices B–C implemented behind the explicit opt-in `profile: http3Exit` (default remains `legacyV0`; H3 anti-detection/speed-gate qualification is not claimed)
- **Date:** 2026-12-29
- **Scope:** server-side thin QUIC profile (`Lingran.QuicStreams`, `Lingran.ServerHost`, `Lingran.Cover`, `Lingran.Config`) and its client profile
- **Inputs:** `tmp/v1.0.0-run/reports/anti-detect-gap-baseline.md` (independent baseline audit), `tmp/v1.0.0-run/spec/carriers/quic-stream.md`, `tmp/v1.0.0-run/decisions/thin-quic-stream.md`, and the measured upstream comparators documented in the audit (U2 `-look quic`, U1 `-obfs`). No upstream code was copied.

## 1. Context

The validated v0 profile is a dedicated QUIC v1 + TLS 1.3 listener with a single ALPN, `ts1-quic-stream/1`, beside a separate Kestrel HTTPS cover listener. Its wire is intentionally small and its behaviour is fully documented in [the QuicStreams README](../../src/Lingran.QuicStreams/README.md).

The independent audit concluded that v0 is *not demonstrated* as anti-detection-capable: a public active prober can distinguish it from an ordinary HTTPS/HTTP-3 site without knowing any secret. The highest-leverage observations were:

| Rank | Gap | Baseline observation | Effort / wire impact |
| :--- | :--- | :--- | :--- |
| 1 | No real HTTP/3 cover on the QUIC port | ALPN `h3` is refused with TLS `no_application_protocol` (`0x178`); only `ts1-quic-stream/1` is offered; no H3 SETTINGS, GET, 404, static or mirror cover exists on UDP | Large; replaces the public carrier framing (wire-breaking) |
| 2 | Unauthenticated admission oracles | Malformed stream-0 input closes with `0x1003`; wrong canonical bearer gets an application byte `0x01` then close `0x1001`; fixed 5 s header / 10 s auth timers; the custom ALPN itself is an oracle | Wire-breaking in v0; largely removed as a consequence of rank 1 |
| 3 | Library/TLS fingerprint | MsQuic/OpenSSL ClientHello (1220 B Initial, 290 B hello, PN length 4, OpenSSL cipher/extension order and transport parameters); unsupported version gets a 35-byte Version Negotiation with a five-version list including reserved values; random 64-byte UDP datagrams sometimes receive 43–48-byte stateless-reset-like replies | Not fixable through the MsQuic wrapper; needs a license-compatible native TLS/QUIC spike |
| 4 | Transport/session normalization | Windows, idle timeout, stream limits and UDP max datagram size are visible in transport parameters | Medium; some knobs need P/Invoke |
| 5 | Certificate/SNI lifecycle and port parity | Certificate was copied once at startup; no SNI selection (arbitrary SNI receives the same cover certificate); cover TCP and QUIC UDP use different ports; no `Alt-Svc` | Small to medium, C# implementable; Slice A closes the rotation half |
| 6 | Traffic shaping | Not measured yet | Needs capture harness first |
| 7 | Library-level cleanup | 1200 B Initial, packet-number length, Version Negotiation list | Upstream library work |

Upstream's strongest documented anti-detection modes are U2 `-look quic` (a captured Chrome ClientHello split across two 1250 B Initials and non-password flights forwarded to a real HTTP/3 site so an active prober completes a handshake and sees the real site certificate) and U1 `-obfs` (UDP keystream with no fixed bytes, silent on garbage, bad auth and replays). The earlier speed comparison used upstream's weakest no-`obfs`, no-`look` mode; any future claim must compare against U2 first and U1 second.

### Constraints

- v0 remains the frozen pin and default for the ongoing A1 speed gate. Slice A is wire-neutral for LegacyV0; Slices B–C are implemented as the explicit opt-in `profile: http3Exit` rather than replacing the default listener, so LegacyV0 stays byte-compatible until rollout sign-off.
- No other-language implementation code and no upstream code is copied. C# P/Invoke is allowed only for library-level gaps.
- v0 semantics that are part of the validated contract stay intact: ALPN `ts1-quic-stream/1`; stream-0 `TS1Q` bearer admission and byte replies; later bidi streams carrying the `TcpExitProtocol` 9/21-byte open header, `[1, TcpExitStatus]` reply and raw relay; half-close; close codes `0x1001`–`0x1005`; 0-RTT disabled and RFC 9221 DATAGRAM opt-in and disabled by default (the separate optional thin UDP exit path, never enabled for this TCP-only profile unless explicitly configured on both peers).
- The public QUIC port must not offer a custom ALPN, custom TLS alert, application close code or fixed application timer to a client that has not proved knowledge of a bearer token.

## 2. Decision

1. **Slice A (implemented now, wire-neutral):** live certificate rotation for new QUIC handshakes via a per-handshake certificate source, and a repeatable local active-probe acceptance test that records the frozen v0 baseline as JSON. Details in §3.
2. **Slice B–C (implemented as opt-in `profile: http3Exit`; default remains `legacyV0`):** provide an **HTTP/3 exit profile** on the public cover endpoint. One HTTP/3 request is one TCP exit flow; authentication is an ordinary `Authorization` header inside the H3 request (standard bearer scheme); every unauthenticated or invalid request is served by the real cover pipeline. The 9/21-byte open header and 2-byte `[1, TcpExitStatus]` prefix stay byte-identical inside the H3 request/response body. Details in §4–§6.
3. **Rank 2 is not attempted as a standalone v0 patch.** Hiding v0's admission oracle while still offering only `ts1-quic-stream/1` leaves the largest oracle (ALPN and ClientHello) in place and would change v0's documented wire without producing an indistinguishable endpoint. It is delivered by the H3 profile instead (§5).
4. **Rank 5 port/certificate parity is implemented as part of the H3 profile**, because moving v0's admission oracle onto the public port 443 would make detection worse. §6 specifies the H3-mode config validation, same-port TCP/UDP binding, `Alt-Svc`, certificate selection and rotation.
5. **Ranks 3, 4, 6 and 7 remain separate follow-up spikes.** This ADR defines the interfaces and acceptance checks they must plug into but does not decide on a native TLS library, transport-parameter overrides or traffic shaping.

## 3. Slice A — wire-neutral live certificate rotation and probe harness (implemented)

### 3.1 API and behaviour

| Surface | Change |
| :--- | :--- |
| `QuicStreamServerCertificate` (`src/Lingran.QuicStreams/QuicStreamServerCertificate.cs`) | Immutable carrier for a leaf certificate with private key, an optional `SslStreamCertificateContext`, and a lowercase SHA-256 fingerprint computed over `RawData`. It fails fast when the certificate has no private key. |
| `QuicStreamServerOptions.CertificateSource` (`src/Lingran.QuicStreams/QuicStreamServerOptions.cs`) | `Func<CancellationToken, ValueTask<QuicStreamServerCertificate>>?`. When set it replaces the static `ServerCertificate`/`ServerCertificateContext` for validation and connection setup. `WithServerCertificate` still copies it; the internal `WithCertificateSource` copies all options and clears the static pair. |
| `QuicStreamSessionServer` (`src/Lingran.QuicStreams/QuicStreamSessionServer.cs`) | `ConnectionOptionsCallback` now resolves connection options through a `ConnectionOptionsProvider`: static options are built once when no source exists; otherwise the source is awaited per new handshake and the built `MsQuicServerConnectionOptions` is cached under a lock by certificate fingerprint. A new fingerprint builds new options; the listener's `ConditionalWeakTable` then caches the corresponding native configuration. Previous options/configurations stay referenced by established native connections. |
| `QuicStreamServerHost.CurrentCertificateFingerprint` | Reports the certificate currently selected for *new* QUIC handshakes (prefers the cover host's atomic snapshot fingerprint). |
| `QuicStreamServerHost.ReloadCertificateAsync(CancellationToken)` | Delegates to the cover host's reload. On success the same new certificate snapshot is used by the cover HTTPS listener and by the next QUIC handshake. On failure the previous cover snapshot and QUIC certificate stay active. |
| `QuicStreamServerHost.StartAsync` | Starts the cover host first, creates a `CoverCertificateSource`, resolves the initial certificate fail-closed, and starts the QUIC listener with the source. The source clones leaf and chain certificates lazily on fingerprint change and keeps every clone it ever created alive until the host is disposed, so an in-flight handshake cannot observe a disposed certificate. |

Disposal order is QUIC listener first, then the certificate clones, then the cover host. Startup failure disposes any started listener, source and cover host before rethrowing.

### 3.2 Wire and state impact

- **Wire:** none. ALPN, TLS/QUIC versions, stream layout, admission frame/replies, flow headers/status, close codes, timers and transport parameters are unchanged. The v0 pin remains valid for the A1 speed gate.
- **State:** new per-listener certificate source state (current fingerprint, owned certificate clones) and a one-entry connection-options cache keyed by fingerprint. Existing connections negotiate once and keep their certificate and options. Reload swaps the atomic cover snapshot; a failed reload is a no-op.
- **Operational:** configuration still requires a restart for changes; only certificate material can now rotate live. SNI-based selection is not introduced (arbitrary SNI still receives the same cover certificate, which matches what the cover TCP listener does and is intentional until rank 3/5 SNI handling is designed).

### 3.3 Local probe/capture acceptance harness

`tests/Lingran.ServerHost.Tests/AntiDetectProbeAcceptanceNativeTests.cs` starts the real composed `QuicStreamServerHost` (cover Kestrel HTTPS + native thin listener) on ephemeral loopback ports and replays the active-probe matrix from the audit:

1. TLS handshake with ALPN `h3`;
2. unsupported QUIC version probe and parsing of the Version Negotiation reply;
3. three random 64-byte UDP datagrams with reply length/hex recorded when a reply arrives;
4. TCP connect to the QUIC UDP port;
5. TLS 1.3 HTTP/1.1 GET on the cover TCP port where the host OS can act as a TLS 1.3 client (Windows 10 Schannel cannot, so it records the shared cover certificate fingerprint and an explicit skip reason);
6. malformed HTTP on admission stream 0 and expected close `0x1003`;
7. canonical-length wrong bearer and expected byte `0x01` plus close `0x1001`;
8. mismatched SNI (`other.example`) and expected shared cover certificate fingerprint.

The test asserts the current frozen v0 outcomes so an accidental wire change fails CI, and it writes a machine-readable JSON report when `LINGRAN_ANTI_DETECT_PROBE_REPORT` is set. `scripts/v1/anti-detect-probe.ps1` wraps the native-gated invocation. Raw packet capture (`pktmon`/WinPcap) requires elevation and remains optional; the JSON report plus test assertions are the repeatable local acceptance check.

### 3.4 Slice A evidence (Windows 10 x64, .NET 11, MsQuic 2.6.5 OpenSSL x64)

- Rotation native test: new QUIC handshakes see the replacement certificate; an established connection keeps relaying through its existing stream; cover `CertificateStatus.Sha256Fingerprint` and `CurrentCertificateFingerprint` update; a failed reload keeps the replacement; the old and new certificate leave the cover TCP status consistent (TCP TLS 1.3 handshake assertion is skipped on Windows 10 Schannel).
- Probe baseline recorded in `tmp/anti-detect/probe-report.json` (ignored local artifact): `h3` ALPN → `HandshakeFailure` transport error `0x178`; unsupported version → 35-byte VN with versions `0x9a6afa1a, 0x6b3343cf, 0x00000001, 0xabcd0000, 0xff00001d`; random UDP → 46-byte reply, silence, 48-byte reply; TCP on UDP port → `TimeoutException`; malformed admission → close `0x1003`; wrong bearer → `0x01` then close `0x1001`; mismatched SNI → handshake succeeds with the same cover cert fingerprint.
- Unit suite and build results are recorded in §8.

## 4. Slice B–C — HTTP/3 exit profile on the public cover endpoint (implemented as opt-in `profile: http3Exit`)

### 4.1 Target state

The public server endpoint is an ordinary HTTPS site that also speaks HTTP/3:

- Kestrel binds HTTP/1.1 + HTTP/2 over TCP and HTTP/3 over UDP on the **same address and port** for every public cover listener.
- TLS ALPN offers `h3` (and Kestrel's standard HTTP/2/HTTP/1.1 ALPNs on TCP). The public UDP endpoint never offers `ts1-quic-stream/1`.
- Unauthenticated clients get the configured cover site (`welcome`, `static` or `mirror`), HTTP/3 `SETTINGS`, QPACK, normal 404/405/static responses, normal Kestrel timeouts and normal HTTP/3 error codes. There is no custom application protocol state before authentication.
- Authenticated clients send ordinary HTTP/3 requests to the same endpoint. Each exit flow is one `POST` request with the `Authorization` header carrying the standard bearer scheme plus the canonical token, and the existing `TcpExitProtocol` open header at the start of the request body. The response body starts with the existing two-byte `[1, TcpExitStatus]` and continues with raw relay bytes.
- Certificate handling uses one shared `CertificateManager` snapshot for TCP and UDP; live reload rotates new handshakes on both and leaves existing connections alone.

### 4.2 Why one H3 request per flow

| Option | Assessment |
| :--- | :--- |
| Custom secondary stream layout on the H3 connection (stream 0 admission, extra bidi streams as flows) | Reintroduces an unauthenticated stream-0 oracle and requires distinguishing H3 request streams from tunnel streams. Rejected. |
| WebTransport / extended CONNECT | Additional extensions and SETTINGS an active prober can enumerate; .NET/Kestrel client/server support is less mature than plain H3. Rejected for the first slice. |
| Plain HTTP/3 request per exit flow with header auth | Every client-initiated stream is a real H3 request; unauthenticated streams are handled by the standard H3/cover pipeline; no new extensions; HTTP/3 flow control, QPACK and error handling are stock Kestrel. Chosen. |

### 4.3 Server data flow

1. Kestrel HTTPS endpoint runs `HttpProtocols.Http1AndHttp2AndHttp3` on every public cover listener. HTTP/3-specific listener options disable 0-RTT and do not enable WebTransport or HTTP/3 datagrams.
2. The cover middleware pipeline runs in front of the normal cover site. It handles the tunnel path only when all of these hold: request protocol is HTTP/3; method/content-type match the tunnel request; an `Authorization` header carrying the canonical bearer token is present and `BearerTokenService` authenticates it against the configured token store. Headers/body length are bounded before any token comparison.
3. If any condition fails (including missing, wrong-length, revoked, expired or wrong bearer, or a malformed tunnel body on an unauthenticated request), the middleware calls `next(context)` and the request is handled by the cover pipeline exactly as on a cover-only host. No special status, header, trailer, body or connection close is produced.
4. After successful authentication, the request occupies one flow slot (`MaxConcurrentFlowsPerConnection` on that H3 connection, `MaxConcurrentFlows` globally, `MaxConcurrentSessions` counting H3 connections with at least one authenticated flow). Capacity exhaustion for an authenticated request is reported inside the response with the existing `[1, LimitExceeded]` body status; HTTP status stays `200`. Unauthenticated requests never see tunnel capacity handling.
5. The server reads exactly 9 (IPv4) or 21 (IPv6) bytes of `TcpExitProtocol` open header from the request body, authorizes through `ITcpExitAuthorizer` (unchanged allow rules) and dials through `ITcpExitConnector` (unchanged socket connector and `ConnectTimeout`). No exit dial or flow bytes happen before authentication.
6. On `Success`, the response starts with HTTP `200`, `Cache-Control: no-store`, content type `application/octet-stream`, then the two status bytes `[1, 0]`, then relay bytes. On non-success, the response body is exactly `[1, TcpExitStatus]`, then the server completes the response and cancels the request-body pump (no exit traffic is forwarded). This keeps `TcpExitProtocol` statuses and half-close behaviour identical to v0.
7. Pipelined request-body bytes after the open header are buffered only after authentication and forwarded after the dial succeeds; on non-success they are discarded. Client FIN completes the request body and calls `Shutdown(SocketShutdown.Send)` on the exit socket; target EOF completes the response body. Resetting/cancelling the H3 request stream aborts the exit socket; an exit socket I/O error resets the response stream so the client observes a failure rather than clean EOF.
8. HTTP-level failures after authentication (for example an invalid request body before the open header is complete) use standard ASP.NET Core results: `400 Bad Request` or a stream abort, never a custom QUIC application close code. Authenticated flows may use Kestrel request-body read cancellation and the shared connection idle timeout; there is no tunnel-specific 5 s header timer, 10 s auth timer or connection close `0x1001`–`0x1005`.

### 4.4 HTTP/3 wire details

| Item | Slice B–C behaviour |
| :--- | :--- |
| ALPN | `h3` only on UDP. TCP keeps `h2` and `http/1.1`. |
| QUIC version | QUIC v1 from Kestrel's QUIC transport. Library-level VN list and stateless-reset behaviour stay whatever the approved MsQuic runtime does (rank 3/7). |
| H3 SETTINGS/QPACK | Generated and parsed by Kestrel's standard HTTP/3 implementation. No custom SETTINGS or extensions are needed. |
| Request | `POST <tunnel path>`; headers: `:method POST`, `:scheme https`, `:authority <server name>`, `:path <configured cover/tunnel path>`, `authorization: <bearer scheme + canonical token>`, `content-type: application/x-ts1-exit`, `x-lingran-exit: 1`; body = 9/21-byte `TcpExitProtocol` open header + TCP payload. |
| Response (authenticated) | `:status 200`, `content-type: application/octet-stream`, `cache-control: no-store`; body = `[1, TcpExitStatus]` + TCP payload. |
| Response (unauthenticated/invalid) | Whatever the cover pipeline returns for the same method/path/headers on a cover-only host. The tunnel-specific headers do not change the fallback response. |
| Tunnel path | Derived from the configured cover site like any other path (default `/`). It does not need to be secret; a prober without a valid bearer gets only the cover response. Invalid-auth fallback must be a literal `next(context)` call so header ordering and body are byte-for-byte the cover-only behaviour. |
| Status mapping | `Success=0`, `Denied=1`, `ConnectionRefused=2`, `Timeout=3`, `ConnectFailed=4`, `LimitExceeded=5`, `InvalidRequest=6`, `Unavailable=7` — unchanged. |
| Error/reset mapping | Client aborts and exit I/O errors become H3 request/response stream resets/cancellations; client maps a reset or missing 2-byte prefix before clean EOF to an exit I/O failure, never a clean EOF. |
| Idle/timeouts | Kestrel/QUIC connection idle timeout (shared with cover) and Kestrel request header/body limits. No per-tunnel auth/header close timers. `ConnectTimeout` still bounds the exit dial. |
| QUIC transport params | Kestrel's QUIC transport defaults for the H3 endpoint, not the thin profile's custom receive windows/limits; rank 4 can tune them later. `MaxConcurrentFlows*` remain application-level HTTP request concurrency limits. |
| 0-RTT / datagrams | 0-RTT disabled; H3 datagrams/WebTransport not enabled. |

### 4.5 Configuration and public API changes

| Model | Change |
| :--- | :--- |
| `ServerQuicStreamConfig` (`src/Lingran.Config/ServerQuicStreamModels.cs`) | Add `Profile` (`QuicStreamProfile`): `LegacyV0` when omitted, `Http3Exit` opt-in. Strict JSON readers/writers reject unknown fields; older binaries reject `profile` and fail closed instead of silently ignoring it. `TokenStoreDirectory`, `Allow`, flow limits and tuning remain. In `Http3Exit`, `bind`/`port` must match one entry of `ServerConfig.Listeners`; the token store and allow list are still required. `MaxConcurrentSessions` counts H3 connections with at least one authenticated flow. |
| `ClientQuicStreamConfig` | Add the same `Profile` enum for the single configured carrier profile; `LegacyV0` default. Mixed-profile clients need separate client configs/hosts (acceptable for the first slice; a per-node profile is a later additive change). |
| `CoverListenerOptions` / `CoverServerOptions` | Explicit HTTP/3 opt-in via `EnableHttp3`; `QuicStreamServerHost` enables it on the configured cover listener in `Http3Exit`. Cover-only mode stays HTTP/1.1+2. `CoverServerStatus.HttpProtocols` reports `HTTP/3` alongside HTTP/1.1 and HTTP/2. |
| `QuicStreamServerHost` | In `Http3Exit`, compose cover Kestrel with HTTP/3 enabled and register `Http3ExitTunnelHandler`; the separate MsQuic listener is not started, `DirectServer` is null and `TunnelEndpoint` reports the bound cover endpoint. `ReloadCertificateAsync` and `CurrentCertificateFingerprint` share the certificate snapshot; existing TCP/UDP connections survive reload. |
| `QuicStreamServerConfiguration` / `ServerHostCheck` | Validate the H3 profile/listener match, reject `--tls12-compatibility` with `quicStream`, reject `udpExit` under `http3Exit`, report `profile`, `alpn=h3` and `http=HTTP/1.1,HTTP/2,HTTP/3` in check-config output, and fail closed if HTTP/3 cannot be enabled with the approved app-local native runtime. |
| `QuicStreamExitSession` / `QuicStreamClientHostComposer` | Keep `IClientHostDirectTcpExit` and `IClientHostDirectExitEndpoint`; in `Http3Exit` each flow is an H3 POST over `HttpClient` Version30/RequestVersionExact with strict explicit-root TLS validation and no TCP/HTTP fallback, status and half-close mapping unchanged, and `ConnectedRemoteEndPoint` reports the resolved remote IP endpoint of the connected H3 session. `LegacyV0` remains the default session. `enableDatagrams` and `udpExit` are rejected under `http3Exit`; the capability reports UDP disabled. |

### 4.6 Client stack and verification gates

Preferred implementation is .NET's HTTP/3 client stack (`HttpClient`, `HttpVersion.Version30`, `RequestVersionExact` so no HTTP/2 or HTTP/1.1 fallback) over the approved native MsQuic runtime, with a pooled connection per server endpoint and one `POST` request per flow. Request body writes and response body reads are concurrent (duplex streaming); request cancellation aborts the H3 stream; TLS validation must pin to the `--trust-root` PEM anchors and keep hostname/SNI checks, never using the platform store when explicit roots are supplied. DNS hostname resolution is bounded by `HandshakeTimeout`; each resolved address is tried in order (pinned as the connection's numeric authority while SNI/Host remain the configured server name), and only an actual strict certificate-validator rejection is `Faulted`—per-address ALPN/transport/timeout failures or non-H3 responses continue to the next address (`Unavailable` when all fail). The chosen connected address is exposed as `ConnectedRemoteEndPoint`.

Before committing to Slice C, a bounded spike must prove all of the following on Windows x64 with the operator-supplied MsQuic 2.6.5 OpenSSL DLL (SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`):

1. Kestrel HTTP/3 starts with the approved DLL loaded from the application directory (verify the loaded module path/hash), not a different framework runtime.
2. Kestrel HTTP/3 uses the current `CertificateSnapshot` for each new handshake after `ReloadCertificateAsync`, matching the existing cover TCP selector; existing H3 connections survive a reload.
3. `HttpClient` HTTP/3 with `SocketsHttpHandler.SslOptions` validates against the explicit PEM trust roots and fails closed on an unknown root/wrong hostname, with no protocol downgrade.
4. A single `POST` request supports concurrent full-duplex body streaming and response streaming, request cancellation/stream reset, and clean status/EOF ordering.

**Spike outcome (implemented):** on Windows x64 with .NET SDK 11.0.101 and the approved app-local MsQuic 2.6.5 OpenSSL DLL, Kestrel HTTP/3 starts via `System.Net.Quic.AppLocalMsQuic`; Kestrel rejects `UseHttps(OnAuthenticate)` for HTTP/3, so per-handshake H3 certificate selection is performed by decorating `IMultiplexedConnectionListenerFactory` and returning the current leaf+chain context from `TlsConnectionCallbackOptions.OnConnection`, while TCP uses the existing `ServerCertificate`/`ServerCertificateSelector` path; live rotation survives on both transports. `HttpClient` HTTP/3 with explicit trust roots, server-name/SNI validation and full-duplex POST request/response streaming passes with request cancellation mapped to stream reset. No minimal H3 fallback was needed.

If Kestrel HTTP/3 cannot be pinned to the approved runtime or cannot select a rotated certificate per handshake, the fallback is a test-backed decision point: implement only the H3 subset needed for cover + tunnel over the existing `Meziantou.Framework.MsQuic` binding (SETTINGS, HEADERS/DATA, QPACK static table + literal fields with dynamic table capacity 0, no push, no WebTransport), reusing the Slice A per-handshake certificate provider. If `HttpClient` HTTP/3 cannot pin trust roots or stream duplex, the fallback client is the matching minimal H3 client over the same binding. Do not silently fall back to v0 ALPN.

## 5. Rank 2 — unauthenticated admission oracle removal (delivered by the H3 profile)

| v0 oracle | H3 profile behaviour |
| :--- | :--- |
| ALPN `h3` → `0x178`; `ts1-quic-stream/1` offered | Public UDP endpoint offers `h3`; standard H3 handshake succeeds and serves cover. |
| Wrong canonical bearer → application byte `0x01` + close `0x1001` | Invalid/missing bearer request falls through to the cover pipeline; response identical to a normal cover request, no application close, connection stays usable for H3/cover. |
| Malformed stream-0 input → close `0x1003` | Every stream is an H3 request; malformed H3 is handled with standard H3/Kestrel errors; a well-formed unauthenticated request gets cover. |
| Wrong ALPN + stream-0 HTTP → `0x1003` | Wrong ALPN is handled by standard Kestrel/MsQuic ALPN negotiation (`no_application_protocol`) like any h3-only site; no custom state. |
| Fixed 5 s header / 10 s auth timers; connection closes `0x1001`/`0x1002`/`0x1003` | No tunnel-specific timers or close codes on unauthenticated paths; shared Kestrel/QUIC idle/header timeouts; authenticated flow errors are HTTP 400/stream resets or `[1, status]` body statuses. |
| H3 connection capacity oracle | Cover requests are not admission-limited; only authenticated tunnel requests consume flow slots and capacity is reported in encrypted `[1, LimitExceeded]` body status. |
| Random UDP / unsupported version / stateless reset | Not introduced by the tunnel; observable library behaviour remains and is tracked under ranks 3 and 7. |

Residual rank 2 risks that must be measured rather than assumed: HTTP/3 traffic patterns (request timing, streaming POST bodies, header set) visible to an observer that knows a token or sees tunnel traffic; TCP/HTTP cover and H3 response header differences (server, date, alt-svc, cache headers) between modes; the token-store validation timing gap between tunnel-shaped requests carrying a syntactically valid `Authorization` header and those with a missing or malformed one is mitigated in C#: `Http3ExitTunnelHandler` authenticates a fixed canonical dummy bearer whenever the header is absent, non-canonical or malformed, so every tunnel-shaped H3 request performs the full bearer-store scan before falling through to cover. That equalizes store work but is not an end-to-end network timing proof. The probe harness must still compare cover-only and H3-exit responses, including `Date` and `Alt-Svc` presence, and record any difference other than authenticated tunnel responses; local regression tests cover response status/body/header parity and protocol header presence, not a statistical timing matrix.

## 6. Rank 5 — certificate lifecycle, SNI and port parity in H3 mode

- **Same port:** every public cover listener serves HTTP/1.1+2 on TCP and HTTP/3 on UDP on the same IP and port. `quicStream.bind` and `quicStream.port` in `Http3Exit` must equal one of `listeners[]`, and that listener gets HTTP/3; the separate MsQuic listener is not started. With `--tls12-compatibility`, `quicStream` remains rejected (HTTP/3 itself is TLS 1.3 only).
- **`Alt-Svc`:** TCP HTTPS responses (HTTP/1.1 and HTTP/2) include `Alt-Svc: h3=":<port>"; ma=86400` for the same port, so browsers and HTTP/3 clients discover H3 naturally. Do not advertise H3 when the endpoint is not actually serving HTTP/3. HTTP/3 responses do not need to repeat `Alt-Svc` but harmless inclusion is allowed; the header must be identical in cover-only and H3-exit configurations for the same cover mode.
- **Certificate selection:** TCP and H3 handshakes select from the same atomic `CertificateSnapshot`. `CurrentCertificateFingerprint` reflects new handshakes; `ReloadCertificateAsync` swaps both; existing TCP and H3 connections keep their certificate; a failed reload keeps the previous snapshot and does not close connections. The same certificate chain (leaf + intermediates, self-signed handling) is presented by both transports.
- **SNI:** no SNI-secret virtual host is introduced. Unknown SNI receives the same cover certificate/site as the configured public name (matching the cover TCP listener today), so SNI probing reveals nothing about the tunnel. SNI-based certificate selection remains a rank 3/5 follow-up only if a real multi-name cover deployment needs it; a tunnel-only SNI is explicitly rejected.
- **Defaults:** product documentation/config examples default public deployments to the H3 profile on 443 once the profile leaves experimental status; `LegacyV0` remains explicit opt-in and its config/status output warns that the public listener carries the documented admission oracles. No automatic fallback from H3 to v0 is allowed.

## 7. Compatibility and migration

| Concern | Decision |
| :--- | :--- |
| Existing v0 clients against an H3 server | Client offers `ts1-quic-stream/1`; H3 server only offers `h3`; standard `no_application_protocol` refusal; existing client reports the carrier unavailable and sends zero bearer bytes. Clients must upgrade to `profile: http3Exit` and use the same cover endpoint/server name. |
| Existing v0 server against an H3 client | H3 client offers `h3`; v0 server offers only `ts1-quic-stream/1`; handshake refused with `0x178`; no bearer sent. |
| Old config/binary with `profile` field | Old strict JSON reader rejects the unknown field, so an operator must upgrade the binary before enabling the profile; never downgrade silently. New reader treats an omitted field as `LegacyV0`. |
| Wire compatibility | v0 wire is frozen for `LegacyV0`; H3 profile is a new wire profile carried over standard HTTP/3. There is no in-place negotiation between the two ALPNs and no fallback ALPN on the public port. |
| Rollout | (1) Merge Slice A + ADR; keep v0 speed gate running. (2) After speed-gate sign-off, land profile/model + H3 server/client behind explicit `profile: http3Exit` with tests and probe acceptance. (3) Switch docs/default examples to H3; keep `LegacyV0` opt-in for comparison runs. (4) Re-run speed gate and anti-detect matrix for H3. |
| Rollback | Change config back to `LegacyV0` and restart (configuration changes are restart-scoped). Because that re-exposes v0 admission oracles on the public port, a production rollback should keep v0 on an isolated/non-public listener or accept the documented regression; no silent runtime fallback exists. |
| Spec/decision docs | `spec/carriers/quic-stream.md` and `decisions/thin-quic-stream.md` remain normative for the frozen `LegacyV0` default. The implemented `http3Exit` profile is documented as explicit opt-in; promoting H3 to default and rewriting the v0 specs wait for speed-gate and anti-detection sign-off. |

## 8. Test and acceptance plan

### 8.1 Unit/integration tests (required per slice)

- **Config:** strict reader/writer round-trip for `profile`; omitted defaults to `LegacyV0`; `Http3Exit` requires `bind`/`port` to match a cover listener and a valid token store/allow list; old JSON without profile still parses; invalid profile names and unknown fields fail closed.
- **Cover/H3 parity:** for welcome, static and mirror modes, HTTP/3 GET `/` returns the same status, content type, body and cover-specific headers as HTTPS HTTP/1.1 and HTTP/2 (ignoring dynamic date/alt-svc framing); unknown path returns the same 404; TLS certificate chain/fingerprint is identical over TCP and UDP.
- **H3 exit flows:** authenticated POST open header IPv4/IPv6 + pipelined payload sent only after success; target connect, relay in both directions, half-close, exit failure statuses, denial, `LimitExceeded`, flow slot release, three malformed opens after authentication (standard HTTP 400/stream abort; no connection close code), request-stream cancellation aborts exit socket, exit I/O error resets response so client sees failure not EOF.
- **Auth fallback:** missing, wrong-length, wrong, revoked, expired bearer and malformed body on unauthenticated requests produce byte-identical cover responses to a cover-only host on the same configuration; body not forwarded; no exit dial; no `0x1001`/`0x1003` close observed.
- **Oracle matrix native test (H3 profile):** h3 ALPN handshake succeeds; unsupported version only library VN; random UDP only library behaviour; wrong ALPN gets standard `0x178`; malformed H3 gets standard H3 error; wrong bearer gets cover response; no fixed 5 s/10 s close timers (probe at {1, 4.5, 5.5, 9.5, 10.5} s sees cover or normal idle only); probe with valid-length random bearer does not reveal application errors.
- **Certificate rotation native test (H3 profile):** new TCP and UDP h3 handshakes see replacement fingerprint after `ReloadCertificateAsync`; established H3 flow and established TCP connection survive; failed reload keeps replacement; Alt-Svc port matches listener port; listener port same for TCP and UDP.
- **Client:** SOCKS5/HTTP CONNECT end-to-end through H3 profile; trust-root pin prevents platform/other-root acceptance; wrong server name fails; no ALPN fallback; cancellation/stream reset maps to exit failure; v0 client ↔ H3 server and H3 client ↔ v0 server fail cleanly without bearer bytes (update probe test to cover both handshake directions).
- **Regression:** existing v0 unit/native suites and the frozen probe assertions continue to pass unchanged for `LegacyV0`.

### 8.2 Acceptance metrics (measured, not assumed)

| Metric | Target |
| :--- | :--- |
| M1 cover parity | H3 and HTTPS cover responses match for welcome/static/mirror (status, content type, body hash, cover headers). |
| M2 public ALPN surface | H3 profile UDP endpoint negotiates `h3`; `ts1-quic-stream/1` not offered; no custom ALPN visible. |
| M3 admission indistinguishability | Unauthenticated/invalid-auth/malformed probes produce no application byte/close code/timer distinct from cover; response diff vs cover-only baseline empty. |
| M4 credential parity | TCP TLS 1.3 and UDP H3 present the same leaf SHA-256 fingerprint and chain on the same port. |
| M5 live rotation | Reload changes new-handshake fingerprint on both transports within one handshake; existing flows/connections survive; failed reload is a no-op. |
| M6 client compatibility | H3 client works end-to-end through SOCKS5/HTTP CONNECT; cross-version handshakes fail cleanly with zero bearer bytes. |
| M7 port/Alt-Svc parity | TCP and UDP bind the same numeric port in H3 mode; `Alt-Svc` advertises that port only when H3 is active. |
| M8 repeatable acceptance | Probe test emits deterministic JSON report and passes repeatedly locally; capture/probe commands documented. |
| M9 speed gate | H3 profile vs v0 and vs upstream U2 (`-look quic`) then U1 (`-obfs`) measured after implementation; no anti-detection superiority claim before M9 and M1–M8 are recorded. |

## 9. Risks and open questions

- Kestrel HTTP/3 compatibility with the operator-supplied MsQuic 2.6.5 OpenSSL DLL and per-handshake certificate selector is unproven until the spike in §4.6 passes.
- Plain HTTP/3 still exposes a real H3 server, whose traffic shape, header ordering and QPACK choices differ from upstream's U2 `-look quic` forwarding to a real site; M9 and future rank 6 work must measure this.
- Ranks 3 (OpenSSL/MsQuic ClientHello and QUIC transport fingerprints), 4 (transport parameters), 7 (Version Negotiation list/Initial size) remain open even after the H3 profile; the public endpoint is still not a browser-shaped QUIC stack.
- Token in an HTTP `Authorization` header must never be logged; Kestrel logging and any mirror upstream forwarding must be checked so the tunnel header is not forwarded to mirror upstreams when fallback occurs (fallback without valid auth may contain arbitrary Authorization headers; mirror cover must strip or not forward `Authorization` unless the cover mode intentionally does).
- No production qualification or Linux/ARM64 evidence is claimed by Slice A or this ADR.

## 10. Related documentation

- [Thin QUIC-STREAM/1 profile](../../src/Lingran.QuicStreams/README.md)
- [ServerHost](../../src/Lingran.ServerHost/README.md)
- [Development and testing](../en/development.md)
- [Security model](../en/security.md)
