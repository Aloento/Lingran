# h3-edge wire and local IPC contract

This document describes protocol version 1 of the `TsubasaSharp.V1.Edge.H3` integration candidate. It is the contract for HTTP/3 clients and for the local .NET-side adapters. Local interfaces are numbered from the sidecar's perspective: edge means this Go process, fabric means the local Fabric adapter, and the introspection service is the .NET authentication endpoint. All runtime addresses are literal loopback addresses; public names and tokens shown in examples are placeholders.

## 1. HTTP/3 transport and SETTINGS

- One `net.UDPConn` and one `quic.Listener` are owned by `edge.Server`. Every accepted QUIC connection is handed to one `http3.Server`. No other HTTP/3 stack, alternate ALPN or second listener shares that UDP port.
- TLS is 1.3 only. The only offered/selected ALPN is `h3`; a client offering only another protocol fails the TLS handshake. Certificates and keys are loaded from the configured PEM files at startup. No client certificate, custom crypto, DTLS, HTTP/2 fallback or HTTP/1.1 cleartext endpoint is provided on this port.
- The server advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`) = 1 and `SETTINGS_H3_DATAGRAM` (`0x33`) = 1. Its `AdditionalSettings` map is nil, and the client-observed `Settings.Other` map is empty: no draft Datagram or WebTransport codepoints (for example no `0xffd277` or `0x2b603742`) and no custom settings are sent. In the client's parsed view of the server SETTINGS (`http3.Settings`), a test asserts `EnableDatagrams == true`, `EnableExtendedConnect == true` and `len(Other) == 0`.
- QUIC datagram support is enabled on both sides by the server configuration and must be in the client's transport parameters. `quic-go` negotiates the QUIC DATAGRAM frame capability; an RFC 9297 client must also send its own HTTP/3 `0x33=1` setting for TS1.
- 0-RTT and resumption are unavailable: QUIC `Allow0RTT` is false, TLS `SessionTicketsDisabled` is true, and a client with a session cache and 0-RTT enabled neither resumes nor sends 0-RTT. The idle and handshake idle timeouts, concurrent stream limits and receive windows are set from `edge.Config` and the fixed values listed below.

## 2. Requests on the shared listener

The sidecar classifies a parsed HTTP/3 request as follows. All rejection responses are fixed plain-text bodies with `Content-Type: text/plain; charset=utf-8`, an explicit `Content-Length`, `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

| Request class | Condition | Result |
| --- | --- | --- |
| Original cover traffic | Method is not `CONNECT`; parsed protocol is `HTTP/3.0` | Ordinary reverse proxy (section 2.1). |
| TS1 lane | `CONNECT`, `:protocol` is exactly `ts1` | TS1 flow (sections 3 and 4). |
| Other CONNECT | `CONNECT` without `:protocol ts1` | `404 not found`, fixed body `not found` plus newline; no authentication or Fabric activity. |
| Non-HTTP/3 handler invocation | Parsed protocol is not `HTTP/3.0` and not handled above | `404 not found`; this is a defensive handler check, not a supported HTTP/1.1 or HTTP/2 surface. |

The response helper always sets the headers above. `401` additionally carries `WWW-Authenticate: Bearer`; `503` carries `Retry-After: 1`. Bodies are exactly `bad request`, `not found`, `unauthorized`, `content too large`, `bad gateway`, `service unavailable`, `gateway timeout` or `internal error`, each followed by a single newline. No response reflects a request header, path, query or token. Authentication, authorization, malformed input and saturation paths use these same uniform responses where specified below.

### 2.1 Ordinary HTTP/3 reverse proxy

The only upstream is the configured `-origin`: a cleartext HTTP/1.1 endpoint on a literal loopback address with an empty root path. The request cannot select an origin, path prefix, CONNECT target or upstream protocol. The proxy uses Go's `httputil.ReverseProxy` in rewrite mode:

- Method, Host (`:authority` becomes the outbound HTTP/1.1 `Host`), path plus query, end-to-end request headers and request body are forwarded. The origin sees no rewritten path prefix. Response status, end-to-end response headers and body are returned to the HTTP/3 client.
- Inbound `Forwarded` and `X-Forwarded-*` fields are removed by the rewrite policy before the proxy sets `X-Forwarded-For` to the peer address, `X-Forwarded-Host` to the original host, and `X-Forwarded-Proto` to `https`. Hop-by-hop headers are consumed by the proxy. Other headers, including any credentials, are passed through to the trusted origin; the loopback origin is responsible for not treating them as its own bearer credentials.
- Response bodies are flushed through (`FlushInterval: -1`), so a streaming origin's first bytes are observable before the origin completes. Upstream 4xx/5xx responses and missing resources pass through as normal origin responses.
- The proxy uses no environment proxy, only HTTP/1.1 to the origin, at most 64 idle connections (32 per host) with 30 s idle expiry, a 3 s dial timeout, 15 s TCP keepalive, 10 s response-header timeout, 32 KiB response-header bound and 1 s `Expect: 100-continue` timeout. Compression is not automatically requested.
- An ordinary request is counted against the proxy-request slots until it completes. A body over `MaxRequestBody` returns `413 content too large`. A declared `Content-Length` over the limit is rejected before an origin request is made. With an unknown length, at most the limit is forwarded to the origin and a body read beyond the limit triggers 413 (the origin has then seen the prefix it accepted); the origin response is not proxied in that case. A body exactly at the limit is accepted.

| Condition | Status |
| --- | --- |
| Nil/absolute request URL, non-empty origin-form `Host` field on the URL, or a path not beginning with `/` (defensive shape checks; quic-go normally rejects these earlier) | 400 |
| Unsupported request class or malformed CONNECT as above | 404 |
| Declared or streamed body over `MaxRequestBody` | 413 |
| Origin unreachable, connection or protocol failure, other transport failure | 502 |
| Origin response-header timeout or request-context deadline exceeded | 504 |
| All proxy request slots occupied | 503 with `Retry-After: 1` |

The proxy never opens Fabric connections and never calls introspection. HTTP/3 `DATAGRAM` frames for an ordinary request stream are rejected by quic-go's server with `H3_DATAGRAM_ERROR` (`0x33`), aborting that request; they do not create a lane or reach TS1 handlers. This is the library's RFC 9297 handling for a request without datagram semantics (source behavior; a dedicated wire test is not present in this slice).

When launched by ServerHost through a configured `h3` section or `ServerHostOptions.H3`, the configured `-origin` is the launcher's private Kestrel HTTP/1.1 listener on `127.0.0.1`, an ephemeral port. It invokes the same configured Welcome, Static or Mirror handler as the public cover site and applies the same 64 KiB request-body bound; the launcher also passes `-max-request-body 65536` to the child so that the private hop does not widen this bound. The origin URL is chosen by the host, never by a public request. The TCP/UDP port number is a host setting independent of this wire contract; the UDP port stays a single Go-owned socket. ServerConfig's optional `h3` section maps to this same ServerHost launcher path and does not alter the child wire contract or add another listener or trust mode.

## 3. TS1 authentication and lane establishment

A TS1 request is an extended CONNECT: `:method` `CONNECT`, `:protocol` `ts1`, `:scheme` `https`, `:authority` and an origin-form `:path` (for example `/ts1`). quic-go rejects an incorrectly shaped extended CONNECT before the handler. The sidecar handles only `:protocol ts1`; any other extended protocol or plain CONNECT receives 404. The path is not used for routing.

The checks below happen in order before any TS1 data is accepted:

1. **Peer HTTP/3 datagram setting.** The handler waits for the peer's SETTINGS through the `http3.Settingser` interface and requires `EnableDatagrams == true` (the peer sent `SETTINGS_H3_DATAGRAM` `0x33=1`). If the setting is absent or false, the response is `404 not found`, with no `WWW-Authenticate`, no introspection call and no Fabric connection. A client that negotiates QUIC datagrams but omits the HTTP/3 setting, or omits both, is rejected. The gate applies even to a request carrying a valid-looking bearer.
2. **Authorization syntax.** Exactly one `Authorization` header field must be present. Its value is accepted only if the scheme is `Bearer` compared case-insensitively, followed by one literal space (extra leading spaces before the token are allowed, tabs are not), then a token of 1 to 8192 characters from `ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/"`, optionally followed by trailing `=` padding. Missing, wrong-scheme, malformed, empty, over-long or duplicate fields receive a uniform `401 unauthorized` with `WWW-Authenticate: Bearer`; introspection and Fabric are not contacted. This syntax check is not authentication and the token bytes are never interpreted by the sidecar.
3. **Auth concurrency slot.** At most `MaxAuthRequests` introspection calls run concurrently. If no slot is free, return the uniform `503 service unavailable` with `Retry-After: 1`; do not call introspection or Fabric.
4. **Delegated signed introspection.** The client first proves the per-launch local key and verifies the server's challenge reply (section 5). It then sends the complete original `Authorization` field value verbatim on a second h2c POST. The exchange has a 3 s combined timeout and is not retried or cached. An explicit negative decision (introspection 401/403, or signed 200 with `active=false`) produces `401 unauthorized` with `WWW-Authenticate: Bearer`. Any other failure (local key/proof/challenge failure, transport or timeout failure, 3xx or other status, malformed/oversized or unsigned body, 200 with `active=true` but missing or invalid identity or capability) fails closed with `503 service unavailable` and `Retry-After: 1`. A wrong key or failed server challenge means the credential is never sent. Neither outcome reaches the Fabric lane slot or dials Fabric. A cancelled request context ends handling without a response.
5. **Lane concurrency slot.** At most `MaxLanes` authenticated lanes exist concurrently. If no slot is free, return `503` with `Retry-After: 1`; no Fabric connection is made.
6. **Authenticated Fabric open.** A random lane id is generated and a Fabric OPEN JSON record is built from the introspected identity. One loopback TCP connection is dialled; the edge sends keyed HELLO, verifies the peer's CHALLENGE, then sends one OPEN carrying the 32-byte single-use capability from authentication followed by the JSON record (section 6). Dial, handshake or OPEN-write failure yields `503` with `Retry-After: 1` after the lane slot is released. Only after the OPEN write succeeds does the edge commit the lane. The .NET listener independently parses the record and atomically redeems the capability against its bound subject/token before invoking its handler; a rejection there ends the lane after the HTTP 200 rather than changing the status.

On success the response is `:status 200` with `Content-Type: application/ts1`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and no body framing headers. The header block is flushed before the lane begins. There is no 1xx and no response-stream payload. The 200 commits the lane even if Fabric closes immediately afterwards; closures after that point are normal or abnormal stream termination as in section 4.5, not HTTP error statuses.

Authenticated success requires a signed positive introspection result with a valid capability; syntactically valid but unknown, inactive or unverifiable credentials never open a lane. The response after an introspection result never reveals whether a token exists, is inactive or is expired beyond the uniform 401/503 distinction (backend unavailable or local authentication failure is 503). Local authentication failures are not authentication-policy decisions.

Once a lane is open its bearer is periodically revalidated; revocation, rotation, expiry or inability to confirm the token ends the lane as described in section 4.5 and section 5.4. Revalidation never issues another Fabric capability.

## 4. TS1 payloads, datagrams and closure

### 4.1 Framing ownership

After the 200 response, RFC 9297 HTTP Datagrams associated with the CONNECT stream carry TS1 application payloads. quic-go's `http3.Stream.SendDatagram` prepends the quarter-stream-id varint and `ReceiveDatagram` removes it; the sidecar calls only those methods and only exchanges the remaining payload. Each successful send is one HTTP Datagram containing exactly one payload; each Fabric DATA frame maps to one datagram, and each client datagram maps to one Fabric DATA frame. TS1 payloads are opaque to the sidecar: no parsing, splitting, joining, retransmission, acknowledgement, encryption at this layer or replay protection is added. Datagram delivery is unreliable and not retransmitted, as defined by QUIC/HTTP Datagram; loopback tests observe in-order delivery, which is not an internet guarantee.

- **Client to Fabric:** only a datagram associated by the library with an open TS1 stream reaches the lane. Empty payloads and payloads larger than `MaxDatagramPayload` are dropped silently; the lane stays open. An accepted payload of 1..`MaxDatagramPayload` bytes is sent as one Fabric DATA frame (section 6). A Fabric write error fails the lane.
- **Fabric to client:** a Fabric DATA payload is sent on that lane's stream. The lane's OPEN `maxDatagramPayload` equals `MaxDatagramPayload`; the Fabric codec rejects zero-length or larger DATA frames as a protocol violation, which fails the lane. If a valid frame of the configured size is still too large for the QUIC layer, `SendDatagram` returns `*quic.DatagramTooLargeError`; that individual datagram is dropped and the lane continues. Other send errors fail the lane. The default 1200-byte application bound is below the tested client's transport limit and is the portable application setting; the library's wire limit is larger.
- **Stream bytes are control-only:** a client sending any bytes on the TS1 request stream causes lane failure (section 4.5). There is no request-body or response-body semantic for TS1. The response stream is used only for its FIN and reset signals.

The HTTP/3 `0x33` setting and QUIC DATAGRAM transport parameters are connection-level capabilities. The sidecar's TS1 application gate is per extended CONNECT and checks the client's setting before authentication; quic-go itself handles the association by stream ID.

### 4.2 Client FIN: clean client close

The client half-closes the TS1 request stream (a QUIC FIN on its request direction) without sending stream bytes. The server's one-byte stream read observes EOF, releases the lane, closes its response direction with FIN (the client's response body reaches clean EOF), and closes the Fabric TCP connection after attempting to send an empty CLOSE frame. The lane slot is released after the lane goroutines finish.

### 4.3 Fabric CLOSE: clean fabric close

The Fabric peer sends an empty CLOSE frame. The server stops the lane, half-closes its HTTP/3 response direction with FIN and stops reading the request direction with `H3_NO_ERROR` (`0x100`); the client's `resp.Body` reaches clean EOF with no body bytes. The Fabric TCP connection is then closed and the lane slot is released. A CLOSE is terminal in each direction; the edge also attempts a best-effort CLOSE when it closes the Fabric transport in the other outcomes below.

### 4.4 Client-aborted or connection end

If the HTTP/3 request context is cancelled (client sends STOP_SENDING/RESET_STREAM, or the connection closes), the lane stops and closes Fabric (best-effort CLOSE then TCP close) and releases its slot. Connection shutdown by the server closes QUIC connections with `H3_NO_ERROR` (`0x100`) and reason `server closing`; a client reading an active lane observes the connection error rather than a clean stream EOF.

### 4.5 Lane failure (abnormal)

The lane fails if any bytes arrive on the TS1 stream, the Fabric peer sends a malformed frame, an oversized/zero DATA frame, an unexpected HELLO/CHALLENGE/OPEN after the lane opened, or EOF without CLOSE, a goroutine gets an unexpected Fabric or receive error, or the parent context is cancelled, or open-lane revalidation invalidates the lane (section 5.4). On a still-live stream the server cancels both stream directions with `H3_REQUEST_CANCELLED` (`0x10c`); the client sees a response-body error rather than clean EOF. It closes the Fabric connection with best-effort CLOSE and releases the lane slot. Other streams are unaffected; other lanes are affected only as specified in section 5.4. The connection remains usable for new lanes after the failed stream terminates, subject to the connection and stream limits.

An abrupt Fabric transport reset can mean a preceding best-effort CLOSE was lost when unread bytes caused a TCP reset; the peer must still treat loss of the TCP connection without CLOSE as abnormal. The exact HTTP/3 application error observed at the client can be affected by library error wrapping; tests assert the `H3_REQUEST_CANCELLED` outcome on the loopback stream-reset path and `H3_NO_ERROR` on server shutdown.

An already-admitted datagram can still be delivered by the peer after invalidation; the fence prevents a new send from starting after invalidation returns, it cannot recall datagrams already handed to QUIC or Fabric.

## 5. Local trust and signed introspection contract

### 5.1 Per-launch key and trust boundary

Both loopback hops use HMAC-SHA256 under one per-launch 256-bit key K. This is symmetric local authentication between cooperating processes, not TLS, encryption, an OS-mediated peer identity or process isolation. The launcher generates K once per launch and gives each local component the raw 32 bytes or its canonical unpadded base64url text (43 characters). The ServerHost launcher creates one fresh K with `H3LocalTrust.GenerateKey`, supplies it to its two .NET endpoints in memory, places its canonical text only in the child's `H3_EDGE_LOCAL_TRUST_KEY` environment variable, and zeroes its byte buffer after child start. Process environment and managed-string copies are not securely erasable. `H3_EDGE_LOCAL_TRUST_KEY` is the only Go input for K (environment, not a flag); it is read at startup and must be canonical base64url of 32 non-zero bytes. .NET `H3LocalTrust.FromBase64Url` / the span constructor applies the same validation. Invalid or missing K rejects startup. K is retained in managed memory for the process lifetime; there is no rotation or automatic erasure. No key, nonce, proof, authorization value or capability is written to logs, response bodies, errors or repository files. A local principal that can read the key/environment or process memory, debug either process, or influence the launcher is inside the residual trust boundary; the links and environment are not confidential from that principal.

Wire values that are 32 bytes are encoded as 43-character canonical unpadded base64url in HTTP headers and as raw 32 bytes in the Fabric handshake/OPEN. Each peer generates fresh 32-byte nonces. `HMAC(K, label || parts...)` hashes the ASCII domain label followed directly by the fixed binary fields below, with no separators:

```text
D    = SHA256(UTF8("POST\n" || configured URL path))
C    = client nonce; S = server nonce; A = authenticate nonce
Lc   = "tsubasa-h3/local/introspect/challenge/v1"
Lr   = "tsubasa-h3/local/introspect/reply/v1"
La   = "tsubasa-h3/local/introspect/authenticate/v1"
Lres = "tsubasa-h3/local/introspect/response/v1"
Lrv  = "tsubasa-h3/local/introspect/revalidate/v1"
Lrvr = "tsubasa-h3/local/introspect/revalidate/response/v1"

challenge proof = HMAC(K, Lc || D || C)
reply proof     = HMAC(K, Lr || D || C || S)
auth proof      = HMAC(K, La || D || C || S || A || SHA256(UTF8(authorization_value)))
response proof  = HMAC(K, Lres || D || C || S || A || SHA256(response_body))
revalidate proof = HMAC(K, Lrv || D || C || S || A || SHA256(UTF8(authorization_value)))
revalidate response proof = HMAC(K, Lrvr || D || C || S || A || SHA256(response_body))
```

Comparisons are constant-time. The authorization digest binds the complete header value without interpreting it. The configured path is the validated URL path (`u.Path` in Go), not its query, fragment or host. The .NET endpoint checks the decoded request path against its configured path with ordinal comparison. Both implementations use the same labels and field ordering; the shared synthetic vectors in the Go and .NET tests are the interoperability check.

### 5.2 h2c exchange and wire contract

The configured `-introspect` URL must be `http` with a literal loopback host (127.0.0.0/8 or ::1), an optional port, a non-empty path, and no user info, query, fragment, whitespace or control bytes. DNS names such as `localhost` are rejected, so resolution cannot redirect the call. There is no TLS on this hop. The Go client uses HTTP/2 cleartext with prior knowledge (`SetUnencryptedHTTP2(true)`), disables proxies and redirects, requests a single pooled connection per host (`MaxConnsPerHost=1`), caps response headers at 8 KiB and response body at 16 KiB, and uses a 3 s overall timeout including connect. A per-client gate serializes whole exchanges because the server allows one outstanding challenge per Kestrel connection; `-max-auth-requests` is an admission bound, not parallel exchange throughput. A dropped/redialled connection changes `Connection.Id`, so its challenge cannot be redeemed and the attempt fails closed.

Every exchange is two `POST {configured path} HTTP/2` requests with `Host` for the configured loopback endpoint, `Accept: application/json` and no body. Header names from section 5.1 use the constants `X-Tsubasa-Local-Phase`, `X-Tsubasa-Local-Nonce`, `X-Tsubasa-Local-Server-Nonce` and `X-Tsubasa-Local-Proof`.

1. **Challenge.** The request has `X-Tsubasa-Local-Phase: challenge`, `X-Tsubasa-Local-Nonce: C`, `X-Tsubasa-Local-Proof: challenge proof`, and **no** `Authorization` field. A valid reply is an empty `200`, `Cache-Control: no-store`, server nonce `S` in `X-Tsubasa-Local-Server-Nonce`, and `reply proof` in `X-Tsubasa-Local-Proof`. The server binds the pending `(C,S)` to the Kestrel `Connection.Id`. The client verifies status, HTTP/2, the canonical fields and the reply proof before proceeding. If any check fails, the original credential is never sent.
2. **Authenticate.** The request has `X-Tsubasa-Local-Phase: authenticate`, the original `Authorization` value verbatim, `X-Tsubasa-Local-Nonce: A`, `X-Tsubasa-Local-Server-Nonce: S`, and `auth proof` in `X-Tsubasa-Local-Proof`. The server locates the outstanding challenge by connection, checks `S`, then consumes the pending challenge and verifies the proof against `C,S,A` and the credential digest. Once an authenticate request reaches proof verification, its challenge is removed even if that proof or nonce is wrong. An attempt rejected before that (for example a missing or duplicate field) does not authorize anything; the challenge expires after 5 s. Local proof/precondition failure returns an empty `400` without calling the Bearer handler.
3. **Token validation.** Only after the local proof succeeds, the endpoint calls the existing `Bearer` authentication handler / `BearerTokenService`. Invalid, expired or revoked tokens and authentication failures are then mapped to the uniform empty responses below. Store exceptions are caught and return empty `503`. Valid claims supply the authenticated `sub` (device id) and `jti` (token record id); they must each be 1..128 printable ASCII bytes `0x21..0x7e`. The endpoint issues a capability bound to both and returns the signed success.
4. **Revalidate.** An open lane sends the stored original `Authorization` value on a fresh signed exchange, with `X-Tsubasa-Local-Phase: revalidate` and the revalidate-domain proof. The challenge step is identical, the pending challenge is consumed at proof verification as above, and the endpoint repeats the token validation. An active record returns `200`, the same `Content-Type` and `Cache-Control: no-store` headers, a `Lrvr` response proof, and exactly three JSON fields: `{"active":true,"sub":"subject-1","jti":"sample-token"}`. No capability is created or returned. Revoked, rotated-away, expired, unknown or inactive tokens get the same empty `401` as authentication; store exceptions get empty `503`; local precondition/proof failures get empty `400` without calling the Bearer handler. The proof domains are not interchangeable: an authenticate response proof fails revalidate verification and vice versa. The Go client requires HTTP/2, a valid revalidate response proof, strict JSON with exactly those three members, `active=true` and valid `sub`/`jti`. It returns a principal with no capability on success.

The Go client requires HTTP/2 with no redirect and checks each response itself. A `200` success must carry a valid response proof, one JSON object with exactly the four members below (unknown members, wrong types or trailing data are rejected), `active: true`, valid `sub`/`jti` and a canonical 32-byte capability. The response body is capped at 16 KiB.

```json
{"active":true,"sub":"subject-1","jti":"sample-token","fabricCapability":"<43-character base64url capability>"}
```

The endpoint's response mapping is exhaustive:

| Endpoint condition | Endpoint response | Sidecar / TS1 result |
| --- | --- | --- |
| Non-loopback peer or decoded path does not exactly equal the configured path | empty `404`, no-store | Not expected on the loopback binding; client fails closed |
| Not POST, missing/duplicate/unknown local phase, missing connection id, malformed/duplicate local fields | empty `400`, no-store | Fail closed before token validation (503 at TS1) |
| Challenge with any `Authorization`, bad proof, missing/invalid fields, or capacity unavailable | empty `400`; capacity exhaustion is empty `503` | Fail closed; credential was not sent (503 at TS1) |
| Valid challenge | empty `200`, server-nonce and reply-proof headers, no-store | Client proceeds only after verifying them |
| Authenticate with missing/duplicate `Authorization`, bad/missing nonces or proof, unknown/replayed/expired/wrong-connection challenge | empty `400`, no-store | No token handler call; client sees 503 at TS1 |
| After verified local proof: token handler rejects/returns failure | empty `401`, no-store | Client `401`/`403`/signed `active=false` -> TS1 `401`; no lane |
| After verified local proof: store exception, missing/invalid claims, capability capacity exhausted, or unexpected handler exception before the response starts | empty `503`, no-store | Client other status/response failure -> TS1 `503`; no lane |
| After verified local proof: success | `200`, `Content-Type: application/json`, body above, response-proof header, no-store | Client requires valid proof/body/capability, then continues to the lane slot and authenticated Fabric open |

All failure responses are empty. A `200` without a valid proof is a failure; redirects are never followed. `sub` and `jti` are passed to the authenticated Fabric OPEN record; the bearer value never is. The endpoint must not echo credentials, nonces or proofs in an error. Local authentication failure is not an authentication-policy decision and never maps to TS1 `401`; the client reports it as a generic backend failure (`503` at TS1). All responses in this contract are produced by the .NET `BearerIntrospectionServer`; this module ships the Go client and the shared trust implementation is in `TsubasaSharp.V1.H3Bridge`.

The revalidate phase uses the same endpoint conditions and failure mapping as the authenticate rows above after local proof verification. Its success row differs: signed `200` three-field identity, proof under `Lrvr`, no capability table entry, no Fabric dial or lane slot.

### 5.3 Challenge and capability bounds

`H3LocalTrust` is the issuing/validating state for both local hops. It permits one outstanding challenge per Kestrel connection id, with a 5 s challenge lifetime and at most 4096 pending challenges. Capability issuance creates 32 random bytes, default lifetime 30 s (configurable from 1 s to 5 minutes), and at most 1024 unredeemed capabilities per `H3LocalTrust`. Expired entries are pruned during operations. Reaching a capacity bound fails closed with an empty `503` before the capability is returned. The capability is stored keyed by a digest of its canonical base64url text, is bound to the exact subject/token id strings, and is removed atomically on the first successful redemption. Expired, replayed, wrong-subject/token or malformed capabilities do not authorize a lane. Capabilities are local secrets: they must not be logged, persisted or reused as bearer tokens. Their raw 32 bytes are sent only as the prefix of the authenticated Fabric OPEN frame (section 6.3).

### 5.4 Open-lane revalidation policy

Admission authentication is not repeated per datagram. After TS1 `200`, the Go edge retains the original Authorization field value only in the per-token group for its open lanes. Lanes with the same verified `(sub, jti)` share one group and one revalidation worker; no group exists without a lane, and removing the last lane clears the stored value and cancels the worker. Retention is therefore bounded by `MaxLanes` values. Clearing drops the group's reference; Go strings are immutable, so the backing bytes are not explicitly zeroized and remain until garbage collection. The value is never logged, reported in an error, persisted, written to Fabric or reused to issue a new capability.

The worker checks every `RevalidateInterval`: default `1s`, configurable from `50ms` to `5min` (zero selects the default; out-of-range values fail startup; CLI `-revalidate-interval`). It calls `Client.Revalidate` with a 3 s combined deadline, two fresh local nonces and the group's stored Authorization. A response counts as valid only when its proof and identity are valid, `sub`/`jti` exactly equal the group key, and the client produced no capability. A signed `active=false`, HTTP 401/403 and `ErrUnauthorized` are a token-specific rejection: every lane in that group is invalidated and new admissions are separately denied by the authentication endpoint. Every other failure (transport, timeout, invalid proof, malformed body, 5xx, mismatched identity) invalidates every active group because the shared introspection path cannot confirm any lane. The latter is deliberately broader fail-closed behavior; it also cancels workers queued behind a stalled exchange instead of granting each one another full timeout.

Invalidation marks the lane invalid, cancels its context, and waits for a datagram send that already passed the validity check to leave its critical section. After it returns no new send to QUIC or Fabric can start. The lane coordinator observes cancellation, resets both request-stream directions with `H3_REQUEST_CANCELLED`, sends best-effort Fabric CLOSE and closes the TCP connection, then releases its slot. A peer that stops reading Fabric cannot extend that wait indefinitely: every DATA write is bounded by a 3 s deadline (section 6). Already transmitted or queued datagrams cannot be recalled, and a Fabric peer may process one that was in flight when the check detected revocation.

This is polling, not an instantaneous revocation notification. Under healthy conditions detection is on the order of the configured interval plus the local exchange and scheduling; the interval is not a hard wall-clock delivery deadline. All groups and admission exchanges share the sidecar's single serialized h2c introspection gate, so many distinct tokens or a slow-but-successful endpoint can delay a check beyond one interval. A request timeout or other infrastructure failure fails all groups promptly as above; token-specific 401 replies are processed group by group. There is no retry queue, rate limiter beyond the fixed group count and interval, or background refresh after all lanes close. The .NET service remains the authority for token validity; it sees only opaque bearer values and never receives payloads.

## 6. Authenticated Fabric local IPC contract, version 1

Fabric is a loopback TCP service configured by `-fabric`. It is a strict per-lane IPC transport to the .NET Fabric session adapter, not a network protocol or datagram transport. Each authenticated TS1 lane opens its own TCP connection; there is no connection reuse, multiplexing or TLS. Loopback alone is not a trust basis: the peers perform a fresh HMAC-SHA256 HELLO/CHALLENGE handshake under K (section 5.1), then the edge presents the single-use capability issued by introspection as part of OPEN. The channel is authenticated but not encrypted, and DATA frames do not carry per-frame MACs. The .NET listener binds IPv4 loopback only and accepts connections only from a loopback peer; the Go dialer also bounds its local timeout. A local principal with K or access to process memory is still inside the trust boundary.

The sidecar uses a 3 s TCP connect timeout and a 15 s keepalive, then sets one 3 s deadline covering HELLO, CHALLENGE verification and the authenticated OPEN write; it clears that deadline before returning the lane. Each later DATA `Send` sets its own 3 s write deadline, clears it on return, and reports a timeout as a lane failure; this bounds the revalidation fence's wait for an in-progress send. The .NET listener applies `FabricListenerOptions.OpenTimeout` (default 3 s, valid 1 ms..24 h) to the same whole HELLO → CHALLENGE → OPEN exchange. One Fabric connection maps to one lane; closing it ends that lane only.

### 6.1 Handshake and authenticated OPEN

Before ordinary frame reading, the connection has a fixed three-message sequence. Nonce and proof fields are raw 32-byte values in Fabric (not base64url). The handshake labels are defined in section 5.1.

1. **HELLO (type 4, edge → listener).** This must be the first frame. Its 64-byte payload is `C || HMAC(K, Lhello || C)`, where `C` is a fresh 32-byte client nonce and `Lhello = "tsubasa-h3/local/fabric/hello/v1"`. The .NET listener checks the type, exact length and proof before replying. A missing, malformed or unauthorised HELLO closes the connection without invoking a handler.
2. **CHALLENGE (type 5, listener → edge).** After a valid HELLO the listener replies with a 64-byte payload `S || HMAC(K, Lchallenge || C || S)`, where `S` is a fresh 32-byte server nonce and `Lchallenge = "tsubasa-h3/local/fabric/challenge/v1"`. The Go client accepts only a correctly sized, authenticated CHALLENGE. If verification fails it closes the connection without sending OPEN or disclosing the capability.
3. **Authenticated OPEN (type 1, edge → listener).** Only after a verified CHALLENGE the edge sends one OPEN whose payload is the raw 32-byte capability followed immediately by the UTF-8 OPEN JSON record of section 6.3. The total payload is 33..1056 bytes. The listener validates the frame and JSON, then atomically redeems the capability against the OPEN's exact `subject` and `tokenId`. Only a successful redemption creates the opened lane and invokes the handler. A malformed record, missing/wrong/replayed/expired capability, subject/token mismatch, timeout or replayed handshake closes the connection without invoking the handler.

After this sequence, the same connection carries only DATA and CLOSE frames until it ends. Peer authentication protects the association, but confidentiality requires a protected transport outside this contract; the loopback hop does not provide it.

### 6.2 Frame encoding

Every frame is an 8-byte header followed by a payload, all integers big-endian:

```text
offset  size  field
0       1     version = 1
1       1     type
2       2     reserved = 0 (u16)
4       4     payload length (u32, big-endian)
8       N     payload bytes
```

The header is always 8 bytes. `length` counts payload bytes only. Reject a frame before allocating its payload when the version is not 1, reserved is non-zero, type is unknown, or length violates the state and bounds below. TCP is a byte stream: a reader must use full reads for the header and payload rather than assume one read equals one frame. The Go writer submits header plus payload in one `Write`; framing, not read/write boundaries, is the contract.

| Type | Name | Payload bound | Direction and state |
| --- | --- | --- | --- |
| 4 | HELLO | exactly 64 bytes | Edge → listener; valid only as the first frame. |
| 5 | CHALLENGE | exactly 64 bytes | Listener → edge; valid only once in reply to a valid HELLO, before OPEN. |
| 1 | OPEN | 33..1056 bytes (32-byte capability prefix plus 1..1024 bytes of JSON) | Edge → listener; exactly once, after a verified CHALLENGE and before DATA. The standalone JSON-only OPEN is no longer accepted. |
| 2 | DATA | 1..`maxDatagramPayload` from that lane's OPEN, and never over 2048 absolute | Either direction only after the lane is opened; one frame carries one opaque TS1 payload. Zero-length or over-limit is a protocol violation. There is no coalescing. |
| 3 | CLOSE | length 0 | Terminal in either direction after the lane is opened; carries no reason code. The receiver treats it as clean end-of-lane for that direction. |

Any second OPEN/HELLO/CHALLENGE or any other unexpected type at the opened state is a protocol violation. The generic Go codec accepts the handshake types for wire validation, while the dialer and listener enforce the state machine above. The codec's write helper permits DATA up to the absolute 2048-byte frame maximum; the per-lane connection enforces the lane's smaller OPEN bound on both send and receive. `MaxDatagramPayload` is configurable 1..2048 (default 1200) and must equal the OPEN field. QUIC-level payloads can be dropped before a Fabric frame is written (section 4.1), but Fabric must never emit a zero-length or over-OPEN-limit frame.

### 6.3 OPEN record

The edge sends the authenticated OPEN record after the handshake and before any DATA. After removing the 32-byte capability prefix, the record is compact UTF-8 JSON with exactly these five members (field order as emitted; parsers must accept object member order, reject unknown members and reject trailing data):

```json
{"version":1,"laneId":"00112233445566778899aabbccddeeff","subject":"subject-1","tokenId":"sample-token","maxDatagramPayload":1200}
```

The example values are synthetic. Validation rules (mirrored by the Go `fabric.Open.Validate` and required of the .NET adapter):

- `version`: integer `1` only.
- `laneId`: exactly 32 lowercase hexadecimal characters generated from 16 random bytes for this lane. It is a correlation id, not an authorization credential; do not log it together with user data outside controlled diagnostics.
- `subject`: the validated introspection `sub`, 1..128 bytes of printable ASCII `0x21..0x7e`, no spaces or controls. It is the authenticated device/person subject within the TS1 domain.
- `tokenId`: the validated introspection `jti`, same grammar and length bounds. It identifies the token record, not the token secret.
- `maxDatagramPayload`: integer 1..2048, equal to the OPEN's lane bound and the configured sidecar value. It bounds DATA payloads in both directions for this connection.

The capability prefix is not part of that JSON object. It must be the unredeemed value issued for exactly this `subject` and `tokenId`; the listener redeems it atomically during its successful validation. OPEN must not contain the bearer token, token label/secret, peer IP address or request headers. The sidecar's identity mapping is `Subject = sub` and `TokenID = jti`; the Fabric adapter is responsible for binding the OPEN identity to the .NET Fabric session, policy and any routing state. A failed connect, handshake or OPEN write at the edge produces a 503 before any 200 is sent. A listener that receives a syntactically valid OPEN and closes after rejecting session admission may do so after the edge has sent 200; that is then an abnormal lane failure rather than an HTTP status. The adapter must not treat mere receipt of OPEN as proof of session admission: successful capability redemption and its own handler validation are required.

### 6.4 Ordering, close and errors

After the authenticated OPEN, DATA frames flow independently in both directions and preserve the order written on each TCP direction; there is no cross-direction ordering guarantee. The following states are well-defined:

- **Clean edge-side end (client FIN or Fabric CLOSE):** the edge attempts to send CLOSE once (best effort) before closing TCP. For client FIN the edge closes its HTTP response direction with FIN; for Fabric CLOSE it also half-closes its response with FIN. The Fabric adapter should send CLOSE on clean shutdown and then close TCP, and should treat edge CLOSE or FIN after its own CLOSE as normal.
- **Fabric sends CLOSE:** the edge returns clean EOF to the HTTP/3 client, ends the lane and releases its slot. Any subsequent bytes on that TCP connection are ignored because the connection is being closed.
- **TCP EOF without a CLOSE:** the edge's `Recv` returns an error distinguishing `EOF without CLOSE`; the lane fails (section 4.5). A read reset or timeout also fails the lane. The edge attempts a best-effort CLOSE before closing in these abnormal paths.
- **Protocol violation from Fabric** (bad version/reserved/type/length, zero/oversize DATA, unexpected OPEN/HELLO/CHALLENGE, malformed JSON or invalid OPEN field values): the lane fails as above and the TCP connection is closed. Unread inbound bytes can turn the final close into a TCP reset, which can cause the peer to miss the edge's best-effort CLOSE.
- **Dial, handshake, OPEN-write failure or busy Fabric during admission:** the sidecar returns 503 before committing the lane; no Fabric connection exists or the failed one is closed. Fabric has no separate status frame; a peer that wants to reject a session can close the connection (after 200 that becomes an abnormal lane failure rather than an HTTP status). A listener handshake failure never invokes the lane handler.

The Go implementation treats `Recv` as yielding `io.EOF` for a clean CLOSE and a distinct error for transport EOF without CLOSE. It reads at most one frame per call and rejects oversized frames from the header length before allocating the payload. The .NET implementation enforces the same limits and semantics for authenticated lanes. Sharing a parser with permissive defaults (for example allocating a payload based on an unchecked 32-bit length, accepting unknown OPEN fields, or treating TCP EOF as clean) does not satisfy this contract.

## 7. Limits, saturation and shutdown

All limits are static per process. Counts are acquired without blocking and released on completion; saturation returns the uniform 503 (or the library-level QUIC error stated below) rather than queueing indefinitely.

| Limit | Default | Validated range | Enforcement point and overflow behavior |
| --- | --- | --- | --- |
| Concurrent connections | 64 | 1..1024 | Admission after QUIC accept. A connection above the cap is closed with HTTP/3 `H3_EXCESSIVE_LOAD` (`0x107`); the accepted connections continue. |
| Concurrent ordinary proxy requests | 128 | 1..1024 | Handler slot; exhaustion returns 503 with `Retry-After: 1` before proxying. |
| Concurrent introspection calls | 32 | 1..512 | Handler slot; exhaustion returns 503 with `Retry-After: 1` before the backend call. |
| Concurrent TS1 lanes | 32 | 1..512 | Slot after successful introspection, held for the lane lifetime; exhaustion returns 503 with `Retry-After: 1` before Fabric dial. |
| Concurrent local introspection exchanges | 1 per sidecar client | fixed | Go `introspect.Client` serializes each complete two-POST exchange through a one-entry gate; the .NET server permits one pending challenge per Kestrel connection. Admitted TS1 auth attempts beyond that wait behind the gate, bounded by the auth handler slots and request cancellation. |
| Open TS1 revalidation workers | 1 per verified `(subject, jti)` group, at most `MaxLanes` groups | fixed group count | Each worker polls every `RevalidateInterval` (default 1 s, valid 50 ms..5 min); all exchanges use the single serialized introspection client. An invalid group's lanes are closed and its worker exits. |
| Local introspection HTTP/2 connections | 1 pooled per host | fixed | Go `MaxConnsPerHost=1`, 30 s idle timeout; a redial changes the Kestrel connection id, so its challenge cannot be redeemed and the attempt fails closed. |
| Pending local introspection challenges | 4096 | fixed | Per `H3LocalTrust`, one per Kestrel connection id, 5 s lifetime; capacity fails closed and returns no challenge. |
| Unredeemed local Fabric capabilities | 1024 | fixed | Per `H3LocalTrust`, 32 random bytes, default 30 s lifetime configurable 1 s..5 min; expiry is pruned on operations and capacity fails closed before issuance. |
| Accepted .NET Fabric connections, including handshakes | 64 | 1..4096 | `FabricListenerOptions.MaxConcurrentLanes`; excess accepted connections are closed immediately without a handler. The listener uses IPv4 loopback and checks the remote address. |
| Local trust key | 32 non-zero bytes (256-bit) | fixed | Required `H3_EDGE_LOCAL_TRUST_KEY` in the Go sidecar; .NET `H3LocalTrust` applies the same validation. Missing/invalid key fails startup; there is no default or auto-rotation. |
| Incoming client bidirectional streams per connection | 64 | 1..512 | QUIC transport parameter `max_incoming_streams` from `MaxIncomingStreams`; enforced by quic-go, not an application semaphore. A client exceeding it is flow-controlled/rejected by the QUIC stack. |
| Incoming unidirectional streams per connection | 16 | fixed | QUIC transport parameter; only the library's control/QPACK streams use this. |
| Datagram payload | 1200 bytes | 1..2048 | `MaxDatagramPayload`, also OPEN `maxDatagramPayload`. Client inbound empty/oversize dropped; Fabric DATA above it fails the lane; a payload above the QUIC layer's current limit but within the configured bound is dropped by `SendDatagram` and the lane continues. |
| Ordinary request body | 1 MiB (1048576) | 1..64 MiB | `MaxRequestBody`, enforced as in section 2.1; 413. |
| QUIC idle timeout | 30 s | 1 s..5m | QUIC `MaxIdleTimeout` and HTTP/3 server idle timeout; an idle connection is closed by the library. |
| QUIC handshake idle timeout | 5 s | 1 s..30 s | QUIC handshake limit. |
| Request headers | 16 KiB | fixed | HTTP/3 server `MaxHeaderBytes`; the library rejects an oversized header block (HTTP/3 error handling). |
| Header read window | 10 s | fixed | HTTP/3 server `ReadHeaderTimeout`. |
| Origin response headers | 32 KiB | fixed | Reverse-proxy transport bound; origin header timeout 10 s maps to 504. |
| QUIC stream receive window | 64 KiB initial, 256 KiB max | fixed | QUIC transport parameters for every stream. |
| QUIC connection receive window | 256 KiB initial, 1 MiB max | fixed | QUIC transport parameter. |
| Auth/introspection timeout | 3 s | internal | Go HTTP client timeout for each complete signed exchange (both POSTs). Admission timeout/failure is a generic backend error: 503. Revalidation includes the queue wait for the serialized gate in its deadline; its failure invalidates all open groups (section 5.4). |
| Fabric timeout | 3 s connect, 3 s post-connect deadline and 3 s per-DATA write deadline on the Go side; .NET `OpenTimeout` defaults to 3 s | .NET option 1 ms..24 h | The Go connect timeout is separate from the post-connect deadline covering HELLO, CHALLENGE verification and authenticated OPEN. .NET's timeout covers the complete HELLO → CHALLENGE → OPEN exchange. Failure yields 503 before the lane is committed when it is detected before commit. After OPEN, a blocked DATA write times out and fails only that lane. |

Zero numeric configuration values request the documented defaults; negative or over-range values and timeouts below one second are rejected at startup. These are count/time/size guards, not a guarantee against every resource-exhaustion pattern; no connection-level CPU or heap quota, per-subject quota or rate limit exists in this slice.

The Go introspection client serializes complete exchanges through a one-entry gate. An admitted TS1 request that is waiting for this gate is still holding an auth slot, so at most the configured 32 auth slots can wait here by default; the gate is not a queue and does not add concurrency. The challenge and capability limits in section 5.3 are independent `H3LocalTrust` bounds. Reaching either bound, or a key/proof failure, never authorizes work.

Revalidation workers are not admitted through the auth handler slots: they are bounded by the lane cap (one per active token group) and send at most one exchange per group per interval. They use the same gate, so a slow revalidation can delay an admission and vice versa. A successful revalidation consumes a challenge but no capability. `Server.Close` first closes the QUIC connections and waits for the lane handlers; their deferred unregister cancels and drops the group's retained Authorization reference when the last lane leaves. Closing the registry then cancels any remaining workers, drops any remaining retained references and waits for all workers before `Close` returns.

`Server.Close` stops accepting, closes all tracked QUIC connections with HTTP/3 `H3_NO_ERROR` (`0x100`) and reason `server closing`, waits for connection and lane goroutines, closes the HTTP/3 server, releases the UDP socket and closes idle origin/introspection clients. It is idempotent; the UDP port can be rebound afterwards if no other process took it. In-flight Fabric peers see CLOSE or connection loss. New work is refused after closure begins. SIGINT/SIGTERM request this shutdown in a standalone run. With `-shutdown-on-eof` the CLI also requests it when stdin reaches EOF; ServerHost uses that mode after closing the child's stdin and kills the child tree if it has not exited within its grace period.

## 8. Configuration validation summary

`-shutdown-on-eof` is an optional boolean lifecycle flag (default false), not a wire setting. `-max-request-body` accepts 1..64 MiB; the ServerHost launcher uses 65536 to match its controlled cover origin. `-listen` accepts only an optional IP literal host plus a port (0..65535), with port 0 requesting an ephemeral port; hostnames and IPv6 zones are rejected. An empty host or wildcard literal binds all addresses for that family. `-origin` is exactly `http`, a literal loopback IP, an optional port 1..65535, and path empty or `/`; no userinfo, query or fragment. `-introspect` follows section 5. `-fabric` is a literal loopback IP and port 1..65535. `-cert` and `-key` must be nonempty and loadable as a PEM certificate/key pair. Logging level is validated by the CLI; invalid configuration prints an error without secrets and exits nonzero. There is no runtime configuration API or hot reload. On the launcher side, the optional ServerConfig `h3` section contains only `edgeExecutablePath`, `listenerId`, optional `port` (0 reuses the selected TCP port number), `tokenStoreDirectory` and `allow` (the same strict TCP CIDR/port rule type as `httpLane.allow`); it maps those fields to the launcher settings here and does not expose child tuning. Config-bearing `httpLane` and `h3` each keep independent credentials, path/allowlist and transport policy; selecting the same existing token-store directory is the only shared record source.

Every local component must use the same 32-byte non-zero trust key: the sidecar reads only `H3_EDGE_LOCAL_TRUST_KEY` (canonical unpadded base64url of 32 bytes) from its environment at startup, never from a command-line flag or file inside the sidecar. The .NET host creates `H3LocalTrust` from the same key and gives that instance to both `BearerIntrospectionServer` and `FabricListener`. Instances with different keys or separate trust state cannot verify each other's challenges or redeem capabilities and fail closed. Missing, malformed, all-zero or wrongly sized key material is rejected before serving. Key generation, secure delivery and process-lifecycle cleanup belong to the launcher/operator. The opt-in ServerHost composition performs per-launch generation and child start/stop; there is no automatic rotation of an active process. The key is not encrypted, and process-memory access or a launcher compromise is outside the protection this protocol can provide.
