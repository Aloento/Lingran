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

## 3. TS1 authentication and lane establishment

A TS1 request is an extended CONNECT: `:method` `CONNECT`, `:protocol` `ts1`, `:scheme` `https`, `:authority` and an origin-form `:path` (for example `/ts1`). quic-go rejects an incorrectly shaped extended CONNECT before the handler. The sidecar handles only `:protocol ts1`; any other extended protocol or plain CONNECT receives 404. The path is not used for routing.

The checks below happen in order before any TS1 data is accepted:

1. **Peer HTTP/3 datagram setting.** The handler waits for the peer's SETTINGS through the `http3.Settingser` interface and requires `EnableDatagrams == true` (the peer sent `SETTINGS_H3_DATAGRAM` `0x33=1`). If the setting is absent or false, the response is `404 not found`, with no `WWW-Authenticate`, no introspection call and no Fabric connection. A client that negotiates QUIC datagrams but omits the HTTP/3 setting, or omits both, is rejected. The gate applies even to a request carrying a valid-looking bearer.
2. **Authorization syntax.** Exactly one `Authorization` header field must be present. Its value is accepted only if the scheme is `Bearer` compared case-insensitively, followed by one literal space (extra leading spaces before the token are allowed, tabs are not), then a token of 1 to 8192 characters from `ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/"`, optionally followed by trailing `=` padding. Missing, wrong-scheme, malformed, empty, over-long or duplicate fields receive a uniform `401 unauthorized` with `WWW-Authenticate: Bearer`; introspection and Fabric are not contacted. This syntax check is not authentication and the token bytes are never interpreted by the sidecar.
3. **Auth concurrency slot.** At most `MaxAuthRequests` introspection calls run concurrently. If no slot is free, return the uniform `503 service unavailable` with `Retry-After: 1`; do not call introspection or Fabric.
4. **Delegated introspection.** The complete original `Authorization` field value is forwarded verbatim in a single h2c POST to the configured URL (section 5). The call has a 3 s timeout and is not retried or cached. An explicit negative decision (introspection 401/403, or 200 with `active=false`) produces `401 unauthorized` with `WWW-Authenticate: Bearer`. Any other failure (transport, timeout, 3xx or other status, malformed/oversized body, 200 with `active=true` but missing or invalid identity) fails closed with `503 service unavailable` and `Retry-After: 1`. Neither outcome reaches the Fabric lane slot or dials Fabric. A cancelled request context ends handling without a response.
5. **Lane concurrency slot.** At most `MaxLanes` authenticated lanes exist concurrently. If no slot is free, return `503` with `Retry-After: 1`; no Fabric connection is made.
6. **Fabric open.** A random lane id is generated and a Fabric OPEN record is built from the introspected identity. One loopback TCP connection is dialled and its first frame is OPEN (section 6). Dial or OPEN-write failure yields `503` with `Retry-After: 1` after the lane slot is released. Only after the OPEN write succeeds does the handler commit the lane.

On success the response is `:status 200` with `Content-Type: application/ts1`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and no body framing headers. The header block is flushed before the lane begins. There is no 1xx and no response-stream payload. The 200 commits the lane even if Fabric closes immediately afterwards; closures after that point are normal or abnormal stream termination as in section 4.5, not HTTP error statuses.

Authenticated success requires a positive introspection result; syntactically valid but unknown, inactive or unverifiable credentials never open a lane. The response after an introspection result never reveals whether a token exists, is inactive or is expired beyond the uniform 401/503 distinction (backend unavailable is 503).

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

The lane fails if any bytes arrive on the TS1 stream, the Fabric peer sends a malformed frame, an oversized/zero DATA frame, an unexpected OPEN, or EOF without CLOSE, a goroutine gets an unexpected Fabric or receive error, or the parent context is cancelled. On a still-live stream the server cancels both stream directions with `H3_REQUEST_CANCELLED` (`0x10c`); the client sees a response-body error rather than clean EOF. It closes the Fabric connection with best-effort CLOSE and releases the lane slot. Other streams and lanes are unaffected. The connection remains usable for new lanes after the failed stream terminates, subject to the connection and stream limits.

An abrupt Fabric transport reset can mean a preceding best-effort CLOSE was lost when unread bytes caused a TCP reset; the peer must still treat loss of the TCP connection without CLOSE as abnormal. The exact HTTP/3 application error observed at the client can be affected by library error wrapping; tests assert the `H3_REQUEST_CANCELLED` outcome on the loopback stream-reset path and `H3_NO_ERROR` on server shutdown.

## 5. Introspection contract (h2c, loopback only)

The configured `-introspect` URL must be `http` with a literal loopback host (127.0.0.0/8 or ::1), an optional port, a non-empty path, and no user info, query, fragment, whitespace or control bytes. DNS names such as `localhost` are rejected, so no resolution can redirect the call. There is no TLS on this local hop: the operator must keep it on the trusted host/loopback boundary. The Go client uses HTTP/2 over cleartext with prior knowledge (`SetUnencryptedHTTP2(true)`), disables environment proxies, does not follow redirects, uses a dedicated connection pool with 16-connection and 30 s idle limits, caps response headers at 8 KiB (library client bound) and allows at most 16 KiB of response body. The client timeout is 3 s, including connecting.

Request:

```http
POST {configured path} HTTP/2
Host: {configured loopback host:port}
Authorization: {complete original field value, verbatim}
Accept: application/json
```

No request body is sent. The endpoint must accept HTTP/2 prior-knowledge cleartext and a POST with the original `Authorization` value. The sidecar does not parse the token, check revocation locally, add another header, retry, cache or persist a result. HTTP/2 protocol errors or connection failures fail closed. Concurrent calls are bounded by the auth slots (default 32); the transport's connection pool is also bounded independently at 16 connections per host.

Response contract:

| Introspection response | Sidecar meaning | TS1 result |
| --- | --- | --- |
| `200` JSON object with `"active": true` and valid `"sub"` and `"jti"` strings | Authenticated principal: `Subject = sub`, `TokenID = jti` | Continue to lane slot and Fabric OPEN |
| `200` with `"active": false` | Explicit negative | 401, no lane |
| `401` or `403` | Negative decision | 401, no lane |
| Other 2xx/3xx/4xx/5xx status, transport or timeout failure, non-JSON body, body over 16 KiB, `active` not a JSON boolean | Backend unavailable/invalid | 503 with `Retry-After: 1`, fail closed, no lane |
| `200` with `"active": true` but missing/invalid `sub` or `jti` | Invalid backend response | 503, fail closed, no lane |

The body is decoded as one JSON object with fields `active` (boolean), `sub` (string) and `jti` (string). Unknown object members are ignored by Go's JSON decoder; trailing non-whitespace data, malformed JSON or wrong field types fail the response. Each identity string must be 1..128 bytes of printable ASCII `0x21..0x7e` (no spaces or controls). The TS1 Authorization value must itself satisfy section 3, but the endpoint is authoritative for whether it maps to an active principal. The endpoint should return the exact field names above and must not echo the credential. `sub` and `jti` are placed in the local Fabric OPEN record; the bearer value never is.

This module ships only the Go client. The controlled .NET endpoint that shares the bearer-token store is a separate workstream; this document is its interoperability contract. The tests use an in-process h2c server that rejects non-HTTP/2 or non-POST requests and synthetic placeholder tokens.

## 6. Fabric local IPC contract, version 1

Fabric is a loopback TCP service configured by `-fabric`. It is a strict, per-lane IPC transport to the .NET Fabric session adapter, not a network protocol and not a datagram transport. Each authenticated TS1 lane opens its own TCP connection; there is no connection reuse, multiplexing, TLS or authentication on this hop—the loopback boundary and OPEN identity are the trust basis. The sidecar dials with a 3 s timeout and 15 s keepalive, sets a 3 s write deadline only for the initial OPEN write, and clears it before returning. One Fabric connection maps to one lane; closing it ends that lane only.

### 6.1 Frame encoding

Every frame is an 8-byte header followed by a payload, all integers big-endian:

```text
offset  size  field
0       1     version = 1
1       1     type: 1 = OPEN, 2 = DATA, 3 = CLOSE
2       2     reserved = 0 (u16)
4       4     payload length (u32, big-endian)
8       N     payload bytes
```

The header is always 8 bytes. `length` counts payload bytes only. Reject a frame before allocating its payload when the version is not 1, reserved is non-zero, type is unknown, or length violates the type bounds below. Frames are written with one `Write` of header plus payload. TCP is a byte stream: a reader must use full reads for the header and payload rather than assume one read equals one frame.

| Type | Name | Payload bound | Direction and semantics |
| --- | --- | --- | --- |
| 1 | OPEN | 1..1024 bytes of JSON | Exactly once, first frame, edge to Fabric only. A second OPEN or a Fabric-sent OPEN is a protocol violation. |
| 2 | DATA | 1..`maxDatagramPayload` from that lane's OPEN, and never over 2048 absolute | Either direction; one frame carries one opaque TS1 payload. A zero-length or over-limit frame is a protocol violation. There is no coalescing. |
| 3 | CLOSE | length 0 | Terminal in either direction; carries no reason code. The receiver treats it as clean end-of-lane for that direction. |

The generic codec's write helper permits DATA up to the absolute 2048-byte frame maximum; the per-lane connection enforces the lane's smaller OPEN bound on both send and receive. `MaxDatagramPayload` is configurable 1..2048 (default 1200) and must equal the OPEN field. Quic-level payloads can be dropped before a Fabric frame is written (section 4.1), but Fabric must never emit a zero-length or over-OPEN-limit frame.

### 6.2 OPEN record

The edge sends OPEN immediately after TCP connect and before any DATA. It is compact UTF-8 JSON with exactly these five members (field order as emitted; parsers must accept object member order, reject unknown members and reject trailing data):

```json
{"version":1,"laneId":"00112233445566778899aabbccddeeff","subject":"subject-1","tokenId":"sample-token","maxDatagramPayload":1200}
```

The example values are synthetic. Validation rules (mirrored by the Go `fabric.Open.Validate` and required of the .NET adapter):

- `version`: integer `1` only.
- `laneId`: exactly 32 lowercase hexadecimal characters generated from 16 random bytes for this lane. It is a correlation id, not an authorization credential; do not log it together with user data outside controlled diagnostics.
- `subject`: the validated introspection `sub`, 1..128 bytes of printable ASCII `0x21..0x7e`, no spaces or controls. It is the authenticated device/person subject within the TS1 domain.
- `tokenId`: the validated introspection `jti`, same grammar and length bounds. It identifies the token record, not the token secret.
- `maxDatagramPayload`: integer 1..2048, equal to the OPEN's lane bound and the configured sidecar value. It bounds DATA payloads in both directions for this connection.

OPEN must not contain the bearer token, token label/secret, peer IP address or request headers. The sidecar's identity mapping is `Subject = sub` and `TokenID = jti`; the Fabric adapter is responsible for binding the OPEN identity to the .NET Fabric session, policy and any routing state. A failed OPEN write at the edge produces a 503 before any 200 is sent; a peer that reads OPEN and rejects it should close TCP and the resulting lane fails normally (after the edge's 200) with `H3_REQUEST_CANCELLED`. The adapter should not treat the mere receipt of OPEN as proof of successful session admission unless its own validation succeeded.

### 6.3 Ordering, close and errors

After OPEN, DATA frames flow independently in both directions and preserve the order written on each TCP direction; there is no cross-direction ordering guarantee. The following states are well-defined:

- **Clean edge-side end (client FIN or Fabric CLOSE):** the edge attempts to send CLOSE once (best effort) before closing TCP. For client FIN the edge closes its HTTP response direction with FIN; for Fabric CLOSE it also half-closes its response with FIN. The Fabric adapter should send CLOSE on clean shutdown and then close TCP, and should treat edge CLOSE or FIN after its own CLOSE as normal.
- **Fabric sends CLOSE:** the edge returns clean EOF to the HTTP/3 client, ends the lane and releases its slot. Any subsequent bytes on that TCP connection are ignored because the connection is being closed.
- **TCP EOF without a CLOSE:** the edge's `Recv` returns an error distinguishing `EOF without CLOSE`; the lane fails (section 4.5). A read reset or timeout also fails the lane. The edge attempts a best-effort CLOSE before closing in these abnormal paths.
- **Protocol violation from Fabric** (bad version/reserved/type/length, zero/oversize DATA, unexpected OPEN, malformed JSON or invalid OPEN field values): the lane fails as above and the TCP connection is closed. Unread inbound bytes can turn the final close into a TCP reset, which can cause the peer to miss the edge's best-effort CLOSE.
- **Dial/write OPEN failure or busy Fabric:** the sidecar returns 503 before committing the lane; no Fabric connection exists or the failed one is closed. Fabric has no separate status frame; a peer that wants to reject a session can close the connection (after 200 that becomes an abnormal lane failure rather than an HTTP status).

The Go implementation treats `Recv` as yielding `io.EOF` for a clean CLOSE and a distinct error for transport EOF without CLOSE. It reads at most one frame per call and rejects oversized frames from the header length before allocating the payload. The .NET adapter must enforce the same limits and semantics; sharing a parser with permissive defaults (for example allocating a payload based on an unchecked 32-bit length, accepting unknown OPEN fields, or treating TCP EOF as clean) does not satisfy this contract.

## 7. Limits, saturation and shutdown

All limits are static per process. Counts are acquired without blocking and released on completion; saturation returns the uniform 503 (or the library-level QUIC error stated below) rather than queueing indefinitely.

| Limit | Default | Validated range | Enforcement point and overflow behavior |
| --- | --- | --- | --- |
| Concurrent connections | 64 | 1..1024 | Admission after QUIC accept. A connection above the cap is closed with HTTP/3 `H3_EXCESSIVE_LOAD` (`0x107`); the accepted connections continue. |
| Concurrent ordinary proxy requests | 128 | 1..1024 | Handler slot; exhaustion returns 503 with `Retry-After: 1` before proxying. |
| Concurrent introspection calls | 32 | 1..512 | Handler slot; exhaustion returns 503 with `Retry-After: 1` before the backend call. |
| Concurrent TS1 lanes | 32 | 1..512 | Slot after successful introspection, held for the lane lifetime; exhaustion returns 503 with `Retry-After: 1` before Fabric dial. |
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
| Auth/introspection timeout | 3 s | internal | A timeout is a generic backend error: 503 after authentication begins. |
| Fabric dial and OPEN write | 3 s | internal | Failure yields 503 before the lane is committed. |

Zero numeric configuration values request the documented defaults; negative or over-range values and timeouts below one second are rejected at startup. These are count/time/size guards, not a guarantee against every resource-exhaustion pattern; no connection-level CPU or heap quota, per-subject quota or rate limit exists in this slice.

`Server.Close` stops accepting, closes all tracked QUIC connections with HTTP/3 `H3_NO_ERROR` (`0x100`) and reason `server closing`, waits for connection and lane goroutines, closes the HTTP/3 server, releases the UDP socket and closes idle origin/introspection clients. It is idempotent; the UDP port can be rebound afterwards if no other process took it. In-flight Fabric peers see CLOSE or connection loss. New work is refused after closure begins.

## 8. Configuration validation summary

`-listen` accepts only an optional IP literal host plus a port (0..65535), with port 0 requesting an ephemeral port; hostnames and IPv6 zones are rejected. An empty host or wildcard literal binds all addresses for that family. `-origin` is exactly `http`, a literal loopback IP, an optional port 1..65535, and path empty or `/`; no userinfo, query or fragment. `-introspect` follows section 5. `-fabric` is a literal loopback IP and port 1..65535. `-cert` and `-key` must be nonempty and loadable as a PEM certificate/key pair. Logging level is validated by the CLI; invalid configuration prints an error without secrets and exits nonzero. There is no runtime configuration API or hot reload.

