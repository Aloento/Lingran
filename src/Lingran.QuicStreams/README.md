# Lingran.QuicStreams — QUIC-STREAM/1 and HTTP/3 exit profiles

This project implements two explicit exit profiles selected by `QuicStreamProfile` / `quicStream.profile`: default **LegacyV0** `ts1-quic-stream/1` (thin TCP exit with optional RFC 9221 UDP DATAGRAM) and opt-in **Http3Exit** (standard HTTP/3 cover/tunnel on the public cover endpoint). Within LegacyV0 it also implements the opt-in **QUIC-FEC/1** TCP profile (`ts1-quic-fec/1`, selected by `quicStream.fec.enabled` / `--quic-fec`, default off, not wired into Desktop). It is pure C# on top of the managed `Meziantou.Framework.MsQuic` binding and .NET/Kestrel HTTP/3 (app-local native MsQuic 2.6.5 OpenSSL), reuses the existing certificate validation, bearer authentication, `TcpExitProtocol`, `ITcpExitAuthorizer` and exit connectors, and composes into real `ClientHost` and `ServerHost` instances. The CLI selects the profile through `quicStream.profile` and composes through `QuicStreamClientHostComposer` with a required trust root and no silent fallback between profiles; Desktop supports LegacyV0/TCP and explicit `http3Exit`/`u2Look`, and QUIC-FEC/1 is not wired into Desktop. The server `ServerConfig.quicStream` section wires the profile (`check-config` validates without binding; `serve` uses `QuicStreamServerHost` with the real cover host, a live-reloadable certificate snapshot and cleanup). Client `ClientConfig.quicStream` is carrier selection, LegacyV0 tuning, UDP DATAGRAM opt-in (`enableDatagrams`; rejected with `http3Exit`) and the opt-in QUIC-FEC/1 `fec` section (requires `enableDatagrams`; rejected with `http3Exit`). The legacy HTTP-lane and TS1 carrier projects have been removed. Nothing here is a production security or anti-detection qualification, and no native binaries are committed.

The profile does not carry TS1 sessions, `TS1_PACKET` frames, WDRR, acknowledgements or
sequence numbers. QUIC owns ordering, retransmission, flow control and congestion control;
each later client-initiated bidirectional stream is one reliable TCP exit flow.

## What it adds

- **Server host** — `QuicStreamServerHost.StartAsync(ServerConfig, QuicStreamServerOptions,
  ServerHostOptions?, CancellationToken)` starts the real `ServerHost` (cover HTTPS) and a
  separate QUIC-STREAM/1 listener on the options' `ListenEndPoint`, using a cloned snapshot of
  the host's current cover certificate for each new handshake. `DirectServer` is the public `QuicStreamSessionServer`
  with its `Statistics` counters and `GetConnectionStatisticsSnapshots()`. A lower-level
  `QuicStreamSessionServer.StartAsync(QuicStreamServerOptions, CancellationToken)` is also public.
  `ReloadCertificateAsync` reloads the cover certificate and the next QUIC handshake uses the
  replacement; `CurrentCertificateFingerprint` reports the certificate currently selected for new
  handshakes. Existing connections keep the certificate they negotiated with, and a failed reload
  keeps the previous certificate active. Lower-level callers can supply a per-handshake
  `QuicStreamServerOptions.CertificateSource` returning a `QuicStreamServerCertificate`; the
  session server caches connection options by certificate fingerprint under a lock.
- **Client side** — `QuicStreamClientHostComposer.CreateHost(plan, policySnapshot, secrets,
  QuicStreamClientOptions, ClientHostOptions?)` returns a real `ClientHost` whose exits are direct
  QUIC-STREAM/1 `IClientHostDirectTcpExit` sessions (`QuicStreamExitSession`).
  The QUIC-STREAM/1 profile is the only transport bound on those nodes: no legacy TS1 carrier,
  authentication gate, runtime or fallback is attached. `Bind`, `BindExits` and the
  `out IReadOnlyList<QuicStreamNodeBinding>` overloads expose the validated per-node bindings.
- **Client exit session** — `QuicStreamExitSession(nodeId, endpoint, serverName, credential,
  QuicStreamClientOptions)` is itself an `IClientHostDirectTcpExit`: `StartAsync` resolves the
  endpoint and performs admission, `OpenTcpExitAsync(TcpExitRequest, CancellationToken)` opens one
  TCP exit flow and returns an `IEntryTcpFlow` whose `ReadAsync`, `WriteAsync` and
  `CompleteWritesAsync` map directly to QUIC stream reads, writes and FIN. Existing ClientHost
  SOCKS5/HTTP entry, policy, custom DNS and exit-health code paths are unchanged for TCP. When
  `EnableDatagrams` is negotiated, the session also implements `IClientHostDirectUdpExit`, and
  `OpenUdpExitAsync(UdpExitRequest, CancellationToken)` opens one UDP association over a tagged
  reliable control stream plus best-effort sibling DATAGRAMs.
  `QuicStreamExitSession.Statistics` snapshots its server-to-client UDP DATAGRAM counters
  (`DatagramsReceived`, `DatagramIngressDropped`, `DatagramQueueDropped`), complementing the
  existing server `QuicStreamSessionServer.Statistics` and both sides'
  `GetConnectionStatisticsSnapshots()`.
- **Exit seam** — each flow is authorized through the existing `ITcpExitAuthorizer` with the new
  `TcpExitAuthorizationContext(uint FlowId, TcpExitRequest Request)` (no TS1 session; `FlowId` is the
  QUIC stream id) and dialed through the existing exit connector with its `ConnectTimeout`.
  UDP associations reuse `IUdpExitAuthorizer`/`IUdpExitConnector` (default-deny authorizer,
  `SocketUdpExitConnector`) with the same shared per-connection and global flow caps; denied,
  failed or over-cap opens return the existing `UdpExitStatus` values.

## Protocol

- **Transport** — QUIC v1 with TLS 1.3 only and the single ALPN `ts1-quic-stream/1`. 0-RTT is
  never offered or accepted. RFC 9221 DATAGRAM is opt-in on both sides (`EnableDatagrams`, default
  `false`); when either side does not negotiate it, UDP opens fail closed as `Unavailable` on
  the client (no control stream) or answer `InvalidRequest` + FIN on the server. There is no
  reliable-stream UDP fallback.
- **Stream limits** — the server advertises `max(66, MaxConcurrentFlowsPerConnection + 2)` inbound
  bidirectional streams (66 at the default 64 flows; 258 at the maximum 256 flows). The client
  advertises 0 inbound bidirectional streams; both advertise 0 inbound unidirectional streams. The
  server never opens a stream; each client-initiated bidirectional stream after admission is one
  flow, and unidirectional streams are a protocol violation.
- **Admission** — the first client-initiated bidirectional stream must be stream id 0 and must
  carry the existing bounded `TS1Q` admission frame (magic `TS1Q`, version 1, reserved 0, big-endian
  token length 1..43, canonical bearer token), authenticated through the existing
  `BearerTokenService`. The server accepts exactly one admission attempt per connection and only
  after authentication. Success writes the single byte `0x00` and FINs the admission stream; the
  client reads exactly one byte and sends no control frames afterwards. A rejected or timed-out
  bearer writes `0x01`, FINs and closes with `0x1001`; no admission slot closes with `0x1002`;
  a malformed preamble, a non-admission frame on stream 0, or extra bytes closes with `0x1003`.
  The client opens no flow before Accepted. The server creates no flow state, reads no flow bytes
  and dials no exit before authentication succeeds; a flow stream opened early is deferred and, only
  after `0x00 Accepted`, processed as an ordinary flow stream without closing the connection.
- **Flow open** — after `0x00 Accepted`, each later client bidirectional stream begins with the
  existing `TcpExitProtocol` open header: 9 bytes for IPv4 or 21 bytes for IPv6. The server reads
  exactly that header within `HeaderReadTimeout` (5 s default), invokes the authorizer before the
  connector, dials with `ConnectTimeout` (10 s default), and writes the two-byte reply
  `[1, TcpExitStatus]` (`Success=0`, `Denied=1`, `ConnectionRefused=2`, `Timeout=3`,
  `ConnectFailed=4`, `LimitExceeded=5`, `InvalidRequest=6`, `Unavailable=7`). `Success` is written
  only after the TCP connection is established. Pipelined payload after the open header is
  buffered but forwarded only after `Success`; for any non-success status the server writes the
  two bytes, FINs, sends `STOP_SENDING(0x2005)` and discards anything else without dialing or
  forwarding. The client maps non-success statuses to its existing exit failures without retry.
- **Relay** — after `Success`, raw bytes flow in both directions. FIN is a half-close: a server FIN
  means the target reached EOF; a client FIN calls `Shutdown(SocketShutdown.Send)` on the exit
  socket. The flow completes when both directions finish. A FIN or reset before the full 2-byte
  status is an I/O failure on the client, never a clean EOF.
- **Stream resets** — `0x2001 CLIENT_ABORT` (client resets send and stops receive; the server closes
  the exit socket without a status), `0x2002 EXIT_IO_ERROR` (after `Success`, an exit socket I/O
  error resets and stops the stream; the client observes an `IOException`, not EOF),
`0x2003 FLOW_OPEN_MALFORMED` (invalid, truncated, bad-prefix or oversize header; the flow is reset
and counted, and reaching three malformed opens per connection closes with `0x1003`),
`0x2004 FLOW_OPEN_TIMEOUT` (header not complete within `HeaderReadTimeout`; the stream is reset),
and `0x2005 FLOW_OPEN_REJECTED` (`STOP_SENDING` after a non-success status). Receiving
`STOP_SENDING` stops sending, fails the flow and closes the exit socket. A reset affects only its
own stream; a connection close or idle timeout fails every flow on that connection with no remap
or replay onto a new connection.
- **Connection close codes** — `0x1001 AuthenticationRejected` (fatal, no retry),
  `0x1002 CapacityExceeded`, `0x1003 ProtocolViolation`, `0x1004 ServerShutdown`,
  `0x1005 HandlerFailure`.
- **UDP control stream** — a client bidirectional stream that starts with `0x02` is a UDP
  association; TCP opens remain unchanged and untagged. The control stream carries
  `0x02 | UdpExitProtocol.EncodeOpen` (10 bytes IPv4 / 22 bytes IPv6) followed by one 3-byte
  `UdpExitProtocol.EncodeStatus` response (`[1, 0x81, UdpExitStatus]`). After a `Success`
  status the server keeps the reliable stream open and reads it only to observe FIN, RESET or
  STOP_SENDING; application bytes on the control stream after OPEN are a protocol failure
  (`0x2003`, stream reset, connection stays up). FIN/RESET/STOP_SENDING ends and cleans up the
  association. Malformed or timed-out UDP opens use the existing flow-open accounting
  (`0x2003` reset, three malformed opens per connection close `0x1003`; `0x2004` reset on
  `OpenTimeout`).
- **UDP DATAGRAMs** — after a successful OPEN, payloads travel in best-effort sibling
  RFC 9221 DATAGRAM frames: big-endian `u32 flow_id | u8 version=1 | u8 kind=0x02 | UDP payload`
  (6-byte header). `flow_id` is the control stream's QUIC stream id (0..`uint.MaxValue`),
  so packets cannot be guessed before the association is established. Unknown, closed,
  not-yet-successfully-established, malformed or wrong-version/wrong-kind flow datagrams are
  dropped silently without closing the connection. Maximum UDP payload is
  `min(65507, MaxDatagramSendSize - 6)`; oversized payloads are dropped (or rejected by the
  application as an oversized receive), never fragmented across DATAGRAMs. No ordering, delivery,
  retransmission or deduplication guarantee beyond QUIC congestion control and pacing; no FEC in
  v0. Up to 32 inbound DATAGRAMs received before admission are bounded, drained and discarded, and
  never relayed or turned into flow state; only after admission is a datagram looked up against an
  established flow. Each flow buffers at most `MaxPendingDatagramsPerFlow` received payloads
  (drop-oldest), keeps at most one upstream send in flight, and enforces `IdleTimeout` and
  `MaxFlowLifetime`; exit socket send/receive errors reset the control stream
  `0x2002 EXIT_IO_ERROR` and increment the exit-error counter.
- **Thin-only startup** — the profile never binds a legacy TS1 carrier, runtime, authentication
  gate or fallback. An explicit `no_application_protocol` (transport error `0x178`) handshake
  refusal leaves `QuicStreamExitSession` `Unavailable`, so `ClientHost.StartAsync` fails cleanly
  with `client_host.no_eligible_carrier` without opening a local proxy, and sends zero bearer bytes
  and creates zero fallback connections or authentication attempts. Certificate, hostname and every
  other handshake or admission failure remain fatal or unavailable as before; there is no ALPN
  fallback. The legacy direct-TS1 MsQuic carrier, host and their tests were removed.

## Defaults, bounds and timeouts

| Setting | Default | Accepted range |
| :--- | :--- | :--- |
| `StreamReceiveWindowBytes` | 16 MiB | power of two, 1–64 MiB |
| `ConnectionFlowControlWindowBytes` | 64 MiB | power of two, at least the stream window, at most 256 MiB |
| `StreamReceiveBufferBytes` | 64 KiB | 4 KiB–1 MiB |
| `ReceiveWindowBudgetBytes` (server) | 256 MiB | at least 64 MiB; `MaxConcurrentSessions × ConnectionFlowControlWindowBytes` must not exceed it or options are rejected at startup |
| `CongestionControlAlgorithm` | `Bbr` for `LegacyV0`; `Cubic` for `Http3Exit` (omitted value is profile-aware) | `Default`, `Cubic`, `Bbr` |
| `MaxConcurrentSessions` (server) | 4 | 1–32, counting unauthenticated plus active admission slots |
| `MaxConcurrentFlowsPerConnection` (server) | 64 | 1–256; the server advertises `max(66, this value + 2)` inbound bidirectional streams (66–258) |
| `MaxConcurrentFlows` (server) | 64 | 1–4096, shared across connections |
| `MaxMalformedOpenHeaders` (server) | 3 | 1–64 malformed opens per connection before closing `0x1003`; successful flows do not reset the counter |
| `StreamBufferSize` (server relay buffer) | 16 KiB | 16 KiB–1 MiB per direction |
| `HandshakeTimeout` | 10 s | bounded positive |
| `AuthenticationTimeout` | 10 s | bounded positive |
| `HeaderReadTimeout` (server) | 5 s | bounded positive |
| `ConnectTimeout` (server) | 10 s | bounded positive |
| `CleanupTimeout` (server) | 5 s | bounded positive |
| `IdleTimeout` | 120 s | bounded positive |
| `ShutdownTimeout` | 10 s | bounded positive |
| `EnableDatagrams` (client/server) | `false` | opt-in RFC 9221 DATAGRAM; server config `udpExit` enables it |
| `UdpOptions.MaxDatagramPayloadBytes` | 65507 | 1..65507, intersected with the negotiated `MaxDatagramSendSize - 6` |
| `UdpOptions.MaxPendingDatagramsPerFlow` | 512 | 1..1024, drop-oldest best-effort queue |
| `UdpOptions.OpenTimeout` | 5 s | bounded positive; UDP open-header deadline |
| `UdpOptions.AuthorizationTimeout` | 5 s | bounded positive |
| `UdpOptions.ConnectTimeout` | 10 s | bounded positive |
| `UdpOptions.IdleTimeout` | 60 s | bounded positive, association idle expiry |
| `UdpOptions.MaxFlowLifetime` | 5 min | bounded positive, absolute association lifetime |
| `UdpOptions.CleanupTimeout` | 5 s | bounded positive, status/dispose cleanup |
| `UdpAuthorizer` (server) | `DenyAllUdpExitAuthorizer` | `IUdpExitAuthorizer`; ServerHost maps `quicStream.udpExit.allow` to `UdpExitAllowlistAuthorizer` |
| `UdpConnector` (server) | `SocketUdpExitConnector` | `IUdpExitConnector` |

`Profile = Http3Exit` serves the tunnel from the platform HTTP/3 stack (the cover Kestrel listener on the server, `SocketsHttpHandler` on the client), which owns its QUIC transport settings. `QuicStreamServerOptions.Validate` and `QuicStreamClientOptions.Validate` therefore reject non-default `StreamReceiveWindowBytes`, `StreamReceiveBufferBytes`, `ConnectionFlowControlWindowBytes` and `Bbr` for `Http3Exit`; the server's `StreamBufferSize` relay buffer is still honored by `Http3ExitTunnelHandler`. Only the MsQuic `LegacyV0`/FEC profiles apply the receive-window and congestion-control options. LegacyV0 now defaults to BBR on both client and server for binaries built from this revision; explicit `CongestionControlAlgorithm = Cubic` (or `quicStream.congestionControl: "cubic"` in config) is the opt-out, and `Http3Exit` still resolves an omitted value to CUBIC and rejects `Bbr`. Pacing is left at the MsQuic default and is not configurable; `CongestionControlAlgorithm` applies independently to each endpoint's send direction (QUIC does not negotiate congestion control, so mixed peers interoperate, no automatic fallback occurs, and both client and server must select the same preference to use it in both directions). `BbrInflightGain` (`double?`) controls the C# sender-side BBR inflight guard added in `BbrInflightGuard.cs`: omitted/null automatically selects gain 1.5 only for `legacyV0` + `Bbr`, `0` disables it, and an explicit finite gain in `[1.0, 2.0]` enables it; invalid ranges throw `ArgumentOutOfRangeException` and nonzero gains with any other profile or CUBIC throw `ArgumentException`. The guard samples `MsQuicConnection.GetNetworkStatistics()` (new read-only `QUIC_PARAM_CONN_NETWORK_STATISTICS`) and `GetStatistics()` for minimum RTT, targets `clamp(bandwidth × minRtt × gain, 256 KiB, 256 MiB)`, activates only at BDP ≥ 512 KiB, waits 5 ms steps, and fails open if native estimates are unavailable or the connection is disposed. Client `QuicStreamExitSession`/`QuicStreamTcpFlow` and server `QuicStreamSessionServer.PumpExitToClientAsync` each create one guard per plain LegacyV0 BBR connection for bulk outgoing stream writes; FEC/UDP-FEC and `http3Exit` paths do not create one. The guard never changes the native congestion-control algorithm, wire format or pacing settings.

Each relay direction uses one buffer of `StreamBufferSize` (16 KiB default) and keeps at most one
outstanding `WriteAsync`; there is no additional send queue. Flow and admission caps release on
completion or reset. A failed `Success`-status write completes that flow, releases its slot and
counts it as a client abort (`0x2001`) or exit I/O error; it never leaks a flow slot or connection
capacity. Server shutdown closes established connections with `0x1004` and waits up to the
shutdown/cleanup bounds; `DisposeAsync` is idempotent. Client session shutdown moves a connected
session to `Unavailable` and refuses new flows.

## Configuration

Server `ServerConfig.quicStream` accepts `profile` (`legacyV0` default, `http3Exit` opt-in) and, for
LegacyV0, an optional `udpExit` object with a required `allow` array of the same exit allow rules
used by TCP. Omitting `udpExit` leaves DATAGRAM and UDP exit disabled; `http3Exit` rejects `udpExit`
and requires `bind`/`port` to match a configured cover listener. Client `ClientConfig.quicStream`
accepts optional `profile` (`legacyV0` default, `http3Exit` opt-in) and, for LegacyV0, optional
`enableDatagrams: true` (default `false`; rejected with `http3Exit`). In the library, set
`QuicStreamServerOptions.EnableDatagrams`,
`QuicStreamServerOptions.UdpAuthorizer`, `QuicStreamServerOptions.UdpConnector` and
`QuicStreamServerOptions.UdpOptions`; set `QuicStreamClientOptions.EnableDatagrams` and
`QuicStreamClientOptions.UdpOptions` on the client. Unknown config fields remain rejected.

## HTTP/3 exit profile (`profile: http3Exit`)

`QuicStreamProfile.Http3Exit` (JSON `quicStream.profile: "http3Exit"`) is an explicit opt-in on both
client and server; omitting `profile` keeps `LegacyV0`. On the server, `quicStream.bind`/`port` must
match one configured `listeners[]` entry. `QuicStreamServerHost` enables `CoverServerOptions.EnableHttp3`
on that cover listener/port instead of starting the separate MsQuic listener: TCP serves HTTP/1.1 and
HTTP/2 while UDP serves HTTP/3, using one shared certificate snapshot for each new handshake
(`ReloadCertificateAsync` rotates new TCP and UDP handshakes; existing connections survive; failed
reload keeps the previous certificate). `DirectServer` is null and `TunnelEndpoint` reports the bound
cover endpoint. Cover-only mode and the default LegacyV0 listener remain unchanged.

- **Cover parity and fallback.** Welcome, static and mirror H3 responses come from the same cover
  pipeline as TCP HTTPS, with the same status/content/body and cover-specific headers (ignoring
  dynamic Date/Alt-Svc framing). The tunnel path is handled only for HTTP/3 requests that present
  the exact tunnel headers, `Content-Type: application/x-ts1-exit`, `x-lingran-exit: 1` and an
  Bearer-scheme authorization header that the existing `BearerTokenService` accepts against the
  configured token store. Missing, wrong-length, wrong, revoked, expired or malformed-auth requests (and a
  malformed body on an unauthenticated request) call the cover pipeline literally (`next(context)`),
  so no tunnel status/header/body or QUIC close code is exposed and no exit dial or flow slot occurs. To avoid a token-store timing oracle, a tunnel-shaped request whose Authorization header is missing, malformed or not canonical still authenticates a fixed canonical dummy bearer against the same store before falling through; ordinary non-candidate cover traffic does not touch the authenticator. Local native tests now also compare Date presence and each listener's own Alt-Svc pattern between cover-only and H3-exit responses.
- **Authenticated flow.** Each H3 `POST` request is one TCP exit flow. The request body starts with
  the existing 9/21-byte `TcpExitProtocol` open header (pipelined payload is buffered only after
  authentication and forwarded only after the exit connects). The response is `200`,
  `Content-Type: application/octet-stream`, `Cache-Control: no-store`, body `[1, TcpExitStatus]`
  followed by raw relay bytes; non-success statuses return exactly `[1, TcpExitStatus]` and cancel
  the request-body pump. Client FIN calls `Shutdown(SocketShutdown.Send)` on the exit socket; target
  EOF completes the response; client abort cancels/resets the H3 request and exit I/O errors reset
  the response stream so the client observes failure rather than clean EOF. Authenticated malformed
  opens use standard HTTP `400` or stream abort (no custom connection close code or tunnel timer).
  `Http3ExitTunnelHandler` enforces `MaxConcurrentFlowsPerConnection` per H3 connection,
  `MaxConcurrentFlows` globally and `MaxConcurrentSessions` for H3 connections with at least one
  authenticated flow; authenticated capacity exhaustion returns HTTP `200` with `[1, LimitExceeded]`.
- **Transport and client.** Kestrel's QUIC transport defaults are used for H3 (the thin profile's
  custom receive windows/tuning do not override them); 0-RTT is disabled and WebTransport/HTTP/3
  datagrams are not enabled. Alt-Svc is emitted on HTTP/1.1, HTTP/2 and HTTP/3 responses for H3-enabled cover listeners as
  `Alt-Svc: h3=":<port>"; ma=86400` only when that cover listener serves HTTP/3. The client uses
  `HttpClient`, `HttpVersion.Version30`, `RequestVersionExact`, TLS 1.3, explicit trust roots and
  server-name/SNI validation, no TCP or HTTP/1.1/HTTP/2 fallback (no `ConnectCallback` fallback), an
  initial unauthenticated cover GET handshake probe before any bearer is sent, and one authenticated
  POST per flow over the pooled HTTP/3 connection. For a DNS hostname endpoint, resolution is bounded
  by `HandshakeTimeout` and each returned address is tried in resolver order with its own handshake
  probe; a per-address ALPN/TLS-negotiation/transport/timeout failure or non-H3 response moves to the
  next address (`Unavailable` if all fail), while only an actual strict certificate-validator rejection
  sets `Faulted` and stops. `QuicStreamExitSession.ConnectedRemoteEndPoint` reports the connected
  chosen IP endpoint (used by TUN relay protection); the CLI E2E covers a `localhost` endpoint
  resolving `::1` first, falling back to a server bound to `127.0.0.1` and reporting that IPv4 endpoint.
- **No UDP under H3.** The H3 profile is TCP-exit only: `udpExit` on the server config,
  `enableDatagrams: true` on the client config, and `EnableDatagrams` on both option types are
  rejected as `config.option_not_allowed`/`ArgumentException`; the session reports `IsUdpEnabled`
  false and refuses `OpenUdpExitAsync` as `Unavailable` without changing its Connected state. H3
  DATAGRAM, WebTransport and UDP exit remain unsupported; they remain LegacyV0-only.

## Limitations and gaps

- LegacyV0 profile (default), wired into the CLI (TCP and opt-in UDP DATAGRAM), the Desktop runtime (`Desktop.Runtime`, LegacyV0 TCP only; it leaves DATAGRAM disabled) and the optional server `quicStream` section. The opt-in Http3Exit profile is wired through the same `QuicStreamServerHost`/`QuicStreamClientHostComposer` composition (server cover Kestrel HTTP/3 listener + tunnel middleware; client `HttpClient` HTTP/3). Client configuration exposes `profile`, LegacyV0 tuning plus `enableDatagrams`, never trust anchors. No remote or production
  performance, anti-detection or A1 claim is recorded for either profile.
- LegacyV0 carries no TS1 packets, TS1 sessions, WebTransport or HTTP/3 cover. The opt-in Http3Exit profile implements standard HTTP/3 cover/tunnel on the public cover endpoint; WebTransport and HTTP/3 datagrams remain unsupported.
- UDP is best-effort only: no reliable UDP fallback, no ordering/dedup/retransmit, no FEC in v0,
  no fragmentation, and no UDP over TCP streams. Datagram flows share the TCP flow caps; streams
  beyond a cap receive `UdpExitStatus.LimitExceeded`.
- No SNI-based certificate selection (every server name receives the same cover certificate), no
  revocation check (`X509RevocationMode.NoCheck`), no Linux/ARM64 or Schannel evidence, no
  congestion-control performance comparison gated, and no production qualification.
- Anti-detection gaps are recorded in [ADR-0001](../../docs/adr/ADR-0001-anti-detect-hardening.md):
  LegacyV0 still offers only the custom ALPN, lacks real HTTP/3 cover, answers unauthenticated
  admission with distinct bytes/close codes/timers and has library-level fingerprint differences.
  Implemented are wire-neutral live certificate rotation with a repeatable local active-probe
  acceptance check (Slice A), and the opt-in HTTP/3 exit profile (`profile: http3Exit`, Slices B–C)
  with cover/tunnel parity, auth fallback, shared TCP/UDP certificate rotation and bounds tests.
  H3 remains opt-in; promotion, speed-gate evidence and independent anti-detection qualification
  are open.

## Repeatable loopback benchmark (local evidence only)

`tests/Lingran.QuicStreams.Tests/ThinQuicThroughputBenchmarkTests.cs` and
`ThinQuicWeakNetworkBenchmarkTests.cs` add opt-in in-process benchmarks of the thin-QUIC TCP relay:
a real `QuicStreamExitSession` and `QuicStreamSessionServer` over loopback MsQuic, with the production
`SocketTcpExitConnector` forwarding to a local `127.0.0.1` TCP echo server. The throughput file sweeps
server relay buffer and client chunk sizes, compares BBR (LegacyV0 default) with explicit Cubic opt-out,
and measures plain QUIC against QUIC-FEC/1 through the test-only `LossyUdpProxy` (every 37th
client-to-server packet dropped after admission). The weak-network file adds an in-process C# UDP
delay/loss proxy and a second TCP flow that measures application echo RTT p50/p95, verifying every
round's echoed payload and FIN. Both print echo MiB/s, process CPU seconds per GiB, managed allocation
per GiB and native connection-statistics counters (RTT, lost packets, congestion events, cwnd).
Benchmarks stay skipped unless `LINGRAN_MSQUIC_INTEGRATION=1` and `LINGRAN_THINQUIC_BENCH=1` are set;
optional `LINGRAN_THINQUIC_BENCH_MB`/`LINGRAN_THINQUIC_BENCH_ROUNDS` and `LINGRAN_WEAKNET_*` variables
tune them. The full audit, current numbers, the Linux arm64 A1 real UDP-only `tc netem` pre-screen and
the fair Tsubasa/VLESS weak-network validation plan are in
[the thin-QUIC native audit](../../docs/en/thin-quic-native-audit.md); that page records that the
single-host loopback/proxy/tc results are pre-screens and that no two-host WAN or gate-eligible
weak-network result exists.

The vendored binding pools its receive segments and reuses one send-operation slot per
stream, which cut measured managed allocation on this host from about 2.1 GiB per GiB of echo
payload to roughly 50-110 MiB per GiB without changing the wire protocol or buffer sizes. The later
`speed-bbr-default` change only sets the LegacyV0 congestion-control default to BBR (explicit `cubic`
opt-out; `http3Exit`/`streamCoreV1` remain CUBIC). `ThinQuicStreamSendSlotTests` covers many
sequential writes across cancelable and non-cancelable tokens; `Lingran.MsQuic.Tests` has four
managed unit tests for the pooled receive buffer. Throughput on the shared Windows host changed
within run-to-run noise; no speedup or remote claim is made.

## Runtime requirement

The project loads the operator-supplied, approved MsQuic 2.6.5 OpenSSL native runtime from the
application directory (Windows x64 and Linux arm64 for the recorded evidence). The binary is not committed and the
shared .NET runtime's older 2.5.12 is not an acceptable substitute; Schannel builds are rejected.
This is the same native runtime requirement as `Lingran.MsQuic` and `Lingran.MsQuic.Hosting`.

On Linux, high-throughput deployments of the thin DATAGRAM exit need the operator to set
`net.core.rmem_max >= 32 MiB`; MsQuic sets `SO_RCVBUF` itself. The product documents this
requirement only and never modifies `net.core.*` sysctls.

## Tests

`tests/Lingran.QuicStreams.Tests` contains 98 tests at the FEC review tip `7a688e67` (pre-merge): 35 ungated unit tests (wire constants,
defaults and bounds, receive-window budget validation, client/server connection options, admission,
`TcpExitProtocol` wire vectors, UDP DATAGRAM/control-tag wire vectors, UDP exit status mapping,
the thin-only `ClientCarrierKind` enum, composer validation, certificate source validation and
fingerprint stability, plus `QuicFecControlQueueTests` (4) and `QuicFecSendCreditTests` (3)) and 63 environment-gated Windows x64 native tests (27 raw MsQuic loopback
contract tests, 7 `QuicStreamExitSession` / real `ClientHost` / composer tests, including live
certificate rotation, and 11 UDP DATAGRAM cases: tagged control stream + sibling echo, fail-closed
negotiation and server `InvalidRequest`, status mapping/authorization/connect/timeout failures,
shared flow caps, pre-admission/unknown/malformed datagram drops, control FIN/RESET/extra-byte
retirement, malformed open accounting and open timeout, idle/lifetime expiry, payload
limits/upstream reset `0x2002`, and a real `ClientHost` + `EntryServer` SOCKS5 UDP ASSOCIATE
roundtrip; plus 18 `QuicFecLoopbackTests` native FEC loopback cases). Without the opt-in the 63 gated tests are discovered and skipped; an ungated run does
not constitute a native pass.

The raw loopback contract tests cover positive admission and IPv4/IPv6 relay with half-close;
pipelined payload only after `Success`; bad, revoked, expired and timed-out bearer tokens;
malformed and extra admission bytes; wrong admission stream content, first-stream id rules and
unidirectional-stream rejection; pre-admission flow isolation; admission capacity closing with
`0x1002` and recovering after a slot is released; header timeout, malformed headers
and the non-resetting three-strike close; denied and failed connectors with status bytes and
`STOP_SENDING`; 64 live flows plus the 65th `LimitExceeded`; the global flow cap across connections;
client abort, exit I/O error reset and write-failure reset; one outstanding relay write under
backpressure in both client-to-exit and exit-to-client directions; a failed `Success`-status
write counting the abort and releasing the only flow slot; and server shutdown `0x1004`. The
client tests cover direct session relay and half-close; faulted state on rejected token, wrong
server name and unknown root; ALPN refusal reported as unavailable without bearer or fallback
activity; composed `ClientHost` SOCKS5 TCP exit; thin-only host startup failure with no proxy
bound or fallback; startup failure with a bad bearer not binding the proxy; and server shutdown
moving a connected session to `Unavailable`.

```powershell
# ungated: unit tests pass, native tests are skipped
dotnet test tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Debug

# Windows x64 native run with an operator-supplied MsQuic 2.6.5 OpenSSL DLL
$env:LINGRAN_MSQUIC_INTEGRATION = "1"
dotnet test tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Debug `
  -p:MsQuicNativeDll=C:/path/to/msquic.dll
```

Recorded local evidence on Windows x64 before QUIC-FEC/1 (72-test snapshot) with the MsQuic 2.6.5 OpenSSL x64 DLL
(SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`): the ungated run
reported **27 passed, 45 skipped, 0 failed of 72**; with `LINGRAN_MSQUIC_INTEGRATION=1` and
`-p:MsQuicNativeDll=<path>` on both build and test, the native-gated run reported **72 passed,
0 failed, 0 skipped** (27 unit + 27 raw loopback + 7 client/composer + 11 UDP). The test project
adds a self-contained win-x64 runtime so the native cases load the supplied DLL rather than the
shared framework's older runtime. These are same-process local Windows loopback results only;
Linux, ARM64, lossy networks, hostile non-ACK peers and production load are not verified, and
no throughput, fairness or anti-detection threshold is claimed.

At the reviewed FEC tip `7a688e67` (pre-merge), independent review recorded `QuicStreams.Tests`
**98/98 passed in 3/3 runs**. On current main `650bcc98`, CI run `52740443952` passed all eleven jobs;
its `osx-x64` native leg recorded `QuicStreams.Tests` **104/104 passed**, `CLI.Tests` **134/134 passed**
and the selected ServerHost native group **4/4 passed**, with no skips. Earlier main `fb2a1bd` run
`52694720319` had 2 FEC loopback test failures on `osx-x64`; both now pass. See
[Status and limits](../../docs/en/status.md).

On the pre-cleanup 43-assembly tree (main `073d0081`), the native-gated run after merging main
(including the Windows TUN host slice) and adding the Http3Exit UDP fail-closed, H3+TUN endpoint
and localhost multi-address fallback coverage recorded **119 passed** for `Lingran.Cli.Tests`
(including literal-IP and localhost HTTP/3 end-to-end cases with TUN relay wiring/cleanup and
SOCKS5 UDP refusal, plus injected-double TUN CLI tests), **310 passed** for
`Lingran.Config.Tests`, **17 passed** for `Lingran.Tun.Host.Tests`, and **133 passed,
1 skipped** for `Lingran.ServerHost.Tests` (the real-Pebble ACME case), including the
certificate-rotation, active-probe, bad-certificate fail-closed and H3 UDP
fail-closed/connected-endpoint native cases. The full solution native-gated run recorded
**3,790 passed, 12 skipped, 0 failed of 3,802**; an earlier ungated Release run recorded
**3,703 passed, 67 skipped, 0 failed of 3,770**.
After removing the four unwired Firewall/Gateway/KernelGateway/Relay projects and their 146 tests,
a post-cleanup Windows x64 Release ungated run (no app-local MsQuic DLL staged) on 2026-12-30
recorded **3,564 passed, 92 skipped, 0 failed of 3,656** across 39 assemblies. The native-gated
suite was not re-run after that deletion.
These are bounded local results, not production, remote-node, anti-detection or throughput
qualification.

The composed server's active-probe baseline is repeatable through
`tests/Lingran.ServerHost.Tests/AntiDetectProbeAcceptanceNativeTests.cs`. Set
`LINGRAN_ANTI_DETECT_PROBE_REPORT` to a file path (or run
`scripts/v1/anti-detect-probe.ps1 -MsQuicNativeDll <path>`) to write the JSON report while the test
asserts the frozen v0 observations. See
[ADR-0001](../../docs/adr/ADR-0001-anti-detect-hardening.md) for the baseline, the implemented opt-in
HTTP/3 cover profile (`profile: http3Exit`) and the remaining gaps.

## Attribution and licenses

This project references `Lingran.MsQuic` and `Lingran.MsQuic.Hosting`, which in turn
reference the vendored (modified) `src/Meziantou.Framework.MsQuic` project (upstream
Meziantou.Framework.MsQuic 1.0.4, MIT, Copyright Gérald Barré). Same third-party components as
those projects: Meziantou.Framework.MsQuic 1.0.4 and the official MsQuic 2.6.5 OpenSSL runtime
(Microsoft, MIT, plus bundled OpenSSL/third-party notices). See the repository
[THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md) and the verbatim license copies in
[`../Lingran.MsQuic/LICENSES/`](../Lingran.MsQuic/LICENSES/). The runtime DLL is supplied
by the operator, is not committed, and is not redistributed by this project.
