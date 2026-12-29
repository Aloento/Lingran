# TsubasaSharp.QuicStreams — QUIC-STREAM/1 thin TCP-exit profile with optional UDP DATAGRAM exit

This project implements the QUIC-STREAM/1 profile (ALPN `ts1-quic-stream/1`) as the thin
host path for TCP exit over native QUIC. It is pure C# on top of the managed
`Meziantou.Framework.MsQuic` binding, reuses the existing certificate validation, bearer
authentication, `TcpExitProtocol`, `ITcpExitAuthorizer` and exit connectors, and is composed
into real `ClientHost` and `ServerHost` instances. It is the only carrier supported by the CLI
and Desktop: `tsubasa run` and the Desktop runtime compose it through
`QuicStreamClientHostComposer`, with a required trust root and no protocol selector or legacy
TS1 fallback, and `check-config --check-secrets` composes and disposes the same host. The server
`ServerConfig.quicStream` section wires the optional listener (`check-config` validates
without binding; `serve` uses `QuicStreamServerHost` with the real cover host, a cloned cover
certificate and cleanup). Client `ClientConfig.quicStream` is optional tuning. The legacy
HTTP-lane and TS1 carrier projects have been removed. Nothing here is a production security or
performance qualification, and no native binaries are committed.

The profile does not carry TS1 sessions, `TS1_PACKET` frames, WDRR, acknowledgements or
sequence numbers. QUIC owns ordering, retransmission, flow control and congestion control;
each later client-initiated bidirectional stream is one reliable TCP exit flow.

## What it adds

- **Server host** — `QuicStreamServerHost.StartAsync(ServerConfig, QuicStreamServerOptions,
  ServerHostOptions?, CancellationToken)` starts the real `ServerHost` (cover HTTPS) and a
  separate QUIC-STREAM/1 listener on the options' `ListenEndPoint`, using a cloned snapshot of
  the host's current cover certificate. `DirectServer` is the public `QuicStreamSessionServer`
  with its `Statistics` counters and `GetConnectionStatisticsSnapshots()`. A lower-level
  `QuicStreamSessionServer.StartAsync(QuicStreamServerOptions, CancellationToken)` is also public.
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
  and creates zero legacy connections or authentication attempts. Certificate, hostname and every
  other handshake or admission failure remain fatal or unavailable as before; nothing retries on an
  old ALPN. The legacy direct-TS1 MsQuic carrier, host and their tests were removed; only the
  refusal ALPN constant in `MsQuicHostProtocol` remains.

## Defaults, bounds and timeouts

| Setting | Default | Accepted range |
| :--- | :--- | :--- |
| `StreamReceiveWindowBytes` | 16 MiB | power of two, 1–64 MiB |
| `ConnectionFlowControlWindowBytes` | 64 MiB | power of two, at least the stream window, at most 256 MiB |
| `StreamReceiveBufferBytes` | 64 KiB | 4 KiB–1 MiB |
| `ReceiveWindowBudgetBytes` (server) | 256 MiB | at least 64 MiB; `MaxConcurrentSessions × ConnectionFlowControlWindowBytes` must not exceed it or options are rejected at startup |
| `CongestionControlAlgorithm` | `Cubic` | `Default`, `Cubic`, `Bbr` |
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
| `UdpOptions.MaxPendingDatagramsPerFlow` | 16 | 1..1024, drop-oldest best-effort queue |
| `UdpOptions.OpenTimeout` | 5 s | bounded positive; UDP open-header deadline |
| `UdpOptions.AuthorizationTimeout` | 5 s | bounded positive |
| `UdpOptions.ConnectTimeout` | 10 s | bounded positive |
| `UdpOptions.IdleTimeout` | 60 s | bounded positive, association idle expiry |
| `UdpOptions.MaxFlowLifetime` | 5 min | bounded positive, absolute association lifetime |
| `UdpOptions.CleanupTimeout` | 5 s | bounded positive, status/dispose cleanup |
| `UdpAuthorizer` (server) | `DenyAllUdpExitAuthorizer` | `IUdpExitAuthorizer`; ServerHost maps `quicStream.udpExit.allow` to `UdpExitAllowlistAuthorizer` |
| `UdpConnector` (server) | `SocketUdpExitConnector` | `IUdpExitConnector` |

Each relay direction uses one buffer of `StreamBufferSize` (16 KiB default) and keeps at most one
outstanding `WriteAsync`; there is no additional send queue. Flow and admission caps release on
completion or reset. A failed `Success`-status write completes that flow, releases its slot and
counts it as a client abort (`0x2001`) or exit I/O error; it never leaks a flow slot or connection
capacity. Server shutdown closes established connections with `0x1004` and waits up to the
shutdown/cleanup bounds; `DisposeAsync` is idempotent. Client session shutdown moves a connected
session to `Unavailable` and refuses new flows.

## Configuration

Server `ServerConfig.quicStream` accepts an optional `udpExit` object with a required `allow`
array of the same exit allow rules used by TCP. Omitting `udpExit` leaves DATAGRAM and UDP exit
disabled. Client `ClientConfig.quicStream` accepts optional `enableDatagrams: true` (default
`false`). In the library, set `QuicStreamServerOptions.EnableDatagrams`,
`QuicStreamServerOptions.UdpAuthorizer`, `QuicStreamServerOptions.UdpConnector` and
`QuicStreamServerOptions.UdpOptions`; set `QuicStreamClientOptions.EnableDatagrams` and
`QuicStreamClientOptions.UdpOptions` on the client. Unknown config fields remain rejected.

## Limitations and gaps

- v0 profile, wired into the CLI, the Desktop runtime (`Desktop.Runtime`) and the optional server
  `quicStream` section. Wiring is the `QuicStreamServerHost` listener and the
  `QuicStreamClientHostComposer` client composition; there is no protocol selector, and
  client configuration exposes tuning only, never trust anchors. No remote or production
  performance, anti-detection or A1 claim is recorded for this profile.
- No TS1 packets, TS1 sessions, HTTP/3, WebTransport or HTTP/3 cover on this path.
- UDP is best-effort only: no reliable UDP fallback, no ordering/dedup/retransmit, no FEC in v0,
  no fragmentation, and no UDP over TCP streams. Datagram flows share the TCP flow caps; streams
  beyond a cap receive `UdpExitStatus.LimitExceeded`.
- No certificate hot reload (the cover certificate is cloned at start), no revocation check
  (`X509RevocationMode.NoCheck`), no Linux/ARM64 or Schannel evidence, no congestion-control
  performance comparison gated, and no production qualification.

## Runtime requirement

The project loads the operator-supplied, approved MsQuic 2.6.5 OpenSSL native runtime from the
application directory (Windows x64 for the recorded evidence). The DLL is not committed and the
shared .NET runtime's older 2.5.12 is not an acceptable substitute; Schannel builds are rejected.
This is the same native runtime requirement as `TsubasaSharp.MsQuic` and `TsubasaSharp.MsQuic.Hosting`.

## Tests

`tests/TsubasaSharp.QuicStreams.Tests` contains 71 tests: 26 ungated unit tests (wire constants,
defaults and bounds, receive-window budget validation, client/server connection options,
admission, `TcpExitProtocol` and UDP DATAGRAM/control-tag wire vectors, UDP exit status mapping,
retained `ClientCarrierKind` numeric values, composer validation) and 45 environment-gated
Windows x64 native tests (the original raw MsQuic loopback TCP contract tests and client/host
tests plus 11 UDP DATAGRAM cases: tagged control stream + sibling echo, fail-closed negotiation and
server `InvalidRequest`, status mapping/authorization/connect/timeout failures, shared flow caps,
pre-admission/unknown/malformed datagram drops, control FIN/RESET/extra-byte retirement, malformed
open accounting and open timeout, idle/lifetime expiry, payload limits/upstream reset `0x2002`,
and a real `ClientHost` + `EntryServer` SOCKS5 UDP ASSOCIATE roundtrip). Without the opt-in the
45 gated tests are discovered and skipped; an ungated run does not constitute a native pass.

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
server name and unknown root; ALPN refusal reported as unavailable without bearer or legacy
activity; composed `ClientHost` SOCKS5 TCP exit; thin-only host startup failure with no proxy
bound or fallback; startup failure with a bad bearer not binding the proxy; and server shutdown
moving a connected session to `Unavailable`.

```powershell
# ungated: unit tests pass, native tests are skipped
dotnet test tests/TsubasaSharp.QuicStreams.Tests/TsubasaSharp.QuicStreams.Tests.csproj -c Debug

# Windows x64 native run with an operator-supplied MsQuic 2.6.5 OpenSSL DLL
$env:TSUBASHARP_MSQUIC_INTEGRATION = "1"
dotnet test tests/TsubasaSharp.QuicStreams.Tests/TsubasaSharp.QuicStreams.Tests.csproj -c Debug `
  -p:MsQuicNativeDll=C:/path/to/msquic.dll
```

Recorded evidence on Windows 10 x64, .NET 11.0.1, with the MsQuic 2.6.5 OpenSSL x64 DLL
(SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`): the gated run reported
**45 passed, 0 failed, 0 skipped** (11 unit + 27 raw loopback + 7 client). The test project
adds a self-contained win-x64 runtime so the native cases load the supplied DLL rather than the
shared framework's older runtime. These are same-process local Windows loopback results only;
Linux, ARM64, lossy networks, hostile non-ACK peers and production load are not verified, and
no throughput, fairness or anti-detection threshold is claimed.

After the CLI/config wiring merged, local Windows x64 Release runs with the native gate also
recorded `TsubasaSharp.Cli.Tests` at **110 passed** (including six `ThinQuicFact` cases:
real `check-config --check-secrets` thin composition with environment and owner-only file
credentials, multi-node/default-pool reporting, custom DNS, valid trust-root handling without
opening sockets, and the compiled `ServerHost serve` + `Cli run` SOCKS5→QUIC-STREAM/1→TCP-exit
end-to-end case), `TsubasaSharp.ServerHost.Tests` at **145 passed with 11 unrelated skips**
(two native thin cases), and `TsubasaSharp.Config.Tests` at **332 passed**. These are bounded
local results, not production, remote-node, anti-detection or throughput qualification.

## Attribution and licenses

This project references `TsubasaSharp.MsQuic` and `TsubasaSharp.MsQuic.Hosting`, which in turn
reference the vendored (modified) `src/Meziantou.Framework.MsQuic` project (upstream
Meziantou.Framework.MsQuic 1.0.4, MIT, Copyright Gérald Barré). Same third-party components as
those projects: Meziantou.Framework.MsQuic 1.0.4 and the official MsQuic 2.6.5 OpenSSL runtime
(Microsoft, MIT, plus bundled OpenSSL/third-party notices). See the repository
[THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md) and the verbatim license copies in
[`../TsubasaSharp.MsQuic/LICENSES/`](../TsubasaSharp.MsQuic/LICENSES/). The runtime DLL is supplied
by the operator, is not committed, and is not redistributed by this project.
