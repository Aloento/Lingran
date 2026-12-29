# TsubasaSharp.MsQuic — direct native MsQuic carrier for TS1 (candidate)

A single-connection, pure-C# carrier for Tsubasa TS1 sessions built directly on native MsQuic
through the MIT-licensed `Meziantou.Framework.MsQuic` 1.0.4 binding. It is **not** a
WebTransport or HTTP/3 wrapper. The default carrier maps TS1 packets to product TS1_PACKET
frames on one QUIC bidirectional byte stream. An explicit opt-in pure-datagram mode maps one
TS1 packet per RFC 9221 QUIC DATAGRAM. An experimental hybrid mode puts only TS1 DataMessage
records in QUIC DATAGRAM and keeps every other record on the framed stream.

**Experimental candidate.** It builds, has committed env-gated native loopback tests
(`tests/TsubasaSharp.MsQuic.Tests`), and is registered in the repository solution. The lower-level
library is standalone; the separate opt-in [`TsubasaSharp.MsQuic.Hosting`](../TsubasaSharp.MsQuic.Hosting/README.md)
library composes direct-QUIC hosts (reliable stream by default, with an explicit experimental
unreliable-DATAGRAM opt-in) from code, not from the CLI or configuration. This candidate has
no production qualification.

## API

`MsQuicTs1Carrier` implements `ITs1CarrierConnection` and plugs into the existing
`Ts1Session` / `Ts1ServerSession` / `Ts1Flow` seam unchanged.

```csharp
using TsubasaSharp.MsQuic;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

// A connected, hostname-validated TLS 1.3 MsQuicConnection. Endpoints must have negotiated
// EnableDatagrams = true and the same ALPN; callers choose a safe TS1 Mps from the
// negotiated QUIC DATAGRAM maxima (see "Datagram maximum").
MsQuicConnection connection = ...;
int mps = 1200; // must be <= the negotiated datagram send maximum on both endpoints
Ts1CarrierSecurityEvidence security = Ts1CarrierSecurityEvidence.Tls13Authenticated;

// Datagram mode: no QUIC stream is opened. Reliable mode: one bidirectional QUIC stream.
MsQuicTs1Carrier carrier = MsQuicTs1Carrier.CreateDatagram(connection, mps, security);
// MsQuicTs1Carrier carrier = MsQuicTs1Carrier.CreateReliableStream(connection, stream, mps, security);

await using Ts1Session session = new(carrier, new Ts1SessionOptions { IsInitiator = true });
carrier.StartReceiving();               // after the session has attached its observer

Ts1Flow flow = await session.OpenReliableBytesAsync(cancellationToken: ct);
await flow.WaitUntilEstablishedAsync(ct);
// ... product Ts1Flow as usual ...

await session.CloseAsync(ct);
await carrier.DisposeAsync();
```

Server side: accept the connection and (reliable mode only) an inbound bidirectional stream,
build a carrier with the same factories, then `Ts1ServerSession.Create(carrier, options)`
and call `carrier.StartReceiving()` after the session exists.

### Receive windows, congestion control and statistics (opt-in; defaults unchanged)

The vendored wrapper (`src/Meziantou.Framework.MsQuic`) adds three nullable options to
`MsQuicConnectionOptions`; `null` (the default) leaves the MsQuic setting unset and keeps the
previous flags exactly (`0x080C0000`):

| Property | MsQuic setting | Default when `null` | Valid values |
|---|---|---|---|
| `StreamReceiveWindowBytes` | `StreamRecvWindowDefault` (`0x40`) | 64 KiB, grows automatically | power of two, 4096..67,108,864 |
| `StreamReceiveBufferBytes` | `StreamRecvBufferDefault` (`0x80`) | 4 KiB | 4096..16,777,216 (any integer) |
| `ConnectionFlowControlWindowBytes` | `ConnFlowControlWindow` (`0x100`) | 16 MiB | power of two, 4096..268,435,456 |

They are written to `QUIC_SETTINGS` before `ConfigurationOpen` (therefore before
`ConnectionStart`). Configure both endpoints: a receive window only limits what the peer may
send. Invalid values throw `ArgumentOutOfRangeException` from
`MsQuicConnectionOptions.Validate`, and the host options repeat the same check before
listening or binding (see the hosting README). `MsQuicReceiveWindowLimits` exposes these
bounds and its `Validate(streamReceiveWindowBytes, streamReceiveBufferBytes,
connectionFlowControlWindowBytes)` method.

`MsQuicConnectionOptions.CongestionControlAlgorithm` (already in upstream 1.0.4;
`MsQuicCongestionControlAlgorithm.Default` | `Cubic` | `Bbr`) is passed through unchanged:
`Default` leaves the flag unset (existing CUBIC), `Cubic` sets the flag with value 0 and
`Bbr` sets 1. The hosting options expose it as an opt-in property.

`MsQuicTs1Carrier.TryGetConnectionStatistics(out MsQuicConnectionStatisticsSnapshot? snapshot)`
copies the native `QUIC_PARAM_CONN_STATISTICS_V2` counters
(`MsQuicConnection.GetStatistics()`) into an immutable `MsQuicConnectionStatisticsSnapshot`:
`ConnectionId` (`null` for a direct carrier snapshot), `CapturedAt`, `SmoothedRoundTripTime`,
`MinRoundTripTime`, `MaxRoundTripTime`, `RoundTripTimeVariation`, `PathMtu`, `BytesSent`,
`PacketsSent`, `StreamBytesSent`, `BytesReceived`, `PacketsReceived`, `StreamBytesReceived`,
`PacketsLost`, `PacketsDropped`, `CongestionEvents`, `CongestionWindow`. It is diagnostics
only, has no wire representation, returns `false` instead of throwing after carrier dispose or
when the native connection can no longer be read, and does not change connection behavior.
`MsQuicConnectionStatisticsSnapshot.Capture(statistics, connectionId?, capturedAt?)` copies a
wrapper `MsQuicConnectionStatistics` value.

### Lifecycle and contract

- **One observer.** `Ts1Session` attaches exactly one observer in its constructor. Inbound
  packets that arrive before that are held in a 64-packet pre-attach queue
  (`Attach` drains it). Construct the session before calling `StartReceiving()`; call
  `StartReceiving()` exactly once.
- **Reliable stream mode** uses the product `Ts1FrameCodec` for a single TS1_PACKET frame
  (5-byte header + payload) per frame; framed bytes are unchanged from the HTTP lane codec.
  A clean EOF from a complete decoder is reported as `PeerClose`; a malformed trailing frame
  is `ProtocolError`.
- **Datagram mode** maps one TS1 packet to exactly one `SendDatagramAsync` call and one
  `ReceiveDatagramAsync` result. It never fragments, truncates, or retries a TS1 packet on a
  reliable stream. No internal retransmission or reordering exists at this layer; that is TS1's job.
- **Allowance.** Reliable-stream mode returns `Mps` while open and `WaitForTxAllowanceAsync`
  completes synchronously unless already cancelled; QUIC stream flow control and TS1's own
  flow windows supply backpressure. Pure and hybrid datagram modes use the explicit bounded
  send budget described below; `WaitForTxAllowanceAsync` waits for a release, close or
  cancellation instead of polling.
- **Security evidence.** The carrier requires a production-ready
  `Ts1CarrierSecurityEvidence` (verified TLS 1.3 transport, authenticated, no 0-RTT) and
  refuses anything else. The carrier **does not validate certificates itself**: the caller
  must enforce TLS 1.3, a trusted chain, exact hostname matching and serverAuth EKU before
  reporting evidence. `Kind` reports the dedicated `Ts1CarrierKind.QuicNative` value; the
  session runtime accepts it for factory registration and `PreferredCarrier`.
- **Close.** `Abort()` or `DisposeAsync()` cancels the receive loop, rejects later sends
  with `Ts1CarrierSendResult.Closed`, and reports a single closure to the observer. Caller
  still owns the `MsQuicConnection` and, for reliable mode, the `MsQuicStream`.
- `SentPackets`, `ReceivedPackets`, `SentBytes`, `ReceivedBytes`, `DeniedPackets` and
  `OversizeRejected` are lock-free diagnostics.

### Datagram maximum (important)

MsQuic's `MaxDatagramSendSize` is not a constant. In the prototype it was 1219 bytes for the
client, while the server's value was 1168–1196 right after connect and later 1448 on the same
connection. Callers must read it after the handshake (after datagram negotiation is enabled)
and choose an Mps no larger than the value used by **both** endpoints. The carrier enforces
two guards:

1. `CreateDatagram` throws `InvalidOperationException` if the requested Mps exceeds the
   current negotiated maximum (when datagram send is enabled).
2. Every `SendPacketAsync` re-reads `MaxDatagramSendSize`. If a live limit is below the
   packet, the packet is dropped, `OversizeRejected` increments, the carrier is terminated
   with `ProtocolError`, and the call returns `Closed`. It is never truncated and never sent
   on the stream.

`SendPacketAsync` still rejects packets outside `8..Mps` with `ArgumentOutOfRangeException`
before any I/O. Cancellation before/during a send is propagated as
`OperationCanceledException`. Use a conservative Mps (at most the minimum observed negotiated
maximum); do not hard-code 1200.


### Opt-in unreliable-message DATAGRAM carrier (experimental)

`MsQuicTs1CarrierTransport.UnreliableDatagram` is selected with
`CreateUnreliableDatagram(connection, stream, mps, security, admissionTag, datagramOptions?)`.
It requires both an open bidirectional stream and negotiated QUIC DATAGRAM. The
`admissionTag` is exactly 16 bytes and must be a fresh, unpredictable session value delivered
to the peer only after authenticated admission. The low-level factory relies on the caller for
that property; `MsQuicHostProtocol` in the Hosting project provides the authenticated
negotiation and is the recommended composition.

Outbound TS1 packets are classified by record type. `RecordType.DataMessage` records are
copied, in order, into a TS1 packet containing only DataMessage records in one QUIC DATAGRAM.
All other records (including FlowOpen, FlowFinish, FlowReport and DataReliable) stay in a
product TS1_PACKET frame on the stream. A mixed packet is split into up to two packets that
retain the original 8-byte TS1 header, including packet_seq; each side preserves its own
record order. On receive, a reliable record in a datagram, a DataMessage on the stream, a
malformed partition, or a missing/wrong tag raises `DatagramProtocolViolations` and terminates
the carrier with `ProtocolError`. An untagged or stale datagram is never delivered to TS1.

Each hybrid wire datagram is `admissionTag (16 bytes) || TS1 datagram packet`. The tag counts
against the negotiated datagram maximum: Mps must be at most `MaxDatagramSendSize - 16`.
`CreateUnreliableDatagram` throws a typed `MsQuicDatagramUnavailableException` when datagrams
were not negotiated or the live maximum is too small. `SendPacketAsync` rechecks the live
maximum including the tag; if over it, it increments `OversizeRejected`, terminates, and
returns `Closed` without truncation or stream fallback. Pure `CreateDatagram` does not use a
tag. The host negotiates the bounds from both live maxima and never hard-codes 1200.

Datagrams are never retransmitted and never become reliable. QUIC also does not order a
stream record against a datagram record. If one TS1 packet carries the final DataMessage
and a flow control record (for example FlowFinish), the two split packets may arrive in
either order. This experimental mode does not add a cross-carrier sequencing barrier, and
the split packets keep the original packet_seq (the current TS1 receiver does not use it
for ordering or deduplication). Review these limitations before considering production use.

### Datagram send budget

`MsQuicDatagramOptions` applies to pure and hybrid datagram carriers. It bounds
`SendWindowBytes` (default 1 MiB; 64 B..16 MiB), `MaxOutstandingSends` (default 256;
1..4096), and `ReceiveQueueCapacity` (default 64; 1..1024); the send window must be at least
Mps. A hybrid packet with any DataMessage reserves its full originating TS1 packet length,
including records that took the reliable stream. Pure datagram reserves the packet length.
A reliable-only packet consumes no datagram budget.

A send reserves synchronously before `SendDatagramAsync`, and its lease is released only when
the wrapper send task completes. That task completes at MsQuic's native locally-sent point,
not at peer receipt or acknowledgement. The budget therefore bounds unresolved wrapper
sends; it is not a congestion window and is not an ACK. `GetTxAllowanceBytes()` returns at
most Mps and falls toward 0 as the window or outstanding count fills.
`WaitForTxAllowanceAsync` parks on a shared signal and wakes on a completion, close/disposal
or cancellation without polling. Each carrier can own at most MaxOutstandingSends tracked
send tasks. `ReceivedDatagramQueueCapacity` bounds the wrapper receive channel (full queue
drops oldest); the carrier also holds at most 64 packets before `Attach`.
`DatagramSendsCompleted` and `DatagramSendsFaulted` count wrapper task outcomes and do not
imply delivery or acknowledgement by the peer.

## Runtime requirement

`Meziantou.Framework.MsQuic` P/Invokes `msquic.dll` from the **application's runtime
directory** (`RuntimeEnvironment.GetRuntimeDirectory()`). This repository's normal
framework-dependent build resolves the .NET runtime's older MsQuic 2.5.12 — **do not use
2.5.12**.

Use a self-contained win-x64 publish and place the official **MsQuic 2.6.5 OpenSSL x64**
binary (from `Microsoft.Native.Quic.MsQuic.OpenSSL` 2.6.5) next to the app, for example:

```text
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishReadyToRun=false -o out
# copy msquic-x64.dll from the 2.6.5 OpenSSL package -> out/msquic.dll (overwrite)
```

Runtime facts verified by the prototype: `MsQuicLibrary.Version == 2.6.5`,
`UsesSchannel == false`, runtime DLL 4,196,136 bytes,
SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`.
The DLL is not checked into this project.

## Tests

`tests/TsubasaSharp.MsQuic.Tests` contains 25 tests: 21 ungated and 4 env-gated native loopback
tests. The ungated facts cover hybrid packet classification/splitting (including undefined
header flags, byte and order preservation, malformed boundaries and record-count limits), the
send budget (byte and operation limits, release wake, close and cancellation, idempotent
release), the datagram option bounds, the receive-window/congestion-control `QuicSettings`
mapping (offsets, flags, defaults), option validation bounds, and
`MsQuicConnectionStatisticsSnapshot.Capture` field copying. The four env-gated native tests
cover datagram maximum boundary and oversize rejection without stream fallback,
reliable-stream TS1 frame boundaries (8/1000/1200 bytes) and malformed-EOF failure,
single-observer / single-receive-loop / idempotent-close contract validation, and both-peer
receive-window + BBR configuration with non-empty `TryGetConnectionStatistics` snapshots. They
use only an in-memory synthetic root and leaf (CN=localhost, SAN localhost, serverAuth EKU,
exact leaf SHA-256 pin), TLS 1.3 and strict hostname validation — never production
certificates or real node addresses.

The native tests are env-gated because they need Windows x64 and the MsQuic 2.6.5 OpenSSL runtime:

```powershell
$env:TSUBASHARP_MSQUIC_INTEGRATION = "1"
dotnet test tests/TsubasaSharp.MsQuic.Tests/TsubasaSharp.MsQuic.Tests.csproj -c Release `
  -p:MsQuicNativeDll=C:/path/to/msquic.dll
```

When `MsQuicNativeDll` is set, the test project adds a self-contained win-x64 runtime and copies
that DLL into its output as `msquic.dll`, so the wrapper's runtime-directory lookup loads 2.6.5
instead of the shared framework's 2.5.12. Without both the env flag and the DLL property, the
21 unit tests pass and the four native tests are discovered and skipped. A previous local
gated run against the 2.6.5 DLL above (before these additions) reported 8 passed, 0 failed,
0 skipped; the new gated tuning test was not rerun for this change. The output DLL SHA-256
equalled `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`.

## Loopback evidence (descriptive only — not a performance gate)

Harness: an ignored local prototype harness, not part of the repository. Windows
10 x64, .NET 11.0.1. Synthetic in-memory CA and leaf (CN=localhost, SAN localhost, serverAuth
EKU, exact leaf-SHA pin, custom root trust); TLS 1.3; custom ALPN; wrong TargetHost
(`wrong.invalid`) is rejected with RemoteCertificateNameMismatch. It ran 42 assertions: 42
passed on the promoted carrier. Both endpoints ran in one
process on 127.0.0.1, so CPU is process aggregate and does not model NIC/kernel NIC queues.

Measured clean run for an echo of 64 MiB in each direction (128 MiB echoed), single connection
per tier, 25 ms TS1 tick:

| tier | elapsed ms | aggregate Mbps | CPU-s per GB | allocated MiB | peak working set MiB |
|---|---:|---:|---:|---:|---:|
| raw MsQuic stream echo | 764 | 1406.1 | 18.2 | 133.7 | 185.6 |
| product Ts1FrameCodec frame echo on raw stream | 839 | 1279.1 | 19.6 | 326.8 | 193.2 |
| product Ts1Session + Ts1Flow over MsQuic framed stream | 2237 | 480.0 | 53.3 | 1437.9 | 165.6 |

Across the four prototype runs the TS1 tier was 407.6–480.0 Mbps aggregate (50.8–54.5 CPU-s/GB,
1437–1440 MiB allocated); raw echo was 1276–1410 Mbps. On this loopback the product TS1 frames
add little versus raw framing-only; the full TS1 session layer costs about 3x throughput and
about 3x CPU per byte. Allocation is about 11x the echoed bytes in TS1 (frame codec allocates
a new byte[] per packet plus TS1 per-packet/report work), which is the first profiling target.
These are single-machine loopback numbers and must not be used as a gate.

Functional checks in the same run: one connection carried a TS1 unreliable-message DATAGRAM
session (message echo at 1, 8, 1000, 1200 bytes — 1200 fragmented by TS1 over Mps=1196 — all
byte-exact, 100 latency probes) and a framed reliable TS1 stream session (64 MiB echoed,
SHA-256 identical; max pending send bytes capped at 2,097,152; 25 ms TS1 tick). Product frame
boundaries 8/1000/1200 payload bytes encode to 13/1005/1205 bytes and echo exactly; a 1-byte
payload is rejected by `Ts1FrameCodec`. A stream write blocks on QUIC flow control after
roughly 0.5–0.7 MiB accepted locally (blocked for >250 ms, then cancellation surfaces as
`OperationCanceledException`). Observed Ts1Session datagram echo RTT p50 ~31 ms through 1 ms
polling + 25 ms tick — a harness latency floor, not wire RTT. The 1-byte/8/1000/1200 datagram
messages were payload-exact, and an Mps boundary at the negotiated maximum was accepted with
exact received length; the over-maximum attempt was rejected before any stream bytes were
sent (`StreamBytesSent == 0`).

### After merging current main (TS1 fast paths)

Merged `main` (commit `efde10c8`) and rebuilt/re-ran the same harness and 42 assertions
(`logs/run-5-post-merge.log`, 42/42 passed):

| tier | elapsed ms | aggregate Mbps | CPU-s per GB | allocated MiB | peak working set MiB |
|---|---:|---:|---:|---:|---:|
| raw MsQuic stream echo | 728 | 1475.5 | 15.9 | 133.7 | 177.6 |
| Ts1FrameCodec frame echo on raw stream | 661 | 1623.7 | 17.0 | 329.5 | 182.3 |
| Ts1Session + Ts1Flow over MsQuic framed stream | 1062 | 1010.8 | 34.3 | 1000.0 | 171.3 |

The TS1 session tier rose from 480.0 to 1010.8 Mbps aggregate (2.11×) after main's TS1 fast
paths, and its CPU cost fell from 53.3 to 34.3 CPU-s per GB. It is now about 68% of the same-run
raw echo and uses about 2.1× the raw control's CPU per byte (peak GC heap 76.7 MiB). These are
still single-machine, same-process Windows loopback measurements — descriptive only, not a gate.

Known gaps: no A1/stageB or lossy-netem claims; only single-machine, same-process Windows
loopback evidence; not validated on Linux or with MsQuic's Schannel build. Host wiring exists
only through the explicit opt-in MsQuic.Hosting library (reliable stream by default, with the
experimental unreliable-DATAGRAM opt-in; not CLI or configuration) and has no production
qualification. The committed tests cover the carrier directly and are env-gated; they do not
establish lossy or Internet throughput. The loopback evidence above predates and does not
measure the hybrid datagram path. This candidate is a feasible transport seam, not a
production speed result. Wider upstream and lossy-network measurements remain future work.

## Attribution and licenses

- **Meziantou.Framework.MsQuic 1.0.4** — MIT, Copyright © Gérald Barré.
  Vendored (modified) source: `src/Meziantou.Framework.MsQuic/` (upstream:
  https://github.com/meziantou/Meziantou.Framework, commit
  `10d1514a62e375d7ce0c259085506734648cf18c`; see its README for the change list and `LICENSE`).
  Verbatim upstream license:
  [LICENSES/Meziantou.Framework.MsQuic-LICENSE.txt](LICENSES/Meziantou.Framework.MsQuic-LICENSE.txt).
- **MsQuic 2.6.5 (OpenSSL x64 native runtime)** — Microsoft, MIT. Source:
  https://github.com/microsoft/msquic . Package:
  `Microsoft.Native.Quic.MsQuic.OpenSSL` 2.6.5. Verbatim license and third-party notices:
  [LICENSES/MsQuic-LICENSE.txt](LICENSES/MsQuic-LICENSE.txt),
  [LICENSES/MsQuic-THIRD-PARTY-NOTICES.txt](LICENSES/MsQuic-THIRD-PARTY-NOTICES.txt).
- The prototype harness, synthetic certificates and local evidence are not shipped.
