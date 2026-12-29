# TsubasaSharp.MsQuic — direct native MsQuic carrier for TS1 (candidate)

A single-connection, pure-C# carrier for Tsubasa TS1 sessions built directly on native MsQuic
through the MIT-licensed `Meziantou.Framework.MsQuic` 1.0.4 binding. It is **not** a
WebTransport or HTTP/3 wrapper: TS1 packets are carried either as product TS1_PACKET frames on
one QUIC bidirectional byte stream, or one TS1 packet per RFC 9221 QUIC DATAGRAM.

**Experimental candidate.** It builds, has committed env-gated native loopback tests
(`tests/TsubasaSharp.MsQuic.Tests`), and is registered in the repository solution. The lower-level
library is standalone; the separate opt-in [`TsubasaSharp.MsQuic.Hosting`](../TsubasaSharp.MsQuic.Hosting/README.md)
library composes a stream-only direct-QUIC host path from explicit code, not from the CLI or
configuration. This candidate has no production qualification.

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
- **Allowance.** `GetTxAllowanceBytes()` is `Mps` while open (so every packet up to Mps may be
  attempted); `WaitForTxAllowanceAsync` completes synchronously unless already cancelled.
  QUIC flow control / DATAGRAM queueing is the bounded backpressure mechanism. TS1's own
  session/flow windows bound its pending backlog.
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

`tests/TsubasaSharp.MsQuic.Tests` contains the committed native loopback tests: datagram
maximum boundary and oversize rejection without stream fallback, reliable-stream TS1 frame
boundaries (8/1000/1200 bytes) and malformed-EOF failure, and single-observer /
single-receive-loop / idempotent-close contract validation. They use only an in-memory synthetic
root and leaf (CN=localhost, SAN localhost, serverAuth EKU, exact leaf SHA-256 pin), TLS 1.3
and strict hostname validation — never production certificates or real node addresses.

The tests are env-gated because they need Windows x64 and the MsQuic 2.6.5 OpenSSL runtime:

```powershell
$env:TSUBASHARP_MSQUIC_INTEGRATION = "1"
dotnet test tests/TsubasaSharp.MsQuic.Tests/TsubasaSharp.MsQuic.Tests.csproj -c Release `
  -p:MsQuicNativeDll=C:/path/to/msquic.dll
```

When `MsQuicNativeDll` is set, the test project adds a self-contained win-x64 runtime and copies
that DLL into its output as `msquic.dll`, so the wrapper's runtime-directory lookup loads 2.6.5
instead of the shared framework's 2.5.12. Without `MsQuicNativeDll` or without
`TSUBASHARP_MSQUIC_INTEGRATION=1`, all three tests are discovered and skipped. The test project
is registered in the solution alongside the carrier. Local runs against the
2.6.5 runtime above: 3/3 passed, repeated three times; the test output's `msquic.dll` SHA-256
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
only through the explicit opt-in MsQuic.Hosting library (stream-only; not CLI or configuration)
and has no production qualification. The committed tests cover the carrier directly and are env-gated;
they do not establish lossy or Internet throughput. This candidate is a feasible transport
seam, not a production speed result. Wider upstream and lossy-network measurements remain future work.

## Attribution and licenses

- **Meziantou.Framework.MsQuic 1.0.4** — MIT, Copyright © Gérald Barré.
  NuGet: https://www.nuget.org/packages/Meziantou.Framework.MsQuic/1.0.4 ; source:
  https://github.com/meziantou/Meziantou.Framework (commit
  `10d1514a62e375d7ce0c259085506734648cf18c`). Verbatim license:
  [LICENSES/Meziantou.Framework.MsQuic-LICENSE.txt](LICENSES/Meziantou.Framework.MsQuic-LICENSE.txt).
- **MsQuic 2.6.5 (OpenSSL x64 native runtime)** — Microsoft, MIT. Source:
  https://github.com/microsoft/msquic . Package:
  `Microsoft.Native.Quic.MsQuic.OpenSSL` 2.6.5. Verbatim license and third-party notices:
  [LICENSES/MsQuic-LICENSE.txt](LICENSES/MsQuic-LICENSE.txt),
  [LICENSES/MsQuic-THIRD-PARTY-NOTICES.txt](LICENSES/MsQuic-THIRD-PARTY-NOTICES.txt).
- The prototype harness, synthetic certificates and local evidence are not shipped.
