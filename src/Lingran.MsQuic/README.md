# Lingran.MsQuic

**Connection-statistics snapshot for native MsQuic connections.**

`Lingran.MsQuic` is a small helper library over the MIT-licensed
`Meziantou.Framework.MsQuic` 1.0.4 binding. In v1 the TS1-bound `MsQuicTs1Carrier`, hybrid packet
router, and datagram budget/exception types were removed. The remaining API copies native
`QUIC_PARAM_CONN_STATISTICS_V2` counters into an immutable snapshot for diagnostics.

## Retained API

`MsQuicConnectionStatisticsSnapshot` exposes: `ConnectionId`, `CapturedAt`,
`SmoothedRoundTripTime`, `MinRoundTripTime`, `MaxRoundTripTime`, `RoundTripTimeVariation`,
`PathMtu`, `BytesSent`, `PacketsSent`, `StreamBytesSent`, `BytesReceived`, `PacketsReceived`,
`StreamBytesReceived`, `PacketsLost`, `PacketsDropped`, `CongestionEvents`, and
`CongestionWindow`.

```csharp
MsQuicConnectionStatisticsSnapshot snapshot =
    MsQuicConnectionStatisticsSnapshot.Capture(connection.GetStatistics(), connectionId, capturedAt);
```

`Capture` copies a wrapper `MsQuicConnectionStatistics` value. It is diagnostics only, has no wire
representation, and changes no connection behavior. The old carrier's live-snapshot helper and
all carrier, receiver, datagram, and admission types are gone; the remaining wrapper is used by
current QUIC-based hosts through [Lingran.QuicStreams](../Lingran.QuicStreams/README.md),
[Lingran.MsQuic.Hosting](../Lingran.MsQuic.Hosting/README.md) and [Lingran.L3.Quic](../Lingran.L3.Quic/README.md).

## Vendored wrapper and native runtime

The vendored wrapper in `src/Meziantou.Framework.MsQuic` keeps its receive-window,
congestion-control (`Default`/`Cubic`/`Bbr`), and connection-option additions. These are library
options with defaults; the removed thin-QUIC product profile no longer exposes them in `quicStream`
configuration. `MsQuicReceiveWindowLimits.Validate` checks `StreamReceiveWindowBytes` (power of two,
4096..67,108,864; 64 KiB default), `StreamReceiveBufferBytes` (4096..16,777,216; 4 KiB default),
and `ConnectionFlowControlWindowBytes` (power of two, 4096..268,435,456; 16 MiB default).

`Meziantou.Framework.MsQuic` P/Invokes `msquic.dll` from the application's runtime directory.
Use an operator-supplied **MsQuic 2.6.5 OpenSSL x64** binary next to a self-contained win-x64
application; the shared .NET runtime's older 2.5.12 binary must not be used. The DLL is not
committed. Unit tests in `tests/Lingran.MsQuic.Tests` cover receive-window validation/pooling and
the Android loader without a live runtime; native loopback tests in `tests/Lingran.L3.Quic.Tests`
are environment-gated (`LINGRAN_MSQUIC_INTEGRATION=1`) and build with `-p:MsQuicNativeDll=<path>`.

## Verification

```bash
dotnet test tests/Lingran.MsQuic.Tests/Lingran.MsQuic.Tests.csproj -c Release
```

Ungated tests cover snapshot field copying and receive-window option validation; four native tests
from the retired carrier are gone. Native thin-profile coverage lives in
`tests/Lingran.QuicStreams.Tests`.

## Attribution and licenses

- **Meziantou.Framework.MsQuic 1.0.4** — MIT, Copyright © Gérald Barré. Vendored (modified) source:
  `src/Meziantou.Framework.MsQuic/`; verbatim license:
  [`LICENSES/Meziantou.Framework.MsQuic-LICENSE.txt`](LICENSES/Meziantou.Framework.MsQuic-LICENSE.txt).
- **MsQuic 2.6.5 (OpenSSL x64 native runtime)** — Microsoft, MIT; operator-supplied, not committed.
  Verbatim licenses: [`LICENSES/MsQuic-LICENSE.txt`](LICENSES/MsQuic-LICENSE.txt),
  [`LICENSES/MsQuic-THIRD-PARTY-NOTICES.txt`](LICENSES/MsQuic-THIRD-PARTY-NOTICES.txt).
- See the repository [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md).
