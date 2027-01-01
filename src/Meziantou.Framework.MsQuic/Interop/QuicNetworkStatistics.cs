using System.Runtime.InteropServices;

namespace Meziantou.Framework.MsQuic.Interop;

// QUIC_NETWORK_STATISTICS: sender-side congestion-control estimates exposed by
// QUIC_PARAM_CONN_NETWORK_STATISTICS (0x05000020). Natural C alignment is represented explicitly.
[StructLayout(LayoutKind.Explicit, Size = 48)]
internal struct QuicNetworkStatistics
{
    [FieldOffset(0)]
    public safe uint BytesInFlight;

    [FieldOffset(8)]
    public safe ulong PostedBytes;

    [FieldOffset(16)]
    public safe ulong IdealBytes;

    [FieldOffset(24)]
    public safe ulong SmoothedRttUs;

    [FieldOffset(32)]
    public safe uint CongestionWindow;

    [FieldOffset(40)]
    public safe ulong BandwidthBytesPerSecond;
}
