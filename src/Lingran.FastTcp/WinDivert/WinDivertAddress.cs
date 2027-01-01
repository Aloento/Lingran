using System.Runtime.InteropServices;

namespace Lingran.FastTcp.WinDivert;

/// <summary>
/// WinDivert 2.2 WINDIVERT_ADDRESS layout for the network layer on x64 processes (80 bytes): INT64 Timestamp,
/// UINT64 bitfields (Layer/Event/Sniffed/Outbound/Loopback/Impostor/IPv6/checksum flags), then the 64-byte union.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public struct WinDivertAddress
{
    public const int LayerNetwork = 0;
    public const int ShutdownReceive = 1;
    public const int ShutdownSend = 2;
    public const int ShutdownBoth = 3;

    public const uint SniffedFlag = 1u << 16;
    public const uint OutboundFlag = 1u << 17;
    public const uint LoopbackFlag = 1u << 18;
    public const uint ImpostorFlag = 1u << 19;
    public const uint Ipv6Flag = 1u << 20;
    public const uint IpChecksumFlag = 1u << 21;
    public const uint TcpChecksumFlag = 1u << 22;
    public const uint UdpChecksumFlag = 1u << 23;
    public const uint ChecksumFlagsMask = IpChecksumFlag | TcpChecksumFlag | UdpChecksumFlag;

    public long Timestamp;
    public uint Flags;
    public uint Reserved2;
    public uint IfIdx;
    public uint SubIfIdx;
    public ulong Union0;
    public ulong Union1;
    public ulong Union2;
    public ulong Union3;
    public ulong Union4;
    public ulong Union5;
    public ulong Union6;

    public readonly int Layer => (int)(Flags & 0xff);
    public readonly bool Outbound => (Flags & OutboundFlag) != 0;
    public readonly bool Sniffed => (Flags & SniffedFlag) != 0;
    public readonly bool Loopback => (Flags & LoopbackFlag) != 0;
    public readonly bool Impostor => (Flags & ImpostorFlag) != 0;
    public readonly bool Ipv6 => (Flags & Ipv6Flag) != 0;
    public readonly bool IpChecksumValid => (Flags & IpChecksumFlag) != 0;
    public readonly bool TcpChecksumValid => (Flags & TcpChecksumFlag) != 0;
    public readonly bool UdpChecksumValid => (Flags & UdpChecksumFlag) != 0;

    /// <summary>
    /// Builds the address for an engine reply injected back toward the intercepted client. Replies always leave the
    /// local stack outbound; WinDivert 2.2 treats loopback packets as outbound-only (inbound loopback injection is not
    /// supported by the WFP/Windows TCP path), so the Loopback hint is preserved while Outbound is always set.
    /// The *Checksum flags are deliberately left clear: a clear flag tells WinDivertSend that the checksum is offloaded
    /// and the driver calculates it, which is safe for packets built by FastTcpPacketWriter; when set, an injected
    /// packet's checksum must already be valid. Impostor is also clear because replies cannot re-match the DstPort-only
    /// capture filter (the engine's source port is the filter port) and must not have TTL decremented.
    /// </summary>
    public static WinDivertAddress CreateInjectedReply(bool loopback, bool ipv6) => new()
    {
        Flags = OutboundFlag
            | (loopback ? LoopbackFlag : 0)
            | (ipv6 ? Ipv6Flag : 0)
            | (uint)LayerNetwork,
    };
}
