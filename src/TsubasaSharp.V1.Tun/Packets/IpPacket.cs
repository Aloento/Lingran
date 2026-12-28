using System.Net;

namespace TsubasaSharp.V1.Tun.Packets;

public enum IpVersion
{
    IPv4 = 4,
    IPv6 = 6,
}

/// <summary>IPv4 fragmentation bits exposed from one 16-bit flags-and-offset field.</summary>
[Flags]
public enum Ipv4FragmentFlags
{
    None = 0,
    MoreFragments = 0x2000,
    DontFragment = 0x4000,
}

public enum PacketBoundaryError
{
    Empty,
    NotIp,
    Truncated,
    InvalidIpv4HeaderLength,
    InvalidIpv4TotalLength,
    InvalidIpv4Checksum,
    UnsupportedIpv6Jumbogram,
    InvalidIpv6ExtensionHeader,
    TrailingBytes,
}

/// <summary>A buffer did not contain exactly one complete, structurally valid IP packet.</summary>
public sealed class TunPacketFormatException : FormatException
{
    public PacketBoundaryError Error { get; }

    public TunPacketFormatException(PacketBoundaryError error, string message)
        : base(message)
    {
        Error = error;
    }
}

/// <summary>
/// Immutable description of exactly one IP packet. Bytes is an owned copy of the original packet, including all
/// headers and payload; the parser never rewrites lengths, checksums, flags, or payload bytes.
/// </summary>
public sealed class ParsedIpPacket
{
    private readonly byte[] _bytes;

    internal ParsedIpPacket(byte[] bytes)
    {
        _bytes = bytes;
    }

    public IpVersion Version { get; init; }
    public int TotalLength { get; init; }
    public int HeaderLength { get; init; }
    public int PayloadLength => TotalLength - HeaderLength;
    public byte Protocol { get; init; }
    public byte TrafficClass { get; init; }
    public byte HopLimit { get; init; }
    public IPAddress Source { get; init; } = IPAddress.None;
    public IPAddress Destination { get; init; } = IPAddress.None;
    public ushort? Ipv4Identification { get; init; }
    public ushort Ipv4FlagsAndFragmentOffset { get; init; }
    public Ipv4FragmentFlags Ipv4FragmentFlags { get; init; }
    public ushort? Ipv4HeaderChecksum { get; init; }
    public byte? Ipv6BaseNextHeader { get; init; }
    public bool HasIpv6ExtensionHeaders { get; init; }
    public bool Ipv6FragmentHeaderPresent { get; init; }
    public uint Ipv6Identification { get; init; }
    public bool Ipv6MoreFragments { get; init; }
    public int FragmentOffsetBytes { get; init; }
    public bool IsFragmented { get; init; }
    public bool IsFirstFragment => FragmentOffsetBytes == 0;
    public int TransportHeaderOffset { get; init; }
    /// <summary>
    /// True only when TransportHeaderOffset starts a usable upper-layer header for this packet alone. This is false
    /// for non-first fragments and for encrypted or no-next-header IPv6 payloads. It does not classify ports.
    /// </summary>
    public bool CanInspectTransportHeader { get; init; }

    public ReadOnlyMemory<byte> Bytes => _bytes;
    public ReadOnlyMemory<byte> Payload => _bytes.AsMemory(HeaderLength, TotalLength - HeaderLength);
}
