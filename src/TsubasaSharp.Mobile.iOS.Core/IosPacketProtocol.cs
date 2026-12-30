namespace TsubasaSharp.Mobile.iOS.Core;

/// <summary>
/// Packet classification for NEPacketTunnelFlow. The protocol-family argument passed to
/// ReadPackets/WritePackets is a Darwin AF_* value; Darwin AF_INET6 is 30, which is not the
/// value of <see cref="System.Net.Sockets.AddressFamily.InterNetworkV6"/> in managed code.
/// </summary>
public static class IosPacketProtocol
{
    public const int DarwinAfInet = 2;
    public const int DarwinAfInet6 = 30;

    /// <summary>Returns Darwin AF_INET for an IPv4 packet or AF_INET6 for an IPv6 packet; rejects anything else.</summary>
    public static int GetDarwinAddressFamily(ReadOnlySpan<byte> packet)
    {
        if (packet.IsEmpty) throw new ArgumentException("A complete IP packet is required.", nameof(packet));
        return (packet[0] >> 4) switch
        {
            4 => DarwinAfInet,
            6 => DarwinAfInet6,
            _ => throw new ArgumentException("Only IPv4 and IPv6 packets can be moved through NEPacketTunnelFlow.", nameof(packet)),
        };
    }
}
