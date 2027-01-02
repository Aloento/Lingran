using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Lingran.FastTcp.Raw;

/// <summary>
/// Builds narrow WinDivert network-layer filters for raw FastTCP from literal endpoint addresses and ports. Every
/// generated filter selects TCP for a concrete endpoint/port pair or the configured listening port; a catch-all
/// filter is never produced.
/// </summary>
public static class FastTcpRawWinDivertFilter
{
    /// <summary>Builds the client filter for both directions of the raw TCP endpoint pair.</summary>
    public static string BuildClient(IPAddress localAddress, IPAddress serverAddress, int serverPort)
    {
        ArgumentNullException.ThrowIfNull(localAddress);
        ArgumentNullException.ThrowIfNull(serverAddress);
        ValidatePort(serverPort, nameof(serverPort));
        if (localAddress.AddressFamily != serverAddress.AddressFamily)
            throw new ArgumentException("localAddress and serverAddress must use the same address family.", nameof(serverAddress));
        if (!IsConcreteUnicast(localAddress) || !IsConcreteUnicast(serverAddress))
            throw new ArgumentException("WinDivert filter derivation requires concrete unicast localAddress and serverAddress literals; set winDivertFilter explicitly.");
        string family = FamilyPredicate(localAddress.AddressFamily);
        string local = Format(localAddress);
        string server = Format(serverAddress);
        string port = serverPort.ToString(CultureInfo.InvariantCulture);
        string outgoing = $"({family} and {family}.SrcAddr == {local} and {family}.DstAddr == {server} and tcp.DstPort == {port})";
        string incoming = $"({family} and {family}.SrcAddr == {server} and {family}.DstAddr == {local} and tcp.SrcPort == {port})";
        return $"tcp and ({outgoing} or {incoming})";
    }

    /// <summary>Builds the server filter for both directions of the raw TCP listener.</summary>
    public static string BuildServer(IPAddress listenAddress, int listenPort)
    {
        ArgumentNullException.ThrowIfNull(listenAddress);
        ValidatePort(listenPort, nameof(listenPort));
        if (listenAddress.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("listenAddress must be an IPv4 or IPv6 address.", nameof(listenAddress));
        string family = FamilyPredicate(listenAddress.AddressFamily);
        string port = listenPort.ToString(CultureInfo.InvariantCulture);
        if (IsAny(listenAddress))
            return $"tcp and {family} and (tcp.DstPort == {port} or tcp.SrcPort == {port})";
        if (!IsConcreteUnicast(listenAddress))
            throw new ArgumentException("WinDivert filter derivation requires a unicast, any or loopback listenAddress literal; set winDivertFilter explicitly.");
        string address = Format(listenAddress);
        string inbound = $"({family} and {family}.DstAddr == {address} and tcp.DstPort == {port})";
        string outbound = $"({family} and {family}.SrcAddr == {address} and tcp.SrcPort == {port})";
        return $"tcp and ({inbound} or {outbound})";
    }

    private static void ValidatePort(int port, string name)
    {
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(name, port, "Port must be between 1 and 65535.");
    }

    private static string FamilyPredicate(AddressFamily family) => family switch
    {
        AddressFamily.InterNetwork => "ip",
        AddressFamily.InterNetworkV6 => "ipv6",
        _ => throw new ArgumentException("Only IPv4 and IPv6 addresses are supported."),
    };

    private static bool IsAny(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork ? address.Equals(IPAddress.Any) : address.Equals(IPAddress.IPv6Any);

    private static bool IsConcreteUnicast(IPAddress address)
    {
        if (IsAny(address)) return false;
        if (address.AddressFamily == AddressFamily.InterNetwork)
            return !address.Equals(IPAddress.Broadcast) && !IsMulticast(address);
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return !address.IsIPv6Multicast;
        return false;
    }

    private static bool IsMulticast(IPAddress address)
    {
        byte first = address.GetAddressBytes()[0];
        return first is >= 224 and <= 239;
    }

    private static string Format(IPAddress address)
    {
        // Scope identifiers are not part of the WinDivert filter address grammar; the address bytes alone are used.
        return address.AddressFamily == AddressFamily.InterNetworkV6
            ? new IPAddress(address.GetAddressBytes()).ToString()
            : address.ToString();
    }
}
