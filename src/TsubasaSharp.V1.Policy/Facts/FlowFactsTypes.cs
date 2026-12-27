using System.Net;

namespace TsubasaSharp.V1.Policy;

public enum TransportProtocol
{
    Tcp = 1,
    Udp = 2,
    Icmp = 3,
    Icmpv6 = 4,
    Other = 5,
}

public enum ApplicationProtocol
{
    Tls = 1,
    Http = 2,
    Quic = 3,
    Dns = 4,
    Other = 5,
}

public enum NetworkType
{
    Wifi = 1,
    Cellular = 2,
    Ethernet = 3,
    Vpn = 4,
    Loopback = 5,
    Other = 6,
}

/// <summary>One local interface address observed by the host, normalized on entry.</summary>
public sealed record InterfaceAddressFact(IPAddress Address, string? InterfaceName, FactOrigin Origin);
