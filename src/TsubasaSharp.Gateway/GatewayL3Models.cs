using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Gateway;

/// <summary>Bounds and packet-size settings reserved for a future carrier-neutral L3 flow seam.</summary>
public sealed record GatewayL3Options
{
    public int Mtu { get; init; } = 1500;
    public int MaxBoundFlows { get; init; } = 1024;
    public int MaxBoundFlowsPerClient { get; init; } = 256;
    public int MaxPacketsPerPump { get; init; } = 64;
    public int MaxPacketsPerFlowPerPump { get; init; } = 16;

    public void Validate()
    {
        if (Mtu is < 68 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(Mtu), Mtu, "mtu must be between 68 and 65535.");
        if (MaxBoundFlows is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MaxBoundFlows), MaxBoundFlows, "maxBoundFlows must be between 1 and 1000000.");
        if (MaxBoundFlowsPerClient is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MaxBoundFlowsPerClient), MaxBoundFlowsPerClient, "maxBoundFlowsPerClient must be between 1 and 1000000.");
        if (MaxPacketsPerPump is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MaxPacketsPerPump), MaxPacketsPerPump, "maxPacketsPerPump must be between 1 and 1000000.");
        if (MaxPacketsPerFlowPerPump is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MaxPacketsPerFlowPerPump), MaxPacketsPerFlowPerPump, "maxPacketsPerFlowPerPump must be between 1 and 1000000.");
    }
}

/// <summary>An already-authenticated client binding for one transport tuple. It is never derived from a packet.</summary>
public sealed record GatewayL3FlowBinding
{
    public GatewayL3FlowBinding(string clientId, IPAddress clientAddress, ushort clientPort,
        IPAddress remoteAddress, ushort remotePort, GatewayIpProtocol protocol)
    {
        if (string.IsNullOrWhiteSpace(clientId) || clientId.Length > 128 || clientId.Any(char.IsControl) || clientId.Any(char.IsWhiteSpace))
            throw new ArgumentException("clientId must be 1-128 non-whitespace, non-control characters.", nameof(clientId));
        ArgumentNullException.ThrowIfNull(clientAddress);
        ArgumentNullException.ThrowIfNull(remoteAddress);
        if (protocol is not (GatewayIpProtocol.Tcp or GatewayIpProtocol.Udp))
            throw new ArgumentException("Only TCP and UDP bindings are valid.", nameof(protocol));
        if (clientPort == 0 || remotePort == 0)
            throw new ArgumentException("Binding ports must be non-zero.", nameof(clientPort));
        if (clientAddress.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6) ||
            remoteAddress.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("Binding addresses must be IPv4 or IPv6.", nameof(clientAddress));
        if (clientAddress.AddressFamily != remoteAddress.AddressFamily)
            throw new ArgumentException("Client and remote addresses must use the same address family.", nameof(remoteAddress));
        if (!IsUnicastAddress(clientAddress) || !IsUnicastAddress(remoteAddress))
            throw new ArgumentException("Binding addresses must be unicast.", nameof(clientAddress));
        ClientId = clientId;
        ClientAddress = clientAddress;
        ClientPort = clientPort;
        RemoteAddress = remoteAddress;
        RemotePort = remotePort;
        Protocol = protocol;
    }

    public string ClientId { get; }
    public IPAddress ClientAddress { get; }
    public ushort ClientPort { get; }
    public IPAddress RemoteAddress { get; }
    public ushort RemotePort { get; }
    public GatewayIpProtocol Protocol { get; }

    public GatewayL3FiveTuple ForwardTuple => new(ClientAddress, ClientPort, RemoteAddress, RemotePort, Protocol);
    public GatewayL3FiveTuple ReplyTuple => new(RemoteAddress, RemotePort, ClientAddress, ClientPort, Protocol);

    private static bool IsUnicastAddress(IPAddress address)
    {
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.Broadcast)) return false;
        if (address.AddressFamily == AddressFamily.InterNetwork)
            return address.GetAddressBytes()[0] < 224;
        return address.AddressFamily == AddressFamily.InterNetworkV6 && !address.IsIPv6Multicast && !address.IsIPv4MappedToIPv6;
    }
}

public readonly record struct GatewayL3FiveTuple(
    IPAddress SourceAddress, ushort SourcePort, IPAddress DestinationAddress, ushort DestinationPort, GatewayIpProtocol Protocol);

/// <summary>MTU arithmetic for one negotiated flow direction. It never splits a packet.</summary>
public static class GatewayL3Mtu
{
    public const int MinimumIpv6Mtu = 1280;

    public static int EffectiveMtu(int configuredMtu, int receiveSymbolSize)
    {
        if (configuredMtu is < 68 or > 65535) throw new ArgumentOutOfRangeException(nameof(configuredMtu));
        if (receiveSymbolSize <= 0) throw new ArgumentOutOfRangeException(nameof(receiveSymbolSize));
        return Math.Min(configuredMtu, receiveSymbolSize);
    }

    public static bool SupportsIpv6(int effectiveMtu) => effectiveMtu >= MinimumIpv6Mtu;
}
