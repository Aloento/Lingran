using System.Net;
using System.Net.Sockets;
using TsubasaSharp.KernelGateway;

namespace TsubasaSharp.V1.Gateway;

/// <summary>
/// The single policy seam consulted by every L3 adapter path. The kernel firewall remains the final
/// enforcement point; this interface lets the userspace adapter fail closed before allocating state.
/// </summary>
public interface IGatewayL3Policy
{
    bool IsAddressFamilyEnabled(AddressFamily family);
    bool IsDestinationAllowed(IPAddress destination, GatewayIpProtocol protocol);
    bool IsClientAddressAllowed(IPAddress address);
}

/// <summary>
/// Adapts the retained kernel gateway network policy to the L3 flow adapter. NAT source selection and
/// full-cone/hairpin forwarding stay in the kernel gateway plan; this type only exposes its decision.
/// </summary>
public sealed class KernelGatewayNetworksPolicy : IGatewayL3Policy
{
    private readonly KernelGatewayNetworks _networks;
    private readonly bool _udpFullCone;

    public KernelGatewayNetworksPolicy(KernelGatewayNetworks networks, bool udpFullCone = false)
    {
        ArgumentNullException.ThrowIfNull(networks);
        networks.Validate();
        _networks = networks;
        _udpFullCone = udpFullCone;
    }

    public KernelGatewayNetworks Networks => _networks;

    public bool IsAddressFamilyEnabled(AddressFamily family) => family switch
    {
        AddressFamily.InterNetwork => true,
        AddressFamily.InterNetworkV6 => _networks.EnableIpv6,
        _ => false,
    };

    public bool IsDestinationAllowed(IPAddress destination, GatewayIpProtocol protocol)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (!IsAddressFamilyEnabled(destination.AddressFamily)) return false;
        bool udpFullCone = _udpFullCone && protocol == GatewayIpProtocol.Udp;
        return _networks.IsKernelClientDestinationAllowed(destination, udpFullCone);
    }

    public bool IsClientAddressAllowed(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return _networks.ContainsClientNetwork(address);
    }
}
