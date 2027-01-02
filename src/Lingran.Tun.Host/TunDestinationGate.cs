using System.Net;
using Lingran.Client.Net;
using Lingran.SplitTun.Addressing;

namespace Lingran.Tun.Host;

/// <summary>
/// Defense-in-depth destination gate. A destination may reach an upstream flow only when it is covered
/// by an effective capture route and not covered by any bypass route.
/// </summary>
internal sealed class TunDestinationGate
{
    private readonly IpPrefix[] _capture;
    private readonly IpPrefix[] _bypass;

    public TunDestinationGate(IEnumerable<IpPrefix> captureRoutes, IEnumerable<IpPrefix> bypassRoutes)
    {
        _capture = captureRoutes.ToArray();
        _bypass = bypassRoutes.ToArray();
    }

    public bool IsBypassed(IPAddress destination)
    {
        for (int index = 0; index < _bypass.Length; index++)
        {
            if (_bypass[index].Contains(destination)) return true;
        }
        return false;
    }

    public bool Allows(IPAddress destination)
    {
        if (IsBypassed(destination)) return false;
        for (int index = 0; index < _capture.Length; index++)
        {
            if (_capture[index].Contains(destination)) return true;
        }
        return false;
    }
}

/// <summary>Routes every captured UDP flow to the proxy transport and rejects everything outside the capture gate.</summary>
internal sealed class TunFlowRouter : IFlowRouter
{
    private readonly TunDestinationGate _gate;

    public TunFlowRouter(TunDestinationGate gate) => _gate = gate;

    public FlowDecision Decide(FlowKey flow, string? domain)
    {
        if (flow.Protocol != IpProtocol.Udp)
            return FlowDecision.Reject("tun.protocol_unsupported");
        return _gate.Allows(flow.DestinationAddress.ToIPAddress())
            ? FlowDecision.Proxy("tun.proxy")
            : FlowDecision.Reject("tun.bypass");
    }
}

/// <summary>Converts the allocation-free packet-path address to a platform endpoint address.</summary>
internal static class ClientAddressExtensions
{
    public static IPAddress ToIPAddress(this Lingran.Client.Net.IpAddress address) =>
        new(address.GetAddressBytes());
}
