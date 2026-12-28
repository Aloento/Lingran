using RuleSetsMatchFacts = TsubasaSharp.V1.RuleSets.MatchFacts;
using RuleSetsNetworkType = TsubasaSharp.V1.RuleSets.NetworkType;

namespace TsubasaSharp.V1.Policy.RuleSets;

/// <summary>
/// Converts policy flow facts into the smaller, optional fact surface understood by compiled SRS v5 sets.
/// A missing or unrepresentable policy fact stays unknown; it is never synthesized from another observation.
/// </summary>
public static class RuleSetMatchFactsMapper
{
    /// <summary>
    /// Maps only facts with a direct SRS v5 counterpart: effective domain, source/destination address and port,
    /// TCP/UDP transport network, process name, package name, Wi-Fi SSID, and four network types.
    /// Query type, process path, Wi-Fi BSSID, network cost flags, and interface-address facts are not available
    /// in <see cref="FlowFacts"/>; they remain null. Interface name and address observations do not identify the
    /// policy <see cref="NetworkType"/>, so they are not mapped into the rule-set interface-address map.
    /// VPN, loopback, non-TCP/UDP transport, and an ambiguous or unknown domain remain unknown.
    /// </summary>
    public static RuleSetsMatchFacts ToMatchFacts(FlowFacts facts)
    {
        ArgumentNullException.ThrowIfNull(facts);

        return new RuleSetsMatchFacts
        {
            Domain = facts.Domain.Value,
            SourceAddress = facts.SourceAddress.HasValue ? facts.SourceAddress.Value : null,
            DestinationAddress = facts.DestinationAddress.HasValue ? facts.DestinationAddress.Value : null,
            SourcePort = facts.SourcePort.HasValue ? facts.SourcePort.Value : null,
            DestinationPort = facts.DestinationPort.HasValue ? facts.DestinationPort.Value : null,
            Network = facts.Transport.HasValue ? MapTransport(facts.Transport.Value) : null,
            ProcessName = facts.ProcessName.HasValue ? facts.ProcessName.Value : null,
            PackageName = facts.PackageName.HasValue ? facts.PackageName.Value : null,
            WifiSsid = facts.WifiSsid.HasValue ? facts.WifiSsid.Value : null,
            NetworkType = facts.NetworkType.HasValue ? MapNetworkType(facts.NetworkType.Value) : null,
        };
    }

    private static string? MapTransport(TransportProtocol transport) => transport switch
    {
        TransportProtocol.Tcp => "tcp",
        TransportProtocol.Udp => "udp",
        _ => null,
    };

    private static RuleSetsNetworkType? MapNetworkType(NetworkType networkType) => networkType switch
    {
        NetworkType.Wifi => RuleSetsNetworkType.Wifi,
        NetworkType.Cellular => RuleSetsNetworkType.Cellular,
        NetworkType.Ethernet => RuleSetsNetworkType.Ethernet,
        NetworkType.Other => RuleSetsNetworkType.Other,
        _ => null,
    };
}
