using System.Collections.Immutable;
using System.Net;

namespace TsubasaSharp.V1.Policy;

/// <summary>
/// Immutable flow classification facts. Every fact can be missing; a missing fact is never treated as a match.
/// Create instances through <see cref="FlowFactsBuilder"/> or use <see cref="Empty"/>.
/// </summary>
public sealed class FlowFacts
{
    public static FlowFacts Empty { get; } = new FlowFactsBuilder().Build();

    internal FlowFacts(
        DomainFact domain,
        FlowFact<IPAddress> destinationAddress,
        FlowFact<IPAddress> sourceAddress,
        FlowFact<int> destinationPort,
        FlowFact<int> sourcePort,
        FlowFact<TransportProtocol> transport,
        FlowFact<ApplicationProtocol> applicationProtocol,
        FlowFact<string> processName,
        FlowFact<string> packageName,
        FlowFact<NetworkType> networkType,
        FlowFact<string> wifiSsid,
        FlowFact<string> interfaceName,
        ImmutableArray<InterfaceAddressFact> interfaceAddresses,
        FlowFact<FakeIpBinding> fakeIpBinding)
    {
        Domain = domain;
        DestinationAddress = destinationAddress;
        SourceAddress = sourceAddress;
        DestinationPort = destinationPort;
        SourcePort = sourcePort;
        Transport = transport;
        ApplicationProtocol = applicationProtocol;
        ProcessName = processName;
        PackageName = packageName;
        NetworkType = networkType;
        WifiSsid = wifiSsid;
        InterfaceName = interfaceName;
        InterfaceAddresses = interfaceAddresses;
        FakeIpBinding = fakeIpBinding;
    }

    public DomainFact Domain { get; }
    public FlowFact<IPAddress> DestinationAddress { get; }
    public FlowFact<IPAddress> SourceAddress { get; }
    public FlowFact<int> DestinationPort { get; }
    public FlowFact<int> SourcePort { get; }
    public FlowFact<TransportProtocol> Transport { get; }
    public FlowFact<ApplicationProtocol> ApplicationProtocol { get; }
    public FlowFact<string> ProcessName { get; }
    public FlowFact<string> PackageName { get; }
    public FlowFact<NetworkType> NetworkType { get; }
    public FlowFact<string> WifiSsid { get; }
    public FlowFact<string> InterfaceName { get; }
    public ImmutableArray<InterfaceAddressFact> InterfaceAddresses { get; }
    public FlowFact<FakeIpBinding> FakeIpBinding { get; }

    public FlowFactsBuilder ToBuilder() => new(this);

    /// <summary>Returns a copy with one additional domain observation evaluated under the fixed evidence precedence.</summary>
    public FlowFacts WithDomainEvidence(DomainEvidence evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        return new FlowFacts(
            DomainFact.Create(Domain.Candidates.Add(evidence)),
            DestinationAddress,
            SourceAddress,
            DestinationPort,
            SourcePort,
            Transport,
            ApplicationProtocol,
            ProcessName,
            PackageName,
            NetworkType,
            WifiSsid,
            InterfaceName,
            InterfaceAddresses,
            FakeIpBinding);
    }

    /// <summary>
    /// Target identity used by target-scoped sticky exit selection: the effective domain, otherwise the normalized
    /// destination address. Returns false when neither is known.
    /// </summary>
    public bool TryGetTargetIdentity(out string target)
    {
        if (Domain.Value is { } domain)
        {
            target = "domain:" + domain;
            return true;
        }

        if (DestinationAddress.HasValue)
        {
            target = "ip:" + DestinationAddress.Value;
            return true;
        }

        target = string.Empty;
        return false;
    }
}
