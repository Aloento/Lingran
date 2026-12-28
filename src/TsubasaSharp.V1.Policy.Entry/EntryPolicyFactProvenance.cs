using System.Collections.Immutable;
using System.Globalization;
using TsubasaSharp.V1.Entry;

namespace TsubasaSharp.V1.Policy.Entry;

/// <summary>
/// One FlowFacts slot as observed by the gate: either its value and provenance, or <see cref="IsKnown"/> = false with
/// the reason it was left missing. Missing facts are never guessed, resolved, or defaulted.
/// </summary>
public sealed record EntryPolicyFactProvenance(
    string Name,
    bool IsKnown,
    string? Value,
    string? Source,
    int Priority,
    string? Detail,
    string? MissingReason);

internal static class EntryPolicyFacts
{
    public static bool TryCompose(EntryFlowRequest request, out FlowFacts? facts, out string? failure)
    {
        facts = null;
        failure = null;

        EntryDestination destination = request.Destination;
        if (destination.Kind != request.TargetKind
            || destination.Port != request.DestinationPort
            || (destination.Kind == EntryTargetKind.Domain) != (destination.Address is null))
        {
            failure = "EntryFlowRequest destination fields are inconsistent; no policy facts were composed.";
            return false;
        }

        TransportProtocol policyTransport;
        if (request.Transport == EntryTransportProtocol.Tcp)
        {
            policyTransport = TransportProtocol.Tcp;
        }
        else if (request.Transport == EntryTransportProtocol.Udp)
        {
            policyTransport = TransportProtocol.Udp;
        }
        else
        {
            failure = "EntryFlowRequest.Transport is not a supported entry transport; no policy facts were composed.";
            return false;
        }

        FlowFactsBuilder builder = new();
        if (destination.Kind == EntryTargetKind.Domain)
        {
            if (!DomainName.TryNormalize(destination.Host, out _))
            {
                failure = "The domain target is not valid after policy normalization; the gate does not reinterpret it as an IP literal, add evidence, or resolve it.";
                return false;
            }

            builder.SetExplicitRequestDomain(destination.Host, "EntryFlowRequest.Destination.Host");
        }
        else if (destination.Address is { } address)
        {
            builder.SetDestinationAddress(
                address,
                FactOrigin.For(FactSource.ExplicitRequest, "EntryFlowRequest.Destination.Address (numeric target)"));
        }
        else
        {
            failure = "The numeric target has no parsed address; no policy facts were composed.";
            return false;
        }

        builder.SetDestinationPort(
            request.DestinationPort,
            FactOrigin.For(FactSource.ExplicitRequest, "EntryFlowRequest.Destination.Port"));
        builder.SetTransport(
            policyTransport,
            FactOrigin.For(FactSource.ExplicitRequest, "EntryFlowRequest.Transport"));
        builder.SetSourceAddress(
            request.SourceEndPoint.Address,
            FactOrigin.For(FactSource.PacketHeader, "EntryFlowRequest.SourceEndPoint.Address (entry client peer)"));
        builder.SetSourcePort(
            request.SourceEndPoint.Port,
            FactOrigin.For(FactSource.PacketHeader, "EntryFlowRequest.SourceEndPoint.Port (entry client peer)"));

        facts = builder.Build();
        return true;
    }

    public static ImmutableArray<EntryPolicyFactProvenance> Describe(FlowFacts facts)
    {
        ImmutableArray<EntryPolicyFactProvenance>.Builder builder = ImmutableArray.CreateBuilder<EntryPolicyFactProvenance>(14);

        if (facts.Domain.Value is { } domain)
        {
            string? detail = facts.Domain.Candidates.Length == 1 ? facts.Domain.Candidates[0].Detail : null;
            builder.Add(new EntryPolicyFactProvenance(
                "domain",
                true,
                domain,
                facts.Domain.Source.ToString(),
                facts.Domain.Priority,
                detail,
                null));
        }
        else
        {
            builder.Add(new EntryPolicyFactProvenance(
                "domain",
                false,
                null,
                null,
                0,
                null,
                "No domain was supplied. Numeric entries do not fill a domain from DNS, SNI, HTTP Host, or process hints."));
        }

        Add(builder, "destinationAddress", facts.DestinationAddress, static value => value.ToString(),
            "No numeric destination was supplied. The gate never resolves a domain or fills this fact from network I/O.");
        Add(builder, "sourceAddress", facts.SourceAddress, static value => value.ToString(),
            "No source address was present in EntryFlowRequest.SourceEndPoint.");
        Add(builder, "destinationPort", facts.DestinationPort, static value => value.ToString(CultureInfo.InvariantCulture),
            "No destination port was present in EntryFlowRequest.Destination.");
        Add(builder, "sourcePort", facts.SourcePort, static value => value.ToString(CultureInfo.InvariantCulture),
            "No source port was present in EntryFlowRequest.SourceEndPoint.");
        Add(builder, "transport", facts.Transport, static value => value.ToString(),
            "No supported transport was present in EntryFlowRequest.Transport.");
        Add(builder, "applicationProtocol", facts.ApplicationProtocol, static value => value.ToString(),
            "Not available from an EntryFlowRequest; the gate does not inspect payloads or guess SNI, HTTP Host, QUIC, or DNS.");
        Add(builder, "processName", facts.ProcessName, static value => value,
            "Not available from an EntryFlowRequest; the gate performs no process introspection.");
        Add(builder, "packageName", facts.PackageName, static value => value,
            "Not available from an EntryFlowRequest; the gate performs no package lookup.");
        Add(builder, "networkType", facts.NetworkType, static value => value.ToString(),
            "Not available from an EntryFlowRequest; the gate performs no host network introspection.");
        Add(builder, "wifiSsid", facts.WifiSsid, static value => value,
            "Not available from an EntryFlowRequest; the gate performs no Wi-Fi lookup.");
        Add(builder, "interfaceName", facts.InterfaceName, static value => value,
            "Not available from an EntryFlowRequest; the gate performs no interface introspection.");
        builder.Add(new EntryPolicyFactProvenance(
            "interfaceAddresses",
            false,
            null,
            null,
            0,
            null,
            "Not available from an EntryFlowRequest; the gate enumerates no host interfaces."));
        Add(builder, "fakeIpBinding", facts.FakeIpBinding, static value => value.ToString(),
            "Not available from an EntryFlowRequest; the gate performs no fake-IP allocation lookup.");

        return builder.ToImmutable();
    }

    private static void Add<T>(
        ImmutableArray<EntryPolicyFactProvenance>.Builder builder,
        string name,
        FlowFact<T> fact,
        Func<T, string> format,
        string missingReason)
    {
        if (fact.HasValue)
        {
            FactOrigin origin = fact.Origin;
            builder.Add(new EntryPolicyFactProvenance(
                name,
                true,
                format(fact.Value),
                origin.Source.ToString(),
                origin.Priority,
                origin.Detail,
                null));
        }
        else
        {
            builder.Add(new EntryPolicyFactProvenance(name, false, null, null, 0, null, missingReason));
        }
    }
}