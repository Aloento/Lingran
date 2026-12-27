using System.Collections.Immutable;
using System.Net;

namespace TsubasaSharp.V1.Policy;

/// <summary>Mutable builder for <see cref="FlowFacts"/>. Calling <see cref="Build"/> freezes a copy.</summary>
public sealed class FlowFactsBuilder
{
    private readonly List<DomainEvidence> _domainEvidence = [];
    private readonly List<InterfaceAddressFact> _interfaceAddresses = [];
    private FlowFact<FakeIpBinding> _fakeIpBinding;
    private FlowFact<IPAddress> _destinationAddress;
    private FlowFact<IPAddress> _sourceAddress;
    private FlowFact<int> _destinationPort;
    private FlowFact<int> _sourcePort;
    private FlowFact<TransportProtocol> _transport;
    private FlowFact<ApplicationProtocol> _applicationProtocol;
    private FlowFact<string> _processName;
    private FlowFact<string> _packageName;
    private FlowFact<NetworkType> _networkType;
    private FlowFact<string> _wifiSsid;
    private FlowFact<string> _interfaceName;

    public FlowFactsBuilder()
    {
    }

    internal FlowFactsBuilder(FlowFacts facts)
    {
        ArgumentNullException.ThrowIfNull(facts);
        _domainEvidence.AddRange(facts.Domain.Candidates);
        _interfaceAddresses.AddRange(facts.InterfaceAddresses);
        _fakeIpBinding = facts.FakeIpBinding;
        _destinationAddress = facts.DestinationAddress;
        _sourceAddress = facts.SourceAddress;
        _destinationPort = facts.DestinationPort;
        _sourcePort = facts.SourcePort;
        _transport = facts.Transport;
        _applicationProtocol = facts.ApplicationProtocol;
        _processName = facts.ProcessName;
        _packageName = facts.PackageName;
        _networkType = facts.NetworkType;
        _wifiSsid = facts.WifiSsid;
        _interfaceName = facts.InterfaceName;
    }

    /// <summary>Replaces explicit-request domain evidence. Null or whitespace clears it.</summary>
    public FlowFactsBuilder SetExplicitRequestDomain(string? domain, string? detail = null)
    {
        _domainEvidence.RemoveAll(e => e.Source == DomainSource.ExplicitRequest);
        if (!string.IsNullOrWhiteSpace(domain))
        {
            _domainEvidence.Add(DomainEvidence.ExplicitRequest(domain, detail));
        }

        return this;
    }

    /// <summary>
    /// Adds resolved-L3 domain evidence (for example TLS SNI, HTTP Host or QUIC SNI on the already-resolved L3 flow).
    /// Evidence with the same detail replaces earlier evidence; different details at the same priority conflict.
    /// </summary>
    public FlowFactsBuilder AddDomainEvidence(DomainEvidence evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        _domainEvidence.RemoveAll(e => e.Source == evidence.Source && string.Equals(e.Detail, evidence.Detail, StringComparison.Ordinal));
        _domainEvidence.Add(evidence);
        return this;
    }

    public FlowFactsBuilder AddResolvedL3Domain(string? domain, string? detail = null) =>
        AddOptionalDomain(domain, detail, DomainEvidence.ResolvedL3);

    public FlowFactsBuilder AddTlsSniDomain(string? domain, string? detail = null) =>
        AddOptionalDomain(domain, detail, DomainEvidence.TlsSni);

    public FlowFactsBuilder AddHttpHostDomain(string? domain, string? detail = null) =>
        AddOptionalDomain(domain, detail, DomainEvidence.HttpHost);

    public FlowFactsBuilder AddQuicInitialSniDomain(string? domain, string? detail = null) =>
        AddOptionalDomain(domain, detail, DomainEvidence.QuicInitialSni);

    public FlowFactsBuilder AddFakeIpAllocationDomain(string? domain, string? detail = null) =>
        AddOptionalDomain(domain, detail, DomainEvidence.FakeIpAllocation);

    private FlowFactsBuilder AddOptionalDomain(string? domain, string? detail, Func<string, string?, DomainEvidence> factory)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return this;
        }

        return AddDomainEvidence(factory(domain, detail));
    }

    /// <summary>Sets the caller-supplied Fake-IP binding. Null clears it; evaluation never consults a global mapping table.</summary>
    public FlowFactsBuilder SetFakeIpBinding(FakeIpBinding? binding, FactOrigin? origin = null)
    {
        _fakeIpBinding = binding is null
            ? default
            : new FlowFact<FakeIpBinding>(binding, ResolveOrigin(origin, FactSource.Configuration));
        return this;
    }

    public FlowFactsBuilder SetHistoricalDomainHint(string? domain, string? detail = null)
    {
        _domainEvidence.RemoveAll(e => e.Source == DomainSource.HistoryHint && string.Equals(e.Detail, detail, StringComparison.Ordinal));
        if (!string.IsNullOrWhiteSpace(domain))
        {
            _domainEvidence.Add(DomainEvidence.HistoryHint(domain, detail));
        }

        return this;
    }

    public FlowFactsBuilder SetDestinationAddress(IPAddress? address, FactOrigin? origin = null)
    {
        _destinationAddress = address is null
            ? default
            : new FlowFact<IPAddress>(IpAddressNormalizer.Normalize(address), ResolveOrigin(origin, FactSource.PacketHeader));
        return this;
    }

    public FlowFactsBuilder SetDestinationAddress(string? address, FactOrigin? origin = null) =>
        SetDestinationAddress(address is null ? null : IpAddressNormalizer.Parse(address), origin);

    public FlowFactsBuilder SetSourceAddress(IPAddress? address, FactOrigin? origin = null)
    {
        _sourceAddress = address is null
            ? default
            : new FlowFact<IPAddress>(IpAddressNormalizer.Normalize(address), ResolveOrigin(origin, FactSource.PacketHeader));
        return this;
    }

    public FlowFactsBuilder SetSourceAddress(string? address, FactOrigin? origin = null) =>
        SetSourceAddress(address is null ? null : IpAddressNormalizer.Parse(address), origin);

    public FlowFactsBuilder SetDestinationPort(int? port, FactOrigin? origin = null)
    {
        if (port is { } value)
        {
            ValidatePort(value);
            _destinationPort = new FlowFact<int>(value, ResolveOrigin(origin, FactSource.PacketHeader));
        }
        else
        {
            _destinationPort = default;
        }

        return this;
    }

    public FlowFactsBuilder SetSourcePort(int? port, FactOrigin? origin = null)
    {
        if (port is { } value)
        {
            ValidatePort(value);
            _sourcePort = new FlowFact<int>(value, ResolveOrigin(origin, FactSource.PacketHeader));
        }
        else
        {
            _sourcePort = default;
        }

        return this;
    }

    public FlowFactsBuilder SetTransport(TransportProtocol? protocol, FactOrigin? origin = null)
    {
        _transport = protocol is { } value
            ? new FlowFact<TransportProtocol>(ValidateEnum(value), ResolveOrigin(origin, FactSource.PacketHeader))
            : default;
        return this;
    }

    public FlowFactsBuilder SetApplicationProtocol(ApplicationProtocol? protocol, FactOrigin? origin = null)
    {
        _applicationProtocol = protocol is { } value
            ? new FlowFact<ApplicationProtocol>(ValidateEnum(value), ResolveOrigin(origin, FactSource.Sniffed))
            : default;
        return this;
    }

    public FlowFactsBuilder SetProcessName(string? processName, FactOrigin? origin = null)
    {
        string? normalized = string.IsNullOrWhiteSpace(processName) ? null : processName.Trim();
        _processName = normalized is null
            ? default
            : new FlowFact<string>(normalized, ResolveOrigin(origin, FactSource.SystemApi));
        return this;
    }

    public FlowFactsBuilder SetPackageName(string? packageName, FactOrigin? origin = null)
    {
        string? normalized = string.IsNullOrWhiteSpace(packageName) ? null : packageName.Trim();
        _packageName = normalized is null
            ? default
            : new FlowFact<string>(normalized, ResolveOrigin(origin, FactSource.SystemApi));
        return this;
    }

    public FlowFactsBuilder SetNetworkType(NetworkType? networkType, FactOrigin? origin = null)
    {
        _networkType = networkType is { } value
            ? new FlowFact<NetworkType>(ValidateEnum(value), ResolveOrigin(origin, FactSource.SystemApi))
            : default;
        return this;
    }

    /// <summary>Sets the Wi-Fi SSID exactly as observed. Null or empty clears the fact.</summary>
    public FlowFactsBuilder SetWifiSsid(string? ssid, FactOrigin? origin = null)
    {
        _wifiSsid = string.IsNullOrEmpty(ssid)
            ? default
            : new FlowFact<string>(ssid, ResolveOrigin(origin, FactSource.SystemApi));
        return this;
    }

    public FlowFactsBuilder SetInterfaceName(string? interfaceName, FactOrigin? origin = null)
    {
        string? normalized = string.IsNullOrWhiteSpace(interfaceName) ? null : interfaceName.Trim();
        _interfaceName = normalized is null
            ? default
            : new FlowFact<string>(normalized, ResolveOrigin(origin, FactSource.SystemApi));
        return this;
    }

    public FlowFactsBuilder AddInterfaceAddress(IPAddress address, string? interfaceName = null, FactOrigin? origin = null)
    {
        ArgumentNullException.ThrowIfNull(address);
        IPAddress normalized = IpAddressNormalizer.Normalize(address);
        string? name = string.IsNullOrWhiteSpace(interfaceName) ? null : interfaceName.Trim();
        bool exists = _interfaceAddresses.Any(a =>
            a.Address.Equals(normalized) && string.Equals(a.InterfaceName, name, StringComparison.OrdinalIgnoreCase));
        if (!exists)
        {
            _interfaceAddresses.Add(new InterfaceAddressFact(normalized, name, ResolveOrigin(origin, FactSource.SystemApi)));
        }

        return this;
    }

    public FlowFactsBuilder ClearInterfaceAddresses()
    {
        _interfaceAddresses.Clear();
        return this;
    }

    public FlowFacts Build() => new(
        DomainFact.Create(_domainEvidence),
        _destinationAddress,
        _sourceAddress,
        _destinationPort,
        _sourcePort,
        _transport,
        _applicationProtocol,
        _processName,
        _packageName,
        _networkType,
        _wifiSsid,
        _interfaceName,
        [.. _interfaceAddresses],
        _fakeIpBinding);

    private static FactOrigin ResolveOrigin(FactOrigin? origin, FactSource defaultSource)
    {
        FactOrigin resolved = origin ?? FactOrigin.For(defaultSource);
        if (resolved.Priority < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(origin), "Fact priority must be non-negative.");
        }

        return resolved;
    }

    private static void ValidatePort(int port)
    {
        if (port is < 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), "Port must be between 0 and 65535.");
        }
    }

    private static T ValidateEnum<T>(T value) where T : struct, Enum
    {
        if (!Enum.IsDefined(value))
        {
            throw new ArgumentOutOfRangeException(nameof(value), $"Undefined {typeof(T).Name} value.");
        }

        return value;
    }
}
