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

/// <summary>State of a caller-supplied Fake-IP allocation. Only Active may be routed; other states fail closed.</summary>
public enum FakeIpBindingState
{
    Active = 1,
    Expired = 2,
    ForeignSession = 3,
}

/// <summary>
/// Immutable per-flow mapping from a virtual address in 198.18.0.0/15 to the domain allocated by this session.
/// State is explicit so evaluation never reads a clock or mutable global table.
/// </summary>
public sealed record FakeIpBinding
{
    public FakeIpBinding(
        string targetDomain,
        IPAddress virtualAddress,
        IPAddress? resolvedAddress = null,
        FakeIpBindingState state = FakeIpBindingState.Active,
        string? sessionId = null)
    {
        if (!DomainName.TryNormalize(targetDomain, out string normalizedDomain))
        {
            throw new ArgumentException($"Invalid target domain: '{targetDomain}'.", nameof(targetDomain));
        }

        ArgumentNullException.ThrowIfNull(virtualAddress);
        IPAddress normalizedVirtual = IpAddressNormalizer.Normalize(virtualAddress);
        if (!ProtectionClassifier.IsFakeIp(normalizedVirtual))
        {
            throw new ArgumentOutOfRangeException(nameof(virtualAddress), "A Fake-IP virtual address must be in 198.18.0.0/15 after normalization.");
        }

        if (!Enum.IsDefined(state))
        {
            throw new ArgumentOutOfRangeException(nameof(state));
        }

        TargetDomain = normalizedDomain;
        VirtualAddress = normalizedVirtual;
        ResolvedAddress = resolvedAddress is null ? null : IpAddressNormalizer.Normalize(resolvedAddress);
        State = state;
        SessionId = string.IsNullOrWhiteSpace(sessionId) ? null : sessionId.Trim();
    }

    public string TargetDomain { get; }
    public IPAddress VirtualAddress { get; }

    /// <summary>External resolved target address used as metadata; IP matchers still see the observed virtual destination.</summary>
    public IPAddress? ResolvedAddress { get; }
    public FakeIpBindingState State { get; }
    public string? SessionId { get; }
}

/// <summary>One local interface address observed by the host, normalized on entry.</summary>
public sealed record InterfaceAddressFact(IPAddress Address, string? InterfaceName, FactOrigin Origin);
