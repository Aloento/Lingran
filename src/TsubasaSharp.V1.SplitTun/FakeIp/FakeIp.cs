using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.SplitTun.Addressing;

namespace TsubasaSharp.V1.SplitTun.FakeIp;

/// <summary>
/// Configured virtual-address prefixes. There is no implicit or platform-wide default prefix; callers opt in explicitly.
/// IPv6 Fake-IP is deliberately disabled: this core never fabricates an IPv6 virtual address or mapping.
/// </summary>
public sealed class FakeIpConfiguration
{
    public ImmutableArray<IpPrefix> Prefixes { get; }
    public bool IsEnabled => Prefixes.Length != 0;

    /// <summary>IPv6 Fake-IP is not implemented and cannot be enabled in this core.</summary>
    public bool SupportsIPv6 => false;

    public static FakeIpConfiguration Disabled { get; } = new([]);

    private FakeIpConfiguration(ImmutableArray<IpPrefix> prefixes)
    {
        Prefixes = prefixes;
    }

    /// <summary>Creates an IPv4-only Fake-IP configuration. Passing an empty sequence means disabled.</summary>
    public static FakeIpConfiguration Create(IEnumerable<IpPrefix> prefixes)
    {
        ArgumentNullException.ThrowIfNull(prefixes);
        List<IpPrefix> candidate = [];
        foreach (IpPrefix prefix in prefixes)
        {
            if (prefix.Network is null)
            {
                throw new ArgumentException("A Fake-IP prefix is not initialized.", nameof(prefixes));
            }
            if (prefix.IsIPv6)
            {
                throw new SplitTunConfigurationException(
                    "IPv6 Fake-IP is explicitly disabled: this implementation does not allocate IPv6 virtual addresses or fabricate mappings. " +
                    "Only IPv4 Fake-IP prefixes may be configured.");
            }
            candidate.Add(prefix);
        }
        if (candidate.Count == 0)
        {
            return Disabled;
        }
        ImmutableArray<IpPrefix> canonical = IpPrefixMath.Coalesce(candidate);
        return new FakeIpConfiguration(canonical);
    }

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        IPAddress normalized = IpAddressNormalizer.Normalize(address);
        if (normalized.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }
        foreach (IpPrefix prefix in Prefixes)
        {
            if (prefix.Contains(normalized))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Returns true when both configurations have the same canonical IPv4 prefix set.</summary>
    public bool HasSamePrefixes(FakeIpConfiguration other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return Prefixes.AsSpan().SequenceEqual(other.Prefixes.AsSpan());
    }
}

/// <summary>A virtual IPv4 address and the restored domain. IPv6 virtual mappings are rejected.</summary>
public sealed record FakeIpMapping
{
    public IPAddress VirtualAddress { get; }
    public string Domain { get; }

    public FakeIpMapping(IPAddress virtualAddress, string domain)
    {
        ArgumentNullException.ThrowIfNull(virtualAddress);
        IPAddress normalized = IpAddressNormalizer.Normalize(virtualAddress);
        if (normalized.AddressFamily == AddressFamily.InterNetworkV6)
        {
            throw new SplitTunConfigurationException(
                "IPv6 Fake-IP is explicitly disabled: an IPv6 address cannot be created as a Fake-IP mapping. " +
                "IPv6 destinations are only ever assessed as real IPv6 addresses.");
        }
        if (normalized.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("A Fake-IP mapping requires an IPv4 virtual address.", nameof(virtualAddress));
        }
        VirtualAddress = normalized;
        Domain = DomainName.Normalize(domain);
    }
}

/// <summary>
/// An immutable single-session mapping snapshot from virtual address to domain. Runtime DNS code replaces the snapshot
/// as mappings are allocated, refreshed or released; this type performs no network I/O and has no TTL timer.
/// </summary>
public sealed class FakeIpTable
{
    private readonly ImmutableDictionary<string, FakeIpMapping> _byAddress;

    public FakeIpConfiguration Configuration { get; }
    public ImmutableArray<FakeIpMapping> Mappings { get; }

    public FakeIpTable(FakeIpConfiguration configuration, IEnumerable<FakeIpMapping> mappings)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(mappings);
        Configuration = configuration;
        ImmutableDictionary<string, FakeIpMapping>.Builder builder = ImmutableDictionary.CreateBuilder<string, FakeIpMapping>(StringComparer.Ordinal);
        foreach (FakeIpMapping mapping in mappings)
        {
            ArgumentNullException.ThrowIfNull(mapping);
            if (mapping.VirtualAddress is null)
            {
                throw new ArgumentException("A Fake-IP mapping has no virtual address.", nameof(mappings));
            }
            if (!configuration.IsEnabled)
            {
                throw new SplitTunConfigurationException("Fake-IP is disabled; no virtual address mapping may be installed.");
            }
            if (!configuration.Contains(mapping.VirtualAddress))
            {
                throw new SplitTunConfigurationException(
                    $"Virtual address {mapping.VirtualAddress} is not inside any configured Fake-IP prefix.");
            }
            string key = IpAddressNormalizer.Key(mapping.VirtualAddress);
            if (builder.TryGetValue(key, out FakeIpMapping? existing))
            {
                if (!string.Equals(existing.Domain, mapping.Domain, StringComparison.Ordinal))
                {
                    throw new SplitTunConfigurationException(
                        $"Virtual address {mapping.VirtualAddress} is already mapped to '{existing.Domain}' and cannot also map to '{mapping.Domain}'.");
                }
                continue;
            }
            builder.Add(key, mapping);
        }
        _byAddress = builder.ToImmutable();
        Mappings = [.. _byAddress.Values.OrderBy(mapping => IpAddressNormalizer.Key(mapping.VirtualAddress), StringComparer.Ordinal)];
    }

    public static FakeIpTable Empty(FakeIpConfiguration configuration)
    {
        return new FakeIpTable(configuration, []);
    }

    /// <summary>Looks up a live mapping by normalized virtual address. Returns null when the mapping is absent or expired.</summary>
    public FakeIpMapping? Lookup(IPAddress destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        string key = IpAddressNormalizer.Key(destination);
        return _byAddress.TryGetValue(key, out FakeIpMapping? mapping) ? mapping : null;
    }

    /// <summary>Creates a new snapshot that additionally contains the supplied mapping. Conflicting mappings are rejected.</summary>
    public FakeIpTable WithMapping(IPAddress virtualAddress, string domain)
    {
        return new FakeIpTable(Configuration, [.. Mappings, new FakeIpMapping(virtualAddress, domain)]);
    }

    /// <summary>Creates a new snapshot with a mapping released. Releasing a missing address is a no-op.</summary>
    public FakeIpTable WithoutMapping(IPAddress virtualAddress)
    {
        ArgumentNullException.ThrowIfNull(virtualAddress);
        FakeIpMapping? existing = Lookup(virtualAddress);
        if (existing is null)
        {
            return this;
        }
        return new FakeIpTable(Configuration, Mappings.Where(mapping => !ReferenceEquals(mapping, existing)));
    }
}
