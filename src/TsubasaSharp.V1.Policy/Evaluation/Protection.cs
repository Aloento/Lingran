using System.Collections.Immutable;
using System.Net;

namespace TsubasaSharp.V1.Policy;

/// <summary>Reason a flow receives a built-in Direct decision before user rules.</summary>
public enum PolicyProtectionKind
{
    None = 0,
    PlatformProtected = 1,
    LocalAddress = 2,
    PrivateDefaultDirect = 3,
}

/// <summary>Built-in protection categories. Additional prefixes may be supplied at compile time.</summary>
public static class ProtectionDefaults
{
    /// <summary>Destinations that must stay local and cannot be rerouted by any policy mode or rule.</summary>
    public static ImmutableArray<string> PlatformProtectedCidrs { get; } =
    [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fe80::/10",
        "ff00::/8",
    ];

    /// <summary>Private destinations that are Direct by default; explicit RuleBased rules may route them to TS1.</summary>
    public static ImmutableArray<string> PrivateDefaultDirectCidrs { get; } =
    [
        "10.0.0.0/8",
        "100.64.0.0/10",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    ];

    /// <summary>Virtual-address range handled by active per-flow Fake-IP bindings, never as LAN addresses.</summary>
    public static ImmutableArray<string> FakeIpCidrs { get; } = ["198.18.0.0/15"];

    internal static ImmutableArray<IpPrefix> PlatformProtected { get; } = [.. PlatformProtectedCidrs.Select(IpPrefix.Parse)];
    internal static ImmutableArray<IpPrefix> PrivateDefaultDirect { get; } = [.. PrivateDefaultDirectCidrs.Select(IpPrefix.Parse)];
    internal static IpPrefix FakeIpPrefix { get; } = IpPrefix.Parse(FakeIpCidrs[0]);
}

internal static class ProtectionClassifier
{
    public static bool IsFakeIp(IPAddress? address) =>
        address is not null && ProtectionDefaults.FakeIpPrefix.Contains(address);

    /// <summary>Checks the virtual-address state before any rule or mode can act. Throws nothing and performs no I/O.</summary>
    public static bool TryValidateFakeIp(FlowFacts facts, out PolicyFailure? failure)
    {
        failure = null;
        if (!facts.DestinationAddress.TryGet(out IPAddress destination) || !IsFakeIp(destination))
        {
            return true;
        }

        if (!facts.FakeIpBinding.TryGet(out FakeIpBinding binding))
        {
            failure = new PolicyFailure(
                PolicyFailureKind.FakeIpUnmapped,
                $"Destination {destination} is in the Fake-IP virtual range but has no active mapping for this flow; fail closed.");
            return false;
        }

        if (!binding.VirtualAddress.Equals(destination))
        {
            failure = new PolicyFailure(
                PolicyFailureKind.FakeIpBindingMismatch,
                $"Fake-IP binding targets {binding.VirtualAddress}, not destination {destination}; fail closed.");
            return false;
        }

        switch (binding.State)
        {
            case FakeIpBindingState.Active:
                return true;
            case FakeIpBindingState.Expired:
                failure = new PolicyFailure(
                    PolicyFailureKind.FakeIpExpired,
                    $"Fake-IP mapping for virtual address {destination} has expired; fail closed.");
                return false;
            case FakeIpBindingState.ForeignSession:
                failure = new PolicyFailure(
                    PolicyFailureKind.FakeIpForeignSession,
                    $"Fake-IP mapping for virtual address {destination} belongs to another session; fail closed.");
                return false;
            default:
                failure = new PolicyFailure(
                    PolicyFailureKind.FakeIpBindingMismatch,
                    $"Fake-IP mapping for {destination} has an undefined state; fail closed.");
                return false;
        }
    }

    public static PolicyProtectionKind Classify(CompiledPolicySnapshot snapshot, FlowFacts facts)
    {
        if (!facts.DestinationAddress.TryGet(out IPAddress destination))
        {
            return PolicyProtectionKind.None;
        }

        if (IsFakeIp(destination))
        {
            // Active Fake-IP destinations are virtual addresses. They are never classified as LAN/private.
            return PolicyProtectionKind.None;
        }

        if (snapshot.IsPlatformProtected(destination))
        {
            return PolicyProtectionKind.PlatformProtected;
        }

        if (facts.SourceAddress.TryGet(out IPAddress source) && source.Equals(destination))
        {
            return PolicyProtectionKind.LocalAddress;
        }

        foreach (InterfaceAddressFact address in facts.InterfaceAddresses)
        {
            if (address.Address.Equals(destination))
            {
                return PolicyProtectionKind.LocalAddress;
            }
        }

        return snapshot.IsPrivateDefaultDirect(destination)
            ? PolicyProtectionKind.PrivateDefaultDirect
            : PolicyProtectionKind.None;
    }
}

internal static class ProtectionPrefixCompiler
{
    public static (ImmutableArray<IpPrefix> Protected, ImmutableArray<IpPrefix> Private) Compile(
        PolicyCompileOptions options,
        DiagnosticBag bag)
    {
        SortedDictionary<string, IpPrefix> isProtected = new(StringComparer.Ordinal);
        SortedDictionary<string, IpPrefix> isPrivate = new(StringComparer.Ordinal);
        foreach (IpPrefix prefix in ProtectionDefaults.PlatformProtected)
        {
            isProtected[prefix.ToString()] = prefix;
        }

        foreach (IpPrefix prefix in ProtectionDefaults.PrivateDefaultDirect)
        {
            isPrivate[prefix.ToString()] = prefix;
        }

        Add(options.AdditionalProtectedPrefixes, "policy", isProtected, bag);
        Add(options.AdditionalPrivateDefaultPrefixes, "policy", isPrivate, bag);
        return ([.. isProtected.Values], [.. isPrivate.Values]);
    }

    private static void Add(IReadOnlyList<string>? raw, string sourceName, SortedDictionary<string, IpPrefix> target, DiagnosticBag bag)
    {
        if (raw is null)
        {
            return;
        }

        foreach (string? value in raw)
        {
            if (!IpPrefix.TryParse(value, out IpPrefix? prefix) || prefix is null)
            {
                bag.Error(
                    PolicyDiagnosticCode.InvalidProtectionPrefix,
                    $"Additional protection prefix '{value}' from {sourceName} is not a valid IPv4/IPv6 CIDR.");
                continue;
            }

            target[prefix.ToString()] = prefix;
        }
    }
}
