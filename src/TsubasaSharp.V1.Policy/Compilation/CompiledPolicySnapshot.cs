using System.Collections.Immutable;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.V1.Policy;

/// <summary>A rule exposed by a compiled snapshot. Rule indexes are zero-based and follow document order.</summary>
public sealed class CompiledPolicyRule
{
    internal CompiledPolicyRule(
        int index,
        string id,
        string? description,
        PolicyActionDefinition action,
        CompiledMatcher matcher,
        bool isTerminalMatchAll,
        string matcherSummary)
    {
        Index = index;
        Id = id;
        Description = description;
        Action = action;
        Matcher = matcher;
        IsTerminalMatchAll = isTerminalMatchAll;
        MatcherSummary = matcherSummary;
    }

    public int Index { get; }
    public string Id { get; }
    public string? Description { get; }
    public PolicyActionDefinition Action { get; }
    public bool IsTerminalMatchAll { get; }
    public string MatcherSummary { get; }
    internal CompiledMatcher Matcher { get; }
}

/// <summary>
/// An immutable, atomically published compiled policy. Evaluation reads only this object plus caller-supplied facts,
/// health observations, and the optional sticky side-table; it performs no I/O and holds no mutable policy state.
/// </summary>
public sealed class CompiledPolicySnapshot
{
    private readonly ImmutableArray<CompiledPolicyRule> _rules;
    private readonly Dictionary<string, CompiledRoutePolicy> _routePolicies;
    private readonly ImmutableArray<IpPrefix> _protectedPrefixes;
    private readonly ImmutableArray<IpPrefix> _privateDefaultDirectPrefixes;

    internal CompiledPolicySnapshot(
        string policyId,
        string? policyName,
        PolicyMode mode,
        string? sourceVersion,
        string fingerprint,
        ImmutableArray<CompiledPolicyRule> rules,
        Dictionary<string, CompiledRoutePolicy> routePolicies,
        ImmutableArray<PolicyDiagnostic> diagnostics,
        ImmutableArray<IpPrefix> protectedPrefixes,
        ImmutableArray<IpPrefix> privateDefaultDirectPrefixes)
    {
        PolicyId = policyId;
        PolicyName = policyName;
        Mode = mode;
        SourceVersion = sourceVersion;
        Fingerprint = fingerprint;
        _rules = rules;
        _routePolicies = routePolicies;
        _protectedPrefixes = protectedPrefixes;
        _privateDefaultDirectPrefixes = privateDefaultDirectPrefixes;
        Diagnostics = diagnostics;
    }

    public string PolicyId { get; }
    public string? PolicyName { get; }
    public PolicyMode Mode { get; }
    public string? SourceVersion { get; }

    /// <summary>Deterministic SHA-256 hex digest of canonical compiled policy semantics, including resolved ruleset versions.</summary>
    public string Fingerprint { get; }

    /// <summary>
    /// Stable printable snapshot revision for an external binding record. It equals the fingerprint so two bindings
    /// with the same revision always denote the same compiled semantics. Host sequence/generation numbers are separate.
    /// </summary>
    public string Revision => Fingerprint;

    public ImmutableArray<CompiledPolicyRule> Rules => _rules;
    public int RuleCount => _rules.Length;

    /// <summary>Union of built-in platform-reserved prefixes and extra protected prefixes validated at compile time.</summary>
    public ImmutableArray<IpPrefix> ProtectedPrefixes => _protectedPrefixes;

    /// <summary>Union of built-in private prefixes and extra private-default prefixes validated at compile time.</summary>
    public ImmutableArray<IpPrefix> PrivateDefaultDirectPrefixes => _privateDefaultDirectPrefixes;

    /// <summary>Warnings and informational diagnostics produced by the successful compilation.</summary>
    public ImmutableArray<PolicyDiagnostic> Diagnostics { get; }

    internal bool TryGetRule(int index, out CompiledPolicyRule rule)
    {
        if ((uint)index < (uint)_rules.Length)
        {
            rule = _rules[index];
            return true;
        }

        rule = null!;
        return false;
    }

    internal bool TryGetRoutePolicy(string routePolicyId, out CompiledRoutePolicy routePolicy)
    {
        if (_routePolicies.TryGetValue(routePolicyId, out CompiledRoutePolicy? found))
        {
            routePolicy = found;
            return true;
        }

        routePolicy = null!;
        return false;
    }

    internal bool IsPlatformProtected(System.Net.IPAddress address)
    {
        foreach (IpPrefix prefix in _protectedPrefixes)
        {
            if (prefix.Contains(address))
            {
                return true;
            }
        }

        return false;
    }

    internal bool IsPrivateDefaultDirect(System.Net.IPAddress address)
    {
        foreach (IpPrefix prefix in _privateDefaultDirectPrefixes)
        {
            if (prefix.Contains(address))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>Result of compiling one policy document. A failed result never carries a snapshot.</summary>
public sealed class PolicyCompilationResult
{
    public string? PolicyId { get; init; }
    public CompiledPolicySnapshot? Snapshot { get; init; }
    public ImmutableArray<PolicyDiagnostic> Diagnostics { get; init; } = [];

    public bool Succeeded => Snapshot is not null;
    public bool HasErrors => Diagnostics.Any(static d => d.Severity == PolicyDiagnosticSeverity.Error);
}

internal static class PolicySnapshotFingerprint
{
    public static string Compute(
        string policyId,
        string? policyName,
        PolicyMode mode,
        string? sourceVersion,
        ImmutableArray<CompiledPolicyRule> rules,
        Dictionary<string, CompiledExitPool> pools,
        Dictionary<string, CompiledRoutePolicy> routes,
        ImmutableArray<IpPrefix> protectedPrefixes,
        ImmutableArray<IpPrefix> privateDefaultDirectPrefixes)
    {
        StringBuilder builder = new();
        AppendString(builder, "tspolicy-v1");
        AppendString(builder, policyId);
        AppendString(builder, policyName);
        AppendInt(builder, (int)mode);
        AppendString(builder, sourceVersion);

        AppendInt(builder, rules.Length);
        foreach (CompiledPolicyRule rule in rules)
        {
            AppendInt(builder, rule.Index);
            AppendString(builder, rule.Id);
            AppendString(builder, rule.Description);
            AppendInt(builder, (int)rule.Action.Kind);
            AppendString(builder, rule.Action.TargetId);
            AppendString(builder, rule.IsTerminalMatchAll ? "terminal" : "nonterminal");
            AppendString(builder, rule.Matcher.FingerprintText);
        }

        KeyValuePair<string, CompiledExitPool>[] orderedPools = [.. pools.OrderBy(static p => p.Key, StringComparer.Ordinal)];
        AppendInt(builder, orderedPools.Length);
        foreach ((string id, CompiledExitPool pool) in orderedPools)
        {
            AppendString(builder, id);
            AppendString(builder, pool.DisplayName);
            AppendInt(builder, pool.Candidates.Length);
            foreach (CompiledExitCandidate candidate in pool.Candidates)
            {
                AppendString(builder, candidate.NodeId);
                AppendString(builder, candidate.DisplayName);
                AppendString(builder, candidate.Weight.ToString("R", CultureInfo.InvariantCulture));
            }
        }

        KeyValuePair<string, CompiledRoutePolicy>[] orderedRoutes = [.. routes.OrderBy(static r => r.Key, StringComparer.Ordinal)];
        AppendInt(builder, orderedRoutes.Length);
        foreach ((string id, CompiledRoutePolicy route) in orderedRoutes)
        {
            AppendString(builder, id);
            AppendString(builder, route.DisplayName);
            AppendString(builder, route.Pool.Id);
            AppendSelector(builder, route.Definition);
        }

        AppendInt(builder, protectedPrefixes.Length);
        foreach (IpPrefix prefix in protectedPrefixes)
        {
            AppendString(builder, prefix.ToString());
        }

        AppendInt(builder, privateDefaultDirectPrefixes.Length);
        foreach (IpPrefix prefix in privateDefaultDirectPrefixes)
        {
            AppendString(builder, prefix.ToString());
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(builder.ToString()));
        return Convert.ToHexStringLower(hash);
    }

    private static void AppendSelector(StringBuilder builder, ExitSelectorDefinition selector)
    {
        switch (selector)
        {
            case AutoSelectorDefinition:
                AppendString(builder, "auto");
                break;
            case SmartSelectorDefinition smart:
                AppendString(builder, "smart");
                SmartSelectorWeights weights = smart.Weights ?? SmartSelectorWeights.Default;
                AppendString(builder, weights.Health.ToString("R", CultureInfo.InvariantCulture));
                AppendString(builder, weights.Latency.ToString("R", CultureInfo.InvariantCulture));
                AppendString(builder, weights.SuccessRate.ToString("R", CultureInfo.InvariantCulture));
                break;
            case ManualSelectorDefinition manual:
                AppendString(builder, "manual");
                AppendString(builder, manual.ExitNodeId);
                break;
            case FailoverSelectorDefinition:
                AppendString(builder, "failover");
                break;
            case LoadBalanceSelectorDefinition loadBalance:
                AppendString(builder, "loadbalance");
                AppendInt(builder, (int)loadBalance.Scope);
                break;
            default:
                AppendString(builder, "unsupported-selector");
                AppendString(builder, selector.GetType().FullName);
                break;
        }
    }

    private static void AppendString(StringBuilder builder, string? value)
    {
        if (value is null)
        {
            builder.Append('n');
            return;
        }

        builder.Append('s').Append(value.Length).Append(':').Append(value).Append(';');
    }

    private static void AppendInt(StringBuilder builder, int value) => builder.Append('i').Append(value).Append(';');
}
