using System.Collections.Immutable;
using TsubasaSharp.V1.RuleSets;
using TsubasaSharp.V1.RuleSets.Builtin;

namespace TsubasaSharp.V1.Policy.RuleSets;

/// <summary>
/// Read-only <see cref="IRuleSetCatalog"/> view over the fixed built-in compiled rule sets.
/// It wraps <see cref="BuiltinRuleSetCatalog"/>'s already validated and compiled sets, so
/// opening this adapter does not decode the embedded SRS assets again.
/// </summary>
public sealed class BuiltinPolicyRuleSetCatalog : IRuleSetCatalog
{
    private static readonly Lazy<BuiltinPolicyRuleSetCatalog> Default = new(
        static () => new BuiltinPolicyRuleSetCatalog(BuiltinRuleSets.OpenDefault()),
        LazyThreadSafetyMode.ExecutionAndPublication);

    private readonly Dictionary<string, CompiledRuleSetMatcher> _matchers;
    private readonly ImmutableArray<RuleSetCatalogEntry> _entries;

    /// <summary>
    /// Wraps a successfully opened built-in catalog. The source supplies the compiled sets and
    /// their release identity; no SRS bytes are decoded here.
    /// </summary>
    public BuiltinPolicyRuleSetCatalog(BuiltinRuleSetCatalog source)
    {
        ArgumentNullException.ThrowIfNull(source);

        BuiltinCatalog = source;
        Dictionary<string, CompiledRuleSetMatcher> matchers = new(StringComparer.Ordinal);
        List<RuleSetCatalogEntry> entries = new(source.Count);
        foreach (BuiltinRuleSetInfo info in source.Sets)
        {
            CompiledRuleSet ruleSet = source.Get(info.Id);
            matchers.Add(info.Id, new CompiledRuleSetMatcher(info.Id, source.ReleaseId, ruleSet));
            entries.Add(new RuleSetCatalogEntry(info.Id, source.ReleaseId, RuleSetCatalogEntryStatus.Available));
        }

        _matchers = matchers;
        _entries = [.. entries.OrderBy(static entry => entry.Id, StringComparer.Ordinal)];
    }

    /// <summary>
    /// Opens the single process-wide built-in view. The first call validates and compiles the
    /// embedded release through <see cref="BuiltinRuleSets.OpenDefault"/>; later calls return
    /// the same adapter and matchers. <see cref="BuiltinRuleSetLoadException"/> propagates when
    /// the embedded release is invalid; no partial adapter is returned.
    /// </summary>
    public static BuiltinPolicyRuleSetCatalog OpenDefault() => Default.Value;

    /// <summary>The already compiled built-in source wrapped by this adapter.</summary>
    public BuiltinRuleSetCatalog BuiltinCatalog { get; }

    /// <summary>The built-in release id; every matcher version is this value.</summary>
    public string ReleaseId => BuiltinCatalog.ReleaseId;

    /// <summary>All built-in sets as available entries, sorted ordinal by id.</summary>
    public IReadOnlyList<RuleSetCatalogEntry> Entries => _entries;

    /// <summary>
    /// Resolves by exact, case-sensitive built-in id. Null or whitespace
    /// <paramref name="requiredVersion"/> means any version. Otherwise the requirement must
    /// equal <see cref="ReleaseId"/> ordinally. Every entry is already loaded; a successful lookup
    /// resolves to its cached matcher.
    /// </summary>
    public RuleSetResolution Resolve(string ruleSetId, string? requiredVersion)
    {
        ArgumentNullException.ThrowIfNull(ruleSetId);
        if (!_matchers.TryGetValue(ruleSetId, out CompiledRuleSetMatcher? matcher))
        {
            return RuleSetResolution.NotFound($"Rule set '{ruleSetId}' was not found in the catalog.");
        }

        string? requestedVersion = string.IsNullOrWhiteSpace(requiredVersion) ? null : requiredVersion;
        if (requestedVersion is not null && !string.Equals(requestedVersion, ReleaseId, StringComparison.Ordinal))
        {
            return RuleSetResolution.VersionMismatch(
                ReleaseId,
                $"Rule set '{ruleSetId}' has version '{ReleaseId}', not required version '{requestedVersion}'.");
        }

        return RuleSetResolution.Resolved(matcher);
    }
}
