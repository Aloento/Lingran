namespace TsubasaSharp.RuleSets.Builtin;

/// <summary>Convenience entry point for the one fixed built-in ruleset release.</summary>
public static class BuiltinRuleSets
{
    /// <summary>The only release embedded in this assembly.</summary>
    public const string ReleaseId = "v20261227";

    /// <summary>
    /// Pinned public GitHub release metadata for <see cref="ReleaseId"/>. The embedded canonical
    /// manifest does not contain the publication timestamp (only its generation timestamp); this
    /// value is the observed release API <c>published_at</c> for the immutable v20261227 release.
    /// </summary>
    public static readonly DateTimeOffset ReleasePublishedAt = new(2026, 12, 27, 6, 56, 9, TimeSpan.Zero);

    /// <summary>
    /// Eagerly validates the complete embedded release on first use, then returns the same
    /// immutable, thread-safe catalog for the process lifetime.
    /// </summary>
    /// <exception cref="BuiltinRuleSetLoadException">Any part of the release failed validation.</exception>
    public static BuiltinRuleSetCatalog OpenDefault() => BuiltinRuleSetCatalog.OpenDefault();

    /// <summary>Looks up one compiled set in the fixed default release.</summary>
    public static CompiledRuleSet Get(string id) => OpenDefault().Get(id);
}
