namespace TsubasaSharp.V1.RuleSets.Builtin;

/// <summary>Convenience entry point for the one fixed built-in ruleset release.</summary>
public static class BuiltinRuleSets
{
    /// <summary>The only release embedded in this assembly.</summary>
    public const string ReleaseId = "v20261227";

    /// <summary>
    /// Eagerly validates the complete embedded release on first use, then returns the same
    /// immutable, thread-safe catalog for the process lifetime.
    /// </summary>
    /// <exception cref="BuiltinRuleSetLoadException">Any part of the release failed validation.</exception>
    public static BuiltinRuleSetCatalog OpenDefault() => BuiltinRuleSetCatalog.OpenDefault();

    /// <summary>Looks up one compiled set in the fixed default release.</summary>
    public static CompiledRuleSet Get(string id) => OpenDefault().Get(id);
}
