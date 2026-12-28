namespace TsubasaSharp.V1.RuleSets.Builtin;

/// <summary>Immutable manifest facts for one embedded built-in rule set.</summary>
/// <param name="Id">Stable release-scoped id (for example <c>airlane-gfw</c>).</param>
/// <param name="Sha256">Lower-case SHA-256 of the exact embedded SRS v5 output bytes.</param>
/// <param name="ByteCount">Exact byte length of the embedded SRS v5 output.</param>
/// <param name="RuleCount">Manifest top-level rule count, verified against compilation.</param>
/// <param name="ConditionCount">Manifest source-condition count (not a compiled-group count).</param>
/// <param name="EntryCount">Manifest expanded source-entry count (not a wire-statistics count).</param>
/// <param name="EncodingProfile">Canonical producer profile recorded in the manifest.</param>
public sealed record BuiltinRuleSetInfo(
    string Id,
    string Sha256,
    int ByteCount,
    int RuleCount,
    int ConditionCount,
    int EntryCount,
    string EncodingProfile);
