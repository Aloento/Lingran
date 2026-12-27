namespace TsubasaSharp.V1.RuleSets.Documents;

/// <summary>
/// The five condition kinds admitted by the pinned source profile.
/// The numeric values also define the canonical order in a document.
/// </summary>
public enum RuleConditionKind
{
    /// <summary>Exact domain value.</summary>
    Domain = 0,

    /// <summary>Domain suffix value.</summary>
    DomainSuffix = 1,

    /// <summary>Domain keyword value.</summary>
    DomainKeyword = 2,

    /// <summary>Regular expression text; this stage stores it verbatim.</summary>
    DomainRegex = 3,

    /// <summary>IPv4 or IPv6 CIDR value.</summary>
    IpCidr = 4,
}

/// <summary>One condition group: a kind and its raw values in source order.</summary>
public sealed record RuleCondition
{
    /// <summary>Gets the condition kind.</summary>
    public required RuleConditionKind Kind { get; init; }

    /// <summary>Gets the non-empty values. Values are not trimmed, case-folded, or deduplicated.</summary>
    public required IReadOnlyList<string> Values { get; init; }
}

/// <summary>
/// One source rule expressed as a disjunction of condition groups.
/// The rule matches when any value in any group matches.
/// </summary>
public sealed record RuleDocumentRule
{
    /// <summary>Gets the non-empty condition groups in canonical kind order.</summary>
    public required IReadOnlyList<RuleCondition> AnyOf { get; init; }
}

/// <summary>
/// Self-owned intermediate source representation consumed by the data pipeline.
/// It is not a client rule-set format and this stage does not produce SRS binaries.
/// </summary>
public sealed record RuleDocument
{
    /// <summary>The format discriminator written to JSON.</summary>
    public const string FormatName = "tsubasa.rules-document";

    /// <summary>The version of this in-memory and JSON document format.</summary>
    public const int CurrentFormatVersion = 1;

    /// <summary>Gets the RuleDocument format version.</summary>
    public required int FormatVersion { get; init; }

    /// <summary>Gets the stable set identifier inherited from the source manifest.</summary>
    public required string SetId { get; init; }

    /// <summary>Gets the source JSON format version (1 or 3 for the pinned source profile).</summary>
    public required int SourceFormatVersion { get; init; }

    /// <summary>Gets the source rules in source order. Rule order is not changed.</summary>
    public required IReadOnlyList<RuleDocumentRule> Rules { get; init; }
}
