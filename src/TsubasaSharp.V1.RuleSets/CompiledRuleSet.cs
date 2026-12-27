namespace TsubasaSharp.V1.RuleSets;

/// <summary>One immutable compiled rule. Match is side-effect free and thread-safe.</summary>
public sealed class CompiledRule
{
    private readonly RuleNode _node;

    internal CompiledRule(int index, RuleNode node)
    {
        Index = index;
        _node = node;
        IsInverted = node.Invert;
        Kind = node is LogicalRuleNode logical
            ? (logical.IsAnd ? RuleKind.LogicalAnd : RuleKind.LogicalOr)
            : RuleKind.Default;
    }

    public int Index { get; }
    public RuleKind Kind { get; }
    public bool IsInverted { get; }
    public int ChildCount => _node.ChildCount;
    public int ConditionGroupCount => _node.ConditionGroupCount;

    /// <summary>Matched, NotMatched, or Skipped when a required caller fact was absent/unusable.</summary>
    public MatchOutcome Match(in MatchFacts facts) => _node.Evaluate(facts);
}

/// <summary>Immutable, deterministic compiled SRS v5 rule set.</summary>
public sealed class CompiledRuleSet
{
    internal CompiledRuleSet(IReadOnlyList<CompiledRule> rules, RuleSetStatistics statistics)
    {
        Rules = rules;
        Statistics = statistics;
    }

    public const byte FormatVersion = 5;
    public IReadOnlyList<CompiledRule> Rules { get; }
    public RuleSetStatistics Statistics { get; }

    /// <summary>
    /// Sequential first-match-wins. Returns Matched with the first matching rule index; if nothing
    /// matched and at least one rule was Skipped, returns Skipped (never Direct / never Matched).
    /// </summary>
    public RuleSetMatchResult Match(in MatchFacts facts)
    {
        int skipped = 0;
        for (int i = 0; i < Rules.Count; i++)
        {
            MatchOutcome outcome = Rules[i].Match(facts);
            if (outcome == MatchOutcome.Matched)
            {
                return new RuleSetMatchResult(MatchOutcome.Matched, i, skipped);
            }

            if (outcome == MatchOutcome.Skipped)
            {
                skipped++;
            }
        }

        return new RuleSetMatchResult(skipped > 0 ? MatchOutcome.Skipped : MatchOutcome.NotMatched, null, skipped);
    }
}

/// <summary>Entry point for the client-only SRS v5 binary format. Other formats/versions are rejected.</summary>
public static class SrsV5
{
    public const byte CurrentVersion = 5;

    /// <summary>Decode, validate and compile atomically. Never returns a partial rule set.</summary>
    public static CompiledRuleSet Load(ReadOnlyMemory<byte> encoded, RuleSetLimits? limits = null)
    {
        return SrsV5Decoder.Decode(encoded, limits ?? RuleSetLimits.Default);
    }
}
