using RuleSetsCompiledRuleSet = TsubasaSharp.V1.RuleSets.CompiledRuleSet;
using RuleSetsMatchFacts = TsubasaSharp.V1.RuleSets.MatchFacts;
using RuleSetsMatchOutcome = TsubasaSharp.V1.RuleSets.MatchOutcome;
using RuleSetsMatchResult = TsubasaSharp.V1.RuleSets.RuleSetMatchResult;

namespace TsubasaSharp.V1.Policy.RuleSets;

/// <summary>
/// Policy-facing matcher over one already compiled and validated SRS v5 rule set.
/// Evaluation is side-effect free and exceptions are converted to <see cref="RuleSetMatchStatus.Failed"/>
/// so the policy engine never treats an evaluation error as a negative match.
/// </summary>
public sealed class CompiledRuleSetMatcher : IRuleSetMatcher
{
    private readonly RuleSetsCompiledRuleSet _ruleSet;

    public CompiledRuleSetMatcher(string id, string version, RuleSetsCompiledRuleSet ruleSet)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        ArgumentException.ThrowIfNullOrWhiteSpace(version);
        ArgumentNullException.ThrowIfNull(ruleSet);

        Id = id;
        Version = version;
        _ruleSet = ruleSet;
    }

    public string Id { get; }
    public string Version { get; }

    public RuleSetMatchResult Match(FlowFacts facts)
    {
        if (facts is null)
        {
            return RuleSetMatchResult.Failed("null-facts: flow facts are required");
        }

        RuleSetsMatchResult result;
        try
        {
            RuleSetsMatchFacts mapped = RuleSetMatchFactsMapper.ToMatchFacts(facts);
            result = _ruleSet.Match(mapped);
        }
        catch (Exception ex)
        {
            return RuleSetMatchResult.Failed("rule-set evaluation failed: " + ex.GetType().Name + ": " + ex.Message);
        }

        return result.Outcome switch
        {
            RuleSetsMatchOutcome.Matched => RuleSetMatchResult.Matched(
                $"matched rule {result.RuleIndex} after {result.SkippedRules} skipped rule(s)"),
            RuleSetsMatchOutcome.NotMatched => RuleSetMatchResult.NotMatched(
                $"no rule matched after {result.SkippedRules} skipped rule(s)"),
            RuleSetsMatchOutcome.Skipped => RuleSetMatchResult.Unknown(
                $"{result.SkippedRules} rule(s) skipped because required facts were unknown"),
            _ => RuleSetMatchResult.Failed($"invalid compiled rule-set outcome '{result.Outcome}'"),
        };
    }
}
