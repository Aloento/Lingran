using TsubasaSharp.V1.RuleSets;
using RuleSetsCompiled = TsubasaSharp.V1.RuleSets.CompiledRuleSet;

namespace TsubasaSharp.V1.Policy.RuleSets.Tests;

public sealed class CompiledRuleSetMatcherTests
{
    private static CompiledRuleSetMatcher CreateMatcher() =>
        new(TestRuleSets.Id, TestRuleSets.Version, SrsV5.Load(TestRuleSets.Payload(RuleSetFixture.Valid)));

    [Fact]
    public void Matched_rule_set_produces_Policy_matched_with_rule_index_and_skip_count()
    {
        RuleSetMatchResult result = CreateMatcher().Match(TestRuleSets.Facts("blocked.example"));

        Assert.Equal(RuleSetMatchStatus.Matched, result.Status);
        Assert.Contains("matched rule 0", result.Reason ?? string.Empty);
        Assert.Contains("0 skipped", result.Reason ?? string.Empty);
    }

    [Fact]
    public void Known_negative_fact_produces_Policy_not_matched()
    {
        RuleSetMatchResult result = CreateMatcher().Match(TestRuleSets.Facts("allowed.example"));

        Assert.Equal(RuleSetMatchStatus.NotMatched, result.Status);
        Assert.Contains("no rule matched", result.Reason ?? string.Empty);
    }

    [Fact]
    public void Missing_domain_produces_Policy_unknown_not_a_negative_match()
    {
        RuleSetMatchResult result = CreateMatcher().Match(TestRuleSets.Facts(null));

        Assert.Equal(RuleSetMatchStatus.Unknown, result.Status);
        Assert.Contains("skipped", result.Reason ?? string.Empty);
        Assert.NotEqual(RuleSetMatchStatus.NotMatched, result.Status);
    }

    [Fact]
    public void Matched_rule_index_and_skipped_rule_count_are_preserved()
    {
        byte[] payload = RuleSetTestCodec.Frame(
            RuleSetTestCodec.Default(RuleSetTestCodec.DomainExact("blocked.example")),
            RuleSetTestCodec.Default(RuleSetTestCodec.DomainExact("allowed.example")));
        RuleSetsCompiled compiled = SrsV5.Load(payload);
        CompiledRuleSetMatcher matcher = new(TestRuleSets.Id, TestRuleSets.Version, compiled);

        RuleSetMatchResult result = matcher.Match(TestRuleSets.Facts("allowed.example"));

        Assert.Equal(RuleSetMatchStatus.Matched, result.Status);
        Assert.Contains("matched rule 1", result.Reason ?? string.Empty);
        Assert.Contains("0 skipped", result.Reason ?? string.Empty);
    }

    [Fact]
    public void Null_facts_fail_closed_without_throwing()
    {
        RuleSetMatchResult result = CreateMatcher().Match(null!);

        Assert.Equal(RuleSetMatchStatus.Failed, result.Status);
        Assert.Contains("null-facts", result.Reason ?? string.Empty);
    }

    [Fact]
    public void Matcher_exposes_the_catalog_identity_verbatim()
    {
        CompiledRuleSetMatcher matcher = CreateMatcher();

        Assert.Equal(TestRuleSets.Id, matcher.Id);
        Assert.Equal(TestRuleSets.Version, matcher.Version);
    }

    [Fact]
    public void Constructor_rejects_missing_or_blank_identity_and_missing_rule_set()
    {
        RuleSetsCompiled compiled = SrsV5.Load(TestRuleSets.Payload(RuleSetFixture.Valid));

        Assert.Throws<ArgumentException>(() => new CompiledRuleSetMatcher(" ", TestRuleSets.Version, compiled));
        Assert.Throws<ArgumentException>(() => new CompiledRuleSetMatcher(TestRuleSets.Id, " ", compiled));
        Assert.Throws<ArgumentNullException>(() => new CompiledRuleSetMatcher(TestRuleSets.Id, TestRuleSets.Version, null!));
    }
}
