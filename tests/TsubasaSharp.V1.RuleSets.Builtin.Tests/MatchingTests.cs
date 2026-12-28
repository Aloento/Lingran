using System.Net;
using TsubasaSharp.V1.RuleSets;

namespace TsubasaSharp.V1.RuleSets.Builtin.Tests;

public class MatchingTests
{
    public static TheoryData<string, string, int> DomainSamples()
    {
        TheoryData<string, string, int> data = new();
        data.Add("cn", "alibaba", -1);
        data.Add("cn", "probe.alibaba", 0);
        data.Add("ads", "probe.1rx.io.invalid", -1);
        data.Add("ads", "zzzmxvoxooaat.site", 2);
        data.Add("gfw", "probe.blogjav.net.invalid", -1);
        // privacy-scan: allow-next-line domain.fqdn reason="Canonical built-in GFW positive fixture; not a deployed or probed endpoint"
        data.Add("gfw", "wildcardprobe.tuzaijidi.com", 1);
        data.Add("google", "android", -1);
        data.Add("google", "probe.android", 0);
        data.Add("microsoft", "azure", -1);
        data.Add("microsoft", "probe.azure", 0);
        data.Add("apple", "apple", -1);
        data.Add("apple", "probe.apple", 0);
        data.Add("ai", "probe.ai-gateway.vercel.sh", -1);
        data.Add("ai", "ai-gateway.vercel.sh", 0);
        data.Add("streaming", "probe.fast.com.invalid", -1);
        data.Add("streaming", "spotify.link", 2);
        data.Add("gaming", "probe.wmsjsteam.com.invalid", -1);
        // privacy-scan: allow-next-line domain.fqdn reason="Canonical built-in gaming sample asserted to match; fixture only, not a deployed or probed endpoint"
        data.Add("gaming", "wmsjsteam.com", 0);
        data.Add("social", "probe.cdn-telegram.org.invalid", -1);
        data.Add("social", "airhorn.solutions", 2);
        data.Add("dev", "probe.atom.io.invalid", -1);
        data.Add("dev", "npm.community", 0);
        data.Add("private", "probe.example", 0);
        data.Add("iran", "ir", -1);
        data.Add("iran", "probe.ir", 0);
        data.Add("iran-blocked", "probe.animelist.ir.invalid", -1);
        data.Add("iran-blocked", "animelist.ir", 0);
        data.Add("russia", "moscow", -1);
        data.Add("russia", "probe.moscow", 0);
        data.Add("ru-blocked", "probe.zzztube.tv.invalid", -1);
        // privacy-scan: allow-next-line domain.fqdn reason="Canonical built-in ru-blocked sample asserted to match; fixture only, not a deployed or probed endpoint"
        data.Add("ru-blocked", "zzztube.tv", 0);
        return data;
    }

    [Theory]
    [MemberData(nameof(DomainSamples))]
    public void DomainSamples_ResolveToFirstMatchingRuleOrNoMatch(string id, string domain, int expectedRuleIndex)
    {
        CompiledRuleSet ruleSet = BuiltinRuleSets.Get("airlane-" + id);
        // Several canonical sets put destination-IP fallback rules beside domain rules. With only a
        // domain fact those destinations are unknown, so a non-matching domain yields Skipped rather
        // than NotMatched. The placeholder destination below is not in any canonical set's ranges,
        // making the negative result conclusive without changing the first-match domain positives.
        MatchFacts facts = new() { Domain = domain, DestinationAddress = IPAddress.Parse("1.2.3.4") };
        RuleSetMatchResult result = ruleSet.Match(facts);

        if (expectedRuleIndex >= 0)
        {
            Assert.Equal(MatchOutcome.Matched, result.Outcome);
            Assert.Equal(expectedRuleIndex, result.RuleIndex);
            Assert.Equal(MatchOutcome.Matched, ruleSet.Rules[expectedRuleIndex].Match(facts));
        }
        else
        {
            Assert.Equal(MatchOutcome.NotMatched, result.Outcome);
            Assert.Null(result.RuleIndex);
        }

        Assert.Equal(0, result.SkippedRules);
    }

    [Fact]
    public void PrivateSet_MatchesDocumentationIpRangeAndRejectsReservedIpv6()
    {
        CompiledRuleSet ruleSet = BuiltinRuleSets.Get("airlane-private");

        RuleSetMatchResult matched = ruleSet.Match(new MatchFacts { DestinationAddress = IPAddress.Parse("203.0.113.0") });
        Assert.Equal(MatchOutcome.Matched, matched.Outcome);
        Assert.Equal(1, matched.RuleIndex);
        // Rule 0 is domain-only, so its domain condition is unknown here and is skipped before rule 1 matches.
        Assert.Equal(1, matched.SkippedRules);

        RuleSetMatchResult notMatched = ruleSet.Match(new MatchFacts
        {
            // privacy-scan: allow-next-line domain.fqdn reason="Canonical built-in private-set negative domain probe; fixture only, not a live endpoint"
            Domain = "probe.asusrouter.com",
            DestinationAddress = IPAddress.Parse("feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        });
        Assert.Equal(MatchOutcome.NotMatched, notMatched.Outcome);
        Assert.Null(notMatched.RuleIndex);
        Assert.Equal(0, notMatched.SkippedRules);

        // Without the non-matching domain, rule 0 is unknown and the result cannot be a negative decision.
        RuleSetMatchResult unknownDomain = ruleSet.Match(new MatchFacts
        {
            DestinationAddress = IPAddress.Parse("feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        });
        Assert.Equal(MatchOutcome.Skipped, unknownDomain.Outcome);
        Assert.Null(unknownDomain.RuleIndex);
        Assert.Equal(1, unknownDomain.SkippedRules);
    }

    [Fact]
    public void MissingFacts_AreSkippedRatherThanTreatedAsNotMatched()
    {
        foreach (string id in ReleaseContract.SetIds)
        {
            RuleSetMatchResult result = BuiltinRuleSets.Get(id).Match(new MatchFacts());
            Assert.Equal(MatchOutcome.Skipped, result.Outcome);
            Assert.Null(result.RuleIndex);
            Assert.True(result.SkippedRules > 0, id);
            Assert.True(result.IsSkipped);
            Assert.False(result.IsMatched);
        }
    }

    [Fact]
    public void RepeatedMatches_AreDeterministicAndDoNotMutateTheCatalog()
    {
        CompiledRuleSet ruleSet = BuiltinRuleSets.Get("airlane-cn");
        MatchFacts matchedFacts = new() { Domain = "probe.alibaba" };
        MatchFacts unmatchedFacts = new() { Domain = "alibaba", DestinationAddress = IPAddress.Parse("1.2.3.4") };
        RuleSetMatchResult firstMatched = ruleSet.Match(matchedFacts);
        RuleSetMatchResult firstUnmatched = ruleSet.Match(unmatchedFacts);
        Assert.Equal(MatchOutcome.NotMatched, firstUnmatched.Outcome);

        for (int i = 0; i < 5; i++)
        {
            Assert.Equal(firstMatched, ruleSet.Match(new MatchFacts { Domain = "probe.alibaba" }));
            Assert.Equal(firstUnmatched, ruleSet.Match(new MatchFacts
            {
                Domain = "alibaba",
                DestinationAddress = IPAddress.Parse("1.2.3.4"),
            }));
            Assert.Same(ruleSet, BuiltinRuleSets.Get("airlane-cn"));
            Assert.Equal(16, BuiltinRuleSetCatalog.OpenDefault().Count);
        }
    }
}
