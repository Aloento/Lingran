using System.Diagnostics;
using System.Text;
using static TsubasaSharp.V1.RuleSets.Tests.SrsTestCodec;

namespace TsubasaSharp.V1.RuleSets.Tests;

public sealed class HardeningTests
{
    private static RuleSetFormatException Reject(byte[] encoded, RuleSetErrorCode expected, RuleSetLimits? limits = null)
    {
        RuleSetFormatException error = Assert.Throws<RuleSetFormatException>(() => SrsV5.Load(encoded, limits));
        Assert.Equal(expected, error.Code);
        return error;
    }

    private static byte[] RuleBytes(byte[] rule) => FrameRaw(Cat(Varint(1), rule));

    private static byte[] RawMatcherRule(byte[] matcher)
        => RuleBytes(Cat([0, 2], matcher, [0xFF, 0]));

    private static byte[] AssembleMatcher(ulong[] leaves, ulong[] labelBitmap, byte[] labels)
        => Cat([0], Varint((ulong)leaves.Length), Cat(leaves.Select(U64Be).ToArray()),
            Varint((ulong)labelBitmap.Length), Cat(labelBitmap.Select(U64Be).ToArray()),
            Varint((ulong)labels.Length), labels);

    [Fact]
    public void CanonicalMatcher_RejectsRedundantWordsPaddingAndBadSiblingOrder()
    {
        // One-char key 'a': root(0)->'a' leaf. Unary degrees [0,1,1] => bits 0b110; leaves bit1 => 0b10.
        byte[] canonical = AssembleMatcher([2], [6], [97]);
        CompiledRuleSet loaded = SrsV5.Load(RawMatcherRule(canonical));
        Assert.Equal(MatchOutcome.Matched, loaded.Match(new MatchFacts { Domain = "a" }).Outcome);
        Assert.Equal(MatchOutcome.NotMatched, loaded.Match(new MatchFacts { Domain = "b" }).Outcome);

        // A zero extra word is still a second encoding of the same trie and must be rejected.
        Reject(RawMatcherRule(AssembleMatcher([2, 0], [6], [97])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RawMatcherRule(AssembleMatcher([2], [6, 0], [97])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RawMatcherRule(AssembleMatcher([2 | (1UL << 63)], [6], [97])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RawMatcherRule(AssembleMatcher([2], [6 | (1UL << 63)], [97])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RawMatcherRule(AssembleMatcher([2], [6], [97, 0])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RawMatcherRule(AssembleMatcher([2], [6], [])), RuleSetErrorCode.InvalidDomainMatcher);

        // Root children 'a' and 'b', both leaves: leaves 0b110=6, unary degrees [0,0,1,1,1] => 28.
        byte[] ordered = AssembleMatcher([6], [28], [97, 98]);
        CompiledRuleSet pair = SrsV5.Load(RawMatcherRule(ordered));
        Assert.Equal(MatchOutcome.Matched, pair.Match(new MatchFacts { Domain = "a" }).Outcome);
        Assert.Equal(MatchOutcome.Matched, pair.Match(new MatchFacts { Domain = "b" }).Outcome);
        Assert.Equal(MatchOutcome.NotMatched, pair.Match(new MatchFacts { Domain = "c" }).Outcome);
        Reject(RawMatcherRule(AssembleMatcher([6], [28], [98, 97])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RawMatcherRule(AssembleMatcher([6], [28], [97, 97])), RuleSetErrorCode.InvalidDomainMatcher);
    }

    [Fact]
    public void StandardDomainMatcher_TreatsStarAsLiteralNotWildcard()
    {
        CompiledRuleSet exact = SrsV5.Load(Frame(Default(DomainExact("*.example.com"))));
        Assert.Equal(MatchOutcome.Matched, exact.Match(new MatchFacts { Domain = "*.example.com" }).Outcome);
        Assert.Equal(MatchOutcome.NotMatched, exact.Match(new MatchFacts { Domain = "a.example.com" }).Outcome);

        CompiledRuleSet suffix = SrsV5.Load(Frame(Default(DomainSuffix("*.example.com"))));
        Assert.Equal(MatchOutcome.Matched, suffix.Match(new MatchFacts { Domain = "sub.*.example.com" }).Outcome);
        Assert.Equal(MatchOutcome.NotMatched, suffix.Match(new MatchFacts { Domain = "sub.a.example.com" }).Outcome);
    }

    [Fact]
    public void AdGuard_IsRejectedBeforePayloadUnlessExplicitlyProvisional()
    {
        // Fail before trusting even a truncated tag16 payload when the feature is disabled.
        RuleSetFormatException denied = Reject(RuleBytes(Cat([0, 16])), RuleSetErrorCode.UnsupportedFeature);
        Assert.Equal("adguard", denied.Field);
        Assert.Equal(0, denied.RuleIndex);
        Assert.Contains("PROVISIONAL", denied.Message, StringComparison.Ordinal);

        RuleSetLimits provisional = RuleSetLimits.Default with { AllowProvisionalAdGuard = true };
        Reject(RuleBytes(Cat([0, 16, 1, 0xFF, 0])), RuleSetErrorCode.InvalidDomainMatcher, provisional);
        Reject(Frame(Default(AdGuard(Encoding.ASCII.GetBytes("a b.com")))), RuleSetErrorCode.InvalidDomainPattern, provisional);
        Reject(Frame(Default(AdGuard(Encoding.ASCII.GetBytes("\n")))), RuleSetErrorCode.InvalidDomainPattern, provisional);

        // Consecutive stars collapse; 100 stars + '.example.com' costs 13 UTF-16 units, not 112.
        byte[] starKey = AdGuardStored(new string('*', 100) + ".example.com", false, 0x0A);
        RuleSetLimits thirteen = provisional with { MaxAdGuardWildcardCharacters = 13 };
        Assert.Single(SrsV5.Load(Frame(Default(AdGuard(starKey))), thirteen).Rules);
        Reject(Frame(Default(AdGuard(starKey))), RuleSetErrorCode.LimitExceeded, thirteen with { MaxAdGuardWildcardCharacters = 12 });

        byte[] second = AdGuardStored("*.other.test", false, 0);
        Reject(Frame(Default(AdGuard(starKey, second))), RuleSetErrorCode.LimitExceeded,
            provisional with { MaxAdGuardWildcardPatterns = 1 });
        // Non-wildcard patterns do not consume the wildcard budget.
        Assert.Single(SrsV5.Load(Frame(Default(AdGuard(AdGuardStored("plain.test", false, 0)))),
            provisional with { MaxAdGuardWildcardPatterns = 1 }).Rules);
    }

    [Fact]
    public void AccountedMemoryBudget_RejectsBeforeChargedAllocationAndCanBeConfigured()
    {
        byte[] empty = FrameRaw([0]);
        Assert.Empty(SrsV5.Load(empty, RuleSetLimits.Default with { MaxAccountedMemoryBytes = 1024 }).Rules);
        RuleSetFormatException low = Reject(empty, RuleSetErrorCode.LimitExceeded,
            RuleSetLimits.Default with { MaxAccountedMemoryBytes = 1023 });
        Assert.Contains("MaxAccountedMemoryBytes", low.Message, StringComparison.Ordinal);

        byte[] oneRule = Frame(Default(QueryType(1)));
        Assert.Single(SrsV5.Load(oneRule, RuleSetLimits.Default with { MaxAccountedMemoryBytes = 4096 }).Rules);
        Reject(oneRule, RuleSetErrorCode.LimitExceeded, RuleSetLimits.Default with { MaxAccountedMemoryBytes = 1024 });

        // Regex estimation and domain matcher word/key byte charges both participate in the same budget.
        Reject(Frame(Default(DomainRegex(@"^(a+)+"))), RuleSetErrorCode.LimitExceeded,
            RuleSetLimits.Default with { MaxAccountedMemoryBytes = 2048 });
        byte[] valid = FrameRaw([0]);
        foreach (RuleSetLimits bad in new[]
        {
            RuleSetLimits.Default with { MaxAccountedMemoryBytes = 0 },
            RuleSetLimits.Default with { MaxAccountedMemoryBytes = RuleSetLimits.HardMaxAccountedMemoryBytes + 1 },
            RuleSetLimits.Default with { MaxAdGuardWildcardPatterns = 0 },
            RuleSetLimits.Default with { MaxAdGuardWildcardPatterns = RuleSetLimits.HardMaxAdGuardWildcardPatterns + 1 },
            RuleSetLimits.Default with { MaxAdGuardWildcardCharacters = 0 },
            RuleSetLimits.Default with { MaxAdGuardWildcardCharacters = RuleSetLimits.HardMaxAdGuardWildcardCharacters + 1 },
            RuleSetLimits.Default with { MaxElapsed = TimeSpan.Zero },
            RuleSetLimits.Default with { MaxElapsed = RuleSetLimits.HardMaxElapsed.Add(TimeSpan.FromTicks(1)) },
            RuleSetLimits.Default with { RegexMatchTimeout = TimeSpan.Zero },
            RuleSetLimits.Default with { RegexMatchTimeout = RuleSetLimits.HardMaxRegexMatchTimeout.Add(TimeSpan.FromTicks(1)) },
        })
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => SrsV5.Load(valid, bad));
        }
    }

    [Fact]
    public void LoadedSet_IsIndependentOfInputBufferAndRepeatable()
    {
        byte[] encoded = Frame(Default(DomainSuffix("example.com")), Default(Port(443)));
        byte[] surrounded = [9, 8, 7, .. encoded, 6, 5];
        CompiledRuleSet first = SrsV5.Load(surrounded.AsMemory(3, encoded.Length));
        CompiledRuleSet second = SrsV5.Load(encoded);
        Assert.Equal(first.Statistics, second.Statistics);
        Assert.Equal(first.Rules.Count, second.Rules.Count);
        MatchFacts facts = new() { Domain = "www.example.com" };
        RuleSetMatchResult expected = first.Match(facts);
        Assert.Equal(new RuleSetMatchResult(MatchOutcome.Matched, 0, 0), expected);
        Array.Fill(encoded, (byte)0);
        Array.Fill(surrounded, (byte)0);
        Assert.Equal(expected, first.Match(facts));
        Assert.Equal(expected, second.Match(facts));
    }

    [Fact]
    public void RegexTimeout_IsConfigurableAndReturnsUnknownInsteadOfThrowingOrFailing()
    {
        byte[] frame = Frame(Default(ProcessPathRegex(@"^(a+)+$")));
        CompiledRuleSet quick = SrsV5.Load(frame, RuleSetLimits.Default with { RegexMatchTimeout = TimeSpan.FromTicks(1) });
        string huge = new string('a', 2_000_000) + "b";
        MatchOutcome outcome = quick.Match(new MatchFacts { ProcessPath = huge }).Outcome;
        Assert.Equal(MatchOutcome.Skipped, outcome);
        Assert.Equal(MatchOutcome.NotMatched, quick.Rules[0].Match(new MatchFacts { ProcessPath = "bbb" }));

        // Inverted unknown stays unknown; a different false group still dominates the default AND.
        CompiledRuleSet inverted = SrsV5.Load(Frame(DefaultInverted(ProcessPathRegex(@"^(a+)+$"))),
            RuleSetLimits.Default with { RegexMatchTimeout = TimeSpan.FromTicks(1) });
        Assert.Equal(MatchOutcome.Skipped, inverted.Rules[0].Match(new MatchFacts { ProcessPath = huge }));
        CompiledRuleSet withFalsePort = SrsV5.Load(Frame(Default(ProcessPathRegex(@"^(a+)+$"), Port(443))),
            RuleSetLimits.Default with { RegexMatchTimeout = TimeSpan.FromTicks(1) });
        Assert.Equal(MatchOutcome.NotMatched, withFalsePort.Rules[0].Match(new MatchFacts { ProcessPath = huge, DestinationPort = 80 }));
    }

    [Fact]
    public async Task ConcurrentMatches_AreDeterministicAndThreadSafe()
    {
        RuleSetLimits provisional = RuleSetLimits.Default with { AllowProvisionalAdGuard = true };
        CompiledRuleSet set = SrsV5.Load(Frame(
            Default(DomainSuffix("first.example")),
            LogicalOr(Default(DomainExact("blocked.test")), Default(ProcessPathRegex(@"^(a+)+$"))),
            LogicalAnd(Default(Port(443)), Default(SourceIpCidr("10.0.0.0/8"))),
            Default(AdGuard(AdGuardStored("*.adguard.test", false, 0x0A)))), provisional);

        MatchFacts[] scenarios =
        [
            new MatchFacts { Domain = "www.first.example" },
            new MatchFacts { Domain = "blocked.test" },
            new MatchFacts { Domain = "unrelated.test", DestinationPort = 443, SourceAddress = System.Net.IPAddress.Parse("10.20.30.40") },
            new MatchFacts { Domain = "x.adguard.test" },
            new MatchFacts { Domain = "unrelated.test", ProcessPath = "bbb" },
            new MatchFacts(),
        ];
        RuleSetMatchResult[] expected =
        [
            new(MatchOutcome.Matched, 0, 0),
            new(MatchOutcome.Matched, 1, 0),
            new(MatchOutcome.Matched, 2, 1),
            new(MatchOutcome.Matched, 3, 2),
            new(MatchOutcome.Skipped, null, 1),
            new(MatchOutcome.Skipped, null, 4),
        ];
        for (int i = 0; i < scenarios.Length; i++) Assert.Equal(expected[i], set.Match(scenarios[i]));

        int mismatches = 0;
        await Task.WhenAll(Enumerable.Range(0, 6).Select(worker => Task.Run(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                int n = (i + worker * 7) % scenarios.Length;
                if (set.Match(scenarios[n]) != expected[n]) Interlocked.Increment(ref mismatches);
            }
        })));
        Assert.Equal(0, mismatches);
        for (int i = 0; i < scenarios.Length; i++) Assert.Equal(expected[i], set.Match(scenarios[i]));
    }

    [Fact]
    public void HotDomainAndRegexPaths_HaveBoundedTimeAndManagedAllocations()
    {
        CompiledRuleSet set = SrsV5.Load(Frame(
            Default(DomainSuffix("example.com"), ProcessPathRegex(@"^(a+)+$"))));
        MatchFacts facts = new() { Domain = "www.example.com", ProcessPath = new string('a', 256) + "b" };
        for (int i = 0; i < 32; i++) Assert.Equal(MatchOutcome.NotMatched, set.Match(facts).Outcome);

        const int Iterations = 2000;
        long before = GC.GetAllocatedBytesForCurrentThread();
        long started = Stopwatch.GetTimestamp();
        for (int i = 0; i < Iterations; i++) Assert.Equal(MatchOutcome.NotMatched, set.Match(facts).Outcome);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(started);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(elapsed < TimeSpan.FromSeconds(5), "hot match took " + elapsed);
        Assert.True(allocated < 16 * 1024 * 1024, "hot match allocated " + allocated + " bytes");
    }

    [Fact]
    public void ProvisionalWildcardDp_IsLinearBoundedAndAllocationLight()
    {
        byte[] key = AdGuardStored(new string('*', 256) + ".example.com", false, 0x0A);
        RuleSetLimits limits = RuleSetLimits.Default with { AllowProvisionalAdGuard = true, MaxAdGuardWildcardCharacters = 13 };
        CompiledRuleSet set = SrsV5.Load(Frame(Default(AdGuard(key))), limits);
        MatchFacts facts = new() { Domain = new string('a', 60) + ".example.com" };
        for (int i = 0; i < 32; i++) Assert.Equal(MatchOutcome.Matched, set.Match(facts).Outcome);

        const int Iterations = 5000;
        long before = GC.GetAllocatedBytesForCurrentThread();
        long started = Stopwatch.GetTimestamp();
        for (int i = 0; i < Iterations; i++) Assert.Equal(MatchOutcome.Matched, set.Match(facts).Outcome);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(started);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(elapsed < TimeSpan.FromSeconds(5), "wildcard matching took " + elapsed);
        Assert.True(allocated < 8 * 1024 * 1024, "wildcard matching allocated " + allocated + " bytes");
    }
}
