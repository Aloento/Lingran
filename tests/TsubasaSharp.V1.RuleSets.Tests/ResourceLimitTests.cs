using System.IO.Compression;
using Xunit;
using static TsubasaSharp.V1.RuleSets.Tests.SrsTestCodec;

namespace TsubasaSharp.V1.RuleSets.Tests;

public sealed class ResourceLimitTests
{
    private static void Reject(byte[] encoded, RuleSetLimits limits, RuleSetErrorCode expected = RuleSetErrorCode.LimitExceeded)
    {
        RuleSetFormatException error = Assert.Throws<RuleSetFormatException>(() => SrsV5.Load(encoded, limits));
        Assert.Equal(expected, error.Code);
    }

    public static IEnumerable<object[]> InvalidIntLimits()
    {
        yield return [new RuleSetLimits { MaxCompressedBytes = 0 }];
        yield return [new RuleSetLimits { MaxCompressedBytes = RuleSetLimits.HardMaxCompressedBytes + 1 }];
        yield return [new RuleSetLimits { MaxDecompressedBytes = 0 }];
        yield return [new RuleSetLimits { MaxDecompressedBytes = RuleSetLimits.HardMaxDecompressedBytes + 1 }];
        yield return [new RuleSetLimits { MaxRules = 0 }];
        yield return [new RuleSetLimits { MaxRules = RuleSetLimits.HardMaxRules + 1 }];
        yield return [new RuleSetLimits { MaxLogicalDepth = 0 }];
        yield return [new RuleSetLimits { MaxLogicalDepth = RuleSetLimits.HardMaxLogicalDepth + 1 }];
        yield return [new RuleSetLimits { MaxStringLength = 0 }];
        yield return [new RuleSetLimits { MaxStringLength = RuleSetLimits.HardMaxStringLength + 1 }];
        yield return [new RuleSetLimits { MaxStrings = 0 }];
        yield return [new RuleSetLimits { MaxStrings = RuleSetLimits.HardMaxStrings + 1 }];
        yield return [new RuleSetLimits { MaxSetEntries = 0 }];
        yield return [new RuleSetLimits { MaxSetEntries = RuleSetLimits.HardMaxSetEntries + 1 }];
        yield return [new RuleSetLimits { MaxMatcherKeys = 0 }];
        yield return [new RuleSetLimits { MaxMatcherKeys = RuleSetLimits.HardMaxMatcherKeys + 1 }];
        yield return [new RuleSetLimits { MaxMatcherNodes = 0 }];
        yield return [new RuleSetLimits { MaxMatcherNodes = RuleSetLimits.HardMaxMatcherNodes + 1 }];
        yield return [new RuleSetLimits { MaxRegexes = 0 }];
        yield return [new RuleSetLimits { MaxRegexes = RuleSetLimits.HardMaxRegexes + 1 }];
        yield return [new RuleSetLimits { MaxRegexLength = 0 }];
        yield return [new RuleSetLimits { MaxRegexLength = RuleSetLimits.HardMaxRegexLength + 1 }];
        yield return [new RuleSetLimits { MaxDecompressionRatio = 0 }];
        yield return [new RuleSetLimits { MaxDecompressionRatio = RuleSetLimits.HardMaxDecompressionRatio + 1 }];
        yield return [new RuleSetLimits { MaxElapsed = TimeSpan.Zero }];
        yield return [new RuleSetLimits { MaxElapsed = TimeSpan.FromMilliseconds(-1) }];
        yield return [new RuleSetLimits { MaxElapsed = RuleSetLimits.HardMaxElapsed + TimeSpan.FromTicks(1) }];
    }

    [Theory]
    [MemberData(nameof(InvalidIntLimits))]
    public void LimitsRejectInvalidValuesInsteadOfClamping(RuleSetLimits limits)
    {
        ArgumentOutOfRangeException error = Assert.Throws<ArgumentOutOfRangeException>(() => SrsV5.Load(ReadOnlyMemory<byte>.Empty, limits));
        Assert.NotNull(error.ParamName);
    }

    [Fact]
    public void DefaultsAreWithinHardCapsAndPublicDepthBoundary()
    {
        RuleSetLimits d = RuleSetLimits.Default;
        Assert.Equal(100, d.MaxLogicalDepth);
        Assert.Equal(100, RuleSetLimits.HardMaxLogicalDepth);
        Assert.InRange(d.MaxCompressedBytes, 1, RuleSetLimits.HardMaxCompressedBytes);
        Assert.InRange(d.MaxDecompressedBytes, 1, RuleSetLimits.HardMaxDecompressedBytes);
        Assert.InRange(d.MaxRules, 1, RuleSetLimits.HardMaxRules);
        Assert.InRange(d.MaxStringLength, 1, RuleSetLimits.HardMaxStringLength);
        Assert.InRange(d.MaxStrings, 1, RuleSetLimits.HardMaxStrings);
        Assert.InRange(d.MaxSetEntries, 1, RuleSetLimits.HardMaxSetEntries);
        Assert.InRange(d.MaxMatcherKeys, 1, RuleSetLimits.HardMaxMatcherKeys);
        Assert.InRange(d.MaxMatcherNodes, 1, RuleSetLimits.HardMaxMatcherNodes);
        Assert.InRange(d.MaxRegexes, 1, RuleSetLimits.HardMaxRegexes);
        Assert.InRange(d.MaxRegexLength, 1, RuleSetLimits.HardMaxRegexLength);
        Assert.InRange(d.MaxDecompressionRatio, 1, RuleSetLimits.HardMaxDecompressionRatio);
        Assert.InRange(d.MaxElapsed, TimeSpan.FromTicks(1), RuleSetLimits.HardMaxElapsed);
        Assert.Same(d, RuleSetLimits.Default);
    }

    [Fact]
    public void LogicalDepthBoundaryIsExactlyOneHundred()
    {
        byte[] leaf = Default(QueryType(1));
        byte[] depth100 = leaf;
        for (int i = 0; i < 100; i++) depth100 = LogicalAnd(depth100);
        CompiledRuleSet set = SrsV5.Load(Frame(depth100));
        Assert.Equal(100, set.Statistics.MaxObservedDepth);
        Assert.Equal(MatchOutcome.Matched, set.Match(new MatchFacts { QueryType = 1 }).Outcome);
        byte[] depth101 = LogicalAnd(depth100);
        RuleSetFormatException error = Assert.Throws<RuleSetFormatException>(() => SrsV5.Load(Frame(depth101)));
        Assert.Equal(RuleSetErrorCode.LimitExceeded, error.Code);
        Reject(Frame(depth100), new RuleSetLimits { MaxLogicalDepth = 99 });
        CompiledRuleSet shallow = SrsV5.Load(Frame(LogicalAnd(LogicalOr(leaf))), new RuleSetLimits { MaxLogicalDepth = 3 });
        Assert.Equal(2, shallow.Statistics.MaxObservedDepth);
        Reject(Frame(LogicalAnd(LogicalAnd(LogicalAnd(LogicalAnd(leaf))))), new RuleSetLimits { MaxLogicalDepth = 3 });
    }

    [Fact]
    public void RuleCountBudgetIncludesLogicalNodesAndSubtrees()
    {
        Assert.Equal(2, SrsV5.Load(Frame(Default(), Default()), new RuleSetLimits { MaxRules = 2 }).Rules.Count);
        Reject(Frame(Default(), Default(), Default()), new RuleSetLimits { MaxRules = 2 });
        CompiledRuleSet oneLogical = SrsV5.Load(Frame(LogicalAnd(Default())), new RuleSetLimits { MaxRules = 2 });
        Assert.Single(oneLogical.Rules);
        Assert.Equal(2, oneLogical.Statistics.RuleCount);
        Reject(Frame(LogicalAnd(Default(), Default())), new RuleSetLimits { MaxRules = 2 });
        Reject(Frame(LogicalAnd(LogicalAnd(Default(), Default()), Default())), new RuleSetLimits { MaxRules = 4 });
    }

    [Fact]
    public void StringLengthAndStringCountBudgetsAreHard()
    {
        Assert.NotNull(SrsV5.Load(Frame(Default(ProcessName("abcde"))), new RuleSetLimits { MaxStringLength = 5 }));
        Reject(Frame(Default(ProcessName("abcdef"))), new RuleSetLimits { MaxStringLength = 5 });
        Reject(Frame(Default(ProcessPath("abcdef"))), new RuleSetLimits { MaxStringLength = 5 });
        Reject(Frame(Default(PackageName("abcdef"))), new RuleSetLimits { MaxStringLength = 5 });
        Reject(Frame(Default(WifiSsid("abcdef"))), new RuleSetLimits { MaxStringLength = 5 });
        Reject(Frame(Default(DomainKeyword("abcdef"))), new RuleSetLimits { MaxStringLength = 5 });
        Assert.NotNull(SrsV5.Load(Frame(Default(ProcessName("a", "b"))), new RuleSetLimits { MaxStrings = 2 }));
        Reject(Frame(Default(ProcessName("a", "b", "c"))), new RuleSetLimits { MaxStrings = 2 });
        Reject(Frame(Default(ProcessName("a"), ProcessPath("b"), PackageName("c"))), new RuleSetLimits { MaxStrings = 2 });
    }

    [Fact]
    public void SetEntryBudgetCoversPortsTypesRangesIpsAndInterfaces()
    {
        RuleSetLimits two = new() { MaxSetEntries = 2 };
        RuleSetLimits one = new() { MaxSetEntries = 1 };
        Assert.NotNull(SrsV5.Load(Frame(Default(QueryType(1, 2))), two));
        Reject(Frame(Default(QueryType(1, 2, 3))), two);
        Assert.NotNull(SrsV5.Load(Frame(Default(Port(1, 2))), two));
        Reject(Frame(Default(Port(1, 2, 3))), two);
        Assert.NotNull(SrsV5.Load(Frame(Default(SourcePort(1, 2))), two));
        Reject(Frame(Default(SourcePort(1, 2, 3))), two);
        Reject(Frame(Default(PortRange("1:2", "3:4", "5:6"))), two);
        Reject(Frame(Default(SourcePortRange("1:2", "3:4", "5:6"))), two);
        Assert.NotNull(SrsV5.Load(Frame(Default(IpCidr("10.0.0.0/8", "198.51.100.0/24"))), two));
        Reject(Frame(Default(IpCidr("10.0.0.0/8", "198.51.100.0/24", "192.0.2.0/24"))), two);
        Reject(Frame(Default(SourceIpCidr("10.0.0.0/8", "198.51.100.0/24", "192.0.2.0/24"))), two);
        Reject(Frame(Default(NetworkType(0, 1, 2))), two);
        Assert.NotNull(SrsV5.Load(Frame(Default(DefaultInterfaceAddresses("10.0.0.0/8"))), one));
        Reject(Frame(Default(DefaultInterfaceAddresses("10.0.0.0/8", "198.51.100.0/24"))), one);
        Reject(Frame(Default(InterfaceAddresses((NetworkType.Wifi, ["10.0.0.0/8"]), (NetworkType.Cellular, ["198.51.100.0/24"])))), one);
    }

    [Fact]
    public void RegexCountAndPatternLengthBudgetsAreHard()
    {
        RuleSetLimits one = new() { MaxRegexes = 1 };
        Assert.NotNull(SrsV5.Load(Frame(Default(DomainRegex("a"))), one));
        Reject(Frame(Default(DomainRegex("a", "b"))), one);
        Reject(Frame(Default(DomainRegex("a"), ProcessPathRegex("b"))), one);
        Reject(Frame(Default(DomainRegex("a"), PackageNameRegex("b"))), one);
        RuleSetLimits five = new() { MaxRegexLength = 5 };
        Assert.NotNull(SrsV5.Load(Frame(Default(ProcessPathRegex("a.c"))), five));
        Reject(Frame(Default(ProcessPathRegex("abcdef"))), five);
        Reject(Frame(Default(DomainRegex("abcdef"))), five);
        Reject(Frame(Default(PackageNameRegex("abcdef"))), five);
    }

    [Fact]
    public void CompressedAndDecompressedByteBoundariesAreExact()
    {
        byte[] raw = Raw(Default(QueryType(1, 65)));
        byte[] frame = FrameRaw(raw);
        Assert.NotNull(SrsV5.Load(frame, new RuleSetLimits { MaxCompressedBytes = frame.Length, MaxDecompressedBytes = raw.Length }));
        Reject(frame, new RuleSetLimits { MaxCompressedBytes = frame.Length - 1 });
        Reject(frame, new RuleSetLimits { MaxDecompressedBytes = raw.Length - 1 });
    }

    [Fact]
    public void ZlibBombIsStoppedByOutputBudgetNotMemoryGrowth()
    {
        byte[] raw = new byte[4_000_000];
        raw[0] = 0;
        byte[] bomb = FrameRaw(raw, version: 5, CompressionLevel.SmallestSize);
        Assert.True(bomb.Length < 10_000, "Fixture must really be highly compressed.");
        RuleSetLimits limits = new() { MaxDecompressedBytes = 64 * 1024, MaxDecompressionRatio = RuleSetLimits.HardMaxDecompressionRatio };
        RuleSetFormatException error = Assert.Throws<RuleSetFormatException>(() => SrsV5.Load(bomb, limits));
        Assert.Equal(RuleSetErrorCode.LimitExceeded, error.Code);
    }

    [Fact]
    public void DecompressionRatioIsCheckedAboveSixtyFourKiBAndConfigurable()
    {
        byte[] raw = Raw(Enumerable.Repeat(Default(QueryType(1)), 10_000).ToArray());
        byte[] frame = FrameRaw(raw, level: CompressionLevel.SmallestSize);
        Assert.True(raw.Length > 64 * 1024);
        Assert.True(raw.Length / frame.Length > 256, $"Fixture ratio raw={raw.Length} compressed={frame.Length}");
        RuleSetFormatException error = Assert.Throws<RuleSetFormatException>(() => SrsV5.Load(frame));
        Assert.Equal(RuleSetErrorCode.LimitExceeded, error.Code);
        CompiledRuleSet allowed = SrsV5.Load(frame, new RuleSetLimits { MaxDecompressionRatio = RuleSetLimits.HardMaxDecompressionRatio });
        Assert.Equal(10_000, allowed.Rules.Count);
    }

    [Fact]
    public void ElapsedBudgetIsEnforced()
    {
        byte[] frame = Frame(Enumerable.Repeat(Default(QueryType(1)), 500).ToArray());
        RuleSetLimits limits = new() { MaxElapsed = TimeSpan.FromTicks(1) };
        RuleSetFormatException error = Assert.Throws<RuleSetFormatException>(() => SrsV5.Load(frame, limits));
        Assert.Equal(RuleSetErrorCode.LimitExceeded, error.Code);
    }
}
