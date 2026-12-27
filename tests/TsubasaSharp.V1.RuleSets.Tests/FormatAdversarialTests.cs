using System.IO.Compression;
using System.Text;
using Xunit;
using static TsubasaSharp.V1.RuleSets.Tests.SrsTestCodec;

namespace TsubasaSharp.V1.RuleSets.Tests;

public sealed class FormatAdversarialTests
{
    private static RuleSetFormatException Reject(byte[] encoded, RuleSetErrorCode expected, RuleSetLimits? limits = null)
    {
        RuleSetFormatException error = Assert.Throws<RuleSetFormatException>(() => SrsV5.Load(encoded, limits));
        Assert.Equal(expected, error.Code);
        return error;
    }

    private static byte[] RuleBytes(byte[] rule) => FrameRaw(Cat(Varint(1), rule));

    private static byte[] AssembleMatcher(ulong[] leaves, ulong[] labelBitmap, byte[] labels)
        => Cat([0], Varint((ulong)leaves.Length), Cat(leaves.Select(U64Be).ToArray()),
            Varint((ulong)labelBitmap.Length), Cat(labelBitmap.Select(U64Be).ToArray()), Varint((ulong)labels.Length), labels);

    [Fact]
    public void HeaderMagicVersionTruncation()
    {
        Reject([], RuleSetErrorCode.Truncated);
        Reject(Encoding.ASCII.GetBytes("SR"), RuleSetErrorCode.Truncated);
        Reject(Encoding.ASCII.GetBytes("SRS"), RuleSetErrorCode.Truncated);
        Reject(Encoding.ASCII.GetBytes("XYZ\u0005abc"), RuleSetErrorCode.InvalidMagic);
        byte[] valid = Frame(Default(QueryType(1, 65)));
        foreach (int version in new[] { 0, 1, 2, 3, 4, 6, 255 })
            Reject([(byte)'S', (byte)'R', (byte)'S', (byte)version, .. valid[4..]], RuleSetErrorCode.UnsupportedVersion);
        Reject(valid[..^1], RuleSetErrorCode.InvalidCompression);
        Reject(valid[..6], RuleSetErrorCode.InvalidCompression);
    }

    [Fact]
    public void CorruptCompressionAndTrailingBytes()
    {
        byte[] valid = Frame(Default(QueryType(1, 65)));
        Reject(Cat(valid, [0]), RuleSetErrorCode.TrailingBytes);
        Reject(Cat(valid, valid), RuleSetErrorCode.TrailingBytes);
        Reject(Cat(valid, [0x78, 0x9c, 0x03, 0x00, 0, 0, 0, 0, 1]), RuleSetErrorCode.TrailingBytes);
        Reject(Cat(valid[..4], [0x78, 0x9c, 0xde, 0xad, 0xbe, 0xef]), RuleSetErrorCode.InvalidCompression);
        byte[] damaged = (byte[])valid.Clone();
        damaged[^2] ^= 0x7F;
        Reject(damaged, RuleSetErrorCode.InvalidCompression);
    }

    [Fact]
    public void RawContainerAndTrailingBytes()
    {
        Reject(FrameRaw([]), RuleSetErrorCode.Truncated);
        Assert.Empty(SrsV5.Load(FrameRaw([0])).Rules);
        Reject(FrameRaw([1]), RuleSetErrorCode.Truncated);
        Reject(FrameRaw(Cat(Varint(0), [0])), RuleSetErrorCode.TrailingBytes);
        Reject(FrameRaw(Cat(Raw(Default()), [1])), RuleSetErrorCode.TrailingBytes);
        Reject(RuleBytes([0, 0xFF]), RuleSetErrorCode.Truncated);
        Reject(RuleBytes([0]), RuleSetErrorCode.Truncated);
        Reject(RuleBytes([1, 0, 0]), RuleSetErrorCode.Truncated);
        Assert.Equal(MatchOutcome.NotMatched, SrsV5.Load(RuleBytes([1, 0, 0, 1])).Match(new MatchFacts()).Outcome);
    }

    [Fact]
    public void VarintsMustBeCanonicalAndComplete()
    {
        Reject(FrameRaw([0x80]), RuleSetErrorCode.Truncated);
        Reject(FrameRaw([0x80, 0x00]), RuleSetErrorCode.MalformedVarint);
        Reject(FrameRaw(Enumerable.Repeat((byte)0x80, 10).Append((byte)1).ToArray()), RuleSetErrorCode.MalformedVarint);
        Reject(FrameRaw(Enumerable.Repeat((byte)0xFF, 10).Append((byte)1).ToArray()), RuleSetErrorCode.MalformedVarint);
        RuleSetFormatException error = Reject(RuleBytes([0, 0, 0x80, 0]), RuleSetErrorCode.MalformedVarint);
        Assert.Equal(0, error.RuleIndex);
        Assert.Equal("query_type", error.Field);
        Assert.NotNull(error.ByteOffset);
        RuleSetFormatException truncated = Reject(RuleBytes([0, 0, 0x80]), RuleSetErrorCode.Truncated);
        Assert.Equal(0, truncated.RuleIndex);
        Assert.Equal("query_type", truncated.Field);
    }

    [Fact]
    public void InvalidUtf8IsRejectedWithLocation()
    {
        RuleSetFormatException error = Reject(RuleBytes([0, 11, 1, 2, 0xC3, 0x28, 0xFF, 0xFF]), RuleSetErrorCode.InvalidUtf8);
        Assert.Equal(0, error.RuleIndex);
        Assert.Equal("process_name", error.Field);
        Assert.NotNull(error.ByteOffset);
        Reject(RuleBytes([0, 3, 1, 1, 0xC0, 0xAF, 0xFF, 0]), RuleSetErrorCode.InvalidUtf8);
        Reject(RuleBytes([0, 4, 1, 4, 0xED, 0xA0, 0x80, 0x20, 0xFF, 0]), RuleSetErrorCode.InvalidUtf8);
    }

    [Fact]
    public void UnknownDiscriminantsAndBadBooleans()
    {
        Reject(FrameRaw(Cat(Varint(1), [2])), RuleSetErrorCode.UnknownRuleType);
        Reject(FrameRaw(Cat(Varint(1), [0xFF])), RuleSetErrorCode.UnknownRuleType);
        Reject(Frame(Default(new byte[] { 24 })), RuleSetErrorCode.UnknownRuleItem);
        Reject(Frame(Default(new byte[] { 0x80 })), RuleSetErrorCode.UnknownRuleItem);
        Reject(RuleBytes([0, 0, 0, 0xFF, 2]), RuleSetErrorCode.InvalidBoolean);
        Reject(RuleBytes([1, 0, 0, 2]), RuleSetErrorCode.InvalidBoolean);
        Reject(RuleBytes([1, 2, 0, 0]), RuleSetErrorCode.UnknownEnum);
        Reject(Frame(Default(NetworkType(4))), RuleSetErrorCode.UnknownEnum);
        Reject(Frame(Default(Network("icmp"))), RuleSetErrorCode.InvalidNetwork);
        Reject(Frame(Default(Network("TCP"))), RuleSetErrorCode.InvalidNetwork);
        Reject(Frame(Default(Network("udp\0"))), RuleSetErrorCode.InvalidNetwork);
    }

    [Fact]
    public void DuplicateFieldsAndNonEmptyEmptyCollectionsAreRejected()
    {
        RuleSetFormatException error = Reject(Frame(Default(QueryType(1), QueryType(2))), RuleSetErrorCode.InvalidStructure);
        Assert.Equal("query_type", error.Field);
        Assert.Equal(0, error.RuleIndex);
        Reject(Frame(Default(NetworkIsExpensive, NetworkIsExpensive)), RuleSetErrorCode.InvalidStructure);
        Reject(Frame(Default(NetworkIsExpensive, NetworkIsConstrained, NetworkIsExpensive)), RuleSetErrorCode.InvalidStructure);
        byte[] entry = Cat([0], Varint(1), Varint(4), [10, 0, 0, 0], [8]);
        Reject(RuleBytes(Cat([0, 21], Varint(2), entry, entry, [0xFF, 0])), RuleSetErrorCode.InvalidStructure);
        Reject(RuleBytes(Cat([0, 21, 1, 0, 0, 0xFF, 0])), RuleSetErrorCode.InvalidStructure);
        byte[] mapWithManyEntries = Cat([0, 21], Varint(2), entry, Cat([1], Varint(0)), [0xFF, 0]);
        Reject(RuleBytes(mapWithManyEntries), RuleSetErrorCode.InvalidStructure);
    }

    [Fact]
    public void IpSetWireErrors()
    {
        Reject(RuleBytes(Cat([0, 5, 2], U64Be(0), [0xFF, 0])), RuleSetErrorCode.InvalidIpSet);
        Reject(RuleBytes(Cat([0, 5, 1], U64Be(ulong.MaxValue), [0xFF, 0])), RuleSetErrorCode.LimitExceeded);
        Reject(RuleBytes(Cat([0, 5, 1], U64Be(1), Varint(5), new byte[5], Varint(4), new byte[4], [0xFF, 0])), RuleSetErrorCode.InvalidIpSet);
        Reject(RuleBytes(Cat([0, 5, 1], U64Be(1), Varint(16), new byte[16], Varint(4), new byte[4], [0xFF, 0])), RuleSetErrorCode.InvalidIpSet);
        Reject(RuleBytes(Cat([0, 5, 1], U64Be(1), Varint(4), [10, 0, 0, 5], Varint(4), [10, 0, 0, 1], [0xFF, 0])), RuleSetErrorCode.InvalidIpSet);
        Reject(RuleBytes(Cat([0, 5, 1], U64Be(1), Varint(4), [10, 0, 0])), RuleSetErrorCode.Truncated);
        Reject(RuleBytes(Cat([0, 5, 1], U64Be(2), Varint(4), [10, 0, 0, 0], Varint(4), [10, 0, 0, 1])), RuleSetErrorCode.Truncated);
        RuleSetFormatException error = Reject(RuleBytes(Cat([0, 6, 1], U64Be(1), Varint(4), [10, 0, 0, 5], Varint(4), [10, 0, 0, 1], [0xFF, 0])), RuleSetErrorCode.InvalidIpSet);
        Assert.Equal("ip_cidr", error.Field);
        Assert.Equal(0, error.RuleIndex);
    }

    [Fact]
    public void PrefixWireErrors()
    {
        Reject(Frame(Default(DefaultInterfaceAddresses("10.0.0.0/33"))), RuleSetErrorCode.InvalidCidr);
        Reject(Frame(Default(DefaultInterfaceAddresses("::/129"))), RuleSetErrorCode.InvalidCidr);
        Reject(RuleBytes(Cat([0, 22], Varint(1), Varint(5), new byte[5], [8], [0xFF, 0])), RuleSetErrorCode.InvalidIpSet);
        Reject(RuleBytes(Cat([0, 22], Varint(1), Varint(4), [10, 0, 0, 0])), RuleSetErrorCode.Truncated);
        byte[] badInterface = Cat([0, 21], Varint(1), [0], Varint(1), Varint(4), [10, 0, 0, 0], [33], [0xFF, 0]);
        RuleSetFormatException error = Reject(RuleBytes(badInterface), RuleSetErrorCode.InvalidCidr);
        Assert.Equal("network_interface_address", error.Field);
        RuleSetFormatException unknownType = Reject(Frame(Default(InterfaceAddresses(((NetworkType)4, ["10.0.0.0/8"])))), RuleSetErrorCode.UnknownEnum);
        Assert.Equal("network_interface_address", unknownType.Field);
    }

    [Theory]
    [InlineData("80")]
    [InlineData("")]
    [InlineData(":")]
    [InlineData("1:2:3")]
    [InlineData("2000:1000")]
    [InlineData("65536:65536")]
    [InlineData("-1:2")]
    [InlineData("a:b")]
    [InlineData("1:65536")]
    [InlineData(" 1:2")]
    [InlineData("000080")]
    [InlineData("1:\u00002")]
    public void InvalidPortRangesRejectWholeSet(string range)
    {
        byte[] valid = Default(QueryType(1));
        RuleSetFormatException error = Reject(Frame(Default(PortRange(range)), valid, Default(ProcessName("x"))), RuleSetErrorCode.InvalidPortRange);
        Assert.Equal("port_range", error.Field);
        Assert.Equal(0, error.RuleIndex);
        Reject(Frame(Default(SourcePortRange(range))), RuleSetErrorCode.InvalidPortRange);
    }

    [Fact]
    public void InvalidPatternsAndRegexesRejectWithField()
    {
        Reject(Frame(Default(DomainKeys(Encoding.ASCII.GetBytes("a..b")))), RuleSetErrorCode.InvalidDomainPattern);
        Reject(Frame(Default(DomainKeys(Encoding.ASCII.GetBytes("\n")))), RuleSetErrorCode.InvalidDomainPattern);
        Reject(Frame(Default(DomainKeys(Encoding.ASCII.GetBytes(".\r")))), RuleSetErrorCode.InvalidDomainPattern);
        Reject(Frame(Default(DomainKeys(Encoding.ASCII.GetBytes("a b.com")))), RuleSetErrorCode.InvalidDomainPattern);
        Reject(Frame(Default(DomainKeys(Encoding.UTF8.GetBytes("\u00E9.com")))), RuleSetErrorCode.InvalidDomainPattern);
        Reject(Frame(Default(DomainRegex("(?=a)a"))), RuleSetErrorCode.UnsupportedRegex);
        Reject(Frame(Default(ProcessPathRegex("(a)\\1"))), RuleSetErrorCode.UnsupportedRegex);
        // Nested quantifiers and named captures are supported by the non-backtracking engine.
        Assert.Single(SrsV5.Load(Frame(Default(PackageNameRegex("(a+)+$")))).Rules);
        Assert.Single(SrsV5.Load(Frame(Default(DomainRegex("(?<name>a)")))).Rules);
        RuleSetFormatException error = Reject(Frame(Default(DomainRegex("[a-"))), RuleSetErrorCode.InvalidRegex);
        Assert.Equal("domain_regex", error.Field);
        RuleSetFormatException unsupported = Reject(Frame(Default(ProcessPathRegex("(?<=a)b"))), RuleSetErrorCode.UnsupportedRegex);
        Assert.Equal("process_path_regex", unsupported.Field);
        RuleSetFormatException pkg = Reject(Frame(Default(PackageNameRegex("[a-"))), RuleSetErrorCode.InvalidRegex);
        Assert.Equal("package_name_regex", pkg.Field);
    }

    [Fact]
    public void DomainMatcherStructuralCorruptionIsRejected()
    {
        Reject(Frame(Default(Cat([2, 1]))), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RuleBytes(Cat([0, 2, 0, 1], [0xFF, 0])), RuleSetErrorCode.Truncated);
        Reject(Frame(Default(Cat([2, 0, 0, 0, 5]))), RuleSetErrorCode.Truncated);
        RuleSetFormatException nodesOnly = Reject(Frame(Default(DomainExact("a.b", "c.d", "e.f"))), RuleSetErrorCode.LimitExceeded, new RuleSetLimits { MaxMatcherNodes = 4 });
        Assert.Equal("domain", nodesOnly.Field);
        Reject(Frame(Default(DomainExact("a.test", "b.test"))), RuleSetErrorCode.LimitExceeded, new RuleSetLimits { MaxMatcherKeys = 1 });
        Reject(Frame(Default(DomainKeys(Encoding.ASCII.GetBytes(new string('a', 4097))))), RuleSetErrorCode.InvalidDomainPattern);
        Reject(RuleBytes(Cat([0, 2], AssembleMatcher([0], [0], []), [0xFF, 0])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RuleBytes(Cat([0, 2], AssembleMatcher([0], [2], []), [0xFF, 0])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RuleBytes(Cat([0, 2], AssembleMatcher([0], [1], [97]), [0xFF, 0])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RuleBytes(Cat([0, 2], AssembleMatcher([2], [1], []), [0xFF, 0])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RuleBytes(Cat([0, 2], AssembleMatcher([2], [1], [97]), [0xFF, 0])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RuleBytes(Cat([0, 2], AssembleMatcher([0], [3], [97]), [0xFF, 0])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RuleBytes(Cat([0, 2], AssembleMatcher([1], [1], []), [0xFF, 0])), RuleSetErrorCode.InvalidDomainPattern);
        Reject(RuleBytes(Cat([0, 2], AssembleMatcher([0], [0], [97]), [0xFF, 0])), RuleSetErrorCode.InvalidDomainMatcher);
        Reject(RuleBytes(Cat([0, 16], AssembleMatcher([2], [1], []), [0xFF, 0])), RuleSetErrorCode.UnsupportedFeature);
        Reject(RuleBytes(Cat([0, 16], AssembleMatcher([2], [1], []), [0xFF, 0])), RuleSetErrorCode.InvalidDomainMatcher,
            RuleSetLimits.Default with { AllowProvisionalAdGuard = true });
    }

    [Fact]
    public void FirstBadRuleInLargeSetRejectsAll()
    {
        byte[] good = Default(QueryType(1));
        byte[] bad = Default(PackageNameRegex("[a-"));
        byte[][] rules = Enumerable.Repeat(good, 500).Append(bad).Concat(Enumerable.Repeat(good, 500)).ToArray();
        RuleSetFormatException error = Reject(Frame(rules), RuleSetErrorCode.InvalidRegex);
        Assert.Equal(500, error.RuleIndex);
        Assert.Equal("package_name_regex", error.Field);
        RuleSetFormatException unknown = Reject(Frame(good, good, Default(new byte[] { 99 })), RuleSetErrorCode.UnknownRuleItem);
        Assert.Equal(2, unknown.RuleIndex);
    }
}
