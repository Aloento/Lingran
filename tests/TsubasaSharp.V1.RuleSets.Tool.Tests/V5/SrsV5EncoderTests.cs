using TsubasaSharp.V1.RuleSets.Documents;
using TsubasaSharp.V1.RuleSets.Tool.V5;
using Xunit;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests.V5;

public sealed class SrsV5EncoderTests
{
    private const string SyntheticVectorFileHex =
        "5352530578da63626062606400014601308371b5d6aa5502b9f9c97aa93905b98915a95c7ae5e5e5ff191898199913538a591899e31255d8205a18189858b88024" +
        "88f82fa0c0c8bb8301094005fe230003001fd21976";

    [Fact]
    public void Encode_AllFiveConditions_MatchesIndependentSyntheticGoldenVector()
    {
        var document = Doc("vector-synthetic", 3,
            Rule(C(RuleConditionKind.Domain, "www.example.com"), C(RuleConditionKind.DomainSuffix, "example.com")),
            Rule(C(RuleConditionKind.DomainKeyword, "ads"), C(RuleConditionKind.DomainRegex, "^a$"),
                 C(RuleConditionKind.IpCidr, "10.0.0.5/24", "2001:db8::1/48")));

        var encoded = SrsV5Encoder.Encode(document);

        Assert.Equal(Convert.FromHexString(SyntheticVectorFileHex), encoded);
        Assert.Equal("71198f80308d566faa79efbdf998e74ace2735a24e488a156ada83a752b140ef", TestBundleFixture.Sha256Hex(encoded));
        var decoded = SrsV5TestDecoder.Decode(encoded);
        Assert.Equal(2, decoded.RuleCount);
        Assert.All(decoded.Rules, rule => Assert.False(rule.Invert));
        Assert.Equal(["www.example.com"], Group(decoded.Rules[0], RuleConditionKind.Domain).Values);
        Assert.Equal(["example.com"], Group(decoded.Rules[0], RuleConditionKind.DomainSuffix).Values);
        Assert.Equal(["ads"], Group(decoded.Rules[1], RuleConditionKind.DomainKeyword).Values);
        Assert.Equal(["^a$"], Group(decoded.Rules[1], RuleConditionKind.DomainRegex).Values);
        var ips = Group(decoded.Rules[1], RuleConditionKind.IpCidr).Ranges!;
        Assert.Equal(2, ips.Count);
        Assert.Equal((4, "0a000000", "0a0000ff"), (ips[0].Family, Convert.ToHexStringLower(ips[0].From), Convert.ToHexStringLower(ips[0].To)));
        Assert.Equal((16, "20010db8000000000000000000000000", "20010db80000ffffffffffffffffffff"),
                     (ips[1].Family, Convert.ToHexStringLower(ips[1].From), Convert.ToHexStringLower(ips[1].To)));
    }

    [Fact]
    public void Encode_OmitsOnlyExactRootsEqualToDotlessSuffixes_AndPreservesLiteralWildcards()
    {
        var document = Doc("canonical-apex", 1, Rule(
            C(RuleConditionKind.Domain, "example.com", "www.example.com", "alias.example.com", "strict.example", "www.strict.example", "*.wild.test"),
            C(RuleConditionKind.DomainSuffix, "example.com", ".strict.example", "wild*.test", "dup.test", "dup.test")));

        var decoded = SrsV5TestDecoder.Decode(SrsV5Encoder.Encode(document));
        var rule = Assert.Single(decoded.Rules);

        // Only exact == a dotless suffix is omitted. Covered subdomains and a dot-led
        // suffix's apex are not generalized away. Wildcard-looking source text stays literal.
        Assert.Equal(
            new[] { "www.example.com", "alias.example.com", "strict.example", "*.wild.test", "www.strict.example" }.Order(StringComparer.Ordinal),
            Group(rule, RuleConditionKind.Domain).Values.Order(StringComparer.Ordinal));
        Assert.Equal(
            new[] { "example.com", ".strict.example", "wild*.test", "dup.test" }.Order(StringComparer.Ordinal),
            Group(rule, RuleConditionKind.DomainSuffix).Values.Order(StringComparer.Ordinal));
        Assert.DoesNotContain("example.com", Group(rule, RuleConditionKind.Domain).Values);
    }

    [Fact]
    public void Encode_MasksAndMergesRanges_EmitsV4ThenV6_AndMapsOnlyEligibleMappedPrefixes()
    {
        var mixed = Doc("ip-mixed", 1, Rule(C(RuleConditionKind.IpCidr,
            "2001:db8:0:1::/64", "2001:db8::1/48", "10.0.0.5/24", "10.0.0.10/32", "10.0.0.0/24",
            "10.0.1.0/24", "192.0.2.0/24", "::ffff:192.0.2.77/120", "2001:db8::2/48")));

        var ranges = Group(SrsV5TestDecoder.Decode(SrsV5Encoder.Encode(mixed)).Rules[0], RuleConditionKind.IpCidr).Ranges!;
        Assert.Equal(
            new[] {
                "4:0a000000:0a0001ff",
                "4:c0000200:c00002ff",
                "16:20010db8000000000000000000000000:20010db80000ffffffffffffffffffff",
            },
            Ranges(ranges));

        var families = Doc("ip-families", 1, Rule(C(RuleConditionKind.IpCidr,
            "::ffff:198.51.100.77/120", "64:ff9b::192.0.2.1/120", "::ffff:198.51.100.0/95")));
        var familyRanges = Group(SrsV5TestDecoder.Decode(SrsV5Encoder.Encode(families)).Rules[0], RuleConditionKind.IpCidr).Ranges!;
        Assert.Equal(
            new[] {
                "4:c6336400:c63364ff",
                "16:00000000000000000000fffe00000000:00000000000000000000ffffffffffff",
                "16:0064ff9b0000000000000000c0000200:0064ff9b0000000000000000c00002ff",
            },
            Ranges(familyRanges));
    }

    [Fact]
    public void Encode_PreservesKeywordAndRegexTextInSourceOrderWithoutCompilingOrDeduplicating()
    {
        var document = Doc("verbatim-strings", 3, Rule(
            C(RuleConditionKind.DomainKeyword, "z-ads", "a-ads", "z-ads"),
            C(RuleConditionKind.DomainRegex, "(?=lookahead)^a+$", "\\s*(?<name>[A-Z]+)\\s*", "(?=lookahead)^a+$")));

        var rule = Assert.Single(SrsV5TestDecoder.Decode(SrsV5Encoder.Encode(document)).Rules);
        Assert.Equal(["z-ads", "a-ads", "z-ads"], Group(rule, RuleConditionKind.DomainKeyword).Values);
        Assert.Equal(["(?=lookahead)^a+$", "\\s*(?<name>[A-Z]+)\\s*", "(?=lookahead)^a+$"], Group(rule, RuleConditionKind.DomainRegex).Values);
    }

    [Fact]
    public void Encode_RejectsUnknownKindsEmptyPartsAndImplicitRewritesBeforeReturningBytes()
    {
        var invalid = new (string Name, RuleDocument Document)[]
        {
            ("document version", Doc("bad", 1, Rule(C(RuleConditionKind.Domain, "a.test"))) with { FormatVersion = 2 }),
            ("set id", Doc("../bad", 1, Rule(C(RuleConditionKind.Domain, "a.test")))),
            ("no rules", Doc("bad", 1)),
            ("empty rule", Doc("bad", 1, new RuleDocumentRule { AnyOf = [] })),
            ("unknown kind", Doc("bad", 1, Rule(C((RuleConditionKind)99, "a.test")))),
            ("empty values", Doc("bad", 1, Rule(C(RuleConditionKind.Domain)))),
            ("null value", Doc("bad", 1, new RuleDocumentRule { AnyOf = [new RuleCondition { Kind = RuleConditionKind.Domain, Values = [null!] }] })),
            ("empty value", Doc("bad", 1, Rule(C(RuleConditionKind.Domain, "a.test", "")))),
            ("NUL", Doc("bad", 1, Rule(C(RuleConditionKind.DomainRegex, "a\0b")))),
            ("duplicate kind", Doc("bad", 1, Rule(C(RuleConditionKind.Domain, "a.test"), C(RuleConditionKind.Domain, "b.test")))),
            ("unsorted kinds", Doc("bad", 1, Rule(C(RuleConditionKind.DomainRegex, "a"), C(RuleConditionKind.DomainKeyword, "a")))),
            ("uppercase domain", Doc("bad", 1, Rule(C(RuleConditionKind.Domain, "Upper.test")))),
            ("non-ASCII domain", Doc("bad", 1, Rule(C(RuleConditionKind.Domain, "例.test")))),
            ("uppercase suffix", Doc("bad", 1, Rule(C(RuleConditionKind.DomainSuffix, "Upper.test")))),
            ("bare dot", Doc("bad", 1, Rule(C(RuleConditionKind.DomainSuffix, ".")))),
            ("uppercase keyword", Doc("bad", 1, Rule(C(RuleConditionKind.DomainKeyword, "UPPER")))),
            ("non-ASCII keyword", Doc("bad", 1, Rule(C(RuleConditionKind.DomainKeyword, "广告")))),
            ("CIDR without prefix", Doc("bad", 1, Rule(C(RuleConditionKind.IpCidr, "10.0.0.1")))),
            ("CIDR prefix overflow", Doc("bad", 1, Rule(C(RuleConditionKind.IpCidr, "10.0.0.1/33")))),
            ("CIDR bad address", Doc("bad", 1, Rule(C(RuleConditionKind.IpCidr, "example.com/24")))),
        };

        foreach (var item in invalid)
        {
            var exception = Record.Exception(() => SrsV5Encoder.Encode(item.Document));
            Assert.True(exception is RuleFormatException, item.Name + " produced " + (exception?.GetType().Name ?? "success"));
        }
    }

    private static RuleDocument Doc(string id, int sourceVersion, params RuleDocumentRule[] rules) => new()
    {
        FormatVersion = RuleDocument.CurrentFormatVersion,
        SetId = id,
        SourceFormatVersion = sourceVersion,
        Rules = rules,
    };

    private static RuleDocumentRule Rule(params RuleCondition[] conditions) => new() { AnyOf = conditions };

    private static RuleCondition C(RuleConditionKind kind, params string[] values) => new() { Kind = kind, Values = values };

    private static DecodedConditionV5 Group(DecodedRuleV5 rule, RuleConditionKind kind) => Assert.Single(rule.Groups, group => group.Kind == kind);

    private static string[] Ranges(IReadOnlyList<DecodedIpRange> ranges) => ranges
        .Select(range => range.Family + ":" + Convert.ToHexStringLower(range.From) + ":" + Convert.ToHexStringLower(range.To))
        .ToArray();
}
