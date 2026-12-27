using System.Text;
using Xunit;
using TsubasaSharp.V1.RuleSets.Documents;
using TsubasaSharp.V1.RuleSets.Tool.Sources;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests;

public sealed class SourceRuleSetParserTests
{
    private static SourceRuleSetParseResult Parse(string json, string setId = "set-a") =>
        SourceRuleSetParser.Parse(Encoding.UTF8.GetBytes(json), setId, "test rule set");

    [Fact]
    public void Parse_PreservesOrderAndRawValues_WithCanonicalGroupOrder()
    {
        const string json = """
            {
              "version": 3,
              "rules": [
                {
                  "ip_cidr": ["10.0.0.0/8"],
                  "domain_regex": "^Ads[.]Example[.]com$",
                  "domain_keyword": ["ads", "track", "ads"],
                  "domain_suffix": ["example.com", "Example.com", "example.com", " example.com "],
                  "domain": ["a.example.com", " b.example.com "]
                },
                {
                  "domain_suffix": ["example.net"]
                }
              ]
            }
            """;

        var result = Parse(json);
        var document = result.Document;

        Assert.Equal(RuleDocument.CurrentFormatVersion, document.FormatVersion);
        Assert.Equal("set-a", document.SetId);
        Assert.Equal(3, document.SourceFormatVersion);
        Assert.Equal(2, document.Rules.Count);
        Assert.Equal(
            [RuleConditionKind.Domain, RuleConditionKind.DomainSuffix, RuleConditionKind.DomainKeyword, RuleConditionKind.DomainRegex, RuleConditionKind.IpCidr],
            document.Rules[0].AnyOf.Select(condition => condition.Kind).ToArray());
        Assert.Equal(["a.example.com", " b.example.com "], document.Rules[0].AnyOf[0].Values.ToArray());
        Assert.Equal(["example.com", "Example.com", "example.com", " example.com "], document.Rules[0].AnyOf[1].Values.ToArray());
        Assert.Equal(["ads", "track", "ads"], document.Rules[0].AnyOf[2].Values.ToArray());
        Assert.Equal(["^Ads[.]Example[.]com$"], document.Rules[0].AnyOf[3].Values.ToArray());
        Assert.Equal(["10.0.0.0/8"], document.Rules[0].AnyOf[4].Values.ToArray());
        Assert.Equal(RuleConditionKind.DomainSuffix, Assert.Single(document.Rules[1].AnyOf).Kind);
        Assert.Equal(["example.net"], document.Rules[1].AnyOf[0].Values.ToArray());
        Assert.Equal(1, result.SingleValueFieldsNormalized);

        var statistics = RuleDocumentStatistics.Compute(document, result.SingleValueFieldsNormalized);
        Assert.Equal(2, statistics.Rules);
        Assert.Equal(6, statistics.Conditions);
        Assert.Equal(12, statistics.Entries);
        Assert.Equal(2, statistics.EntriesByKind[RuleConditionKind.Domain]);
        Assert.Equal(5, statistics.EntriesByKind[RuleConditionKind.DomainSuffix]);
        Assert.Equal(3, statistics.EntriesByKind[RuleConditionKind.DomainKeyword]);
        Assert.Equal(1, statistics.EntriesByKind[RuleConditionKind.DomainRegex]);
        Assert.Equal(1, statistics.EntriesByKind[RuleConditionKind.IpCidr]);
        Assert.Equal(1, statistics.SingleValueFieldsNormalized);
        Assert.Equal(10, statistics.DistinctEntries);
    }

    [Fact]
    public void Parse_NormalizesEverySingleStringFieldToAOneElementArray()
    {
        const string json = """
            {
              "version": 1,
              "rules": [
                {
                  "domain": "a.example",
                  "domain_suffix": "example.com",
                  "domain_keyword": " kw ",
                  "domain_regex": "^x$",
                  "ip_cidr": "192.0.2.0/24"
                }
              ]
            }
            """;

        var result = Parse(json);
        var conditions = Assert.Single(result.Document.Rules).AnyOf;

        Assert.Equal(5, conditions.Count);
        Assert.All(conditions, condition => Assert.Single(condition.Values));
        Assert.Equal("a.example", conditions[0].Values[0]);
        Assert.Equal("example.com", conditions[1].Values[0]);
        Assert.Equal(" kw ", conditions[2].Values[0]);
        Assert.Equal("^x$", conditions[3].Values[0]);
        Assert.Equal("192.0.2.0/24", conditions[4].Values[0]);
        Assert.Equal(5, result.SingleValueFieldsNormalized);
        var statistics = RuleDocumentStatistics.Compute(result.Document);
        Assert.Equal(5, statistics.Entries);
        Assert.Equal(5, statistics.DistinctEntries);
    }

    [Fact]
    public void Parse_KeepsDuplicatesAndDoesNotValidateDomainOrRegexMeaning()
    {
        const string json = """
            {
              "version": 1,
              "rules": [
                {"domain": ["*.example.com", ".example.com", "*.example.com"], "domain_suffix": ["example.com", "example.com"], "domain_regex": ["(", "(?i)Example"]}
              ]
            }
            """;

        var document = Parse(json).Document;
        var conditions = document.Rules[0].AnyOf;

        Assert.Equal(["*.example.com", ".example.com", "*.example.com"], conditions[0].Values.ToArray());
        Assert.Equal(["example.com", "example.com"], conditions[1].Values.ToArray());
        Assert.Equal(["(", "(?i)Example"], conditions[2].Values.ToArray());
        var statistics = RuleDocumentStatistics.Compute(document);
        Assert.Equal(7, statistics.Entries);
        Assert.Equal(5, statistics.DistinctEntries);
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("192.168.1.0/24")]
    [InlineData("2001:db8::/32")]
    [InlineData("2001:DB8::/32")]
    [InlineData("::1/128")]
    [InlineData("::ffff:192.0.2.128/128")]
    [InlineData("10.0.0.0/32")]
    public void Parse_AcceptsValidCidrVerbatim(string cidr)
    {
        var json = "{\"version\":1,\"rules\":[{\"ip_cidr\":\"" + cidr + "\"}]}";
        var result = Parse(json);
        var condition = Assert.Single(Assert.Single(result.Document.Rules).AnyOf);
        Assert.Equal(cidr, Assert.Single(condition.Values));
        Assert.Equal(1, result.SingleValueFieldsNormalized);
    }

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("10.0.0.0/")]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.0/8 ")]
    [InlineData("10.0.0.0 /8")]
    [InlineData("010.0.0.0/8")]
    [InlineData("10.0.0/8")]
    [InlineData("10.0.0.256/8")]
    [InlineData("10.0.0.0/-1")]
    [InlineData("10.0.0.0/8/9")]
    [InlineData("2001:db8::/129")]
    [InlineData(":::/64")]
    [InlineData("fe80::1%eth0/64")]
    [InlineData("1.2.3.4")]
    public void Parse_RejectsInvalidCidr(string cidr)
    {
        var json = "{\"version\":1,\"rules\":[{\"ip_cidr\":\"" + cidr + "\"}]}";
        var exception = Assert.Throws<RuleFormatException>(() => { Parse(json); });
        Assert.Contains("invalid IPv4 or IPv6 CIDR", exception.Message);
    }

    [Fact]
    public void Parse_RejectsOutOfProfileInputs()
    {
        var cases = new (string Json, string Fragment)[]
        {
            ("""{"version":2,"rules":[{"domain":"a"}]}""", "unsupported source format version 2"),
            ("""{"version":4,"rules":[{"domain":"a"}]}""", "unsupported source format version 4"),
            ("""{"version":0,"rules":[{"domain":"a"}]}""", "unsupported source format version 0"),
            ("""{"version":"1","rules":[{"domain":"a"}]}""", "must be a 32-bit integer"),
            ("""{"version":1,"rules":[{"port":"443"}]}""", "unknown rule condition 'port'"),
            ("""{"version":1,"rules":[{"domain_set":["x"]}]}""", "unknown rule condition 'domain_set'"),
            ("""{"version":1,"rules":[{"logical":"x"}]}""", "unknown rule condition 'logical'"),
            ("""{"version":1,"rules":[{"invert":true}]}""", "unknown rule condition 'invert'"),
            ("""{"version":1,"rules":[{"rule_set":"x"}]}""", "unknown rule condition 'rule_set'"),
            ("""{"version":1,"rules":[{"domain":[]}]}""", "condition array must not be empty"),
            ("""{"version":1,"rules":[{"domain":""}]}""", "must not be empty or whitespace"),
            ("""{"version":1,"rules":[{"domain":"   "}]}""", "must not be empty or whitespace"),
            ("""{"version":1,"rules":[{"domain":["ok",""]}]}""", "must not be empty or whitespace"),
            ("""{"version":1,"rules":[{"domain":[1]}]}""", "condition array element must be a JSON string"),
            ("""{"version":1,"rules":[{"domain":null}]}""", "must be a JSON string or an array"),
            ("""{"version":1,"rules":[{"domain":{}}]}""", "must be a JSON string or an array"),
            ("""{"version":1,"rules":[{}]}""", "rule must contain at least one supported condition"),
            ("""{"version":1,"rules":[]}""", "must not be empty"),
            ("""{"version":1,"rules":{}}""", "must be a JSON array"),
            ("""{"version":1,"rules":[1]}""", "must be a JSON object"),
            ("""{"version":1}""", "missing required property 'rules'"),
            ("""{"rules":[{"domain":"a"}]}""", "missing required property 'version'"),
            ("""{"version":1,"rules":[{"domain":"a"}],"extra":true}""", "unknown property 'extra'"),
            ("""{"version":1,"version":1,"rules":[{"domain":"a"}]}""", "duplicate property 'version'"),
            ("""{"version":1,"rules":[{"domain":"a","domain":"b"}]}""", "duplicate property 'domain'"),
            ("{\"version\":1,\"rules\":[{\"domain\":\"a\\u0000b\"}]}", "must not contain NUL"),
            ("""{"version":1,"rules":[{"domain":"a"},]}""", "invalid JSON"),
            ("""[]""", "must be a JSON object"),
        };

        foreach (var (json, fragment) in cases)
        {
            var exception = Assert.Throws<RuleFormatException>(() => { Parse(json); });
            Assert.Contains(fragment, exception.Message);
        }
    }
}
