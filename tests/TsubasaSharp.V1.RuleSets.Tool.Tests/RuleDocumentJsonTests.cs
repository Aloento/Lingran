using System.Text;
using Xunit;
using TsubasaSharp.V1.RuleSets.Documents;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests;

public sealed class RuleDocumentJsonTests
{
    private const string Valid = """{"format":"tsubasa.rules-document","formatVersion":1,"setId":"set-a","sourceFormatVersion":3,"rules":[{"anyOf":[{"kind":"domain","values":["example.com"]},{"kind":"ipCidr","values":["10.0.0.0/8"]}]}]}""";

    private static RuleDocument SampleDocument() => new()
    {
        FormatVersion = RuleDocument.CurrentFormatVersion,
        SetId = "set-a",
        SourceFormatVersion = 3,
        Rules =
        [
            new RuleDocumentRule
            {
                AnyOf =
                [
                    new RuleCondition { Kind = RuleConditionKind.Domain, Values = ["Example.COM", " example.com "] },
                    new RuleCondition { Kind = RuleConditionKind.IpCidr, Values = ["10.0.0.0/8"] },
                ],
            },
        ],
    };

    private static RuleDocument Read(string json) => RuleDocumentJson.Read(Encoding.UTF8.GetBytes(json));

    [Fact]
    public void Write_UsesCanonicalShapeAndTrailingNewline()
    {
        const string expected = """{"format":"tsubasa.rules-document","formatVersion":1,"setId":"set-a","sourceFormatVersion":3,"rules":[{"anyOf":[{"kind":"domain","values":["Example.COM"," example.com "]},{"kind":"ipCidr","values":["10.0.0.0/8"]}]}]}""" + "\n";
        var bytes = RuleDocumentJson.Write(SampleDocument());

        Assert.Equal(Encoding.UTF8.GetBytes(expected), bytes);
        Assert.Equal((byte)'\n', bytes[^1]);
        Assert.DoesNotContain((byte)'\r', bytes);
    }

    [Fact]
    public void Read_Write_RoundTripsValuesWithoutNormalization()
    {
        var document = new RuleDocument
        {
            FormatVersion = 1,
            SetId = "set-a",
            SourceFormatVersion = 1,
            Rules =
            [
                new RuleDocumentRule
                {
                    AnyOf =
                    [
                        new RuleCondition { Kind = RuleConditionKind.DomainSuffix, Values = ["example.com", "example.com", " Example.COM ", "*.example.com"] },
                        new RuleCondition { Kind = RuleConditionKind.DomainRegex, Values = ["^广告[.]example$", "(?i)Example"] },
                    ],
                },
            ],
        };

        var bytes = RuleDocumentJson.Write(document);
        var read = RuleDocumentJson.Read(bytes);

        Assert.Equal("set-a", read.SetId);
        Assert.Equal(1, read.SourceFormatVersion);
        Assert.Equal(1, read.FormatVersion);
        Assert.Equal(["example.com", "example.com", " Example.COM ", "*.example.com"], read.Rules[0].AnyOf[0].Values.ToArray());
        Assert.Equal(["^广告[.]example$", "(?i)Example"], read.Rules[0].AnyOf[1].Values.ToArray());
        Assert.Equal(bytes, RuleDocumentJson.Write(read));
    }

    [Fact]
    public void Read_RejectsOutOfProfileOrNonCanonicalDocuments()
    {
        var cases = new (string Json, string Fragment)[]
        {
            ("""[]""", "must be a JSON object"),
            (Valid.Replace("\"format\":\"tsubasa.rules-document\"", "\"format\":\"other\""), "expected 'tsubasa.rules-document'"),
            (Valid.Replace("\"formatVersion\":1", "\"formatVersion\":2"), "unsupported document format version 2"),
            (Valid.Replace("\"formatVersion\":1", "\"formatVersion\":\"1\""), "must be a 32-bit integer"),
            (Valid.Replace("\"sourceFormatVersion\":3", "\"sourceFormatVersion\":2"), "unsupported source format version 2"),
            (Valid.Replace("\"sourceFormatVersion\":3", "\"sourceFormatVersion\":5"), "unsupported source format version 5"),
            (Valid.Replace("\"setId\":\"set-a\"", "\"setId\":\"Set_A\""), "invalid set identifier"),
            (Valid[..^1] + ",\"extra\":1}", "unknown property 'extra'"),
            (Valid.Replace("\"format\":\"tsubasa.rules-document\",", "\"format\":\"tsubasa.rules-document\",\"format\":\"tsubasa.rules-document\","), "duplicate property 'format'"),
            (Valid.Replace("\"kind\":\"domain\"", "\"kind\":\"port\""), "unknown condition kind 'port'"),
            (Valid.Replace("[\"example.com\"]", "[]"), "must not be empty"),
            (Valid.Replace("\"example.com\"", "1"), "must be a JSON string"),
            (Valid.Replace("\"example.com\"", "\"   \""), "must not be empty or whitespace"),
            (Valid.Replace("\"10.0.0.0/8\"", "\"10.0.0.1\""), "invalid IPv4 or IPv6 CIDR"),
            (Valid.Replace("\"kind\":\"domain\",\"values\"", "\"kind\":\"domain\",\"note\":1,\"values\""), "unknown property 'note'"),
            (Valid[..^1] + ",}", "invalid JSON"),
            ("""{"format":"tsubasa.rules-document","formatVersion":1,"setId":"set-a","sourceFormatVersion":3}""", "missing required property 'rules'"),
            ("""{"format":"tsubasa.rules-document","formatVersion":1,"setId":"set-a","sourceFormatVersion":3,"rules":[]}""", "must not be empty"),
            ("""{"format":"tsubasa.rules-document","formatVersion":1,"setId":"set-a","sourceFormatVersion":3,"rules":[{}]}""", "missing required property 'anyOf'"),
            ("""{"format":"tsubasa.rules-document","formatVersion":1,"setId":"set-a","sourceFormatVersion":3,"rules":[{"anyOf":[]}]}""", "must not be empty"),
            ("""{"format":"tsubasa.rules-document","formatVersion":1,"setId":"set-a","sourceFormatVersion":3,"rules":[{"anyOf":[{"kind":"ipCidr","values":["10.0.0.0/8"]},{"kind":"domain","values":["a"]}]}]}""", "condition kinds must be unique and in canonical order"),
            ("""{"format":"tsubasa.rules-document","formatVersion":1,"setId":"set-a","sourceFormatVersion":3,"rules":[{"anyOf":[{"kind":"domain","values":["a"]},{"kind":"domain","values":["b"]}]}]}""", "condition kinds must be unique and in canonical order"),
            ("""{"format":"tsubasa.rules-document","formatVersion":1,"setId":"set-a","sourceFormatVersion":3,"rules":[{"anyOf":[{"kind":"domain","values":["a"]}],"extra":1}]}""", "unknown property 'extra'"),
            ("""{"format":"tsubasa.rules-document","formatVersion":1,"setId":"set-a","sourceFormatVersion":3,"rules":[{"anyOf":[{"kind":"domain"}]}]}""", "missing required property 'values'"),
            ("""{"format":"tsubasa.rules-document","formatVersion":1,"setId":"set-a","sourceFormatVersion":3,"rules":[{"anyOf":[{"kind":"domain","values":["a"],"kind":"domain"}]}]}""", "duplicate property 'kind'"),
        };

        foreach (var (json, fragment) in cases)
        {
            var exception = Assert.Throws<RuleFormatException>(() => { Read(json); });
            Assert.Contains(fragment, exception.Message);
        }
    }
}
