using System.Security.Cryptography;
using System.Text;
using TsubasaSharp.V1.RuleSets.Documents;
using TsubasaSharp.V1.RuleSets.Tool.V5;
using Xunit;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests.V5;

public sealed class ReferenceVectorTests
{
    [Theory]
    [MemberData(nameof(ReferenceVectors.Canonical), MemberType = typeof(ReferenceVectors))]
    public void Encode_MatchesEveryFinalIndependentCanonicalV5Vector(string id, string documentJson, string expectedRawHex, string expectedFileSha256)
    {
        _ = id;
        var document = RuleDocumentJson.Read(Encoding.UTF8.GetBytes(documentJson));
        var encoded = SrsV5Encoder.Encode(document);

        Assert.Equal(expectedRawHex, Convert.ToHexStringLower(SrsV5TestDecoder.RawPayload(encoded)));
        Assert.Equal(expectedFileSha256, Convert.ToHexStringLower(SHA256.HashData(encoded)));
        var decoded = SrsV5TestDecoder.Decode(encoded);
        Assert.Equal(document.Rules.Count, decoded.RuleCount);
        for (var ruleIndex = 0; ruleIndex < document.Rules.Count; ruleIndex++)
        {
            var expected = document.Rules[ruleIndex];
            var actual = decoded.Rules[ruleIndex];
            Assert.False(actual.Invert);
            Assert.Equal(
                expected.AnyOf.Where(group => group.Kind != RuleConditionKind.IpCidr).Select(group => (group.Kind, group.Values.AsEnumerable())),
                actual.Groups.Where(group => group.Kind != RuleConditionKind.IpCidr).Select(group => (group.Kind, group.Values.AsEnumerable())));
            if (expected.AnyOf.Any(group => group.Kind == RuleConditionKind.IpCidr))
            {
                var ip = Assert.Single(actual.Groups, group => group.Kind == RuleConditionKind.IpCidr);
                Assert.NotEmpty(ip.Ranges!);
            }
        }
    }
}
