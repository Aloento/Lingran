using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

namespace TsubasaSharp.V1.RuleSets.Update.Tests;

public sealed class EnvelopeCodecTests
{
    [Fact]
    public void SignedEnvelope_UsesDetachedP256Sha256SignatureOverExactPayloadBytes()
    {
        using var key = new TestSigningKey();
        byte[] manifest = Fixture.SyntheticBundle(2).ManifestJson;
        byte[] envelopeBytes = key.Envelope(manifest);

        RuleSetUpdateEnvelope envelope = RuleSetUpdateEnvelopeCodec.Parse(envelopeBytes);

        Assert.Equal(key.KeyId, envelope.KeyId);
        Assert.Equal("ES256", envelope.Algorithm);
        Assert.Equal(manifest, envelope.Payload);
        Assert.Equal(64, envelope.Signature.Length);
        using ECDsa verifier = RuleSetUpdateOptions.ImportPinnedKey(key.PublisherKey);
        Assert.True(verifier.VerifyData(envelope.Payload, envelope.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

        byte[] tamperedPayload = (byte[])envelope.Payload.Clone();
        tamperedPayload[^1] ^= 0x01;
        Assert.False(verifier.VerifyData(tamperedPayload, envelope.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    [Fact]
    public void EnvelopeCodec_RejectsUnknownAndMissingFieldsWrongAlgorithmAndMalformedBase64Url()
    {
        using var key = new TestSigningKey();
        byte[] valid = key.Envelope(Fixture.SyntheticBundle(2).ManifestJson);
        JsonObject BaseEnvelope() => JsonNode.Parse(valid)!.AsObject();
        byte[] Mutate(Action<JsonObject> edit)
        {
            JsonObject obj = BaseEnvelope();
            edit(obj);
            return Encoding.UTF8.GetBytes(obj.ToJsonString());
        }

        AssertEnvelopeRejected(Mutate(o => o["extra"] = true), RuleSetUpdateReason.InvalidEnvelope);
        AssertEnvelopeRejected(Mutate(o => o.Remove("signature")), RuleSetUpdateReason.InvalidEnvelope);
        AssertEnvelopeRejected(Mutate(o => o["algorithm"] = "RS256"), RuleSetUpdateReason.InvalidEnvelope);
        AssertEnvelopeRejected(Mutate(o => o["schema"] = "other.updates"), RuleSetUpdateReason.InvalidEnvelope);
        AssertEnvelopeRejected(Mutate(o => o["schemaVersion"] = 2), RuleSetUpdateReason.UnsupportedSchemaVersion);
        AssertEnvelopeRejected(Mutate(o => o["signature"] = TestSigningKey.Base64Url(new byte[63])), RuleSetUpdateReason.InvalidEnvelope);
        AssertEnvelopeRejected(Mutate(o => o["payload"] = TestSigningKey.Base64Url([])), RuleSetUpdateReason.InvalidEnvelope);
        AssertEnvelopeRejected(Mutate(o => o["payload"] = "abc="), RuleSetUpdateReason.InvalidEnvelope);
        AssertEnvelopeRejected(Mutate(o => o["signature"] = "***"), RuleSetUpdateReason.InvalidEnvelope);
        AssertEnvelopeRejected(Mutate(o => o["keyId"] = ""), RuleSetUpdateReason.InvalidEnvelope);
        AssertEnvelopeRejected(Encoding.UTF8.GetBytes("{\"schema\":\"" + RuleSetUpdateEnvelopeCodec.Schema + "\",\"schemaVersion\":1,\"schemaVersion\":1}"), RuleSetUpdateReason.InvalidEnvelope);
    }

    private static void AssertEnvelopeRejected(byte[] bytes, RuleSetUpdateReason expected)
    {
        RuleSetUpdateFormatException error = Assert.Throws<RuleSetUpdateFormatException>(() => RuleSetUpdateEnvelopeCodec.Parse(bytes));
        Assert.Equal(expected, error.Reason);
    }
}
