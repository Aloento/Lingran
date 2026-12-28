using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

/// <summary>Ephemeral test-only P-256 key. Never a production key or a repository credential.</summary>
internal sealed class TestSigningKey : IDisposable
{
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public TestSigningKey(string keyId = "test-publisher-2026")
    {
        KeyId = keyId;
    }

    public string KeyId { get; }

    public RuleSetPublisherKey PublisherKey => new()
    {
        KeyId = KeyId,
        SubjectPublicKeyInfoBase64 = Convert.ToBase64String(_key.ExportSubjectPublicKeyInfo()),
    };

    public byte[] Sign(byte[] payload) =>
        _key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    public JsonObject EnvelopeObject(byte[] payload, byte[]? signature = null)
    {
        return new JsonObject
        {
            ["schema"] = RuleSetUpdateEnvelopeCodec.Schema,
            ["schemaVersion"] = RuleSetUpdateEnvelopeCodec.CurrentSchemaVersion,
            ["keyId"] = KeyId,
            ["algorithm"] = RuleSetUpdateEnvelopeCodec.Algorithm,
            ["payload"] = Base64Url(payload),
            ["signature"] = Base64Url(signature ?? Sign(payload)),
        };
    }

    public byte[] Envelope(byte[] payload) => Encoding.UTF8.GetBytes(EnvelopeObject(payload).ToJsonString());

    public static string Base64Url(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public void Dispose() => _key.Dispose();
}
