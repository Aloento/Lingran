using System.Text.Json;

namespace TsubasaSharp.V1.RuleSets.Update;

internal sealed record RuleSetUpdateEnvelope(string KeyId, string Algorithm, byte[] Payload, byte[] Signature);

/// <summary>
/// Optional signed outer envelope: tsubasa.ruleset-v5-update-envelope v1 with an ES256 (P-256 SHA-256)
/// detached signature over the exact manifest bytes. Without a pinned key, the client is TLS-only.
/// </summary>
internal static class RuleSetUpdateEnvelopeCodec
{
    public const string Schema = "tsubasa.ruleset-v5-update-envelope";
    public const int CurrentSchemaVersion = 1;
    public const string Algorithm = "ES256";

    public static RuleSetUpdateEnvelope Parse(ReadOnlyMemory<byte> utf8)
    {
        try
        {
            using JsonDocument document = StrictJson.Parse(utf8);
            JsonElement root = document.RootElement;
            StrictJson.RequireObject(root, "Envelope");
            StrictJson.RequireOnlyFields(root, "schema", "schemaVersion", "keyId", "algorithm", "payload", "signature");
            if (!string.Equals(StrictJson.String(StrictJson.Property(root, "schema")), Schema, StringComparison.Ordinal))
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidEnvelope, "Envelope schema is invalid.");
            if (StrictJson.Int32(StrictJson.Property(root, "schemaVersion")) != CurrentSchemaVersion)
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.UnsupportedSchemaVersion, "Envelope schemaVersion is not supported.");
            string keyId = StrictJson.NonEmptyString(StrictJson.Property(root, "keyId"), 64);
            string algorithm = StrictJson.String(StrictJson.Property(root, "algorithm"));
            if (!string.Equals(algorithm, Algorithm, StringComparison.Ordinal))
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidEnvelope, "Envelope algorithm must be ES256.");
            string payloadText = StrictJson.String(StrictJson.Property(root, "payload"));
            string signatureText = StrictJson.String(StrictJson.Property(root, "signature"));
            byte[] payload = DecodeBase64Url(payloadText);
            byte[] signature = DecodeBase64Url(signatureText);
            if (payload.Length == 0) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidEnvelope, "Envelope payload is empty.");
            if (signature.Length != 64) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidEnvelope, "Envelope signature must be 64 raw ES256 bytes.");
            return new RuleSetUpdateEnvelope(keyId, algorithm, payload, signature);
        }
        catch (StrictJsonException ex)
        {
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidEnvelope, ex.Message, ex);
        }
    }

    internal static bool LooksLikeEnvelope(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty("schema", out JsonElement value)
        && value.ValueKind == JsonValueKind.String && string.Equals(value.GetString(), Schema, StringComparison.Ordinal);

    private static byte[] DecodeBase64Url(string value)
    {
        if (value.Length == 0) return [];
        foreach (char c in value)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_'))
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidEnvelope, "Envelope base64url field contains an invalid character.");
        }
        if (value.Length % 4 == 1) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidEnvelope, "Envelope base64url field has an invalid length.");
        string padded = value.Replace('-', '+').Replace('_', '/');
        padded += new string('=', (4 - (padded.Length % 4)) % 4);
        try { return Convert.FromBase64String(padded); }
        catch (FormatException ex) { throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidEnvelope, "Envelope base64url field is malformed.", ex); }
    }
}
