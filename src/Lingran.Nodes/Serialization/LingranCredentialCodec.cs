using System.Security.Cryptography;
using System.Text;

namespace Lingran.Nodes;

/// <summary>Strict credential JSON codec. Serialized output is secret material: the returned <see cref="Secret"/> owns it.</summary>
public static class LingranCredentialCodec
{
    /// <summary>Serializes credentials for an explicit export. The returned secret owns the complete JSON bytes.</summary>
    public static Secret Serialize(LingranCredentialDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        byte[] bytes = LingranJson.Write(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("format", LingranFormats.Credentials);
            writer.WriteNumber("version", LingranLimits.CurrentVersion);
            LingranJson.WriteCredentials(writer, document.Credentials);
            writer.WriteEndObject();
        });
        try
        {
            return new Secret(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>Parses a strict credential document and takes ownership of its decoded tokens.</summary>
    public static LingranCredentialDocument Parse(string json) =>
        ParseUtf8(LingranJson.EncodeUtf8(json ?? throw new ArgumentNullException(nameof(json))));

    /// <summary>Parses a strict UTF-8 credential document and takes ownership of its decoded tokens.</summary>
    public static LingranCredentialDocument ParseUtf8(ReadOnlySpan<byte> utf8)
    {
        using var document = LingranJson.ParseDocument(utf8);
        return LingranJson.ReadCredentialDocument(document.RootElement, "$");
    }
}
