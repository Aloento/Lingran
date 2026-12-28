using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.V1.Nodes;

/// <summary>Strict credential JSON codec. Serialized output is secret material: the returned <see cref="Secret"/> owns it.</summary>
public static class Ts1CredentialCodec
{
    /// <summary>Serializes credentials for an explicit export. The returned secret owns the complete JSON bytes.</summary>
    public static Secret Serialize(Ts1CredentialDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        byte[] bytes = Ts1Json.Write(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("format", Ts1Formats.Credentials);
            writer.WriteNumber("version", Ts1Limits.CurrentVersion);
            Ts1Json.WriteCredentials(writer, document.Credentials);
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
    public static Ts1CredentialDocument Parse(string json) =>
        ParseUtf8(Ts1Json.EncodeUtf8(json ?? throw new ArgumentNullException(nameof(json))));

    /// <summary>Parses a strict UTF-8 credential document and takes ownership of its decoded tokens.</summary>
    public static Ts1CredentialDocument ParseUtf8(ReadOnlySpan<byte> utf8)
    {
        using var document = Ts1Json.ParseDocument(utf8);
        return Ts1Json.ReadCredentialDocument(document.RootElement, "$");
    }
}
