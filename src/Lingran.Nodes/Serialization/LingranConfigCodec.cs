using System.Security.Cryptography;
using System.Text;

namespace Lingran.Nodes;

/// <summary>Strict native Lingran configuration codec (manifest plus optional credentials). Parsing never changes runtime state.</summary>
public static class LingranConfigCodec
{
    /// <summary>Serializes an imported configuration for an explicit export. The returned secret owns the complete JSON bytes.</summary>
    public static Secret Serialize(LingranConfigDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        byte[] bytes = LingranJson.Write(writer => LingranJson.WriteConfig(writer, document.Manifest, document.Credentials));
        try
        {
            return new Secret(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>Parses a strict native Lingran configuration. The caller owns the returned document and must dispose it.</summary>
    public static LingranConfigDocument Parse(string json) =>
        ParseUtf8(LingranJson.EncodeUtf8(json ?? throw new ArgumentNullException(nameof(json))));

    /// <summary>Parses strict UTF-8 native Lingran configuration. No global state is modified.</summary>
    public static LingranConfigDocument ParseUtf8(ReadOnlySpan<byte> utf8)
    {
        using var document = LingranJson.ParseDocument(utf8);
        return LingranJson.ReadConfig(document.RootElement, "$");
    }
}
