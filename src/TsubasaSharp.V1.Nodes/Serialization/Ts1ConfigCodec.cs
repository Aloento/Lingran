using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.V1.Nodes;

/// <summary>Strict native TS1 configuration codec (manifest plus optional credentials). Parsing never changes runtime state.</summary>
public static class Ts1ConfigCodec
{
    /// <summary>Serializes an imported configuration for an explicit export. The returned secret owns the complete JSON bytes.</summary>
    public static Secret Serialize(Ts1ConfigDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        byte[] bytes = Ts1Json.Write(writer => Ts1Json.WriteConfig(writer, document.Manifest, document.Credentials));
        try
        {
            return new Secret(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>Parses a strict native TS1 configuration. The caller owns the returned document and must dispose it.</summary>
    public static Ts1ConfigDocument Parse(string json) =>
        ParseUtf8(Ts1Json.EncodeUtf8(json ?? throw new ArgumentNullException(nameof(json))));

    /// <summary>Parses strict UTF-8 native TS1 configuration. No global state is modified.</summary>
    public static Ts1ConfigDocument ParseUtf8(ReadOnlySpan<byte> utf8)
    {
        using var document = Ts1Json.ParseDocument(utf8);
        return Ts1Json.ReadConfig(document.RootElement, "$");
    }
}
