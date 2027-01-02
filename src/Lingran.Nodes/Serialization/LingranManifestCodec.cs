using System.Text;

namespace Lingran.Nodes;

/// <summary>Strict Lingran v1 manifest JSON codec. It accepts no other proxy configuration format.</summary>
public static class LingranManifestCodec
{
    /// <summary>Serializes a manifest to canonical compact JSON. The result contains no secrets.</summary>
    public static string Serialize(LingranNodeManifest manifest) => Encoding.UTF8.GetString(SerializeUtf8(manifest));

    /// <summary>Serializes a manifest to canonical compact UTF-8 JSON.</summary>
    public static byte[] SerializeUtf8(LingranNodeManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        return LingranJson.Write(writer => LingranJson.WriteManifest(writer, manifest));
    }

    /// <summary>Parses a manifest strictly and rejects unknown fields, duplicate fields and unsupported versions.</summary>
    public static LingranNodeManifest Parse(string json) => ParseUtf8(LingranJson.EncodeUtf8(json ?? throw new ArgumentNullException(nameof(json))));

    /// <summary>Parses canonical or non-canonical valid Lingran v1 manifest UTF-8.</summary>
    public static LingranNodeManifest ParseUtf8(ReadOnlySpan<byte> utf8)
    {
        using var document = LingranJson.ParseDocument(utf8);
        return LingranJson.ReadManifest(document.RootElement, "$");
    }
}
