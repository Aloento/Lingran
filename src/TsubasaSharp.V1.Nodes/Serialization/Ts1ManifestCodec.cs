using System.Text;

namespace TsubasaSharp.V1.Nodes;

/// <summary>Strict TS1 v1 manifest JSON codec. It accepts no other proxy configuration format.</summary>
public static class Ts1ManifestCodec
{
    /// <summary>Serializes a manifest to canonical compact JSON. The result contains no secrets.</summary>
    public static string Serialize(Ts1NodeManifest manifest) => Encoding.UTF8.GetString(SerializeUtf8(manifest));

    /// <summary>Serializes a manifest to canonical compact UTF-8 JSON.</summary>
    public static byte[] SerializeUtf8(Ts1NodeManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        return Ts1Json.Write(writer => Ts1Json.WriteManifest(writer, manifest));
    }

    /// <summary>Parses a manifest strictly and rejects unknown fields, duplicate fields and unsupported versions.</summary>
    public static Ts1NodeManifest Parse(string json) => ParseUtf8(Ts1Json.EncodeUtf8(json ?? throw new ArgumentNullException(nameof(json))));

    /// <summary>Parses canonical or non-canonical valid TS1 v1 manifest UTF-8.</summary>
    public static Ts1NodeManifest ParseUtf8(ReadOnlySpan<byte> utf8)
    {
        using var document = Ts1Json.ParseDocument(utf8);
        return Ts1Json.ReadManifest(document.RootElement, "$");
    }
}
