using System.Net;

namespace TsubasaSharp.Transport;

/// <summary>
/// One authenticated outer mesh control frame on a session that negotiated CapMesh. Frame is the
/// complete MAP (0x11) or VIA (0x12) body with flag bits cleared; MAP may retain zero padding.
/// </summary>
public sealed record TransportMeshFrame(byte PathId, byte RawType, byte[] Frame);

/// <summary>A mesh control frame delivered by a CapMesh server session. The frame is not validated beyond framing.</summary>
public sealed record ServerMeshFrame(uint SessionId, IPEndPoint RemoteEndPoint, string PeerName, byte PathId, byte RawType, byte[] Frame);

/// <summary>
/// Encodes the mesh-only declaration TLVs carried in an ordinary authenticated field trailer.
/// This is deliberately separate from relay WantHops/Hops so a mesh peer cannot inject relay fields,
/// and a non-mesh peer cannot be handed these declarations by the public transport API.
/// </summary>
internal static class MeshFieldCodec
{
    public const byte Held = 0x18;
    public const byte SeenFrom = 0x19;

    public static byte[] Encode(IReadOnlyList<TransportField> fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        if (fields.Count == 0) throw new ArgumentException("at least one mesh declaration is required", nameof(fields));
        var encoded = new List<byte>();
        foreach (TransportField field in fields)
        {
            ArgumentNullException.ThrowIfNull(field);
            if (field.Tag is not (Held or SeenFrom))
                throw new ArgumentException("mesh declarations are limited to Held (0x18) and SeenFrom (0x19)", nameof(fields));
            if (field.Value is null) throw new ArgumentException("a mesh declaration value is required", nameof(fields));
            if (field.Value.Length == 0 || field.Value.Length > 255 || encoded.Count + 2 + field.Value.Length > ushort.MaxValue)
                throw new ArgumentException("mesh declarations have a 1-byte length prefix and must fit one latest fields trailer", nameof(fields));
            FieldCodec.Append(encoded, field.Tag, field.Value);
        }
        return encoded.ToArray();
    }
}
