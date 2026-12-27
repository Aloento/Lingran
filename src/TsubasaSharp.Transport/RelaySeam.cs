using System.Net;

namespace TsubasaSharp.Transport;

/// <summary>One authenticated raw relay field. Values are opaque to Transport; only WantHops (0x03) and Hops (0x04) are exposed.</summary>
public sealed record TransportField(byte Tag, byte[] Value);

/// <summary>Raw relay fields that arrived on one authenticated client session datagram, with the path it arrived on.</summary>
public sealed record TransportFields(byte PathId, TransportField[] Fields);

/// <summary>Raw relay fields that arrived on one authenticated server session datagram.</summary>
public sealed record ServerFields(uint SessionId, IPEndPoint RemoteEndPoint, string PeerName, byte PathId, TransportField[] Fields);

/// <summary>One bare carried STREAM packet received by a client. Channel is the outer STREAM token, not a StreamConnection token.</summary>
public sealed record TransportCarryStreamPacket(byte PathId, uint Channel, byte[] Payload);

/// <summary>One bare carried STREAM packet received by a server. Channel is the outer STREAM token, not a StreamConnection token.</summary>
public sealed record ServerCarryStreamPacket(uint SessionId, IPEndPoint RemoteEndPoint, string PeerName, byte PathId, uint Channel, byte[] Payload);

internal static class RelayFieldCodec
{
    public static byte[] Encode(IReadOnlyList<TransportField> fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        if (fields.Count == 0) throw new ArgumentException("at least one relay field is required", nameof(fields));
        var encoded = new List<byte>();
        foreach (TransportField field in fields)
        {
            ArgumentNullException.ThrowIfNull(field);
            if (field.Tag is not (FieldTags.WantHops or FieldTags.Hops))
                throw new ArgumentException("raw fields are limited to latest WantHops (0x03) and Hops (0x04)", nameof(fields));
            if (field.Value is null) throw new ArgumentException("a relay field value is required", nameof(fields));
            int room = ushort.MaxValue - encoded.Count;
            if (field.Value.Length > 255 || 2 + field.Value.Length > room)
                throw new ArgumentException("relay fields exceed the latest fields trailer", nameof(fields));
            FieldCodec.Append(encoded, field.Tag, field.Value);
        }
        return encoded.ToArray();
    }
}
