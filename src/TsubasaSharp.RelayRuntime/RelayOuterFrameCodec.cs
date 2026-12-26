using System.Buffers.Binary;
using TsubasaSharp.RelayPaths;

namespace TsubasaSharp.RelayRuntime;

/// <summary>
/// Latest relay outer frame bodies for reliable streams and field-only datagrams. Fields are
/// appended separately with <see cref='RelayFrameFieldCodec.Join'/>. STREAM payloads are the
/// inner packets consumed and produced by <c>StreamConnection</c>, never a second stream codec.
/// </summary>
public static class RelayOuterFrameCodec
{
    public const int StreamHeaderLength = 7;

    public static byte[] BuildNoneBody() => [RelayWireConstants.FrameTypeNone];

    /// <summary>Latest full STREAM body: type 0x0F, data length u16 BE, connection token u32 BE, then inner packet.</summary>
    public static byte[] BuildStreamBody(ReadOnlySpan<byte> innerPacket, uint token = 0)
    {
        if (innerPacket.Length > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(innerPacket), "STREAM payload exceeds 65535 bytes");
        byte[] body = new byte[StreamHeaderLength + innerPacket.Length];
        body[0] = 0x0F;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(1, 2), (ushort)innerPacket.Length);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(3, 4), token);
        innerPacket.CopyTo(body.AsSpan(StreamHeaderLength));
        return body;
    }

    /// <summary>Latest Cap312 short STREAM body for a token that fits in one byte: 0x13, token u8, inner packet.</summary>
    public static byte[] BuildStreamShortBody(ReadOnlySpan<byte> innerPacket, byte token)
    {
        byte[] body = new byte[2 + innerPacket.Length];
        body[0] = 0x13;
        body[1] = token;
        innerPacket.CopyTo(body.AsSpan(2));
        return body;
    }

    /// <summary>Reads full or short STREAM bodies. Padding after a full body's declared length is ignored.</summary>
    public static bool TryReadStreamPayload(ReadOnlySpan<byte> body, out byte[] payload, out uint token, out bool shortForm)
    {
        payload = [];
        token = 0;
        shortForm = false;
        if (body.Length >= StreamHeaderLength && body[0] == 0x0F)
        {
            int length = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(1, 2));
            if (length > body.Length - StreamHeaderLength) return false;
            token = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(3, 4));
            payload = body.Slice(StreamHeaderLength, length).ToArray();
            return true;
        }

        if (body.Length >= 2 && body[0] == 0x13)
        {
            token = body[1];
            payload = body[2..].ToArray();
            shortForm = true;
            return true;
        }

        return false;
    }

    /// <summary>Copies and flags a body with WantReport (bit 0x40), keeping other low flags intact.</summary>
    public static byte[] WithWantReport(ReadOnlySpan<byte> body)
    {
        if (body.IsEmpty) throw new ArgumentException("A frame body needs its type byte.", nameof(body));
        byte[] wanted = body.ToArray();
        wanted[0] |= RelayWireConstants.WantReportFlag;
        return wanted;
    }
}
