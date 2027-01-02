using System.Text;

namespace Lingran.FastTcp.Appearance;

/// <summary>
/// Bootstrap credential carried as the first authenticated appearance payload. The short-lived Bearer token from
/// the HTTPS bootstrap endpoint is sent once per flow (record-look wrapped like every StreamCore datagram) before
/// the StreamCore TLS 1.3/admission handshake. The frame is deliberately fixed-width and carries no custom TCP option.
/// </summary>
public static class FastTcpBootstrapWire
{
    public const int PrefixBytes = 4;
    public const int EncodedTokenBytes = 43;
    public const int FrameBytes = PrefixBytes + EncodedTokenBytes;
    private static ReadOnlySpan<byte> Prefix => "FTB1"u8;

    /// <summary>Builds a bootstrap frame from a 256-bit base64url Bearer token.</summary>
    public static byte[] Encode(string token)
    {
        if (!IsValidEncodedToken(token))
            throw new ArgumentException("A 43-character base64url bootstrap token is required.", nameof(token));
        byte[] frame = new byte[FrameBytes];
        Prefix.CopyTo(frame);
        Encoding.ASCII.GetBytes(token, frame.AsSpan(PrefixBytes));
        return frame;
    }

    /// <summary>Parses a frame. Returns false for any unauthenticated or malformed payload without throwing.</summary>
    public static bool TryParse(ReadOnlySpan<byte> payload, out string token)
    {
        token = string.Empty;
        if (payload.Length != FrameBytes || !payload[..PrefixBytes].SequenceEqual(Prefix)) return false;
        ReadOnlySpan<byte> encoded = payload[PrefixBytes..];
        for (int i = 0; i < encoded.Length; i++)
        {
            byte value = encoded[i];
            bool allowed = value is >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z' or >= (byte)'0' and <= (byte)'9' or (byte)'-' or (byte)'_';
            if (!allowed) return false;
        }
        token = Encoding.ASCII.GetString(encoded);
        return true;
    }

    public static bool IsValidEncodedToken(string? token)
    {
        if (token is null || token.Length != EncodedTokenBytes) return false;
        for (int i = 0; i < token.Length; i++)
        {
            char value = token[i];
            bool allowed = value is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_';
            if (!allowed) return false;
        }
        return true;
    }
}
