namespace Lingran.TlsTcp;

/// <summary>
/// The single current TLS-TCP carrier preamble carried inside the TLS 1.3 stream before the StreamCore admission
/// frame: ASCII "LTB1", version 1, carrier index 0, carrier count 1, reserved 0 and a random 16-byte session id.
/// There is exactly one supported wire version and one carrier per session; any other prefix, version or value is
/// rejected as unauthenticated input (and, when a real cover fallback is configured, served to the cover listener
/// like any other bytes a probe sends).
/// </summary>
internal static class TlsTcpCarrierPreamble
{
    public const int Length = 24;
    public const byte CurrentVersion = 1;
    public static ReadOnlySpan<byte> Magic => "LTB1"u8;

    public static byte[] Encode(ReadOnlySpan<byte> sessionId)
    {
        if (sessionId.Length != 16) throw new ArgumentOutOfRangeException(nameof(sessionId));
        byte[] preamble = new byte[Length];
        Magic.CopyTo(preamble);
        preamble[4] = CurrentVersion;
        preamble[5] = 0;
        preamble[6] = 1;
        preamble[7] = 0;
        sessionId.CopyTo(preamble.AsSpan(8, 16));
        return preamble;
    }

    public static bool TryDecode(ReadOnlySpan<byte> preamble, out Guid sessionId)
    {
        sessionId = Guid.Empty;
        if (preamble.Length != Length || !preamble[..4].SequenceEqual(Magic)) return false;
        if (preamble[4] != CurrentVersion || preamble[5] != 0 || preamble[6] != 1 || preamble[7] != 0) return false;
        sessionId = new Guid(preamble.Slice(8, 16));
        return true;
    }
}
