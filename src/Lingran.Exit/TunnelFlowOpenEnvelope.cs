using System.Buffers.Binary;

namespace Lingran.Exit;

/// <summary>Flow protocol carried by a tunnel flow opened with an envelope.</summary>
public enum TunnelFlowKind : byte
{
    /// <summary>An ordinary TCP exit flow.</summary>
    Tcp = 1,
    /// <summary>A UDP association.</summary>
    Udp = 2,
    /// <summary>An ICMP or ICMPv6 echo flow.</summary>
    Icmp = 3,
}

/// <summary>
/// Optional prefix for a tunnel flow's initial open payload. Legacy TCP flows begin directly with
/// the one-byte TcpExit version; new UDP and ICMP flows begin with [0x02][kind] so a shared flow
/// server can route each kind without changing the reliable stream framing.
/// </summary>
public static class TunnelFlowOpenEnvelope
{
    /// <summary>First byte of an enveloped open payload.</summary>
    public const byte Marker = 0x02;
    /// <summary>Length of the marker and kind prefix.</summary>
    public const int HeaderLength = 2;

    /// <summary>Wraps an open payload with its flow kind.</summary>
    /// <param name="kind">The flow kind; must be Tcp, Udp or Icmp.</param>
    /// <param name="payload">The inner protocol open message.</param>
    /// <returns>A newly allocated enveloped open payload.</returns>
    public static byte[] Encode(TunnelFlowKind kind, ReadOnlySpan<byte> payload)
    {
        if (!Enum.IsDefined(kind) || kind == 0) throw new ArgumentOutOfRangeException(nameof(kind));
        byte[] encoded = new byte[HeaderLength + payload.Length];
        encoded[0] = Marker;
        encoded[1] = (byte)kind;
        payload.CopyTo(encoded.AsSpan(HeaderLength));
        return encoded;
    }

    /// <summary>
    /// Reads an open payload. Untagged payloads are treated as legacy TCP flows so existing clients
    /// and servers remain compatible; a frame that starts with the marker must be complete and valid.
    /// </summary>
    /// <param name="open">The exact flow open payload.</param>
    /// <param name="kind">The decoded flow kind, or Tcp for an untagged payload.</param>
    /// <param name="payload">The inner open message.</param>
    /// <returns>True when the payload is a valid envelope or an untagged legacy payload.</returns>
    public static bool TryDecode(ReadOnlySpan<byte> open, out TunnelFlowKind kind, out ReadOnlySpan<byte> payload)
    {
        if (open.Length == 0)
        {
            kind = default;
            payload = default;
            return false;
        }
        if (open[0] != Marker)
        {
            kind = TunnelFlowKind.Tcp;
            payload = open;
            return true;
        }
        if (open.Length < HeaderLength)
        {
            kind = default;
            payload = default;
            return false;
        }
        var decoded = (TunnelFlowKind)open[1];
        if (!Enum.IsDefined(decoded) || decoded == 0 || open.Length < HeaderLength + 2)
        {
            kind = default;
            payload = default;
            return false;
        }
        kind = decoded;
        payload = open[HeaderLength..];
        return true;
    }
}
