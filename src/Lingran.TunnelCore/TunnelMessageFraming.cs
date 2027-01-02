using System.Buffers.Binary;
using Lingran.Exit;

namespace Lingran.TunnelCore;

/// <summary>Result of reading one length-prefixed message from a tunnel flow.</summary>
internal enum TunnelMessageReadStatus
{
    Message,
    EndOfStream,
    Truncated,
    InvalidLength,
    Oversized,
}

/// <summary>
/// Four-byte big-endian length + message framing used inside UDP and ICMP tunnel flows. Each message is one
/// complete protocol codec message (UdpExitProtocol or IcmpExitProtocol), so datagram boundaries are preserved.
/// </summary>
internal static class TunnelMessageFraming
{
    public const int LengthPrefixBytes = 4;
    public const int MaxMessageBytes = 65509;

    /// <summary>Encodes one complete message as a length-prefixed frame.</summary>
    public static byte[] EncodeFrame(ReadOnlySpan<byte> message)
    {
        if (message.Length is < 1 or > MaxMessageBytes)
            throw new ArgumentOutOfRangeException(nameof(message), "A framed tunnel message must be between 1 and 65509 bytes.");
        byte[] frame = new byte[LengthPrefixBytes + message.Length];
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(0, LengthPrefixBytes), (uint)message.Length);
        message.CopyTo(frame.AsSpan(LengthPrefixBytes));
        return frame;
    }

    /// <summary>Writes one length-prefixed message to a tunnel flow.</summary>
    public static ValueTask WriteMessageAsync(TunnelFlow flow, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
        => flow.WriteAsync(EncodeFrame(message.Span), cancellationToken);

    /// <summary>Reads exactly one length-prefixed message, enforcing the protocol payload bound before allocating.</summary>
    public static async ValueTask<(TunnelMessageReadStatus Status, byte[]? Message)> ReadMessageAsync(TunnelFlow flow, CancellationToken cancellationToken)
    {
        byte[] header = new byte[LengthPrefixBytes];
        int got = 0;
        while (got < header.Length)
        {
            int read = await flow.ReadAsync(header.AsMemory(got), cancellationToken).ConfigureAwait(false);
            if (read == 0)
                return (got == 0 ? TunnelMessageReadStatus.EndOfStream : TunnelMessageReadStatus.Truncated, null);
            got += read;
        }
        uint length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length == 0) return (TunnelMessageReadStatus.InvalidLength, null);
        if (length > MaxMessageBytes) return (TunnelMessageReadStatus.Oversized, null);
        byte[] message = new byte[length];
        got = 0;
        while (got < message.Length)
        {
            int read = await flow.ReadAsync(message.AsMemory(got), cancellationToken).ConfigureAwait(false);
            if (read == 0) return (TunnelMessageReadStatus.Truncated, null);
            got += read;
        }
        return (TunnelMessageReadStatus.Message, message);
    }
}
