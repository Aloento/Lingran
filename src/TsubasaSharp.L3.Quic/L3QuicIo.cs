using System.Net;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.MsQuic.Hosting;

namespace TsubasaSharp.L3.Quic;

internal sealed class L3QuicProtocolException : Exception
{
    internal L3QuicProtocolException(string message, ushort errorCode = 0, Exception? innerException = null)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }

    internal ushort ErrorCode { get; }
}

/// <summary>Reads strict length-prefixed L3C/1 frames from one QUIC stream without losing pipelined bytes.</summary>
internal sealed class L3ControlFrameReader
{
    private readonly MsQuicStream _stream;
    private readonly byte[] _buffer = new byte[L3ControlCodec.MaxFrameLength * 2];
    private int _count;

    internal L3ControlFrameReader(MsQuicStream stream) => _stream = stream;

    internal async ValueTask<L3ControlMessage> ReadAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            if (L3ControlCodec.TryDecodeFromStream(_buffer.AsSpan(0, _count), out L3ControlMessage? message, out int consumed, out L3ProtocolError error))
            {
                _count -= consumed;
                if (_count > 0) Buffer.BlockCopy(_buffer, consumed, _buffer, 0, _count);
                return message!;
            }
            if (error != L3ProtocolError.NeedMoreData)
                throw new L3QuicProtocolException("Malformed L3C/1 control frame: " + error + ".");
            if (_count == _buffer.Length)
                throw new L3QuicProtocolException("L3C/1 control frame exceeded the maximum bounded frame size.");
            int read;
            try
            {
                read = await _stream.ReadAsync(_buffer.AsMemory(_count), cancellationToken).ConfigureAwait(false);
            }
            catch (MsQuicException exception)
            {
                throw new L3QuicProtocolException("The control stream failed while reading a frame.", 0, exception);
            }
            if (read <= 0)
                throw new L3QuicProtocolException("The control stream ended before a complete L3C/1 frame was received.");
            _count += read;
        }
    }
}

/// <summary>Serializes writes to the single reliable control stream.</summary>
internal sealed class L3ControlFrameWriter : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);

    internal async ValueTask WriteAsync(MsQuicStream stream, L3ControlMessage message, CancellationToken cancellationToken)
    {
        byte[] frame = L3ControlCodec.Encode(message);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await stream.WriteAsync(frame, completeWrites: false, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose() => _gate.Dispose();
}

internal static class L3QuicPacketValidation
{
    /// <summary>Validates a complete inner IP packet and asks the core validator to enforce the lease address for its family.</summary>
    internal static bool TryValidate(
        ReadOnlySpan<byte> packet,
        L3LeaseSnapshot lease,
        bool requireSourceIsLease,
        bool requireDestinationIsLease,
        out L3IpPacketInfo info,
        out L3IpPacketError error)
    {
        info = default;
        error = L3IpPacketError.None;
        if (packet.IsEmpty)
        {
            error = L3IpPacketError.TooShort;
            return false;
        }
        byte version = (byte)(packet[0] >> 4);
        IPAddress? requiredSource = requireSourceIsLease
            ? version == 4 ? lease.Ipv4Address : lease.Ipv6Address
            : null;
        IPAddress? requiredDestination = requireDestinationIsLease
            ? version == 4 ? lease.Ipv4Address : lease.Ipv6Address
            : null;
        var context = new L3IpValidationContext(lease.Mtu, lease.FamilyMask, requiredSource, requiredDestination);
        return L3IpPacket.TryValidate(packet, context, out info, out error);
    }
}

internal static class L3QuicPorts
{
    internal static ushort ParseCloseCode(MsQuicException exception) =>
        exception.ApplicationErrorCode is long code and >= 0 and <= ushort.MaxValue ? (ushort)code : (ushort)0;
}

/// <summary>Immutable reference wrapper so lease snapshot swaps between pumps are atomic.</summary>
internal sealed class L3LeaseBox
{
    internal L3LeaseBox(L3LeaseSnapshot value) => Value = value;
    internal L3LeaseSnapshot Value { get; }
}

internal static class L3QuicDatagramPolicy
{
    /// <summary>RECOVERABLE QUIC DATAGRAM must be negotiated and the peer's send limit must fit at least one minimum fragment.</summary>
    internal static bool IsUsable(bool isDatagramSendEnabled, int maxDatagramSendSize) =>
        isDatagramSendEnabled && maxDatagramSendSize >= L3Protocol.MinMaxDatagramSendSize;
}
