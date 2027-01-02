using System.Buffers;
using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.Entry;
using Lingran.StreamCore.Security;

namespace Lingran.StreamCore.Client;

/// <summary>
/// One native UDP association opened over an authenticated StreamCore TLS and admission control session. User datagrams
/// travel as unreliable, unordered LRUD packets on a dedicated connected UDP socket; the control session is only
/// used for association setup and lifetime, never to carry user datagrams. Each direction has its own random key
/// and monotonically increasing counter, and received packets pass a sliding replay window before being exposed.
/// Sends use one bounded pooled-frame writer; receives are queued in a bounded pooled-buffer channel.
/// </summary>
internal sealed class StreamCoreNativeUdpFlow : StreamCoreNativeDatagramTransport, IEntryUdpFlow
{
    private readonly Channel<ReceivedDatagram> _received;
    private byte[]? _deliveredBuffer;
    private int _receiveQueued;

    private readonly struct ReceivedDatagram
    {
        internal ReceivedDatagram(byte[] buffer, int length)
        {
            Buffer = buffer;
            Length = length;
        }
        internal byte[] Buffer { get; }
        internal int Length { get; }
    }

    internal StreamCoreNativeUdpFlow(
        StreamCoreTlsSession controlSession,
        Socket dataSocket,
        ulong associationId,
        byte[] clientToServerKey,
        byte[] serverToClientKey,
        StreamCoreDatagramTelemetry telemetry,
        int receiveQueueCapacity,
        int sendQueueCapacity,
        bool dropNewest)
        : base(controlSession, dataSocket, associationId, clientToServerKey, serverToClientKey, telemetry, sendQueueCapacity, dropNewest)
    {
        _received = Channel.CreateBounded<ReceivedDatagram>(new BoundedChannelOptions(receiveQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait,
        });
        Start();
    }

    public ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        => SendPayloadAsync(payload, cancellationToken);

    public async ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        ReturnDelivered();
        if (TryTakeReceived(out ReceivedDatagram item))
            return Deliver(item);
        while (await _received.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (TryTakeReceived(out item))
                return Deliver(item);
        }
        return null;
    }

    private bool TryTakeReceived(out ReceivedDatagram item)
    {
        if (_received.Reader.TryRead(out item))
        {
            Interlocked.Decrement(ref _receiveQueued);
            return true;
        }
        return false;
    }

    private EntryDatagram Deliver(ReceivedDatagram item)
    {
        _deliveredBuffer = item.Buffer;
        return new EntryDatagram(new ReadOnlyMemory<byte>(item.Buffer, 0, item.Length));
    }

    private void ReturnDelivered()
    {
        byte[]? delivered = Interlocked.Exchange(ref _deliveredBuffer, null);
        if (delivered is not null) ArrayPool<byte>.Shared.Return(delivered);
    }

    protected override void OnPayload(byte[] plaintext, int length)
    {
        int depth = Interlocked.Increment(ref _receiveQueued);
        Telemetry.UpdatePeakReceiveQueue(depth);
        if (!_received.Writer.TryWrite(new ReceivedDatagram(plaintext, length)))
        {
            Interlocked.Decrement(ref _receiveQueued);
            Telemetry.DroppedReceiveQueueFull();
            ArrayPool<byte>.Shared.Return(plaintext);
        }
    }

    protected override void OnCompleted()
    {
        _received.Writer.TryComplete();
    }

    protected override void OnDisposed()
    {
        ReturnDelivered();
        while (_received.Reader.TryRead(out ReceivedDatagram item))
        {
            Interlocked.Decrement(ref _receiveQueued);
            ArrayPool<byte>.Shared.Return(item.Buffer);
        }
    }
}