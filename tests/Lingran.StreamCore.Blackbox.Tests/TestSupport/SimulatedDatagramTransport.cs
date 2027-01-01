using System.Diagnostics;
using System.Threading.Channels;
using Lingran.StreamCore;
using Xunit.Sdk;

namespace Lingran.StreamCore.Blackbox.Tests;

/// <summary>
/// In-memory programmable datagram transport used as one endpoint's network interface.
/// Peer is the other endpoint's transport: SendAsync delivers into Peer's inbound queue.
/// The receive buffer size is honored like UDP (larger datagrams are truncated and the truncated length returned).
/// </summary>
internal sealed class SimulatedDatagramTransport : IStreamCoreDatagramTransport
{
    private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
    {
        SingleReader = true,
        SingleWriter = false,
        AllowSynchronousContinuations = false,
    });

    private readonly CancellationTokenSource _disposeCts = new();
    private readonly object _randomGate = new();
    private readonly Random _random;
    private SimulatedDatagramTransport? _peer;
    private int _disposed;
    private int _activeReceives;
    private int _pendingDeliveries;
    private long _sentDatagrams;
    private long _droppedOutgoing;
    private long _deliveredPackets;

    public SimulatedDatagramTransport(int seed = 1)
    {
        _random = new Random(seed);
    }

    public SimulatedDatagramTransport? Peer
    {
        get => Volatile.Read(ref _peer);
        set => Volatile.Write(ref _peer, value);
    }

    /// <summary>Called with an owned copy of each outgoing datagram before drop decisions. Return true to drop it.</summary>
    public Func<byte[], bool>? DropOutgoing { get; set; }

    /// <summary>Called with an owned copy of each outgoing datagram for observation (even if it is dropped afterwards).</summary>
    public Action<byte[]>? OutgoingTap { get; set; }

    public double DropProbability { get; set; }
    public double DuplicateProbability { get; set; }
    public double ReorderProbability { get; set; }
    public int MaxDelayMs { get; set; }

    public long ActiveReceives => Volatile.Read(ref _activeReceives);
    public long PendingDeliveries => Volatile.Read(ref _pendingDeliveries);
    public long SentDatagrams => Interlocked.Read(ref _sentDatagrams);
    public long DroppedOutgoing => Interlocked.Read(ref _droppedOutgoing);
    public long DeliveredPackets => Interlocked.Read(ref _deliveredPackets);
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (IsDisposed) throw new ObjectDisposedException(nameof(SimulatedDatagramTransport));

        byte[] copy = datagram.ToArray();
        Interlocked.Increment(ref _sentDatagrams);
        OutgoingTap?.Invoke(copy);
        Func<byte[], bool>? filter = DropOutgoing;
        if (filter is not null && filter(copy))
        {
            Interlocked.Increment(ref _droppedOutgoing);
            return ValueTask.CompletedTask;
        }

        bool randomDrop;
        bool duplicate;
        int delayMs = 0;
        int duplicateDelayMs = 0;
        lock (_randomGate)
        {
            randomDrop = DropProbability > 0 && _random.NextDouble() < DropProbability;
            duplicate = DuplicateProbability > 0 && _random.NextDouble() < DuplicateProbability;
            bool delayed = ReorderProbability > 0 && _random.NextDouble() < ReorderProbability;
            if (delayed && MaxDelayMs > 0) delayMs = _random.Next(1, MaxDelayMs + 1);
            if (duplicate && MaxDelayMs > 0) duplicateDelayMs = _random.Next(0, MaxDelayMs + 1);
        }
        if (randomDrop)
        {
            Interlocked.Increment(ref _droppedOutgoing);
            return ValueTask.CompletedTask;
        }

        SimulatedDatagramTransport? peer = Peer;
        if (peer is not null && !peer.IsDisposed)
        {
            peer.OfferInbound(copy, delayMs);
            if (duplicate) peer.OfferInbound(copy.ToArray(), duplicateDelayMs);
        }
        return ValueTask.CompletedTask;
    }

    public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (IsDisposed) throw new ObjectDisposedException(nameof(SimulatedDatagramTransport));

        Interlocked.Increment(ref _activeReceives);
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
            while (true)
            {
                if (_inbound.Reader.TryRead(out byte[]? packet))
                {
                    int count = Math.Min(packet.Length, buffer.Length);
                    packet.AsSpan(0, count).CopyTo(buffer.Span);
                    return count;
                }
                if (!await _inbound.Reader.WaitToReadAsync(linked.Token))
                {
                    throw new OperationCanceledException("Transport disposed.", _disposeCts.Token);
                }
            }
        }
        finally
        {
            Interlocked.Decrement(ref _activeReceives);
        }
    }

    /// <summary>Inject a raw datagram directly into this endpoint's inbound queue, bypassing the peer.</summary>
    public void InjectInbound(ReadOnlySpan<byte> datagram)
    {
        if (IsDisposed) throw new ObjectDisposedException(nameof(SimulatedDatagramTransport));
        OfferInbound(datagram.ToArray(), 0);
    }

    private void OfferInbound(byte[] packet, int delayMs)
    {
        if (IsDisposed) return;
        if (delayMs <= 0)
        {
            if (_inbound.Writer.TryWrite(packet)) Interlocked.Increment(ref _deliveredPackets);
            return;
        }
        Interlocked.Increment(ref _pendingDeliveries);
        _ = DeliverDelayedAsync(packet, delayMs);
    }

    private async Task DeliverDelayedAsync(byte[] packet, int delayMs)
    {
        try
        {
            await Task.Delay(delayMs, _disposeCts.Token);
            if (!IsDisposed && _inbound.Writer.TryWrite(packet)) Interlocked.Increment(ref _deliveredPackets);
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        finally
        {
            Interlocked.Decrement(ref _pendingDeliveries);
        }
    }

    public async Task WaitForQuiescenceAsync(TimeSpan timeout)
    {
        var stopwatch = Stopwatch.StartNew();
        while (ActiveReceives != 0 || PendingDeliveries != 0)
        {
            if (stopwatch.Elapsed > timeout)
            {
                throw new XunitException($"Transport not quiescent after {timeout.TotalMilliseconds:0} ms: ActiveReceives={ActiveReceives}, PendingDeliveries={PendingDeliveries}.");
            }
            await Task.Delay(10);
        }
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _inbound.Writer.TryComplete();
            _disposeCts.Cancel();
        }
        return ValueTask.CompletedTask;
    }
}
