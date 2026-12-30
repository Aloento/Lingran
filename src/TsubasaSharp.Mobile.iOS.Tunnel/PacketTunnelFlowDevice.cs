using System.Threading.Channels;
using Foundation;
using NetworkExtension;
using TsubasaSharp.L3;
using TsubasaSharp.Mobile.iOS.Core;

namespace TsubasaSharp.Mobile.iOS.Tunnel;

/// <summary>
/// Single-packet <see cref="IL3TunDevice"/> over an iOS NetworkExtension <see cref="NEPacketTunnelFlow"/>.
/// iOS never exposes a raw TUN file descriptor, so packets are pulled with one outstanding
/// ReadPackets callback at a time, copied into a bounded packet queue (at most
/// <see cref="MaxBufferedPackets"/> packets; the pump awaits capacity to apply backpressure), and
/// written back with WritePackets. ReadPacketAsync returns exactly one complete packet (or 0 after disposal), and
/// packets larger than the caller's buffer are rejected rather than truncated. There is no API to
/// cancel a pending ReadPackets callback: Dispose completes the queue, unblocks the pump, and ignores
/// any callback that arrives later. The wrapper never reports a packet-flow failure as success.
/// </summary>
public sealed class PacketTunnelFlowDevice : IL3TunDevice
{
    /// <summary>Maximum packets buffered between NEPacketTunnelFlow.ReadPackets and the L3 client.</summary>
    public const int MaxBufferedPackets = 64;

    private readonly NEPacketTunnelFlow _flow;
    private readonly Channel<byte[]> _inbound = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(MaxBufferedPackets)
    {
        SingleReader = true,
        SingleWriter = true,
        FullMode = BoundedChannelFullMode.Wait,
        AllowSynchronousContinuations = false,
    });
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private readonly object _pendingLock = new();
    private TaskCompletionSource<NEPacketTunnelFlowReadResult?>? _pendingRead;
    private Task? _pump;
    private int _disposed;
    private int _pumpStarted;

    /// <summary>Wraps a live packet flow for a plan whose MTU has already been validated.</summary>
    public PacketTunnelFlowDevice(NEPacketTunnelFlow flow, int mtu)
    {
        ArgumentNullException.ThrowIfNull(flow);
        if (mtu is < 1280 or > 1500)
            throw new ArgumentOutOfRangeException(nameof(mtu), "The packet-tunnel MTU must be between 1280 and 1500.");
        _flow = flow;
        Mtu = mtu;
    }

    /// <inheritdoc />
    public string Name => "ne-packet-tunnel";

    /// <inheritdoc />
    public int Mtu { get; }

    /// <summary>Whether the wrapper has stopped accepting reads and writes.</summary>
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    /// <summary>Diagnostic only: packets read from NetworkExtension and not yet consumed by the L3 client.</summary>
    public int BufferedPacketCount => _inbound.Reader.Count;

    /// <inheritdoc />
    public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty || IsDisposed) return 0;
        cancellationToken.ThrowIfCancellationRequested();
        EnsurePumpStarted();
        try
        {
            while (await _inbound.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                if (!_inbound.Reader.TryRead(out byte[]? packet)) continue;
                if (IsDisposed) return 0;
                if (packet.Length > buffer.Length)
                    throw new IOException($"A {packet.Length}-byte packet from NEPacketTunnelFlow does not fit the {buffer.Length}-byte L3 read buffer.");
                packet.AsSpan().CopyTo(buffer.Span);
                return packet.Length;
            }
            return 0;
        }
        catch (ChannelClosedException ex) when (ex.InnerException is not null)
        {
            // Preserve the packet-flow failure instead of reporting it as an empty, healthy tunnel.
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ex.InnerException).Throw();
            throw;
        }
    }

    /// <inheritdoc />
    public async ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (packet.IsEmpty) return;
        // Validate the IPv4/IPv6 header before touching NetworkExtension; only complete packets are legal.
        int family = IosPacketProtocol.GetDarwinAddressFamily(packet.Span);
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            using NSData data = NSData.FromArray(packet.ToArray());
            NSNumber protocol = family;
            if (!_flow.WritePackets([data], [protocol]))
                throw new IOException("NEPacketTunnelFlow.WritePackets rejected an outbound IP packet.");
        }
        finally
        {
            _writeGate.Release();
        }
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return ValueTask.CompletedTask;
        TaskCompletionSource<NEPacketTunnelFlowReadResult?>? pending;
        lock (_pendingLock)
        {
            pending = _pendingRead;
            _pendingRead = null;
        }
        // There is no native cancel for ReadPackets. Release our pump and ignore any late callback.
        pending?.TrySetResult(null);
        _inbound.Writer.TryComplete();
        return ValueTask.CompletedTask;
    }

    private void EnsurePumpStarted()
    {
        if (Interlocked.Exchange(ref _pumpStarted, 1) != 0) return;
        _pump = Task.Run(PumpAsync);
    }

    private async Task PumpAsync()
    {
        try
        {
            while (!IsDisposed)
            {
                var completion = new TaskCompletionSource<NEPacketTunnelFlowReadResult?>(
                    TaskCreationOptions.RunContinuationsAsynchronously);
                lock (_pendingLock) _pendingRead = completion;
                try
                {
                    _flow.ReadPackets((packets, protocols) =>
                        completion.TrySetResult(new NEPacketTunnelFlowReadResult(packets, protocols)));
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    completion.TrySetException(exception);
                }
                NEPacketTunnelFlowReadResult? batch = await completion.Task.ConfigureAwait(false);
                lock (_pendingLock)
                {
                    if (ReferenceEquals(_pendingRead, completion)) _pendingRead = null;
                }
                if (batch is null || IsDisposed) break;
                NSData[] packets = batch.Packets;
                NSNumber[] protocols = batch.Protocols;
                if (packets is null || protocols is null || packets.Length != protocols.Length)
                    throw new IOException("NEPacketTunnelFlow returned a malformed packet batch.");
                for (int i = 0; i < packets.Length; i++)
                {
                    if (IsDisposed) break;
                    NSData? packet = packets[i];
                    NSNumber? protocol = protocols[i];
                    if (packet is null || protocol is null)
                        throw new IOException("NEPacketTunnelFlow returned a null packet or protocol.");
                    byte[] bytes = packet.ToArray();
                    int expectedFamily = IosPacketProtocol.GetDarwinAddressFamily(bytes);
                    if (protocol.Int32Value != expectedFamily)
                        throw new IOException($"NEPacketTunnelFlow protocol {protocol.Int32Value} does not match the IP header family {expectedFamily}.");
                    // Bounded channel: awaiting capacity backpressures ReadPackets instead of
                    // growing memory without bound when the consumer stalls. Disposal completes
                    // the writer, which ends this wait with ChannelClosedException.
                    await _inbound.Writer.WriteAsync(bytes).ConfigureAwait(false);
                }
            }
        }
        catch (ChannelClosedException) when (IsDisposed)
        {
            return;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            _inbound.Writer.TryComplete(exception);
            return;
        }
        _inbound.Writer.TryComplete();
    }
}