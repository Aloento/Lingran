using System.Threading.Channels;

namespace Lingran.FastTcp.Transparent;

/// <summary>
/// Bonds the passive-open <see cref="FastTcpStack"/> to a raw-packet front end. Captured segments go in through
/// <see cref="ProcessIncoming"/>; emitted segments (SYN-ACK, data, ACK, FIN, RST) are published on
/// <see cref="OutboundPackets"/> for the platform channel to inject; established flows are published on
/// <see cref="AcceptAsync"/>.
/// </summary>
public sealed class FastTcpTransparentTerminator : IDisposable
{
    private readonly FastTcpStack _stack;
    private readonly FastTcpListener _listener;
    private readonly Channel<byte[]> _outbound = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
    {
        SingleWriter = false,
        SingleReader = true,
    });
    private int _disposed;

    public FastTcpTransparentTerminator(FastTcpOptions? options = null, Func<uint>? initialSequenceNumberFactory = null, Func<long>? monotonicNowMs = null)
    {
        _stack = new FastTcpStack(options, initialSequenceNumberFactory, monotonicNowMs);
        _stack.OnPacketSend = packet =>
        {
            // Invoked under the stack gate: only enqueue a copy and return.
            _ = _outbound.Writer.TryWrite(packet.ToArray());
        };
        _listener = _stack.ListenAny();
    }

    /// <summary>Complete IPv4/IPv6 packets emitted by the engine, to be injected by the platform channel.</summary>
    public ChannelReader<byte[]> OutboundPackets => _outbound.Reader;

    /// <summary>Feeds one intercepted complete IP packet to the engine (IPv4/IPv6, TCP only; others are counted/dropped).</summary>
    public void ProcessIncoming(ReadOnlyMemory<byte> rawPacket)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        _stack.ProcessIncoming(rawPacket);
    }

    /// <summary>Waits for the next fully established intercepted connection.</summary>
    public ValueTask<FastTcpClient> AcceptAsync(CancellationToken cancellationToken = default) => _listener.AcceptAsync(cancellationToken);

    /// <summary>Snapshot of the underlying stack's counters.</summary>
    public FastTcpStatistics GetStatistics() => _stack.GetStatistics();

    /// <summary>Point-in-time snapshots of live connections.</summary>
    public FastTcpConnectionSnapshot[] GetConnectionSnapshots() => _stack.GetConnectionSnapshots();

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _listener.Dispose();
        _stack.Dispose();
        _outbound.Writer.TryComplete();
    }
}
