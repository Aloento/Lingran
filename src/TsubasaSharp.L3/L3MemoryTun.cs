using System.Threading.Channels;

namespace TsubasaSharp.L3;

/// <summary>
/// Bounded in-memory TUN replacement for M1 loopback tests and protocol-level harnesses.
/// Inbound packets simulate kernel-originated TUN reads; outbound writes are recorded for
/// assertions. It is not a production device and has no OS routing or offload behavior.
/// </summary>
public sealed class L3MemoryTun : IL3TunDevice
{
    private readonly Channel<byte[]> _inbound;
    private readonly Channel<byte[]> _outbound = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
    {
        SingleReader = false,
        SingleWriter = false,
    });
    private long _inboundEnqueued;
    private long _inboundDropped;
    private long _outboundWritten;
    private int _closed;

    public L3MemoryTun(string name = "l3-memory", int mtu = L3Protocol.DefaultMtu, int inboundQueueCapacity = 64)
    {
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("A TUN name is required.", nameof(name));
        ArgumentOutOfRangeException.ThrowIfLessThan(mtu, L3Protocol.MinMtu);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(mtu, L3Protocol.MaxMtu);
        ArgumentOutOfRangeException.ThrowIfLessThan(inboundQueueCapacity, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(inboundQueueCapacity, 65536);
        Name = name;
        Mtu = mtu;
        _inbound = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(inboundQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
    }

    public string Name { get; }
    public int Mtu { get; }
    public bool IsClosed => Volatile.Read(ref _closed) != 0;
    public long InboundEnqueued => Interlocked.Read(ref _inboundEnqueued);
    public long InboundDropped => Interlocked.Read(ref _inboundDropped);
    public long OutboundWritten => Interlocked.Read(ref _outboundWritten);
    public int PendingInbound => _inbound.Reader.Count;
    public int PendingOutbound => _outbound.Reader.Count;

    /// <summary>Simulates a kernel-originated read. Returns false when the bounded queue is full or the device is closed.</summary>
    public bool EnqueueInbound(ReadOnlySpan<byte> packet)
    {
        ObjectDisposedException.ThrowIf(IsClosed, this);
        if (packet.IsEmpty || packet.Length > Mtu)
            throw new ArgumentException("A TUN packet must contain 1..Mtu bytes.", nameof(packet));
        if (!_inbound.Writer.TryWrite(packet.ToArray()))
        {
            Interlocked.Increment(ref _inboundDropped);
            return false;
        }
        Interlocked.Increment(ref _inboundEnqueued);
        return true;
    }

    /// <summary>Simulates the device going away: pending and future reads return 0.</summary>
    public void CompleteInbound() => _inbound.Writer.TryComplete();

    public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        while (true)
        {
            ObjectDisposedException.ThrowIf(IsClosed, this);
            byte[] packet;
            try
            {
                packet = await _inbound.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException)
            {
                return 0;
            }
            if (packet.Length > buffer.Length)
            {
                Interlocked.Increment(ref _inboundDropped);
                continue;
            }
            packet.CopyTo(buffer);
            return packet.Length;
        }
    }

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(IsClosed, this);
        if (packet.IsEmpty || packet.Length > Mtu)
            throw new ArgumentException("A TUN packet must contain 1..Mtu bytes.", nameof(packet));
        _outbound.Writer.TryWrite(packet.ToArray());
        Interlocked.Increment(ref _outboundWritten);
        return ValueTask.CompletedTask;
    }

    /// <summary>Reads the next packet written to the simulated TUN.</summary>
    public ValueTask<byte[]> ReadOutboundAsync(CancellationToken cancellationToken = default) =>
        _outbound.Reader.ReadAsync(cancellationToken);

    public bool TryReadOutbound(out byte[]? packet) => _outbound.Reader.TryRead(out packet);

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _closed, 1) == 0)
        {
            _inbound.Writer.TryComplete();
            _outbound.Writer.TryComplete();
        }
        return ValueTask.CompletedTask;
    }
}
