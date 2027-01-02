using Lingran.FastTcp.Appearance;

namespace Lingran.FastTcp.Raw;

/// <summary>
/// Client raw-packet carrier. It composes a provider-neutral <see cref="IFastTcpPacketDevice"/> with the standard
/// OS-shaped pseudo-TCP appearance client: batch-received L3 packets are fed to the appearance client and emitted
/// packets are coalesced into device send batches. <see cref="ConnectAsync"/> completes the SYN/SYN-ACK handshake
/// and optional BootstrapToken appearance frame; the TLS 1.3/admission session composition is provided by
/// Lingran.StreamCore.Security.FastTcpRawTlsExtensions so this assembly stays free of a dependency on Auth/TLS.
/// The device is owned and disposed by this carrier.
/// </summary>
public sealed class FastTcpRawCarrier : IAsyncDisposable
{
    private sealed class PumpPacketSink(FastTcpRawDevicePump pump) : IFastTcpPacketSink
    {
        public void Send(ReadOnlySpan<byte> packet) => pump.Enqueue(packet);
    }

    private readonly FastTcpAppearanceClient _client;
    private readonly FastTcpRawDevicePump _pump;
    private readonly FastTcpAppearanceClientOptions _options;
    private int _disposed;

    public FastTcpRawCarrier(IFastTcpPacketDevice device, FastTcpAppearanceClientOptions options,
        int receiveBatchSize = 32, int sendBatchSize = 32, int outboundCapacity = 4096)
    {
        ArgumentNullException.ThrowIfNull(device);
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _pump = new FastTcpRawDevicePump(device, OnPacket, receiveBatchSize, sendBatchSize, outboundCapacity);
        try
        {
            _client = new FastTcpAppearanceClient(options, new PumpPacketSink(_pump));
            _pump.Start();
        }
        catch
        {
            _pump.DisposeAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
    }

    public FastTcpAppearanceClient Client => _client;
    public FastTcpAppearanceClientOptions Options => _options;
    public long PacketsReceived => _pump.PacketsReceived;
    public long PacketsSent => _pump.PacketsSent;
    public long BytesReceived => _pump.BytesReceived;
    public long BytesSent => _pump.BytesSent;
    public long ReceiveBatches => _pump.ReceiveBatches;
    public long SendBatches => _pump.SendBatches;
    public long ReceiveFailures => _pump.ReceiveFailures;
    public long SendFailures => _pump.SendFailures;
    public long OutboundDroppedPackets => _pump.OutboundDroppedPackets;
    public Exception? LastPumpError => _pump.LastError;

    private void OnPacket(FastTcpRawPacket packet) => _client.ProcessIncomingPacket(packet.Data, packet.Loopback);

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    /// <summary>Opens one appearance transport (SYN/SYN-ACK and optional BootstrapToken frame) over the raw device.</summary>
    public ValueTask<FastTcpAppearanceSessionTransport> ConnectAsync(ushort localPort = 0, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        return _client.ConnectAsync(localPort, cancellationToken);
    }

    /// <summary>Opens one appearance transport carrying an explicit per-flow bootstrap token (null sends none).</summary>
    public ValueTask<FastTcpAppearanceSessionTransport> ConnectWithBootstrapTokenAsync(
        ushort localPort, string? bootstrapToken, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        return _client.ConnectWithBootstrapTokenAsync(localPort, bootstrapToken, cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { await _client.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        await _pump.DisposeAsync().ConfigureAwait(false);
    }
}
