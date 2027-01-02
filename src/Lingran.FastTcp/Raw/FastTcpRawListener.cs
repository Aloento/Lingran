using Lingran.FastTcp.Appearance;
using Lingran.StreamCore;

namespace Lingran.FastTcp.Raw;

/// <summary>
/// Server raw-packet listener. It composes a provider-neutral <see cref="IFastTcpPacketDevice"/> with
/// <see cref="FastTcpStreamCoreServer"/>: batch-received L3 packets go to the appearance/StreamCore handshake
/// server and emitted packets are coalesced into device send batches. Unauthenticated or replayed traffic continues
/// to the configured real cover backend through the standard appearance server. The TLS 1.3/admission session
/// composition is provided by Lingran.StreamCore.Security.FastTcpRawTlsExtensions. The device is owned and disposed here.
/// </summary>
public sealed class FastTcpRawListener : IAsyncDisposable
{
    private sealed class PumpPacketSink(FastTcpRawDevicePump pump) : IFastTcpPacketSink
    {
        public void Send(ReadOnlySpan<byte> packet) => pump.Enqueue(packet);
    }

    private readonly FastTcpStreamCoreServer _server;
    private readonly FastTcpRawDevicePump _pump;
    private readonly FastTcpAppearanceServerOptions _options;
    private int _disposed;

    public FastTcpRawListener(IFastTcpPacketDevice device, FastTcpAppearanceServerOptions options,
        ProtocolConfig? protocolConfig = null, StreamCoreHandshakeServerOptions? handshakeOptions = null,
        int receiveBatchSize = 32, int sendBatchSize = 32, int outboundCapacity = 4096)
    {
        ArgumentNullException.ThrowIfNull(device);
        ArgumentNullException.ThrowIfNull(options);
        if (options.EnableTlsRecordLook && protocolConfig is null)
            throw new ArgumentException("A ProtocolConfig built through CreateSessionProtocolConfig is required when the TLS record look is enabled.", nameof(protocolConfig));
        _options = options;
        _pump = new FastTcpRawDevicePump(device, OnPacket, receiveBatchSize, sendBatchSize, outboundCapacity);
        try
        {
            _server = new FastTcpStreamCoreServer(options, new PumpPacketSink(_pump), handshakeOptions, protocolConfig);
            _pump.Start();
        }
        catch
        {
            _pump.DisposeAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
    }

    public FastTcpStreamCoreServer Server => _server;
    public FastTcpAppearanceServer Appearance => _server.Appearance;
    public FastTcpAppearanceServerOptions Options => _options;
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

    private void OnPacket(FastTcpRawPacket packet) => _server.ProcessIncomingPacket(packet.Data, packet.Loopback);

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    /// <summary>Accepts the next StreamCore-handshaken appearance session (before TLS 1.3/StreamCore admission).</summary>
    public ValueTask<FastTcpStreamCoreAcceptedSession> AcceptAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        return _server.AcceptAsync(cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { await _server.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        await _pump.DisposeAsync().ConfigureAwait(false);
    }
}
