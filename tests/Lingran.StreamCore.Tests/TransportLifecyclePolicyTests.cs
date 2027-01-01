using System.Threading.Channels;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

/// <summary>
/// Regression coverage for FastTcp v2 style carriers: fair-capacity policy, bounded-queue send failures and
/// terminal peer aborts on closed-aware transports. Plain transports keep the legacy Brutal and retry behaviour.
/// </summary>
public sealed class TransportLifecyclePolicyTests
{
    private sealed class PlainSyncTransport : IStreamCoreDatagramTransport, IStreamCoreSyncSendTransport
    {
        private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>(
            new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
        public PlainSyncTransport? Peer;
        public volatile bool Full;
        public int RejectedSends;
        public int SyncSends;

        private void Deliver(ReadOnlySpan<byte> datagram)
        {
            Peer?._inbound.Writer.TryWrite(datagram.ToArray());
            Interlocked.Increment(ref SyncSends);
        }

        public void Send(ReadOnlySpan<byte> datagram)
        {
            if (Full)
            {
                Interlocked.Increment(ref RejectedSends);
                throw new InvalidOperationException("test send queue full");
            }
            Deliver(datagram);
        }

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Send(datagram.Span);
            return ValueTask.CompletedTask;
        }

        public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            byte[] datagram = await _inbound.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            if (datagram.Length > buffer.Length) throw new IOException("test transport datagram too large");
            datagram.CopyTo(buffer);
            return datagram.Length;
        }

        public ValueTask DisposeAsync()
        {
            _inbound.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class ClosedAwareTransport :
        IStreamCoreDatagramTransport, IStreamCoreSyncSendTransport,
        IStreamCoreClosedAwareTransport, IStreamCoreFairRateRequiredTransport
    {
        private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>(
            new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
        private int _closed;
        public ClosedAwareTransport? Peer;
        public int SyncSends;
        public bool IsClosed => Volatile.Read(ref _closed) != 0;

        private void Deliver(ReadOnlySpan<byte> datagram)
        {
            if (IsClosed) throw new IOException("test transport is closed");
            Peer?._inbound.Writer.TryWrite(datagram.ToArray());
            Interlocked.Increment(ref SyncSends);
        }

        public void Send(ReadOnlySpan<byte> datagram) => Deliver(datagram);

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Deliver(datagram.Span);
            return ValueTask.CompletedTask;
        }

        public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            try
            {
                byte[] datagram = await _inbound.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
                if (datagram.Length > buffer.Length) throw new IOException("test transport datagram too large");
                datagram.CopyTo(buffer);
                return datagram.Length;
            }
            catch (ChannelClosedException ex) when (IsClosed)
            {
                throw new IOException("test transport was reset by its peer", ex);
            }
        }

        public void AbortFromPeer()
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0) return;
            _inbound.Writer.TryComplete(new IOException("peer reset"));
        }

        public async ValueTask DisposeAsync()
        {
            Interlocked.Exchange(ref _closed, 1);
            _inbound.Writer.TryComplete();
            await Task.CompletedTask.ConfigureAwait(false);
        }
    }

    private static ProtocolConfig TestConfig(RateControlMode mode = RateControlMode.Fate, double brutalRateMbps = 0) => new()
    {
        AdaptiveParity = true,
        AdaptiveMaxBaseParityRows = 20,
        K = 64,
        SymbolBytes = 1400,
        TailFlushMs = 2,
        KeepAliveIntervalMs = 20,
        WarmupDurationMs = 60,
        ReportIntervalMs = 5,
        BurstPackets = 128,
        MaxSendBufferBytes = 4 << 20,
        MaxReceiveBufferBytes = 4 << 20,
        FlowWindowBytes = 32L << 20,
        CloseTimeoutMs = 50,
        RateControlMode = mode,
        BrutalRateMbps = brutalRateMbps,
    };

    [Fact]
    public async Task FairRatePolicy_AllowsFateAndBbrOnMarkedTransport_AndRejectsBrutal()
    {
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        foreach (RateControlMode mode in new[] { RateControlMode.Fate, RateControlMode.Bbr })
        {
            ProtocolConfig cfg = TestConfig(mode);
            await using var session = new StreamCoreDuplexSession(
                new ClosedAwareTransport(), new StreamCoreSessionContext(id, StreamCoreRole.Initiator), cfg);
            Assert.Equal(mode, session.Config.RateControlMode);
            Assert.True(StreamCoreFairRatePolicy.IsFairRateControlMode(mode));
        }

        ProtocolConfig brutal = TestConfig(RateControlMode.Brutal, 100);
        var rejectedTransport = new ClosedAwareTransport();
        var rejected = Assert.Throws<ArgumentException>(() => new StreamCoreDuplexSession(
            rejectedTransport, new StreamCoreSessionContext(id, StreamCoreRole.Initiator), brutal));
        Assert.Contains("Fate or Bbr", rejected.Message);
        await rejectedTransport.DisposeAsync();
        Assert.Throws<ArgumentException>(() => StreamCoreFairRatePolicy.EnsureFairCapacity(brutal));
        Assert.Throws<ArgumentNullException>(() => StreamCoreFairRatePolicy.EnsureFairCapacity(null!));

        // Non-marked transports (the legacy UDP/Brutal tests and sockets) keep the pre-v2 contract.
        await using var legacy = new StreamCoreDuplexSession(
            new PlainSyncTransport(), new StreamCoreSessionContext(id, StreamCoreRole.Initiator), brutal);
        Assert.Equal(RateControlMode.Brutal, legacy.Config.RateControlMode);
    }

    [Fact]
    public async Task SyncSendQueueFull_CountsSendError_AndSendLoopSurvivesToDeliverPayload()
    {
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        var clientTransport = new PlainSyncTransport { Full = true };
        var serverTransport = new PlainSyncTransport();
        clientTransport.Peer = serverTransport;
        serverTransport.Peer = clientTransport;
        ProtocolConfig cfg = TestConfig();
        await using var client = new StreamCoreDuplexSession(
            clientTransport, new StreamCoreSessionContext(id, StreamCoreRole.Initiator), cfg);
        await using var server = new StreamCoreDuplexSession(
            serverTransport, new StreamCoreSessionContext(id, StreamCoreRole.Responder), cfg);

        using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        while (client.GetStats().SendErrors == 0)
            await Task.Delay(10, wait.Token);
        Assert.True(clientTransport.RejectedSends > 0);

        clientTransport.Full = false;
        byte[] payload = TestSupport.MakePattern(7, 120_000);
        Task<byte[]> atServer = TestSupport.ReadToEndAsync(server.Stream, 15_000);
        await client.Stream.WriteAsync(payload, wait.Token);
        await client.Stream.CompleteWritingAsync(wait.Token);
        Assert.Equal(payload, await atServer.WaitAsync(TimeSpan.FromSeconds(15)));
        Assert.True(client.GetStats().SendErrors >= 1);
    }

    [Fact]
    public async Task ClosedAwareTransport_PeerAbort_FailsPendingReadAndLaterWrites_AndStopsRetrying()
    {
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        var transport = new ClosedAwareTransport();
        ProtocolConfig cfg = TestConfig();
        await using var session = new StreamCoreDuplexSession(
            transport, new StreamCoreSessionContext(id, StreamCoreRole.Initiator), cfg);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task<int> pendingRead = session.Stream.ReadAsync(new byte[64], cts.Token).AsTask();
        await Task.Delay(30);
        Assert.False(pendingRead.IsCompleted);

        transport.AbortFromPeer();
        await Assert.ThrowsAsync<IOException>(async () => await pendingRead.WaitAsync(TimeSpan.FromSeconds(5)));
        await Assert.ThrowsAsync<IOException>(async () => await session.Stream.WriteAsync(new byte[16], cts.Token));
        await Task.Delay(60);
        StreamCoreSessionStats stats = session.GetStats();
        Assert.Equal(1, stats.ReceiveErrors);
    }

    [Fact]
    public async Task ClosedAwareTransport_GracefulEnd_CompletesBothDirectionsWithoutTerminalFailure()
    {
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        var clientTransport = new ClosedAwareTransport();
        var serverTransport = new ClosedAwareTransport();
        clientTransport.Peer = serverTransport;
        serverTransport.Peer = clientTransport;
        ProtocolConfig cfg = TestConfig();
        await using var client = new StreamCoreDuplexSession(
            clientTransport, new StreamCoreSessionContext(id, StreamCoreRole.Initiator), cfg);
        await using var server = new StreamCoreDuplexSession(
            serverTransport, new StreamCoreSessionContext(id, StreamCoreRole.Responder), cfg);

        byte[] request = TestSupport.MakePattern(11, 80_000);
        byte[] response = TestSupport.MakePattern(12, 40_000);
        Task<byte[]> atServer = TestSupport.ReadToEndAsync(server.Stream, 15_000);
        Task<byte[]> atClient = TestSupport.ReadToEndAsync(client.Stream, 15_000);
        await client.Stream.WriteAsync(request);
        await client.Stream.CompleteWritingAsync();
        await server.Stream.WriteAsync(response);
        await server.Stream.CompleteWritingAsync();
        Assert.Equal(request, await atServer.WaitAsync(TimeSpan.FromSeconds(15)));
        Assert.Equal(response, await atClient.WaitAsync(TimeSpan.FromSeconds(15)));
        await Task.Delay(30);
        StreamCoreSessionStats clientStats = client.GetStats();
        StreamCoreSessionStats serverStats = server.GetStats();
        Assert.Equal(0, clientStats.ReceiveErrors);
        Assert.Equal(0, clientStats.SendErrors);
        Assert.Equal(0, serverStats.ReceiveErrors);
        Assert.Equal(0, serverStats.SendErrors);
    }
}
