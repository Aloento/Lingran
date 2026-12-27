using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

/// <summary>Test decorator recording every wire accepted by the transport and offering an authenticated-bypass replay hook.</summary>
internal sealed class RecordingCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
{
    private readonly MemoryCarrier _inner;
    public RecordingCarrier(MemoryCarrier inner) => _inner = inner;
    public ConcurrentQueue<byte[]> Sent { get; } = new();
    public string Name => "record-" + _inner.Name;
    public bool IsOpen => _inner.IsOpen;
    public IPEndPoint LocalEndPoint => _inner.LocalEndPoint;
    public IPEndPoint? RemoteEndPoint => _inner.RemoteEndPoint;
    public TransportCarrierKind Kind => _inner.Kind;
    public event Action<ReadOnlyMemory<byte>>? DatagramReceived
    {
        add => _inner.DatagramReceived += value;
        remove => _inner.DatagramReceived -= value;
    }
    public event Action<Exception?>? Closed
    {
        add => _inner.Closed += value;
        remove => _inner.Closed -= value;
    }
    public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!_inner.IsOpen) throw new ObjectDisposedException(Name);
        Sent.Enqueue(wire.ToArray());
        return _inner.SendAsync(wire, cancellationToken);
    }
    public Task SendRawAsync(byte[] wire) => _inner.SendAsync(wire).AsTask();
    public ValueTask DisposeAsync() => _inner.DisposeAsync();
}

public sealed class RestTests
{
    private static (TransportNegotiatedSession Client, TransportNegotiatedSession Server) Pair(uint sessionId, byte keyFill = 0x61)
    {
        byte[] c2s = Enumerable.Repeat(keyFill, 32).ToArray();
        byte[] s2c = Enumerable.Repeat((byte)(keyFill + 1), 32).ToArray();
        return (new TransportNegotiatedSession(sessionId, isClient: true, LatestCapabilities.Offered, c2s, s2c),
            new TransportNegotiatedSession(sessionId, isClient: false, LatestCapabilities.Offered, c2s, s2c));
    }

    [Fact]
    public async Task Rest_ClientAndServerSuspend_ResumeExistingSessionOnFreshCarrier_AndRejectPreRestReplay()
    {
        var serverOptions = new TransportOptions
        {
            Psk = TestSupport.Psk, UdpListenerEnabled = false, ReorderHold = TimeSpan.FromMilliseconds(10),
            RestRetention = TimeSpan.FromSeconds(10), MaxSessions = 1,
        };
        await using var server = new UdpTransportServer(serverOptions);
        await server.StartAsync();
        var received = new ConcurrentQueue<ServerDatagram>();
        server.DatagramReceived += d => { received.Enqueue(d); _ = server.SendAsync(d.SessionId, d.Datagram.Payload); };
        var closedSessions = new ConcurrentQueue<SessionEnded>();
        server.SessionClosed += e => closedSessions.Enqueue(e);
        var serverRestEvents = new ConcurrentQueue<ServerRestStatus>();
        server.RestStateChanged += s => serverRestEvents.Enqueue(s);
        var clientRestEvents = new ConcurrentQueue<TransportRestStatus>();

        (MemoryCarrier clientMemory0, MemoryCarrier serverMemory0) = MemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp, TransportCarrierKind.FakeTcp);
        var clientWire0 = new RecordingCarrier(clientMemory0);
        await server.AcceptCarrierAsync(serverMemory0, TransportCarrierKind.FakeTcp);
        var clientOptions = new TransportOptions
        {
            Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(10), RestRetention = TimeSpan.FromSeconds(10),
            InnerPrefixes = new[]
            {
                new InnerPrefix(IPAddress.Parse("10.9.0.2"), 32),
                new InnerPrefix(IPAddress.Parse("2001:db8:9::2"), 128),
            },
        };
        await using var client = new UdpTransportClient(clientWire0, new IPEndPoint(IPAddress.Loopback, 44300), clientOptions);
        client.RestStateChanged += s => clientRestEvents.Enqueue(s);
        var echoes = new ConcurrentQueue<RawIpDatagram>();
        var echoSignal = new SemaphoreSlim(0, 100);
        client.DatagramReceived += d => { echoes.Enqueue(d); echoSignal.Release(); };
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(15));

        byte[] first = TestSupport.V4("10.9.0.2", "198.51.100.7", 90, 0x11);
        await client.SendAsync(first);
        Assert.True(await echoSignal.WaitAsync(TimeSpan.FromSeconds(8)), "initial raw-IP echo before rest");
        Assert.True(echoes.TryPeek(out RawIpDatagram? firstEcho));
        Assert.Equal(first, firstEcho.Payload);
        uint sessionId = client.SessionId;
        Assert.Equal(sessionId, Assert.Single(server.Sessions).SessionId);
        ulong capabilities = client.NegotiatedCapabilities;
        long completedClient = client.Statistics.HandshakesCompleted;
        long completedServer = server.Statistics.HandshakesCompleted;
        long dataClientBefore = client.Statistics.DataFramesSent;
        long dataServerBefore = server.Statistics.DataFramesReceived;
        byte[][] oldWires = clientWire0.Sent
            .Where(w => w.Length >= 4 && BinaryPrimitives.ReadUInt32BigEndian(w) == sessionId).ToArray();
        Assert.NotEmpty(oldWires);
        TransportPathStatistics path0ClientBefore = client.PathStatistics.Single(p => p.Path == 0);
        TransportPathStatistics path0ServerBefore = server.GetPathStatistics(sessionId, 0) ?? throw new InvalidOperationException("server path 0 statistics missing");
        Assert.True(path0ClientBefore.SentPackets > 0);
        Assert.True(path0ServerBefore.ReceivedPackets > 0);

        TransportRestStatus rested = await client.SuspendAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(TransportRestState.Resting, rested.State);
        Assert.Equal(sessionId, rested.SessionId);
        Assert.NotNull(rested.UntilUtc);
        Assert.True(rested.UntilUtc > rested.SinceUtc);
        Assert.True(client.IsResting);
        Assert.False(client.IsEstablished);
        Assert.False(clientWire0.IsOpen);
        Assert.Empty(client.GetActivePaths());
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SendAsync(first));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SendPayloadAsync(new byte[] { 1, 2, 3 }, 0));

        ServerRestStatus serverRested = await server.RetainSessionAsync(sessionId, TimeSpan.FromSeconds(10));
        Assert.Equal(TransportRestState.Resting, serverRested.State);
        Assert.Equal("", serverRested.PeerName);
        Assert.True(server.HasSession(sessionId), "resting sessions are still known to a look Here predicate");
        Assert.True(server.IsSessionResting(sessionId));
        Assert.Equal(1, server.ActiveSessionCount);
        Assert.Equal(1, server.RestingSessionCount);
        Assert.Empty(server.GetActivePaths(sessionId));
        Assert.Equal(TransportRestState.Resting, server.GetRestStatus(sessionId)!.State);
        await TestSupport.WaitUntilAsync(() => !serverMemory0.IsOpen, TimeSpan.FromSeconds(5), "server disposes carriers detached by rest");

        TransportCounters clientAsleep = client.Statistics, serverAsleep = server.Statistics;
        await Task.Delay(180);
        Assert.Equal(clientAsleep.DatagramsSent, client.Statistics.DatagramsSent);
        Assert.Equal(serverAsleep.DatagramsSent, server.Statistics.DatagramsSent);
        Assert.Equal(1, server.ActiveSessionCount);
        Assert.Empty(closedSessions);

        (MemoryCarrier clientMemory1, MemoryCarrier serverMemory1) = MemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp, TransportCarrierKind.FakeTcp);
        var clientWire1 = new RecordingCarrier(clientMemory1);
        ServerSessionInfo resumedInfo = await server.ResumeCarrierAsync(sessionId, 1, serverMemory1, TransportCarrierKind.FakeTcp);
        TransportRestStatus resumed = await client.ResumeCarrierAsync(1, clientWire1, TransportCarrierKind.FakeTcp);
        Assert.Equal(TransportRestState.Resumed, resumed.State);
        Assert.Equal(sessionId, resumed.SessionId);
        Assert.Null(resumed.UntilUtc);
        Assert.Equal(sessionId, resumedInfo.SessionId);
        Assert.Equal(TransportRestState.Resumed, server.GetRestStatus(sessionId)!.State);
        Assert.False(server.IsSessionResting(sessionId));
        Assert.False(client.IsResting);
        Assert.True(client.IsEstablished);
        Assert.Equal(new byte[] { 1 }, client.GetActivePaths().ToArray());
        Assert.Equal(new byte[] { 1 }, server.GetActivePaths(sessionId).ToArray());
        TransportPathStatistics path0ClientAfter = client.PathStatistics.Single(p => p.Path == 0);
        Assert.False(path0ClientAfter.Enabled, "the old carrier path is not silently re-enabled by rest");
        Assert.True(path0ClientAfter.SentPackets >= path0ClientBefore.SentPackets, "measured send-side path state survives rest");
        Assert.True((server.GetPathStatistics(sessionId, 0)?.ReceivedPackets ?? 0) >= path0ServerBefore.ReceivedPackets,
            "measured receive-side path state survives rest");
        Assert.Equal(capabilities, client.NegotiatedCapabilities);
        Assert.Equal(capabilities, server.GetNegotiatedCapabilities(sessionId));
        Assert.Equal(completedClient, client.Statistics.HandshakesCompleted);
        Assert.Equal(completedServer, server.Statistics.HandshakesCompleted);
        Assert.Equal(1, server.Statistics.SessionsAccepted);
        Assert.Equal(1, server.ActiveSessionCount);
        Assert.Equal(0, server.RestingSessionCount);
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SendPayloadAsync(new byte[] { 1, 2, 3 }, 0));
        Assert.Equal(new[] { TransportRestState.Resting, TransportRestState.Resumed }, clientRestEvents.Select(e => e.State).ToArray());
        await TestSupport.WaitUntilAsync(() => serverRestEvents.Count >= 2, TimeSpan.FromSeconds(3), "server rest transitions");
        Assert.Equal(new[] { TransportRestState.Resting, TransportRestState.Resumed }, serverRestEvents.Select(e => e.State).ToArray());

        int echoCount = echoes.Count;
        byte[] second = TestSupport.V6("2001:db8:9::2", "2001:4860:4860::8888", 80, 0x22);
        await client.SendAsync(second);
        await TestSupport.WaitUntilAsync(() => echoes.Count > echoCount, TimeSpan.FromSeconds(8), "echo through fresh resumed carrier");
        Assert.Equal(second, echoes.Last().Payload);
        Assert.True(client.Statistics.DataFramesSent > dataClientBefore, "same session counters continue after resume");
        Assert.True(server.Statistics.DataFramesReceived > dataServerBefore);
        Assert.True(client.Statistics.DataFramesSent < dataClientBefore + 50, "no new session/handshake was introduced");
        Assert.True((server.GetPathStatistics(sessionId, 1)?.ReceivedPackets ?? 0) > 0);

        long replayBefore = server.Statistics.ReplayRejected;
        int receivedBeforeReplay = received.Count;
        int echoesBeforeReplay = echoes.Count;
        foreach (byte[] oldWire in oldWires) await clientWire1.SendRawAsync(oldWire);
        await TestSupport.WaitUntilAsync(() => server.Statistics.ReplayRejected > replayBefore, TimeSpan.FromSeconds(5), "replayed pre-rest wire is rejected");
        await Task.Delay(120);
        Assert.Equal(receivedBeforeReplay, received.Count);
        Assert.Equal(echoesBeforeReplay, echoes.Count);
        Assert.Empty(closedSessions);
    }

    [Fact]
    public async Task Rest_ServerRetainsOnCarrierLoss_EnforcesRetainedCapacity_AndExpiresRestingSession()
    {
        var options = new TransportOptions
        {
            Psk = TestSupport.Psk, UdpListenerEnabled = false, ReorderHold = TimeSpan.FromMilliseconds(10),
            RestRetention = TimeSpan.FromSeconds(5), MaxRetainedSessions = 1, MaxSessions = 2,
        };
        await using var server = new UdpTransportServer(options);
        var ended = new ConcurrentQueue<SessionEnded>();
        var restEvents = new ConcurrentQueue<ServerRestStatus>();
        server.SessionClosed += e => ended.Enqueue(e);
        server.RestStateChanged += s => restEvents.Enqueue(s);
        await server.StartAsync();

        (_, TransportNegotiatedSession aServer) = Pair(0x41000001, 0x61);
        (_, TransportNegotiatedSession bServer) = Pair(0x41000002, 0x63);
        (MemoryCarrier aClient, MemoryCarrier aCarrier) = MemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp, TransportCarrierKind.FakeTcp);
        (MemoryCarrier bClient, MemoryCarrier bCarrier) = MemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp, TransportCarrierKind.FakeTcp);
        await server.AdoptSessionAsync(aServer, TestSupport.Psk, aCarrier, TransportCarrierKind.FakeTcp);
        await server.AdoptSessionAsync(bServer, TestSupport.Psk, bCarrier, TransportCarrierKind.FakeTcp);
        Assert.Equal(2, server.ActiveSessionCount);
        Assert.Equal(0, server.RestingSessionCount);

        // Closing the server-owned carrier directly triggers the automatic retention path synchronously.
        aCarrier.Close();
        ServerRestStatus? automatic = server.GetRestStatus(0x41000001);
        Assert.NotNull(automatic);
        Assert.Equal(TransportRestState.Resting, automatic.State);
        Assert.NotNull(automatic.UntilUtc);
        Assert.True(server.HasSession(0x41000001));
        Assert.True(server.IsSessionResting(0x41000001));
        Assert.Equal(2, server.ActiveSessionCount);
        Assert.Equal(1, server.RestingSessionCount);
        Assert.Empty(server.GetActivePaths(0x41000001));
        Assert.Empty(ended);
        await TestSupport.WaitUntilAsync(() => !aCarrier.IsOpen, TimeSpan.FromSeconds(3), "auto-rest retires its carrier");

        ServerRestStatus restingB = await server.RetainSessionAsync(0x41000002, TimeSpan.FromMilliseconds(400));
        Assert.Equal(TransportRestState.Resting, restingB.State);
        Assert.False(server.HasSession(0x41000001), "oldest resting session is evicted at MaxRetainedSessions");
        Assert.True(server.HasSession(0x41000002));
        Assert.Equal(1, server.ActiveSessionCount);
        Assert.Equal(1, server.RestingSessionCount);
        Assert.Contains(ended, e => e.SessionId == 0x41000001 && e.Reason == "rest retention capacity exceeded");
        Assert.Contains(restEvents, e => e.SessionId == 0x41000001 && e.State == TransportRestState.Expired);
        await TestSupport.WaitUntilAsync(() => !bCarrier.IsOpen, TimeSpan.FromSeconds(3), "explicit rest retires its carrier");

        await TestSupport.WaitUntilAsync(() => !server.HasSession(0x41000002), TimeSpan.FromSeconds(5), "retention expiry removes the session");
        Assert.Equal(0, server.ActiveSessionCount);
        Assert.Equal(0, server.RestingSessionCount);
        Assert.Null(server.GetRestStatus(0x41000002));
        Assert.Contains(ended, e => e.SessionId == 0x41000002 && e.Reason == "rest retention expired");
        Assert.Contains(restEvents, e => e.SessionId == 0x41000002 && e.State == TransportRestState.Expired);
        Assert.Equal(new[] { TransportRestState.Resting, TransportRestState.Expired },
            restEvents.Where(e => e.SessionId == 0x41000001).Select(e => e.State).ToArray());
        Assert.Equal(new[] { TransportRestState.Resting, TransportRestState.Expired },
            restEvents.Where(e => e.SessionId == 0x41000002).Select(e => e.State).ToArray());
        await aClient.DisposeAsync();
        await bClient.DisposeAsync();
    }

    [Fact]
    public async Task Rest_ServerWithoutCarrierRetention_StillClosesOnLastCarrierLoss()
    {
        var options = new TransportOptions
        {
            Psk = TestSupport.Psk, UdpListenerEnabled = false, RestOnCarrierLoss = false,
            ReorderHold = TimeSpan.FromMilliseconds(10), RestRetention = TimeSpan.FromSeconds(5),
        };
        await using var server = new UdpTransportServer(options);
        var ended = new ConcurrentQueue<SessionEnded>();
        server.SessionClosed += e => ended.Enqueue(e);
        await server.StartAsync();
        (_, TransportNegotiatedSession negotiated) = Pair(0x42000001, 0x65);
        (MemoryCarrier peer, MemoryCarrier carrier) = MemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp, TransportCarrierKind.FakeTcp);
        await server.AdoptSessionAsync(negotiated, TestSupport.Psk, carrier, TransportCarrierKind.FakeTcp);
        carrier.Close();
        Assert.False(server.HasSession(0x42000001));
        Assert.Equal(0, server.ActiveSessionCount);
        Assert.Equal(0, server.RestingSessionCount);
        Assert.Contains(ended, e => e.SessionId == 0x42000001 && e.Reason == "all session carriers closed");
        await peer.DisposeAsync();
    }

    [Fact]
    public async Task Rest_ClientRetentionExpiry_EmitsExpiredAndFaultsCompletion()
    {
        var serverOptions = new TransportOptions { Psk = TestSupport.Psk, UdpListenerEnabled = false, ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(serverOptions);
        server.DatagramReceived += d => { _ = server.SendAsync(d.SessionId, d.Datagram.Payload); };
        await server.StartAsync();
        (MemoryCarrier clientMemory, MemoryCarrier serverMemory) = MemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp, TransportCarrierKind.FakeTcp);
        await server.AcceptCarrierAsync(serverMemory, TransportCarrierKind.FakeTcp);
        var events = new ConcurrentQueue<TransportRestStatus>();
        var cursor = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        var clientOptions = new TransportOptions
        {
            Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(10), RestRetention = TimeSpan.FromSeconds(30),
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("10.9.0.2"), 32) },
        };
        await using var client = new UdpTransportClient(clientMemory, new IPEndPoint(IPAddress.Loopback, 44301), clientOptions);
        client.RestStateChanged += s => events.Enqueue(s);
        client.DatagramReceived += d => cursor.TrySetResult(d);
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(15));
        byte[] packet = TestSupport.V4("10.9.0.2", "198.51.100.8", 64);
        await client.SendAsync(packet);
        Assert.Equal(packet, (await TestSupport.WithTimeout(cursor.Task)).Payload);
        uint sessionId = client.SessionId;
        TransportRestStatus rested = await client.SuspendAsync(TimeSpan.FromMilliseconds(250));
        Assert.Equal(TransportRestState.Resting, rested.State);
        await server.RetainSessionAsync(sessionId, TimeSpan.FromSeconds(10));
        await TestSupport.WaitUntilAsync(() => client.RestStatus.State == TransportRestState.Expired, TimeSpan.FromSeconds(5), "client rest retention expiry");
        await TestSupport.WaitUntilAsync(() => events.Count >= 2, TimeSpan.FromSeconds(3), "client expiry callback after the lock is released");
        Assert.False(client.IsResting);
        Assert.False(client.IsEstablished);
        Assert.Equal(sessionId, client.RestStatus.SessionId);
        Assert.Equal(new[] { TransportRestState.Resting, TransportRestState.Expired }, events.Select(e => e.State).ToArray());
        Exception failure = await Assert.ThrowsAnyAsync<Exception>(() => client.Completion.WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Contains("rest retention expired", failure.Message);
        (MemoryCarrier freshClient, MemoryCarrier freshServer) = MemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp, TransportCarrierKind.FakeTcp);
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.ResumeCarrierAsync(0, freshClient, TransportCarrierKind.FakeTcp));
        Assert.True(freshClient.IsOpen);
        await freshClient.DisposeAsync();
        await freshServer.DisposeAsync();
    }
}
