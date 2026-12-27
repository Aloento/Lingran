using System.Collections.Concurrent;
using System.Net;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class CapWaitsTests
{
    private static (LatestSession Client, LatestSession Server) NegotiatedPair(ulong caps, TransportOptions options, DateTime now)
    {
        const uint id = 7;
        byte[] c2s = Enumerable.Repeat((byte)0x61, 32).ToArray();
        byte[] s2c = Enumerable.Repeat((byte)0x62, 32).ToArray();
        var clientNegotiated = new TransportNegotiatedSession(id, true, caps, c2s, s2c);
        var serverNegotiated = new TransportNegotiatedSession(id, false, caps, c2s, s2c);
        var client = new LatestSession(TestSupport.Psk, true, id, new byte[32], new byte[32], new byte[32],
            caps, caps, options, now, TimeSpan.FromMilliseconds(10), negotiatedSession: clientNegotiated);
        var server = new LatestSession(TestSupport.Psk, false, id, new byte[32], new byte[32], new byte[32],
            caps, caps, options, now, TimeSpan.FromMilliseconds(10), negotiatedSession: serverNegotiated);
        return (client, server);
    }

    private static TransportOptions Options(bool streamLane = true, bool capWaits = true, int idleMs = 100, int retentionMs = 500, int keepaliveMs = 15000)
        => new()
        {
            Psk = TestSupport.Psk,
            StreamLaneEnabled = streamLane,
            CapWaitsEnabled = capWaits,
            SessionIdleTimeout = TimeSpan.FromMilliseconds(idleMs),
            WaitsRetention = TimeSpan.FromMilliseconds(retentionMs),
            KeepaliveInterval = TimeSpan.FromMilliseconds(keepaliveMs),
            ReorderHold = TimeSpan.FromMilliseconds(1),
        };

    [Fact]
    public void NegotiatedWait_RequiresCapWaitsAndCapStream_AndExpiresAfterRetention()
    {
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        // Bit 18 without bit 3: CapWaits is negotiated but does not change the old idle timeout.
        var waitsOnlyCaps = LatestCapabilities.Required | LatestCapabilities.CapWaits;
        (LatestSession waitsOnlyClient, _) = NegotiatedPair(waitsOnlyCaps, Options(), now);
        Assert.True(waitsOnlyClient.SupportsCapWaits);
        Assert.False(waitsOnlyClient.SupportsStream);
        Assert.False(waitsOnlyClient.WaitsForSilentPeer);
        Assert.Empty(waitsOnlyClient.Tick(now.AddMilliseconds(150)));
        Assert.False(waitsOnlyClient.IsWaitingForPeer);
        Assert.Equal("session idle timeout", waitsOnlyClient.FaultReason);

        // Bit 3 without bit 18: the pre-v313 idle timeout remains.
        var streamOnlyCaps = LatestCapabilities.Required | LatestCapabilities.CapStream;
        (LatestSession streamOnlyClient, _) = NegotiatedPair(streamOnlyCaps, Options(capWaits: false), now);
        Assert.False(streamOnlyClient.SupportsCapWaits);
        Assert.False(streamOnlyClient.WaitsForSilentPeer);
        Assert.Empty(streamOnlyClient.Tick(now.AddMilliseconds(150)));
        Assert.False(streamOnlyClient.IsWaitingForPeer);
        Assert.Equal("session idle timeout", streamOnlyClient.FaultReason);

        // Both bits: enter the silent wait at SessionIdleTimeout and retain until WaitsRetention after the last authenticated packet.
        (LatestSession client, _) = NegotiatedPair(waitsOnlyCaps | LatestCapabilities.CapStream, Options(), now);
        Assert.True(client.WaitsForSilentPeer);
        Assert.Empty(client.Tick(now.AddMilliseconds(150)));
        Assert.True(client.IsWaitingForPeer);
        Assert.Equal(now.AddMilliseconds(150), client.WaitSinceUtc);
        Assert.Equal(now.AddMilliseconds(500), client.WaitUntilUtc);
        Assert.Equal(now, client.LastHeardUtc);
        Assert.Empty(client.Tick(now.AddMilliseconds(300)));
        Assert.True(client.IsWaitingForPeer);
        Assert.Empty(client.Tick(now.AddMilliseconds(500)));
        Assert.True(client.WaitsExpired);
        Assert.True(client.IsClosed);
        Assert.False(client.IsWaitingForPeer);
        Assert.Equal("session wait retention expired", client.FaultReason);
    }

    [Fact]
    public void WaitingSession_SuppressesTimers_AndWakesBothWaysOnAuthenticatedPackets()
    {
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        ulong caps = LatestCapabilities.Required | LatestCapabilities.CapStream | LatestCapabilities.CapWaits;
        TransportOptions options = Options(idleMs: 100, retentionMs: 2000, keepaliveMs: 30);
        (LatestSession client, LatestSession server) = NegotiatedPair(caps, options, now);

        // Both fall silent past SessionIdleTimeout (no keepalive was sent before it because Tick runs at +150 ms).
        Assert.Empty(client.Tick(now.AddMilliseconds(150)));
        Assert.Empty(server.Tick(now.AddMilliseconds(150)));
        Assert.True(client.IsWaitingForPeer);
        Assert.True(server.IsWaitingForPeer);

        // KeepaliveInterval (30 ms) and declarations are long overdue, yet a waiting session sends nothing.
        for (int i = 0; i < 5; i++)
        {
            Assert.Empty(client.Tick(now.AddMilliseconds(300 + i * 50)));
            Assert.Empty(server.Tick(now.AddMilliseconds(300 + i * 50)));
        }
        Assert.True(client.IsWaitingForPeer);
        Assert.True(server.IsWaitingForPeer);
        Assert.Equal(0, client.Statistics().KeepalivesSent);

        // An application send from the waiting client wakes that end; the authenticated packet wakes the server and keeps its session.
        byte[] payload = { 1, 2, 3, 4, 5 };
        List<byte[]> outbound = client.SendPayload(payload, 0, now.AddMilliseconds(600));
        Assert.NotEmpty(outbound);
        Assert.False(client.IsWaitingForPeer);
        Assert.Null(client.WaitUntilUtc);
        List<byte[]> receivedByServer = server.HandleDatagram(outbound[0], now.AddMilliseconds(600));
        Assert.Empty(receivedByServer);
        Assert.False(server.IsWaitingForPeer);
        Assert.Null(server.WaitUntilUtc);
        Assert.Equal(now.AddMilliseconds(600), server.LastHeardUtc);
        server.Tick(now.AddMilliseconds(610));
        TransportPayload delivered = Assert.Single(server.TakeReadyPayloads());
        Assert.Equal(payload, delivered.Payload);

        // A reply from the server wakes the client in the same way; neither end needed a handshake or reset keys.
        byte[] reply = { 9, 8, 7 };
        List<byte[]> replyWire = server.SendPayload(reply, 0, now.AddMilliseconds(620));
        Assert.NotEmpty(replyWire);
        client.HandleDatagram(replyWire[0], now.AddMilliseconds(620));
        Assert.False(client.IsWaitingForPeer);
        Assert.Equal(now.AddMilliseconds(620), client.LastHeardUtc);
        Assert.Equal(7u, client.SessionId);

        // With a fresh last-heard time both stay active after Tick resumes its ordinary declarations/timers.
        client.Tick(now.AddMilliseconds(650));
        server.Tick(now.AddMilliseconds(650));
        Assert.False(client.IsWaitingForPeer);
        Assert.False(server.IsWaitingForPeer);
        Assert.Null(client.FaultReason);
        Assert.Null(server.FaultReason);
    }

    [Fact]
    public void KeepaliveCodec_RecognisesSessionOverBody_AndLeavesOrdinaryKeepaliveAlone()
    {
        Assert.True(FrameCodec.TryParse(FrameCodec.BuildKeepaliveSessionOver(false), false, false, 0, 0, out ParsedFrame? end));
        Assert.Equal(FrameKind.Keepalive, end!.Kind);
        Assert.True(end.SessionOver);
        Assert.False(end.PeerBeginsAnew);
        Assert.True(FrameCodec.TryParse(FrameCodec.BuildKeepaliveSessionOver(true), false, false, 0, 0, out ParsedFrame? anew));
        Assert.True(anew!.SessionOver);
        Assert.True(anew.PeerBeginsAnew);
        Assert.True(FrameCodec.TryParse(FrameCodec.BuildKeepalive(), false, false, 0, 0, out ParsedFrame? ordinary));
        Assert.Equal(FrameKind.Keepalive, ordinary!.Kind);
        Assert.False(ordinary.SessionOver);
        Assert.False(FrameCodec.TryParse(new byte[] { FrameTypes.Keepalive, 2 }, false, false, 0, 0, out _));
    }

    [Fact]
    public async Task UdpClientServer_SleepsSilently_WakesSameSession_AndEchoesPayload()
    {
        var options = Options(idleMs: 150, retentionMs: 3000);
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), options);
        var serverPayloads = new ConcurrentQueue<ServerPayload>();
        server.PayloadReceived += p =>
        {
            serverPayloads.Enqueue(p);
            _ = server.SendPayloadAsync(p.SessionId, p.Payload);
        };
        await server.StartAsync();
        await using var client = new UdpTransportClient(server.LocalEndPoint, options);
        var received = new ConcurrentQueue<TransportPayload>();
        client.PayloadReceived += p => received.Enqueue(p);
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(startCts.Token);
        uint sessionId = client.SessionId;
        Assert.True(client.SupportsCapWaits);
        Assert.True(client.SupportsStream);
        Assert.NotEqual(0UL, client.NegotiatedCapabilities & LatestCapabilities.CapWaits);

        await TestSupport.WaitUntilAsync(() => client.IsWaitingForPeer && server.IsSessionWaiting(sessionId), TimeSpan.FromSeconds(3), "both ends enter CapWaits silent wait");
        Assert.Equal(1, server.WaitingSessionCount);
        Assert.NotNull(client.WaitUntilUtc);
        Assert.NotNull(server.GetWaitUntilUtc(sessionId));
        Assert.False(client.WaitsExpired);

        await Task.Delay(30);
        long clientSent = client.Statistics.DatagramsSent, serverSent = server.Statistics.DatagramsSent;
        long clientKeepalives = client.Statistics.KeepalivesSent, serverKeepalives = server.Statistics.KeepalivesSent;
        await Task.Delay(300);
        Assert.Equal(clientSent, client.Statistics.DatagramsSent);
        Assert.Equal(serverSent, server.Statistics.DatagramsSent);
        Assert.Equal(clientKeepalives, client.Statistics.KeepalivesSent);
        Assert.Equal(serverKeepalives, server.Statistics.KeepalivesSent);
        Assert.True(client.IsWaitingForPeer);
        Assert.True(server.IsSessionWaiting(sessionId));

        byte[] payload = Enumerable.Range(1, 64).Select(i => (byte)i).ToArray();
        await client.SendPayloadAsync(payload);
        await TestSupport.WaitUntilAsync(() => !received.IsEmpty, TimeSpan.FromSeconds(5), "payload echo after wake");
        Assert.Equal(payload, Assert.Single(received).Payload);
        Assert.Equal(payload, Assert.Single(serverPayloads).Payload);
        Assert.Equal(sessionId, client.SessionId);
        Assert.True(client.IsEstablished);
        Assert.Equal(1, client.Statistics.HandshakesCompleted);
        Assert.Equal(1, server.Statistics.HandshakesCompleted);
        await TestSupport.WaitUntilAsync(() => !client.IsWaitingForPeer && !server.IsSessionWaiting(sessionId), TimeSpan.FromSeconds(2), "session awake");
    }

    [Fact]
    public async Task UdpClientServer_WaitsExpireAfterRetention_AndRaiseSessionClosed()
    {
        var options = Options(idleMs: 100, retentionMs: 500);
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), options);
        var closed = new ConcurrentQueue<SessionEnded>();
        server.SessionClosed += e => closed.Enqueue(e);
        await server.StartAsync();
        await using var client = new UdpTransportClient(server.LocalEndPoint, options);
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(startCts.Token);
        uint sessionId = client.SessionId;

        await TestSupport.WaitUntilAsync(() => closed.Any(e => e.SessionId == sessionId), TimeSpan.FromSeconds(4), "wait retention expiry closes server session");
        SessionEnded ended = Assert.Single(closed, e => e.SessionId == sessionId);
        Assert.Contains("wait retention expired", ended.Reason);
        Assert.False(server.HasSession(sessionId));
        Assert.Equal(0, server.ActiveSessionCount);
        Assert.Equal(0, server.WaitingSessionCount);
        await TestSupport.WaitUntilAsync(() => client.WaitsExpired && client.Completion.IsFaulted, TimeSpan.FromSeconds(3), "client wait expiry");
        Assert.False(client.IsEstablished);
        Assert.False(client.IsWaitingForPeer);
    }

    [Fact]
    public async Task UdpClientServer_WithoutCapWaits_KeepsTheOldIdleTimeout()
    {
        var options = Options(idleMs: 120, retentionMs: 1000, capWaits: false);
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), options);
        var closed = new ConcurrentQueue<SessionEnded>();
        server.SessionClosed += e => closed.Enqueue(e);
        await server.StartAsync();
        await using var client = new UdpTransportClient(server.LocalEndPoint, options);
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(startCts.Token);
        uint sessionId = client.SessionId;

        Assert.False(client.SupportsCapWaits);
        Assert.Equal(0UL, client.NegotiatedCapabilities & LatestCapabilities.CapWaits);
        await TestSupport.WaitUntilAsync(() => closed.Any(e => e.SessionId == sessionId), TimeSpan.FromSeconds(3), "old idle timeout closes session");
        SessionEnded ended = Assert.Single(closed, e => e.SessionId == sessionId);
        Assert.Equal("session idle timeout", ended.Reason);
        await TestSupport.WaitUntilAsync(() => client.Completion.IsFaulted, TimeSpan.FromSeconds(3), "client old idle timeout");
        Assert.False(client.IsWaitingForPeer);
        Assert.False(client.WaitsExpired);
        Assert.False(client.IsEstablished);
    }

    [Fact]
    public async Task WaitingSessionBound_EvictsTheOldestSilentSession()
    {
        var options = Options(idleMs: 120, retentionMs: 5000) with { MaxWaitingSessions = 1 };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), options);
        var closed = new ConcurrentQueue<SessionEnded>();
        server.SessionClosed += e => closed.Enqueue(e);
        await server.StartAsync();
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using var first = new UdpTransportClient(server.LocalEndPoint, options);
        await first.StartAsync(startCts.Token);
        uint firstId = first.SessionId;
        await TestSupport.WaitUntilAsync(() => server.IsSessionWaiting(firstId), TimeSpan.FromSeconds(2), "first client waits");

        await using var second = new UdpTransportClient(server.LocalEndPoint, options);
        await second.StartAsync(startCts.Token);
        uint secondId = second.SessionId;
        await TestSupport.WaitUntilAsync(() => server.IsSessionWaiting(secondId), TimeSpan.FromSeconds(2), "second client waits");
        await TestSupport.WaitUntilAsync(() => !server.HasSession(firstId), TimeSpan.FromSeconds(2), "oldest sleeper evicted");

        Assert.Equal(1, server.ActiveSessionCount);
        Assert.Equal(1, server.WaitingSessionCount);
        Assert.True(server.HasSession(secondId));
        SessionEnded ended = Assert.Single(closed, e => e.SessionId == firstId);
        Assert.Contains("wait retention capacity exceeded", ended.Reason);
    }

    [Fact]
    public async Task MaxSessionsLimit_EvictsASilentSessionToAdmitANewHandshake()
    {
        var options = Options(idleMs: 120, retentionMs: 5000) with { MaxSessions = 1 };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), options);
        var closed = new ConcurrentQueue<SessionEnded>();
        server.SessionClosed += e => closed.Enqueue(e);
        await server.StartAsync();
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using var first = new UdpTransportClient(server.LocalEndPoint, options);
        await first.StartAsync(startCts.Token);
        uint firstId = first.SessionId;
        await TestSupport.WaitUntilAsync(() => server.IsSessionWaiting(firstId), TimeSpan.FromSeconds(2), "first client waits before new handshake");

        await using var second = new UdpTransportClient(server.LocalEndPoint, options);
        await second.StartAsync(startCts.Token);
        uint secondId = second.SessionId;
        Assert.NotEqual(firstId, secondId);
        Assert.True(second.IsEstablished);
        Assert.True(server.HasSession(secondId));
        await TestSupport.WaitUntilAsync(() => !server.HasSession(firstId), TimeSpan.FromSeconds(2), "silent session evicted for new handshake");
        Assert.Equal(1, server.ActiveSessionCount);
        SessionEnded ended = Assert.Single(closed, e => e.SessionId == firstId);
        Assert.Contains("evicted for new session", ended.Reason);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task EndSessionAsync_SendsKeepaliveSessionOver_AndClosesTheSession(bool beginAnew)
    {
        var options = Options(idleMs: 5000, retentionMs: 10000);
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), options);
        await server.StartAsync();
        await using var client = new UdpTransportClient(server.LocalEndPoint, options);
        var notice = new TaskCompletionSource<TransportSessionOverNotice>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.SessionOver += n => notice.TrySetResult(n);
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(startCts.Token);
        uint sessionId = client.SessionId;

        Assert.True(await server.EndSessionAsync(sessionId, beginAnew));
        TransportSessionOverNotice received = await TestSupport.WithTimeout(notice.Task, 5);
        Assert.Equal(sessionId, received.SessionId);
        Assert.Equal(beginAnew, received.PeerBeginsAnew);
        Assert.True(client.SessionOverReceived);
        Assert.Equal(beginAnew, client.PeerBeginsAnew);
        await TestSupport.WaitUntilAsync(() => client.Completion.IsFaulted, TimeSpan.FromSeconds(3), "session-over faults client completion");
        string message = (await Assert.ThrowsAsync<InvalidOperationException>(() => client.Completion)).Message;
        Assert.Contains(beginAnew ? "ask the same server again" : "choose another server", message);
        Assert.False(client.IsEstablished);
        Assert.False(server.HasSession(sessionId));
        Assert.Equal(0, server.ActiveSessionCount);
        Assert.False(await server.EndSessionAsync(sessionId, beginAnew));
    }
}
