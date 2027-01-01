using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace Lingran.StreamCore.Carrier.Tests;

public sealed class StreamCoreUdpDemuxTests
{
    private static readonly IPEndPoint EndpointA = new(IPAddress.Parse("127.0.0.1"), 40000);
    private static readonly IPEndPoint EndpointA2 = new(IPAddress.Parse("127.0.0.1"), 40001);
    private static readonly IPEndPoint EndpointA3 = new(IPAddress.Parse("127.0.0.1"), 40002);
    private static readonly IPEndPoint EndpointB = new(IPAddress.Parse("127.0.0.2"), 40300);

    private static TaskCompletionSource Hold(SessionProbe probe)
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        probe.Behavior = async (_, _) => await gate.Task.ConfigureAwait(false);
        return gate;
    }

    [Fact]
    public async Task Malformed_packets_are_dropped_by_reason_without_state_handshake_or_callback()
    {
        var probe = new SessionProbe();
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler));
        StreamCoreSessionId sid = TestWire.SessionId(1);
        byte[] valid = TestWire.Packet(StreamCorePacketKind.Data, sid);
        byte[] badMagic = (byte[])valid.Clone();
        badMagic[0] = (byte)'X';
        byte[] badVersion = (byte[])valid.Clone();
        badVersion[2] = (byte)(StreamCoreWire.Version3 + 1);
        byte[] badKind = (byte[])valid.Clone();
        badKind[3] = 0x7F;
        byte[] badDirection = (byte[])valid.Clone();
        badDirection[20] = 2;
        byte[] badLength = new byte[valid.Length + 1];
        valid.CopyTo(badLength, 0);
        byte[] zeroSession = TestWire.Packet(StreamCorePacketKind.Data, default);
        byte[][] cases = [[], new byte[39], badMagic, badVersion, badKind, badDirection, badLength, zeroSession];
        foreach (byte[] datagram in cases) await harness.SendAsync(datagram, EndpointA);

        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(2, stats.DroppedTooShort);
        Assert.Equal(1, stats.DroppedBadMagic);
        Assert.Equal(1, stats.DroppedBadVersion);
        Assert.Equal(1, stats.DroppedBadKind);
        Assert.Equal(1, stats.DroppedBadDirection);
        Assert.Equal(1, stats.DroppedBadLength);
        Assert.Equal(1, stats.DroppedMalformed);
        Assert.Equal(cases.Length, stats.RxDatagrams);
        Assert.Equal(cases.Sum(c => (long)c.Length), stats.RxBytes);
        Assert.Equal(0, stats.ActiveSessions);
        Assert.Equal(0, stats.PendingSessions);
        Assert.Equal(0, harness.Handshake.ProcessCalls);
        Assert.Equal(0, harness.SentCount);
        Assert.Empty(probe.Calls);
    }

    [Fact]
    public async Task Handshake_assigns_context_and_delivers_only_own_remote_and_direction_packets()
    {
        var probe = new SessionProbe();
        TaskCompletionSource gate = Hold(probe);
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler));
        StreamCoreSessionId sid = TestWire.SessionId(1);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 16), EndpointA, nowMs: 12345);
        Assert.Equal(1, harness.Handshake.ProcessCalls);
        Assert.Equal(12345, harness.Handshake.LastNowMs);
        Assert.Equal(EndpointA, harness.Handshake.LastRemoteEndPoint);
        Assert.Equal(1, harness.Demux.PendingSessionCount);
        Assert.Equal(0, harness.Demux.ActiveSessionCount);
        SentDatagram retry = Assert.Single(harness.SentSnapshot());
        Assert.True(StreamCoreWire.TryParsePacketInfo(retry.Bytes, out StreamCorePacketInfo retryInfo));
        Assert.Equal(StreamCorePacketKind.Retry, retryInfo.Kind);
        Assert.Equal(StreamCoreRole.Responder, retryInfo.Direction);
        Assert.Equal(sid, retryInfo.SessionId);
        Assert.Equal(EndpointA, retry.RemoteEndPoint);
        Assert.Equal(56, retry.Bytes.Length);
        Assert.Empty(probe.Calls);

        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 32), EndpointA, nowMs: 12350);
        HandlerCall call = await probe.WaitStartedAsync(sid, EndpointA);
        IReadOnlyList<SentDatagram> sent = harness.SentSnapshot();
        Assert.Equal(2, sent.Count);
        Assert.True(StreamCoreWire.TryParsePacketInfo(sent[1].Bytes, out StreamCorePacketInfo acceptInfo));
        Assert.Equal(StreamCorePacketKind.Accept, acceptInfo.Kind);
        Assert.Equal(StreamCoreRole.Responder, acceptInfo.Direction);
        Assert.Equal(88, sent[1].Bytes.Length);
        Assert.Equal(sid, call.Context.SessionId);
        Assert.Equal(StreamCoreRole.Responder, call.Context.LocalRole);
        Assert.Equal(EndpointA, call.RemoteEndPoint);
        Assert.Equal(0, harness.Demux.PendingSessionCount);
        Assert.Equal(1, harness.Demux.ActiveSessionCount);
        Assert.Equal(0, harness.Handshake.PendingHandshakes);
        Assert.Equal(1, harness.Handshake.TryTakeCalls);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.HandshakeRetryResponses);
        Assert.Equal(1, stats.HandshakeAcceptResponses);
        Assert.Equal(1, stats.SessionsAccepted);
        Assert.Equal(1, stats.PeakActiveSessions);
        Assert.Equal(1, stats.PeakPendingSessions);

        byte[] data = TestWire.Packet(StreamCorePacketKind.Data, sid, StreamCoreRole.Initiator, 12, fill: 0x5A);
        await harness.SendAsync(data, EndpointA);
        byte[] buffer = new byte[256];
        int read = await call.Transport.ReceiveAsync(buffer, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(data.Length, read);
        Assert.Equal(data, buffer[..read].ToArray());
        Assert.Equal(0, harness.Demux.GetStats().QueuedDatagrams);

        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Data, sid, StreamCoreRole.Initiator, 4), EndpointA2);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Data, TestWire.SessionId(9), StreamCoreRole.Initiator, 4), EndpointA);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Data, sid, StreamCoreRole.Responder, 4), EndpointA);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.KeepAlive, sid, StreamCoreRole.Responder), EndpointA);
        stats = harness.Demux.GetStats();
        Assert.Equal(2, stats.DroppedForeignSession);
        Assert.Equal(2, stats.DroppedWrongDirection);
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call.Transport.ReceiveAsync(buffer, canceled.Token).AsTask());
        Assert.Equal(1, stats.ActiveSessions);
        gate.TrySetResult();
        await harness.Demux.WaitForDrainAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, harness.Demux.ActiveSessionCount);
        Assert.Equal(0, harness.Demux.GetStats().QueuedDatagrams);
    }

    [Fact]
    public async Task Repeated_hello_without_cookie_reuses_the_same_pending_reservation()
    {
        var probe = new SessionProbe();
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler));
        StreamCoreSessionId sid = TestWire.SessionId(2);
        byte[] hello = TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 16);
        await harness.SendAsync(hello, EndpointA, 1000);
        await harness.SendAsync(hello, EndpointA, 1100);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, harness.Demux.PendingSessionCount);
        Assert.Equal(1, stats.PeakPendingSessions);
        Assert.Equal(2, stats.HandshakeRetryResponses);
        Assert.Equal(0, stats.DroppedPendingLimit);
        Assert.Equal(0, stats.PendingExpirations);
    }

    [Fact]
    public async Task Pending_limit_global_is_fail_closed_without_sending_retry()
    {
        var probe = new SessionProbe();
        TaskCompletionSource gate = Hold(probe);
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler, maxSessions: 5, maxPendingSessions: 2, maxSessionsPerIp: 5, maxPendingPerIp: 5));
        StreamCoreSessionId sid1 = TestWire.SessionId(1);
        StreamCoreSessionId sid2 = TestWire.SessionId(2);
        StreamCoreSessionId sid3 = TestWire.SessionId(3);
        StreamCoreSessionId sid4 = TestWire.SessionId(4);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid1, StreamCoreRole.Initiator, 16), EndpointA);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid2, StreamCoreRole.Initiator, 16), EndpointA2);
        Assert.Equal(2, harness.SentCount);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid3, StreamCoreRole.Initiator, 16), EndpointA3);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(2, harness.SentCount);
        Assert.Equal(2, harness.Demux.PendingSessionCount);
        Assert.Equal(2, stats.PeakPendingSessions);
        Assert.Equal(1, stats.DroppedPendingLimit);
        Assert.Equal(0, stats.ActiveSessions);

        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid1, StreamCoreRole.Initiator, 32), EndpointA);
        await probe.WaitStartedAsync(sid1, EndpointA);
        Assert.Equal(1, harness.Demux.PendingSessionCount);
        Assert.Equal(1, harness.Demux.ActiveSessionCount);
        Assert.Equal(3, harness.SentCount);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid4, StreamCoreRole.Initiator, 16), EndpointA3);
        Assert.Equal(2, harness.Demux.PendingSessionCount);
        Assert.Equal(4, harness.SentCount);
        gate.TrySetResult();
        await harness.Demux.WaitForDrainAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task Pending_limit_per_ip_is_fail_closed_and_isolated_by_ip()
    {
        var probe = new SessionProbe();
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler, maxSessions: 5, maxPendingSessions: 10, maxSessionsPerIp: 5, maxPendingPerIp: 1));
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, TestWire.SessionId(1), StreamCoreRole.Initiator, 16), EndpointA);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, TestWire.SessionId(2), StreamCoreRole.Initiator, 16), EndpointA2);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, TestWire.SessionId(3), StreamCoreRole.Initiator, 16), EndpointB);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.DroppedPendingLimit);
        Assert.Equal(2, harness.Demux.PendingSessionCount);
        Assert.Equal(2, harness.SentCount);
        Assert.Equal(2, stats.HandshakeRetryResponses);
    }

    [Fact]
    public async Task Pending_ttl_sweep_expires_reservation_and_late_cookie_hello_is_rejected()
    {
        var probe = new SessionProbe();
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler, pendingHandshakeTimeoutMs: 1000));
        StreamCoreSessionId sid = TestWire.SessionId(3);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 16), EndpointA, 10_000);
        Assert.Equal(1, harness.Demux.PendingSessionCount);
        harness.Demux.SweepExpired(10_999);
        Assert.Equal(1, harness.Demux.PendingSessionCount);
        harness.Demux.SweepExpired(11_000);
        Assert.Equal(0, harness.Demux.PendingSessionCount);
        Assert.Equal(1, harness.Demux.GetStats().PendingExpirations);

        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 32), EndpointA, 11_000);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.DroppedHandshakeRejected);
        Assert.Equal(0, stats.HandshakeAcceptResponses);
        Assert.Equal(1, harness.SentCount);
        Assert.Equal(0, harness.Demux.ActiveSessionCount);
        Assert.Equal(0, harness.Handshake.PendingHandshakes);
        Assert.Empty(probe.Calls);
    }

    [Fact]
    public async Task Expired_pending_accept_is_dropped_without_sending_accept()
    {
        var probe = new SessionProbe();
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler, pendingHandshakeTimeoutMs: 1000));
        StreamCoreSessionId sid = TestWire.SessionId(4);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 16), EndpointA, 20_000);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 32), EndpointA, 21_000);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.DroppedPendingExpired);
        Assert.Equal(1, stats.PendingExpirations);
        Assert.Equal(0, stats.HandshakeAcceptResponses);
        Assert.Equal(0, stats.ActiveSessions);
        Assert.Equal(0, stats.PendingSessions);
        Assert.Equal(1, harness.SentCount);
        Assert.Empty(probe.Calls);
    }

    [Fact]
    public async Task Active_limit_global_drops_accept_consumes_reservation_and_recovers_after_close()
    {
        var probe = new SessionProbe();
        TaskCompletionSource gate = Hold(probe);
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler, maxSessions: 1, maxPendingSessions: 5, maxSessionsPerIp: 5, maxPendingPerIp: 5));
        StreamCoreSessionId sid1 = TestWire.SessionId(1);
        StreamCoreSessionId sid2 = TestWire.SessionId(2);
        await harness.HandshakeAsync(probe, sid1, EndpointA);
        Assert.Equal(1, harness.Demux.ActiveSessionCount);

        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid2, StreamCoreRole.Initiator, 16), EndpointA2);
        Assert.Equal(1, harness.Demux.PendingSessionCount);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid2, StreamCoreRole.Initiator, 32), EndpointA2);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.DroppedActiveLimit);
        Assert.Equal(1, stats.ActiveSessions);
        Assert.Equal(0, stats.PendingSessions);
        Assert.Equal(3, harness.SentCount);
        Assert.Equal(1, stats.SessionsAccepted);
        Assert.Equal(1, stats.HandshakeAcceptResponses);
        Assert.Single(probe.Calls);

        gate.TrySetResult();
        await harness.Demux.WaitForDrainAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, harness.Demux.ActiveSessionCount);
        Assert.Equal(1, harness.Demux.GetStats().SessionsCompleted);

        TaskCompletionSource gate2 = Hold(probe);
        await harness.HandshakeAsync(probe, sid2, EndpointA2);
        stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.DroppedActiveLimit);
        Assert.Equal(1, stats.ActiveSessions);
        Assert.Equal(2, stats.SessionsAccepted);
        Assert.Equal(2, probe.Calls.Count);
        gate2.TrySetResult();
        await harness.Demux.WaitForDrainAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, harness.Demux.ActiveSessionCount);
    }

    [Fact]
    public async Task Active_limit_per_ip_is_enforced_and_other_ip_is_allowed()
    {
        var probe = new SessionProbe();
        TaskCompletionSource gate = Hold(probe);
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler, maxSessions: 5, maxPendingSessions: 5, maxSessionsPerIp: 1, maxPendingPerIp: 5));
        StreamCoreSessionId sid1 = TestWire.SessionId(1);
        StreamCoreSessionId sid2 = TestWire.SessionId(2);
        StreamCoreSessionId sid3 = TestWire.SessionId(3);
        await harness.HandshakeAsync(probe, sid1, EndpointA);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid2, StreamCoreRole.Initiator, 16), EndpointA2);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid2, StreamCoreRole.Initiator, 32), EndpointA2);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.DroppedActiveLimit);
        Assert.Equal(1, stats.ActiveSessions);
        Assert.Equal(0, stats.PendingSessions);
        Assert.Equal(3, harness.SentCount);

        await harness.HandshakeAsync(probe, sid3, EndpointB);
        stats = harness.Demux.GetStats();
        Assert.Equal(2, stats.ActiveSessions);
        Assert.Equal(2, stats.SessionsAccepted);
        Assert.Equal(1, stats.DroppedActiveLimit);
        gate.TrySetResult();
        await harness.Demux.WaitForDrainAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, harness.Demux.ActiveSessionCount);
    }

    [Fact]
    public async Task Active_session_handshake_replay_reemits_identical_accept_without_new_session()
    {
        var probe = new SessionProbe();
        TaskCompletionSource gate = Hold(probe);
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler));
        StreamCoreSessionId sid = TestWire.SessionId(1);
        await harness.HandshakeAsync(probe, sid, EndpointA);
        int processBefore = harness.Handshake.ProcessCalls;
        int takeBefore = harness.Handshake.TryTakeCalls;
        int sentBefore = harness.SentCount;
        SentDatagram firstAccept = harness.SentSnapshot()[sentBefore - 1];
        Assert.Equal((byte)StreamCorePacketKind.Accept, firstAccept.Bytes[3]);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 16), EndpointA);
        harness.Handshake.ReplayNextAccept = true;
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 32), EndpointA);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        // The cookie-less duplicate Hello is still rejected after admission; the valid-cookie replay re-emits the
        // identical Accept bytes to the same endpoint, without taking a pending context or starting a second handler.
        Assert.Equal(1, stats.DroppedDuplicateSession);
        Assert.Equal(2, harness.Handshake.ProcessCalls - processBefore);
        Assert.Equal(takeBefore, harness.Handshake.TryTakeCalls);
        Assert.Equal(0, harness.Handshake.PendingHandshakes);
        Assert.Equal(1, harness.Handshake.AcceptReplayResponses);
        Assert.Equal(sentBefore + 1, harness.SentCount);
        SentDatagram replayedAccept = harness.SentSnapshot()[^1];
        Assert.Equal(firstAccept.RemoteEndPoint, replayedAccept.RemoteEndPoint);
        Assert.Equal(firstAccept.Bytes, replayedAccept.Bytes);
        Assert.Equal(1, stats.HandshakeAcceptRetransmits);
        Assert.Equal(1, stats.HandshakeAcceptResponses);
        Assert.Equal(1, stats.SessionsAccepted);
        Assert.Equal(0, harness.Demux.PendingSessionCount);
        Assert.Equal(1, harness.Demux.ActiveSessionCount);
        Assert.Single(probe.Calls);
        gate.TrySetResult();
        await harness.Demux.WaitForDrainAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task Replay_accept_without_active_session_is_rejected_without_sending()
    {
        var probe = new SessionProbe();
        TaskCompletionSource gate = Hold(probe);
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler));
        StreamCoreSessionId sid = TestWire.SessionId(11);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 16), EndpointA);
        int sentBefore = harness.SentCount;
        harness.Handshake.ReplayNextAccept = true;
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 32), EndpointA);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.DroppedHandshakeRejected);
        Assert.Equal(0, stats.SessionsAccepted);
        Assert.Equal(0, stats.HandshakeAcceptRetransmits);
        Assert.Equal(sentBefore, harness.SentCount);
        Assert.Empty(probe.Calls);
        // A fresh, normal SendAccept with a real accepted context still works afterwards.
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 32), EndpointA);
        await probe.WaitStartedAsync(sid, EndpointA);
        stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.SessionsAccepted);
        Assert.Equal(1, stats.ActiveSessions);
        Assert.Single(probe.Calls);
        gate.TrySetResult();
        await harness.Demux.WaitForDrainAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task Real_handshake_server_replays_identical_accept_for_lost_accept_without_second_session()
    {
        var probe = new SessionProbe();
        TaskCompletionSource gate = Hold(probe);
        using var adapter = new StreamCoreHandshakeServerAdapter(new StreamCoreHandshakeServer(new StreamCoreHandshakeServerOptions
        {
            MaxRequestsPerIpPerSecond = 1000,
            PerIpBurst = 1000,
        }));
        StreamCoreUdpServerOptions options = TestOptions.Create(probe.Handler, handshakeProcessor: adapter);
        var counters = new StreamCoreUdpCounters();
        var sent = new List<SentDatagram>();
        using var shutdown = new CancellationTokenSource();
        var demux = new StreamCoreUdpDemux(options, adapter, counters, (remote, datagram, _) =>
        {
            lock (sent) sent.Add(new SentDatagram(new IPEndPoint(remote.Address, remote.Port), datagram.ToArray()));
            return ValueTask.CompletedTask;
        }, shutdown.Token);
        try
        {
            StreamCoreSessionId sid = TestWire.SessionId(9);
            byte[] nonce = new byte[16];
            for (int i = 0; i < nonce.Length; i++) nonce[i] = (byte)(i + 1);
            await demux.ProcessDatagramAsync(TestWire.PacketWithPayload(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, nonce, sequence: 1), EndpointA, 10_000);
            Assert.Single(sent);
            Assert.Equal((byte)StreamCorePacketKind.Retry, sent[0].Bytes[3]);
            byte[] cookie = sent[0].Bytes.AsSpan(StreamCoreWire.HeaderBytes, 16).ToArray();
            byte[] payload = new byte[32];
            nonce.CopyTo(payload, 0);
            cookie.CopyTo(payload, 16);
            byte[] cookieHello = TestWire.PacketWithPayload(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, payload, sequence: 1);
            await demux.ProcessDatagramAsync(cookieHello, EndpointA, 10_000);
            StreamCoreUdpServerStats afterCookie = demux.GetStats();
            Assert.True(sent.Count == 2, $"expected Accept send; sent={sent.Count} dropHandshake={afterCookie.DroppedHandshake} reject={afterCookie.DroppedHandshakeRejected} violations={afterCookie.HandshakeProtocolViolations} procErr={afterCookie.HandshakeProcessorErrors} rx={afterCookie.RxDatagrams} pending={demux.PendingSessionCount} accepted={afterCookie.SessionsAccepted}");
            await probe.WaitStartedAsync(sid, EndpointA);
            Assert.Equal(2, sent.Count);
            byte[] firstAccept = sent[1].Bytes;
            Assert.Equal((byte)StreamCorePacketKind.Accept, firstAccept[3]);
            // The client never saw firstAccept and keeps retransmitting Hello+cookie: the server must resend the
            // identical Accept while keeping the single active session and not allocating pending state again.
            await demux.ProcessDatagramAsync(cookieHello, EndpointA, 10_000);
            Assert.Equal(3, sent.Count);
            Assert.Equal(firstAccept, sent[2].Bytes);
            StreamCoreUdpServerStats stats = demux.GetStats();
            Assert.Equal(1, stats.SessionsAccepted);
            Assert.Equal(1, stats.HandshakeAcceptResponses);
            Assert.Equal(1, stats.HandshakeAcceptRetransmits);
            Assert.Equal(0, stats.DroppedDuplicateSession);
            Assert.Equal(0, stats.DroppedHandshakeRejected);
            Assert.Equal(0, demux.PendingSessionCount);
            Assert.Equal(1, demux.ActiveSessionCount);
            Assert.Single(probe.Calls);
            Assert.Equal(0, adapter.PendingHandshakes);
            // A cookie-less Hello is still a duplicate admission against the active session and sends nothing.
            await demux.ProcessDatagramAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 16, sequence: 1), EndpointA, 10_000);
            stats = demux.GetStats();
            Assert.Equal(1, stats.DroppedDuplicateSession);
            Assert.Equal(3, sent.Count);
            gate.TrySetResult();
            await demux.WaitForDrainAsync(TimeSpan.FromSeconds(5));
        }
        finally
        {
            demux.BeginShutdown();
            demux.AbortAllSessions();
            shutdown.Cancel();
            await demux.WaitForDrainAsync(TimeSpan.FromSeconds(5));
        }
    }

    [Fact]
    public async Task Port_change_is_a_new_flow_and_never_steals_packets_from_existing_session()
    {
        var probe = new SessionProbe();
        TaskCompletionSource gate = Hold(probe);
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler));
        StreamCoreSessionId sid = TestWire.SessionId(1);
        HandlerCall callOld = await harness.HandshakeAsync(probe, sid, EndpointA);
        HandlerCall callNew = await harness.HandshakeAsync(probe, sid, EndpointA2);
        Assert.Equal(2, harness.Demux.ActiveSessionCount);
        Assert.Equal(2, probe.Calls.Count);
        Assert.Equal(sid, callOld.Context.SessionId);
        Assert.Equal(sid, callNew.Context.SessionId);

        byte[] toOld = TestWire.Packet(StreamCorePacketKind.Data, sid, StreamCoreRole.Initiator, 8, fill: 0x11);
        byte[] toNew = TestWire.Packet(StreamCorePacketKind.Data, sid, StreamCoreRole.Initiator, 8, fill: 0x22);
        await harness.SendAsync(toOld, EndpointA);
        await harness.SendAsync(toNew, EndpointA2);
        byte[] buffer = new byte[128];
        int oldRead = await callOld.Transport.ReceiveAsync(buffer, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(toOld, buffer[..oldRead].ToArray());
        int newRead = await callNew.Transport.ReceiveAsync(buffer, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(toNew, buffer[..newRead].ToArray());
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => callOld.Transport.ReceiveAsync(buffer, canceled.Token).AsTask());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => callNew.Transport.ReceiveAsync(buffer, canceled.Token).AsTask());
        Assert.Equal(0, harness.Demux.GetStats().DroppedForeignSession);
        gate.TrySetResult();
        await harness.Demux.WaitForDrainAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task Queue_packet_limit_drops_without_blocking_other_sessions()
    {
        var probe = new SessionProbe();
        TaskCompletionSource gate = Hold(probe);
        await using var harness = new DemuxHarness(TestOptions.Create(
            probe.Handler, maxSessions: 4, maxPendingSessions: 4, maxSessionsPerIp: 4, maxPendingPerIp: 4, inboundQueueMaxDatagrams: 2, inboundQueueMaxBytes: 1 << 20));
        StreamCoreSessionId sidA = TestWire.SessionId(1);
        StreamCoreSessionId sidB = TestWire.SessionId(2);
        HandlerCall callA = await harness.HandshakeAsync(probe, sidA, EndpointA);
        HandlerCall callB = await harness.HandshakeAsync(probe, sidB, EndpointB);
        byte[] d1 = TestWire.Packet(StreamCorePacketKind.Data, sidA, StreamCoreRole.Initiator, 4, fill: 1);
        byte[] d2 = TestWire.Packet(StreamCorePacketKind.Data, sidA, StreamCoreRole.Initiator, 4, fill: 2);
        byte[] d3 = TestWire.Packet(StreamCorePacketKind.Data, sidA, StreamCoreRole.Initiator, 4, fill: 3);
        byte[] b1 = TestWire.Packet(StreamCorePacketKind.Data, sidB, StreamCoreRole.Initiator, 4, fill: 9);
        await harness.SendAsync(d1, EndpointA);
        await harness.SendAsync(d2, EndpointA);
        await harness.SendAsync(d3, EndpointA);
        await harness.SendAsync(b1, EndpointB);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.DroppedQueueFullPackets);
        Assert.Equal(0, stats.DroppedQueueFullBytes);
        Assert.Equal(3, stats.QueuedDatagrams);
        Assert.Equal(d1.Length * 2 + b1.Length, stats.QueuedBytes);

        byte[] buffer = new byte[128];
        int n1 = await callA.Transport.ReceiveAsync(buffer, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(d1, buffer[..n1].ToArray());
        int n2 = await callA.Transport.ReceiveAsync(buffer, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(d2, buffer[..n2].ToArray());
        int nb = await callB.Transport.ReceiveAsync(buffer, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(b1, buffer[..nb].ToArray());
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => callA.Transport.ReceiveAsync(buffer, canceled.Token).AsTask());
        stats = harness.Demux.GetStats();
        Assert.Equal(0, stats.QueuedDatagrams);
        Assert.Equal(0, stats.QueuedBytes);
        gate.TrySetResult();
        await harness.Demux.WaitForDrainAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task Queue_byte_limit_drops_only_when_next_datagram_would_exceed_cap()
    {
        var probe = new SessionProbe();
        TaskCompletionSource gate = Hold(probe);
        int dataLength = StreamCoreWire.HeaderBytes + 12; // 52 bytes; cap 100 admits one data packet
        await using var harness = new DemuxHarness(TestOptions.Create(
            probe.Handler, inboundQueueMaxDatagrams: 10, inboundQueueMaxBytes: 100));
        StreamCoreSessionId sid = TestWire.SessionId(1);
        HandlerCall call = await harness.HandshakeAsync(probe, sid, EndpointA);
        byte[] d1 = TestWire.Packet(StreamCorePacketKind.Data, sid, StreamCoreRole.Initiator, 12, fill: 1);
        byte[] d2 = TestWire.Packet(StreamCorePacketKind.Data, sid, StreamCoreRole.Initiator, 12, fill: 2);
        byte[] keepAlive = TestWire.Packet(StreamCorePacketKind.KeepAlive, sid, StreamCoreRole.Initiator, 0);
        Assert.Equal(dataLength, d1.Length);
        Assert.Equal(StreamCoreWire.HeaderBytes, keepAlive.Length);
        await harness.SendAsync(d1, EndpointA);
        await harness.SendAsync(d2, EndpointA);
        await harness.SendAsync(keepAlive, EndpointA);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.DroppedQueueFullBytes);
        Assert.Equal(0, stats.DroppedQueueFullPackets);
        Assert.Equal(2, stats.QueuedDatagrams);
        Assert.Equal(dataLength + keepAlive.Length, stats.QueuedBytes);
        byte[] buffer = new byte[128];
        int n1 = await call.Transport.ReceiveAsync(buffer, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(d1, buffer[..n1].ToArray());
        int n2 = await call.Transport.ReceiveAsync(buffer, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(keepAlive, buffer[..n2].ToArray());
        gate.TrySetResult();
        await harness.Demux.WaitForDrainAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task Callback_completion_removes_session_closes_transport_and_releases_ip_slot()
    {
        var probe = new SessionProbe();
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler, maxSessions: 1, maxPendingSessions: 2, maxSessionsPerIp: 1, maxPendingPerIp: 2));
        StreamCoreSessionId sid1 = TestWire.SessionId(1);
        HandlerCall call1 = await harness.HandshakeAsync(probe, sid1, EndpointA);
        await TestWait.UntilAsync(() => harness.Demux.GetStats() is { ActiveSessions: 0, SessionsCompleted: 1 }, 5000, "completed callback cleanup");
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(0, stats.ActiveSessions);
        Assert.Equal(1, stats.SessionsCompleted);
        Assert.Equal(1, stats.SessionsAccepted);
        Assert.Equal(0, stats.QueuedDatagrams);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => call1.Transport.SendAsync(new byte[] { 1 }, CancellationToken.None).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => call1.Transport.ReceiveAsync(new byte[8], CancellationToken.None).AsTask());
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Data, sid1, StreamCoreRole.Initiator, 4), EndpointA);
        Assert.Equal(1, harness.Demux.GetStats().DroppedForeignSession);
        StreamCoreSessionId sid2 = TestWire.SessionId(4);
        await harness.HandshakeAsync(probe, sid2, EndpointA2);
        await TestWait.UntilAsync(() => harness.Demux.GetStats() is { ActiveSessions: 0, SessionsCompleted: 2 }, 5000, "second completed callback cleanup");
        Assert.Equal(2, harness.Demux.GetStats().SessionsAccepted);
    }

    [Fact]
    public async Task Callback_fault_removes_session_and_releases_ip_slot()
    {
        var probe = new SessionProbe
        {
            Behavior = (_, _) => Task.FromException(new InvalidOperationException("handler boom")),
        };
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler, maxSessions: 1, maxPendingSessions: 2, maxSessionsPerIp: 1, maxPendingPerIp: 2));
        StreamCoreSessionId sid1 = TestWire.SessionId(1);
        HandlerCall call1 = await harness.HandshakeAsync(probe, sid1, EndpointA);
        await TestWait.UntilAsync(() => harness.Demux.GetStats() is { ActiveSessions: 0, SessionsFaulted: 1 }, 5000, "faulted callback cleanup");
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.SessionsFaulted);
        Assert.Equal(0, stats.SessionsCompleted);
        Assert.Equal(0, stats.ActiveSessions);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => call1.Transport.ReceiveAsync(new byte[8], CancellationToken.None).AsTask());

        probe.Behavior = (_, _) => Task.CompletedTask;
        await harness.HandshakeAsync(probe, TestWire.SessionId(5), EndpointA2);
        await TestWait.UntilAsync(() => harness.Demux.GetStats() is { ActiveSessions: 0, SessionsCompleted: 1 }, 5000, "replacement session cleanup");
        stats = harness.Demux.GetStats();
        Assert.Equal(2, stats.SessionsAccepted);
        Assert.Equal(1, stats.SessionsFaulted);
    }

    [Fact]
    public async Task Callback_cancellation_on_shutdown_token_marks_cancelled_and_cleans_up()
    {
        var probe = new SessionProbe
        {
            Behavior = async (_, cancellationToken) => await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false),
        };
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler));
        HandlerCall call = await harness.HandshakeAsync(probe, TestWire.SessionId(1), EndpointA);
        harness.ShutdownCts.Cancel();
        await TestWait.UntilAsync(() => harness.Demux.GetStats() is { ActiveSessions: 0, SessionsCancelled: 1 }, 5000, "cancelled callback cleanup");
        Assert.True(call.CancellationToken.IsCancellationRequested);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => call.Transport.SendAsync(new byte[] { 1 }, CancellationToken.None).AsTask());
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.SessionsCancelled);
        Assert.Equal(0, stats.SessionsCompleted);
    }

    [Fact]
    public async Task BeginShutdown_drops_new_packets_and_abort_clears_state_idempotently()
    {
        var probe = new SessionProbe();
        TaskCompletionSource gate = Hold(probe);
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler, maxSessions: 4, maxPendingSessions: 4, maxSessionsPerIp: 4, maxPendingPerIp: 4));
        StreamCoreSessionId sid1 = TestWire.SessionId(1);
        StreamCoreSessionId sid2 = TestWire.SessionId(2);
        HandlerCall call = await harness.HandshakeAsync(probe, sid1, EndpointA);
        harness.Demux.BeginShutdown();
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Data, sid1, StreamCoreRole.Initiator, 4), EndpointA);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid2, StreamCoreRole.Initiator, 16), EndpointA2);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(2, stats.DroppedClosed);
        Assert.Equal(1, stats.ActiveSessions);
        Assert.Equal(0, stats.PendingSessions);
        Assert.Equal(2, harness.SentCount);

        Assert.Equal(1, harness.Demux.AbortAllSessions());
        Assert.Equal(0, harness.Demux.AbortAllSessions());
        stats = harness.Demux.GetStats();
        Assert.Equal(0, stats.ActiveSessions);
        Assert.Equal(0, stats.PendingSessions);
        Assert.Equal(0, stats.QueuedDatagrams);
        Assert.Equal(1, stats.SessionsForcedClosed);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => call.Transport.ReceiveAsync(new byte[8], CancellationToken.None).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => call.Transport.SendAsync(new byte[] { 1 }, CancellationToken.None).AsTask());
        gate.TrySetResult();
        await Task.Delay(100);
        stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.SessionsForcedClosed);
        Assert.Equal(0, stats.SessionsCompleted);
        Assert.Equal(0, stats.SessionsCancelled);
        Assert.Equal(0, stats.ActiveSessions);
    }

    [Fact]
    public async Task WaitForDrain_times_out_while_active_then_completes_when_handler_finishes()
    {
        var probe = new SessionProbe();
        TaskCompletionSource gate = Hold(probe);
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler));
        await harness.HandshakeAsync(probe, TestWire.SessionId(1), EndpointA);
        var stopwatch = Stopwatch.StartNew();
        await harness.Demux.WaitForDrainAsync(TimeSpan.FromMilliseconds(80));
        Assert.True(stopwatch.ElapsedMilliseconds >= 50, "drain timeout returned too early");
        Assert.Equal(1, harness.Demux.ActiveSessionCount);
        gate.TrySetResult();
        await harness.Demux.WaitForDrainAsync(TimeSpan.FromSeconds(5)).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, harness.Demux.ActiveSessionCount);
        Assert.True(stopwatch.ElapsedMilliseconds < 2000, "drain did not wake promptly after handler completion");
    }

    [Fact]
    public async Task Handshake_processor_exceptions_drop_but_not_implemented_surfaces()
    {
        var probe = new SessionProbe();
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler));
        StreamCoreSessionId sid = TestWire.SessionId(6);
        harness.Handshake.ProcessException = new InvalidOperationException("bad processor");
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 16), EndpointA);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.HandshakeProcessorErrors);
        Assert.Equal(0, stats.ActiveSessions);
        Assert.Equal(0, stats.PendingSessions);
        Assert.Equal(0, harness.SentCount);
        Assert.Empty(probe.Calls);

        harness.Handshake.ProcessException = new NotImplementedException("stub");
        await Assert.ThrowsAsync<NotImplementedException>(() => harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 16), EndpointA).AsTask());
    }

    [Fact]
    public async Task Handshake_response_above_amplification_bound_is_dropped()
    {
        var probe = new SessionProbe();
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler));
        StreamCoreSessionId sid = TestWire.SessionId(6);
        harness.Handshake.RetryResponseLengthOverride = 169; // Hello is 56 bytes: 169 > 3 * 56
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid, StreamCoreRole.Initiator, 16), EndpointA);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.HandshakeProtocolViolations);
        Assert.Equal(0, stats.HandshakeRetryResponses);
        Assert.Equal(0, harness.SentCount);
        Assert.Equal(0, stats.PendingSessions);
    }

    [Fact]
    public async Task Accept_response_send_failure_rolls_back_session_and_releases_slot()
    {
        var probe = new SessionProbe();
        await using var harness = new DemuxHarness(TestOptions.Create(probe.Handler, maxSessions: 1, maxPendingSessions: 2, maxSessionsPerIp: 1, maxPendingPerIp: 2));
        StreamCoreSessionId sid1 = TestWire.SessionId(1);
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid1, StreamCoreRole.Initiator, 16), EndpointA);
        Assert.Equal(1, harness.SentCount);
        harness.SendInterceptor = (_, _, _) => ValueTask.FromException(new SocketException((int)SocketError.NetworkUnreachable));
        await harness.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sid1, StreamCoreRole.Initiator, 32), EndpointA);
        StreamCoreUdpServerStats stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.HandshakeResponseFailures);
        Assert.Equal(0, stats.HandshakeAcceptResponses);
        Assert.Equal(0, stats.SessionsAccepted);
        Assert.Equal(0, stats.ActiveSessions);
        Assert.Equal(0, stats.PendingSessions);
        Assert.Equal(1, harness.SentCount);
        Assert.Equal(0, harness.Handshake.PendingHandshakes);
        Assert.Empty(probe.Calls);

        harness.SendInterceptor = null;
        await harness.HandshakeAsync(probe, TestWire.SessionId(2), EndpointA2);
        await TestWait.UntilAsync(() => harness.Demux.GetStats() is { ActiveSessions: 0, SessionsCompleted: 1 }, 5000, "replacement session cleanup");
        stats = harness.Demux.GetStats();
        Assert.Equal(1, stats.SessionsAccepted);
        Assert.Equal(1, stats.SessionsCompleted);
    }
}
