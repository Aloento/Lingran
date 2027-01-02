using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Lingran.StreamCore;
using Xunit.Sdk;

namespace Lingran.StreamCore.Blackbox.Tests;

public sealed class HandshakeCookieTests
{
    private static byte[] Secret() => StreamIo.RandomBytes(32, 4242);

    private static StreamCoreHandshakeServerOptions Options(byte[] secret, int maxPending = 64, int pendingTimeoutMs = 5000, int requestsPerSecond = 10000, int burst = 10000)
        => new()
        {
            CookieSecret = secret,
            MaxRequestsPerIpPerSecond = requestsPerSecond,
            PerIpBurst = burst,
            MaxPendingHandshakes = maxPending,
            PendingHandshakeTimeoutMs = pendingTimeoutMs,
            MaxTrackedIps = 128,
        };

    [Fact]
    public async Task HelloWithoutCookie_GetsRetry_ThenCookieHelloAccepted_PendingBindsSessionAndRole()
    {
        using Socket serverSocket = HandshakeHarness.CreateServerSocket(out _);
        using var server = new StreamCoreHandshakeServer(Options(Secret()));
        const long nowMs = 1_000_000;
        await using CapturedHandshake capture = await HandshakeHarness.CaptureCookieHelloAsync(server, serverSocket, nowMs, TestWait.Short, keepClientAlive: true);

        byte[] response = new byte[4096];
        StreamCoreHandshakeDecision decision = server.ProcessDatagram(capture.CookieHello, capture.Remote, nowMs, response);
        Assert.Equal(StreamCoreHandshakeAction.SendAccept, decision.Action);
        Assert.NotNull(decision.AcceptedContext);
        StreamCoreSessionContext accepted = decision.AcceptedContext!.Value;
        Assert.Equal(capture.Info.SessionId, accepted.SessionId);
        Assert.Equal(StreamCoreRole.Responder, accepted.LocalRole);
        accepted.Validate();
        Assert.True(decision.ResponseLength > 0, "SendAccept must serialize an Accept datagram.");
        Assert.True(decision.ResponseLength <= capture.CookieHello.Length * 3, $"Accept response {decision.ResponseLength} B exceeds 3x cookie Hello {capture.CookieHello.Length} B.");
        Assert.True(StreamCoreWire.TryParsePacketInfo(response.AsSpan(0, decision.ResponseLength), out StreamCorePacketInfo acceptInfo), "Accept response must be a valid wire-v2 packet.");
        Assert.Equal(StreamCorePacketKind.Accept, acceptInfo.Kind);
        Assert.Equal(StreamCoreRole.Responder, acceptInfo.Direction);
        Assert.Equal(capture.Info.SessionId, acceptInfo.SessionId);
        Assert.Equal(1, server.PendingHandshakes);

        await HandshakeHarness.SendToAsync(serverSocket, response, decision.ResponseLength, capture.Remote);
        StreamCoreSessionContext clientContext = await capture.Client!.ConnectTask!.WithDeadline(TestWait.Default, "client ConnectAsync completion");
        Assert.Equal(capture.Info.SessionId, clientContext.SessionId);
        Assert.Equal(StreamCoreRole.Initiator, clientContext.LocalRole);
        clientContext.Validate();

        Assert.True(server.TryTakePending(capture.Info.SessionId, out StreamCoreSessionContext pending));
        Assert.Equal(clientContext.SessionId, pending.SessionId);
        Assert.Equal(StreamCoreRole.Responder, pending.LocalRole);
        Assert.Equal(0, server.PendingHandshakes);
        Assert.False(server.TryTakePending(capture.Info.SessionId, out _));
        Assert.False(server.TryTakePending(StreamCoreSessionId.CreateRandom(), out _));
    }

    [Fact]
    public async Task TamperedCookie_WrongEndpoint_StaleTimestamp_AndReplay_AreRejected()
    {
        using Socket serverSocket = HandshakeHarness.CreateServerSocket(out _);
        using var server = new StreamCoreHandshakeServer(Options(Secret()));
        const long nowMs = 5_000_000;
        await using CapturedHandshake capture = await HandshakeHarness.CaptureCookieHelloAsync(server, serverSocket, nowMs, TestWait.Short, keepClientAlive: true);
        byte[] response = new byte[4096];

        byte[] tampered = capture.CookieHello.ToArray();
        tampered[^1] ^= 0x5A;
        StreamCoreHandshakeDecision tamperedDecision = server.ProcessDatagram(tampered, capture.Remote, nowMs, response);
        Assert.NotEqual(StreamCoreHandshakeAction.SendAccept, tamperedDecision.Action);
        Assert.Null(tamperedDecision.AcceptedContext);
        Assert.True(tamperedDecision.ResponseLength <= tampered.Length * 3, "Rejection response must also respect the 3x amplification cap.");
        Assert.False(server.TryTakePending(capture.Info.SessionId, out _));
        Assert.Equal(0, server.PendingHandshakes);

        var wrongPort = new IPEndPoint(IPAddress.Loopback, capture.Remote.Port == 65535 ? 1 : capture.Remote.Port + 1);
        StreamCoreHandshakeDecision wrongPortDecision = server.ProcessDatagram(capture.CookieHello, wrongPort, nowMs, response);
        Assert.NotEqual(StreamCoreHandshakeAction.SendAccept, wrongPortDecision.Action);
        Assert.Null(wrongPortDecision.AcceptedContext);
        Assert.True(wrongPortDecision.ResponseLength <= capture.CookieHello.Length * 3);
        Assert.False(server.TryTakePending(capture.Info.SessionId, out _));
        Assert.Equal(0, server.PendingHandshakes);

        var wrongIp = new IPEndPoint(IPAddress.Parse("127.0.0.2"), capture.Remote.Port);
        StreamCoreHandshakeDecision wrongIpDecision = server.ProcessDatagram(capture.CookieHello, wrongIp, nowMs, response);
        Assert.NotEqual(StreamCoreHandshakeAction.SendAccept, wrongIpDecision.Action);
        Assert.Null(wrongIpDecision.AcceptedContext);
        Assert.Equal(0, server.PendingHandshakes);

        long dayMs = (long)TimeSpan.FromDays(1).TotalMilliseconds;
        StreamCoreHandshakeDecision staleDecision = server.ProcessDatagram(capture.CookieHello, capture.Remote, nowMs + dayMs, response);
        Assert.NotEqual(StreamCoreHandshakeAction.SendAccept, staleDecision.Action);
        Assert.Null(staleDecision.AcceptedContext);
        Assert.False(server.TryTakePending(capture.Info.SessionId, out _));
        Assert.Equal(0, server.PendingHandshakes);

        StreamCoreHandshakeDecision acceptDecision = server.ProcessDatagram(capture.CookieHello, capture.Remote, nowMs, response);
        Assert.Equal(StreamCoreHandshakeAction.SendAccept, acceptDecision.Action);
        Assert.Equal(1, server.PendingHandshakes);
        Assert.True(server.TryTakePending(capture.Info.SessionId, out StreamCoreSessionContext pending));
        Assert.Equal(StreamCoreRole.Responder, pending.LocalRole);
        Assert.Equal(0, server.PendingHandshakes);

        StreamCoreHandshakeDecision replayDecision = server.ProcessDatagram(capture.CookieHello, capture.Remote, nowMs, response);
        Assert.Equal(StreamCoreHandshakeAction.SendAccept, replayDecision.Action);
        Assert.Null(replayDecision.AcceptedContext);
        Assert.Equal(acceptDecision.ResponseLength, replayDecision.ResponseLength);
        Assert.True(replayDecision.ResponseLength <= capture.CookieHello.Length * 3);
        Assert.Equal(0, server.PendingHandshakes);
        Assert.False(server.TryTakePending(capture.Info.SessionId, out _));

        StreamCoreHandshakeDecision malformedDecision = server.ProcessDatagram(new byte[] { 1, 2, 3 }, capture.Remote, nowMs, response);
        Assert.Equal(StreamCoreHandshakeAction.Drop, malformedDecision.Action);
        Assert.Equal(0, malformedDecision.ResponseLength);
        Assert.Null(malformedDecision.AcceptedContext);
    }

    [Fact]
    public async Task PerIpRateLimit_DropsAboveBurst_Refills_AndIsolatesOtherIps()
    {
        (byte[] hello, IPEndPoint remote) = await HandshakeHarness.CaptureInitialHelloAsync(TestWait.Short);
        Assert.True(StreamCoreWire.TryParsePacketInfo(hello, out StreamCorePacketInfo info));
        Assert.Equal(StreamCorePacketKind.Hello, info.Kind);

        using var server = new StreamCoreHandshakeServer(Options(Secret(), requestsPerSecond: 1, burst: 2));
        byte[] response = new byte[4096];
        const long nowMs = 50_000;
        int allowed = 0;
        bool sawDrop = false;
        for (int i = 0; i < 20; i++)
        {
            StreamCoreHandshakeDecision decision = server.ProcessDatagram(hello, remote, nowMs, response);
            if (decision.Action == StreamCoreHandshakeAction.Drop)
            {
                sawDrop = true;
                Assert.Equal(0, decision.ResponseLength);
                Assert.Null(decision.AcceptedContext);
            }
            else
            {
                Assert.False(sawDrop, "Per-IP bucket allowed a request after it started dropping at the same timestamp.");
                Assert.Equal(StreamCoreHandshakeAction.SendRetry, decision.Action);
                Assert.True(decision.ResponseLength > 0 && decision.ResponseLength <= hello.Length * 3);
                allowed++;
            }
        }
        Assert.True(sawDrop, "20 requests at the same instant must exhaust PerIpBurst=2.");
        Assert.True(allowed is >= 1 and <= 2, $"PerIpBurst=2 should allow 1..2 requests at the same timestamp; allowed={allowed}.");
        Assert.Equal(0, server.PendingHandshakes);

        StreamCoreHandshakeDecision refilled = server.ProcessDatagram(hello, remote, nowMs + 2000, response);
        Assert.Equal(StreamCoreHandshakeAction.SendRetry, refilled.Action);
        Assert.True(refilled.ResponseLength > 0 && refilled.ResponseLength <= hello.Length * 3);

        var otherIp = new IPEndPoint(IPAddress.Parse("127.0.0.2"), remote.Port);
        StreamCoreHandshakeDecision other = server.ProcessDatagram(hello, otherIp, nowMs, response);
        Assert.Equal(StreamCoreHandshakeAction.SendRetry, other.Action);
        Assert.True(other.ResponseLength > 0);
        Assert.Equal(0, server.PendingHandshakes);
    }

    [Fact]
    public async Task MaxPendingHandshakesFull_FailsClosed_ThenRecoversAfterTryTake_ExpiredEntrySwept()
    {
        byte[] secret = Secret();
        using Socket serverSocket = HandshakeHarness.CreateServerSocket(out _);
        using var server = new StreamCoreHandshakeServer(Options(secret, maxPending: 1));
        const long nowMs = 77_000;
        await using CapturedHandshake capA = await HandshakeHarness.CaptureCookieHelloAsync(server, serverSocket, nowMs, TestWait.Short, keepClientAlive: false);
        await using CapturedHandshake capB = await HandshakeHarness.CaptureCookieHelloAsync(server, serverSocket, nowMs, TestWait.Short, keepClientAlive: false);
        byte[] response = new byte[4096];

        StreamCoreHandshakeDecision acceptA = server.ProcessDatagram(capA.CookieHello, capA.Remote, nowMs, response);
        Assert.Equal(StreamCoreHandshakeAction.SendAccept, acceptA.Action);
        Assert.Equal(1, server.PendingHandshakes);

        StreamCoreHandshakeDecision fullB = server.ProcessDatagram(capB.CookieHello, capB.Remote, nowMs, response);
        Assert.Equal(StreamCoreHandshakeAction.Drop, fullB.Action);
        Assert.Equal(0, fullB.ResponseLength);
        Assert.Null(fullB.AcceptedContext);
        Assert.Equal(1, server.PendingHandshakes);
        Assert.False(server.TryTakePending(capB.Info.SessionId, out _));

        Assert.True(server.TryTakePending(capA.Info.SessionId, out StreamCoreSessionContext pendingA));
        Assert.Equal(StreamCoreRole.Responder, pendingA.LocalRole);
        Assert.Equal(0, server.PendingHandshakes);

        StreamCoreHandshakeDecision acceptB = server.ProcessDatagram(capB.CookieHello, capB.Remote, nowMs, response);
        Assert.Equal(StreamCoreHandshakeAction.SendAccept, acceptB.Action);
        Assert.Equal(1, server.PendingHandshakes);
        Assert.True(server.TryTakePending(capB.Info.SessionId, out _));
        Assert.Equal(0, server.PendingHandshakes);

        using var shortLived = new StreamCoreHandshakeServer(Options(secret, maxPending: 1, pendingTimeoutMs: 100));
        const long t = 77_000;
        StreamCoreHandshakeDecision acceptExpiring = shortLived.ProcessDatagram(capA.CookieHello, capA.Remote, t, response);
        Assert.Equal(StreamCoreHandshakeAction.SendAccept, acceptExpiring.Action);
        Assert.Equal(1, shortLived.PendingHandshakes);

        StreamCoreHandshakeDecision sweep = shortLived.ProcessDatagram(capB.InitialHello, capB.Remote, t + 500, response);
        Assert.NotEqual(StreamCoreHandshakeAction.SendAccept, sweep.Action);
        Assert.Equal(0, shortLived.PendingHandshakes);
        Assert.False(shortLived.TryTakePending(capA.Info.SessionId, out _));
    }

    [Fact]
    public async Task ConcurrentHandshakes_PendingTableBindsEverySessionAndRole()
    {
        using Socket serverSocket = HandshakeHarness.CreateServerSocket(out IPEndPoint endpoint);
        using var server = new StreamCoreHandshakeServer(Options(Secret(), maxPending: 32));
        const int count = 8;
        var clients = new List<HandshakeUdpClient>();
        for (int i = 0; i < count; i++)
        {
            var client = new HandshakeUdpClient(endpoint);
            client.StartConnect();
            clients.Add(client);
        }

        using var pumpCts = new CancellationTokenSource();
        Task pump = Task.Run(async () =>
        {
            byte[] receiveBuffer = new byte[4096];
            byte[] responseBuffer = new byte[4096];
            EndPoint any = new IPEndPoint(IPAddress.Any, 0);
            while (!pumpCts.IsCancellationRequested)
            {
                SocketReceiveFromResult result;
                try
                {
                    result = await serverSocket.ReceiveFromAsync(receiveBuffer.AsMemory(), SocketFlags.None, any, pumpCts.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                byte[] datagram = receiveBuffer.AsSpan(0, result.ReceivedBytes).ToArray();
                var remote = (IPEndPoint)result.RemoteEndPoint;
                StreamCoreHandshakeDecision decision = server.ProcessDatagram(datagram, remote, 1_000_000, responseBuffer);
                if (decision.ResponseLength <= 0) continue;
                byte[] reply = responseBuffer.AsSpan(0, decision.ResponseLength).ToArray();
                await serverSocket.SendToAsync(reply.AsMemory(), SocketFlags.None, remote, pumpCts.Token);
            }
        });

        try
        {
            Task<StreamCoreSessionContext>[] connectTasks = clients.Select(c => c.ConnectTask!).ToArray();
            StreamCoreSessionContext[] clientContexts = await Task.WhenAll(connectTasks).WithDeadline(TestWait.Default, "8 concurrent ConnectAsync clients");
            Assert.Equal(count, clientContexts.Length);
            Assert.Equal(count, clientContexts.Select(c => c.SessionId).Distinct().Count());
            foreach (StreamCoreSessionContext context in clientContexts)
            {
                context.Validate();
                Assert.Equal(StreamCoreRole.Initiator, context.LocalRole);
                Assert.False(context.SessionId.IsZero);
            }

            Assert.Equal(count, server.PendingHandshakes);
            var taken = new List<StreamCoreSessionContext>();
            foreach (StreamCoreSessionContext clientContext in clientContexts)
            {
                Assert.True(server.TryTakePending(clientContext.SessionId, out StreamCoreSessionContext pending), $"Pending handshake for {clientContext.SessionId} must exist.");
                Assert.Equal(clientContext.SessionId, pending.SessionId);
                Assert.Equal(StreamCoreRole.Responder, pending.LocalRole);
                pending.Validate();
                taken.Add(pending);
            }
            Assert.Equal(count, taken.Select(t => t.SessionId).Distinct().Count());
            Assert.Equal(0, server.PendingHandshakes);
        }
        finally
        {
            pumpCts.Cancel();
            try
            {
                await pump.WithDeadline(TestWait.Short, "handshake pump shutdown");
            }
            catch (OperationCanceledException)
            {
            }
            foreach (HandshakeUdpClient client in clients)
            {
                await client.StopAsync();
                client.Dispose();
            }
        }
    }

    [Fact]
    public async Task ConnectAsync_And_AcceptAsync_CompleteOverLoopback()
    {
        using Socket initiatorSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using Socket responderSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        initiatorSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        responderSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        initiatorSocket.Connect(responderSocket.LocalEndPoint!);
        responderSocket.Connect(initiatorSocket.LocalEndPoint!);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        StreamCoreHandshakeServerOptions serverOptions = Options(Secret());
        Task<StreamCoreSessionContext> acceptTask = StreamCoreHandshake.AcceptAsync(responderSocket, serverOptions, cts.Token);
        Task<StreamCoreSessionContext> connectTask = StreamCoreHandshake.ConnectAsync(
            initiatorSocket,
            new StreamCoreHandshakeOptions { HandshakeTimeoutMs = 5000, RetransmitMs = 20 },
            cts.Token);
        StreamCoreSessionContext accepted = await acceptTask.WithDeadline(TestWait.Default, "AcceptAsync over connected UDP");
        StreamCoreSessionContext initiated = await connectTask.WithDeadline(TestWait.Default, "ConnectAsync over connected UDP");
        accepted.Validate();
        initiated.Validate();
        Assert.Equal(initiated.SessionId, accepted.SessionId);
        Assert.Equal(StreamCoreRole.Initiator, initiated.LocalRole);
        Assert.Equal(StreamCoreRole.Responder, accepted.LocalRole);
        Assert.False(initiated.SessionId.IsZero);
    }

    [Fact]
    public async Task ConnectAsync_RespectsConfiguredTimeout_AndExternalCancellation()
    {
        using Socket blackhole = HandshakeHarness.CreateServerSocket(out IPEndPoint endpoint);
        using Socket timeoutSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        timeoutSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        timeoutSocket.Connect(endpoint);
        Task timeoutTask = StreamCoreHandshake.ConnectAsync(
            timeoutSocket,
            new StreamCoreHandshakeOptions { HandshakeTimeoutMs = 300, RetransmitMs = 50 },
            CancellationToken.None);
        var stopwatch = Stopwatch.StartNew();
        bool timeoutCompleted = await StreamIo.FinishesWithinAsync(timeoutTask, TimeSpan.FromSeconds(3));
        Assert.True(timeoutCompleted, "ConnectAsync ignored HandshakeTimeoutMs=300 and did not finish within 3 s.");
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(2.5), $"HandshakeTimeoutMs=300 took {stopwatch.ElapsedMilliseconds} ms.");
        Assert.True(timeoutTask.IsFaulted || timeoutTask.IsCanceled, "ConnectAsync against a silent peer must fail, not succeed.");

        using Socket cancelSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        cancelSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        cancelSocket.Connect(endpoint);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        Task cancelTask = StreamCoreHandshake.ConnectAsync(
            cancelSocket,
            new StreamCoreHandshakeOptions { HandshakeTimeoutMs = 5000, RetransmitMs = 50 },
            cts.Token);
        var cancelWatch = Stopwatch.StartNew();
        bool cancelCompleted = await StreamIo.FinishesWithinAsync(cancelTask, TimeSpan.FromSeconds(2));
        Assert.True(cancelCompleted, "ConnectAsync ignored external cancellation.");
        Assert.True(cancelWatch.Elapsed < TimeSpan.FromSeconds(1.5), $"External cancellation took {cancelWatch.ElapsedMilliseconds} ms.");
        Assert.True(cancelTask.IsCanceled || cancelTask.IsFaulted, "Cancelled ConnectAsync must not complete successfully.");
    }
}
