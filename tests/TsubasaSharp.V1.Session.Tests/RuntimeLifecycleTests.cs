using System.Text;
using TsubasaSharp.TS1;
using Xunit;

namespace TsubasaSharp.V1.Session.Tests;

public sealed class RuntimeLifecycleTests
{
    [Fact]
    public async Task Starts_on_quic_and_opens_accepts_and_exchanges_bytes()
    {
        var clock = new TestClock();
        var gate = new TestAuthenticationGate();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, gate, SessionTestOps.FastNoProgressOptions(30_000), quic, t1);

        await runtime.StartAsync();

        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.CurrentCarrier);
        Assert.Null(runtime.Status.PreviousCarrier);
        Assert.Null(runtime.Status.LastSwitchReason);
        Assert.Null(runtime.Status.LastReconnectReason);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(0, t1.ConnectCalls);
        Assert.Equal(0, t1.HealthCalls);
        Assert.Single(gate.Calls);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, gate.Calls[0].CarrierKind);
        Assert.NotNull(runtime.CurrentSession);

        var clientFlow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);

        Ts1Session server = quic.LatestServerSession;
        Assert.Contains(clientFlow.FlowId, server.PendingAcceptFlowIds);
        var serverFlow = await server.AcceptFlowAsync(clientFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await clientFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(FlowPhase.Established, clientFlow.State);

        byte[] sent = Encoding.UTF8.GetBytes("session runtime payload");
        Assert.Equal(sent.Length, await clientFlow.WriteAsync(sent));
        await SessionTestOps.PumpAsync(runtime, quic);

        Assert.Equal(sent.Length, serverFlow.ReadableBytes);
        byte[] received = new byte[sent.Length];
        Assert.Equal(sent.Length, await serverFlow.ReadAsync(received));
        Assert.Equal(sent, received);
        Assert.False(clientFlow.IsClosed);
        Assert.False(serverFlow.IsClosed);
    }

    [Fact]
    public async Task Local_close_ends_the_session_and_does_not_reconnect()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic);
        await runtime.StartAsync();

        Ts1Session client = runtime.CurrentSession!;
        MemoryCarrierConnection serverConnection = quic.LatestServerConnection;
        Ts1Session server = quic.LatestServerSession;
        await runtime.CloseAsync();

        Assert.Equal(Ts1RuntimeState.Closed, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.True(client.Status.IsClosed);
        Assert.True(client.Status.ClosedLocally);

        serverConnection.DeliverPendingToObserver();
        await server.PulseAsync();
        Assert.True(server.Status.IsClosed);
        Assert.True(server.Status.ClosedByPeer);
        Assert.Equal((ushort)Ts1ErrorCode.NoError, server.Status.CloseCode);

        int connectsBefore = quic.ConnectCalls;
        clock.Advance(60_000);
        await runtime.PulseAsync();
        Assert.Equal(connectsBefore, quic.ConnectCalls);
        Assert.Equal(Ts1RuntimeState.Closed, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
    }

    [Fact]
    public async Task Peer_session_close_reconnects_as_a_new_session_without_faking_a_carrier_switch()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic);
        await runtime.StartAsync();

        long firstSessionId = runtime.CurrentSession!.SessionId;
        Ts1Session server = quic.LatestServerSession;
        await server.CloseAsync();

        quic.LatestClientConnection.DeliverPendingToObserver();
        await runtime.PulseAsync();

        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.CurrentCarrier);
        Assert.Equal(2, runtime.Status.Generation);
        Assert.Equal(2, quic.ConnectCalls);
        Assert.NotEqual(firstSessionId, runtime.CurrentSession!.SessionId);
        Assert.Equal(Ts1SwitchReason.SessionClosed, runtime.Status.LastReconnectReason);
        Assert.Equal(clock.NowMs, runtime.Status.LastReconnectAtMs);
        Assert.Null(runtime.Status.LastSwitchReason);
        Assert.Null(runtime.Status.PreviousCarrier);
        Assert.Null(runtime.Status.LastCarrierCloseReason);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);
    }
}