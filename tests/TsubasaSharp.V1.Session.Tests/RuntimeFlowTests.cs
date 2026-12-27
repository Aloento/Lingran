using System.Text;
using TsubasaSharp.TS1;
using Xunit;

namespace TsubasaSharp.V1.Session.Tests;

public sealed class RuntimeFlowTests
{
    [Fact]
    public async Task A_dropped_packet_recovers_without_replacing_the_session()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic);
        await runtime.StartAsync();
        Ts1Session session = runtime.CurrentSession!;
        long sessionId = session.SessionId;

        var clientFlow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        var serverFlow = await quic.LatestServerSession.AcceptFlowAsync(clientFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await clientFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await runtime.PulseAsync();
        await SessionTestOps.PumpAsync(runtime, quic);

        MemoryCarrierConnection clientConnection = quic.LatestClientConnection;
        byte[] payload = Encoding.UTF8.GetBytes("this first data packet is deliberately dropped");
        clientConnection.DropNextSends = 1;
        Assert.Equal(payload.Length, await clientFlow.WriteAsync(payload));
        await SessionTestOps.PumpAsync(runtime, quic, rounds: 2);
        Assert.Equal(0, serverFlow.ReadableBytes);

        clock.Advance(100);
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Same(session, runtime.CurrentSession);
        Assert.Equal(1, quic.ConnectCalls);

        clock.Advance(600);
        await runtime.PulseAsync();
        await SessionTestOps.PumpAsync(runtime, quic, rounds: 8);
        await runtime.PulseAsync();

        Assert.Same(session, runtime.CurrentSession);
        Assert.Equal(sessionId, runtime.CurrentSession!.SessionId);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(payload.Length, serverFlow.ReadableBytes);
        byte[] received = new byte[payload.Length];
        Assert.Equal(payload.Length, await serverFlow.ReadAsync(received));
        Assert.Equal(payload, received);
    }

    [Fact]
    public async Task Multiple_flows_are_isolated_when_one_is_reset()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic);
        await runtime.StartAsync();

        var clientA = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        var serverA = await quic.LatestServerSession.AcceptFlowAsync(clientA.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);

        var clientB = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        var serverB = await quic.LatestServerSession.AcceptFlowAsync(clientB.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);

        await clientA.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await clientB.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.NotEqual(clientA.FlowId, clientB.FlowId);

        byte[] dataA = Encoding.UTF8.GetBytes("flow-a-data");
        byte[] dataB = Encoding.UTF8.GetBytes("flow-b-data");
        Assert.Equal(dataA.Length, await clientA.WriteAsync(dataA));
        Assert.Equal(dataB.Length, await clientB.WriteAsync(dataB));
        await SessionTestOps.PumpAsync(runtime, quic);

        byte[] receivedA = new byte[dataA.Length];
        byte[] receivedB = new byte[dataB.Length];
        Assert.Equal(dataA.Length, await serverA.ReadAsync(receivedA));
        Assert.Equal(dataB.Length, await serverB.ReadAsync(receivedB));
        Assert.Equal(dataA, receivedA);
        Assert.Equal(dataB, receivedB);

        await serverA.ResetAsync(Ts1ErrorCode.Cancelled);
        await SessionTestOps.PumpAsync(runtime, quic);
        await clientA.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(clientA.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.Cancelled, clientA.CloseReason);
        Assert.Equal(FlowPhase.Established, clientB.State);
        Assert.False(clientB.IsClosed);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        await Assert.ThrowsAsync<Ts1SessionException>(() => clientA.WriteAsync(new byte[] { 1 }));

        byte[] moreB = Encoding.UTF8.GetBytes("flow-b-continues");
        Assert.Equal(moreB.Length, await clientB.WriteAsync(moreB));
        await SessionTestOps.PumpAsync(runtime, quic);
        byte[] receivedMore = new byte[moreB.Length];
        Assert.Equal(moreB.Length, await serverB.ReadAsync(receivedMore));
        Assert.Equal(moreB, receivedMore);
        Assert.Equal(1, runtime.Status.Generation);
    }

    [Fact]
    public async Task Zero_allowance_backpressure_never_replaces_a_session_and_drains_after_credit_returns()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);
        await runtime.StartAsync();
        Ts1Session session = runtime.CurrentSession!;
        var clientFlow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        var serverFlow = await quic.LatestServerSession.AcceptFlowAsync(clientFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await clientFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));

        await runtime.PulseAsync();
        MemoryCarrierConnection connection = quic.LatestClientConnection;
        connection.Allowance = 0;
        byte[] payload = Encoding.UTF8.GetBytes("waiting for a whole-packet send allowance");
        Assert.Equal(payload.Length, await clientFlow.WriteAsync(payload));
        await runtime.PulseAsync();
        Assert.True(session.Status.HasOutboundBacklog);
        Assert.Equal(0, session.Status.TxAllowanceBytes);
        int sendsBefore = connection.SendCount;

        clock.Advance(60_000);
        await runtime.PulseAsync();
        Assert.Same(session, runtime.CurrentSession);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(sendsBefore, connection.SendCount);
        Assert.Equal(0, serverFlow.ReadableBytes);

        connection.Allowance = int.MaxValue;
        await runtime.PulseAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        Assert.NotNull(runtime.CurrentSession);
        Assert.Equal(session.SessionId, runtime.CurrentSession!.SessionId);
        Assert.Equal(1, quic.ConnectCalls);
        byte[] received = new byte[payload.Length];
        Assert.Equal(payload.Length, await serverFlow.ReadAsync(received));
        Assert.Equal(payload, received);
    }
}