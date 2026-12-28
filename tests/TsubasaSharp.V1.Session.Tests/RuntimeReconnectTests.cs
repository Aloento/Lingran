using System.Text;
using TsubasaSharp.TS1;
using Xunit;

namespace TsubasaSharp.V1.Session.Tests;

public sealed class RuntimeReconnectTests
{
    [Fact]
    public async Task Carrier_loss_switches_to_the_next_carrier_and_starts_a_fresh_session_without_replaying_flows()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        var gate = new TestAuthenticationGate();
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, gate, SessionTestOps.FastNoProgressOptions(30_000), quic, t1);
        await runtime.StartAsync();

        Ts1Session oldSession = runtime.CurrentSession!;
        long oldSessionId = oldSession.SessionId;
        Ts1Session oldServerSession = quic.LatestServerSession;
        var oldFlow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        var oldServerFlow = await oldServerSession.AcceptFlowAsync(oldFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await oldFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        byte[] oldPayload = Encoding.UTF8.GetBytes("accepted in the old session");
        Assert.Equal(oldPayload.Length, await oldFlow.WriteAsync(oldPayload));
        await SessionTestOps.PumpAsync(runtime, quic);
        byte[] oldReceived = new byte[oldPayload.Length];
        Assert.Equal(oldPayload.Length, await oldServerFlow.ReadAsync(oldReceived));
        Assert.Equal(oldPayload, oldReceived);
        uint oldFlowId = oldFlow.FlowId;
        await runtime.PulseAsync();

        long switchAt = clock.NowMs;
        quic.LatestClientConnection.SimulateCarrierClosure(Ts1CarrierCloseReason.TransportFailure, "test link down");
        await runtime.PulseAsync();

        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.PreviousCarrier);
        Assert.Equal(Ts1SwitchReason.CarrierClosed, runtime.Status.LastSwitchReason);
        Assert.Equal(Ts1SwitchReason.CarrierClosed, runtime.Status.LastReconnectReason);
        Assert.Equal(switchAt, runtime.Status.LastSwitchAtMs);
        Assert.Equal(switchAt, runtime.Status.LastReconnectAtMs);
        Assert.Equal(2, runtime.Status.Generation);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);
        Assert.Equal(Ts1CarrierCloseReason.TransportFailure, runtime.Status.LastCarrierCloseReason);
        Assert.Equal(runtime.CurrentSession!.SessionId, runtime.Status.ActiveSessionId);
        Assert.NotEqual(oldSessionId, runtime.CurrentSession!.SessionId);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(1, t1.ConnectCalls);
        Assert.Equal(2, gate.Calls.Count);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, gate.Calls[1].CarrierKind);
        Assert.Equal(2, gate.Calls[1].Generation);

        Assert.True(oldSession.Status.IsClosed);
        Assert.True(oldSession.Status.ClosedByCarrier);
        Assert.True(oldFlow.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.CarrierLost, oldFlow.CloseReason);
        Ts1SessionException writeAfterLoss = await Assert.ThrowsAsync<Ts1SessionException>(
            () => oldFlow.WriteAsync(new byte[] { 1 }));
        Assert.Equal(Ts1SessionErrorKind.CarrierLost, writeAfterLoss.Kind);
        Assert.Equal(oldFlowId, writeAfterLoss.FlowId);

        Ts1Session newServer = t1.LatestServerSession;
        Assert.NotEqual(oldServerSession.SessionId, newServer.SessionId);
        Assert.Empty(newServer.PendingAcceptFlowIds);

        var newFlow = await runtime.OpenReliableBytesAsync();
        Assert.Equal(oldFlowId, newFlow.FlowId);
        Assert.NotSame(oldFlow, newFlow);
        await SessionTestOps.PumpAsync(runtime, t1);
        var newServerFlow = await newServer.AcceptFlowAsync(newFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, t1);
        await newFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        byte[] newPayload = Encoding.UTF8.GetBytes("only this new flow data exists");
        Assert.Equal(newPayload.Length, await newFlow.WriteAsync(newPayload));
        await SessionTestOps.PumpAsync(runtime, t1);
        byte[] newReceived = new byte[newPayload.Length];
        Assert.Equal(newPayload.Length, await newServerFlow.ReadAsync(newReceived));
        Assert.Equal(newPayload, newReceived);
        Assert.Equal(2, runtime.Status.Generation);
    }

    [Fact]
    public async Task Same_carrier_reconnect_reports_a_reconnect_but_does_not_fake_a_carrier_switch()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic, t1);
        await runtime.StartAsync();
        long firstSession = runtime.CurrentSession!.SessionId;

        t1.Healthy = false;
        quic.LatestClientConnection.SimulateCarrierClosure(Ts1CarrierCloseReason.TransportFailure);
        await runtime.PulseAsync();

        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.CurrentCarrier);
        Assert.Equal(2, runtime.Status.Generation);
        Assert.NotEqual(firstSession, runtime.CurrentSession!.SessionId);
        Assert.Equal(Ts1SwitchReason.CarrierClosed, runtime.Status.LastReconnectReason);
        Assert.Null(runtime.Status.LastSwitchReason);
        Assert.Null(runtime.Status.PreviousCarrier);
        Assert.Null(runtime.Status.LastSwitchAtMs);
        Assert.Equal(2, quic.ConnectCalls);
        Assert.Equal(0, t1.ConnectCalls);
        Assert.Equal(1, t1.HealthCalls);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);
    }

    [Fact]
    public async Task Sustained_no_progress_with_a_backlogged_session_replaces_it_and_closes_old_flows_as_carrier_lost()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic, t1);
        await runtime.StartAsync();
        Ts1Session oldSession = runtime.CurrentSession!;
        long oldSessionId = oldSession.SessionId;

        var oldFlow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        var oldServerFlow = await quic.LatestServerSession.AcceptFlowAsync(oldFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await oldFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await runtime.PulseAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        await runtime.PulseAsync();
        Assert.False(oldSession.Status.HasOutboundBacklog);

        MemoryCarrierConnection serverConnection = quic.LatestServerConnection;
        serverConnection.DropAllOutbound = true;
        byte[] payload = Encoding.UTF8.GetBytes("server reports are now black-holed");
        Assert.Equal(payload.Length, await oldFlow.WriteAsync(payload));
        await SessionTestOps.PumpAsync(runtime, quic);
        await runtime.PulseAsync();
        Assert.True(runtime.CurrentSession!.Status.PendingSendBytes > 0);
        Assert.True(runtime.CurrentSession.Status.TxAllowanceBytes >= runtime.CurrentSession.Status.Mps);
        Assert.True(oldServerFlow.ReadableBytes > 0);

        clock.Advance(4_999);
        await runtime.PulseAsync();
        Assert.Same(oldSession, runtime.CurrentSession);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(1, quic.ConnectCalls);

        clock.Advance(1);
        await runtime.PulseAsync();

        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.PreviousCarrier);
        Assert.Equal(Ts1SwitchReason.NoProgress, runtime.Status.LastSwitchReason);
        Assert.Equal(Ts1SwitchReason.NoProgress, runtime.Status.LastReconnectReason);
        Assert.Equal(clock.NowMs, runtime.Status.LastSwitchAtMs);
        Assert.Equal(2, runtime.Status.Generation);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);
        Assert.Equal(1, t1.ConnectCalls);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.True(oldSession.Status.IsClosed);
        Assert.True(oldSession.Status.ClosedByCarrier);
        Assert.NotEqual(oldSessionId, runtime.CurrentSession!.SessionId);
        Assert.True(oldFlow.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.CarrierLost, oldFlow.CloseReason);
        Ts1SessionException writeAfterReplacement = await Assert.ThrowsAsync<Ts1SessionException>(
            () => oldFlow.WriteAsync(new byte[] { 7 }));
        Assert.Equal(Ts1SessionErrorKind.CarrierLost, writeAfterReplacement.Kind);
    }

    [Fact]
    public async Task No_progress_policy_does_not_replace_an_idle_session_without_outbound_backlog()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);
        await runtime.StartAsync();
        Ts1Session session = runtime.CurrentSession!;
        var flow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        var serverFlow = await quic.LatestServerSession.AcceptFlowAsync(flow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await flow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await runtime.PulseAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        await runtime.PulseAsync();
        Assert.False(session.Status.HasOutboundBacklog);

        clock.Advance(60_000);
        await runtime.PulseAsync();

        Assert.Same(session, runtime.CurrentSession);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(0, runtime.Status.SwitchesInWindow);
        Assert.False(serverFlow.IsClosed);
    }

    [Fact]
    public async Task Failed_replacement_rounds_back_off_then_exhaust_without_connecting_unhealthy_candidates()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        Ts1SessionRuntimeOptions options = SessionTestOps.FastNoProgressOptions(30_000) with
        {
            InitialBackoffMs = 1_000,
            MaxBackoffMs = 30_000,
            MaxConnectRounds = 3,
        };
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), options, quic, t1);
        await runtime.StartAsync();
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(0, t1.ConnectCalls);

        quic.Healthy = false;
        t1.Healthy = false;
        long lossAt = clock.NowMs;
        quic.LatestClientConnection.SimulateCarrierClosure(Ts1CarrierCloseReason.TransportFailure);
        await runtime.PulseAsync();

        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Equal(1, runtime.Status.FailedConnectRounds);
        Assert.Equal(lossAt + 1_000, runtime.Status.NextRetryAtMs);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(0, t1.ConnectCalls);
        int quicHealth = quic.HealthCalls;
        int t1Health = t1.HealthCalls;

        clock.Advance(999);
        await runtime.PulseAsync();
        Assert.Equal(quicHealth, quic.HealthCalls);
        Assert.Equal(t1Health, t1.HealthCalls);
        Assert.Equal(lossAt + 1_000, runtime.Status.NextRetryAtMs);

        clock.Advance(1);
        await runtime.PulseAsync();
        Assert.Equal(2, runtime.Status.FailedConnectRounds);
        Assert.Equal(clock.NowMs + 2_000, runtime.Status.NextRetryAtMs);
        Assert.Equal(quicHealth + 1, quic.HealthCalls);
        Assert.Equal(t1Health + 1, t1.HealthCalls);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);

        clock.Advance(1_999);
        await runtime.PulseAsync();
        Assert.Equal(2, runtime.Status.FailedConnectRounds);
        clock.Advance(1);
        await runtime.PulseAsync();

        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);
        Assert.Equal(3, runtime.Status.FailedConnectRounds);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(0, t1.ConnectCalls);
        int healthAfterExhaustion = quic.HealthCalls;
        clock.Advance(60_000);
        await runtime.PulseAsync();
        Assert.Equal(healthAfterExhaustion, quic.HealthCalls);
        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);

        quic.Healthy = true;
        Assert.True(await runtime.RetryNowAsync());
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.CurrentCarrier);
        Assert.Equal(2, runtime.Status.Generation);
        Assert.Equal(2, quic.ConnectCalls);
        Assert.Equal(Ts1SwitchReason.CarrierClosed, runtime.Status.LastReconnectReason);
        Assert.Null(runtime.Status.LastSwitchReason);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);
    }

    [Fact]
    public async Task Replacement_budget_of_three_switches_per_window_stops_automatic_recovery()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic, t1);
        await runtime.StartAsync();

        quic.LatestClientConnection.SimulateCarrierClosure(Ts1CarrierCloseReason.TransportFailure);
        await runtime.PulseAsync();
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.Equal(2, runtime.Status.Generation);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);

        t1.LatestClientConnection.SimulateCarrierClosure(Ts1CarrierCloseReason.TransportFailure);
        await runtime.PulseAsync();
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.CurrentCarrier);
        Assert.Equal(3, runtime.Status.Generation);
        Assert.Equal(2, runtime.Status.SwitchesInWindow);

        quic.LatestClientConnection.SimulateCarrierClosure(Ts1CarrierCloseReason.TransportFailure);
        await runtime.PulseAsync();
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.Equal(4, runtime.Status.Generation);
        Assert.Equal(3, runtime.Status.SwitchesInWindow);
        Assert.Equal(2, quic.ConnectCalls);
        Assert.Equal(2, t1.ConnectCalls);

        t1.LatestClientConnection.SimulateCarrierClosure(Ts1CarrierCloseReason.TransportFailure);
        await runtime.PulseAsync();

        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.Equal(4, runtime.Status.Generation);
        Assert.Equal(3, runtime.Status.SwitchesInWindow);
        Assert.Equal(2, quic.ConnectCalls);
        Assert.Equal(2, t1.ConnectCalls);
        Assert.Contains("replacement budget", runtime.Status.LastError, StringComparison.OrdinalIgnoreCase);

        clock.Advance(300_000);
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);
        Assert.Equal(0, runtime.Status.SwitchesInWindow);
        Assert.Equal(2, quic.ConnectCalls);
        Assert.Equal(2, t1.ConnectCalls);

        Assert.True(await runtime.RetryNowAsync());
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.CurrentCarrier);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.PreviousCarrier);
        Assert.Equal(5, runtime.Status.Generation);
        Assert.Equal(3, quic.ConnectCalls);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);
        Assert.Equal(Ts1SwitchReason.CarrierClosed, runtime.Status.LastSwitchReason);
        Assert.Equal(clock.NowMs, runtime.Status.LastSwitchAtMs);
    }

    [Fact]
    public async Task Replacement_timestamps_leave_the_switch_window()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        Ts1SessionRuntimeOptions options = SessionTestOps.FastNoProgressOptions(30_000) with { SwitchWindowMs = 10_000 };
        await using var runtime = SessionTestOps.CreateRuntime(clock, new TestAuthenticationGate(), options, quic, t1);
        await runtime.StartAsync();

        quic.LatestClientConnection.SimulateCarrierClosure(Ts1CarrierCloseReason.TransportFailure);
        await runtime.PulseAsync();
        t1.LatestClientConnection.SimulateCarrierClosure(Ts1CarrierCloseReason.TransportFailure);
        await runtime.PulseAsync();
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.CurrentCarrier);
        Assert.Equal(2, runtime.Status.SwitchesInWindow);

        clock.Advance(10_000);
        await runtime.PulseAsync();
        Assert.Equal(0, runtime.Status.SwitchesInWindow);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);

        quic.LatestClientConnection.SimulateCarrierClosure(Ts1CarrierCloseReason.TransportFailure);
        await runtime.PulseAsync();
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.Equal(4, runtime.Status.Generation);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);
        Assert.Equal(2, t1.ConnectCalls);
    }
}
