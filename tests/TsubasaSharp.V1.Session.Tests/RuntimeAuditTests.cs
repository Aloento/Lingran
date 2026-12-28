using TsubasaSharp.TS1;
using Xunit;

namespace TsubasaSharp.V1.Session.Tests;

public sealed class RuntimeAuditTests
{
    [Fact]
    public async Task Idle_time_before_new_send_work_starts_a_fresh_no_progress_window()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic, t1);
        await runtime.StartAsync();

        Ts1Flow flow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        await quic.LatestServerSession.AcceptFlowAsync(flow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await flow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await runtime.PulseAsync();

        // The session has been idle for far longer than the no-progress timeout. With a manual
        // pulse cadence that time must not be charged to work the runtime had not seen yet.
        clock.Advance(30_000);
        Assert.Equal(1, await flow.WriteAsync(new byte[] { 0x42 }));
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.False(flow.IsClosed);

        clock.Advance(4_999);
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.False(flow.IsClosed);

        clock.Advance(1);
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(2, runtime.Status.Generation);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(1, t1.ConnectCalls);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.PreviousCarrier);
        Assert.Equal(Ts1SwitchReason.NoProgress, runtime.Status.LastSwitchReason);
        Assert.Equal(Ts1SwitchReason.NoProgress, runtime.Status.LastReconnectReason);
        Assert.Equal(clock.NowMs, runtime.Status.LastSwitchAtMs);
        Assert.True(flow.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.CarrierLost, flow.CloseReason);
    }

    [Fact]
    public async Task Fatal_session_close_stays_fatal_when_carrier_reports_a_generic_closure()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);
        await runtime.StartAsync();
        Ts1Session session = runtime.CurrentSession!;

        await quic.LatestServerSession.CloseAsync(Ts1ErrorCode.Policy);
        await SessionTestOps.PumpAsync(runtime, quic);
        Assert.True(session.IsClosed);

        // The carrier reports a generic failure after delivering the terminal policy close.
        // The explicit TS1 close cause must win: this is a fault, never an automatic reconnect.
        quic.LatestClientConnection.SimulateCarrierClosure(Ts1CarrierCloseReason.TransportFailure);
        await runtime.PulseAsync();

        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Contains("0x0006", runtime.Status.LastError);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, session.Status.CloseCode);
        clock.Advance(600_000);
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Equal(1, quic.ConnectCalls);
    }

    [Fact]
    public async Task Closed_before_start_cannot_be_started_later()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);

        await runtime.CloseAsync();
        Assert.Equal(Ts1RuntimeState.Closed, runtime.Status.State);
        InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(() => runtime.StartAsync());
        Assert.Contains("closed", error.Message, StringComparison.OrdinalIgnoreCase);
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Closed, runtime.Status.State);
        Assert.Equal(0, quic.HealthCalls);
        Assert.Equal(0, quic.ConnectCalls);
    }

    [Fact]
    public async Task Hard_dispose_publishes_closed_status_and_closes_live_flows()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);
        await runtime.StartAsync();

        Ts1Flow flow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        await quic.LatestServerSession.AcceptFlowAsync(flow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await flow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Ts1Session session = runtime.CurrentSession!;
        int sendsBefore = quic.LatestClientConnection.SendCount;

        await session.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));

        // A hard dispose is local and terminal, even though it deliberately sends no terminal record.
        Ts1SessionStatus status = session.Status;
        Assert.True(status.IsClosed);
        Assert.True(session.IsClosed);
        Assert.True(status.ClosedLocally);
        Assert.False(status.ClosedByCarrier);
        Assert.False(status.ClosedByPeer);
        Assert.Null(status.CarrierClosure);
        Assert.Equal(0, status.PendingSendBytes);
        Assert.Equal(0, status.PendingSendUnits);
        Assert.False(status.HasOutboundBacklog);
        Assert.Equal(0, status.PendingAcceptCount);
        Assert.Equal(0, status.TxAllowanceBytes);
        Assert.Equal(sendsBefore, quic.LatestClientConnection.SendCount);

        Assert.True(flow.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.SessionClosed, flow.CloseReason);
        Ts1SessionException error = await Assert.ThrowsAsync<Ts1SessionException>(
            () => flow.WriteAsync(new byte[] { 0x42 }));
        Assert.Equal(Ts1SessionErrorKind.Closed, error.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.SessionClosed, error.Ts1Code);
        Assert.Equal(flow.FlowId, error.FlowId);

        // Repeated hard disposal is idempotent and leaves the terminal snapshot intact.
        await session.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(session.IsClosed);
        Assert.True(session.Status.ClosedLocally);
    }

    [Fact]
    public async Task Hard_dispose_faults_flow_establishment_waiters()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);
        await runtime.StartAsync();
        Ts1Flow flow = await runtime.OpenReliableBytesAsync();
        Ts1Session session = runtime.CurrentSession!;

        await session.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));

        Ts1SessionException error = await Assert.ThrowsAsync<Ts1SessionException>(
            () => flow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(Ts1SessionErrorKind.Closed, error.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.SessionClosed, error.Ts1Code);
        Assert.Equal(flow.FlowId, error.FlowId);
        Assert.True(flow.IsClosed);
        await flow.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
    }
}
