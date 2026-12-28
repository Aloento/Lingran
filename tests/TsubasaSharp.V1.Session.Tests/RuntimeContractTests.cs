using System.Text;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.V1.Session.Tests;

public sealed class RuntimeContractTests
{
    [Fact]
    public async Task Allowance_change_wakes_and_drains_without_runtime_pulse_or_replacement()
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
        byte[] payload = Encoding.UTF8.GetBytes("drain after an allowance wake without a manual pulse");
        int sendsBefore = connection.SendCount;
        Assert.Equal(payload.Length, await clientFlow.WriteAsync(payload));
        Assert.Equal(sendsBefore, connection.SendCount);
        Assert.Equal(0, serverFlow.ReadableBytes);
        await SessionTestOps.WaitForAsync(() => connection.AllowanceWaitCalls >= 1);

        connection.Allowance = 65_536;
        await SessionTestOps.WaitForAsync(() => connection.SendCount > sendsBefore);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Same(session, runtime.CurrentSession);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Equal(1, quic.ConnectCalls);

        // Deliberately no runtime.PulseAsync call here: the carrier wake drained the queue.
        quic.LatestServerConnection.DeliverPendingToObserver();
        await quic.LatestServerSession.PulseAsync();
        Assert.Equal(payload.Length, serverFlow.ReadableBytes);
        byte[] received = new byte[payload.Length];
        Assert.Equal(payload.Length, await serverFlow.ReadAsync(received));
        Assert.Equal(payload, received);
    }

    [Fact]
    public async Task Close_completes_while_carrier_allowance_is_zero()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);
        await runtime.StartAsync();

        var clientFlow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        await quic.LatestServerSession.AcceptFlowAsync(clientFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await clientFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await runtime.PulseAsync();

        MemoryCarrierConnection connection = quic.LatestClientConnection;
        connection.Allowance = 0;
        byte[] blockedPayload = Encoding.UTF8.GetBytes("blocked on carrier credit");
        Assert.Equal(blockedPayload.Length, await clientFlow.WriteAsync(blockedPayload));
        await SessionTestOps.WaitForAsync(() => connection.AllowanceWaitCalls >= 1);
        int sendsBeforeClose = connection.SendCount;

        await runtime.CloseAsync().WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(Ts1RuntimeState.Closed, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.True(clientFlow.IsClosed);
        Assert.True(connection.AbortCount >= 1);
        Assert.Equal(1, connection.DisposeCount);
        clock.Advance(600_000);
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Closed, runtime.Status.State);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(sendsBeforeClose, connection.SendCount);
    }

    [Fact]
    public async Task Runtime_forwards_accept_and_refuse_and_server_can_refuse_client_flow()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic);
        await runtime.StartAsync();
        Ts1Session session = runtime.CurrentSession!;

        var serverFlow = await quic.LatestServerSession.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        Assert.Contains(serverFlow.FlowId, runtime.CurrentSession!.PendingAcceptFlowIds);
        var accepted = await runtime.AcceptFlowAsync(serverFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await serverFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(accepted.IsOpener);
        Assert.Equal(serverFlow.FlowId, accepted.FlowId);
        Assert.Equal(FlowPhase.Established, accepted.State);

        byte[] serverPayload = Encoding.UTF8.GetBytes("accepted server flow payload");
        Assert.Equal(serverPayload.Length, await serverFlow.WriteAsync(serverPayload));
        await SessionTestOps.PumpAsync(runtime, quic);
        byte[] serverReceived = new byte[serverPayload.Length];
        Assert.Equal(serverPayload.Length, await accepted.ReadAsync(serverReceived));
        Assert.Equal(serverPayload, serverReceived);

        var refusedServerFlow = await quic.LatestServerSession.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        Assert.Contains(refusedServerFlow.FlowId, runtime.CurrentSession!.PendingAcceptFlowIds);
        await runtime.RefuseFlowAsync(refusedServerFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        Ts1SessionException refused = await Assert.ThrowsAsync<Ts1SessionException>(
            () => refusedServerFlow.WaitUntilEstablishedAsync());
        Assert.Equal(Ts1SessionErrorKind.FlowRefused, refused.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Refused, refused.Ts1Code);
        Assert.Equal(refusedServerFlow.FlowId, refused.FlowId);
        Assert.True(refusedServerFlow.IsClosed);
        Assert.Same(session, runtime.CurrentSession);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);

        var clientFlow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        Assert.Contains(clientFlow.FlowId, quic.LatestServerSession.PendingAcceptFlowIds);
        await quic.LatestServerSession.RefuseFlowAsync(clientFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        Ts1SessionException refusedClient = await Assert.ThrowsAsync<Ts1SessionException>(
            () => clientFlow.WaitUntilEstablishedAsync());
        Assert.Equal(Ts1SessionErrorKind.FlowRefused, refusedClient.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Refused, refusedClient.Ts1Code);
        Assert.Equal(clientFlow.FlowId, refusedClient.FlowId);
        Assert.True(clientFlow.IsClosed);
        Assert.Same(session, runtime.CurrentSession);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Equal(1, quic.ConnectCalls);
    }

    [Fact]
    public async Task Malformed_packet_faults_the_runtime_and_closes_flows_without_reconnect()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);
        await runtime.StartAsync();
        Ts1Session oldSession = runtime.CurrentSession!;
        var clientFlow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        await quic.LatestServerSession.AcceptFlowAsync(clientFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await clientFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));

        byte[] malformed = new byte[Ts1Limits.PacketHeaderSize + Ts1Limits.RecordHeaderSize];
        malformed[0] = Ts1Limits.ProtocolVersion;
        malformed[Ts1Limits.PacketHeaderSize] = 0xFF;
        MemoryCarrierConnection connection = quic.LatestClientConnection;
        connection.InjectRawInbound(malformed);
        connection.DeliverPendingToObserver();
        await runtime.PulseAsync().WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.Contains("0x0031", runtime.Status.LastError);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.True(oldSession.Status.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.ProtocolError, oldSession.Status.CloseCode);
        Assert.True(clientFlow.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.ProtocolError, clientFlow.CloseReason);
        Ts1SessionException flowError = await Assert.ThrowsAsync<Ts1SessionException>(
            () => clientFlow.WriteAsync(new byte[] { 1 }));
        Assert.Equal(Ts1SessionErrorKind.ProtocolError, flowError.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.ProtocolError, flowError.Ts1Code);
        Assert.Equal(clientFlow.FlowId, flowError.FlowId);

        clock.Advance(60_000);
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Equal(1, quic.ConnectCalls);
    }

    [Fact]
    public async Task Peer_policy_close_faults_instead_of_auto_reconnecting()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);
        await runtime.StartAsync();
        Ts1Session oldSession = runtime.CurrentSession!;

        await quic.LatestServerSession.CloseAsync(Ts1ErrorCode.Policy);
        await SessionTestOps.PumpAsync(runtime, quic);
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.Contains("0x0006", runtime.Status.LastError);
        Assert.True(oldSession.Status.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, oldSession.Status.CloseCode);
        Assert.Equal(1, runtime.Status.Generation);
        clock.Advance(60_000);
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Equal(1, quic.ConnectCalls);
    }

    [Fact]
    public async Task Concurrent_start_waits_then_rejects_the_second_caller_without_a_second_connection()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var connectEntered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseConnect = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        quic.ConnectHandler = async (_, cancellationToken) =>
        {
            connectEntered.TrySetResult(true);
            await releaseConnect.Task.WaitAsync(cancellationToken);
            return quic.CreatePair();
        };
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);

        Task first = runtime.StartAsync();
        await connectEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(Ts1RuntimeState.Connecting, runtime.Status.State);
        Task second = runtime.StartAsync();
        await Task.Delay(30);
        Assert.False(second.IsCompleted);
        Assert.Equal(1, quic.ConnectCalls);

        releaseConnect.SetResult(true);
        await first.WaitAsync(TimeSpan.FromSeconds(5));
        await Assert.ThrowsAsync<InvalidOperationException>(() => second);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Single(quic.ClientConnections);
        Assert.Single(quic.Servers);
        Assert.NotNull(runtime.CurrentSession);
    }

    [Fact]
    public async Task Pre_canceled_start_leaves_runtime_idle_and_a_later_start_succeeds()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => runtime.StartAsync(canceled.Token));

        Assert.Equal(Ts1RuntimeState.Idle, runtime.Status.State);
        Assert.Equal(0, quic.ConnectCalls);
        Assert.Equal(0, quic.HealthCalls);
        Assert.Null(runtime.CurrentSession);
        await runtime.StartAsync();
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.NotNull(runtime.CurrentSession);
    }

    [Fact]
    public async Task A_canceled_connection_attempt_becomes_a_due_unavailable_and_retries_immediately()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        quic.ConnectHandler = async (_, cancellationToken) =>
        {
            entered.TrySetResult(true);
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("unreachable");
        };
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);
        using var canceled = new CancellationTokenSource();

        Task starting = runtime.StartAsync(canceled.Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(Ts1RuntimeState.Connecting, runtime.Status.State);
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => starting);

        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Equal(clock.NowMs, runtime.Status.NextRetryAtMs);
        Assert.Equal(0, runtime.Status.FailedConnectRounds);
        Assert.Equal(0, runtime.Status.SwitchesInWindow);
        Assert.Equal("The carrier connection attempt was canceled.", runtime.Status.LastError);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Single(quic.ConnectContexts);
        Assert.Equal(1, quic.ConnectContexts[0].AttemptNumber);

        quic.ConnectHandler = null;
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.NotNull(runtime.CurrentSession);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Equal(2, quic.ConnectCalls);
        Assert.Equal(2, quic.ConnectContexts.Count);
        Assert.Equal(2, quic.ConnectContexts[1].AttemptNumber);
        Assert.Equal(1, quic.ConnectContexts[1].Generation);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.Equal(0, runtime.Status.FailedConnectRounds);
    }

    [Fact]
    public async Task Canceled_replacement_keeps_its_reason_and_switch_accounting_for_the_next_pulse()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic, t1);
        await runtime.StartAsync();
        Ts1Session oldSession = runtime.CurrentSession!;
        t1.ConnectHandler = async (_, cancellationToken) =>
        {
            entered.TrySetResult(true);
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("unreachable");
        };

        quic.LatestClientConnection.SimulateCarrierClosure(Ts1CarrierCloseReason.TransportFailure, "lost carrier");
        using var canceled = new CancellationTokenSource();
        Task pulsing = runtime.PulseAsync(canceled.Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(Ts1RuntimeState.Reconnecting, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pulsing);

        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Equal(clock.NowMs, runtime.Status.NextRetryAtMs);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Null(runtime.Status.LastSwitchReason);
        Assert.Null(runtime.Status.PreviousCarrier);
        Assert.True(oldSession.Status.IsClosed);
        Assert.True(oldSession.Status.ClosedByCarrier);
        Assert.Equal(Ts1CarrierCloseReason.TransportFailure, oldSession.Status.CarrierClosure?.Reason);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(1, t1.ConnectCalls);

        t1.ConnectHandler = null;
        await runtime.PulseAsync();

        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.PreviousCarrier);
        Assert.Equal(Ts1SwitchReason.CarrierClosed, runtime.Status.LastSwitchReason);
        Assert.Equal(Ts1SwitchReason.CarrierClosed, runtime.Status.LastReconnectReason);
        Assert.Equal(2, runtime.Status.Generation);
        Assert.Equal(1, runtime.Status.SwitchesInWindow);
        Assert.Equal(clock.NowMs, runtime.Status.LastSwitchAtMs);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.CurrentSession!.CarrierKind);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(2, t1.ConnectCalls);
        Assert.Equal(2, t1.ConnectContexts[1].Generation);
        Assert.Null(runtime.Status.NextRetryAtMs);
    }

    [Theory]
    [InlineData(0x0000, Ts1SessionErrorKind.Closed)]
    [InlineData(0x0002, Ts1SessionErrorKind.Timeout)]
    [InlineData(0x0003, Ts1SessionErrorKind.FlowRefused)]
    [InlineData(0x0004, Ts1SessionErrorKind.Limit)]
    [InlineData(0x0006, Ts1SessionErrorKind.SecurityPolicy)]
    [InlineData(0x0008, Ts1SessionErrorKind.FlowClosed)]
    [InlineData(0x0021, Ts1SessionErrorKind.CarrierLost)]
    [InlineData(0x0030, Ts1SessionErrorKind.ProtocolError)]
    [InlineData(0x0031, Ts1SessionErrorKind.ProtocolError)]
    [InlineData(0xBEEF, Ts1SessionErrorKind.GeneralError)]
    public void Unknown_and_known_wire_codes_map_to_stable_failure_classes(int code, Ts1SessionErrorKind expected)
    {
        Assert.Equal(expected, Ts1SessionException.ClassifyCode((ushort)code));
    }
}
