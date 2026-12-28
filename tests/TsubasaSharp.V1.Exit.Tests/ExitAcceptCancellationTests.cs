using System.Net;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit.Tests;

public sealed class ExitAcceptCancellationTests
{
    private static readonly TcpExitServiceOptions FastTcpOptions = new()
    {
        CleanupTimeout = TimeSpan.FromSeconds(2),
        PollInterval = TimeSpan.FromMilliseconds(2),
    };

    private static async Task WaitUntilAcceptPendingAsync(ExitTestPair pair, Ts1Flow flow, CancellationToken cancellationToken)
    {
        await UdpExitTestHelpers.WaitUntilAsync(
            () => pair.ServerSession.PendingAcceptFlows.Any(pending => pending.FlowId == flow.FlowId),
            "The flow did not remain pending for its exit service.",
            cancellationToken);
    }

    [Fact]
    public async Task Udp_service_keeps_flow_ownership_when_run_is_cancelled_after_accept_commit()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var authorizer = new RecordingUdpExitAuthorizer();
        var connector = new FakeUdpExitConnector();
        await using var pair = ExitTestPair.Create();
        await using var service = new UdpExitService(
            pair.ServerSession, authorizer, connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await pair.ClientSession.OpenUnreliableMessagesAsync(
            receiveParameters: new FlowReceiveParameters(0, 0, 0, 0, 65536, 60_000),
            cancellationToken: ct);
        await WaitUntilAcceptPendingAsync(pair, flow, ct);
        var sendGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sendEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pair.ServerCarrier.SendGate = sendGate;
        pair.ServerCarrier.SendEntered = sendEntered;

        using var runCancellation = new CancellationTokenSource();
        Task run = service.RunAsync(runCancellation.Token);
        await sendEntered.Task.WaitAsync(ct);
        // ACCEPT has been committed by the session actor and its send is in flight. Cancelling
        // the service-run token here must not discard the accepted flow or its cleanup ownership.
        runCancellation.Cancel();
        sendGate.TrySetResult();
        await run.WaitAsync(ct);
        await FlowTestHelpers.WaitForFlowClosedAsync(flow, ct);

        Assert.True(flow.IsClosed);
        UdpExitServiceStatistics statistics = service.Statistics;
        Assert.Equal(1L, statistics.AcceptedFlows);
        Assert.Equal(1L, statistics.CompletedFlows);
        Assert.Equal(0, statistics.ActiveFlows);
        Assert.Equal(0L, statistics.RejectedFlows);
        Assert.Equal(0, authorizer.Calls);
        Assert.Equal(0, connector.Calls);
        Assert.Empty(pair.ServerSession.PendingAcceptFlows);
        Assert.Null(service.LastError);
    }

    [Fact]
    public async Task Tcp_service_keeps_flow_ownership_when_run_is_cancelled_after_accept_commit()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var authorizer = new RecordingTcpExitAuthorizer();
        var connector = new FakeTcpExitConnector();
        await using var pair = ExitTestPair.Create();
        await using var service = new TcpExitService(
            pair.ServerSession, authorizer, connector, FastTcpOptions);

        Ts1Flow flow = await pair.ClientSession.OpenReliableBytesAsync(cancellationToken: ct);
        await WaitUntilAcceptPendingAsync(pair, flow, ct);
        var sendGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sendEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pair.ServerCarrier.SendGate = sendGate;
        pair.ServerCarrier.SendEntered = sendEntered;

        using var runCancellation = new CancellationTokenSource();
        Task run = service.RunAsync(runCancellation.Token);
        await sendEntered.Task.WaitAsync(ct);
        runCancellation.Cancel();
        sendGate.TrySetResult();
        await run.WaitAsync(ct);
        await FlowTestHelpers.WaitForFlowClosedAsync(flow, ct);

        Assert.True(flow.IsClosed);
        TcpExitServiceStatistics statistics = service.Statistics;
        Assert.Equal(1L, statistics.AcceptedFlows);
        Assert.Equal(1L, statistics.CompletedFlows);
        Assert.Equal(0, statistics.ActiveFlows);
        Assert.Equal(0L, statistics.RefusedFlows);
        Assert.Empty(authorizer.Calls);
        Assert.Equal(0, connector.Calls);
        Assert.Empty(pair.ServerSession.PendingAcceptFlows);
        Assert.Null(service.LastError);
    }

    [Fact]
    public async Task Shared_session_cancelled_tcp_accept_cleans_up_while_udp_continues()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        var tcpAuthorizer = new RecordingTcpExitAuthorizer();
        var tcpConnector = new FakeTcpExitConnector();
        var udpAuthorizer = new RecordingUdpExitAuthorizer();
        var udpConnector = new FakeUdpExitConnector();
        UdpExitServiceOptions udpOptions = UdpExitTestHelpers.FastOptions(options =>
            options.OpenTimeout = TimeSpan.FromSeconds(5));
        await using var pair = ExitTestPair.Create();
        await using var tcpService = new TcpExitService(
            pair.ServerSession, tcpAuthorizer, tcpConnector, FastTcpOptions);
        await using var udpService = new UdpExitService(
            pair.ServerSession, udpAuthorizer, udpConnector, udpOptions);

        // Both kinds are pending before either service starts. The TCP accept is cancelled at
        // the carrier send barrier; UDP must still be accepted and served by the same session.
        Ts1Flow tcpFlow = await pair.ClientSession.OpenReliableBytesAsync(cancellationToken: ct);
        Ts1Flow udpFlow = await pair.ClientSession.OpenUnreliableMessagesAsync(
            receiveParameters: new FlowReceiveParameters(0, 0, 0, 0, 65536, 60_000),
            cancellationToken: ct);
        await UdpExitTestHelpers.WaitUntilAsync(
            () => pair.ServerSession.PendingAcceptFlows.Any(pending => pending.FlowId == tcpFlow.FlowId)
                && pair.ServerSession.PendingAcceptFlows.Any(pending => pending.FlowId == udpFlow.FlowId),
            "Both flow kinds did not remain pending together.",
            ct);
        var sendGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sendEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pair.ServerCarrier.SendGate = sendGate;
        pair.ServerCarrier.SendEntered = sendEntered;
        using var tcpCancellation = new CancellationTokenSource();
        using var udpCancellation = new CancellationTokenSource();
        Task tcpRun = tcpService.RunAsync(tcpCancellation.Token);
        await sendEntered.Task.WaitAsync(ct);
        Task udpRun = udpService.RunAsync(udpCancellation.Token);
        tcpCancellation.Cancel();
        sendGate.TrySetResult();
        await tcpRun.WaitAsync(ct);
        await udpFlow.WaitUntilEstablishedAsync(ct);
        await UdpExitTestHelpers.SendAsync(
            udpFlow, UdpExitProtocol.EncodeOpen(new UdpExitRequest(IPAddress.Parse("203.0.113.20"), 5353)), ct);

        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(udpFlow, ct);
        Assert.Equal(UdpExitStatus.Denied, status);
        await UdpExitTestHelpers.WaitUntilAsync(
            () => udpService.Statistics.CompletedFlows == 1 && udpService.Statistics.ActiveFlows == 0,
            "The UDP flow did not complete after the TCP cancellation.",
            ct);
        udpCancellation.Cancel();
        await udpRun.WaitAsync(ct);
        await FlowTestHelpers.WaitForFlowClosedAsync(tcpFlow, ct);

        TcpExitServiceStatistics tcpStatistics = tcpService.Statistics;
        Assert.Equal(1L, tcpStatistics.AcceptedFlows);
        Assert.Equal(1L, tcpStatistics.CompletedFlows);
        Assert.Equal(0, tcpStatistics.ActiveFlows);
        Assert.Equal(0L, tcpStatistics.RefusedFlows);
        Assert.Empty(tcpAuthorizer.Calls);
        Assert.Equal(0, tcpConnector.Calls);
        UdpExitServiceStatistics udpStatistics = udpService.Statistics;
        Assert.Equal(1L, udpStatistics.AcceptedFlows);
        Assert.Equal(1L, udpStatistics.CompletedFlows);
        Assert.Equal(0, udpStatistics.ActiveFlows);
        Assert.Equal(0L, udpStatistics.RejectedFlows);
        Assert.Single(udpAuthorizer.CallList);
        Assert.Equal(0, udpConnector.Calls);
        Assert.Empty(pair.ServerSession.PendingAcceptFlows);
        Assert.Null(tcpService.LastError);
        Assert.Null(udpService.LastError);
    }
}
