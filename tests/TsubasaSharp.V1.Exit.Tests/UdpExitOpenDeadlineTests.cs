using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit.Tests;

public sealed class UdpExitOpenDeadlineTests
{
    [Fact]
    public async Task A_datagram_already_queued_when_the_open_deadline_fires_is_processed_before_timeout()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer();
        var connector = new FakeUdpExitConnector();
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.OpenTimeout = TimeSpan.FromSeconds(2);
        });
        await using var run = UdpExitTestRun.Start(pair, authorizer, connector, options);

        Ts1Flow first = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.WaitUntilAsync(
            () => run.Service.Statistics.ActiveFlows == 1,
            "The first UDP flow did not enter the accepted state.",
            ct);

        // Hold the server actor inside the ACCEPT send of a second flow. The first flow's OPEN
        // deadline keeps running while the session cannot drain work for it.
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pair.ServerCarrier.SendGate = gate;
        pair.ServerCarrier.SendEntered = entered;
        Task<Ts1Flow> secondTask = pair.ClientSession.OpenUnreliableMessagesAsync(
            receiveParameters: new FlowReceiveParameters(0, 0, 0, 0, 65536, 60_000), cancellationToken: ct);
        Ts1Flow? second = null;
        try
        {
            await entered.Task.WaitAsync(ct);

            // A CLOSE message is invalid as the first UDP exit message. Its client-side send
            // completes while the server actor is blocked, so the immediate receive after the
            // deadline finds the queued message once the actor is allowed to run again.
            await UdpExitTestHelpers.SendAsync(first, [1, 3], ct);
            await Task.Delay(options.OpenTimeout + TimeSpan.FromMilliseconds(300), ct);
        }
        finally
        {
            gate.TrySetResult();
        }

        second = await secondTask.WaitAsync(ct);
        await second.WaitUntilEstablishedAsync(ct);
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(first, ct);
        Assert.Equal(UdpExitStatus.InvalidRequest, status);

        await second.FinishAsync(ct);
        await UdpExitTestHelpers.WaitClosedAsync(second, ct);
        await UdpExitTestHelpers.WaitUntilAsync(
            () =>
            {
                UdpExitServiceStatistics statistics = run.Service.Statistics;
                return statistics.CompletedFlows == 2 && statistics.ActiveFlows == 0;
            },
            "Both UDP flows did not finish after the delayed first message was rejected.",
            ct);

        Assert.Empty(authorizer.CallList);
        Assert.Equal(0, connector.Calls);
        Assert.Equal(2L, run.Service.Statistics.AcceptedFlows);
        Assert.Equal(0L, run.Service.Statistics.RefusedFlows);
        Assert.Equal(0L, run.Service.Statistics.RejectedFlows);
        Assert.Equal(0L, run.Service.Statistics.DroppedDatagrams);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Delayed_first_message_after_open_deadline_returns_timeout_status()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer();
        var connector = new FakeUdpExitConnector();
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.OpenTimeout = TimeSpan.FromMilliseconds(200);
            builder.CleanupTimeout = TimeSpan.FromSeconds(5);
        });
        await using var run = UdpExitTestRun.Start(pair, authorizer, connector, options);

        Ts1Flow flow = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.WaitUntilAsync(
            () => run.Service.Statistics.AcceptedFlows == 1,
            "The UDP exit did not accept the flow.", ct);

        // A message that arrives after the wall-clock deadline is a legitimate terminal Timeout.
        // The single drain after deadline expiry must not wait for or later accept this message.
        await Task.Delay(TimeSpan.FromMilliseconds(350), ct);
        await UdpExitTestHelpers.SendAsync(flow, [1, 3], ct);
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(UdpExitStatus.Timeout, status);
        Assert.Equal(0, authorizer.Calls);
        Assert.Equal(0, connector.Calls);
        Assert.Equal(1L, run.Service.Statistics.AcceptedFlows);
        await UdpExitTestHelpers.WaitUntilAsync(
            () => run.Service.Statistics.CompletedFlows == 1 && run.Service.Statistics.ActiveFlows == 0,
            "The timed-out flow did not complete.", ct);
        Assert.Null(run.Service.LastError);
    }
}
