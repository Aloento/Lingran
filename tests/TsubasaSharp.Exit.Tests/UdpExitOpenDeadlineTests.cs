using System.Net;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.Session;

namespace TsubasaSharp.Exit.Tests;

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

    [Fact]
    public async Task Bounded_open_deadline_fallback_settles_while_the_actor_is_gated_and_does_not_consume_late_data()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer();
        var connector = new FakeUdpExitConnector();
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.OpenTimeout = TimeSpan.FromMilliseconds(500);
            // A full-suite Windows runner can starve timer/thread-pool continuations for much
            // longer than a single millisecond response budget. Keep the deadline behaviour
            // intact, but give each timeout a full second so the finite bound is not confused
            // with scheduler latency. An unbounded fallback never settles while the gate holds.
            builder.CleanupTimeout = TimeSpan.FromSeconds(1);
        });
        await using var run = UdpExitTestRun.Start(pair, authorizer, connector, options);

        Ts1Flow first = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.WaitUntilAsync(
            () => run.Service.Statistics.ActiveFlows == 1,
            "The first UDP flow did not enter the accepted state.",
            ct);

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

            // Queue a valid OPEN for flow1 while the actor is still blocked and before flow1's open
            // deadline. Its delivery work is therefore ahead of the final receive that the deadline
            // handler will queue. A timeout wrapper that only stopped awaiting a live receive would
            // let that later receive consume this message after the gate releases. The canceled
            // queued receive must instead be skipped, leaving the reset to clear the message.
            byte[] lateOpen = UdpExitProtocol.EncodeOpen(new UdpExitRequest(IPAddress.Parse("203.0.113.10"), 5353));
            await UdpExitTestHelpers.SendAsync(first, lateOpen, ct);

            // The fixed path has CleanupTimeout-bounded waits after OpenTimeout: the fallback
            // receive, the terminal-status attempt (and its wait), and the reset wait. Seven
            // cleanup windows include generous scheduling headroom on a loaded runner. The old
            // unbounded fallback never settles while this gate stays closed, because its lifetime
            // token is not canceled.
            TimeSpan settleBound = options.OpenTimeout + TimeSpan.FromTicks(options.CleanupTimeout.Ticks * 7);
            using var settleWindow = CancellationTokenSource.CreateLinkedTokenSource(ct);
            settleWindow.CancelAfter(settleBound);
            bool settled = false;
            try
            {
                await UdpExitTestHelpers.WaitUntilAsync(
                    () =>
                    {
                        UdpExitServiceStatistics statistics = run.Service.Statistics;
                        return statistics.AcceptedFlows == 1 && statistics.CompletedFlows == 1 && statistics.ActiveFlows == 0;
                    },
                    "The open-timeout handler did not settle within its bound.",
                    settleWindow.Token);
                settled = true;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
            }
            UdpExitServiceStatistics atBound = run.Service.Statistics;
            Assert.True(settled,
                $"The bounded open-timeout handler did not settle within {settleBound.TotalMilliseconds} ms while the actor was gated; " +
                $"accepted={atBound.AcceptedFlows}, completed={atBound.CompletedFlows}, active={atBound.ActiveFlows}.");
            Assert.Equal(1L, atBound.AcceptedFlows);
            Assert.Equal(1L, atBound.CompletedFlows);
            Assert.Equal(0, atBound.ActiveFlows);
            Assert.Equal(0L, atBound.RefusedFlows);
            Assert.Equal(0L, atBound.RejectedFlows);
            Assert.Empty(authorizer.CallList);
            Assert.Equal(0, connector.Calls);
            Assert.Null(run.Service.LastError);
            // The gate is still closed: flow2 is still inside its ACCEPT send, so no queued server
            // receive, terminal status send, or reset has run yet.
        }
        finally
        {
            gate.TrySetResult();
        }

        second = await secondTask.WaitAsync(ct);
        await second.WaitUntilEstablishedAsync(ct);
        await UdpExitTestHelpers.WaitClosedAsync(first, ct);
        Assert.Equal(0L, pair.ServerSession.GetCounter("unreliable_messages_taken"));
        Assert.Empty(authorizer.CallList);
        Assert.Equal(0, connector.Calls);

        await second.FinishAsync(ct);
        await UdpExitTestHelpers.WaitClosedAsync(second, ct);
        await UdpExitTestHelpers.WaitUntilAsync(
            () =>
            {
                UdpExitServiceStatistics statistics = run.Service.Statistics;
                return statistics.CompletedFlows == 2 && statistics.ActiveFlows == 0;
            },
            "Both UDP flows did not finish after the bounded open-timeout cleanup.",
            ct);
        Assert.Equal(2L, run.Service.Statistics.AcceptedFlows);
        Assert.Equal(0L, run.Service.Statistics.DroppedDatagrams);
        Assert.Null(run.Service.LastError);
    }
}
