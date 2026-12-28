using System.Text;
using TsubasaSharp.TS1;
using Xunit;

namespace TsubasaSharp.Session.Tests;

public sealed class RuntimeAllowancePumpTests
{
    [Fact]
    public async Task Armed_allowance_wait_skips_redundant_pumps_without_losing_the_wake()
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
        byte[] payload = Encoding.UTF8.GetBytes("still delivered after redundant drives while allowance is blocked");
        int sendsBefore = connection.SendCount;
        Assert.Equal(payload.Length, await clientFlow.WriteAsync(payload));
        await SessionTestOps.WaitForAsync(() => connection.AllowanceWaitCalls >= 1);

        int waitCalls = connection.AllowanceWaitCalls;
        long blockedCount = session.GetCounter("allowance_blocked");
        long ticks = session.TickCount;
        for (int i = 0; i < 4; i++)
        {
            await session.PulseAsync();
            await runtime.PulseAsync();
        }

        Assert.True(session.TickCount >= ticks + 8);
        Assert.Equal(blockedCount, session.GetCounter("allowance_blocked"));
        Assert.Equal(waitCalls, connection.AllowanceWaitCalls);
        Assert.Equal(sendsBefore, connection.SendCount);
        Assert.Equal(1, runtime.Status.Generation);

        connection.Allowance = 65_536;
        await SessionTestOps.WaitForAsync(() => connection.SendCount > sendsBefore);
        quic.LatestServerConnection.DeliverPendingToObserver();
        await quic.LatestServerSession.PulseAsync();
        Assert.Equal(payload.Length, serverFlow.ReadableBytes);
        byte[] received = new byte[payload.Length];
        Assert.Equal(payload.Length, await serverFlow.ReadAsync(received));
        Assert.Equal(payload, received);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(1, quic.ConnectCalls);
    }

    [Fact]
    public async Task Explicit_pulse_drains_restored_credit_before_the_wake_continuation_clears_the_arm()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);
        await runtime.StartAsync();
        var clientFlow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        var serverFlow = await quic.LatestServerSession.AcceptFlowAsync(clientFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await clientFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await runtime.PulseAsync();

        MemoryCarrierConnection connection = quic.LatestClientConnection;
        var signalGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        connection.AllowanceSignalGate = signalGate;
        connection.Allowance = 0;
        byte[] payload = Encoding.UTF8.GetBytes("delivered by the explicit pulse before the notification continuation resumes");
        Assert.Equal(payload.Length, await clientFlow.WriteAsync(payload));
        await SessionTestOps.WaitForAsync(() => connection.AllowanceWaitCalls >= 1);
        int sendsBefore = connection.SendCount;

        // Credit is restored and the waiter is signalled, but its continuation is held inside
        // the carrier wait. The session's wake path has therefore not cleared its armed flag.
        connection.Allowance = 65_536;
        await SessionTestOps.WaitForAsync(() => connection.AllowanceSignalGateWaits >= 1);
        await runtime.PulseAsync();
        try
        {
            await SessionTestOps.WaitForAsync(() => connection.SendCount > sendsBefore);
        }
        finally
        {
            // Always release the carrier continuation so a failing implementation can dispose.
            signalGate.TrySetResult(true);
        }
        Assert.Equal(1, runtime.Status.Generation);
        quic.LatestServerConnection.DeliverPendingToObserver();
        await SessionTestOps.PumpAsync(runtime, quic);
        byte[] received = new byte[payload.Length];
        Assert.Equal(payload.Length, await serverFlow.ReadAsync(received));
        Assert.Equal(payload, received);
        Assert.Equal(1, quic.ConnectCalls);
    }
}
