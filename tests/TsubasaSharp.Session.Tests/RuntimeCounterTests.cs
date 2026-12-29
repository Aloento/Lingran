using TsubasaSharp.TS1;
using Xunit;

namespace TsubasaSharp.Session.Tests;

public sealed class RuntimeCounterTests
{
    [Fact]
    public async Task Counter_queries_see_latest_values_and_old_snapshots_do_not_change()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(5_000), quic);
        await runtime.StartAsync();
        Ts1Flow clientFlow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        Ts1Flow serverFlow = await quic.LatestServerSession.AcceptFlowAsync(clientFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await clientFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Ts1Session session = runtime.CurrentSession!;

        long before = session.GetCounter("bytes_delivered");
        IReadOnlyDictionary<string, long> snapshot = session.GetCountersSnapshot();
        Assert.Equal(before, snapshot.TryGetValue("bytes_delivered", out long initial) ? initial : 0);
        Assert.Equal(1, await serverFlow.WriteAsync(new byte[] { 0x5A }));
        await SessionTestOps.PumpAsync(runtime, quic);
        byte[] received = new byte[1];
        Assert.Equal(1, await clientFlow.ReadAsync(received));
        Assert.Equal(0x5A, received[0]);
        Assert.Equal(before + 1, session.GetCounter("bytes_delivered"));
        Assert.Equal(before, snapshot.TryGetValue("bytes_delivered", out long oldValue) ? oldValue : 0);
        Assert.True(session.GetCountersSnapshot().TryGetValue("bytes_delivered", out long current));
        Assert.Equal(before + 1, current);
    }
}
