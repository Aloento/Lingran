using Xunit;

namespace TsubasaSharp.TS1.Tests;

public sealed class DefaultWindowTests
{
    [Fact]
    public void Default_options_bound_the_reliable_window_and_session_budgets()
    {
        var options = new Ts1SessionOptions();

        Assert.Equal(16L * 1024 * 1024, options.SessionSendBufferBytes);
        Assert.Equal(16L * 1024 * 1024, options.FlowSendBufferBytes);
        Assert.Equal(13_982, options.FlowSendBufferUnits);
        Assert.Equal(32L * 1024 * 1024, options.SessionReceiveBufferBytes);
        Assert.Null(options.ReliableReceiveParameters);
        Assert.Equal(16 * 1024 * 1024, Ts1SessionOptions.DefaultReliableWindowBytes);
        Assert.Equal(13_982, Ts1SessionOptions.DefaultReliableWindowUnits);
        Assert.True(options.FlowSendBufferBytes <= options.SessionSendBufferBytes);
        Assert.True(options.FlowSendBufferBytes * 2 <= options.SessionReceiveBufferBytes);
        Assert.InRange(Ts1SessionOptions.DefaultReliableWindowBytes, 1, Ts1Limits.MaxWindowBytes);
        Assert.InRange((uint)Ts1SessionOptions.DefaultReliableWindowUnits, 1u, Ts1Limits.MaxWindowUnits);
        Assert.True(options.FlowSendBufferUnits * 1200L >= Ts1SessionOptions.DefaultReliableWindowBytes);
    }

    [Fact]
    public async Task Default_reliable_flow_advertises_the_full_window_and_accepts_more_than_the_legacy_budget()
    {
        (FabricSession a, ReliableBytesFlow local, ReliableBytesFlow remote) = await OpenDefaultPairAsync();

        Assert.Equal(16u * 1024 * 1024, local.LocalReceiveParameters.WindowBytes);
        Assert.Equal(13_982u, local.LocalReceiveParameters.WindowUnits);
        Assert.Equal(1200, local.LocalReceiveParameters.SymbolSize);
        Assert.Equal(16, local.LocalReceiveParameters.BlockSymbols);
        Assert.Equal(local.LocalReceiveParameters, remote.LocalReceiveParameters);
        Assert.Equal(remote.LocalReceiveParameters, local.PeerReceiveParameters);

        int legacyBudget = 2 * 1024 * 1024;
        byte[] payload = new byte[legacyBudget + 123];
        Assert.Equal(payload.Length, local.Write(payload));
        Assert.Equal(payload.Length, local.PendingSendBytes);
        Assert.Equal((payload.Length + 1199) / 1200, local.PendingSendUnits);
        Assert.True(local.PendingSendBytes > legacyBudget);

        Assert.Equal(payload.Length, a.GetCounter("bytes_accepted"));
        Assert.Equal(FlowPhase.Established, remote.State);
    }

    [Fact]
    public void Idle_default_flows_do_not_allocate_their_window_budget()
    {
        var clock = new TestClock();
        var carrier = new LoopbackCarrier(16384);
        var session = new FabricSession(carrier, new Ts1SessionOptions(), clock);

        long before = GC.GetAllocatedBytesForCurrentThread();
        for (uint i = 0; i < 8; i++)
        {
            session.OpenReliableBytes(flowId: i * 2);
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        // Eight eager 16 MiB buffers would allocate at least 128 MiB. A default idle flow only
        // creates small metadata and queues; its data and reorder dictionaries stay empty.
        Assert.True(allocated < 4 * 1024 * 1024, $"Eight idle default flows allocated {allocated} bytes.");
        GC.KeepAlive(session);
    }

    private static async Task<(FabricSession A, ReliableBytesFlow Local, ReliableBytesFlow Remote)> OpenDefaultPairAsync()
    {
        var clock = new TestClock();
        var carrierA = new LoopbackCarrier(16384);
        var carrierB = new LoopbackCarrier(16384);
        carrierA.Peer = carrierB;
        carrierB.Peer = carrierA;
        var a = new FabricSession(carrierA, new Ts1SessionOptions(), clock);
        var b = new FabricSession(carrierB, new Ts1SessionOptions { IsInitiator = false }, clock);
        ReliableBytesFlow local = a.OpenReliableBytes(flowId: 0);

        await a.PumpAsync();
        Assert.Equal(1, carrierB.DeliverTo(b));
        ReliableBytesFlow remote = Assert.IsType<ReliableBytesFlow>(b.AcceptFlow(0));
        await b.PumpAsync();
        Assert.True(carrierA.DeliverTo(a) >= 1);
        await a.PumpAsync();
        Assert.Equal(FlowPhase.Established, local.State);
        Assert.Equal(FlowPhase.Established, remote.State);
        return (a, local, remote);
    }
}
