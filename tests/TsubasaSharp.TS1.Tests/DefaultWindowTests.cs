using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public sealed class DefaultWindowTests
{
    [Fact]
    public void Default_options_bound_the_reliable_window_and_session_budgets()
    {
        var options = new Ts1SessionOptions();

        Assert.Equal(32L * 1024 * 1024, options.SessionSendBufferBytes);
        Assert.Equal(32L * 1024 * 1024, options.FlowSendBufferBytes);
        Assert.Equal(27_963, options.FlowSendBufferUnits);
        Assert.Equal(64L * 1024 * 1024, options.SessionReceiveBufferBytes);
        Assert.Null(options.ReliableReceiveParameters);
        Assert.Equal(32 * 1024 * 1024, Ts1SessionOptions.DefaultReliableWindowBytes);
        Assert.Equal(27_963, Ts1SessionOptions.DefaultReliableWindowUnits);
        Assert.True(options.FlowSendBufferBytes <= options.SessionSendBufferBytes);
        Assert.True(options.FlowSendBufferBytes * 2 <= options.SessionReceiveBufferBytes);
        Assert.Equal((long)Ts1SessionOptions.DefaultReliableWindowBytes, options.FlowSendBufferBytes);
        Assert.Equal((long)Ts1SessionOptions.DefaultReliableWindowBytes, options.SessionSendBufferBytes);
        Assert.Equal(Ts1SessionOptions.DefaultReliableWindowBytes * 2L, options.SessionReceiveBufferBytes);
        Assert.True(options.FlowSendBufferBytes <= Ts1Limits.MaxWindowBytes);
        Assert.InRange(Ts1SessionOptions.DefaultReliableWindowBytes, 1, Ts1Limits.MaxWindowBytes);
        Assert.InRange((uint)Ts1SessionOptions.DefaultReliableWindowUnits, 1u, Ts1Limits.MaxWindowUnits);
        Assert.True(options.FlowSendBufferUnits * 1200L >= Ts1SessionOptions.DefaultReliableWindowBytes);
    }

    [Fact]
    public async Task Default_reliable_flow_advertises_the_full_window_and_accepts_more_than_the_legacy_budget()
    {
        (FabricSession a, ReliableBytesFlow local, ReliableBytesFlow remote) = await OpenDefaultPairAsync();

        Assert.Equal(32u * 1024 * 1024, local.LocalReceiveParameters.WindowBytes);
        Assert.Equal(27_963u, local.LocalReceiveParameters.WindowUnits);
        Assert.Equal(1200, local.LocalReceiveParameters.SymbolSize);
        Assert.Equal(16, local.LocalReceiveParameters.BlockSymbols);
        Assert.Equal(local.LocalReceiveParameters, remote.LocalReceiveParameters);
        Assert.Equal(remote.LocalReceiveParameters, local.PeerReceiveParameters);

        int legacyBudget = 16 * 1024 * 1024;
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

        // Eight eager 32 MiB buffers would allocate at least 256 MiB. A default idle flow only
        // creates small metadata and queues; its data and reorder dictionaries stay empty.
        Assert.True(allocated < 4 * 1024 * 1024, $"Eight idle default flows allocated {allocated} bytes.");
        GC.KeepAlive(session);
    }

    [Fact]
    public async Task Default_reliable_flow_blocks_at_the_32_mib_peer_window_without_overrun()
    {
        (FabricSession a, ReliableBytesFlow local, ReliableBytesFlow remote) = await OpenDefaultPairAsync();
        byte[] payload = new byte[32 * 1024 * 1024 + 123];

        Assert.Equal(32 * 1024 * 1024, local.Write(payload));
        Assert.Equal(32 * 1024 * 1024, local.PendingSendBytes);
        Assert.Equal(27_963, local.PendingSendUnits);
        Assert.Equal(1, a.GetCounter("peer_credit_blocked"));

        Assert.Equal(0, local.Write(new byte[1]));
        Assert.Equal(2, a.GetCounter("peer_credit_blocked"));
        Assert.Equal(32 * 1024 * 1024, local.PendingSendBytes);
        Assert.Equal(FlowPhase.Established, local.State);
        Assert.Equal(FlowPhase.Established, remote.State);
    }

    [Fact]
    public async Task Flow_send_budget_blocks_until_peer_credits_the_flow()
    {
        var rx = new FlowReceiveParameters(8192, 128, 64, 4, 0, 0);
        var h = new Harness(reliableRx: rx, configure: o => o with
        {
            FlowSendBufferBytes = 1024,
            FlowSendBufferUnits = 16,
            SessionSendBufferBytes = 4096,
            SessionReceiveBufferBytes = 8192,
        });
        (ReliableBytesFlow local, ReliableBytesFlow remote) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();

        Assert.Equal(1024, local.Write(new byte[1025]));
        Assert.Equal(1, h.A.GetCounter("flow_send_buffer_blocked"));
        Assert.Equal(0, local.Write(new byte[1]));
        Assert.Equal(2, h.A.GetCounter("flow_send_buffer_blocked"));
        Assert.Equal(1024, local.PendingSendBytes);

        await h.PumpAsync();
        byte[] received = new byte[1024];
        Assert.Equal(1024, remote.Read(received));
        await h.PumpAsync();
        Assert.Equal(0, local.PendingSendBytes);
        Assert.Equal(1, local.Write(new byte[1]));
    }

    [Fact]
    public async Task Session_send_budget_bounds_multiple_flows_and_resumes_after_credit()
    {
        var rx = new FlowReceiveParameters(8192, 128, 64, 4, 0, 0);
        var h = new Harness(reliableRx: rx, configure: o => o with
        {
            FlowSendBufferBytes = 8192,
            FlowSendBufferUnits = 128,
            SessionSendBufferBytes = 2048,
            SessionReceiveBufferBytes = 8192,
        });
        (ReliableBytesFlow first, ReliableBytesFlow firstRemote) = await h.OpenReliableBytesAsync(flowId: 0);
        (ReliableBytesFlow second, ReliableBytesFlow _) = await h.OpenReliableBytesAsync(flowId: 2);
        (ReliableBytesFlow third, ReliableBytesFlow _) = await h.OpenReliableBytesAsync(flowId: 4);
        await h.PumpAsync();

        Assert.Equal(1024, first.Write(new byte[1024]));
        Assert.Equal(1024, second.Write(new byte[1025]));
        Assert.Equal(1, h.A.GetCounter("session_send_buffer_blocked"));
        Assert.Equal(0, third.Write(new byte[1]));
        Assert.Equal(2, h.A.GetCounter("session_send_buffer_blocked"));
        Assert.Equal(2048, first.PendingSendBytes + second.PendingSendBytes);

        await h.PumpAsync();
        byte[] received = new byte[1024];
        Assert.Equal(1024, firstRemote.Read(received));
        await h.PumpAsync();
        Assert.Equal(0, first.PendingSendBytes);
        Assert.Equal(1, third.Write(new byte[1]));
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
