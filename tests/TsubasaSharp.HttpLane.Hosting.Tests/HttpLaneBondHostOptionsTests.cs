using TsubasaSharp.HttpLane.Bond;
using TsubasaSharp.HttpLane.Hosting;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.HttpLane.Hosting.Tests;

/// <summary>Host option plumbing tests: the h2c host here is an authenticated functional seam, not a deployment.</summary>
public sealed class HttpLaneBondHostOptionsTests
{
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(10);

    private static readonly HttpLaneSessionHandler WaitingHandler = async (_, _, cancellationToken) =>
    {
        try { await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken); }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
    };

    [Fact]
    public async Task Grouped_host_forwards_full_p0_policy_and_exposes_redacted_status()
    {
        var policy = new BondCarrierOptions
        {
            LaneCount = 2,
            InboundWindowPackets = 4096,
            InboundWindowBytes = 300_000,
            GapExpiryMs = 125,
            RetireFailedLanes = true,
        };
        await using BondHostingTestHost host = await BondHostingTestHost.StartAsync(
            WaitingHandler, laneCount: 2, bondOptions: policy);

        Assert.Same(policy, host.Server.BondOptions);
        Assert.Equal(4096, host.Server.BondOptions.InboundWindowPackets);
        Assert.Equal(300_000, host.Server.BondOptions.InboundWindowBytes);
        Assert.Equal(125, host.Server.BondOptions.GapExpiryMs);
        Assert.True(host.Server.BondOptions.RetireFailedLanes);
        Assert.Empty(host.Server.ActiveBondStatuses);

        await using BondCarrierConnection clientBond = await ConnectAsync(host, policy);
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 1);
        BondCarrierStatus status = Assert.Single(host.Server.ActiveBondStatuses);
        Assert.Same(policy, clientBond.Options);
        Assert.Equal(2, status.LaneCount);
        Assert.Equal(2, status.HealthyLaneCount);
        Assert.Equal(0, status.InboundBufferedPackets);
        Assert.Equal(0, status.InboundBufferedBytes);
        Assert.Equal(0, status.ExpiredGaps);
        Assert.Equal(0, status.SkippedGapPackets);
        Assert.Equal(0, status.LateDuplicatePackets);
        Assert.Equal(0, status.RetiredLaneCount);
        string rendered = status.ToString();
        Assert.DoesNotContain(host.Token, rendered, StringComparison.Ordinal);
        Assert.DoesNotContain(host.Token, clientBond.ToString(), StringComparison.Ordinal);

        clientBond.Abort();
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 0);
        Assert.Empty(host.Server.ActiveBondStatuses);
        Assert.Equal(0, host.Server.PendingGroups);
    }

    [Fact]
    public async Task Grouped_host_without_policy_remains_strict_and_uses_large_default_window()
    {
        await using BondHostingTestHost host = await BondHostingTestHost.StartAsync(WaitingHandler, laneCount: 2);
        Assert.Equal(0, host.Server.BondOptions.GapExpiryMs);
        Assert.False(host.Server.BondOptions.RetireFailedLanes);
        Assert.Equal(BondCarrierOptions.DefaultInboundWindowBytes, host.Server.BondOptions.InboundWindowBytes);
        Assert.Equal(64, host.Server.BondOptions.InboundWindowPackets);
        Assert.Empty(host.Server.ActiveBondStatuses);
    }

    [Fact]
    public void Grouped_host_accepts_new_bounds_without_1024_clamp_and_rejects_invalid_policy()
    {
        var boundary = new BondCarrierOptions
        {
            LaneCount = 4,
            InboundWindowPackets = BondCarrierOptions.MaxInboundWindowPackets,
            InboundWindowBytes = BondCarrierOptions.MaxInboundWindowBytes,
            GapExpiryMs = BondCarrierOptions.MaxGapExpiryMs,
            RetireFailedLanes = true,
        };
        HttpLaneBondSessionServer accepted = CreateServer(boundary);
        Assert.Same(boundary, accepted.BondOptions);
        Assert.Equal(65536, accepted.BondOptions.InboundWindowPackets);
        Assert.Equal(64L * 1024 * 1024, accepted.BondOptions.InboundWindowBytes);

        AssertInvalid(new BondCarrierOptions { LaneCount = 1 });
        AssertInvalid(new BondCarrierOptions { LaneCount = 3 });
        AssertInvalid(new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 0 });
        AssertInvalid(new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 65537 });
        AssertInvalid(new BondCarrierOptions { LaneCount = 2, InboundWindowBytes = 0 });
        AssertInvalid(new BondCarrierOptions { LaneCount = 2, InboundWindowBytes = 64L * 1024 * 1024 + 1 });
        AssertInvalid(new BondCarrierOptions { LaneCount = 2, GapExpiryMs = -1 });
        AssertInvalid(new BondCarrierOptions { LaneCount = 2, GapExpiryMs = 60001 });
        AssertInvalid(new BondCarrierOptions { LaneCount = 2, GapExpiryMs = 0, RetireFailedLanes = true });
    }

    private static HttpLaneBondSessionServer CreateServer(BondCarrierOptions policy) =>
        new(new HttpLaneServerOptions
        {
            AllowGroupedLanes = true,
            RequireGroupedLanes = true,
            MaxConcurrentLanes = 16,
        }, policy, WaitingHandler);

    private static void AssertInvalid(BondCarrierOptions policy)
    {
        ArgumentOutOfRangeException error = Assert.Throws<ArgumentOutOfRangeException>(() => CreateServer(policy));
        Assert.False(string.IsNullOrWhiteSpace(error.ParamName));
    }

    private static async Task<BondCarrierConnection> ConnectAsync(BondHostingTestHost host, BondCarrierOptions policy)
    {
        string groupId = HttpLaneGroupAdmission.NewGroupId();
        string capability = HttpLaneGroupAdmission.NewCapability();
        var children = new ITs1CarrierFactory[policy.LaneCount];
        for (int lane = 0; lane < policy.LaneCount; lane++)
        {
            var options = new HttpLaneClientOptions
            {
                Endpoint = host.Endpoint,
                BearerToken = host.Token,
                AllowInsecureLoopback = true,
                MaxPacketSize = 16384,
                OutboundQueueCapacity = 32,
                Group = HttpLaneGroupAdmission.Create(groupId, capability, lane, policy.LaneCount),
            };
            children[lane] = new HttpLaneCarrierFactory(options);
        }
        var factory = new BondCarrierFactory(children, policy, allowUnverifiedCarrierTest: true);
        ITs1CarrierConnection opened = await factory.ConnectAsync(new Ts1CarrierConnectContext(1, 1))
            .AsTask().WaitAsync(TestTimeout);
        return Assert.IsType<BondCarrierConnection>(opened);
    }
}
