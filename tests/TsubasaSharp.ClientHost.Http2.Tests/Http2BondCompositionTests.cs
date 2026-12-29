using TsubasaSharp.HttpLane;
using TsubasaSharp.HttpLane.Hosting;
using TsubasaSharp.Nodes;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;
using TsubasaSharp.HttpLane.Bond;

namespace TsubasaSharp.ClientHost.Http2.Tests;

public sealed class Http2BondCompositionTests
{
    [Fact]
    public async Task Bonded_bind_composes_fixed_lanes_with_distinct_group_members_and_shared_gate()
    {
        string token = Http2TestData.SyntheticToken();
        ClientHostNode node = Http2TestData.Node(Http2TestData.NodeA, Http2TestData.DefaultEndpoint, Http2TestData.DefaultServerName);
        ClientHostPlan plan = Http2TestData.Plan(node);
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, token);
        var options = new HttpLaneClientHostOptions
        {
            LanePath = "/v1/lane",
            MaxPacketSize = 4096,
            OutboundQueueCapacity = 7,
            MaxWriteBatchBytes = 64 * 1024,
            InitialHttp2StreamWindowSize = 2 * 1024 * 1024,
        };

        HttpLaneBondedNodeBinding binding = Assert.Single(
            HttpLaneClientHostComposer.BindBonded(plan, secrets, options, laneCount: 4, inboundWindowPackets: 32));

        Assert.Equal(node.Id, binding.NodeId);
        Assert.Equal("/ts1/v1/lane", binding.Endpoint.AbsolutePath);
        Assert.Equal("edge-a.example.com", binding.Endpoint.Host);
        Assert.Equal(4, binding.LaneCount);
        Assert.Equal(32, binding.InboundWindowPackets);
        Assert.Equal(BondCarrierOptions.DefaultInboundWindowBytes, binding.InboundWindowBytes);
        Assert.Equal(0, binding.GapExpiryMs);
        Assert.False(binding.RetireFailedLanes);
        Assert.Same(binding.BondOptions, binding.CarrierFactory.Options);
        Assert.Equal(4096, binding.MaxPacketSize);
        Assert.Equal(7, binding.OutboundQueueCapacity);
        Assert.Equal(64 * 1024, binding.MaxWriteBatchBytes);
        Assert.Equal(2 * 1024 * 1024, binding.InitialHttp2StreamWindowSize);
        Assert.Same(binding.CarrierFactory, Assert.Single(binding.Exit.CarrierFactories));
        Assert.Same(binding.AuthenticationGate, binding.Exit.AuthenticationGate);
        Assert.Equal(node.Id, binding.Exit.NodeId);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, binding.CarrierFactory.Kind);
        Assert.True(await binding.CarrierFactory.IsHealthyAsync());
        Assert.Equal(4, binding.ChildCarrierFactories.Count);

        string? groupId = null;
        string? capability = null;
        for (int index = 0; index < binding.ChildCarrierFactories.Count; index++)
        {
            HttpLaneCarrierFactory child = binding.ChildCarrierFactories[index];
            Assert.False(Http2TestData.HasCallerHttpClient(child));
            HttpLaneClientOptions lane = Http2TestData.LaneOptions(child);
            Assert.NotNull(lane.Group);
            HttpLaneGroupAdmission group = lane.Group!;
            if (groupId is null)
            {
                groupId = group.GroupId;
                capability = group.Capability;
            }
            Assert.Equal(groupId, group.GroupId);
            Assert.Equal(capability, group.Capability);
            Assert.Equal(index, group.LaneIndex);
            Assert.Equal(4, group.LaneCount);
            Assert.Equal(binding.Endpoint, lane.Endpoint);
            Assert.Equal(token, lane.BearerToken);
            Assert.Equal(4096, lane.MaxPacketSize);
            Assert.Equal(7, lane.OutboundQueueCapacity);
            Assert.Equal(64 * 1024, lane.MaxWriteBatchBytes);
            Assert.Equal(2 * 1024 * 1024, lane.InitialHttp2StreamWindowSize);
            Assert.False(lane.AllowInsecureLoopback);
            Assert.Null(lane.OnPacketReceived);
            Assert.Null(lane.OnClosed);
        }

        Assert.NotNull(groupId);
        Assert.Matches("^[0-9a-f]{32}$", groupId);
        Assert.NotNull(capability);
        Assert.Matches("^[0-9a-f]{64}$", capability);
        Assert.DoesNotContain(token, binding.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(capability, binding.ToString(), StringComparison.Ordinal);
        Assert.False(secrets.TryGetCredential(node.Id, out Ts1Credential? credential) && credential!.IsDisposed);

        HttpLaneBondedNodeBinding second = Assert.Single(
            HttpLaneClientHostComposer.BindBonded(plan, secrets, options, laneCount: 2, inboundWindowPackets: 64));
        HttpLaneGroupAdmission secondGroup = Assert.IsType<HttpLaneGroupAdmission>(
            Http2TestData.LaneOptions(second.ChildCarrierFactories[0]).Group);
        Assert.NotEqual(groupId, secondGroup.GroupId);
        Assert.NotEqual(capability, secondGroup.Capability);
        Assert.Equal(2, second.ChildCarrierFactories.Count);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(16)]
    public async Task Bonded_bind_rejects_unsupported_lane_counts(int laneCount)
    {
        ClientHostPlan plan = Http2TestData.Plan(Http2TestData.Node(Http2TestData.NodeA));
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, Http2TestData.SyntheticToken());
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            HttpLaneClientHostComposer.BindBonded(plan, secrets, new HttpLaneClientHostOptions(), laneCount));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(65537)]
    public async Task Bonded_bind_rejects_out_of_range_inbound_window(int inboundWindowPackets)
    {
        ClientHostPlan plan = Http2TestData.Plan(Http2TestData.Node(Http2TestData.NodeA));
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, Http2TestData.SyntheticToken());
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            HttpLaneClientHostComposer.BindBonded(plan, secrets, new HttpLaneClientHostOptions(), 2, inboundWindowPackets));
    }

    [Fact]
    public async Task Bonded_bind_forwards_full_validated_p0_policy_without_clamping()
    {
        ClientHostPlan plan = Http2TestData.Plan(Http2TestData.Node(Http2TestData.NodeA));
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, Http2TestData.SyntheticToken());
        var policy = new BondCarrierOptions
        {
            LaneCount = 8,
            InboundWindowPackets = 30000,
            InboundWindowBytes = 5 * 1024 * 1024 + 7,
            GapExpiryMs = 175,
            RetireFailedLanes = true,
        };

        HttpLaneBondedNodeBinding binding = Assert.Single(
            HttpLaneClientHostComposer.BindBonded(plan, secrets, new HttpLaneClientHostOptions(), policy));

        Assert.Equal(8, binding.LaneCount);
        Assert.Equal(30000, binding.InboundWindowPackets);
        Assert.Equal(policy.InboundWindowBytes, binding.InboundWindowBytes);
        Assert.Equal(175, binding.GapExpiryMs);
        Assert.True(binding.RetireFailedLanes);
        Assert.Same(policy, binding.BondOptions);
        Assert.Same(policy, binding.CarrierFactory.Options);
        Assert.Equal(8, binding.ChildCarrierFactories.Count);
        string rendered = binding.ToString();
        Assert.Contains("GapExpiryMs = 175", rendered);
        Assert.Contains("RetireFailedLanes = True", rendered);
        Assert.DoesNotContain("BearerToken", rendered, StringComparison.OrdinalIgnoreCase);

        ClientHostExit exit = Assert.Single(
            HttpLaneClientHostComposer.BindBondedExits(plan, secrets, new HttpLaneClientHostOptions(), policy));
        BondCarrierFactory factory = Assert.IsType<BondCarrierFactory>(Assert.Single(exit.CarrierFactories));
        Assert.Same(policy, factory.Options);
    }

    [Fact]
    public async Task Multiple_bonded_nodes_bind_in_plan_order_with_independent_groups_and_credentials()
    {
        string tokenA = Http2TestData.SyntheticToken(1);
        string tokenB = Http2TestData.SyntheticToken(2);
        ClientHostNode nodeA = Http2TestData.Node(Http2TestData.NodeA, new Uri("https://edge-a.example.com:8443"), "edge-a.example.com");
        ClientHostNode nodeB = Http2TestData.Node(Http2TestData.NodeB, new Uri("https://edge-b.example.com/base/"), "EDGE-B.example.com");
        ClientHostPlan plan = Http2TestData.Plan(nodeA, nodeB);
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, tokenA, tokenB);

        IReadOnlyList<HttpLaneBondedNodeBinding> bindings =
            HttpLaneClientHostComposer.BindBonded(plan, secrets, new HttpLaneClientHostOptions(), 2, 16);
        IReadOnlyList<ClientHostExit> exits =
            HttpLaneClientHostComposer.BindBondedExits(plan, secrets, new HttpLaneClientHostOptions(), 2, 16);

        Assert.Equal(2, bindings.Count);
        Assert.Equal(2, exits.Count);
        Assert.Equal(Http2TestData.NodeA, bindings[0].NodeId);
        Assert.Equal(Http2TestData.NodeB, bindings[1].NodeId);
        Assert.NotSame(bindings[0].CarrierFactory, bindings[1].CarrierFactory);
        Assert.NotSame(bindings[0].AuthenticationGate, bindings[1].AuthenticationGate);
        Assert.NotSame(bindings[0].CarrierFactory, Assert.IsType<BondCarrierFactory>(Assert.Single(exits[0].CarrierFactories)));
        Assert.NotSame(bindings[1].CarrierFactory, Assert.IsType<BondCarrierFactory>(Assert.Single(exits[1].CarrierFactories)));
        Assert.NotSame(bindings[0].Exit, exits[0]);
        Assert.NotSame(bindings[1].Exit, exits[1]);

        HttpLaneGroupAdmission groupA = Http2TestData.LaneOptions(bindings[0].ChildCarrierFactories[0]).Group!;
        HttpLaneGroupAdmission groupB = Http2TestData.LaneOptions(bindings[1].ChildCarrierFactories[0]).Group!;
        Assert.NotEqual(groupA.GroupId, groupB.GroupId);
        Assert.NotEqual(groupA.Capability, groupB.Capability);
        Assert.Equal(tokenA, Http2TestData.LaneOptions(bindings[0].ChildCarrierFactories[0]).BearerToken);
        Assert.Equal(tokenB, Http2TestData.LaneOptions(bindings[1].ChildCarrierFactories[0]).BearerToken);
        Assert.Equal("/api/stream", bindings[0].Endpoint.AbsolutePath);
        Assert.Equal("/base/api/stream", bindings[1].Endpoint.AbsolutePath);
    }

    [Fact]
    public async Task CreateHostBonded_uses_composite_exits_and_takes_secrets_ownership()
    {
        ClientHostPlan plan = Http2TestData.Plan(Http2TestData.Node(Http2TestData.NodeA, "https://edge-a.example.com/ts1", "edge-a.example.com"));
        ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, Http2TestData.SyntheticToken());
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out Ts1Credential? credential));
        Assert.NotNull(credential);

        ClientHost host = HttpLaneClientHostComposer.CreateHostBonded(
            plan, Http2TestData.CompilePolicy(Http2TestData.NodeA), secrets, new HttpLaneClientHostOptions(), 4, 24);

        Assert.NotNull(host);
        Assert.False(credential!.IsDisposed);
        await host.DisposeAsync();
        Assert.False(secrets.TryGetCredential(Http2TestData.NodeA, out _));
        Assert.True(credential.IsDisposed);
    }
}
