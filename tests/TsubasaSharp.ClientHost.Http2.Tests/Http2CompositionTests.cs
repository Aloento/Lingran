using TsubasaSharp.TS1;
using TsubasaSharp.HttpLane;
using TsubasaSharp.HttpLane.Hosting;
using TsubasaSharp.Nodes;
using TsubasaSharp.Session;

namespace TsubasaSharp.ClientHost.Http2.Tests;

public sealed class Http2CompositionTests
{
    [Fact]
    public async Task Single_node_binds_one_owned_factory_and_gate_to_the_same_node()
    {
        string token = Http2TestData.SyntheticToken();
        ClientHostNode node = Http2TestData.Node(Http2TestData.NodeA, Http2TestData.DefaultEndpoint, Http2TestData.DefaultServerName);
        ClientHostPlan plan = Http2TestData.Plan(node);
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, token);
        var options = new HttpLaneClientHostOptions
        {
            MaxPacketSize = 4096,
            OutboundQueueCapacity = 7,
            MaxWriteBatchBytes = 64 * 1024,
            InitialHttp2StreamWindowSize = 2 * 1024 * 1024,
        };

        IReadOnlyList<HttpLaneNodeBinding> bindings = HttpLaneClientHostComposer.Bind(plan, secrets, options);

        HttpLaneNodeBinding binding = Assert.Single(bindings);
        Assert.Equal(node.Id, binding.NodeId);
        Assert.Equal("/ts1/api/stream", binding.Endpoint.AbsolutePath);
        Assert.Equal("edge-a.example.com", binding.Endpoint.Host);
        Assert.Equal(8443, binding.Endpoint.Port);
        Assert.Equal(4096, binding.MaxPacketSize);
        Assert.Equal(7, binding.OutboundQueueCapacity);
        Assert.Equal(64 * 1024, binding.MaxWriteBatchBytes);
        Assert.Equal(2 * 1024 * 1024, binding.InitialHttp2StreamWindowSize);
        Assert.Same(binding.CarrierFactory, Assert.Single(binding.Exit.CarrierFactories));
        Assert.Same(binding.AuthenticationGate, binding.Exit.AuthenticationGate);
        Assert.Equal(node.Id, binding.Exit.NodeId);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, binding.CarrierFactory.Kind);
        Assert.True(await binding.CarrierFactory.IsHealthyAsync());
        Assert.False(Http2TestData.HasCallerHttpClient(binding.CarrierFactory));

        HttpLaneClientOptions lane = Http2TestData.LaneOptions(binding.CarrierFactory);
        Assert.Equal(binding.Endpoint, lane.Endpoint);
        Assert.Equal(token, lane.BearerToken);
        Assert.Equal(4096, lane.MaxPacketSize);
        Assert.Equal(7, lane.OutboundQueueCapacity);
        Assert.Equal(64 * 1024, lane.MaxWriteBatchBytes);
        Assert.Equal(2 * 1024 * 1024, lane.InitialHttp2StreamWindowSize);
        Assert.False(lane.AllowInsecureLoopback);
        Assert.Null(lane.OnPacketReceived);
        Assert.Null(lane.OnClosed);

        Assert.True(secrets.TryGetCredential(node.Id, out Ts1Credential? credential));
        Assert.NotNull(credential);
        Assert.False(credential!.IsDisposed);
        await binding.AuthenticationGate.AuthorizeAsync(Http2TestData.AuthenticationContext());
        Assert.True(secrets.TryGetCredential(node.Id, out _));
        Assert.DoesNotContain(token, binding.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(token, binding.AuthenticationGate.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(token, options.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Default_options_use_the_default_lane_path_and_factory_sizes()
    {
        ClientHostNode node = Http2TestData.Node(Http2TestData.NodeA, "https://edge-a.example.com", "edge-a.example.com");
        ClientHostPlan plan = Http2TestData.Plan(node);
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, Http2TestData.SyntheticToken());

        HttpLaneNodeBinding binding = Assert.Single(HttpLaneClientHostComposer.Bind(plan, secrets, new HttpLaneClientHostOptions()));

        Assert.Equal("/api/stream", binding.Endpoint.AbsolutePath);
        Assert.Equal("edge-a.example.com", binding.Endpoint.Host);
        Assert.Equal(443, binding.Endpoint.Port);
        Assert.Equal(HttpLaneClientHostOptions.DefaultOutboundQueueCapacity, binding.OutboundQueueCapacity);
        Assert.Equal(HttpLaneClientHostOptions.DefaultMaxWriteBatchBytes, binding.MaxWriteBatchBytes);
        Assert.Equal(HttpLaneClientHostOptions.DefaultInitialHttp2StreamWindowSize, binding.InitialHttp2StreamWindowSize);
        Assert.Equal(Ts1FrameCodec.DefaultMaxPacketSize, binding.MaxPacketSize);
        HttpLaneClientOptions lane = Http2TestData.LaneOptions(binding.CarrierFactory);
        Assert.Equal(256, lane.OutboundQueueCapacity);
        Assert.Equal(256 * 1024, lane.MaxWriteBatchBytes);
        Assert.Equal(16 * 1024 * 1024, lane.InitialHttp2StreamWindowSize);
        Assert.Equal(16384, lane.MaxPacketSize);
    }

    [Theory]
    [InlineData(64, 1)]
    [InlineData(65535, 1024)]
    public async Task Existing_factory_size_boundaries_are_accepted(int maxPacketSize, int outboundQueueCapacity)
    {
        ClientHostPlan plan = Http2TestData.Plan(Http2TestData.Node(Http2TestData.NodeA, "https://edge-a.example.com/ts1", "edge-a.example.com"));
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, Http2TestData.SyntheticToken());
        var options = new HttpLaneClientHostOptions { MaxPacketSize = maxPacketSize, OutboundQueueCapacity = outboundQueueCapacity };

        HttpLaneNodeBinding binding = Assert.Single(HttpLaneClientHostComposer.Bind(plan, secrets, options));

        HttpLaneClientOptions lane = Http2TestData.LaneOptions(binding.CarrierFactory);
        Assert.Equal(maxPacketSize, lane.MaxPacketSize);
        Assert.Equal(outboundQueueCapacity, lane.OutboundQueueCapacity);
    }

    [Fact]
    public async Task Multiple_nodes_bind_in_plan_order_with_their_own_credentials()
    {
        string tokenA = Http2TestData.SyntheticToken(1);
        string tokenB = Http2TestData.SyntheticToken(2);
        ClientHostNode nodeA = Http2TestData.Node(Http2TestData.NodeA, new Uri("https://edge-a.example.com:8443/ts1"), "edge-a.example.com");
        ClientHostNode nodeB = Http2TestData.Node(Http2TestData.NodeB, new Uri("https://edge-b.example.com/base/"), "EDGE-B.example.com");
        ClientHostPlan plan = Http2TestData.Plan(nodeA, nodeB);
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, tokenA, tokenB);
        var options = new HttpLaneClientHostOptions { LanePath = "/v1/lane", MaxPacketSize = 2048, OutboundQueueCapacity = 5 };

        IReadOnlyList<HttpLaneNodeBinding> bindings = HttpLaneClientHostComposer.Bind(plan, secrets, options);

        Assert.Equal(2, bindings.Count);
        Assert.Collection(
            bindings,
            binding =>
            {
                Assert.Equal(Http2TestData.NodeA, binding.NodeId);
                Assert.Equal("edge-a.example.com", binding.Endpoint.Host);
                Assert.Equal(8443, binding.Endpoint.Port);
                Assert.Equal("/ts1/v1/lane", binding.Endpoint.AbsolutePath);
                Assert.Equal(tokenA, Http2TestData.LaneOptions(binding.CarrierFactory).BearerToken);
                var gateA = Assert.IsType<HttpLaneAuthenticationGate>(binding.Exit.AuthenticationGate);
                Assert.Equal(Http2TestData.NodeA, gateA.NodeId);
            },
            binding =>
            {
                Assert.Equal(Http2TestData.NodeB, binding.NodeId);
                Assert.Equal("edge-b.example.com", binding.Endpoint.Host);
                Assert.Equal(443, binding.Endpoint.Port);
                Assert.Equal("/base/v1/lane", binding.Endpoint.AbsolutePath);
                Assert.Equal(tokenB, Http2TestData.LaneOptions(binding.CarrierFactory).BearerToken);
                var gateB = Assert.IsType<HttpLaneAuthenticationGate>(binding.Exit.AuthenticationGate);
                Assert.Equal(Http2TestData.NodeB, gateB.NodeId);
            });

        Assert.NotSame(bindings[0].CarrierFactory, bindings[1].CarrierFactory);
        Assert.NotSame(bindings[0].AuthenticationGate, bindings[1].AuthenticationGate);
        Assert.NotSame(bindings[0].Exit, bindings[1].Exit);
        await bindings[0].AuthenticationGate.AuthorizeAsync(Http2TestData.AuthenticationContext());
        await bindings[1].AuthenticationGate.AuthorizeAsync(Http2TestData.AuthenticationContext());

        IReadOnlyList<ClientHostExit> exits = HttpLaneClientHostComposer.BindExits(plan, secrets, options);
        Assert.Equal(2, exits.Count);
        Assert.Equal(Http2TestData.NodeA, exits[0].NodeId);
        Assert.Equal(Http2TestData.NodeB, exits[1].NodeId);
        Assert.NotSame(bindings[0].Exit, exits[0]);
        Assert.NotSame(bindings[1].Exit, exits[1]);
        Assert.IsType<HttpLaneCarrierFactory>(Assert.Single(exits[0].CarrierFactories));
        Assert.IsType<HttpLaneAuthenticationGate>(exits[0].AuthenticationGate);
        Assert.NotSame(bindings[0].CarrierFactory, Assert.Single(exits[0].CarrierFactories));
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out _));
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeB, out _));
    }

    [Fact]
    public async Task CreateHost_uses_the_composed_exits_and_takes_secrets_ownership()
    {
        ClientHostPlan plan = Http2TestData.Plan(Http2TestData.Node(Http2TestData.NodeA, "https://edge-a.example.com/ts1", "edge-a.example.com"));
        ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, Http2TestData.SyntheticToken());
        IReadOnlyList<HttpLaneNodeBinding> bindings = HttpLaneClientHostComposer.Bind(plan, secrets, new HttpLaneClientHostOptions());
        Assert.Single(bindings);
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out Ts1Credential? credential));
        Assert.NotNull(credential);

        ClientHost host = HttpLaneClientHostComposer.CreateHost(
            plan, Http2TestData.CompilePolicy(Http2TestData.NodeA), secrets, new HttpLaneClientHostOptions());

        Assert.NotNull(host);
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out _));
        Assert.False(credential!.IsDisposed);
        await host.DisposeAsync();
        Assert.False(secrets.TryGetCredential(Http2TestData.NodeA, out _));
        Assert.True(credential.IsDisposed);
    }

    [Fact]
    public async Task Loopback_https_endpoint_is_allowed_but_insecure_loopback_is_never_enabled()
    {
        ClientHostNode node = Http2TestData.Node(Http2TestData.NodeA, "https://127.0.0.1:8443/ts1", "127.0.0.1");
        ClientHostPlan plan = Http2TestData.Plan(node);
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, Http2TestData.SyntheticToken());

        HttpLaneNodeBinding binding = Assert.Single(HttpLaneClientHostComposer.Bind(plan, secrets, new HttpLaneClientHostOptions()));

        Assert.Equal("127.0.0.1", binding.Endpoint.Host);
        Assert.Equal(8443, binding.Endpoint.Port);
        Assert.Equal("/ts1/api/stream", binding.Endpoint.AbsolutePath);
        HttpLaneClientOptions lane = Http2TestData.LaneOptions(binding.CarrierFactory);
        Assert.False(lane.AllowInsecureLoopback);
        Assert.Equal("https", lane.Endpoint.Scheme);
    }
}
