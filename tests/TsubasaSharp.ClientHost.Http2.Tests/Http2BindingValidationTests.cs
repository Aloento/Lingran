using System.Net;
using TsubasaSharp.Nodes;
using TsubasaSharp.Policy;
using ExitSelectorKind = TsubasaSharp.Config.ExitSelectorKind;

namespace TsubasaSharp.ClientHost.Http2.Tests;

public sealed class Http2BindingValidationTests
{
    private static ClientHostPlan SingleNodePlan() =>
        Http2TestData.Plan(Http2TestData.Node(Http2TestData.NodeA, "https://edge-a.example.com/ts1", "edge-a.example.com"));

    private static IPEndPoint SyntheticProxyEndPoint() => new(IPAddress.Loopback, 1080);

    [Fact]
    public void Null_composer_arguments_are_rejected()
    {
        ClientHostPlan plan = SingleNodePlan();
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, Http2TestData.SyntheticToken(), null));
        var options = new HttpLaneClientHostOptions();

        Assert.Equal("plan", Assert.Throws<ArgumentNullException>(
            () => HttpLaneClientHostComposer.Bind(null!, secrets, options)).ParamName);
        Assert.Equal("secrets", Assert.Throws<ArgumentNullException>(
            () => HttpLaneClientHostComposer.Bind(plan, null!, options)).ParamName);
        Assert.Equal("options", Assert.Throws<ArgumentNullException>(
            () => HttpLaneClientHostComposer.Bind(plan, secrets, null!)).ParamName);
        Assert.Equal("plan", Assert.Throws<ArgumentNullException>(
            () => HttpLaneClientHostComposer.BindExits(null!, secrets, options)).ParamName);
        Assert.Equal("secrets", Assert.Throws<ArgumentNullException>(
            () => HttpLaneClientHostComposer.BindExits(plan, null!, options)).ParamName);
        Assert.Equal("options", Assert.Throws<ArgumentNullException>(
            () => HttpLaneClientHostComposer.BindExits(plan, secrets, null!)).ParamName);
    }

    [Fact]
    public void Null_lane_path_or_time_provider_is_rejected()
    {
        ClientHostPlan plan = SingleNodePlan();
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, Http2TestData.SyntheticToken(), null));

        ArgumentException laneError = Assert.Throws<ArgumentException>(() =>
            HttpLaneClientHostComposer.Bind(plan, secrets, new HttpLaneClientHostOptions { LanePath = null! }));
        Assert.Equal("options", laneError.ParamName);

        ArgumentException timeError = Assert.Throws<ArgumentException>(() =>
            HttpLaneClientHostComposer.Bind(plan, secrets, new HttpLaneClientHostOptions { TimeProvider = null! }));
        Assert.Equal("options", timeError.ParamName);
    }

    [Fact]
    public void Null_node_is_rejected_with_a_configuration_exception()
    {
        ClientHostNode node = Http2TestData.Node(Http2TestData.NodeA, "https://edge-a.example.com/ts1", "edge-a.example.com");
        var plan = new ClientHostPlan(
            SyntheticProxyEndPoint(),
            [node, null!],
            [new ClientHostPool(Http2TestData.PoolId, [Http2TestData.NodeA], ExitSelectorKind.Auto, null)],
            Http2TestData.PoolId,
            []);
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, Http2TestData.SyntheticToken(), null));

        Assert.ThrowsAny<ArgumentException>(() =>
            HttpLaneClientHostComposer.Bind(plan, secrets, new HttpLaneClientHostOptions()));
    }

    [Fact]
    public void Duplicate_node_ids_are_rejected()
    {
        string token = Http2TestData.SyntheticToken();
        ClientHostNode first = Http2TestData.Node(Http2TestData.NodeA, "https://edge-a.example.com/ts1", "edge-a.example.com");
        ClientHostNode second = Http2TestData.Node(Http2TestData.NodeA, "https://edge-a.example.com/other", "edge-a.example.com");
        var plan = new ClientHostPlan(
            SyntheticProxyEndPoint(),
            [first, second],
            [new ClientHostPool(Http2TestData.PoolId, [Http2TestData.NodeA], ExitSelectorKind.Auto, null)],
            Http2TestData.PoolId,
            []);
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, token, null));

        HttpLaneBindingException error = Assert.Throws<HttpLaneBindingException>(
            () => HttpLaneClientHostComposer.Bind(plan, secrets, new HttpLaneClientHostOptions()));

        Assert.Equal(HttpLaneBindingErrorCodes.DuplicateNodeId, error.Code);
        Assert.DoesNotContain(token, error.ToString(), StringComparison.Ordinal);
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out Ts1Credential? credential));
        Assert.False(credential!.IsDisposed);
    }

    [Fact]
    public void Secret_count_mismatch_is_rejected_without_disposing_the_extra_secret()
    {
        string tokenA = Http2TestData.SyntheticToken(1);
        string tokenB = Http2TestData.SyntheticToken(2);
        ClientHostPlan plan = SingleNodePlan();
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, tokenA, null),
            (Http2TestData.NodeB, tokenB, null));

        HttpLaneBindingException error = Assert.Throws<HttpLaneBindingException>(
            () => HttpLaneClientHostComposer.Bind(plan, secrets, new HttpLaneClientHostOptions()));

        Assert.Equal(HttpLaneBindingErrorCodes.SecretCountMismatch, error.Code);
        Assert.DoesNotContain(tokenA, error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(tokenB, error.ToString(), StringComparison.Ordinal);
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out Ts1Credential? credentialA));
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeB, out Ts1Credential? credentialB));
        Assert.False(credentialA!.IsDisposed);
        Assert.False(credentialB!.IsDisposed);
    }

    [Theory]
    [InlineData(63, 32)]
    [InlineData(65536, 32)]
    [InlineData(16384, 0)]
    [InlineData(16384, 1025)]
    public void Invalid_lane_sizes_are_rejected_by_the_existing_option_validation(int maxPacketSize, int outboundQueueCapacity)
    {
        string token = Http2TestData.SyntheticToken();
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, token, null));
        var options = new HttpLaneClientHostOptions
        {
            MaxPacketSize = maxPacketSize,
            OutboundQueueCapacity = outboundQueueCapacity,
        };

        ArgumentOutOfRangeException error = Assert.Throws<ArgumentOutOfRangeException>(
            () => HttpLaneClientHostComposer.Bind(SingleNodePlan(), secrets, options));

        Assert.DoesNotContain(token, error.ToString(), StringComparison.Ordinal);
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out Ts1Credential? credential));
        Assert.False(credential!.IsDisposed);
    }

    [Theory]
    [InlineData(16384, 16_388, 16_777_216)]
    [InlineData(16384, 16_777_217, 16_777_216)]
    [InlineData(16384, 262_144, 65_534)]
    public void Invalid_write_batch_and_initial_stream_window_are_rejected_without_taking_ownership(
        int maxPacketSize, int maxWriteBatchBytes, int initialStreamWindow)
    {
        string token = Http2TestData.SyntheticToken();
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets((Http2TestData.NodeA, token, null));
        var options = new HttpLaneClientHostOptions
        {
            MaxPacketSize = maxPacketSize,
            MaxWriteBatchBytes = maxWriteBatchBytes,
            InitialHttp2StreamWindowSize = initialStreamWindow,
        };

        ArgumentOutOfRangeException error = Assert.Throws<ArgumentOutOfRangeException>(
            () => HttpLaneClientHostComposer.Bind(SingleNodePlan(), secrets, options));

        Assert.Equal("options", error.ParamName);
        Assert.DoesNotContain(token, error.ToString(), StringComparison.Ordinal);
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out Ts1Credential? credential));
        Assert.False(credential!.IsDisposed);
    }

    [Fact]
    public void CreateHost_rejects_a_null_policy_or_null_secrets_without_taking_ownership()
    {
        ClientHostPlan plan = SingleNodePlan();
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, Http2TestData.SyntheticToken(), null));
        CompiledPolicySnapshot policy = Http2TestData.CompilePolicy(Http2TestData.NodeA);
        var options = new HttpLaneClientHostOptions();

        Assert.Throws<ArgumentNullException>(() =>
            HttpLaneClientHostComposer.CreateHost(plan, null!, secrets, options));
        Assert.Throws<ArgumentNullException>(() =>
            HttpLaneClientHostComposer.CreateHost(plan, policy, null!, options));
        Assert.Throws<ArgumentNullException>(() =>
            HttpLaneClientHostComposer.CreateHost(plan, policy, secrets, null!));
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out Ts1Credential? credential));
        Assert.False(credential!.IsDisposed);
    }
}
