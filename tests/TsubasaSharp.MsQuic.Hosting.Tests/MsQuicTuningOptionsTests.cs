using System.Net;
using System.Net.Security;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.MsQuic.Hosting.Tests;

public sealed class MsQuicTuningOptionsTests
{
    private static MsQuicServerOptions Server(
        SyntheticCertFixture fixture,
        int? streamWindow = null,
        int? streamBuffer = null,
        int? connectionWindow = null,
        MsQuicCongestionControlAlgorithm algorithm = MsQuicCongestionControlAlgorithm.Default) => new()
        {
            Authenticator = new BearerTokenService(new InMemoryBearerTokenStore()),
            Handler = static (_, _) => ValueTask.CompletedTask,
            ServerCertificate = fixture.Leaf,
            StreamReceiveWindowBytes = streamWindow,
            StreamReceiveBufferBytes = streamBuffer,
            ConnectionFlowControlWindowBytes = connectionWindow,
            CongestionControlAlgorithm = algorithm,
        };

    [Fact]
    public void Receive_window_and_congestion_options_default_to_existing_behavior()
    {
        var server = new MsQuicServerOptions();
        Assert.Null(server.StreamReceiveWindowBytes);
        Assert.Null(server.StreamReceiveBufferBytes);
        Assert.Null(server.ConnectionFlowControlWindowBytes);
        Assert.Equal(MsQuicCongestionControlAlgorithm.Default, server.CongestionControlAlgorithm);

        var client = new MsQuicClientHostOptions();
        Assert.Null(client.StreamReceiveWindowBytes);
        Assert.Null(client.StreamReceiveBufferBytes);
        Assert.Null(client.ConnectionFlowControlWindowBytes);
        Assert.Equal(MsQuicCongestionControlAlgorithm.Default, client.CongestionControlAlgorithm);
    }

    [Fact]
    public void Server_options_validate_receive_windows_and_congestion_control()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();

        Assert.Null(Record.Exception(() => Server(fixture).Validate()));
        Assert.Null(Record.Exception(() => Server(fixture, 8 * 1024 * 1024, 64 * 1024, 32 * 1024 * 1024, MsQuicCongestionControlAlgorithm.Bbr).Validate()));
        Assert.Null(Record.Exception(() => Server(fixture, 4096, 4096, 4096, MsQuicCongestionControlAlgorithm.Cubic).Validate()));

        Assert.Throws<ArgumentOutOfRangeException>(() => Server(fixture, streamWindow: 0).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Server(fixture, streamWindow: 6000).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Server(fixture, streamWindow: 2048).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Server(fixture, streamWindow: 64 * 1024 * 1024 * 2).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Server(fixture, streamBuffer: 4095).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Server(fixture, streamBuffer: 16 * 1024 * 1024 + 1).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Server(fixture, connectionWindow: 0).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Server(fixture, connectionWindow: 6000).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Server(fixture, connectionWindow: 256 * 1024 * 1024 * 2).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Server(fixture, algorithm: (MsQuicCongestionControlAlgorithm)999).Validate());
    }

    [Fact]
    public async Task Client_bind_validates_receive_windows_and_congestion_control()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var node = MsQuicHostTestData.Node(MsQuicHostTestData.NodeA, new Uri("https://127.0.0.1:4433/"), "edge.invalid");
        ClientHostPlan plan = MsQuicHostTestData.Plan(node);
        using ClientHostSecrets secrets = await MsQuicHostTestData.ResolveSecretsAsync(plan, MsQuicHostTestData.SyntheticToken());

        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], StreamReceiveWindowBytes = 6000 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], StreamReceiveBufferBytes = 4095 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], ConnectionFlowControlWindowBytes = 6000 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], CongestionControlAlgorithm = (MsQuicCongestionControlAlgorithm)999 }));

        var valid = new MsQuicClientHostOptions
        {
            TrustRoots = [fixture.Root],
            StreamReceiveWindowBytes = 8 * 1024 * 1024,
            StreamReceiveBufferBytes = 64 * 1024,
            ConnectionFlowControlWindowBytes = 32 * 1024 * 1024,
            CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Bbr,
        };
        MsQuicNodeBinding binding = Assert.Single(MsQuicClientHostComposer.Bind(plan, secrets, valid));
        Assert.Equal(node.Id, binding.NodeId);
    }

    [Fact]
    public void Server_connection_options_map_windows_and_congestion_control()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();

        MsQuicServerConnectionOptions mapped = MsQuicSessionServer.CreateConnectionOptions(
            Server(fixture, 8 * 1024 * 1024, 64 * 1024, 32 * 1024 * 1024, MsQuicCongestionControlAlgorithm.Bbr));
        Assert.Equal(8 * 1024 * 1024, mapped.StreamReceiveWindowBytes);
        Assert.Equal(64 * 1024, mapped.StreamReceiveBufferBytes);
        Assert.Equal(32 * 1024 * 1024, mapped.ConnectionFlowControlWindowBytes);
        Assert.Equal(MsQuicCongestionControlAlgorithm.Bbr, mapped.CongestionControlAlgorithm);

        MsQuicServerConnectionOptions defaults = MsQuicSessionServer.CreateConnectionOptions(Server(fixture));
        Assert.Null(defaults.StreamReceiveWindowBytes);
        Assert.Null(defaults.StreamReceiveBufferBytes);
        Assert.Null(defaults.ConnectionFlowControlWindowBytes);
        Assert.Equal(MsQuicCongestionControlAlgorithm.Default, defaults.CongestionControlAlgorithm);
    }

    [Fact]
    public void Client_connection_options_map_windows_and_congestion_control()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var options = new MsQuicClientHostOptions
        {
            TrustRoots = [fixture.Root],
            StreamReceiveWindowBytes = 16 * 1024 * 1024,
            StreamReceiveBufferBytes = 1024 * 1024,
            ConnectionFlowControlWindowBytes = 64 * 1024 * 1024,
            CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic,
        };
        var validator = new MsQuicStrictCertificateValidator([fixture.Root], fixture.Hostname, TimeProvider.System);
        var remote = new IPEndPoint(IPAddress.Loopback, 4433);

        MsQuicClientConnectionOptions mapped = MsQuicCarrierFactory.CreateClientConnectionOptions(remote, fixture.Hostname, options, validator);
        Assert.Equal(remote, mapped.RemoteEndPoint);
        Assert.Equal(16 * 1024 * 1024, mapped.StreamReceiveWindowBytes);
        Assert.Equal(1024 * 1024, mapped.StreamReceiveBufferBytes);
        Assert.Equal(64 * 1024 * 1024, mapped.ConnectionFlowControlWindowBytes);
        Assert.Equal(MsQuicCongestionControlAlgorithm.Cubic, mapped.CongestionControlAlgorithm);
        Assert.Equal(fixture.Hostname, mapped.ClientAuthenticationOptions.TargetHost);

        MsQuicClientConnectionOptions defaults = MsQuicCarrierFactory.CreateClientConnectionOptions(remote, fixture.Hostname, new MsQuicClientHostOptions(), validator);
        Assert.Null(defaults.StreamReceiveWindowBytes);
        Assert.Null(defaults.StreamReceiveBufferBytes);
        Assert.Null(defaults.ConnectionFlowControlWindowBytes);
        Assert.Equal(MsQuicCongestionControlAlgorithm.Default, defaults.CongestionControlAlgorithm);
        Assert.False(defaults.EnableDatagrams);
    }

    [Fact]
    public void WithServerCertificate_preserves_tuning_options()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        MsQuicServerOptions options = Server(fixture, 8 * 1024 * 1024, 64 * 1024, 32 * 1024 * 1024, MsQuicCongestionControlAlgorithm.Bbr);
        SslStreamCertificateContext context = SslStreamCertificateContext.Create(fixture.Leaf, additionalCertificates: null);

        MsQuicServerOptions copy = options.WithServerCertificate(fixture.Leaf, context);

        Assert.Equal(options.StreamReceiveWindowBytes, copy.StreamReceiveWindowBytes);
        Assert.Equal(options.StreamReceiveBufferBytes, copy.StreamReceiveBufferBytes);
        Assert.Equal(options.ConnectionFlowControlWindowBytes, copy.ConnectionFlowControlWindowBytes);
        Assert.Equal(options.CongestionControlAlgorithm, copy.CongestionControlAlgorithm);
        Assert.Same(fixture.Leaf, copy.ServerCertificate);
        Assert.Same(context, copy.ServerCertificateContext);
    }
}
