using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
using Lingran.QuicStreams;

namespace Lingran.ServerHost.Tests;

public sealed class ServerHostCarrierConfigurationTests
{
    private static string Store(TestDirectory workspace)
    {
        string directory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(directory);
        return directory;
    }

    [Fact]
    public async Task Default_streamcore_configuration_enables_tls_tcp_fallback_and_maps_shared_settings()
    {
        using var workspace = new TestDirectory();
        string store = Store(workspace);
        JsonObject document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        ServerConfig config = HostConfigJson.Parse(document);
        Assert.Equal(QuicStreamProfile.StreamCore, config.QuicStream!.Profile);

        StreamCoreConfiguredSettings created = await StreamCoreServerConfiguration.CreateAsync(
            config, new ServerHostOptions(), CancellationToken.None);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        StreamCoreServerSettings settings = created.Settings!;
        Assert.True(settings.TlsTcpFallbackEnabled);
        Assert.Equal(ConfigDefaults.TlsTcpFlowWindowBytes, settings.TlsTcpFlowWindowBytes);
        Assert.Equal(4, settings.MaxConcurrentSessions);
        Assert.Equal(64, settings.MaxConcurrentFlowsPerConnection);
        Assert.Equal(64, settings.MaxConcurrentFlows);
        Assert.IsType<TcpExitAllowlistAuthorizer>(settings.Authorizer);
        Assert.IsType<SocketTcpExitConnector>(settings.Connector);

        StreamCoreConfiguredSettings disabled = await StreamCoreServerConfiguration.CreateAsync(
            config with { QuicStream = config.QuicStream! with { TcpFallback = false } },
            new ServerHostOptions(), CancellationToken.None);
        Assert.True(disabled.Succeeded, HostConfigJson.Describe(disabled.Diagnostics));
        Assert.False(disabled.Settings!.TlsTcpFallbackEnabled);
    }

    [Fact]
    public async Task Explicit_tcp_fallback_flag_and_window_map_to_streamcore_settings()
    {
        using var workspace = new TestDirectory();
        string store = Store(workspace);
        JsonObject document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        document["quicStream"]!["maxConcurrentSessions"] = 2;
        document["quicStream"]!["maxConcurrentFlowsPerConnection"] = 16;
        document["quicStream"]!["maxConcurrentFlows"] = 24;
        document["quicStream"]!["tlsTcpFlowWindowBytes"] = 32 * 1024;
        document["quicStream"]!["tcpFallback"] = true;
        ServerConfig config = HostConfigJson.Parse(document);
        StreamCoreConfiguredSettings created = await StreamCoreServerConfiguration.CreateAsync(
            config, new ServerHostOptions(), CancellationToken.None);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        StreamCoreServerSettings settings = created.Settings!;
        Assert.True(settings.TlsTcpFallbackEnabled);
        Assert.Equal(2, settings.MaxConcurrentSessions);
        Assert.Equal(16, settings.MaxConcurrentFlowsPerConnection);
        Assert.Equal(24, settings.MaxConcurrentFlows);
        Assert.Equal(32 * 1024, settings.TlsTcpFlowWindowBytes);
    }

    [Fact]
    public async Task TlsTcp_and_http3_profiles_are_explicit_and_map_only_to_their_own_host()
    {
        using var workspace = new TestDirectory();
        string store = Store(workspace);
        JsonObject document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        document["quicStream"]!["profile"] = "tlsTcp";
        ServerConfig tlsTcpConfig = HostConfigJson.Parse(document);
        TlsTcpConfiguredSettings tcp = await TlsTcpServerConfiguration.CreateAsync(
            tlsTcpConfig, new ServerHostOptions(), CancellationToken.None);
        Assert.True(tcp.Succeeded, HostConfigJson.Describe(tcp.Diagnostics));
        Assert.IsType<TcpExitAllowlistAuthorizer>(tcp.Settings!.Authorizer);
        StreamCoreConfiguredSettings wrongPrimary = await StreamCoreServerConfiguration.CreateAsync(
            tlsTcpConfig, new ServerHostOptions(), CancellationToken.None);
        Assert.False(wrongPrimary.Succeeded);
        QuicStreamConfiguredOptions wrongHttp3 = await QuicStreamServerConfiguration.CreateAsync(
            tlsTcpConfig, new ServerHostOptions(), CancellationToken.None);
        Assert.False(wrongHttp3.Succeeded);

        JsonObject http3Document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, port: 18443);
        http3Document["quicStream"]!["profile"] = "http3Exit";
        ServerConfig http3Config = HostConfigJson.Parse(http3Document);
        QuicStreamConfiguredOptions http3 = await QuicStreamServerConfiguration.CreateAsync(
            http3Config, new ServerHostOptions(), CancellationToken.None);
        Assert.True(http3.Succeeded, HostConfigJson.Describe(http3.Diagnostics));
        Assert.Equal(QuicStreamProfile.Http3Exit, http3.Options!.Profile);
        Assert.False((await StreamCoreServerConfiguration.CreateAsync(
            http3Config, new ServerHostOptions(), CancellationToken.None)).Succeeded);
    }
}
