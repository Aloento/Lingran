using System.Text.Json.Nodes;
using Lingran.Config;

namespace Lingran.Config.Tests;

public sealed class StreamCoreConfigTests
{
    private const string TokenStore = "/var/lib/lingran/example-tokens";

    private static ServerQuicStreamConfig StreamCoreServerSection() => new()
    {
        Profile = QuicStreamProfile.StreamCoreV1,
        Bind = "127.0.0.1",
        Port = 4433,
        TokenStoreDirectory = TokenStore,
        Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }],
    };

    private static ServerConfig WithQuic(ServerQuicStreamConfig? quic) => Fixtures.Server() with { QuicStream = quic };

    private static ClientConfig WithClientQuic(ClientQuicStreamConfig? quic) => Fixtures.Client() with { QuicStream = quic };

    [Fact]
    public void StreamCore_profile_roundtrips_for_server_and_client_without_changing_defaults()
    {
        Fixtures.AssertValid(Fixtures.Server());
        Fixtures.AssertValid(Fixtures.Client());
        Assert.Null(Fixtures.Server().QuicStream);
        Assert.Null(Fixtures.Client().QuicStream);

        var server = WithQuic(StreamCoreServerSection() with { MaxConcurrentFlows = 128 });
        Fixtures.AssertValid(server);
        string serverJson = ConfigCodec.Serialize(server);
        Assert.Contains("\"profile\": \"streamCoreV1\"", serverJson, StringComparison.Ordinal);
        Assert.DoesNotContain("udpExit", serverJson, StringComparison.OrdinalIgnoreCase);
        var reparsedServer = Fixtures.Parse(ConfigCodec.ParseServer(serverJson));
        Assert.Equal(server, reparsedServer);
        Assert.Equal(QuicStreamProfile.StreamCoreV1, reparsedServer.QuicStream!.Profile);
        Assert.Equal(128, reparsedServer.QuicStream.MaxConcurrentFlows);
        Assert.Equal(serverJson, ConfigCodec.Serialize(reparsedServer));
        Assert.NotEqual(server, WithQuic(StreamCoreServerSection() with { MaxConcurrentFlows = 64 }));

        var client = WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1 });
        Fixtures.AssertValid(client);
        string clientJson = ConfigCodec.Serialize(client);
        Assert.Contains("\"profile\": \"streamCoreV1\"", clientJson, StringComparison.Ordinal);
        var reparsedClient = Fixtures.Parse(ConfigCodec.ParseClient(clientJson));
        Assert.Equal(client, reparsedClient);
        Assert.Equal(QuicStreamProfile.StreamCoreV1, reparsedClient.QuicStream!.Profile);
        Assert.Equal(16 * 1024 * 1024, reparsedClient.QuicStream.StreamReceiveWindowBytes);
        Assert.Equal(clientJson, ConfigCodec.Serialize(reparsedClient));
        Assert.NotEqual(client, WithClientQuic(new ClientQuicStreamConfig()));
        Assert.NotEqual(QuicStreamProfile.StreamCoreV1, default(QuicStreamProfile));
    }

    [Theory]
    [InlineData("StreamCoreV1")]
    [InlineData("streamcorev1")]
    [InlineData("streamcore")]
    [InlineData("sc1")]
    [InlineData("")]
    public void StreamCore_profile_token_is_case_sensitive_and_unknown_names_fail_closed(string profile)
    {
        string section = "\"quicStream\": { \"profile\": \"" + profile + "\", \"bind\": \"127.0.0.1\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{ \"cidr\": \"127.0.0.1/32\", \"ports\": [443] }] }";
        var parsedServer = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, section));
        Assert.Contains(parsedServer.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidEnum && d.Path == "$.quicStream.profile");
        var parsedClient = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": { \"profile\": \"" + profile + "\" }"));
        Assert.Contains(parsedClient.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidEnum && d.Path == "$.quicStream.profile");
    }

    [Fact]
    public void StreamCore_server_rejects_udp_exit_fec_and_excessive_flows()
    {
        var udpExit = new ServerQuicStreamUdpExitConfig
        {
            Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [53, 5353] }],
        };
        Fixtures.AssertSingle(
            WithQuic(StreamCoreServerSection() with { UdpExit = udpExit }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.udpExit");
        Fixtures.AssertSingle(
            WithQuic(StreamCoreServerSection() with { Fec = new QuicStreamFecConfig { Enabled = true } }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.fec");
        Fixtures.AssertSingle(
            WithQuic(StreamCoreServerSection() with { UdpFec = new QuicStreamUdpFecConfig { Enabled = true } }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.udpFec");
        Fixtures.AssertSingle(
            WithQuic(StreamCoreServerSection() with { MaxConcurrentFlows = 1025 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.maxConcurrentFlows");
        Fixtures.AssertSingle(
            WithQuic(StreamCoreServerSection() with { MaxConcurrentFlows = 0 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.maxConcurrentFlows");
        Fixtures.AssertValid(WithQuic(StreamCoreServerSection() with { MaxConcurrentFlows = 1024 }));
        Fixtures.AssertValid(WithQuic(StreamCoreServerSection() with { MaxConcurrentFlows = 1 }));

        // The default LegacyV0 profile keeps accepting the QUIC-only options it always accepted.
        Fixtures.AssertValid(WithQuic(new ServerQuicStreamConfig
        {
            Bind = "127.0.0.1",
            Port = 4433,
            TokenStoreDirectory = TokenStore,
            Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }],
            UdpExit = udpExit,
            Fec = new QuicStreamFecConfig { Enabled = true },
            MaxConcurrentFlows = 1024,
        }));
    }

    [Fact]
    public void StreamCore_server_keeps_listener_token_store_and_tuning_validation()
    {
        Fixtures.AssertValid(WithQuic(StreamCoreServerSection()));
        Fixtures.AssertSingle(
            WithQuic(StreamCoreServerSection() with { Bind = "localhost" }),
            ConfigErrorCodes.InvalidIpAddress, "$.quicStream.bind");
        Fixtures.AssertSingle(
            WithQuic(StreamCoreServerSection() with { Port = 0 }),
            ConfigErrorCodes.InvalidPort, "$.quicStream.port");
        string storeRelativePath = "tokens";
        Fixtures.AssertSingle(
            WithQuic(StreamCoreServerSection() with { TokenStoreDirectory = storeRelativePath }),
            ConfigErrorCodes.PathNotAbsolute, "$.quicStream.tokenStoreDirectory");
        Fixtures.AssertSingle(
            WithQuic(StreamCoreServerSection() with { Allow = [] }),
            ConfigErrorCodes.ListTooShort, "$.quicStream.allow");
        Fixtures.AssertSingle(
            WithQuic(StreamCoreServerSection() with { StreamReceiveBufferBytes = 4095 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.streamReceiveBufferBytes");
        // StreamCoreV1 does not require a cover listener at the same bind/port (unlike http3Exit);
        // the valid section above uses port 4433 while the fixture listeners are 443 and 8080.
        Assert.Equal(2, Fixtures.Server().Listeners.Length);
        Assert.Equal(4433, StreamCoreServerSection().Port);
    }

    [Fact]
    public void StreamCore_client_rejects_quic_only_options_and_keeps_tuning_bounds()
    {
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig
        {
            Profile = QuicStreamProfile.StreamCoreV1,
            StreamReceiveWindowBytes = 1024 * 1024,
            StreamReceiveBufferBytes = 131072,
            ConnectionFlowControlWindowBytes = 8 * 1024 * 1024,
            CongestionControl = QuicStreamCongestionControl.Bbr,
        }));
        Fixtures.AssertSingle(
            WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1, LookProfile = QuicStreamLookProfile.U2Look }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.lookProfile");
        Fixtures.AssertSingle(
            WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1, EnableDatagrams = true }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.enableDatagrams");
        Fixtures.AssertSingle(
            WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1, Fec = new QuicStreamFecConfig { Enabled = true } }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.fec");
        Fixtures.AssertSingle(
            WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1, UdpFec = new QuicStreamUdpFecConfig { Enabled = true } }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.udpFec");
        Fixtures.AssertSingle(
            WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1, StreamReceiveBufferBytes = 1 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.streamReceiveBufferBytes");
        Fixtures.AssertSingle(
            WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1, CongestionControl = (QuicStreamCongestionControl)99 }),
            ConfigErrorCodes.InvalidEnum, "$.quicStream.congestionControl");

        // The default LegacyV0 client keeps accepting QUIC DATAGRAM and FEC opt-ins.
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig { EnableDatagrams = true, Fec = new QuicStreamFecConfig { Enabled = true } }));
    }

    [Fact]
    public void StreamCore_json_rejects_udp_exit_and_non_default_fec_overrides()
    {
        string section = "\"quicStream\": { \"profile\": \"streamCoreV1\", \"bind\": \"127.0.0.1\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{ \"cidr\": \"127.0.0.1/32\", \"ports\": [443] }], \"fec\": { \"enabled\": true } }";
        var parsedServer = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, section));
        Assert.Contains(parsedServer.Diagnostics, d => d.Code == ConfigErrorCodes.OptionNotAllowed && d.Path == "$.quicStream.fec");
        string clientSection = "\"quicStream\": { \"profile\": \"streamCoreV1\", \"udpFec\": { \"enabled\": true } }";
        var parsedClient = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, clientSection));
        Assert.Contains(parsedClient.Diagnostics, d => d.Code == ConfigErrorCodes.OptionNotAllowed && d.Path == "$.quicStream.udpFec");
        Assert.Throws<ConfigValidationException>(() => ConfigCodec.Serialize(WithQuic(StreamCoreServerSection() with { MaxConcurrentFlows = 2048 })));
    }

    [Fact]
    public void StreamCore_tlsBackend_defaults_to_auto_and_roundtrips_explicit_choices()
    {
        Assert.Equal(QuicStreamTlsBackend.Auto, default(QuicStreamTlsBackend));
        Assert.Equal(QuicStreamTlsBackend.Auto, StreamCoreServerSection().TlsBackend);
        Assert.Equal(QuicStreamTlsBackend.Auto, new ClientQuicStreamConfig().TlsBackend);

        Fixtures.AssertValid(WithQuic(StreamCoreServerSection()));
        string defaultServerJson = ConfigCodec.Serialize(WithQuic(StreamCoreServerSection()));
        Assert.DoesNotContain("tlsBackend", defaultServerJson, StringComparison.Ordinal);
        var defaultClient = WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1 });
        Fixtures.AssertValid(defaultClient);
        Assert.DoesNotContain("tlsBackend", ConfigCodec.Serialize(defaultClient), StringComparison.Ordinal);

        foreach (QuicStreamTlsBackend backend in new[] { QuicStreamTlsBackend.Auto, QuicStreamTlsBackend.Platform, QuicStreamTlsBackend.Portable })
        {
            var server = WithQuic(StreamCoreServerSection() with { TlsBackend = backend });
            Fixtures.AssertValid(server);
            string serverJson = ConfigCodec.Serialize(server);
            if (backend == QuicStreamTlsBackend.Auto)
                Assert.DoesNotContain("tlsBackend", serverJson, StringComparison.Ordinal);
            else
                Assert.Contains("\"tlsBackend\": \"" + backend.ToString().ToLowerInvariant() + "\"", serverJson, StringComparison.Ordinal);
            var parsedServer = Fixtures.Parse(ConfigCodec.ParseServer(serverJson));
            Assert.Equal(server, parsedServer);
            Assert.Equal(serverJson, ConfigCodec.Serialize(parsedServer));

            var client = WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1, TlsBackend = backend });
            Fixtures.AssertValid(client);
            string clientJson = ConfigCodec.Serialize(client);
            if (backend == QuicStreamTlsBackend.Auto)
                Assert.DoesNotContain("tlsBackend", clientJson, StringComparison.Ordinal);
            else
                Assert.Contains("\"tlsBackend\": \"" + backend.ToString().ToLowerInvariant() + "\"", clientJson, StringComparison.Ordinal);
            var parsedClient = Fixtures.Parse(ConfigCodec.ParseClient(clientJson));
            Assert.Equal(client, parsedClient);
            Assert.Equal(clientJson, ConfigCodec.Serialize(parsedClient));
        }

        Assert.NotEqual(StreamCoreServerSection() with { TlsBackend = QuicStreamTlsBackend.Platform }, StreamCoreServerSection() with { TlsBackend = QuicStreamTlsBackend.Portable });
        Assert.NotEqual(StreamCoreServerSection().GetHashCode(), (StreamCoreServerSection() with { TlsBackend = QuicStreamTlsBackend.Portable }).GetHashCode());
        var autoClient = new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1 };
        var portableClient = autoClient with { TlsBackend = QuicStreamTlsBackend.Portable };
        var platformClient = autoClient with { TlsBackend = QuicStreamTlsBackend.Platform };
        Assert.NotEqual(autoClient, portableClient);
        Assert.NotEqual(portableClient, platformClient);
        Assert.NotEqual(portableClient.GetHashCode(), platformClient.GetHashCode());
    }

    [Fact]
    public void StreamCore_json_validates_tlsBackend_names_types_and_profile_scope()
    {
        string serverSection = "\"quicStream\": { \"profile\": \"streamCoreV1\", \"bind\": \"127.0.0.1\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{ \"cidr\": \"127.0.0.1/32\", \"ports\": [443] }], \"tlsBackend\": \"PORTABLE\" }";
        var parsedServer = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, serverSection));
        Assert.Contains(parsedServer.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidEnum && d.Path == "$.quicStream.tlsBackend");
        string serverTypeSection = serverSection.Replace("\"PORTABLE\"", "1", StringComparison.Ordinal);
        var parsedServerType = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, serverTypeSection));
        Assert.Contains(parsedServerType.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidType && d.Path == "$.quicStream.tlsBackend");

        var parsedPortable = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, serverSection.Replace("PORTABLE", "portable", StringComparison.Ordinal)));
        Assert.DoesNotContain(parsedPortable.Diagnostics, d => d.Path == "$.quicStream.tlsBackend");
        Assert.Equal(QuicStreamTlsBackend.Portable, parsedPortable.Document!.QuicStream!.TlsBackend);

        string clientSection = "\"quicStream\": { \"profile\": \"streamCoreV1\", \"tlsBackend\": \"portable\" }";
        var parsedClient = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, clientSection));
        Assert.DoesNotContain(parsedClient.Diagnostics, d => d.Path == "$.quicStream.tlsBackend");
        Assert.Equal(QuicStreamTlsBackend.Portable, parsedClient.Document!.QuicStream!.TlsBackend);
        var parsedBadClient = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": { \"profile\": \"streamCoreV1\", \"tlsBackend\": \"schannel\" }"));
        Assert.Contains(parsedBadClient.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidEnum && d.Path == "$.quicStream.tlsBackend");
        var parsedTypeClient = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": { \"profile\": \"streamCoreV1\", \"tlsBackend\": false }"));
        Assert.Contains(parsedTypeClient.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidType && d.Path == "$.quicStream.tlsBackend");
    }

    [Fact]
    public void TlsBackend_is_validated_and_only_allowed_for_StreamCoreV1()
    {
        foreach (QuicStreamTlsBackend backend in new[] { QuicStreamTlsBackend.Platform, QuicStreamTlsBackend.Portable })
        {
            Fixtures.AssertValid(WithQuic(StreamCoreServerSection() with { TlsBackend = backend }));
            Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1, TlsBackend = backend }));
            Fixtures.AssertSingle(
                WithQuic(new ServerQuicStreamConfig { Bind = "127.0.0.1", Port = 4433, TokenStoreDirectory = TokenStore, Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }], TlsBackend = backend }),
                ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tlsBackend");
            Fixtures.AssertSingle(
                WithClientQuic(new ClientQuicStreamConfig { TlsBackend = backend }),
                ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tlsBackend");
            Fixtures.AssertSingle(
                WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.TlsTcpV1, TlsBackend = backend }),
                ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tlsBackend");
        }

        Fixtures.AssertSingle(
            WithQuic(StreamCoreServerSection() with { TlsBackend = (QuicStreamTlsBackend)99 }),
            ConfigErrorCodes.InvalidEnum, "$.quicStream.tlsBackend");
        Fixtures.AssertSingle(
            WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1, TlsBackend = (QuicStreamTlsBackend)99 }),
            ConfigErrorCodes.InvalidEnum, "$.quicStream.tlsBackend");

        // Auto is the historical behavior and stays valid for every profile without serializing a new key.
        Fixtures.AssertValid(WithQuic(new ServerQuicStreamConfig { Bind = "127.0.0.1", Port = 4433, TokenStoreDirectory = TokenStore, Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }], TlsBackend = QuicStreamTlsBackend.Auto }));
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig { TlsBackend = QuicStreamTlsBackend.Auto }));
        Assert.Throws<ConfigValidationException>(() => ConfigCodec.Serialize(WithQuic(StreamCoreServerSection() with { TlsBackend = (QuicStreamTlsBackend)99 })));
    }
}
