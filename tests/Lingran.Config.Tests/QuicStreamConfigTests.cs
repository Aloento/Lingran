using System.Collections.Immutable;
using System.Text.Json.Nodes;
using Lingran.Config;

namespace Lingran.Config.Tests;

public sealed class QuicStreamConfigTests
{
    private const string TokenStore = "/var/lib/lingran/example-tokens";

    private static ServerQuicStreamConfig ServerSection() => new()
    {
        Bind = "0.0.0.0",
        Port = 4433,
        TokenStoreDirectory = TokenStore,
        Allow =
        [
            new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] },
            new ExitAllowRuleConfig { Cidr = "2001:db8:1::/48", Ports = [443, 8443] },
        ],
    };

    private static ServerConfig WithQuic(ServerQuicStreamConfig? quic) => Fixtures.Server() with { QuicStream = quic };

    private static ClientConfig WithClientQuic(ClientQuicStreamConfig? quic) => Fixtures.Client() with { QuicStream = quic };

    private const string MinimalServerSection = """
        "quicStream": {
          "bind": "0.0.0.0",
          "port": 4433,
          "tokenStoreDirectory": "/var/lib/lingran/example-tokens",
          "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }]
        }
        """;

    [Fact]
    public void Baseline_configs_stay_valid_and_do_not_serialize_quic_stream()
    {
        Fixtures.AssertValid(Fixtures.Server());
        Fixtures.AssertValid(Fixtures.Client());
        Assert.DoesNotContain("quicStream", ConfigCodec.Serialize(Fixtures.Server()), StringComparison.Ordinal);
        Assert.DoesNotContain("quicStream", ConfigCodec.Serialize(Fixtures.Client()), StringComparison.Ordinal);
        Assert.Null(Fixtures.Server().QuicStream);
        Assert.Null(Fixtures.Client().QuicStream);
    }

    [Fact]
    public void Minimal_server_quic_stream_uses_spec_defaults()
    {
        var parsed = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, MinimalServerSection));
        var server = Fixtures.Parse(parsed);
        Fixtures.AssertValid(server);
        var quic = Assert.IsType<ServerQuicStreamConfig>(server.QuicStream);
        Assert.Equal("0.0.0.0", quic.Bind);
        Assert.Equal(4433, quic.Port);
        Assert.Equal(TokenStore, quic.TokenStoreDirectory);
        var rule = Assert.Single(quic.Allow);
        Assert.Equal("127.0.0.1/32", rule.Cidr);
        Assert.Equal([443], rule.Ports.ToArray());
        Assert.Equal(16 * 1024 * 1024, quic.StreamReceiveWindowBytes);
        Assert.Equal(64 * 1024, quic.StreamReceiveBufferBytes);
        Assert.Equal(64 * 1024 * 1024, quic.ConnectionFlowControlWindowBytes);
        Assert.Equal(256L * 1024 * 1024, quic.ReceiveWindowBudgetBytes);
        Assert.Equal(QuicStreamCongestionControl.Bbr, quic.CongestionControl);
        Assert.Equal(QuicStreamProfile.LegacyV0, quic.Profile);
        Assert.Equal(4, quic.MaxConcurrentSessions);
        Assert.Equal(64, quic.MaxConcurrentFlowsPerConnection);
        Assert.Equal(64, quic.MaxConcurrentFlows);
    }

    [Fact]
    public void Server_quic_stream_roundtrips_canonically_and_preserves_equality()
    {
        var server = WithQuic(ServerSection());
        Fixtures.AssertValid(server);
        var json = ConfigCodec.Serialize(server);
        Assert.Contains("\"quicStream\"", json, StringComparison.Ordinal);
        Assert.Contains("\"congestionControl\": \"bbr\"", json, StringComparison.Ordinal);
        var reparsed = Fixtures.Parse(ConfigCodec.ParseServer(json));
        Assert.Equal(server, reparsed);
        Assert.Equal(server.GetHashCode(), reparsed.GetHashCode());
        Assert.Equal(server.QuicStream, reparsed.QuicStream);
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
        Assert.NotEqual(server, WithQuic(ServerSection() with { Port = 4434 }));
        Assert.NotEqual(server, WithQuic(null));

        var redacted = ConfigCodec.SerializeRedacted(server);
        Assert.Contains("\"quicStream\"", redacted, StringComparison.Ordinal);
        Assert.Contains("\"tokenStoreDirectory\"", redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void Server_quic_stream_allow_rules_use_value_equality()
    {
        var left = ServerSection() with
        {
            Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }],
        };
        var right = new ServerQuicStreamConfig
        {
            Bind = "0.0.0.0",
            Port = 4433,
            TokenStoreDirectory = TokenStore,
            Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }],
        };
        Assert.Equal(left, right);
        Assert.Equal(left.GetHashCode(), right.GetHashCode());
        Assert.NotEqual(left, right with { Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [8443] }] });
    }

    [Fact]
    public void Client_quic_stream_defaults_and_tuned_values_roundtrip()
    {
        var baseline = ConfigCodec.Serialize(Fixtures.Client());
        var minimalJson = Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": {}");
        var minimal = Fixtures.Parse(ConfigCodec.ParseClient(minimalJson));
        Fixtures.AssertValid(minimal);
        var defaults = Assert.IsType<ClientQuicStreamConfig>(minimal.QuicStream);
        Assert.Equal(16 * 1024 * 1024, defaults.StreamReceiveWindowBytes);
        Assert.Equal(64 * 1024, defaults.StreamReceiveBufferBytes);
        Assert.Equal(64 * 1024 * 1024, defaults.ConnectionFlowControlWindowBytes);
        Assert.Equal(QuicStreamCongestionControl.Bbr, defaults.CongestionControl);

        var tunedJson = Fixtures.WithClientField(Fixtures.ClientJson, """
          "quicStream": {
            "streamReceiveWindowBytes": 1048576,
            "streamReceiveBufferBytes": 131072,
            "connectionFlowControlWindowBytes": 8388608,
            "congestionControl": "bbr"
          }
          """);
        var tuned = Fixtures.Parse(ConfigCodec.ParseClient(tunedJson));
        Fixtures.AssertValid(tuned);
        var tunedQuic = Assert.IsType<ClientQuicStreamConfig>(tuned.QuicStream);
        Assert.Equal(1048576, tunedQuic.StreamReceiveWindowBytes);
        Assert.Equal(131072, tunedQuic.StreamReceiveBufferBytes);
        Assert.Equal(8388608, tunedQuic.ConnectionFlowControlWindowBytes);
        Assert.Equal(QuicStreamCongestionControl.Bbr, tunedQuic.CongestionControl);
        var serialized = ConfigCodec.Serialize(tuned);
        Assert.Contains("\"congestionControl\": \"bbr\"", serialized, StringComparison.Ordinal);
        Assert.Equal(tuned, Fixtures.Parse(ConfigCodec.ParseClient(serialized)));
        Assert.Equal(serialized, ConfigCodec.Serialize(Fixtures.Parse(ConfigCodec.ParseClient(serialized))));
        Assert.NotEqual(tuned, WithClientQuic(tunedQuic with { CongestionControl = QuicStreamCongestionControl.Cubic }));
        Assert.NotEqual(tuned, WithClientQuic(null));
        Assert.NotEqual(baseline, serialized);
    }

    [Fact]
    public void Unknown_and_missing_server_quic_stream_fields_are_rejected_in_strict_parse()
    {
        var unknownTop = Fixtures.WithServerField(Fixtures.ServerJson, "\"quicStreamExtra\": true");
        Assert.Contains(ConfigCodec.ParseServer(unknownTop).Diagnostics,
            d => d.Code == ConfigErrorCodes.UnknownField && d.Path == "$.quicStreamExtra");

        var unknownNested = Fixtures.WithServerField(Fixtures.ServerJson, """
          "quicStream": {
            "bind": "0.0.0.0",
            "port": 4433,
            "tokenStoreDirectory": "/var/lib/lingran/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
            "legacyFallback": true
          }
          """);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(unknownNested), ConfigErrorCodes.UnknownField, "$.quicStream.legacyFallback");

        var missing = Fixtures.WithServerField(Fixtures.ServerJson, "\"quicStream\": {}");
        var missingResult = ConfigCodec.ParseServer(missing);
        Fixtures.AssertParseError(missingResult, ConfigErrorCodes.MissingField, "$.quicStream.bind");
        Assert.Contains(missingResult.Diagnostics, d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.quicStream.port");
        Assert.Contains(missingResult.Diagnostics, d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.quicStream.tokenStoreDirectory");
        Assert.Contains(missingResult.Diagnostics, d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.quicStream.allow");
    }

    [Theory]
    [InlineData("\"bind\": 123, \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{\"cidr\": \"127.0.0.1/32\", \"ports\": [443]}]", "$.quicStream.bind", ConfigErrorCodes.InvalidType)]
    [InlineData("\"bind\": \"0.0.0.0\", \"port\": \"4433\", \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{\"cidr\": \"127.0.0.1/32\", \"ports\": [443]}]", "$.quicStream.port", ConfigErrorCodes.InvalidType)]
    [InlineData("\"bind\": \"0.0.0.0\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{\"cidr\": \"127.0.0.1/32\", \"ports\": [\"443\"]}]", "$.quicStream.allow[0].ports[0]", ConfigErrorCodes.InvalidType)]
    [InlineData("\"bind\": \"0.0.0.0\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{\"cidr\": \"127.0.0.1/32\", \"ports\": [443]}], \"congestionControl\": \"reno\"", "$.quicStream.congestionControl", ConfigErrorCodes.InvalidEnum)]
    [InlineData("\"bind\": \"0.0.0.0\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{\"cidr\": \"127.0.0.1/32\", \"ports\": [443]}], \"congestionControl\": \"CUBIC\"", "$.quicStream.congestionControl", ConfigErrorCodes.InvalidEnum)]
    [InlineData("\"bind\": \"0.0.0.0\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{\"cidr\": \"127.0.0.1/32\", \"ports\": [443]}], \"congestionControl\": 1", "$.quicStream.congestionControl", ConfigErrorCodes.InvalidType)]
    [InlineData("\"bind\": \"0.0.0.0\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{\"cidr\": \"127.0.0.1/32\", \"ports\": [443]}], \"streamReceiveWindowBytes\": \"16777216\"", "$.quicStream.streamReceiveWindowBytes", ConfigErrorCodes.InvalidType)]
    [InlineData("\"bind\": \"0.0.0.0\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{\"cidr\": \"127.0.0.1/32\", \"ports\": [443]}], \"receiveWindowBudgetBytes\": 1.5", "$.quicStream.receiveWindowBudgetBytes", ConfigErrorCodes.InvalidType)]
    public void Server_quic_stream_field_types_and_enums_are_strict(string sectionJson, string path, string code)
    {
        var section = "\"quicStream\": { " + sectionJson + " }";
        Fixtures.AssertParseError(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, section)), code, path);
    }

    [Fact]
    public void Unknown_and_malformed_client_quic_stream_fields_are_rejected()
    {
        var unknown = Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": { \"fallback\": true }");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(unknown), ConfigErrorCodes.UnknownField, "$.quicStream.fallback");

        var wrongType = Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": { \"streamReceiveWindowBytes\": \"16777216\" }");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(wrongType), ConfigErrorCodes.InvalidType, "$.quicStream.streamReceiveWindowBytes");

        var badEnum = Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": { \"congestionControl\": \"reno\" }");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(badEnum), ConfigErrorCodes.InvalidEnum, "$.quicStream.congestionControl");

        var notObject = Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": []");
        Assert.False(ConfigCodec.ParseClient(notObject).IsValid);
        Assert.Contains(ConfigCodec.ParseClient(notObject).Diagnostics, d => d.Path == "$.quicStream");

        var unknownTop = Fixtures.WithClientField(Fixtures.ClientJson, "\"carrier\": \"http2\"");
        Assert.Contains(ConfigCodec.ParseClient(unknownTop).Diagnostics,
            d => d.Code == ConfigErrorCodes.UnknownField && d.Path == "$.carrier");
    }

    [Theory]
    [InlineData("")]
    [InlineData("localhost")]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    public void Server_quic_stream_bind_must_be_an_ip_literal(string bind)
    {
        Fixtures.AssertSingle(WithQuic(ServerSection() with { Bind = bind }), ConfigErrorCodes.InvalidIpAddress, "$.quicStream.bind");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public void Server_quic_stream_port_must_be_in_range(int port)
    {
        Fixtures.AssertSingle(WithQuic(ServerSection() with { Port = port }), ConfigErrorCodes.InvalidPort, "$.quicStream.port");
    }

    [Theory]
    [InlineData("tokens", ConfigErrorCodes.PathNotAbsolute)]
    [InlineData("./tokens", ConfigErrorCodes.PathNotAbsolute)]
    [InlineData("", ConfigErrorCodes.InvalidPath)]
    public void Server_quic_stream_token_store_must_be_an_absolute_clean_path(string directory, string code)
    {
        Fixtures.AssertSingle(WithQuic(ServerSection() with { TokenStoreDirectory = directory }), code, "$.quicStream.tokenStoreDirectory");
    }

    [Fact]
    public void Server_quic_stream_allowlist_rules_are_validated_like_http_lane()
    {
        Fixtures.AssertSingle(WithQuic(ServerSection() with { Allow = [] }), ConfigErrorCodes.ListTooShort, "$.quicStream.allow");
        Fixtures.AssertSingle(
            WithQuic(ServerSection() with { Allow = [new ExitAllowRuleConfig { Cidr = "0.0.0.0/0", Ports = [443] }] }),
            ConfigErrorCodes.InvalidCidr, "$.quicStream.allow[0].cidr");
        Fixtures.AssertSingle(
            WithQuic(ServerSection() with { Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [0] }] }),
            ConfigErrorCodes.InvalidPort, "$.quicStream.allow[0].ports[0]");
        Fixtures.AssertSingle(
            WithQuic(ServerSection() with { Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [] }] }),
            ConfigErrorCodes.ListTooShort, "$.quicStream.allow[0].ports");
        Fixtures.AssertSingle(
            WithQuic(ServerSection() with
            {
                Allow =
                [
                    new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] },
                    new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [8443] },
                ],
            }),
            ConfigErrorCodes.DuplicateValue, "$.quicStream.allow[1].cidr");
    }

    [Theory]
    [InlineData(1_500_000)]
    [InlineData(524288)]
    [InlineData(1)]
    [InlineData(128 * 1024 * 1024)]
    public void Server_quic_stream_receive_window_must_be_bounded_power_of_two(int window)
    {
        Assert.Contains(ConfigValidator.Validate(WithQuic(ServerSection() with { StreamReceiveWindowBytes = window })),
            d => d.Code == ConfigErrorCodes.OutOfRange && d.Path == "$.quicStream.streamReceiveWindowBytes");
    }

    [Theory]
    [InlineData(4095)]
    [InlineData(0)]
    [InlineData(1024 * 1024 + 1)]
    public void Server_quic_stream_receive_buffer_must_be_bounded(int buffer)
    {
        Fixtures.AssertSingle(WithQuic(ServerSection() with { StreamReceiveBufferBytes = buffer }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.streamReceiveBufferBytes");
    }

    [Theory]
    [InlineData(48 * 1024 * 1024)]
    [InlineData(4096)]
    [InlineData(512 * 1024 * 1024)]
    [InlineData(8 * 1024 * 1024)]
    public void Server_quic_stream_connection_window_must_be_bounded_power_of_two_and_not_below_stream_window(int window)
    {
        Fixtures.AssertSingle(WithQuic(ServerSection() with { ConnectionFlowControlWindowBytes = window }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.connectionFlowControlWindowBytes");
    }

    [Fact]
    public void Server_quic_stream_budget_bounds_and_session_product_are_enforced()
    {
        Fixtures.AssertSingle(WithQuic(ServerSection() with { ReceiveWindowBudgetBytes = 32L * 1024 * 1024 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.receiveWindowBudgetBytes");
        Fixtures.AssertSingle(WithQuic(ServerSection() with { ReceiveWindowBudgetBytes = long.MaxValue }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.receiveWindowBudgetBytes");
        Fixtures.AssertSingle(WithQuic(ServerSection() with { ReceiveWindowBudgetBytes = 64L * 1024 * 1024 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.receiveWindowBudgetBytes");
        Fixtures.AssertSingle(WithQuic(ServerSection() with { MaxConcurrentSessions = 8, ReceiveWindowBudgetBytes = 256L * 1024 * 1024 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.receiveWindowBudgetBytes");

        Fixtures.AssertValid(WithQuic(ServerSection() with { ReceiveWindowBudgetBytes = 256L * 1024 * 1024 }));
        Fixtures.AssertValid(WithQuic(ServerSection() with
        {
            MaxConcurrentSessions = 32,
            ReceiveWindowBudgetBytes = 32L * 64 * 1024 * 1024,
        }));
        Fixtures.AssertValid(WithQuic(ServerSection() with
        {
            StreamReceiveWindowBytes = 1024 * 1024,
            StreamReceiveBufferBytes = 4096,
            ConnectionFlowControlWindowBytes = 1024 * 1024,
            ReceiveWindowBudgetBytes = long.MaxValue / 2,
            MaxConcurrentSessions = 1,
            MaxConcurrentFlowsPerConnection = 1,
            MaxConcurrentFlows = 1,
            CongestionControl = QuicStreamCongestionControl.Bbr,
        }));
        Fixtures.AssertValid(WithQuic(ServerSection() with
        {
            StreamReceiveWindowBytes = 64 * 1024 * 1024,
            StreamReceiveBufferBytes = 1024 * 1024,
            ConnectionFlowControlWindowBytes = 256 * 1024 * 1024,
            ReceiveWindowBudgetBytes = 1024L * 1024 * 1024,
            MaxConcurrentSessions = 4,
            MaxConcurrentFlowsPerConnection = 256,
            MaxConcurrentFlows = 4096,
        }));
    }

    [Theory]
    [InlineData(0, "$.quicStream.maxConcurrentSessions")]
    [InlineData(33, "$.quicStream.maxConcurrentSessions")]
    public void Server_quic_stream_session_count_must_be_bounded(int sessions, string path)
    {
        Fixtures.AssertSingle(WithQuic(ServerSection() with { MaxConcurrentSessions = sessions }), ConfigErrorCodes.OutOfRange, path);
    }

    [Theory]
    [InlineData(0, "$.quicStream.maxConcurrentFlowsPerConnection")]
    [InlineData(257, "$.quicStream.maxConcurrentFlowsPerConnection")]
    [InlineData(-1, "$.quicStream.maxConcurrentFlows")]
    [InlineData(4097, "$.quicStream.maxConcurrentFlows")]
    public void Server_quic_stream_flow_counts_must_be_bounded(int value, string path)
    {
        var quic = path.EndsWith("PerConnection", StringComparison.Ordinal)
            ? ServerSection() with { MaxConcurrentFlowsPerConnection = value }
            : ServerSection() with { MaxConcurrentFlows = value };
        Fixtures.AssertSingle(WithQuic(quic), ConfigErrorCodes.OutOfRange, path);
    }

    [Fact]
    public void Server_quic_stream_undefined_congestion_control_is_rejected()
    {
        Fixtures.AssertSingle(WithQuic(ServerSection() with { CongestionControl = (QuicStreamCongestionControl)99 }),
            ConfigErrorCodes.InvalidEnum, "$.quicStream.congestionControl");
    }

    [Fact]
    public void Invalid_quic_stream_models_cannot_be_serialized()
    {
        Assert.Throws<ConfigValidationException>(() => ConfigCodec.Serialize(WithQuic(ServerSection() with { Port = 0 })));
        Assert.Throws<ConfigValidationException>(() => ConfigCodec.Serialize(WithClientQuic(new ClientQuicStreamConfig { StreamReceiveBufferBytes = 1 })));
    }

    [Fact]
    public void Client_quic_stream_bounds_are_strict()
    {
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig()));
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig
        {
            StreamReceiveWindowBytes = 1024 * 1024,
            StreamReceiveBufferBytes = 4096,
            ConnectionFlowControlWindowBytes = 1024 * 1024,
            CongestionControl = QuicStreamCongestionControl.Bbr,
        }));
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig
        {
            StreamReceiveWindowBytes = 64 * 1024 * 1024,
            StreamReceiveBufferBytes = 1024 * 1024,
            ConnectionFlowControlWindowBytes = 256 * 1024 * 1024,
        }));

        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { StreamReceiveWindowBytes = 1_500_000 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.streamReceiveWindowBytes");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { StreamReceiveWindowBytes = 524288 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.streamReceiveWindowBytes");
        Assert.Contains(ConfigValidator.Validate(WithClientQuic(new ClientQuicStreamConfig { StreamReceiveWindowBytes = 128 * 1024 * 1024 })),
            d => d.Code == ConfigErrorCodes.OutOfRange && d.Path == "$.quicStream.streamReceiveWindowBytes");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { StreamReceiveBufferBytes = 4095 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.streamReceiveBufferBytes");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { StreamReceiveBufferBytes = 1024 * 1024 + 1 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.streamReceiveBufferBytes");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { ConnectionFlowControlWindowBytes = 48 * 1024 * 1024 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.connectionFlowControlWindowBytes");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { ConnectionFlowControlWindowBytes = 8 * 1024 * 1024 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.connectionFlowControlWindowBytes");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { ConnectionFlowControlWindowBytes = 512 * 1024 * 1024 }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.connectionFlowControlWindowBytes");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { CongestionControl = (QuicStreamCongestionControl)99 }),
            ConfigErrorCodes.InvalidEnum, "$.quicStream.congestionControl");
    }

    [Fact]
    public void Profile_is_omitted_as_legacy_v0_and_roundtrips_http3_exit_for_server_and_client()
    {
        Assert.Contains("\"profile\": \"legacyV0\"", ConfigCodec.Serialize(WithQuic(ServerSection())), StringComparison.Ordinal);
        var http3Server = WithQuic(ServerSection() with { Port = 443, Profile = QuicStreamProfile.Http3Exit });
        Fixtures.AssertValid(http3Server);
        string serverJson = ConfigCodec.Serialize(http3Server);
        Assert.Contains("\"profile\": \"http3Exit\"", serverJson, StringComparison.Ordinal);
        var reparsed = Fixtures.Parse(ConfigCodec.ParseServer(serverJson));
        Assert.Equal(http3Server, reparsed);
        Assert.Equal(QuicStreamProfile.Http3Exit, reparsed.QuicStream!.Profile);
        Assert.NotEqual(http3Server, WithQuic(ServerSection() with { Port = 443 }));

        Assert.Contains("\"profile\": \"legacyV0\"", ConfigCodec.Serialize(WithClientQuic(new ClientQuicStreamConfig())), StringComparison.Ordinal);
        var http3Client = WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit });
        Fixtures.AssertValid(http3Client);
        string clientJson = ConfigCodec.Serialize(http3Client);
        Assert.Contains("\"profile\": \"http3Exit\"", clientJson, StringComparison.Ordinal);
        var reparsedClient = Fixtures.Parse(ConfigCodec.ParseClient(clientJson));
        Assert.Equal(http3Client, reparsedClient);
        Assert.Equal(QuicStreamProfile.Http3Exit, reparsedClient.QuicStream!.Profile);
        Assert.NotEqual(http3Client, WithClientQuic(new ClientQuicStreamConfig()));
    }

    [Theory]
    [InlineData("http3")]
    [InlineData("http3exit")]
    [InlineData("LegacyV0")]
    [InlineData("")]
    public void Unknown_profile_names_fail_closed(string profile)
    {
        string section = """
            "quicStream": {
              "profile": "%PROFILE%",
              "bind": "0.0.0.0",
              "port": 4433,
              "tokenStoreDirectory": "/var/lib/lingran/example-tokens",
              "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }]
            }
            """.Replace("%PROFILE%", profile);
        var parsed = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, section));
        Assert.Contains(parsed.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidEnum && d.Path == "$.quicStream.profile");
        string client = "\"quicStream\": { \"profile\": \"" + profile + "\" }";
        var clientParsed = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, client));
        Assert.Contains(clientParsed.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidEnum && d.Path == "$.quicStream.profile");
    }

    [Fact]
    public void Http3_exit_server_profile_requires_bind_and_port_of_a_configured_listener()
    {
        var valid = WithQuic(ServerSection() with { Bind = "0.0.0.0", Port = 443, Profile = QuicStreamProfile.Http3Exit });
        Fixtures.AssertValid(valid);

        Fixtures.AssertSingle(
            WithQuic(ServerSection() with { Bind = "0.0.0.0", Port = 4433, Profile = QuicStreamProfile.Http3Exit }),
            ConfigErrorCodes.QuicStreamListenerMismatch, "$.quicStream");
        Fixtures.AssertSingle(
            WithQuic(ServerSection() with { Bind = "127.0.0.1", Port = 443, Profile = QuicStreamProfile.Http3Exit }),
            ConfigErrorCodes.QuicStreamListenerMismatch, "$.quicStream");
        Fixtures.AssertSingle(
            WithQuic(ServerSection() with { Bind = "0.0.0.0", Port = 443, Profile = (QuicStreamProfile)77 }),
            ConfigErrorCodes.InvalidEnum, "$.quicStream.profile");
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit }));
    }

    [Fact]
    public void Http3_exit_profile_rejects_udp_exit_and_client_datagrams_without_affecting_legacy_v0()
    {
        var udpExit = new ServerQuicStreamUdpExitConfig
        {
            Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [53, 5353] }],
        };
        Fixtures.AssertSingle(
            WithQuic(ServerSection() with { Port = 443, Profile = QuicStreamProfile.Http3Exit, UdpExit = udpExit }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.udpExit");
        Fixtures.AssertValid(WithQuic(ServerSection() with { UdpExit = udpExit }));

        Fixtures.AssertSingle(
            WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit, EnableDatagrams = true }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.enableDatagrams");
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit }));
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig { EnableDatagrams = true }));
    }

    [Fact]
    public void Client_u2look_profile_requires_http3_and_rejects_wire_tuning_and_bbr()
    {
        var u2 = new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit, LookProfile = QuicStreamLookProfile.U2Look };
        Fixtures.AssertValid(WithClientQuic(u2));
        string json = ConfigCodec.Serialize(WithClientQuic(u2));
        Assert.Contains("\"lookProfile\": \"u2Look\"", json, StringComparison.Ordinal);
        Assert.Equal(WithClientQuic(u2), Fixtures.Parse(ConfigCodec.ParseClient(json)));

        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { LookProfile = QuicStreamLookProfile.U2Look }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.lookProfile");
        Fixtures.AssertSingle(WithClientQuic(u2 with { StreamReceiveWindowBytes = 1024 * 1024 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.streamReceiveWindowBytes");
        Fixtures.AssertSingle(WithClientQuic(u2 with { StreamReceiveBufferBytes = 4096 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.streamReceiveBufferBytes");
        Fixtures.AssertSingle(WithClientQuic(u2 with { ConnectionFlowControlWindowBytes = 256 * 1024 * 1024 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.connectionFlowControlWindowBytes");
        Fixtures.AssertSingle(WithClientQuic(u2 with { CongestionControl = QuicStreamCongestionControl.Bbr }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.congestionControl");

        string explicitWindow = "\"quicStream\": { \"profile\": \"http3Exit\", \"lookProfile\": \"u2Look\", \"streamReceiveWindowBytes\": 16777216 }";
        var parsedWindow = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, explicitWindow));
        Assert.Contains(parsedWindow.Diagnostics, d => d.Code == ConfigErrorCodes.OptionNotAllowed && d.Path == "$.quicStream.streamReceiveWindowBytes");
        string explicitBuffer = "\"quicStream\": { \"profile\": \"http3Exit\", \"lookProfile\": \"u2Look\", \"streamReceiveBufferBytes\": 65536 }";
        var parsedBuffer = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, explicitBuffer));
        Assert.Contains(parsedBuffer.Diagnostics, d => d.Code == ConfigErrorCodes.OptionNotAllowed && d.Path == "$.quicStream.streamReceiveBufferBytes");

        string invalidLook = "\"quicStream\": { \"profile\": \"http3Exit\", \"lookProfile\": \"chrome\" }";
        var parsedInvalid = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, invalidLook));
        Assert.Contains(parsedInvalid.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidEnum && d.Path == "$.quicStream.lookProfile");
    }

    [Fact]
    public void Server_schema_does_not_accept_client_look_profile()
    {
        string section = "\"quicStream\": { \"profile\": \"http3Exit\", \"bind\": \"0.0.0.0\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{ \"cidr\": \"127.0.0.1/32\", \"ports\": [443] }], \"lookProfile\": \"u2Look\" }";
        var parsed = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, section));
        Assert.Contains(parsed.Diagnostics, d => d.Code == ConfigErrorCodes.UnknownField && d.Path == "$.quicStream.lookProfile");
    }

    [Fact]
    public void Legacy_v0_defaults_to_bbr_with_cubic_opt_out_and_other_profiles_keep_cubic_defaults()
    {
        var serverDefault = ServerSection();
        var clientDefault = new ClientQuicStreamConfig();
        Assert.Equal(QuicStreamCongestionControl.Bbr, serverDefault.CongestionControl);
        Assert.Equal(QuicStreamCongestionControl.Bbr, clientDefault.CongestionControl);
        Assert.Equal(serverDefault, ServerSection() with { CongestionControl = QuicStreamCongestionControl.Bbr });
        Assert.Equal(serverDefault.GetHashCode(), (ServerSection() with { CongestionControl = QuicStreamCongestionControl.Bbr }).GetHashCode());

        var cubicServer = ServerSection() with { CongestionControl = QuicStreamCongestionControl.Cubic };
        var cubicClient = new ClientQuicStreamConfig { CongestionControl = QuicStreamCongestionControl.Cubic };
        Fixtures.AssertValid(WithQuic(cubicServer));
        Fixtures.AssertValid(WithClientQuic(cubicClient));
        Assert.Equal(QuicStreamCongestionControl.Cubic, cubicServer.CongestionControl);
        Assert.Equal(QuicStreamCongestionControl.Cubic, cubicClient.CongestionControl);

        var explicitServerJson = Fixtures.WithServerField(Fixtures.ServerJson, """
            "quicStream": {
              "bind": "0.0.0.0",
              "port": 4433,
              "tokenStoreDirectory": "/var/lib/lingran/example-tokens",
              "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
              "congestionControl": "cubic"
            }
            """);
        var parsedCubicServer = Fixtures.Parse(ConfigCodec.ParseServer(explicitServerJson));
        Assert.Equal(QuicStreamCongestionControl.Cubic, parsedCubicServer.QuicStream!.CongestionControl);
        Assert.Contains("\"congestionControl\": \"cubic\"", ConfigCodec.Serialize(parsedCubicServer), StringComparison.Ordinal);
        string explicitClientCubic = "\"quicStream\": { \"congestionControl\": \"cubic\" }";
        var parsedCubicClient = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, explicitClientCubic)));
        Assert.Equal(QuicStreamCongestionControl.Cubic, parsedCubicClient.QuicStream!.CongestionControl);

        // Omission is profile-aware: platform HTTP/3 and StreamCoreV1 configurations keep Cubic.
        var http3Server = ServerSection() with { Port = 443, Profile = QuicStreamProfile.Http3Exit };
        var http3Client = new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit };
        Assert.Equal(QuicStreamCongestionControl.Cubic, http3Server.CongestionControl);
        Assert.Equal(QuicStreamCongestionControl.Cubic, http3Client.CongestionControl);
        Fixtures.AssertValid(WithQuic(http3Server));
        Fixtures.AssertValid(WithClientQuic(http3Client));
        string http3Json = "\"quicStream\": { \"profile\": \"http3Exit\" }";
        var parsedHttp3 = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, http3Json)));
        Fixtures.AssertValid(parsedHttp3);
        Assert.Equal(QuicStreamCongestionControl.Cubic, parsedHttp3.QuicStream!.CongestionControl);
        Assert.Contains("\"congestionControl\": \"cubic\"", ConfigCodec.Serialize(parsedHttp3), StringComparison.Ordinal);
        var streamCore = new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1 };
        Assert.Equal(QuicStreamCongestionControl.Cubic, streamCore.CongestionControl);
        Fixtures.AssertValid(WithClientQuic(streamCore));
    }

    [Fact]
    public void Http3_exit_rejects_thin_quic_transport_tuning_that_the_cover_stack_ignores()
    {
        var server = ServerSection() with { Port = 443, Profile = QuicStreamProfile.Http3Exit };
        Fixtures.AssertValid(WithQuic(server));
        Fixtures.AssertValid(WithQuic(server with { MaxConcurrentSessions = 8, ReceiveWindowBudgetBytes = 512L * 1024 * 1024 }));
        Fixtures.AssertSingle(WithQuic(server with { StreamReceiveWindowBytes = 8 * 1024 * 1024 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.streamReceiveWindowBytes");
        Fixtures.AssertSingle(WithQuic(server with { StreamReceiveBufferBytes = 128 * 1024 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.streamReceiveBufferBytes");
        Fixtures.AssertSingle(WithQuic(server with { ConnectionFlowControlWindowBytes = 32 * 1024 * 1024 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.connectionFlowControlWindowBytes");
        Fixtures.AssertSingle(WithQuic(server with { CongestionControl = QuicStreamCongestionControl.Bbr }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.congestionControl");

        var client = new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit };
        Fixtures.AssertValid(WithClientQuic(client));
        Fixtures.AssertSingle(WithClientQuic(client with { StreamReceiveWindowBytes = 8 * 1024 * 1024 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.streamReceiveWindowBytes");
        Fixtures.AssertSingle(WithClientQuic(client with { StreamReceiveBufferBytes = 128 * 1024 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.streamReceiveBufferBytes");
        Fixtures.AssertSingle(WithClientQuic(client with { ConnectionFlowControlWindowBytes = 32 * 1024 * 1024 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.connectionFlowControlWindowBytes");
        Fixtures.AssertSingle(WithClientQuic(client with { CongestionControl = QuicStreamCongestionControl.Bbr }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.congestionControl");

        string bbr = "\"quicStream\": { \"profile\": \"http3Exit\", \"congestionControl\": \"bbr\" }";
        var parsed = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, bbr));
        Assert.Contains(parsed.Diagnostics, d => d.Code == ConfigErrorCodes.OptionNotAllowed && d.Path == "$.quicStream.congestionControl");
        string explicitDefaults = "\"quicStream\": { \"profile\": \"http3Exit\", \"congestionControl\": \"cubic\", \"streamReceiveWindowBytes\": 16777216, \"streamReceiveBufferBytes\": 65536, \"connectionFlowControlWindowBytes\": 67108864 }";
        Fixtures.AssertValid(Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, explicitDefaults))));
    }

    [Fact]
    public void Bbr_inflight_gain_roundtrips_and_rejects_out_of_range_values()
    {
        var server = ServerSection();
        var client = new ClientQuicStreamConfig();
        Assert.Null(server.BbrInflightGain);
        Assert.Null(client.BbrInflightGain);
        string defaultServerJson = ConfigCodec.Serialize(WithQuic(server));
        string defaultClientJson = ConfigCodec.Serialize(WithClientQuic(client));
        Assert.DoesNotContain("bbrInflightGain", defaultServerJson, StringComparison.Ordinal);
        Assert.DoesNotContain("bbrInflightGain", defaultClientJson, StringComparison.Ordinal);

        foreach (double gain in new[] { 0.0, 1.0, 1.5, 2.0 })
        {
            var tunedServer = server with { BbrInflightGain = gain };
            var tunedClient = client with { BbrInflightGain = gain };
            Fixtures.AssertValid(WithQuic(tunedServer));
            Fixtures.AssertValid(WithClientQuic(tunedClient));
            string serverJson = ConfigCodec.Serialize(WithQuic(tunedServer));
            string clientJson = ConfigCodec.Serialize(WithClientQuic(tunedClient));
            Assert.Contains("\"bbrInflightGain\": " + gain.ToString(System.Globalization.CultureInfo.InvariantCulture), serverJson, StringComparison.Ordinal);
            Assert.Contains("\"bbrInflightGain\": " + gain.ToString(System.Globalization.CultureInfo.InvariantCulture), clientJson, StringComparison.Ordinal);
            var reparsedServer = Fixtures.Parse(ConfigCodec.ParseServer(serverJson));
            var reparsedClient = Fixtures.Parse(ConfigCodec.ParseClient(clientJson));
            Assert.Equal(tunedServer, reparsedServer.QuicStream);
            Assert.Equal(tunedServer.GetHashCode(), reparsedServer.QuicStream!.GetHashCode());
            Assert.Equal(tunedClient, reparsedClient.QuicStream);
            Assert.Equal(tunedClient.GetHashCode(), reparsedClient.QuicStream!.GetHashCode());
            Assert.Equal(serverJson, ConfigCodec.Serialize(reparsedServer));
            Assert.Equal(clientJson, ConfigCodec.Serialize(reparsedClient));
        }

        foreach (double gain in new[] { -1.0, 0.5, 0.999, 2.001, double.NaN, double.PositiveInfinity, double.NegativeInfinity })
        {
            Fixtures.AssertSingle(WithQuic(server with { BbrInflightGain = gain }),
                ConfigErrorCodes.OutOfRange, "$.quicStream.bbrInflightGain");
            Fixtures.AssertSingle(WithClientQuic(client with { BbrInflightGain = gain }),
                ConfigErrorCodes.OutOfRange, "$.quicStream.bbrInflightGain");
        }

        string explicitJson = Fixtures.WithServerField(Fixtures.ServerJson, """
            "quicStream": {
              "bind": "0.0.0.0",
              "port": 4433,
              "tokenStoreDirectory": "/var/lib/lingran/example-tokens",
              "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
              "bbrInflightGain": 1.25
            }
            """);
        var parsed = Fixtures.Parse(ConfigCodec.ParseServer(explicitJson));
        Assert.Equal(1.25, parsed.QuicStream!.BbrInflightGain);
        string clientExplicit = "\"quicStream\": { \"bbrInflightGain\": 0 }";
        var parsedClient = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, clientExplicit)));
        Assert.Equal(0.0, parsedClient.QuicStream!.BbrInflightGain);
        string wrongType = "\"quicStream\": { \"bbrInflightGain\": \"1.5\" }";
        Assert.Contains(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, wrongType)).Diagnostics,
            d => d.Code == ConfigErrorCodes.InvalidType && d.Path == "$.quicStream.bbrInflightGain");
    }

    [Fact]
    public void Bbr_inflight_gain_fails_closed_for_non_bbr_and_non_legacy_profiles()
    {
        var server = ServerSection();
        var client = new ClientQuicStreamConfig();
        Fixtures.AssertSingle(WithQuic(server with { CongestionControl = QuicStreamCongestionControl.Cubic, BbrInflightGain = 1.5 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.bbrInflightGain");
        Fixtures.AssertValid(WithQuic(server with { CongestionControl = QuicStreamCongestionControl.Cubic, BbrInflightGain = 0 }));
        Fixtures.AssertSingle(WithClientQuic(client with { CongestionControl = QuicStreamCongestionControl.Cubic, BbrInflightGain = 1.5 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.bbrInflightGain");
        Fixtures.AssertValid(WithClientQuic(client with { CongestionControl = QuicStreamCongestionControl.Cubic, BbrInflightGain = 0 }));

        var http3Server = ServerSection() with { Port = 443, Profile = QuicStreamProfile.Http3Exit };
        Fixtures.AssertSingle(WithQuic(http3Server with { BbrInflightGain = 1.5 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.bbrInflightGain");
        Fixtures.AssertValid(WithQuic(http3Server with { BbrInflightGain = 0 }));
        foreach (QuicStreamProfile profile in new[] { QuicStreamProfile.StreamCoreV1, QuicStreamProfile.TlsTcpV1 })
        {
            Fixtures.AssertSingle(WithQuic(server with { Profile = profile, BbrInflightGain = 1.5 }),
                ConfigErrorCodes.OptionNotAllowed, "$.quicStream.bbrInflightGain");
            Fixtures.AssertValid(WithQuic(server with { Profile = profile, BbrInflightGain = 0 }));
            Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { Profile = profile, BbrInflightGain = 1.5 }),
                ConfigErrorCodes.OptionNotAllowed, "$.quicStream.bbrInflightGain");
            Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig { Profile = profile, BbrInflightGain = 0 }));
        }

        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit, BbrInflightGain = 1.5 }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.bbrInflightGain");
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit, BbrInflightGain = 0 }));
        string json = "\"quicStream\": { \"profile\": \"http3Exit\", \"bbrInflightGain\": 1.5 }";
        Assert.Contains(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, json)).Diagnostics,
            d => d.Code == ConfigErrorCodes.OptionNotAllowed && d.Path == "$.quicStream.bbrInflightGain");
    }
}
