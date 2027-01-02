using System.Text.Json.Nodes;
using Lingran.Config;

namespace Lingran.Config.Tests;

public sealed class CarrierConfigTests
{
    private const string TokenStore = "/var/lib/lingran/example-tokens";

    private static ServerQuicStreamConfig StreamCoreSection() => new()
    {
        Bind = "127.0.0.1",
        Port = 4433,
        TokenStoreDirectory = TokenStore,
        Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }],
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
    public void Baseline_configs_do_not_serialize_quic_stream()
    {
        Fixtures.AssertValid(Fixtures.Server());
        Fixtures.AssertValid(Fixtures.Client());
        Assert.DoesNotContain("quicStream", ConfigCodec.Serialize(Fixtures.Server()), StringComparison.Ordinal);
        Assert.DoesNotContain("quicStream", ConfigCodec.Serialize(Fixtures.Client()), StringComparison.Ordinal);
        Assert.Null(Fixtures.Server().QuicStream);
        Assert.Null(Fixtures.Client().QuicStream);
    }

    [Fact]
    public void Minimal_sections_default_to_streamcore_with_t1_fallback_enabled()
    {
        var server = Fixtures.Parse(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, MinimalServerSection)));
        Fixtures.AssertValid(server);
        ServerQuicStreamConfig quic = Assert.IsType<ServerQuicStreamConfig>(server.QuicStream);
        Assert.Equal(QuicStreamProfile.StreamCoreV1, quic.Profile);
        Assert.Null(quic.TcpFallback);
        Assert.True(quic.TcpFallbackEnabled);
        Assert.Equal(ConfigDefaults.TlsTcpFlowWindowBytes, quic.TlsTcpFlowWindowBytes);
        Assert.Equal(256L * 1024 * 1024, quic.ReceiveWindowBudgetBytes);
        Assert.Equal(4, quic.MaxConcurrentSessions);
        Assert.Equal(64, quic.MaxConcurrentFlowsPerConnection);
        Assert.Equal(64, quic.MaxConcurrentFlows);

        var client = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": {}")));
        Fixtures.AssertValid(client);
        ClientQuicStreamConfig clientQuic = Assert.IsType<ClientQuicStreamConfig>(client.QuicStream);
        Assert.Equal(QuicStreamProfile.StreamCoreV1, clientQuic.Profile);
        Assert.Null(clientQuic.TcpFallback);
        Assert.True(clientQuic.TcpFallbackEnabled);
        Assert.Equal(QuicStreamLookProfile.Default, clientQuic.LookProfile);
        Assert.Equal(ConfigDefaults.TlsTcpFlowWindowBytes, clientQuic.TlsTcpFlowWindowBytes);
        Assert.NotEqual(QuicStreamProfile.StreamCoreV1, default(QuicStreamProfile));
    }

    [Fact]
    public void Server_and_client_quic_stream_roundtrip_canonically()
    {
        var server = WithQuic(StreamCoreSection() with { TcpFallback = true, TlsTcpFlowWindowBytes = 32 * 1024, MaxConcurrentFlows = 128 });
        Fixtures.AssertValid(server);
        string json = ConfigCodec.Serialize(server);
        Assert.Contains("\"profile\": \"streamCoreV1\"", json, StringComparison.Ordinal);
        Assert.Contains("\"tcpFallback\": true", json, StringComparison.Ordinal);
        Assert.Contains("\"tlsTcpFlowWindowBytes\": 32768", json, StringComparison.Ordinal);
        Assert.DoesNotContain("fec", json, StringComparison.OrdinalIgnoreCase);
        var reparsed = Fixtures.Parse(ConfigCodec.ParseServer(json));
        Assert.Equal(server, reparsed);
        Assert.Equal(server.GetHashCode(), reparsed.GetHashCode());
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
        Assert.NotEqual(server, WithQuic(StreamCoreSection() with { TcpFallback = false, TlsTcpFlowWindowBytes = 32 * 1024, MaxConcurrentFlows = 128 }));

        var client = WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.TlsTcpV1, TlsTcpFlowWindowBytes = 32 * 1024 });
        Fixtures.AssertValid(client);
        string clientJson = ConfigCodec.Serialize(client);
        Assert.Contains("\"profile\": \"tlsTcpV1\"", clientJson, StringComparison.Ordinal);
        Assert.Equal(client, Fixtures.Parse(ConfigCodec.ParseClient(clientJson)));
        Assert.Equal(clientJson, ConfigCodec.Serialize(Fixtures.Parse(ConfigCodec.ParseClient(clientJson))));

        var http3 = WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit, LookProfile = QuicStreamLookProfile.U2Look });
        Fixtures.AssertValid(http3);
        string http3Json = ConfigCodec.Serialize(http3);
        Assert.Contains("\"profile\": \"http3Exit\"", http3Json, StringComparison.Ordinal);
        Assert.Contains("\"lookProfile\": \"u2Look\"", http3Json, StringComparison.Ordinal);
        Assert.Equal(http3, Fixtures.Parse(ConfigCodec.ParseClient(http3Json)));
    }

    [Fact]
    public void StreamCore_server_validates_limits_and_t1_budget()
    {
        Fixtures.AssertValid(WithQuic(StreamCoreSection()));
        Fixtures.AssertValid(WithQuic(StreamCoreSection() with { MaxConcurrentFlows = 1024, TcpFallback = false }));
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { MaxConcurrentFlows = 1025, TcpFallback = false }), ConfigErrorCodes.OutOfRange, "$.quicStream.maxConcurrentFlows");
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { Bind = "localhost" }), ConfigErrorCodes.InvalidIpAddress, "$.quicStream.bind");
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { Port = 0 }), ConfigErrorCodes.InvalidPort, "$.quicStream.port");
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { TlsTcpFlowWindowBytes = 4095 }), ConfigErrorCodes.OutOfRange, "$.quicStream.tlsTcpFlowWindowBytes");
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { TcpFallback = false, TlsTcpFlowWindowBytes = 32 * 1024 }), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tlsTcpFlowWindowBytes");
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { ReceiveWindowBudgetBytes = 64L * 1024 * 1024, TlsTcpFlowWindowBytes = ConfigDefaults.TlsTcpFlowWindowBytes }), ConfigErrorCodes.OutOfRange, "$.quicStream.receiveWindowBudgetBytes");
        Fixtures.AssertSingle(WithQuic(new ServerQuicStreamConfig { Profile = QuicStreamProfile.TlsTcpV1, Bind = "127.0.0.1", Port = 4433, TokenStoreDirectory = TokenStore, Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }], TcpFallback = true }), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tcpFallback");
        Fixtures.AssertSingle(WithQuic(new ServerQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit, Bind = "0.0.0.0", Port = 443, TokenStoreDirectory = TokenStore, Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }], TcpFallback = true }), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tcpFallback");
    }

    [Fact]
    public void StreamCore_client_validates_profile_and_fallback_controls()
    {
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig()));
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig { TcpFallback = false }));
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig { TcpFallback = true, TlsTcpFlowWindowBytes = 32 * 1024 }));
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1, LookProfile = QuicStreamLookProfile.U2Look }), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.lookProfile");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { TcpFallback = false, TlsTcpFlowWindowBytes = 32 * 1024 }), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tlsTcpFlowWindowBytes");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { TlsTcpFlowWindowBytes = 4095 }), ConfigErrorCodes.OutOfRange, "$.quicStream.tlsTcpFlowWindowBytes");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.TlsTcpV1, LookProfile = QuicStreamLookProfile.U2Look }), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.lookProfile");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit, TcpFallback = true }), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tcpFallback");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit, TlsTcpFlowWindowBytes = 32 * 1024 }), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tlsTcpFlowWindowBytes");
    }

    [Theory]
    [InlineData("legacyV0")]
    [InlineData("StreamCoreV1")]
    [InlineData("streamcorev1")]
    [InlineData("sc1")]
    [InlineData("")]
    public void Profile_tokens_are_case_sensitive_and_legacy_fails_closed(string profile)
    {
        string section = "\"quicStream\": { \"profile\": \"" + profile + "\", \"bind\": \"127.0.0.1\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{ \"cidr\": \"127.0.0.1/32\", \"ports\": [443] }] }";
        Assert.Contains(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, section)).Diagnostics, d => d.Code == ConfigErrorCodes.InvalidEnum && d.Path == "$.quicStream.profile");
        Assert.Contains(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": { \"profile\": \"" + profile + "\" }")).Diagnostics, d => d.Code == ConfigErrorCodes.InvalidEnum && d.Path == "$.quicStream.profile");
    }

    [Theory]
    [InlineData("fec", "{}")]
    [InlineData("udpFec", "{}")]
    [InlineData("udpExit", "{}")]
    [InlineData("enableDatagrams", "true")]
    [InlineData("streamReceiveWindowBytes", "1048576")]
    [InlineData("streamReceiveBufferBytes", "65536")]
    [InlineData("connectionFlowControlWindowBytes", "1048576")]
    [InlineData("congestionControl", "\"bbr\"")]
    [InlineData("bbrInflightGain", "1.5")]
    public void Removed_carrier_fields_are_unknown(string field, string value)
    {
        string serverSection = "\"quicStream\": { \"bind\": \"127.0.0.1\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{ \"cidr\": \"127.0.0.1/32\", \"ports\": [443] }], \"" + field + "\": " + value + " }";
        var server = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, serverSection));
        Assert.Contains(server.Diagnostics, d => d.Code == ConfigErrorCodes.UnknownField && d.Path == "$.quicStream." + field);
        string clientSection = "\"quicStream\": { \"" + field + "\": " + value + " }";
        var client = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, clientSection));
        Assert.Contains(client.Diagnostics, d => d.Code == ConfigErrorCodes.UnknownField && d.Path == "$.quicStream." + field);
    }

    [Fact]
    public void StreamCore_tlsBackend_defaults_to_auto_and_roundtrips_explicit_choices()
    {
        Assert.Equal(QuicStreamTlsBackend.Auto, StreamCoreSection().TlsBackend);
        Assert.Equal(QuicStreamTlsBackend.Auto, new ClientQuicStreamConfig().TlsBackend);
        string defaultServerJson = ConfigCodec.Serialize(WithQuic(StreamCoreSection()));
        Assert.DoesNotContain("tlsBackend", defaultServerJson, StringComparison.Ordinal);
        Assert.DoesNotContain("tlsBackend", ConfigCodec.Serialize(WithClientQuic(new ClientQuicStreamConfig())), StringComparison.Ordinal);

        foreach (QuicStreamTlsBackend backend in new[] { QuicStreamTlsBackend.Auto, QuicStreamTlsBackend.Platform, QuicStreamTlsBackend.Portable })
        {
            var server = WithQuic(StreamCoreSection() with { TlsBackend = backend });
            Fixtures.AssertValid(server);
            string serverJson = ConfigCodec.Serialize(server);
            if (backend == QuicStreamTlsBackend.Auto)
                Assert.DoesNotContain("tlsBackend", serverJson, StringComparison.Ordinal);
            else
                Assert.Contains("\"tlsBackend\": \"" + backend.ToString().ToLowerInvariant() + "\"", serverJson, StringComparison.Ordinal);
            var parsedServer = Fixtures.Parse(ConfigCodec.ParseServer(serverJson));
            Assert.Equal(server, parsedServer);
            Assert.Equal(serverJson, ConfigCodec.Serialize(parsedServer));

            var client = WithClientQuic(new ClientQuicStreamConfig { TlsBackend = backend });
            Fixtures.AssertValid(client);
            string clientJson = ConfigCodec.Serialize(client);
            if (backend == QuicStreamTlsBackend.Auto)
                Assert.DoesNotContain("tlsBackend", clientJson, StringComparison.Ordinal);
            else
                Assert.Contains("\"tlsBackend\": \"" + backend.ToString().ToLowerInvariant() + "\"", clientJson, StringComparison.Ordinal);
            var parsedClient = Fixtures.Parse(ConfigCodec.ParseClient(clientJson));
            Assert.Equal(client, parsedClient);
        }

        var auto = new ClientQuicStreamConfig();
        var portable = auto with { TlsBackend = QuicStreamTlsBackend.Portable };
        var platform = auto with { TlsBackend = QuicStreamTlsBackend.Platform };
        Assert.NotEqual(auto, portable);
        Assert.NotEqual(portable, platform);
        Assert.NotEqual(StreamCoreSection() with { TlsBackend = QuicStreamTlsBackend.Platform }, StreamCoreSection() with { TlsBackend = QuicStreamTlsBackend.Portable });
    }

    [Fact]
    public void StreamCore_json_validates_tlsBackend_names_types_and_profile_scope()
    {
        string baseSection = "\"quicStream\": { \"profile\": \"streamCoreV1\", \"bind\": \"127.0.0.1\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{ \"cidr\": \"127.0.0.1/32\", \"ports\": [443] }], \"tlsBackend\": \"VALUE\" }";
        var parsedBad = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, baseSection.Replace("VALUE", "PORTABLE", StringComparison.Ordinal)));
        Assert.Contains(parsedBad.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidEnum && d.Path == "$.quicStream.tlsBackend");
        var parsedType = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, baseSection.Replace("\"VALUE\"", "1", StringComparison.Ordinal)));
        Assert.Contains(parsedType.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidType && d.Path == "$.quicStream.tlsBackend");
        var parsedPortable = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, baseSection.Replace("VALUE", "portable", StringComparison.Ordinal)));
        Assert.DoesNotContain(parsedPortable.Diagnostics, d => d.Path == "$.quicStream.tlsBackend");
        Assert.Equal(QuicStreamTlsBackend.Portable, parsedPortable.Document!.QuicStream!.TlsBackend);

        var client = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": { \"tlsBackend\": \"portable\" }"));
        Assert.DoesNotContain(client.Diagnostics, d => d.Path == "$.quicStream.tlsBackend");
        Assert.Equal(QuicStreamTlsBackend.Portable, client.Document!.QuicStream!.TlsBackend);
        Assert.Contains(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": { \"tlsBackend\": \"schannel\" }")).Diagnostics,
            d => d.Code == ConfigErrorCodes.InvalidEnum && d.Path == "$.quicStream.tlsBackend");
        Assert.Contains(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": { \"tlsBackend\": false }")).Diagnostics,
            d => d.Code == ConfigErrorCodes.InvalidType && d.Path == "$.quicStream.tlsBackend");
    }

    [Fact]
    public void TlsBackend_is_validated_and_only_allowed_for_StreamCoreV1()
    {
        foreach (QuicStreamTlsBackend backend in new[] { QuicStreamTlsBackend.Platform, QuicStreamTlsBackend.Portable })
        {
            Fixtures.AssertValid(WithQuic(StreamCoreSection() with { TlsBackend = backend }));
            Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig { TlsBackend = backend }));
            Fixtures.AssertSingle(WithQuic(new ServerQuicStreamConfig
            {
                Profile = QuicStreamProfile.TlsTcpV1, Bind = "127.0.0.1", Port = 4433, TokenStoreDirectory = TokenStore,
                Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }], TlsBackend = backend,
            }), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tlsBackend");
            Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.TlsTcpV1, TlsBackend = backend }),
                ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tlsBackend");
            Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit, TlsBackend = backend }),
                ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tlsBackend");
        }

        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { TlsBackend = (QuicStreamTlsBackend)99 }), ConfigErrorCodes.InvalidEnum, "$.quicStream.tlsBackend");
        Fixtures.AssertSingle(WithClientQuic(new ClientQuicStreamConfig { TlsBackend = (QuicStreamTlsBackend)99 }), ConfigErrorCodes.InvalidEnum, "$.quicStream.tlsBackend");
        Fixtures.AssertValid(WithClientQuic(new ClientQuicStreamConfig { Profile = QuicStreamProfile.TlsTcpV1, TlsBackend = QuicStreamTlsBackend.Auto }));
        Assert.Throws<ConfigValidationException>(() => ConfigCodec.Serialize(WithQuic(StreamCoreSection() with { TlsBackend = (QuicStreamTlsBackend)99 })));
    }

    [Fact]
    public void Server_raw_fasttcp_is_enabled_by_default_and_serializes_only_explicit_fields()
    {
        var defaults = WithQuic(StreamCoreSection());
        Fixtures.AssertValid(defaults);
        Assert.True(defaults.QuicStream!.FastTcpRawEnabled);
        Assert.Null(defaults.QuicStream.FastTcpRaw);
        Assert.Equal(FastTcpRawProtocolProfile.LossyWan, defaults.QuicStream.EffectiveFastTcpRaw.ProtocolProfile);
        Assert.Equal(ConfigDefaults.FastTcpRawAdmissionKeyEnvironment, defaults.QuicStream.EffectiveFastTcpRaw.EffectiveAdmissionKeyEnv);
        Assert.DoesNotContain("fastTcpRaw", ConfigCodec.Serialize(defaults), StringComparison.Ordinal);

        var configured = WithQuic(StreamCoreSection() with { FastTcpRaw = new ServerFastTcpRawConfig { Port = 9443 } });
        Fixtures.AssertValid(configured);
        Assert.True(configured.QuicStream!.FastTcpRawEnabled);
        string json = ConfigCodec.Serialize(configured);
        Assert.Contains("\"fastTcpRaw\": {", json, StringComparison.Ordinal);
        Assert.Contains("\"port\": 9443", json, StringComparison.Ordinal);
        Assert.DoesNotContain("protocolProfile", json, StringComparison.Ordinal);
        Assert.DoesNotContain("admissionKeyEnv", json, StringComparison.Ordinal);
        var reparsed = Fixtures.Parse(ConfigCodec.ParseServer(json));
        Assert.Equal(configured, reparsed);
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));

        var disabled = WithQuic(StreamCoreSection() with { FastTcpRaw = new ServerFastTcpRawConfig { Enabled = false } });
        Fixtures.AssertValid(disabled);
        Assert.False(disabled.QuicStream!.FastTcpRawEnabled);
        Assert.Contains("\"enabled\": false", ConfigCodec.Serialize(disabled), StringComparison.Ordinal);

        var tuned = WithQuic(StreamCoreSection() with
        {
            FastTcpRaw = new ServerFastTcpRawConfig
            {
                Enabled = true,
                Port = 9443,
                ProtocolProfile = FastTcpRawProtocolProfile.Default,
                AdmissionKeyEnv = "EDGE_RAW_KEY",
                LinuxTunInterface = "lingran0",
                WinDivertDllPath = @"C:\Program Files\Lingran\WinDivert",
                WinDivertFilter = "tcp and tcp.DstPort == 9443",
                ValidateOfficialWinDivertSupply = false,
                MtuBytes = 1400,
                EnableTcpTimestamps = true,
            },
        });
        Fixtures.AssertValid(tuned);
        string tunedJson = ConfigCodec.Serialize(tuned);
        Assert.Contains("\"protocolProfile\": \"default\"", tunedJson, StringComparison.Ordinal);
        Assert.Contains("\"admissionKeyEnv\": \"EDGE_RAW_KEY\"", tunedJson, StringComparison.Ordinal);
        Assert.Contains("\"mtuBytes\": 1400", tunedJson, StringComparison.Ordinal);
        Assert.Contains("\"enableTcpTimestamps\": true", tunedJson, StringComparison.Ordinal);
        Assert.Contains("\"validateOfficialWinDivertSupply\": false", tunedJson, StringComparison.Ordinal);
        var tunedReparsed = Fixtures.Parse(ConfigCodec.ParseServer(tunedJson));
        Assert.Equal(tuned, tunedReparsed);
        Assert.Equal("EDGE_RAW_KEY", tunedReparsed.QuicStream!.EffectiveFastTcpRaw.EffectiveAdmissionKeyEnv);
    }

    [Fact]
    public void Server_raw_fasttcp_json_and_validator_reject_bad_values()
    {
        const string section = "\"quicStream\": { \"bind\": \"127.0.0.1\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/example-tokens\", \"allow\": [{ \"cidr\": \"127.0.0.1/32\", \"ports\": [443] }], \"fastTcpRaw\": { \"port\": 9443, \"protocolProfile\": \"lossyWan\" } }";
        var parsed = Fixtures.Parse(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, section)));
        Fixtures.AssertValid(parsed);
        Assert.Equal(9443, parsed.QuicStream!.FastTcpRaw!.Port);
        Assert.Equal(FastTcpRawProtocolProfile.LossyWan, parsed.QuicStream.FastTcpRaw.ProtocolProfile);

        Assert.Contains(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"lossyWan\"", "\"turbo\"", StringComparison.Ordinal))).Diagnostics,
            d => d.Code == ConfigErrorCodes.InvalidEnum && d.Path == "$.quicStream.fastTcpRaw.protocolProfile");
        Assert.Contains(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("9443", "\"x\"", StringComparison.Ordinal))).Diagnostics,
            d => d.Code == ConfigErrorCodes.InvalidType && d.Path == "$.quicStream.fastTcpRaw.port");
        Assert.Contains(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"lossyWan\"", "\"lossyWan\", \"unknown\": 1", StringComparison.Ordinal))).Diagnostics,
            d => d.Code == ConfigErrorCodes.UnknownField && d.Path == "$.quicStream.fastTcpRaw.unknown");

        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { FastTcpRaw = new ServerFastTcpRawConfig { Port = 4433 } }),
            ConfigErrorCodes.OptionNotAllowed, "$.quicStream.fastTcpRaw.port");
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { FastTcpRaw = new ServerFastTcpRawConfig { Port = 65536 } }),
            ConfigErrorCodes.InvalidPort, "$.quicStream.fastTcpRaw.port");
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { FastTcpRaw = new ServerFastTcpRawConfig { ProtocolProfile = (FastTcpRawProtocolProfile)99 } }),
            ConfigErrorCodes.InvalidEnum, "$.quicStream.fastTcpRaw.protocolProfile");
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { FastTcpRaw = new ServerFastTcpRawConfig { AdmissionKeyEnv = "bad name" } }),
            ConfigErrorCodes.InvalidIdentifier, "$.quicStream.fastTcpRaw.admissionKeyEnv");
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { FastTcpRaw = new ServerFastTcpRawConfig { LinuxTunInterface = "bad/name" } }),
            ConfigErrorCodes.InvalidIdentifier, "$.quicStream.fastTcpRaw.linuxTunInterface");
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { FastTcpRaw = new ServerFastTcpRawConfig { WinDivertDllPath = "" } }),
            ConfigErrorCodes.InvalidPath, "$.quicStream.fastTcpRaw.winDivertDllPath");
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { FastTcpRaw = new ServerFastTcpRawConfig { WinDivertFilter = "" } }),
            ConfigErrorCodes.InvalidText, "$.quicStream.fastTcpRaw.winDivertFilter");
        Fixtures.AssertSingle(WithQuic(StreamCoreSection() with { FastTcpRaw = new ServerFastTcpRawConfig { MtuBytes = 100 } }),
            ConfigErrorCodes.OutOfRange, "$.quicStream.fastTcpRaw.mtuBytes");
        Fixtures.AssertSingle(WithQuic(new ServerQuicStreamConfig
        {
            Profile = QuicStreamProfile.TlsTcpV1, Bind = "127.0.0.1", Port = 4433, TokenStoreDirectory = TokenStore,
            Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }], FastTcpRaw = new ServerFastTcpRawConfig(),
        }), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.fastTcpRaw");
    }
}
