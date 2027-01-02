// privacy-scan: allow-file secret.assignment reason="Strict config fixtures contain the tokenStoreDirectory schema key with synthetic directory paths; no credentials"
using System.Collections.Immutable;
using Lingran.Config;

namespace Lingran.Config.Tests;

public sealed class L3ConfigTests
{
    private const string ServerL3 = """
        "l3": {
          "bind": "0.0.0.0", "port": 4433,
          "tokenStoreDirectory": "/var/lib/lingran/tokens",
          "allow": [
            { "cidr": "0.0.0.0/0", "protocols": ["tcp"], "ports": [443] },
            { "cidr": "0.0.0.0/0", "protocols": ["udp"], "anyPorts": true },
            { "cidr": "::/0", "protocols": ["icmpv6"] }
          ],
          "egressInterface": "eth0", "stateDirectory": "/var/lib/lingran/l3",
          "includeIpv6": true, "ipv4Pool": "100.64.10.0/24", "ipv4Gateway": "100.64.10.1",
          "ipv6Pool": "fd00:10::/64", "ipv6Gateway": "fd00:10::1"
        }
        """;

    [Fact]
    public void Client_without_l3_stays_unchanged_and_roundtrips()
    {
        ClientConfig client = Fixtures.Client();
        Assert.Null(client.L3);
        Fixtures.AssertValid(client);
        ClientConfig roundTripped = Fixtures.Parse(ConfigCodec.ParseClient(ConfigCodec.Serialize(client)));
        Assert.Null(roundTripped.L3);
    }

    [Fact]
    public void Client_split_l3_parses_validates_and_roundtrips()
    {
        string json = Fixtures.WithClientField(Fixtures.ClientJson,
            "\"l3\": { \"nodeId\": \"edge-a\", \"port\": 4433, \"capture\": { \"mode\": \"split\", \"routes\": [\"10.0.0.0/8\", \"fd00::/8\"] }, \"interfaceName\": \"tsl3c0\", \"requestedMtu\": 1400, \"captureTable\": 51821, \"bypassRuleBasePriority\": 16500, \"dispatchRulePriority\": 17500 }");
        ClientConfig client = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Fixtures.AssertValid(client);
        ClientL3Config l3 = Assert.IsType<ClientL3Config>(client.L3);
        Assert.Equal("edge-a", l3.NodeId);
        Assert.Equal(4433, l3.Port);
        Assert.Equal(L3ClientCaptureMode.Split, l3.Capture.Mode);
        Assert.Equal(["10.0.0.0/8", "fd00::/8"], l3.Capture.Routes.ToArray());
        Assert.Equal(1400, l3.RequestedMtu);
        Assert.Equal("tsl3c0", l3.InterfaceName);
        ClientConfig roundTripped = Fixtures.Parse(ConfigCodec.ParseClient(ConfigCodec.Serialize(client)));
        Assert.Equal(l3, roundTripped.L3);
        Assert.Equal(l3.GetHashCode(), roundTripped.L3!.GetHashCode());
    }

    [Fact]
    public void Client_full_l3_defaults_are_strict_and_roundtrip()
    {
        string json = Fixtures.WithClientField(Fixtures.ClientJson,
            "\"l3\": { \"nodeId\": \"edge-a\", \"port\": 443, \"capture\": { \"mode\": \"full\" } }");
        ClientConfig client = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Fixtures.AssertValid(client);
        ClientL3Config l3 = client.L3!;
        Assert.Empty(l3.Capture.Routes);
        Assert.Equal(1500, l3.RequestedMtu);
        Assert.Equal(51820, l3.CaptureTable);
        Assert.Equal(16000, l3.BypassRuleBasePriority);
        Assert.Equal(17000, l3.DispatchRulePriority);
        Assert.Null(l3.InterfaceName);
        Assert.Equal(l3, Fixtures.Parse(ConfigCodec.ParseClient(ConfigCodec.Serialize(client))).L3);
    }

    [Fact]
    public void Invalid_client_l3_is_rejected_with_stable_code_and_path()
    {
        string field = "\"l3\": { \"nodeId\": \"edge-a\", \"port\": 443, \"capture\": { \"mode\": \"full\" } }";
        ClientConfig valid = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, field)));
        ClientL3Config l3 = valid.L3!;
        static void Check(ClientConfig config, string code, string path)
        {
            var diagnostics = ConfigValidator.Validate(config);
            Assert.True(diagnostics.Any(d => d.Code == code && d.Path == path), string.Join(" | ", diagnostics));
        }
        Check(valid with { L3 = l3 with { Capture = new L3ClientCaptureConfig { Mode = L3ClientCaptureMode.Split, Routes = [] } } }, ConfigErrorCodes.L3RoutesRequired, "$.l3.capture.routes");
        Check(valid with { L3 = l3 with { Capture = new L3ClientCaptureConfig { Mode = L3ClientCaptureMode.Full, Routes = ["10.0.0.0/8"] } } }, ConfigErrorCodes.L3RoutesNotAllowed, "$.l3.capture.routes");
        Check(valid with { L3 = l3 with { Capture = new L3ClientCaptureConfig { Mode = L3ClientCaptureMode.Split, Routes = ["10.1.2.3/8"] } } }, ConfigErrorCodes.InvalidCidr, "$.l3.capture.routes[0]");
        Check(valid with { L3 = l3 with { NodeId = "missing" } }, ConfigErrorCodes.ReferenceNotFound, "$.l3.nodeId");
        Check(valid with { L3 = l3 with { RequestedMtu = 1279 } }, ConfigErrorCodes.OutOfRange, "$.l3.requestedMtu");
        Check(valid with { L3 = l3 with { BypassRuleBasePriority = 17000, DispatchRulePriority = 17000 } }, ConfigErrorCodes.OutOfRange, "$.l3.dispatchRulePriority");
        Check(valid with { L3 = l3 with { InterfaceName = " bad|name" } }, ConfigErrorCodes.InvalidText, "$.l3.interfaceName");
    }

    [Fact]
    public void Client_l3_conflicts_with_legacy_tun_system_proxy_and_custom_dns()
    {
        string l3 = "\"l3\": { \"nodeId\": \"edge-a\", \"port\": 443, \"capture\": { \"mode\": \"full\" } }";
        ClientConfig server = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, l3)));
        var tun = ConfigValidator.Validate(server with { Tun = new TunConfig { Mode = TunMode.Split, Routes = ["10.0.0.0/8"] } });
        Assert.Contains(tun, d => d.Code == ConfigErrorCodes.L3Conflict && d.Path == "$.tun");
        var proxy = ConfigValidator.Validate(server with { SystemProxy = new SystemProxyConfig { Enabled = true } });
        Assert.Contains(proxy, d => d.Code == ConfigErrorCodes.L3Conflict && d.Path == "$.systemProxy");
        var dns = ConfigValidator.Validate(server with { Dns = Fixtures.FullClient().Dns });
        Assert.Contains(dns, d => d.Code == ConfigErrorCodes.L3Conflict && d.Path == "$.dns");
    }

    [Fact]
    public void Client_l3_unknown_field_is_rejected()
    {
        string field = "\"l3\": { \"nodeId\": \"edge-a\", \"port\": 443, \"capture\": { \"mode\": \"full\" }, \"fallback\": true }";
        Fixtures.AssertParseError(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, field)), ConfigErrorCodes.UnknownField, "$.l3.fallback");
    }

    [Fact]
    public void Server_without_l3_stays_unchanged_and_roundtrips()
    {
        ServerConfig server = Fixtures.Server();
        Assert.Null(server.L3);
        Fixtures.AssertValid(server);
        ServerConfig roundTripped = Fixtures.Parse(ConfigCodec.ParseServer(ConfigCodec.Serialize(server)));
        Assert.Null(roundTripped.L3);
    }

    [Fact]
    public void Server_l3_parses_validates_and_roundtrips()
    {
        ServerConfig server = Fixtures.Parse(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, ServerL3)));
        Fixtures.AssertValid(server);
        ServerL3Config l3 = server.L3!;
        Assert.Equal("0.0.0.0", l3.Bind);
        Assert.Equal(4433, l3.Port);
        Assert.Equal(3, l3.Allow.Length);
        Assert.Equal(["tcp"], l3.Allow[0].Protocols.ToArray());
        Assert.Equal([443], l3.Allow[0].Ports.ToArray());
        Assert.True(l3.Allow[1].AnyPorts);
        // Platform defaults are applied by the host (Linux: tsl3s0, macOS: auto); the schema stays platform-neutral.
        Assert.Null(l3.TunName);
        Assert.Null(l3.PfAnchorName);
        Assert.Equal(4242, l3.RouteTable);
        Assert.Equal(8, l3.MaxSessions);
        Assert.Equal(1500, l3.Mtu);
        Assert.Equal(60, l3.TtlSeconds);
        ServerConfig roundTripped = Fixtures.Parse(ConfigCodec.ParseServer(ConfigCodec.Serialize(server)));
        Assert.Equal(l3, roundTripped.L3);
        Assert.Equal(l3.GetHashCode(), roundTripped.L3!.GetHashCode());
    }

    [Fact]
    public void Server_l3_explicit_tun_and_pf_anchor_roundtrip()
    {
        // pfAnchorName selects the macOS gateway, which accepts both IPv4-only and dual-stack documents.
        string json = Fixtures.WithServerField(Fixtures.ServerJson,
            ServerL3.Replace("\"egressInterface\": \"eth0\",", "\"egressInterface\": \"utun7\", \"tunName\": \"utun7\", \"pfAnchorName\": \"tsl3_edge_1\",", StringComparison.Ordinal));
        ServerConfig server = Fixtures.Parse(ConfigCodec.ParseServer(json));
        Fixtures.AssertValid(server);
        Assert.Equal("utun7", server.L3!.TunName);
        Assert.Equal("tsl3_edge_1", server.L3!.PfAnchorName);
        Assert.True(server.L3!.IncludeIpv6);
        Assert.Equal("fd00:10::/64", server.L3!.Ipv6Pool);
        Assert.Equal("fd00:10::1", server.L3!.Ipv6Gateway);
        ServerConfig roundTripped = Fixtures.Parse(ConfigCodec.ParseServer(ConfigCodec.Serialize(server)));
        Assert.Equal(server.L3, roundTripped.L3);
    }

    [Fact]
    public void Invalid_server_l3_allow_rule_is_rejected()
    {
        ServerConfig valid = Fixtures.Parse(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, ServerL3)));
        ServerL3Config l3 = valid.L3!;
        L3AllowRuleConfig tcp = l3.Allow[0] with { Protocols = ["tcp"], Ports = [], AnyPorts = false };
        static void Check(ServerConfig config, string code, string path)
        {
            var diagnostics = ConfigValidator.Validate(config);
            Assert.True(diagnostics.Any(d => d.Code == code && d.Path == path), string.Join(" | ", diagnostics));
        }
        Check(valid with { L3 = l3 with { Allow = [tcp with { Protocols = [] }] } }, ConfigErrorCodes.L3ProtocolsRequired, "$.l3.allow[0].protocols");
        Check(valid with { L3 = l3 with { Allow = [tcp] } }, ConfigErrorCodes.L3PortsRequired, "$.l3.allow[0].ports");
        Check(valid with { L3 = l3 with { Allow = [tcp with { AnyPorts = true, Ports = [443] }] } }, ConfigErrorCodes.OptionNotAllowed, "$.l3.allow[0].ports");
        Check(valid with { L3 = l3 with { Allow = [l3.Allow[2] with { Ports = [1] }] } }, ConfigErrorCodes.OptionNotAllowed, "$.l3.allow[0].ports");
        Check(valid with { L3 = l3 with { Allow = [l3.Allow[2] with { AnyPorts = true }] } }, ConfigErrorCodes.OptionNotAllowed, "$.l3.allow[0].anyPorts");
        Check(valid with { L3 = l3 with { Allow = [l3.Allow[2] with { AnyPorts = true, Ports = [1] }] } }, ConfigErrorCodes.OptionNotAllowed, "$.l3.allow[0].ports");
        Check(valid with { L3 = l3 with { Allow = [tcp with { Protocols = ["bad"] }] } }, ConfigErrorCodes.InvalidEnum, "$.l3.allow[0].protocols[0]");
        Assert.Empty(ConfigValidator.Validate(valid with { L3 = l3 with { Allow = [tcp with { Protocols = ["tcp", "icmp"], AnyPorts = true }] } }));
    }

    [Fact]
    public void Server_l3_conflicts_with_quic_stream()
    {
        ServerConfig valid = Fixtures.Parse(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, ServerL3)));
        var quic = new ServerQuicStreamConfig
        {
            Bind = "127.0.0.1", Port = 4433, TokenStoreDirectory = "/var/lib/lingran/tokens",
            Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }],
        };
        var diagnostics = ConfigValidator.Validate(valid with { QuicStream = quic });
        Assert.Contains(diagnostics, d => d.Code == ConfigErrorCodes.L3Conflict && d.Path == "$.l3");
    }

    [Fact]
    public void Server_l3_windows_gateway_fields_roundtrip_and_adapter_aliases_are_valid()
    {
        string windowsFields = "\"egressInterface\": \"Ethernet 3\", \"winDivertDllDirectory\": \"/var/lib/lingran/windivert\", "
            + "\"winDivertExternalIpv4\": \"100.64.10.2\", \"winDivertExternalIpv6\": \"fd00:10::2\", "
            + "\"winDivertUdpIdleSeconds\": 45, \"winDivertTcpIdleSeconds\": 240, \"winDivertIcmpIdleSeconds\": 30, "
            + "\"winDivertPortRangeStart\": 40000, \"winDivertPortRangeEnd\": 45000, \"winDivertWfpSublayerWeight\": 30000,";
        string json = Fixtures.WithServerField(Fixtures.ServerJson,
            ServerL3.Replace("\"egressInterface\": \"eth0\",", windowsFields, StringComparison.Ordinal));
        ServerConfig server = Fixtures.Parse(ConfigCodec.ParseServer(json));
        Fixtures.AssertValid(server);
        ServerL3Config l3 = server.L3!;
        Assert.Equal("Ethernet 3", l3.EgressInterface);
        Assert.Equal("/var/lib/lingran/windivert", l3.WinDivertDllDirectory);
        Assert.Equal("100.64.10.2", l3.WinDivertExternalIpv4);
        Assert.Equal("fd00:10::2", l3.WinDivertExternalIpv6);
        Assert.Equal(45, l3.WinDivertUdpIdleSeconds);
        Assert.Equal(240, l3.WinDivertTcpIdleSeconds);
        Assert.Equal(30, l3.WinDivertIcmpIdleSeconds);
        Assert.Equal(40000, l3.WinDivertPortRangeStart);
        Assert.Equal(45000, l3.WinDivertPortRangeEnd);
        Assert.Equal(30000, l3.WinDivertWfpSublayerWeight);
        ServerConfig roundTripped = Fixtures.Parse(ConfigCodec.ParseServer(ConfigCodec.Serialize(server)));
        Assert.Equal(l3, roundTripped.L3);
        Assert.Equal(l3.GetHashCode(), roundTripped.L3!.GetHashCode());
    }

    [Fact]
    public void Invalid_server_l3_field_is_rejected()
    {
        ServerConfig valid = Fixtures.Parse(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, ServerL3)));
        ServerL3Config l3 = valid.L3! with { IncludeIpv6 = false, Ipv6Pool = null, Ipv6Gateway = null };
        static void Check(ServerConfig config, string code, string path)
        {
            var diagnostics = ConfigValidator.Validate(config);
            Assert.True(diagnostics.Any(d => d.Code == code && d.Path == path), string.Join(" | ", diagnostics));
        }
        Check(valid with { L3 = l3 with { IncludeIpv6 = true } }, ConfigErrorCodes.InvalidCidr, "$.l3.ipv6Pool");
        Check(valid with { L3 = l3 with { Ipv6Pool = "fd00::/64" } }, ConfigErrorCodes.OptionNotAllowed, "$.l3.ipv6Pool");
        Check(valid with { L3 = l3 with { MaxSessions = 33 } }, ConfigErrorCodes.OutOfRange, "$.l3.maxSessions");
        Check(valid with { L3 = l3 with { Mtu = 1600 } }, ConfigErrorCodes.OutOfRange, "$.l3.mtu");
        Check(valid with { L3 = l3 with { TtlSeconds = 0 } }, ConfigErrorCodes.OutOfRange, "$.l3.ttlSeconds");
        Check(valid with { L3 = l3 with { EgressInterface = "eth/0" } }, ConfigErrorCodes.InvalidText, "$.l3.egressInterface");
        Assert.Empty(ConfigValidator.Validate(valid with { L3 = l3 with { EgressInterface = "Ethernet 3" } }));
        Assert.Empty(ConfigValidator.Validate(valid with { L3 = l3 with { EgressInterface = "以太网 3" } }));
        Check(valid with { L3 = l3 with { EgressInterface = "eth0", WinDivertDllDirectory = "relative/windivert" } }, ConfigErrorCodes.PathNotAbsolute, "$.l3.winDivertDllDirectory");
        Check(valid with { L3 = l3 with { EgressInterface = "eth0", WinDivertDllDirectory = "/var/lib/lingran/windivert/", IncludeIpv6 = false, Ipv6Pool = null, Ipv6Gateway = null } }, ConfigErrorCodes.InvalidText, "$.l3.winDivertDllDirectory");
        Check(valid with { L3 = l3 with { EgressInterface = "eth0", WinDivertDllDirectory = "/var/lib/lingran/windivert", PfAnchorName = "tsl3gw", IncludeIpv6 = false, Ipv6Pool = null, Ipv6Gateway = null } }, ConfigErrorCodes.OptionNotAllowed, "$.l3.pfAnchorName");
        Check(valid with { L3 = l3 with { EgressInterface = "eth0", WinDivertExternalIpv4 = "fd00:10::2" } }, ConfigErrorCodes.InvalidIpAddress, "$.l3.winDivertExternalIpv4");
        Check(valid with { L3 = l3 with { EgressInterface = "eth0", WinDivertExternalIpv6 = "100.64.10.2", IncludeIpv6 = false, Ipv6Pool = null, Ipv6Gateway = null } }, ConfigErrorCodes.OptionNotAllowed, "$.l3.winDivertExternalIpv6");
        Check(valid with { L3 = l3 with { EgressInterface = "eth0", WinDivertUdpIdleSeconds = 0 } }, ConfigErrorCodes.OutOfRange, "$.l3.winDivertUdpIdleSeconds");
        Check(valid with { L3 = l3 with { EgressInterface = "eth0", WinDivertTcpIdleSeconds = 3601 } }, ConfigErrorCodes.OutOfRange, "$.l3.winDivertTcpIdleSeconds");
        Check(valid with { L3 = l3 with { EgressInterface = "eth0", WinDivertIcmpIdleSeconds = 0 } }, ConfigErrorCodes.OutOfRange, "$.l3.winDivertIcmpIdleSeconds");
        Check(valid with { L3 = l3 with { EgressInterface = "eth0", WinDivertPortRangeStart = 1023 } }, ConfigErrorCodes.OutOfRange, "$.l3.winDivertPortRangeStart");
        Check(valid with { L3 = l3 with { EgressInterface = "eth0", WinDivertPortRangeStart = 60000, WinDivertPortRangeEnd = 50000 } }, ConfigErrorCodes.OutOfRange, "$.l3.winDivertPortRangeStart");
        Check(valid with { L3 = l3 with { EgressInterface = "eth0", WinDivertWfpSublayerWeight = 65535 } }, ConfigErrorCodes.OutOfRange, "$.l3.winDivertWfpSublayerWeight");
        Check(valid with { L3 = l3 with { RouteTable = 255 } }, ConfigErrorCodes.OutOfRange, "$.l3.routeTable");
        Check(valid with { L3 = l3 with { NftTableName = "Bad-Name" } }, ConfigErrorCodes.InvalidText, "$.l3.nftTableName");
        Check(valid with { L3 = l3 with { TunName = "utun 1" } }, ConfigErrorCodes.InvalidText, "$.l3.tunName");
        Check(valid with { L3 = l3 with { PfAnchorName = "BadAnchor" } }, ConfigErrorCodes.InvalidText, "$.l3.pfAnchorName");
        Check(valid with { L3 = l3 with { PfAnchorName = new string('a', 20) } }, ConfigErrorCodes.InvalidText, "$.l3.pfAnchorName");
        // pfAnchorName together with includeIpv6 is valid for the dual-stack macOS gateway.
        var macDualStack = valid with { L3 = l3 with { IncludeIpv6 = true, PfAnchorName = "tsl3gw", Ipv6Pool = "fd00:10::/64", Ipv6Gateway = "fd00:10::1" } };
        Fixtures.AssertValid(macDualStack);
    }

    [Fact]
    public void Server_l3_unknown_field_is_rejected()
    {
        string json = Fixtures.WithServerField(Fixtures.ServerJson,
            "\"l3\": { \"bind\": \"127.0.0.1\", \"port\": 4433, \"tokenStoreDirectory\": \"/var/lib/lingran/tokens\", \"allow\": [ { \"cidr\": \"0.0.0.0/0\", \"protocols\": [\"icmp\"] } ], \"egressInterface\": \"eth0\", \"stateDirectory\": \"/var/lib/lingran/l3\", \"ipv4Pool\": \"100.64.10.0/24\", \"ipv4Gateway\": \"100.64.10.1\", \"includeIpv6\": false, \"defaultCapture\": true }");
        Fixtures.AssertParseError(ConfigCodec.ParseServer(json), ConfigErrorCodes.UnknownField, "$.l3.defaultCapture");
    }
}
