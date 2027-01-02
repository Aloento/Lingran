using System.Collections.Immutable;
using Lingran.Config;

namespace Lingran.Config.Tests;

public sealed class ClientConfigValidationTests
{
    private static void Contains(ClientConfig config, string code, string path)
    {
        var diagnostics = ConfigValidator.Validate(config);
        Assert.Contains(diagnostics, d => d.Code == code && d.Path == path);
    }

    private static ClientConfig WithDns(DnsConfig dns) => Fixtures.Client() with { Dns = dns };

    private static DnsConfig OneDoh()
    {
        return new DnsConfig
        {
            Mode = DnsMode.Custom,
            Pools =
            [
                new DnsPoolConfig
                {
                    Id = "secure",
                    Upstreams = [new DnsUpstreamConfig { Type = DnsUpstreamKind.Doh, Url = "https://dns.example.com/dns-query" }],
                },
            ],
            DefaultPool = "secure",
        };
    }

    private static DnsConfig OneUpstream(DnsUpstreamConfig upstream) =>
        new()
        {
            Mode = DnsMode.Custom,
            Pools = [new DnsPoolConfig { Id = "secure", Upstreams = [upstream] }],
            DefaultPool = "secure",
        };

    private static ClientConfig WithTun(TunConfig tun) => Fixtures.Client() with { Tun = tun };

    [Fact]
    public void Baseline_client_is_valid_and_uses_safe_defaults()
    {
        var client = Fixtures.Client();
        Fixtures.AssertValid(client);
        Assert.Equal(ConfigDefaults.LocalProxyBind, client.LocalProxy.Bind);
        Assert.Equal(ConfigDefaults.LocalProxyPort, client.LocalProxy.Port);
        Assert.Equal(ConfigDefaults.LanShareBind, client.LanShare.Bind);
        Assert.Equal(ConfigDefaults.LanSharePort, client.LanShare.Port);
        Assert.Equal(ConfigDefaults.LanShareMaxConnections, client.LanShare.MaxConnections);
        Assert.False(client.LanShare.Enabled);
        Assert.Equal(LanShareAuthentication.Required, client.LanShare.Authentication);
        Assert.Equal(DnsMode.System, client.Dns.Mode);
        Assert.Equal(TunMode.Disabled, client.Tun.Mode);
        Assert.False(client.SystemProxy.Enabled);
        Assert.Empty(client.LanShare.AllowedSources);
        Assert.False(client.Dns.FakeIp.Enabled);
        Assert.Empty(client.Dns.FakeIp.Prefixes);
    }

    [Fact]
    public void Full_client_is_valid_and_covers_all_high_level_feature_groups()
    {
        var client = Fixtures.FullClient();
        Fixtures.AssertValid(client);
        Assert.Equal(18080, client.LocalProxy.Port);
        Assert.Equal(3, client.Nodes.Length);
        Assert.Equal(4, client.Pools.Length);
        Assert.Equal(ExitSelectorKind.Manual, client.Pools[1].Selector);
        Assert.Equal("edge-c", client.Pools[1].ManualNodeId);
        Assert.Equal(DnsMode.Custom, client.Dns.Mode);
        Assert.Equal(4, client.Dns.Pools[0].Upstreams.Length);
        Assert.True(client.Dns.FakeIp.Enabled);
        Assert.Equal(2, client.Dns.FakeIp.Prefixes.Length);
        Assert.Equal(TunMode.Split, client.Tun.Mode);
        Assert.True(client.Tun.IncludeIpv6);
        Assert.True(client.SystemProxy.Enabled);
        Assert.True(client.LanShare.Enabled);
        Assert.Equal(128, client.LanShare.MaxConnections);
        Assert.Equal(5000000, client.LanShare.MaxBytesPerSecond);
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("192.0.2.10")]
    [InlineData("::")]
    public void Local_proxy_bind_must_be_loopback(string bind)
    {
        var client = Fixtures.Client() with { LocalProxy = new LocalProxyConfig { Bind = bind } };
        Fixtures.AssertSingle(client, ConfigErrorCodes.LocalProxyBindNotLoopback, "$.localProxy.bind");
    }

    [Fact]
    public void Local_proxy_bind_must_be_an_ip_literal()
    {
        var client = Fixtures.Client() with { LocalProxy = new LocalProxyConfig { Bind = "localhost" } };
        Fixtures.AssertSingle(client, ConfigErrorCodes.InvalidIpAddress, "$.localProxy.bind");
    }

    [Fact]
    public void Ipv6_loopback_is_an_allowed_local_proxy_bind()
    {
        var client = Fixtures.Client() with { LocalProxy = new LocalProxyConfig { Bind = "::1", Port = 1080 } };
        Fixtures.AssertValid(client);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(65536)]
    [InlineData(-1)]
    public void Local_proxy_port_must_be_a_valid_tcp_port(int port)
    {
        var client = Fixtures.Client() with { LocalProxy = new LocalProxyConfig { Port = port } };
        Fixtures.AssertSingle(client, ConfigErrorCodes.InvalidPort, "$.localProxy.port");
    }

    [Fact]
    public void Local_proxy_is_required_as_a_model()
    {
        Fixtures.AssertSingle(Fixtures.Client() with { LocalProxy = null! }, ConfigErrorCodes.RequiredField, "$.localProxy");
    }

    [Fact]
    public void Nodes_are_required_and_bounded()
    {
        Contains(Fixtures.Client() with { Nodes = [] }, ConfigErrorCodes.ListTooShort, "$.nodes");
        var nodes = Enumerable.Range(0, ConfigLimits.MaxNodes + 1)
            .Select(i => new NodeConfig { Id = $"n{i}", Endpoint = "https://node.example.com/lingran" })
            .ToImmutableArray();
        var client = Fixtures.Client() with
        {
            Nodes = nodes,
            Pools = [new ExitPoolConfig { Id = "primary", Members = ["n0"] }],
            Policy = new ClientPolicyConfig { DefaultPool = "primary" },
        };
        Contains(client, ConfigErrorCodes.ListTooLong, "$.nodes");
    }

    [Theory]
    [InlineData("bad id")]
    [InlineData("-node")]
    [InlineData("")]
    public void Node_ids_must_be_identifiers(string id)
    {
        var node = new NodeConfig { Id = id, Endpoint = "https://node.example.com/lingran" };
        var client = Fixtures.Client() with
        {
            Nodes = [node],
            Pools = [new ExitPoolConfig { Id = "primary", Members = [id] }],
            Policy = new ClientPolicyConfig { DefaultPool = "primary" },
        };
        Contains(client, ConfigErrorCodes.InvalidIdentifier, "$.nodes[0].id");
    }

    [Fact]
    public void Node_ids_are_unique()
    {
        var node = new NodeConfig { Id = "edge-a", Endpoint = "https://node.example.com/lingran" };
        var client = Fixtures.Client() with
        {
            Nodes = [Fixtures.Client().Nodes[0], node],
            Pools = [new ExitPoolConfig { Id = "primary", Members = ["edge-a"] }],
            Policy = new ClientPolicyConfig { DefaultPool = "primary" },
        };
        Fixtures.AssertSingle(client, ConfigErrorCodes.DuplicateId, "$.nodes[1].id");
    }

    [Theory]
    [InlineData("http://node.example.com/lingran", ConfigErrorCodes.InsecureUrl)]
    [InlineData("https://user:pass@node.example.com/lingran", ConfigErrorCodes.UrlUserInfoForbidden)]
    [InlineData("https://node.example.com/lingran?x=1", ConfigErrorCodes.UrlComponentNotAllowed)]
    [InlineData("not a url", ConfigErrorCodes.InvalidUrl)]
    public void Node_endpoint_must_be_a_safe_https_url(string endpoint, string code)
    {
        var node = new NodeConfig { Id = "edge-a", Endpoint = endpoint };
        var client = Fixtures.Client() with { Nodes = [node, Fixtures.Client().Nodes[1]] };
        Fixtures.AssertSingle(client, code, "$.nodes[0].endpoint");
    }

    [Fact]
    public void Node_endpoint_is_required()
    {
        var node = new NodeConfig { Id = "edge-a", Endpoint = "" };
        var client = Fixtures.Client() with { Nodes = [node, Fixtures.Client().Nodes[1]] };
        Fixtures.AssertSingle(client, ConfigErrorCodes.RequiredField, "$.nodes[0].endpoint");
    }

    [Fact]
    public void Node_server_name_name_and_credential_handle_are_checked()
    {
        var node = Fixtures.Client().Nodes[0];
        Fixtures.AssertSingle(
            Fixtures.Client() with { Nodes = [node with { ServerName = "bad host" }, Fixtures.Client().Nodes[1]] },
            ConfigErrorCodes.InvalidHostname,
            "$.nodes[0].serverName");
        Fixtures.AssertSingle(
            Fixtures.Client() with { Nodes = [node with { Name = " " }, Fixtures.Client().Nodes[1]] },
            ConfigErrorCodes.EmptyString,
            "$.nodes[0].name");
        Fixtures.AssertSingle(
            Fixtures.Client() with { Nodes = [node with { Credential = new SecretReference(SecretReferenceKind.Store, new SecretValue(" ")) }, Fixtures.Client().Nodes[1]] },
            ConfigErrorCodes.InvalidSecretName,
            "$.nodes[0].credential.name");
    }

    [Fact]
    public void Pools_are_required()
    {
        Contains(Fixtures.Client() with { Pools = [] }, ConfigErrorCodes.ListTooShort, "$.pools");
    }

    [Fact]
    public void Pool_ids_are_unique()
    {
        var client = Fixtures.FullClient();
        var pools = client.Pools.SetItem(1, client.Pools[1] with { Id = client.Pools[0].Id });
        Fixtures.AssertSingle(client with { Pools = pools }, ConfigErrorCodes.DuplicateId, "$.pools[1].id");
    }

    [Fact]
    public void Pool_members_are_required_known_and_unique()
    {
        var pool = Fixtures.Client().Pools[0];
        Fixtures.AssertSingle(
            Fixtures.Client() with { Pools = [pool with { Members = [] }] },
            ConfigErrorCodes.ListTooShort,
            "$.pools[0].members");
        Fixtures.AssertSingle(
            Fixtures.Client() with { Pools = [pool with { Members = ["edge-a", "edge-a"] }] },
            ConfigErrorCodes.DuplicateValue,
            "$.pools[0].members[1]");
        Fixtures.AssertSingle(
            Fixtures.Client() with { Pools = [pool with { Members = ["ghost"] }] },
            ConfigErrorCodes.ReferenceNotFound,
            "$.pools[0].members[0]");
    }

    [Fact]
    public void Manual_selector_requires_an_existing_member()
    {
        var pool = Fixtures.Client().Pools[0];
        Fixtures.AssertSingle(
            Fixtures.Client() with { Pools = [pool with { Selector = ExitSelectorKind.Manual }] },
            ConfigErrorCodes.ManualSelectorRequired,
            "$.pools[0].manualNodeId");
        Fixtures.AssertSingle(
            Fixtures.Client() with { Pools = [pool with { Selector = ExitSelectorKind.Manual, ManualNodeId = "ghost" }] },
            ConfigErrorCodes.ReferenceNotFound,
            "$.pools[0].manualNodeId");
        Fixtures.AssertSingle(
            Fixtures.Client() with { Pools = [pool with { ManualNodeId = "edge-a" }] },
            ConfigErrorCodes.ManualSelectorNotAllowed,
            "$.pools[0].manualNodeId");
    }

    [Fact]
    public void Undefined_selector_is_rejected()
    {
        var pool = Fixtures.Client().Pools[0] with { Selector = (ExitSelectorKind)42 };
        Fixtures.AssertSingle(Fixtures.Client() with { Pools = [pool] }, ConfigErrorCodes.InvalidEnum, "$.pools[0].selector");
    }

    [Fact]
    public void Policy_is_required_and_references_a_known_pool()
    {
        Fixtures.AssertSingle(Fixtures.Client() with { Policy = null! }, ConfigErrorCodes.RequiredField, "$.policy");
        Fixtures.AssertSingle(
            Fixtures.Client() with { Policy = new ClientPolicyConfig { DefaultPool = "" } },
            ConfigErrorCodes.RequiredField,
            "$.policy.defaultPool");
        Fixtures.AssertSingle(
            Fixtures.Client() with { Policy = new ClientPolicyConfig { DefaultPool = "ghost" } },
            ConfigErrorCodes.ReferenceNotFound,
            "$.policy.defaultPool");
    }

    [Fact]
    public void Rule_set_references_are_identifiers_and_unique()
    {
        var policy = new ClientPolicyConfig { DefaultPool = "primary", RuleSetIds = ["baseline", "baseline"] };
        Fixtures.AssertSingle(Fixtures.Client() with { Policy = policy }, ConfigErrorCodes.DuplicateValue, "$.policy.ruleSetIds[1]");
        policy = new ClientPolicyConfig { DefaultPool = "primary", RuleSetIds = ["bad id"] };
        Fixtures.AssertSingle(Fixtures.Client() with { Policy = policy }, ConfigErrorCodes.InvalidIdentifier, "$.policy.ruleSetIds[0]");
    }

    [Fact]
    public void Rule_set_references_have_an_upper_bound()
    {
        var ids = Enumerable.Range(0, ConfigLimits.MaxRuleSetReferences + 1).Select(i => $"rules{i}").ToImmutableArray();
        var policy = new ClientPolicyConfig { DefaultPool = "primary", RuleSetIds = ids };
        Fixtures.AssertSingle(Fixtures.Client() with { Policy = policy }, ConfigErrorCodes.ListTooLong, "$.policy.ruleSetIds");
    }

    [Fact]
    public void System_dns_rejects_custom_settings()
    {
        var dns = new DnsConfig { Mode = DnsMode.System, Pools = OneDoh().Pools };
        Fixtures.AssertSingle(WithDns(dns), ConfigErrorCodes.DnsCustomSettingsNotAllowed, "$.dns.pools");
        Fixtures.AssertSingle(WithDns(new DnsConfig { Mode = DnsMode.System, DefaultPool = "secure" }), ConfigErrorCodes.DnsCustomSettingsNotAllowed, "$.dns.defaultPool");
        Fixtures.AssertSingle(
            WithDns(new DnsConfig { Mode = DnsMode.System, FakeIp = new FakeIpConfig { Enabled = true, Prefixes = ["198.18.0.0/15"] } }),
            ConfigErrorCodes.DnsCustomSettingsNotAllowed,
            "$.dns.fakeIp");
    }

    [Fact]
    public void Custom_dns_has_default_system_free_config()
    {
        Fixtures.AssertValid(WithDns(OneDoh()));
    }

    [Fact]
    public void Custom_dns_requires_pools_and_a_default_pool()
    {
        Contains(WithDns(new DnsConfig { Mode = DnsMode.Custom }), ConfigErrorCodes.ListTooShort, "$.dns.pools");
        Fixtures.AssertSingle(WithDns(OneDoh() with { DefaultPool = null }), ConfigErrorCodes.RequiredField, "$.dns.defaultPool");
        Fixtures.AssertSingle(WithDns(OneDoh() with { DefaultPool = "ghost" }), ConfigErrorCodes.ReferenceNotFound, "$.dns.defaultPool");
    }

    [Fact]
    public void Dns_pools_are_unique_and_upstreams_are_required()
    {
        var dns = OneDoh();
        var duplicate = dns with { Pools = [dns.Pools[0], dns.Pools[0]] };
        Fixtures.AssertSingle(WithDns(duplicate), ConfigErrorCodes.DuplicateId, "$.dns.pools[1].id");
        var empty = dns with { Pools = [dns.Pools[0] with { Upstreams = [] }] };
        Fixtures.AssertSingle(WithDns(empty), ConfigErrorCodes.ListTooShort, "$.dns.pools[0].upstreams");
    }

    [Fact]
    public void Dns_pools_and_upstreams_have_upper_bounds()
    {
        var pools = Enumerable.Range(0, ConfigLimits.MaxDnsPools + 1)
            .Select(i => new DnsPoolConfig
            {
                Id = $"pool{i}",
                Upstreams = [new DnsUpstreamConfig { Type = DnsUpstreamKind.Doh, Url = "https://dns.example.com/dns-query" }],
            })
            .ToImmutableArray();
        Contains(WithDns(new DnsConfig { Mode = DnsMode.Custom, Pools = pools, DefaultPool = "pool0" }), ConfigErrorCodes.ListTooLong, "$.dns.pools");

        var upstreams = Enumerable.Range(0, ConfigLimits.MaxDnsUpstreams + 1)
            .Select(_ => new DnsUpstreamConfig { Type = DnsUpstreamKind.Doh, Url = "https://dns.example.com/dns-query" })
            .ToImmutableArray();
        var tooMany = OneDoh() with { Pools = [new DnsPoolConfig { Id = "secure", Upstreams = upstreams }] };
        Fixtures.AssertSingle(WithDns(tooMany), ConfigErrorCodes.ListTooLong, "$.dns.pools[0].upstreams");
    }

    [Theory]
    [InlineData(DnsUpstreamKind.Doh, null, null, null, ConfigErrorCodes.RequiredField, ".url")]
    [InlineData(DnsUpstreamKind.Doh, "http://dns.example.com/dns-query", null, null, ConfigErrorCodes.InsecureUrl, ".url")]
    [InlineData(DnsUpstreamKind.Doh, "https://dns.example.com/dns-query", "dns.example.com", null, ConfigErrorCodes.OptionNotAllowed, ".host")]
    [InlineData(DnsUpstreamKind.Dot, null, null, null, ConfigErrorCodes.RequiredField, ".host")]
    [InlineData(DnsUpstreamKind.Dot, "https://dns.example.com/", "dns.example.com", null, ConfigErrorCodes.OptionNotAllowed, ".url")]
    [InlineData(DnsUpstreamKind.Udp, null, null, null, ConfigErrorCodes.RequiredField, ".address")]
    [InlineData(DnsUpstreamKind.Udp, null, null, "dns.example.com", ConfigErrorCodes.InvalidIpAddress, ".address")]
    [InlineData(DnsUpstreamKind.Tcp, null, "dns.example.com", "192.0.2.54", ConfigErrorCodes.OptionNotAllowed, ".host")]
    public void Dns_upstream_fields_depend_on_the_transport_kind(
        DnsUpstreamKind type,
        string? url,
        string? host,
        string? address,
        string expectedCode,
        string pathSuffix)
    {
        var upstream = new DnsUpstreamConfig { Type = type, Url = url, Host = host, Address = address };
        Fixtures.AssertSingle(WithDns(OneUpstream(upstream)), expectedCode, "$.dns.pools[0].upstreams[0]" + pathSuffix);
    }

    [Fact]
    public void Dns_upstream_ports_are_optional_and_range_checked()
    {
        var udp = new DnsUpstreamConfig { Type = DnsUpstreamKind.Udp, Address = "192.0.2.53", Port = 0 };
        Fixtures.AssertSingle(WithDns(OneUpstream(udp)), ConfigErrorCodes.InvalidPort, "$.dns.pools[0].upstreams[0].port");
        var dot = new DnsUpstreamConfig { Type = DnsUpstreamKind.Dot, Host = "dns.example.net", Port = 8853 };
        Fixtures.AssertValid(WithDns(OneUpstream(dot)));
        var tcp = new DnsUpstreamConfig { Type = DnsUpstreamKind.Tcp, Address = "192.0.2.54", Port = 5353 };
        Fixtures.AssertValid(WithDns(OneUpstream(tcp)));
    }

    [Fact]
    public void Undefined_dns_upstream_kind_is_rejected()
    {
        Fixtures.AssertSingle(
            WithDns(OneUpstream(new DnsUpstreamConfig { Type = (DnsUpstreamKind)42 })),
            ConfigErrorCodes.InvalidEnum,
            "$.dns.pools[0].upstreams[0].type");
    }

    [Theory]
    [InlineData("198.18.0.0/15")]
    [InlineData("fd00:198:18::/48")]
    public void Fake_ip_requires_prefixes_when_enabled_and_forbids_them_when_disabled(string prefix)
    {
        var dns = OneDoh() with { FakeIp = new FakeIpConfig { Enabled = true } };
        Fixtures.AssertSingle(WithDns(dns), ConfigErrorCodes.FakeIpPrefixesRequired, "$.dns.fakeIp.prefixes");
        Fixtures.AssertValid(WithDns(dns with { FakeIp = new FakeIpConfig { Enabled = true, Prefixes = [prefix] } }));
        Fixtures.AssertSingle(
            WithDns(OneDoh() with { FakeIp = new FakeIpConfig { Enabled = false, Prefixes = [prefix] } }),
            ConfigErrorCodes.FakeIpPrefixesNotAllowed,
            "$.dns.fakeIp.prefixes");
    }

    [Fact]
    public void Fake_ip_prefixes_must_be_valid_and_non_overlapping()
    {
        Fixtures.AssertSingle(
            WithDns(OneDoh() with { FakeIp = new FakeIpConfig { Enabled = true, Prefixes = ["not-a-cidr"] } }),
            ConfigErrorCodes.InvalidCidr,
            "$.dns.fakeIp.prefixes[0]");
        Fixtures.AssertSingle(
            WithDns(OneDoh() with { FakeIp = new FakeIpConfig { Enabled = true, Prefixes = ["198.18.0.0/15", "198.18.1.0/24"] } }),
            ConfigErrorCodes.DuplicateValue,
            "$.dns.fakeIp.prefixes[1]");
    }

    [Fact]
    public void Fake_ip_prefix_count_is_bounded()
    {
        var prefixes = Enumerable.Range(0, ConfigLimits.MaxFakeIpPrefixes + 1).Select(i => $"10.{i}.0.0/16").ToImmutableArray();
        var dns = OneDoh() with { FakeIp = new FakeIpConfig { Enabled = true, Prefixes = prefixes } };
        Fixtures.AssertSingle(WithDns(dns), ConfigErrorCodes.ListTooLong, "$.dns.fakeIp.prefixes");
    }

    [Fact]
    public void Disabled_tun_rejects_capture_settings()
    {
        Fixtures.AssertSingle(WithTun(new TunConfig { Mode = TunMode.Disabled, IncludeIpv6 = true }), ConfigErrorCodes.OptionNotAllowed, "$.tun.includeIpv6");
        Fixtures.AssertSingle(WithTun(new TunConfig { Mode = TunMode.Disabled, Routes = ["10.0.0.0/8"] }), ConfigErrorCodes.TunRoutesNotAllowed, "$.tun.routes");
        Fixtures.AssertValid(WithTun(new TunConfig()));
    }

    [Fact]
    public void Split_tun_requires_routes_and_valid_cidrs()
    {
        Fixtures.AssertSingle(WithTun(new TunConfig { Mode = TunMode.Split }), ConfigErrorCodes.TunRoutesRequired, "$.tun.routes");
        Fixtures.AssertSingle(WithTun(new TunConfig { Mode = TunMode.Split, Routes = ["bad"] }), ConfigErrorCodes.InvalidCidr, "$.tun.routes[0]");
        Fixtures.AssertValid(WithTun(new TunConfig { Mode = TunMode.Split, Routes = ["10.0.0.0/8"] }));
    }

    [Fact]
    public void Split_tun_ipv6_requires_the_ipv6_switch()
    {
        var tun = new TunConfig { Mode = TunMode.Split, Routes = ["fd00::/8"] };
        Fixtures.AssertSingle(WithTun(tun), ConfigErrorCodes.TunIpv6RouteRequiresIpv6, "$.tun.routes[0]");
        Fixtures.AssertValid(WithTun(tun with { IncludeIpv6 = true }));
    }

    [Fact]
    public void Split_tun_rejects_duplicate_routes()
    {
        var tun = new TunConfig { Mode = TunMode.Split, Routes = ["10.0.0.0/8", "10.0.0.0/8"] };
        Fixtures.AssertSingle(WithTun(tun), ConfigErrorCodes.DuplicateValue, "$.tun.routes[1]");
    }

    [Fact]
    public void Full_tun_forbids_custom_routes_and_accepts_ipv6_switch()
    {
        Fixtures.AssertSingle(
            WithTun(new TunConfig { Mode = TunMode.Full, Routes = ["10.0.0.0/8"] }),
            ConfigErrorCodes.TunRoutesNotAllowed,
            "$.tun.routes");
        Fixtures.AssertValid(WithTun(new TunConfig { Mode = TunMode.Full, IncludeIpv6 = true }));
        Fixtures.AssertSingle(WithTun(new TunConfig { Mode = (TunMode)42 }), ConfigErrorCodes.InvalidEnum, "$.tun.mode");
    }

    [Fact]
    public void Tun_routes_have_an_upper_bound()
    {
        var routes = Enumerable.Range(0, ConfigLimits.MaxTunRoutes + 1).Select(i => $"10.0.{i}.0/24").ToImmutableArray();
        var tun = new TunConfig { Mode = TunMode.Split, Routes = routes };
        Fixtures.AssertSingle(WithTun(tun), ConfigErrorCodes.ListTooLong, "$.tun.routes");
    }

    [Fact]
    public void System_proxy_must_not_be_null()
    {
        Fixtures.AssertSingle(Fixtures.Client() with { SystemProxy = null! }, ConfigErrorCodes.RequiredField, "$.systemProxy");
        Fixtures.AssertValid(Fixtures.Client() with { SystemProxy = new SystemProxyConfig { Enabled = true } });
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4097)]
    public void Lan_share_connection_limit_is_bounded(int connections)
    {
        var lan = new LanShareConfig { MaxConnections = connections };
        Fixtures.AssertSingle(Fixtures.Client() with { LanShare = lan }, ConfigErrorCodes.OutOfRange, "$.lanShare.maxConnections");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1000000001)]
    public void Lan_share_byte_limit_is_bounded(long bytesPerSecond)
    {
        var lan = new LanShareConfig { MaxBytesPerSecond = bytesPerSecond };
        Fixtures.AssertSingle(Fixtures.Client() with { LanShare = lan }, ConfigErrorCodes.OutOfRange, "$.lanShare.maxBytesPerSecond");
    }

    [Fact]
    public void Lan_share_checks_bind_port_authentication_and_sources_syntax()
    {
        Fixtures.AssertSingle(Fixtures.Client() with { LanShare = new LanShareConfig { Bind = "not-an-ip" } }, ConfigErrorCodes.InvalidIpAddress, "$.lanShare.bind");
        Fixtures.AssertSingle(Fixtures.Client() with { LanShare = new LanShareConfig { Port = 0 } }, ConfigErrorCodes.InvalidPort, "$.lanShare.port");
        Fixtures.AssertSingle(Fixtures.Client() with { LanShare = new LanShareConfig { Authentication = (LanShareAuthentication)42 } }, ConfigErrorCodes.InvalidEnum, "$.lanShare.authentication");
        Fixtures.AssertSingle(Fixtures.Client() with { LanShare = new LanShareConfig { AllowedSources = ["bad"] } }, ConfigErrorCodes.InvalidCidr, "$.lanShare.allowedSources[0]");
        Fixtures.AssertSingle(Fixtures.Client() with { LanShare = new LanShareConfig { AllowedSources = ["10.0.0.0/8", "10.0.0.0/8"] } }, ConfigErrorCodes.DuplicateValue, "$.lanShare.allowedSources[1]");
    }

    [Fact]
    public void Disabled_lan_share_is_the_safe_default_and_does_not_claim_ports()
    {
        var lan = new LanShareConfig { Enabled = false, Port = ConfigDefaults.LocalProxyPort };
        Fixtures.AssertValid(Fixtures.Client() with { LanShare = lan });
    }

    [Fact]
    public void Enabled_unauthenticated_lan_share_requires_risk_acknowledgement()
    {
        var lan = new LanShareConfig { Enabled = true, Authentication = LanShareAuthentication.None };
        Fixtures.AssertSingle(Fixtures.Client() with { LanShare = lan }, ConfigErrorCodes.LanShareUnauthenticatedRiskNotAcknowledged, "$.lanShare.acknowledgeUnauthenticatedRisk");
        Fixtures.AssertValid(Fixtures.Client() with { LanShare = lan with { AcknowledgeUnauthenticatedRisk = true } });
    }

    [Fact]
    public void Non_loopback_lan_share_requires_an_allowed_source_list()
    {
        var lan = new LanShareConfig { Enabled = true, Bind = "0.0.0.0" };
        Fixtures.AssertSingle(Fixtures.Client() with { LanShare = lan }, ConfigErrorCodes.LanShareSourcesRequired, "$.lanShare.allowedSources");
        Fixtures.AssertValid(Fixtures.Client() with { LanShare = lan with { AllowedSources = ["192.168.0.0/24"] } });
        Fixtures.AssertValid(Fixtures.Client() with
        {
            LanShare = lan with
            {
                Authentication = LanShareAuthentication.None,
                AcknowledgeUnauthenticatedRisk = true,
                AllowedSources = ["192.168.0.0/24"],
            },
        });
    }

    [Fact]
    public void Lan_share_loopback_without_sources_is_allowed()
    {
        Fixtures.AssertValid(Fixtures.Client() with { LanShare = new LanShareConfig { Enabled = true } });
        Fixtures.AssertValid(Fixtures.Client() with { LanShare = new LanShareConfig { Enabled = true, Bind = "::1" } });
    }

    [Fact]
    public void Enabled_lan_share_cannot_use_the_same_endpoint_as_the_local_proxy()
    {
        var lan = new LanShareConfig { Enabled = true, Port = ConfigDefaults.LocalProxyPort };
        Fixtures.AssertSingle(Fixtures.Client() with { LanShare = lan }, ConfigErrorCodes.PortConflict, "$.lanShare.port");
        Fixtures.AssertValid(Fixtures.Client() with { LanShare = lan with { Port = 7892 } });
        Fixtures.AssertValid(Fixtures.Client() with { LanShare = lan with { Bind = "127.0.0.2" } });
    }

    [Fact]
    public void Lan_share_source_list_has_an_upper_bound()
    {
        var sources = Enumerable.Range(0, ConfigLimits.MaxAllowedSources + 1).Select(i => $"10.0.{i}.0/24").ToImmutableArray();
        var lan = new LanShareConfig { AllowedSources = sources };
        Fixtures.AssertSingle(Fixtures.Client() with { LanShare = lan }, ConfigErrorCodes.ListTooLong, "$.lanShare.allowedSources");
    }

    [Fact]
    public void Lan_share_can_be_null_in_an_in_memory_model()
    {
        Fixtures.AssertSingle(Fixtures.Client() with { LanShare = null! }, ConfigErrorCodes.RequiredField, "$.lanShare");
        Fixtures.AssertSingle(Fixtures.Client() with { Dns = null! }, ConfigErrorCodes.RequiredField, "$.dns");
        Fixtures.AssertSingle(Fixtures.Client() with { Tun = null! }, ConfigErrorCodes.RequiredField, "$.tun");
    }

    [Fact]
    public void Null_client_model_is_rejected_by_the_validator()
    {
        Assert.Throws<ArgumentNullException>(() => ConfigValidator.Validate((ClientConfig)null!));
    }
}
