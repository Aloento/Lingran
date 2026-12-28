using System.Net;
using System.Text;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Nodes;

namespace TsubasaSharp.V1.ClientHost.Tests;

public sealed class ClientHostConfigTests
{
    [Fact]
    public void Loader_maps_validated_client_config_to_bounded_host_plan()
    {
        int port = ClientHostTestData.ReserveLoopbackPort();
        ClientHostConfigResult result = ClientHostConfigLoader.Parse(ClientHostTestData.Json(port));

        Assert.True(result.IsValid, ClientHostTestData.DescribeDiagnostics(result.Diagnostics));
        Assert.Empty(result.Diagnostics);
        ClientHostPlan plan = result.GetPlanOrThrow();
        Assert.Equal(new IPEndPoint(IPAddress.Loopback, port), plan.LocalProxyEndPoint);

        ClientHostNode node = Assert.Single(plan.Nodes);
        Assert.Equal(ClientHostTestData.NodeId, node.Id);
        Assert.Equal("Edge A", node.Name);
        Assert.Equal(new Uri("https://edge-a.example.com:8443/ts1"), node.Endpoint);
        Assert.Equal("edge-a.example.com", node.ServerName);
        Assert.NotNull(node.Credential);
        Assert.Equal(SecretReferenceKind.Environment, node.Credential!.Kind);
        Assert.Equal(ClientHostTestData.SyntheticReferenceName, node.Credential.Name.Reveal());

        ClientHostPool pool = Assert.Single(plan.Pools);
        Assert.Equal(ClientHostTestData.PoolId, pool.Id);
        Assert.Equal(new[] { ClientHostTestData.NodeId }, pool.Members);
        Assert.Equal(ExitSelectorKind.Auto, pool.Selector);
        Assert.Null(pool.ManualNodeId);
        Assert.Equal(ClientHostTestData.PoolId, plan.DefaultPoolId);
        Assert.Equal(new[] { "baseline" }, plan.RuleSetIds);
        Assert.DoesNotContain(ClientHostTestData.SyntheticReferenceName, plan.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("token", plan.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Utf8_and_file_inputs_use_the_same_validated_loader()
    {
        int port = ClientHostTestData.ReserveLoopbackPort();
        string json = ClientHostTestData.Json(port);
        ClientHostConfigResult fromUtf8 = ClientHostConfigLoader.ParseUtf8(Encoding.UTF8.GetBytes(json));
        Assert.True(fromUtf8.IsValid, ClientHostTestData.DescribeDiagnostics(fromUtf8.Diagnostics));
        Assert.Equal(port, fromUtf8.GetPlanOrThrow().LocalProxyEndPoint.Port);

        string path = Path.Combine(Path.GetTempPath(), "tsubasa-clienthost-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            await File.WriteAllTextAsync(path, json, Encoding.UTF8);
            ClientHostConfigResult fromFile = ClientHostConfigLoader.LoadFile(path);
            Assert.True(fromFile.IsValid, ClientHostTestData.DescribeDiagnostics(fromFile.Diagnostics));
            ClientHostPlan plan = fromFile.GetPlanOrThrow();
            Assert.Equal(port, plan.LocalProxyEndPoint.Port);
            Assert.Equal(ClientHostTestData.NodeId, Assert.Single(plan.Nodes).Id);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void LoadFile_missing_path_returns_a_safe_diagnostic()
    {
        string path = Path.Combine(Path.GetTempPath(), "tsubasa-clienthost-missing-" + Guid.NewGuid().ToString("N") + ".json");
        ClientHostConfigResult result = ClientHostConfigLoader.LoadFile(path);

        Assert.False(result.IsValid);
        Assert.Null(result.Plan);
        ClientHostDiagnostic diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal("client_host.config_file_unreadable", diagnostic.Code);
        Assert.Equal("$", diagnostic.Path);
        Assert.DoesNotContain(path, diagnostic.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Invalid_json_fails_closed_without_a_plan()
    {
        ClientHostConfigResult result = ClientHostConfigLoader.Parse("{ definitely-not-json");
        Assert.False(result.IsValid);
        Assert.Null(result.Plan);
        Assert.NotEmpty(result.Diagnostics);
        Assert.All(result.Diagnostics, d => Assert.False(string.IsNullOrWhiteSpace(d.Code)));
        ClientHostConfigException ex = Assert.Throws<ClientHostConfigException>(() => result.GetPlanOrThrow());
        Assert.Equal(result.Diagnostics, ex.Diagnostics);
    }

    [Fact]
    public void Missing_credential_reference_is_rejected_with_a_redacted_diagnostic()
    {
        int port = ClientHostTestData.ReserveLoopbackPort();
        ClientHostConfigResult result = ClientHostConfigLoader.Parse(ClientHostTestData.Json(port, withCredential: false));

        Assert.False(result.IsValid);
        Assert.Null(result.Plan);
        Assert.Contains(result.Diagnostics, d =>
            d.Code == ClientHostConfigLoader.MissingCredReferenceCode && d.Path == "$.nodes[0].credential");
        Assert.DoesNotContain(ClientHostTestData.SyntheticReferenceName, string.Join(" | ", result.Diagnostics), StringComparison.Ordinal);
    }

    public static IEnumerable<object[]> UnsupportedSections()
    {
        yield return new object[] { DnsSection, "$.dns.mode" };
        yield return new object[] { TunSection, "$.tun" };
        yield return new object[] { SystemProxySection, "$.systemProxy.enabled" };
        yield return new object[] { LanShareSection, "$.lanShare.enabled" };
    }

    [Theory]
    [MemberData(nameof(UnsupportedSections))]
    public void Loader_rejects_unsupported_capabilities_instead_of_ignoring_them(string section, string expectedPath)
    {
        int port = ClientHostTestData.ReserveLoopbackPort();
        ClientHostConfigResult result = ClientHostConfigLoader.Parse(ClientHostTestData.Json(port, extraSections: section));

        Assert.False(result.IsValid);
        Assert.Null(result.Plan);
        Assert.Contains(result.Diagnostics, d =>
            d.Code == ClientHostConfigLoader.UnsupportedCapabilityCode && d.Path == expectedPath);
        Assert.NotEmpty(result.Diagnostics);
    }

    [Fact]
    public async Task Host_creation_rejects_a_non_loopback_local_proxy_plan()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        var badPlan = new ClientHostPlan(
            new IPEndPoint(IPAddress.Any, build.Port),
            build.Plan.Nodes,
            build.Plan.Pools,
            build.Plan.DefaultPoolId,
            build.Plan.RuleSetIds);
        var unusedFactory = new TestOnlyCarrierFactory();
        var unusedGate = new TestOnlyAuthenticationGate();

        ArgumentException ex = Assert.Throws<ArgumentException>(() => ClientHost.Create(
            badPlan,
            ClientHostTestData.CompilePolicy(TestPolicyKind.RouteAll),
            [new ClientHostExit(ClientHostTestData.NodeId, [unusedFactory], unusedGate)],
            build.Secrets));

        Assert.Contains("loopback", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, unusedFactory.ConnectCalls);
    }

    private const string DnsSection = """
        "dns": {
          "mode": "custom",
          "pools": [
            {
              "id": "secure",
              "upstreams": [
                { "type": "doh", "url": "https://dns.example.com/dns-query" },
                { "type": "dot", "host": "dns.example.net", "port": 8853 },
                { "type": "udp", "address": "192.0.2.53" },
                { "type": "tcp", "address": "192.0.2.54", "port": 5353 }
              ]
            }
          ],
          "defaultPool": "secure",
          "fakeIp": { "enabled": true, "prefixes": ["198.18.0.0/15", "fd00:198:18::/48"] }
        }
        """;

    private const string TunSection = """
        "tun": { "mode": "split", "includeIpv6": true, "routes": ["10.0.0.0/8", "fd00::/8"] }
        """;

    private const string SystemProxySection = """
        "systemProxy": { "enabled": true }
        """;

    private const string LanShareSection = """
        "lanShare": {
          "enabled": true,
          "bind": "0.0.0.0",
          "port": 17890,
          "authentication": "required",
          "acknowledgeUnauthenticatedRisk": false,
          "allowedSources": ["192.168.0.0/16", "fd00::/8"],
          "maxConnections": 128,
          "maxBytesPerSecond": 5000000
        }
        """;
}
