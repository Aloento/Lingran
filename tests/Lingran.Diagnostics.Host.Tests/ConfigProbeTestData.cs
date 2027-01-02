using Lingran.Config;

namespace Lingran.Diagnostics.Host.Tests;

internal static class ConfigProbeTestData
{
    // Deliberately meaningless synthetic sentinel: it is only ever wrapped in SecretValue.
    public const string SyntheticHandle = "opaque-fixture-handle-ember-17";

    public static NodeConfig Node(string id = "node-a", bool withCredential = false) => new()
    {
        Id = id,
        Endpoint = $"https://{id}.example.com/lingran",
        ServerName = $"{id}.example.com",
        Credential = withCredential
            ? new SecretReference(SecretReferenceKind.Environment, new SecretValue(SyntheticHandle))
            : null,
    };

    public static ClientConfig Client(
        bool withCredential = false,
        DnsConfig? dns = null,
        LocalProxyConfig? localProxy = null,
        SystemProxyConfig? systemProxy = null,
        LanShareConfig? lanShare = null)
    {
        var node = Node(withCredential: withCredential);
        return new ClientConfig
        {
            Nodes = [node],
            Pools = [new ExitPoolConfig { Id = "main", Members = [node.Id] }],
            Policy = new ClientPolicyConfig { DefaultPool = "main" },
            Dns = dns ?? new DnsConfig(),
            LocalProxy = localProxy ?? new LocalProxyConfig(),
            SystemProxy = systemProxy ?? new SystemProxyConfig(),
            LanShare = lanShare ?? new LanShareConfig(),
        };
    }

    public static DnsConfig Dns(params DnsUpstreamConfig[] upstreams) => new()
    {
        Mode = DnsMode.Custom,
        Pools = [new DnsPoolConfig { Id = "dns-main", Upstreams = [.. upstreams] }],
        DefaultPool = "dns-main",
    };

    public static DnsConfig DnsWithFakeIp(FakeIpConfig fakeIp, params DnsUpstreamConfig[] upstreams) =>
        Dns(upstreams) with { FakeIp = fakeIp };

    public static DnsUpstreamConfig Doh() => new()
    {
        Type = DnsUpstreamKind.Doh,
        Url = "https://dns.example.com/dns-query",
    };

    public static DnsUpstreamConfig Dot() => new()
    {
        Type = DnsUpstreamKind.Dot,
        Host = "dns.example.net",
        Port = 8853,
    };

    public static DnsUpstreamConfig Udp() => new()
    {
        Type = DnsUpstreamKind.Udp,
        Address = "192.0.2.53",
    };

    public static ConfigDiagnosticProbeOptions Options(
        ClientConfig client,
        FakeIpPlanFacts? fakeIp = null,
        EncryptedDnsFacts? encryptedDns = null,
        LingranAuthFacts? lingranAuth = null,
        LocalPortsAclFacts? localPortsAcl = null,
        SystemProxyFacts? systemProxy = null) => new()
    {
        Client = client,
        FakeIp = fakeIp ?? new FakeIpPlanFacts(),
        EncryptedDns = encryptedDns ?? new EncryptedDnsFacts(),
        LingranAuth = lingranAuth ?? new LingranAuthFacts(),
        LocalPortsAcl = localPortsAcl ?? new LocalPortsAclFacts(),
        SystemProxy = systemProxy ?? new SystemProxyFacts(),
    };

    public static ConfigDiagnosticProbeOptions AllSupportedOptions()
    {
        var client = Client(
            withCredential: true,
            dns: DnsWithFakeIp(new FakeIpConfig { Enabled = true, Prefixes = ["192.0.2.0/24"] }, Doh(), Dot()),
            systemProxy: new SystemProxyConfig { Enabled = true });
        return Options(
            client,
            new FakeIpPlanFacts { OccupiedPrefixes = ["198.51.100.0/24"] },
            new EncryptedDnsFacts
            {
                AllCertificatesValidated = true,
                AllBootstrapsResolved = true,
                PlaintextFallbackObserved = false,
            },
            new LingranAuthFacts
            {
                CertificateMatchesConfiguredIdentity = true,
                AuthenticationMaterialValid = true,
                ClockWithinValidityWindow = true,
            },
            new LocalPortsAclFacts
            {
                LocalProxyBoundToLoopback = true,
                ListenerAccessControlMatchesIntent = true,
            },
            new SystemProxyFacts
            {
                AppliedState = SystemProxyAppliedState.PointsToConfiguredLocalProxy,
                BypassOrStaleConfigurationPresent = false,
            });
    }

    public static LanShareConfig RequiredLanShare() => new()
    {
        Enabled = true,
        Bind = "192.0.2.10",
        Port = 8443,
        Authentication = LanShareAuthentication.Required,
        AllowedSources = ["192.0.2.0/24"],
    };
}
