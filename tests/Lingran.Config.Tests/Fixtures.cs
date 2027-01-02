using System.Collections.Immutable;
using Lingran.Config;

namespace Lingran.Config.Tests;

internal static class Fixtures
{
    // Synthetic canaries. They are deliberately meaningless test strings.
    // privacy-scan: allow-next-line secret.assignment reason="deliberately meaningless test sentinel masked by config redaction; not a credential"
    public const string PasswordCanary = "canary_pem_password_f4a91";
    public const string AcmeCanary = "canary_acme_handle_9c30d";
    public const string NodeCanary = "canary_node_credential_72bd6";
    public const string P12Canary = "canary_p12_password_041e8";

    public const string ServerJson = """
        {
          "version": 1,
          "domains": ["example.com", "www.example.com"],
          "listeners": [
            { "id": "tls", "bind": "0.0.0.0", "port": 443 },
            { "id": "plain", "bind": "0.0.0.0", "port": 8080 }
          ],
          "certificate": {
            "kind": "manualPem",
            "certificate": { "path": "/etc/lingran/tls/fullchain.pem" },
            "privateKey": { "path": "/etc/lingran/tls/privkey.pem" },
            "privateKeyPassword": { "kind": "environment", "name": "canary_pem_password_f4a91" }
          },
          "cover": {
            "mode": "welcome",
            "welcome": {
              "brandName": "Lingran",
              "tagline": "A quiet place to land",
              "description": "A small welcome page.",
              "contactEmail": "operator@example.com",
              "language": "en-US"
            }
          }
        }
        """;

    public const string ClientJson = """
        {
          "version": 1,
          "nodes": [
            {
              "id": "edge-a",
              "name": "Edge A",
              "endpoint": "https://edge-a.example.com:8443/lingran",
              "serverName": "edge-a.example.com",
              "credential": { "kind": "environment", "name": "canary_node_credential_72bd6" }
            },
            { "id": "edge-b", "endpoint": "https://edge-b.example.net/lingran" }
          ],
          "pools": [
            { "id": "primary", "members": ["edge-a", "edge-b"], "selector": "auto" }
          ],
          "policy": { "defaultPool": "primary", "ruleSetIds": ["baseline", "ads"] }
        }
        """;

    public const string FullClientJson = """
        {
          "version": 1,
          "localProxy": { "bind": "127.0.0.1", "port": 18080 },
          "nodes": [
            {
              "id": "edge-a",
              "name": "Edge A",
              "endpoint": "https://edge-a.example.com:8443/lingran",
              "serverName": "edge-a.example.com",
              "credential": { "kind": "environment", "name": "canary_node_credential_72bd6" }
            },
            { "id": "edge-b", "endpoint": "https://203.0.113.10:443/lingran" },
            { "id": "edge-c", "endpoint": "https://edge-c.example.org/lingran" }
          ],
          "pools": [
            { "id": "automatic", "members": ["edge-a", "edge-b"], "selector": "smart" },
            { "id": "manual-pool", "members": ["edge-a", "edge-c"], "selector": "manual", "manualNodeId": "edge-c" },
            { "id": "balanced", "members": ["edge-b", "edge-c"], "selector": "loadBalance" },
            { "id": "backup", "members": ["edge-c"], "selector": "failover" }
          ],
          "policy": { "defaultPool": "automatic", "ruleSetIds": ["baseline", "media"] },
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
          },
          "tun": { "mode": "split", "includeIpv6": true, "routes": ["10.0.0.0/8", "fd00::/8"] },
          "systemProxy": { "enabled": true },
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
        }
        """;

    public static ServerConfig Server() => Parse(ConfigCodec.ParseServer(ServerJson));

    public static ClientConfig Client() => Parse(ConfigCodec.ParseClient(ClientJson));

    public static ClientConfig FullClient() => Parse(ConfigCodec.ParseClient(FullClientJson));

    public static T Parse<T>(ConfigResult<T> result) where T : class
    {
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics));
        return result.GetDocumentOrThrow();
    }

    public static void AssertValid(ServerConfig config)
    {
        var diagnostics = ConfigValidator.Validate(config);
        Assert.True(diagnostics.Count == 0, string.Join(" | ", diagnostics));
    }

    public static void AssertValid(ClientConfig config)
    {
        var diagnostics = ConfigValidator.Validate(config);
        Assert.True(diagnostics.Count == 0, string.Join(" | ", diagnostics));
    }

    public static void AssertSingle(ServerConfig config, string code, string path)
    {
        var diagnostic = Assert.Single(ConfigValidator.Validate(config));
        Assert.Equal(code, diagnostic.Code);
        Assert.Equal(path, diagnostic.Path);
    }

    public static void AssertSingle(ClientConfig config, string code, string path)
    {
        var diagnostic = Assert.Single(ConfigValidator.Validate(config));
        Assert.Equal(code, diagnostic.Code);
        Assert.Equal(path, diagnostic.Path);
    }

    public static void AssertParseError<T>(ConfigResult<T> result, string code, string? path = null) where T : class
    {
        Assert.False(result.IsValid);
        Assert.Null(result.Document);
        Assert.Contains(result.Diagnostics, d => d.Code == code && (path is null || d.Path == path));
        Assert.Throws<ConfigValidationException>(() => result.GetDocumentOrThrow());
    }

    public static string WithServerField(string json, string field) =>
        json[..json.LastIndexOf('}')] + ",\n  " + field + "\n}";

    public static string WithClientField(string json, string field) =>
        json[..json.LastIndexOf('}')] + ",\n  " + field + "\n}";

    public static string Serialize(ServerConfig config) => ConfigCodec.Serialize(config);

    public static string Serialize(ClientConfig config) => ConfigCodec.Serialize(config);

    public static SecretReference Env(string name) => new(SecretReferenceKind.Environment, new SecretValue(name));

    public static AcmeCertificateConfig Acme(SecretReference? account) => new()
    {
        Account = account!,
        DirectoryUrl = "https://acme.invalid/acme/directory",
        TermsOfServiceAgreed = true,
        AllowIssuance = true,
        StateDirectory = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "lingran-acme-config-tests"),
        Challenges = new AcmeChallengeConfig { Dns01 = new AcmeDns01ChallengeConfig { Provider = AcmeDnsProviderKind.Manual } },
        Renewal = new AcmeRenewalConfig { CheckIntervalSeconds = 3600 },
    };

    public static ExternalReference PathRef(string path) => new() { Path = path };
}
