using System.Collections.Immutable;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.Config.Tests;

public sealed class ServerH3ConfigTests
{
    private static ServerH3Config H3() => new()
    {
        EdgeExecutablePath = "/opt/tsubasa/bin/h3-edge",
        ListenerId = "tls",
        Port = 0,
        TokenStoreDirectory = "/var/lib/tsubasa/example-h3-tokens",
        Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [18443] }],
    };

    private static ServerConfig WithH3(ServerH3Config? h3) => Fixtures.Server() with { H3 = h3 };

    [Fact]
    public void Valid_h3_is_opt_in_roundtrips_and_never_changes_baseline_or_drops_policy_when_redacted()
    {
        var baseline = ConfigCodec.Serialize(Fixtures.Server());
        Assert.DoesNotContain("h3", baseline, StringComparison.OrdinalIgnoreCase);
        var server = WithH3(H3());
        Fixtures.AssertValid(server);
        var json = ConfigCodec.Serialize(server);
        Assert.Equal(server, ConfigCodec.ParseServer(json).GetDocumentOrThrow());
        Assert.Equal(json, ConfigCodec.Serialize(ConfigCodec.ParseServer(json).GetDocumentOrThrow()));
        var node = JsonNode.Parse(json)!["h3"]!;
        Assert.Equal(0, (int)node["port"]!);
        Assert.Equal("tls", (string)node["listenerId"]!);
        var redacted = ConfigCodec.SerializeRedacted(server);
        Assert.Contains("\"h3\"", redacted, StringComparison.Ordinal);
        Assert.Contains("\"edgeExecutablePath\"", redacted, StringComparison.Ordinal);
        Assert.Contains("\"allow\"", redacted, StringComparison.Ordinal);
        Assert.NotEqual(server, WithH3(null));
    }

    [Fact]
    public void Strict_document_parses_h3_and_rejects_unknown_missing_and_wrong_typed_fields()
    {
        var valid = Fixtures.WithServerField(Fixtures.ServerJson, """
          "h3": {
            "edgeExecutablePath": "/opt/tsubasa/bin/h3-edge",
            "listenerId": "tls",
            "port": 9443,
            "tokenStoreDirectory": "/var/lib/tsubasa/example-h3-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [18443] }]
          }
          """);
        var parsed = ConfigCodec.ParseServer(valid);
        Assert.True(parsed.IsValid, string.Join(" | ", parsed.Diagnostics));
        var h3 = Assert.IsType<ServerH3Config>(parsed.GetDocumentOrThrow().H3);
        Assert.Equal("tls", h3.ListenerId);
        Assert.Equal(9443, h3.Port);
        Assert.Equal("/opt/tsubasa/bin/h3-edge", h3.EdgeExecutablePath);

        // privacy-scan: allow-next-line secret.assignment reason="synthetic config fixture contains non-secret paths and policy only; not a credential"
        var unknown = Fixtures.WithServerField(Fixtures.ServerJson, """  "h3": { "edgeExecutablePath": "/opt/x", "listenerId": "tls", "tokenStoreDirectory": "/var/x", "allow": [{ "cidr": "127.0.0.1/32", "ports": [443], "unexpected": 1 }] }  """);
        Assert.Contains(ConfigCodec.ParseServer(unknown).Diagnostics, d => d.Code == ConfigErrorCodes.UnknownField && d.Path == "$.h3.allow[0].unexpected");
        // privacy-scan: allow-next-line secret.assignment reason="synthetic config fixture contains non-secret paths and policy only; not a credential"
        var missing = Fixtures.WithServerField(Fixtures.ServerJson, """  "h3": { "listenerId": "tls", "tokenStoreDirectory": "/var/x", "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }] }  """);
        Assert.Contains(ConfigCodec.ParseServer(missing).Diagnostics, d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.h3.edgeExecutablePath");
        // privacy-scan: allow-next-line secret.assignment reason="synthetic config fixture contains non-secret paths and policy only; not a credential"
        var wrong = Fixtures.WithServerField(Fixtures.ServerJson, """  "h3": { "edgeExecutablePath": "/opt/x", "listenerId": "tls", "port": "443", "tokenStoreDirectory": "/var/x", "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }] }  """);
        Assert.Contains(ConfigCodec.ParseServer(wrong).Diagnostics, d => d.Code == ConfigErrorCodes.InvalidType && d.Path == "$.h3.port");
    }

    [Fact]
    public void Invalid_h3_paths_listener_port_and_store_are_rejected_at_exact_paths()
    {
        Fixtures.AssertSingle(WithH3(H3() with { EdgeExecutablePath = "bin/h3-edge" }), ConfigErrorCodes.PathNotAbsolute, "$.h3.edgeExecutablePath");
        Fixtures.AssertSingle(WithH3(H3() with { EdgeExecutablePath = "" }), ConfigErrorCodes.InvalidPath, "$.h3.edgeExecutablePath");
        // privacy-scan: allow-next-line secret.assignment reason="synthetic relative path test fixture; not a credential"
        Fixtures.AssertSingle(WithH3(H3() with { TokenStoreDirectory = "./tokens" }), ConfigErrorCodes.PathNotAbsolute, "$.h3.tokenStoreDirectory");
        Fixtures.AssertSingle(WithH3(H3() with { TokenStoreDirectory = "" }), ConfigErrorCodes.InvalidPath, "$.h3.tokenStoreDirectory");
        Fixtures.AssertSingle(WithH3(H3() with { ListenerId = "missing" }), ConfigErrorCodes.ReferenceNotFound, "$.h3.listenerId");
        Fixtures.AssertSingle(WithH3(H3() with { Port = -1 }), ConfigErrorCodes.InvalidPort, "$.h3.port");
        Fixtures.AssertSingle(WithH3(H3() with { Port = 65536 }), ConfigErrorCodes.InvalidPort, "$.h3.port");
        Fixtures.AssertValid(WithH3(H3() with { Port = 65535 }));
    }

    [Fact]
    public void H3_allowlist_is_explicit_numeric_canonical_and_bounded_like_http_lane()
    {
        Fixtures.AssertSingle(WithH3(H3() with { Allow = [] }), ConfigErrorCodes.ListTooShort, "$.h3.allow");
        Fixtures.AssertSingle(WithH3(H3() with { Allow = [new HttpLaneAllowRuleConfig { Cidr = "0.0.0.0/0", Ports = [443] }] }), ConfigErrorCodes.InvalidCidr, "$.h3.allow[0].cidr");
        Fixtures.AssertSingle(WithH3(H3() with { Allow = [new HttpLaneAllowRuleConfig { Cidr = "localhost/32", Ports = [443] }] }), ConfigErrorCodes.InvalidCidr, "$.h3.allow[0].cidr");
        var duplicate = H3() with
        {
            Allow =
            [
                new HttpLaneAllowRuleConfig { Cidr = "2001:db8::/32", Ports = [443] },
                new HttpLaneAllowRuleConfig { Cidr = "2001:0db8:0:0:0:0:0:0/32", Ports = [8443] },
            ],
        };
        Fixtures.AssertSingle(WithH3(duplicate), ConfigErrorCodes.DuplicateValue, "$.h3.allow[1].cidr");
        Fixtures.AssertSingle(WithH3(H3() with { Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [] }] }), ConfigErrorCodes.ListTooShort, "$.h3.allow[0].ports");
        Fixtures.AssertSingle(WithH3(H3() with { Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [0] }] }), ConfigErrorCodes.InvalidPort, "$.h3.allow[0].ports[0]");
        Fixtures.AssertSingle(WithH3(H3() with { Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443, 443] }] }), ConfigErrorCodes.DuplicateValue, "$.h3.allow[0].ports[1]");
        Fixtures.AssertValid(WithH3(H3() with { Allow = [new HttpLaneAllowRuleConfig { Cidr = "198.51.100.0/24", Ports = [443] }, new HttpLaneAllowRuleConfig { Cidr = "2001:db8:1::/48", Ports = [8443, 8444] }] }));
    }
}
