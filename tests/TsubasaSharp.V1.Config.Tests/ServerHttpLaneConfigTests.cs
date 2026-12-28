using System.Collections.Immutable;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.Config.Tests;

public sealed class ServerHttpLaneConfigTests
{
    private static ServerHttpLaneConfig Lane() => new()
    {
        Path = "/api/stream",
        TokenStoreDirectory = "/var/lib/tsubasa/example-tokens",
        Allow =
        [
            new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [8443, 8444] },
            new HttpLaneAllowRuleConfig { Cidr = "2001:db8:1::/48", Ports = [443] },
        ],
    };

    private static ServerConfig WithLane(ServerHttpLaneConfig? lane) => Fixtures.Server() with { HttpLane = lane };

    [Fact]
    public void Valid_http_lane_roundtrips_without_changing_baseline_serialization()
    {
        var baseline = ConfigCodec.Serialize(Fixtures.Server());
        Assert.DoesNotContain("httpLane", baseline, StringComparison.Ordinal);

        var server = WithLane(Lane());
        Fixtures.AssertValid(server);
        var json = ConfigCodec.Serialize(server);
        Assert.Contains("\"httpLane\"", json, StringComparison.Ordinal);
        Assert.Equal(server, ConfigCodec.ParseServer(json).GetDocumentOrThrow());
        Assert.Equal(json, ConfigCodec.Serialize(ConfigCodec.ParseServer(json).GetDocumentOrThrow()));

        var withoutPath = WithLane(new ServerHttpLaneConfig
        {
            TokenStoreDirectory = "/var/lib/tsubasa/example-tokens",
            Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] }],
        });
        Fixtures.AssertValid(withoutPath);
        var withoutPathJson = JsonNode.Parse(ConfigCodec.Serialize(withoutPath))!;
        Assert.Null(withoutPathJson["httpLane"]!["path"]);
    }

    [Fact]
    public void Http_lane_parses_from_strict_document()
    {
        var json = Fixtures.WithServerField(Fixtures.ServerJson, """
          "httpLane": {
            "path": "/api/stream",
            "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [8443] }]
          }
          """);
        var parsed = ConfigCodec.ParseServer(json);
        Assert.True(parsed.IsValid);
        var lane = Assert.IsType<ServerHttpLaneConfig>(parsed.GetDocumentOrThrow().HttpLane);
        Assert.Equal("/api/stream", lane.Path);
        Assert.Equal("127.0.0.1/32", lane.Allow[0].Cidr);
        Assert.Equal([8443], lane.Allow[0].Ports.ToArray());
    }

    [Theory]
    [InlineData("api/stream")]
    [InlineData("/api?x=1")]
    [InlineData("/api#fragment")]
    [InlineData("/api\\stream")]
    [InlineData("")]
    public void Lane_path_must_be_a_clean_absolute_path(string path)
    {
        Fixtures.AssertSingle(WithLane(Lane() with { Path = path }), ConfigErrorCodes.InvalidPath, "$.httpLane.path");
    }

    [Theory]
    [InlineData("tokens")]
    [InlineData("./tokens")]
    public void Token_store_directory_must_be_absolute(string directory)
    {
        Fixtures.AssertSingle(WithLane(Lane() with { TokenStoreDirectory = directory }), ConfigErrorCodes.PathNotAbsolute, "$.httpLane.tokenStoreDirectory");
    }

    [Fact]
    public void Empty_token_store_directory_is_an_invalid_path()
    {
        Fixtures.AssertSingle(WithLane(Lane() with { TokenStoreDirectory = "" }), ConfigErrorCodes.InvalidPath, "$.httpLane.tokenStoreDirectory");
    }

    [Fact]
    public void Empty_allowlist_is_rejected()
    {
        Fixtures.AssertSingle(WithLane(Lane() with { Allow = [] }), ConfigErrorCodes.ListTooShort, "$.httpLane.allow");
    }

    [Fact]
    public void Allowlist_and_ports_have_both_bounds()
    {
        var tooManyRules = Enumerable.Range(0, ConfigLimits.MaxHttpLaneAllowRules + 1)
            .Select(i => new HttpLaneAllowRuleConfig { Cidr = $"10.0.{i / 256}.{i % 256}/32", Ports = [443] })
            .ToImmutableArray();
        Fixtures.AssertSingle(WithLane(Lane() with { Allow = tooManyRules }), ConfigErrorCodes.ListTooLong, "$.httpLane.allow");

        var tooManyPorts = Enumerable.Range(1, ConfigLimits.MaxHttpLaneAllowPorts + 1).ToImmutableArray();
        Fixtures.AssertSingle(WithLane(Lane() with { Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = tooManyPorts }] }), ConfigErrorCodes.ListTooLong, "$.httpLane.allow[0].ports");
    }

    [Theory]
    [InlineData("")]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.1/33")]
    [InlineData("127.0.0.1/8")]
    [InlineData("2001:db8::1/64")]
    [InlineData("example.com/32")]
    [InlineData("localhost/32")]
    public void Allowlist_cidr_must_be_a_canonical_nonzero_numeric_network(string cidr)
    {
        var lane = Lane() with { Allow = [new HttpLaneAllowRuleConfig { Cidr = cidr, Ports = [443] }] };
        Fixtures.AssertSingle(WithLane(lane), ConfigErrorCodes.InvalidCidr, "$.httpLane.allow[0].cidr");
    }

    [Theory]
    [InlineData("192.0.2.7/32")]
    [InlineData("198.51.100.0/24")]
    [InlineData("2001:db8::/32")]
    [InlineData("::1/128")]
    public void Allowlist_accepts_canonical_ipv4_and_ipv6_networks(string cidr)
    {
        var lane = Lane() with { Allow = [new HttpLaneAllowRuleConfig { Cidr = cidr, Ports = [443] }] };
        Fixtures.AssertValid(WithLane(lane));
    }

    [Fact]
    public void Duplicate_cidrs_and_duplicate_ports_are_rejected()
    {
        var duplicateCidr = Lane() with
        {
            Allow =
            [
                new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443] },
                new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [8443] },
            ],
        };
        Fixtures.AssertSingle(WithLane(duplicateCidr), ConfigErrorCodes.DuplicateValue, "$.httpLane.allow[1].cidr");

        var aliasDuplicateCidr = Lane() with
        {
            Allow =
            [
                new HttpLaneAllowRuleConfig { Cidr = "2001:db8::/32", Ports = [443] },
                new HttpLaneAllowRuleConfig { Cidr = "2001:0DB8:0:0:0:0:0:0/32", Ports = [8443] },
            ],
        };
        Fixtures.AssertSingle(WithLane(aliasDuplicateCidr), ConfigErrorCodes.DuplicateValue, "$.httpLane.allow[1].cidr");

        var duplicatePort = Lane() with
        {
            Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [443, 443] }],
        };
        Fixtures.AssertSingle(WithLane(duplicatePort), ConfigErrorCodes.DuplicateValue, "$.httpLane.allow[0].ports[1]");
    }

    [Fact]
    public void Empty_and_out_of_range_ports_are_rejected()
    {
        var empty = Lane() with { Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [] }] };
        Fixtures.AssertSingle(WithLane(empty), ConfigErrorCodes.ListTooShort, "$.httpLane.allow[0].ports");

        var zero = Lane() with { Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [0] }] };
        Fixtures.AssertSingle(WithLane(zero), ConfigErrorCodes.InvalidPort, "$.httpLane.allow[0].ports[0]");

        var large = Lane() with { Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [65536] }] };
        Fixtures.AssertSingle(WithLane(large), ConfigErrorCodes.InvalidPort, "$.httpLane.allow[0].ports[0]");
    }

    [Fact]
    public void Unknown_and_missing_http_lane_fields_are_rejected_in_strict_parse()
    {
        var unknownTop = Fixtures.WithServerField(Fixtures.ServerJson, "\"httpLaneExtra\": true");
        Assert.Contains(ConfigCodec.ParseServer(unknownTop).Diagnostics, d => d.Code == ConfigErrorCodes.UnknownField && d.Path == "$.httpLaneExtra");

        var json = Fixtures.WithServerField(Fixtures.ServerJson, """
          "httpLane": {
            "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [8443], "unexpected": 1 }]
          }
          """);
        var parsed = ConfigCodec.ParseServer(json);
        Assert.False(parsed.IsValid);
        Assert.Contains(parsed.Diagnostics, d => d.Code == ConfigErrorCodes.UnknownField && d.Path == "$.httpLane.allow[0].unexpected");

        var missingAllow = Fixtures.WithServerField(Fixtures.ServerJson, """
          "httpLane": { "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens" }
          """);
        Assert.Contains(ConfigCodec.ParseServer(missingAllow).Diagnostics, d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.httpLane.allow");

        var wrongPortType = Fixtures.WithServerField(Fixtures.ServerJson, """
          "httpLane": { "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens", "allow": [{ "cidr": "127.0.0.1/32", "ports": ["443"] }] }
          """);
        Assert.Contains(ConfigCodec.ParseServer(wrongPortType).Diagnostics, d => d.Code == ConfigErrorCodes.InvalidType && d.Path == "$.httpLane.allow[0].ports[0]");
    }

    [Fact]
    public void Redacted_server_serialization_does_not_drop_http_lane_policy()
    {
        var json = ConfigCodec.SerializeRedacted(WithLane(Lane()));
        Assert.Contains("\"httpLane\"", json, StringComparison.Ordinal);
        Assert.Contains("\"tokenStoreDirectory\"", json, StringComparison.Ordinal);
    }
}
