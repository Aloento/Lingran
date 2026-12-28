using System.Text.Json.Nodes;
using TsubasaSharp.Config;

namespace TsubasaSharp.Config.Tests;

public sealed class ServerUdpExitConfigTests
{
    private static HttpLaneUdpExitConfig UdpExit() => new()
    {
        Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [8444] }],
    };

    private static ServerHttpLaneConfig Lane(HttpLaneUdpExitConfig? udpExit = null) => new()
    {
        Path = "/api/stream",
        TokenStoreDirectory = "/var/lib/tsubasa/example-tokens",
        Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [8443] }],
        UdpExit = udpExit,
    };

    private static ServerConfig WithHttp(ServerHttpLaneConfig? lane) => Fixtures.Server() with { HttpLane = lane };

    [Fact]
    public void Http_lane_udp_exit_is_opt_in_roundtrips_and_redaction_keeps_policy()
    {
        var tcpOnly = WithHttp(Lane());
        Fixtures.AssertValid(tcpOnly);
        var tcpOnlyJson = ConfigCodec.Serialize(tcpOnly);
        Assert.DoesNotContain("udpExit", tcpOnlyJson, StringComparison.Ordinal);
        Assert.Null(ConfigCodec.ParseServer(tcpOnlyJson).GetDocumentOrThrow().HttpLane!.UdpExit);

        var withUdp = WithHttp(Lane(UdpExit()));
        Fixtures.AssertValid(withUdp);
        Assert.Equal(tcpOnly.HttpLane!.Allow.ToArray(), withUdp.HttpLane!.Allow.ToArray());
        var json = ConfigCodec.Serialize(withUdp);
        var reparsed = Fixtures.Parse(ConfigCodec.ParseServer(json));
        Assert.Equal(withUdp, reparsed);
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
        var udpNode = JsonNode.Parse(json)!["httpLane"]!["udpExit"]!;
        Assert.Equal("127.0.0.1/32", (string?)udpNode["allow"]![0]!["cidr"]);
        Assert.Equal(8444, (int)udpNode["allow"]![0]!["ports"]![0]!);

        var redacted = ConfigCodec.SerializeRedacted(withUdp);
        Assert.Contains("\"udpExit\"", redacted, StringComparison.Ordinal);
        Assert.Contains("\"allow\"", redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void Strict_document_parses_http_lane_udp_exit_and_rejects_unknown_or_missing_fields()
    {
        var validHttp = Fixtures.WithServerField(Fixtures.ServerJson, """
          "httpLane": {
            "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [8443] }],
            "udpExit": { "allow": [{ "cidr": "127.0.0.1/32", "ports": [8444] }] }
          }
          """);
        var parsedHttp = Fixtures.Parse(ConfigCodec.ParseServer(validHttp));
        Assert.Equal([8444], parsedHttp.HttpLane!.UdpExit!.Allow.Single().Ports.ToArray());

        var unknownHttp = Fixtures.WithServerField(Fixtures.ServerJson, """
          "httpLane": {
            "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [8443] }],
            "udpExit": { "allow": [{ "cidr": "127.0.0.1/32", "ports": [8444] }], "unexpected": true }
          }
          """);
        Assert.Contains(ConfigCodec.ParseServer(unknownHttp).Diagnostics,
            d => d.Code == ConfigErrorCodes.UnknownField && d.Path == "$.httpLane.udpExit.unexpected");

        var missingHttp = Fixtures.WithServerField(Fixtures.ServerJson, """
          "httpLane": {
            "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [8443] }],
            "udpExit": {}
          }
          """);
        Assert.Contains(ConfigCodec.ParseServer(missingHttp).Diagnostics,
            d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.httpLane.udpExit.allow");

        var wrongHttp = Fixtures.WithServerField(Fixtures.ServerJson, """
          "httpLane": {
            "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [8443] }],
            "udpExit": { "allow": [{ "cidr": "127.0.0.1/32", "ports": ["8444"] }] }
          }
          """);
        Assert.Contains(ConfigCodec.ParseServer(wrongHttp).Diagnostics,
            d => d.Code == ConfigErrorCodes.InvalidType && d.Path == "$.httpLane.udpExit.allow[0].ports[0]");

    }

    [Fact]
    public void Udp_exit_allowlist_validation_uses_the_independent_strict_paths()
    {
        Fixtures.AssertSingle(
            WithHttp(Lane(new HttpLaneUdpExitConfig { Allow = [] })),
            ConfigErrorCodes.ListTooShort, "$.httpLane.udpExit.allow");
        Fixtures.AssertSingle(
            WithHttp(Lane(new HttpLaneUdpExitConfig
            {
                Allow = [new HttpLaneAllowRuleConfig { Cidr = "0.0.0.0/0", Ports = [53] }],
            })),
            ConfigErrorCodes.InvalidCidr, "$.httpLane.udpExit.allow[0].cidr");
        Fixtures.AssertSingle(
            WithHttp(Lane(new HttpLaneUdpExitConfig
            {
                Allow = [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [0] }],
            })),
            ConfigErrorCodes.InvalidPort, "$.httpLane.udpExit.allow[0].ports[0]");
    }
}
