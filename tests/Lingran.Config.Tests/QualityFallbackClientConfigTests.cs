using Lingran.Config;

namespace Lingran.Config.Tests;

public sealed class QualityFallbackClientConfigTests
{
    private const string SingleNodeClientJson = """
        {
          "version": 1,
          "nodes": [
            {
              "id": "edge-a",
              "name": "Edge A",
              "endpoint": "https://edge-a.example.com:8443/ts1",
              "serverName": "edge-a.example.com",
              "credential": { "kind": "environment", "name": "canary_node_credential_72bd6" }
            }
          ],
          "pools": [ { "id": "primary", "members": ["edge-a"], "selector": "auto" } ],
          "policy": { "defaultPool": "primary", "ruleSetIds": ["baseline"] }
        }
        """;

    private const string RawBody = "\"coverBaseUri\": \"https://cover.example/\", \"localAddress\": \"10.77.0.1\", \"serverAddress\": \"10.77.0.2\", \"linuxTunInterface\": \"tun0\", \"admissionKeyEnv\": \"LR\"";

    private static ClientConfig Parse(string quicJson) =>
        Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(SingleNodeClientJson, "\"quicStream\": { " + quicJson + " }")));

    [Fact]
    public void Omitted_qualityFallback_keeps_the_default_streamcore_to_t1_behavior_and_serialization()
    {
        ClientConfig client = Parse("\"profile\": \"streamCoreV1\"");
        Fixtures.AssertValid(client);
        ClientQuicStreamConfig quic = Assert.IsType<ClientQuicStreamConfig>(client.QuicStream!);
        Assert.Null(quic.QualityFallback);
        Assert.True(quic.TcpFallbackEnabled);
        Assert.False(quic.FastTcpFallbackEnabled);
        Assert.Null(quic.FastTcpRaw);
        string json = ConfigCodec.Serialize(client);
        Assert.DoesNotContain("qualityFallback", json, StringComparison.Ordinal);
        ClientConfig reparsed = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Assert.Equal(client, reparsed);
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
        // The default value of the new property does not change record equality with a plain instance.
        Assert.Equal(new ClientQuicStreamConfig { Profile = QuicStreamProfile.StreamCoreV1 }.QualityFallback, quic.QualityFallback);
    }

    [Fact]
    public void Explicit_qualityFallback_block_roundtrips_without_enabling_raw_fasttcp()
    {
        const string quic = "\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": { \"windowMs\": 500, \"lossThreshold\": 0.2, \"minGoodputMbps\": 3.5, \"minDeliveryMbps\": 0.5, \"ewmaAlpha\": 0.4, \"degradedWindows\": 4, \"healthyWindows\": 5, \"initialCooldownSeconds\": 10, \"cooldownBackoffMultiplier\": 1.5, \"maxCooldownSeconds\": 100 }";
        ClientConfig client = Parse(quic);
        Fixtures.AssertValid(client);
        ClientQuicStreamConfig parsed = Assert.IsType<ClientQuicStreamConfig>(client.QuicStream!);
        Assert.True(parsed.TcpFallbackEnabled);
        Assert.False(parsed.FastTcpFallbackEnabled);
        Assert.Null(parsed.FastTcpRaw);
        ClientQualityFallbackConfig quality = Assert.IsType<ClientQualityFallbackConfig>(parsed.QualityFallback);
        Assert.Equal(500, quality.WindowMs);
        Assert.Equal(0.2, quality.LossThreshold);
        Assert.Equal(3.5, quality.MinGoodputMbps);
        Assert.Equal(0.5, quality.MinDeliveryMbps);
        Assert.Equal(0.4, quality.EwmaAlpha);
        Assert.Equal(4, quality.DegradedWindows);
        Assert.Equal(5, quality.HealthyWindows);
        Assert.Equal(10, quality.InitialCooldownSeconds);
        Assert.Equal(1.5, quality.CooldownBackoffMultiplier);
        Assert.Equal(100, quality.MaxCooldownSeconds);
        string json = ConfigCodec.Serialize(client);
        Assert.Contains("\"qualityFallback\": {", json, StringComparison.Ordinal);
        Assert.Contains("\"windowMs\": 500", json, StringComparison.Ordinal);
        Assert.Contains("\"degradedWindows\": 4", json, StringComparison.Ordinal);
        ClientConfig reparsed = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Assert.Equal(client, reparsed);
        Assert.Equal(client.GetHashCode(), reparsed.GetHashCode());
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
    }

    [Fact]
    public void Empty_qualityFallback_block_uses_documented_defaults()
    {
        ClientConfig client = Parse("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": {}");
        Fixtures.AssertValid(client);
        ClientQuicStreamConfig parsed = Assert.IsType<ClientQuicStreamConfig>(client.QuicStream!);
        ClientQualityFallbackConfig quality = Assert.IsType<ClientQualityFallbackConfig>(parsed.QualityFallback);
        Assert.Equal(1000, quality.WindowMs);
        Assert.Equal(0.10, quality.LossThreshold);
        Assert.Equal(2.0, quality.MinGoodputMbps);
        Assert.Equal(1.0, quality.MinDeliveryMbps);
        Assert.Equal(0.35, quality.EwmaAlpha);
        Assert.Equal(3, quality.DegradedWindows);
        Assert.Equal(3, quality.HealthyWindows);
        Assert.Equal(30, quality.InitialCooldownSeconds);
        Assert.Equal(2.0, quality.CooldownBackoffMultiplier);
        Assert.Equal(300, quality.MaxCooldownSeconds);
        string json = ConfigCodec.Serialize(client);
        Assert.Contains("\"qualityFallback\": {", json, StringComparison.Ordinal);
        ClientConfig reparsed = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Assert.Equal(client, reparsed);
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
    }

    [Fact]
    public void Explicit_three_tier_with_qualityFallback_is_valid_and_keeps_three_tier_opt_in()
    {
        string quicField = "\"quicStream\": { \"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"fastTcpFallback\": true, \"fastTcpRaw\": { " + RawBody + ", \"serverPort\": 9443 }, \"qualityFallback\": { \"degradedWindows\": 2, \"healthyWindows\": 2 } }";
        ConfigResult<ClientConfig> result = ConfigCodec.ParseClient(Fixtures.WithClientField(SingleNodeClientJson, quicField));
        Assert.True(result.IsValid, string.Join("; ", result.Diagnostics.Select(d => d.Code + " " + d.Path)));
        ClientConfig client = Fixtures.Parse(result);
        Fixtures.AssertValid(client);
        ClientQuicStreamConfig parsed = Assert.IsType<ClientQuicStreamConfig>(client.QuicStream!);
        Assert.True(parsed.FastTcpFallbackEnabled);
        Assert.NotNull(parsed.FastTcpRaw);
        ClientQualityFallbackConfig quality = Assert.IsType<ClientQualityFallbackConfig>(parsed.QualityFallback);
        Assert.Equal(2, quality.DegradedWindows);
        Assert.Equal(1000, quality.WindowMs);
        string json = ConfigCodec.Serialize(client);
        ClientConfig reparsed = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Assert.Equal(client, reparsed);
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
    }

    [Theory]
    [InlineData("\"profile\": \"tlsTcpV1\", \"qualityFallback\": {}", ConfigErrorCodes.OptionNotAllowed, "$.quicStream.qualityFallback")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": false, \"qualityFallback\": {}", ConfigErrorCodes.OptionNotAllowed, "$.quicStream.qualityFallback")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": { \"windowMs\": 99 }", ConfigErrorCodes.OutOfRange, "$.quicStream.qualityFallback.windowMs")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": { \"lossThreshold\": 1.1 }", ConfigErrorCodes.OutOfRange, "$.quicStream.qualityFallback.lossThreshold")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": { \"minGoodputMbps\": -1 }", ConfigErrorCodes.OutOfRange, "$.quicStream.qualityFallback.minGoodputMbps")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": { \"minDeliveryMbps\": -1 }", ConfigErrorCodes.OutOfRange, "$.quicStream.qualityFallback.minDeliveryMbps")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": { \"ewmaAlpha\": 0 }", ConfigErrorCodes.OutOfRange, "$.quicStream.qualityFallback.ewmaAlpha")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": { \"degradedWindows\": 0 }", ConfigErrorCodes.OutOfRange, "$.quicStream.qualityFallback.degradedWindows")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": { \"healthyWindows\": 0 }", ConfigErrorCodes.OutOfRange, "$.quicStream.qualityFallback.healthyWindows")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": { \"initialCooldownSeconds\": 0 }", ConfigErrorCodes.OutOfRange, "$.quicStream.qualityFallback.initialCooldownSeconds")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": { \"cooldownBackoffMultiplier\": 0.5 }", ConfigErrorCodes.OutOfRange, "$.quicStream.qualityFallback.cooldownBackoffMultiplier")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": { \"initialCooldownSeconds\": 10, \"maxCooldownSeconds\": 5 }", ConfigErrorCodes.OutOfRange, "$.quicStream.qualityFallback.maxCooldownSeconds")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"qualityFallback\": { \"unexpected\": 1 }", ConfigErrorCodes.UnknownField, "$.quicStream.qualityFallback.unexpected")]
    public void Invalid_qualityFallback_config_is_rejected_with_a_stable_code_and_path(string quicJson, string code, string path)
    {
        ConfigResult<ClientConfig> result = ConfigCodec.ParseClient(Fixtures.WithClientField(SingleNodeClientJson, "\"quicStream\": { " + quicJson + " }"));
        Assert.False(result.IsValid);
        Assert.Contains(result.Diagnostics, item => item.Code == code && item.Path == path);
    }
}
