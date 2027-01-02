using Lingran.Config;

namespace Lingran.Config.Tests;

public sealed class ThreeTierClientConfigTests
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
        Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(SingleNodeClientJson, quicJson)));

    private static string WithFastTcp(string quicPrefix, string rawExtra = "") =>
        "\"quicStream\": { " + quicPrefix + ", \"fastTcpRaw\": { " + RawBody + rawExtra + " } }";

    [Fact]
    public void Three_tier_config_is_explicit_opt_in_parses_roundtrips_and_keeps_ports()
    {
        ClientConfig client = Parse(WithFastTcp("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"fastTcpFallback\": true", ", \"serverPort\": 9443"));
        Fixtures.AssertValid(client);
        ClientQuicStreamConfig quic = Assert.IsType<ClientQuicStreamConfig>(client.QuicStream);
        Assert.True(quic.FastTcpFallback);
        Assert.True(quic.FastTcpFallbackEnabled);
        Assert.False(quic.FastTcpRawOnlyEnabled);
        ClientFastTcpRawConfig raw = Assert.IsType<ClientFastTcpRawConfig>(quic.FastTcpRaw);
        Assert.Equal(9443, raw.ServerPort);
        string json = ConfigCodec.Serialize(client);
        Assert.Contains("\"fastTcpFallback\": true", json, StringComparison.Ordinal);
        Assert.Contains("\"serverPort\": 9443", json, StringComparison.Ordinal);
        ClientConfig reparsed = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Assert.Equal(client, reparsed);
        Assert.Equal(client.GetHashCode(), reparsed.GetHashCode());
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
    }

    [Fact]
    public void Kill_switch_false_keeps_the_validated_raw_block_but_disables_the_three_tier_and_raw_only_modes()
    {
        ClientConfig client = Parse(WithFastTcp("\"profile\": \"streamCoreV1\", \"fastTcpFallback\": false", ", \"serverPort\": 9443"));
        Fixtures.AssertValid(client);
        ClientQuicStreamConfig quic = Assert.IsType<ClientQuicStreamConfig>(client.QuicStream);
        Assert.False(quic.FastTcpFallback);
        Assert.False(quic.FastTcpFallbackEnabled);
        Assert.False(quic.FastTcpRawOnlyEnabled);
        // With the raw tier bypassed the ordinary StreamCoreV1 -> T1 choice applies again.
        Assert.True(quic.TcpFallbackEnabled);
        string json = ConfigCodec.Serialize(client);
        Assert.Contains("\"fastTcpFallback\": false", json, StringComparison.Ordinal);
        ClientConfig reparsed = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Assert.Equal(client, reparsed);
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
    }

    [Fact]
    public void Omitted_fastTcpFallback_preserves_legacy_raw_only_semantics_and_serialization()
    {
        ClientConfig client = Parse(WithFastTcp("\"profile\": \"streamCoreV1\", \"tcpFallback\": false"));
        Fixtures.AssertValid(client);
        ClientQuicStreamConfig quic = Assert.IsType<ClientQuicStreamConfig>(client.QuicStream);
        Assert.Null(quic.FastTcpFallback);
        Assert.False(quic.FastTcpFallbackEnabled);
        Assert.True(quic.FastTcpRawOnlyEnabled);
        ClientFastTcpRawConfig raw = Assert.IsType<ClientFastTcpRawConfig>(quic.FastTcpRaw);
        Assert.Null(raw.ServerPort);
        string json = ConfigCodec.Serialize(client);
        Assert.DoesNotContain("fastTcpFallback", json, StringComparison.Ordinal);
        Assert.DoesNotContain("serverPort", json, StringComparison.Ordinal);
        ClientConfig reparsed = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Assert.Equal(client, reparsed);
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
    }

    [Theory]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"fastTcpFallback\": true", "", ConfigErrorCodes.RequiredField, "$.quicStream.fastTcpRaw.serverPort")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"fastTcpFallback\": true", ", \"serverPort\": 8443", ConfigErrorCodes.OptionNotAllowed, "$.quicStream.fastTcpRaw.serverPort")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": false, \"fastTcpFallback\": true", ", \"serverPort\": 9443", ConfigErrorCodes.OptionNotAllowed, "$.quicStream.tcpFallback")]
    [InlineData("\"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"fastTcpFallback\": true", ", \"serverPort\": 0", ConfigErrorCodes.InvalidPort, "$.quicStream.fastTcpRaw.serverPort")]
    [InlineData("\"profile\": \"tlsTcpV1\", \"fastTcpFallback\": false", "", ConfigErrorCodes.OptionNotAllowed, "$.quicStream.fastTcpFallback")]
    public void Invalid_three_tier_client_config_is_rejected_with_a_stable_path(string quicPrefix, string rawExtra, string code, string path)
    {
        ConfigResult<ClientConfig> result = ConfigCodec.ParseClient(Fixtures.WithClientField(SingleNodeClientJson, WithFastTcp(quicPrefix, rawExtra)));
        Assert.False(result.IsValid);
        Assert.Contains(result.Diagnostics, item => item.Code == code && item.Path == path);
    }

    [Fact]
    public void FastTcpFallback_switch_requires_a_raw_block()
    {
        const string quic = "\"quicStream\": { \"profile\": \"streamCoreV1\", \"fastTcpFallback\": false }";
        ConfigResult<ClientConfig> result = ConfigCodec.ParseClient(Fixtures.WithClientField(SingleNodeClientJson, quic));
        Assert.False(result.IsValid);
        Assert.Contains(result.Diagnostics, item => item.Code == ConfigErrorCodes.RequiredField && item.Path == "$.quicStream.fastTcpRaw");
    }

    [Fact]
    public void Three_tier_requires_exactly_one_node()
    {
        const string quic = "\"quicStream\": { \"profile\": \"streamCoreV1\", \"tcpFallback\": true, \"fastTcpFallback\": true, \"fastTcpRaw\": { \"coverBaseUri\": \"https://cover.example/\", \"localAddress\": \"10.77.0.1\", \"serverAddress\": \"10.77.0.2\", \"linuxTunInterface\": \"tun0\", \"admissionKeyEnv\": \"LR\", \"serverPort\": 9443 } }";
        ConfigResult<ClientConfig> result = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, quic));
        Assert.False(result.IsValid);
        Assert.Contains(result.Diagnostics, item => item.Code == ConfigErrorCodes.OptionNotAllowed && item.Path == "$.quicStream.fastTcpFallback");
    }
}
