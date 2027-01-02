using Lingran.Config;

namespace Lingran.Config.Tests;

public sealed class FastTcpRawClientConfigTests
{
    private const string ValidQuic = "\"quicStream\": { \"profile\": \"streamCoreV1\", \"tcpFallback\": false, \"fastTcpRaw\": { \"coverBaseUri\": \"https://cover.example/\", \"localAddress\": \"10.77.0.1\", \"serverAddress\": \"10.77.0.2\", \"linuxTunInterface\": \"tun0\", \"winDivertDllPath\": \"C:/windivert\", \"winDivertFilter\": \"tcp\", \"admissionKeyEnv\": \"LINGRAN_RAW_TEST\", \"mtuBytes\": 1400, \"enableTcpTimestamps\": true, \"protocolProfile\": \"lossyWan\", \"winDivertQueueCapacity\": 2048, \"receiveBatchSize\": 16, \"pollMilliseconds\": 25 } }";

    private static ClientConfig Parse(string quicJson) =>
        Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, quicJson)));

    [Fact]
    public void Raw_client_config_parses_roundtrips_and_keeps_keys_out_of_json()
    {
        ClientConfig client = Parse(ValidQuic);
        Fixtures.AssertValid(client);
        ClientQuicStreamConfig quic = Assert.IsType<ClientQuicStreamConfig>(client.QuicStream);
        ClientFastTcpRawConfig raw = Assert.IsType<ClientFastTcpRawConfig>(quic.FastTcpRaw);
        Assert.Equal(new Uri("https://cover.example/"), raw.CoverBaseUri);
        Assert.Equal("10.77.0.1", raw.LocalAddress);
        Assert.Equal("10.77.0.2", raw.ServerAddress);
        Assert.Equal("tun0", raw.LinuxTunInterface);
        Assert.Equal("C:/windivert", raw.WinDivertDllPath);
        Assert.Equal("tcp", raw.WinDivertFilter);
        Assert.Equal("LINGRAN_RAW_TEST", raw.AdmissionKeyEnv);
        Assert.Equal(1400, raw.MtuBytes);
        Assert.True(raw.EnableTcpTimestamps);
        Assert.Equal(2048, raw.WinDivertQueueCapacity);
        Assert.Equal(16, raw.ReceiveBatchSize);
        Assert.Equal(25, raw.PollMilliseconds);
        Assert.Equal(FastTcpRawProtocolProfile.LossyWan, raw.ProtocolProfile);
        string json = ConfigCodec.Serialize(client);
        Assert.Contains("\"fastTcpRaw\"", json, StringComparison.Ordinal);
        Assert.Contains("\"admissionKeyEnv\": \"LINGRAN_RAW_TEST\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("\"protocolProfile\"", json, StringComparison.Ordinal);
        ClientConfig reparsed = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Assert.Equal(client, reparsed);
        Assert.Equal(client.GetHashCode(), reparsed.GetHashCode());
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
        Assert.DoesNotContain("admissionKey\"", ConfigCodec.SerializeRedacted(client), StringComparison.Ordinal);
    }

    [Fact]
    public void Raw_client_config_defaults_to_lossy_wan_protocol_profile_and_omits_it_from_json()
    {
        ClientConfig client = Parse("\"quicStream\": { \"profile\": \"streamCoreV1\", \"tcpFallback\": false, \"fastTcpRaw\": { \"coverBaseUri\": \"https://cover.example/\", \"localAddress\": \"10.77.0.1\", \"serverAddress\": \"10.77.0.2\", \"linuxTunInterface\": \"tun0\", \"admissionKeyEnv\": \"LR\" } }");
        Fixtures.AssertValid(client);
        ClientFastTcpRawConfig raw = Assert.IsType<ClientFastTcpRawConfig>(Assert.IsType<ClientQuicStreamConfig>(client.QuicStream).FastTcpRaw);
        Assert.Equal(FastTcpRawProtocolProfile.LossyWan, raw.ProtocolProfile);
        Assert.DoesNotContain("protocolProfile", ConfigCodec.Serialize(client), StringComparison.Ordinal);
    }

    [Fact]
    public void Raw_client_config_allows_windows_bundled_windivert_defaults()
    {
        ClientConfig client = Parse("\"quicStream\": { \"profile\": \"streamCoreV1\", \"tcpFallback\": false, \"fastTcpRaw\": { \"coverBaseUri\": \"https://cover.example/\", \"localAddress\": \"10.77.0.1\", \"serverAddress\": \"10.77.0.2\", \"admissionKeyEnv\": \"LR\" } }");
        Fixtures.AssertValid(client);
        ClientFastTcpRawConfig raw = Assert.IsType<ClientFastTcpRawConfig>(Assert.IsType<ClientQuicStreamConfig>(client.QuicStream).FastTcpRaw);
        Assert.Null(raw.LinuxTunInterface);
        Assert.Null(raw.WinDivertDllPath);
        Assert.Null(raw.WinDivertFilter);
    }

    [Theory]
    [InlineData("\"quicStream\": { \"profile\": \"streamCoreV1\", \"fastTcpRaw\": { \"coverBaseUri\": \"https://cover.example/\", \"localAddress\": \"10.77.0.1\", \"serverAddress\": \"10.77.0.2\", \"linuxTunInterface\": \"tun0\", \"admissionKeyEnv\": \"bad key\" } }", ConfigErrorCodes.InvalidIdentifier, "$.quicStream.fastTcpRaw.admissionKeyEnv")]
    [InlineData("\"quicStream\": { \"profile\": \"tlsTcpV1\", \"tcpFallback\": false, \"fastTcpRaw\": { \"coverBaseUri\": \"https://cover.example/\", \"localAddress\": \"10.77.0.1\", \"serverAddress\": \"10.77.0.2\", \"linuxTunInterface\": \"tun0\", \"admissionKeyEnv\": \"LR\" } }", ConfigErrorCodes.OptionNotAllowed, "$.quicStream.fastTcpRaw")]
    [InlineData("\"quicStream\": { \"profile\": \"streamCoreV1\", \"tcpFallback\": false, \"fastTcpRaw\": { \"coverBaseUri\": \"http://cover.example/\", \"localAddress\": \"10.77.0.1\", \"serverAddress\": \"10.77.0.2\", \"linuxTunInterface\": \"tun0\", \"admissionKeyEnv\": \"LR\" } }", ConfigErrorCodes.InsecureUrl, "$.quicStream.fastTcpRaw.coverBaseUri")]
    [InlineData("\"quicStream\": { \"profile\": \"streamCoreV1\", \"tcpFallback\": false, \"fastTcpRaw\": { \"coverBaseUri\": \"https://cover.example/\", \"localAddress\": \"not-an-ip\", \"serverAddress\": \"10.77.0.2\", \"linuxTunInterface\": \"tun0\", \"admissionKeyEnv\": \"LR\" } }", ConfigErrorCodes.InvalidIpAddress, "$.quicStream.fastTcpRaw.localAddress")]
    [InlineData("\"quicStream\": { \"profile\": \"streamCoreV1\", \"tcpFallback\": false, \"fastTcpRaw\": { \"coverBaseUri\": \"https://cover.example/\", \"localAddress\": \"10.77.0.1\", \"serverAddress\": \"fd00::2\", \"linuxTunInterface\": \"tun0\", \"admissionKeyEnv\": \"LR\" } }", ConfigErrorCodes.InvalidIpAddress, "$.quicStream.fastTcpRaw.serverAddress")]
    [InlineData("\"quicStream\": { \"profile\": \"streamCoreV1\", \"tcpFallback\": false, \"fastTcpRaw\": { \"coverBaseUri\": \"https://cover.example/\", \"localAddress\": \"10.77.0.1\", \"serverAddress\": \"10.77.0.2\", \"linuxTunInterface\": \"tun0\", \"admissionKeyEnv\": \"LR\", \"winDivertQueueCapacity\": 0 } }", ConfigErrorCodes.OutOfRange, "$.quicStream.fastTcpRaw.winDivertQueueCapacity")]
    [InlineData("\"quicStream\": { \"profile\": \"streamCoreV1\", \"tcpFallback\": false, \"fastTcpRaw\": { \"coverBaseUri\": \"https://cover.example/\", \"localAddress\": \"10.77.0.1\", \"serverAddress\": \"10.77.0.2\", \"linuxTunInterface\": \"tun0\", \"admissionKeyEnv\": \"LR\", \"unknown\": 1 } }", ConfigErrorCodes.UnknownField, "$.quicStream.fastTcpRaw.unknown")]
    [InlineData("\"quicStream\": { \"profile\": \"streamCoreV1\", \"tcpFallback\": false, \"fastTcpRaw\": { \"coverBaseUri\": \"https://cover.example/\", \"localAddress\": \"10.77.0.1\", \"serverAddress\": \"10.77.0.2\", \"linuxTunInterface\": \"tun0\", \"admissionKeyEnv\": \"LR\", \"protocolProfile\": \"turbo\" } }", ConfigErrorCodes.InvalidEnum, "$.quicStream.fastTcpRaw.protocolProfile")]
    public void Invalid_raw_client_config_is_rejected_with_a_stable_path(string quicJson, string code, string path)
    {
        ConfigResult<ClientConfig> result = ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, quicJson));
        Assert.False(result.IsValid);
        Assert.Contains(result.Diagnostics, item => item.Code == code && item.Path == path);
    }
}