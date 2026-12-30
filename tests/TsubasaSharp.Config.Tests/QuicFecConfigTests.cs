using TsubasaSharp.Config;

namespace TsubasaSharp.Config.Tests;

public sealed class QuicFecConfigTests
{
    [Fact]
    public void Client_fec_section_defaults_off_and_roundtrips_when_configured()
    {
        var minimal = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": {}")));
        Assert.False(minimal.QuicStream!.Fec.Enabled);
        Assert.True(minimal.QuicStream.Fec.TcpFec);
        Assert.False(minimal.QuicStream.Fec.UdpFec);
        Assert.DoesNotContain("\"fec\"", ConfigCodec.Serialize(minimal), StringComparison.Ordinal);

        const string section = """
          "quicStream": {
            "enableDatagrams": true,
            "fec": {
              "enabled": true,
              "tcpFec": true,
              "udpFec": false,
              "maxBlockK": 32,
              "maxParityR": 48,
              "maxSymbolBytes": 1200,
              "blockFlushMs": 7,
              "targetResidual": 0.001,
              "maxOverheadRatio": 1.1,
              "reportIntervalMs": 15,
              "harqEnabled": true,
              "directRetransmitEnabled": false,
              "flowWindowBytes": 4194304,
              "connectionWindowBytes": 8388608,
              "maxBlocksAhead": 128,
              "allowPlainFallback": true
            }
          }
          """;
        var config = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, section)));
        Fixtures.AssertValid(config);
        QuicStreamFecConfig fec = config.QuicStream!.Fec;
        Assert.True(fec.Enabled);
        Assert.True(fec.TcpFec);
        Assert.False(fec.UdpFec);
        Assert.Equal(32, fec.MaxBlockK);
        Assert.Equal(48, fec.MaxParityR);
        Assert.Equal(1200, fec.MaxSymbolBytes);
        Assert.Equal(7, fec.BlockFlushMs);
        Assert.Equal(0.001, fec.TargetResidual);
        Assert.Equal(1.1, fec.MaxOverheadRatio);
        Assert.Equal(15, fec.ReportIntervalMs);
        Assert.False(fec.DirectRetransmitEnabled);
        Assert.Equal(4194304, fec.FlowWindowBytes);
        Assert.Equal(8388608, fec.ConnectionWindowBytes);
        Assert.Equal(128, fec.MaxBlocksAhead);
        Assert.True(fec.AllowPlainFallback);
        string serialized = ConfigCodec.Serialize(config);
        Assert.Contains("\"fec\"", serialized, StringComparison.Ordinal);
        Assert.Contains("\"targetResidual\": 0.001", serialized, StringComparison.Ordinal);
        var reparsed = Fixtures.Parse(ConfigCodec.ParseClient(serialized));
        Assert.Equal(config, reparsed);
        Assert.Equal(config.GetHashCode(), reparsed.GetHashCode());
        Assert.NotEqual(config, Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, section.Replace("\"enabled\": true", "\"enabled\": false", StringComparison.Ordinal)))));

        var noDatagrams = Fixtures.WithClientField(Fixtures.ClientJson, section.Replace("\"enableDatagrams\": true", "\"enableDatagrams\": false", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseClient(noDatagrams), ConfigErrorCodes.OutOfRange, "$.quicStream.enableDatagrams");
        var disabledNoDatagrams = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, section
            .Replace("\"enableDatagrams\": true", "\"enableDatagrams\": false", StringComparison.Ordinal)
            .Replace("\"enabled\": true", "\"enabled\": false", StringComparison.Ordinal))));
        Assert.False(disabledNoDatagrams.QuicStream!.Fec.Enabled);
    }

    [Fact]
    public void Server_fec_section_roundtrips_and_rejects_invalid_values_and_unknown_fields()
    {
        const string section = """
          "quicStream": {
            "bind": "0.0.0.0",
            "port": 4433,
            "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
            "fec": { "enabled": true, "maxBlockK": 16, "maxParityR": 24 }
          }
          """;
        var config = Fixtures.Parse(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, section)));
        Fixtures.AssertValid(config);
        Assert.True(config.QuicStream!.Fec.Enabled);
        Assert.Equal(16, config.QuicStream.Fec.MaxBlockK);
        string serialized = ConfigCodec.Serialize(config);
        Assert.Contains("\"fec\"", serialized, StringComparison.Ordinal);
        Assert.Equal(config, Fixtures.Parse(ConfigCodec.ParseServer(serialized)));

        var badBlock = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"maxBlockK\": 16", "\"maxBlockK\": 4", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(badBlock), ConfigErrorCodes.OutOfRange, "$.quicStream.fec.maxBlockK");
        var unknown = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"enabled\": true", "\"enabled\": true, \"unknownKnob\": true", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(unknown), ConfigErrorCodes.UnknownField, "$.quicStream.fec.unknownKnob");
        var udpFec = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"enabled\": true", "\"enabled\": true, \"udpFec\": true", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(udpFec), ConfigErrorCodes.OutOfRange, "$.quicStream.fec.udpFec");
        var tcpOff = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"enabled\": true", "\"enabled\": true, \"tcpFec\": false", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(tcpOff), ConfigErrorCodes.OutOfRange, "$.quicStream.fec.tcpFec");
        var badWindow = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"enabled\": true", "\"enabled\": true, \"flowWindowBytes\": 4194304, \"connectionWindowBytes\": 1048576", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(badWindow), ConfigErrorCodes.OutOfRange, "$.quicStream.fec.connectionWindowBytes");
        var wrongType = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"enabled\": true", "\"enabled\": \"yes\"", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(wrongType), ConfigErrorCodes.InvalidType, "$.quicStream.fec.enabled");
        var badRatio = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"enabled\": true", "\"enabled\": true, \"maxOverheadRatio\": 2", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(badRatio), ConfigErrorCodes.OutOfRange, "$.quicStream.fec.maxOverheadRatio");
        var budgetSection = section.Replace("\"enabled\": true", "\"enabled\": true, \"connectionWindowBytes\": 67108864", StringComparison.Ordinal)
            .Replace("\"allow\": [{ \"cidr\": \"127.0.0.1/32\", \"ports\": [443] }],", "\"allow\": [{ \"cidr\": \"127.0.0.1/32\", \"ports\": [443] }], \"receiveWindowBudgetBytes\": 67108864,");
        Fixtures.AssertParseError(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, budgetSection)), ConfigErrorCodes.OutOfRange, "$.quicStream.fec.connectionWindowBytes");
    }
}
