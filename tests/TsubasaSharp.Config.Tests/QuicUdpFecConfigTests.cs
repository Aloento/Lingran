using TsubasaSharp.Config;

namespace TsubasaSharp.Config.Tests;

public sealed class QuicUdpFecConfigTests
{
    [Fact]
    public void Client_udp_fec_section_defaults_off_and_roundtrips_when_configured()
    {
        var minimal = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": {}")));
        QuicStreamUdpFecConfig defaults = minimal.QuicStream!.UdpFec;
        Assert.False(defaults.Enabled);
        Assert.Equal(QuicStreamUdpFecMode.Tail, defaults.Mode);
        Assert.Equal(128, defaults.SmallDatagramBytes);
        Assert.Equal(200, defaults.SmallMaxPacketsPerSecond);
        Assert.Equal(0.005, defaults.TailMinLoss);
        Assert.False(defaults.AllowPlainFallback);
        Assert.DoesNotContain("\"udpFec\"", ConfigCodec.Serialize(minimal), StringComparison.Ordinal);

        const string section = """
          "quicStream": {
            "enableDatagrams": true,
            "udpFec": {
              "enabled": true,
              "mode": "tail",
              "smallDatagramBytes": 64,
              "smallMaxPacketsPerSecond": 50,
              "tailMinLoss": 0.01,
              "allowPlainFallback": true
            }
          }
          """;
        var config = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, section)));
        Fixtures.AssertValid(config);
        QuicStreamUdpFecConfig udpFec = config.QuicStream!.UdpFec;
        Assert.True(udpFec.Enabled);
        Assert.Equal(QuicStreamUdpFecMode.Tail, udpFec.Mode);
        Assert.Equal(64, udpFec.SmallDatagramBytes);
        Assert.Equal(50, udpFec.SmallMaxPacketsPerSecond);
        Assert.Equal(0.01, udpFec.TailMinLoss);
        Assert.True(udpFec.AllowPlainFallback);
        string serialized = ConfigCodec.Serialize(config);
        Assert.Contains("\"udpFec\"", serialized, StringComparison.Ordinal);
        Assert.Contains("\"smallDatagramBytes\": 64", serialized, StringComparison.Ordinal);
        var reparsed = Fixtures.Parse(ConfigCodec.ParseClient(serialized));
        Assert.Equal(config, reparsed);
        Assert.Equal(config.GetHashCode(), reparsed.GetHashCode());
        Assert.NotEqual(config, Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson,
            section.Replace("\"enabled\": true", "\"enabled\": false", StringComparison.Ordinal)))));

        var noDatagrams = Fixtures.WithClientField(Fixtures.ClientJson, section.Replace("\"enableDatagrams\": true", "\"enableDatagrams\": false", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseClient(noDatagrams), ConfigErrorCodes.OutOfRange, "$.quicStream.enableDatagrams");
        var disabledNoDatagrams = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, section
            .Replace("\"enableDatagrams\": true", "\"enableDatagrams\": false", StringComparison.Ordinal)
            .Replace("\"enabled\": true", "\"enabled\": false", StringComparison.Ordinal))));
        Assert.False(disabledNoDatagrams.QuicStream!.UdpFec.Enabled);
    }

    [Fact]
    public void Client_udp_fec_rejects_unknown_fields_bad_enums_ranges_and_mode_conflicts()
    {
        const string minimalSection = """
          "quicStream": { "enableDatagrams": true, "udpFec": { "enabled": true } }
          """;
        foreach (string replacement in new[]
                 {
                     "\"mode\": \"block\"",
                     "\"mode\": \"both\"",
                 })
        {
            string section = """
              "quicStream": { "enableDatagrams": true, "udpFec": { "enabled": false, MODE } }
              """.Replace("MODE", replacement, StringComparison.Ordinal);
            Fixtures.AssertParseError(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, section)),
                ConfigErrorCodes.OptionNotAllowed, "$.quicStream.udpFec.mode");
        }
        foreach ((string knob, string expectedPath) in new[]
                 {
                     ("\"mode\": \"garbage\"", "$.quicStream.udpFec.mode"),
                     ("\"smallDatagramBytes\": 1401", "$.quicStream.udpFec.smallDatagramBytes"),
                     ("\"smallMaxPacketsPerSecond\": 0", "$.quicStream.udpFec.smallMaxPacketsPerSecond"),
                     ("\"tailMinLoss\": 0.3", "$.quicStream.udpFec.tailMinLoss"),
                     ("\"unknownKnob\": true", "$.quicStream.udpFec.unknownKnob"),
                     ("\"enabled\": \"yes\"", "$.quicStream.udpFec.enabled"),
                 })
        {
            string section = "\"quicStream\": { \"enableDatagrams\": true, \"udpFec\": { " + knob + " } }";
            string expectedCode = knob.Contains("unknownKnob", StringComparison.Ordinal) ? ConfigErrorCodes.UnknownField
                : knob.Contains("garbage", StringComparison.Ordinal) ? ConfigErrorCodes.InvalidEnum
                : knob.Contains("\"yes\"", StringComparison.Ordinal) ? ConfigErrorCodes.InvalidType
                : ConfigErrorCodes.OutOfRange;
            Fixtures.AssertParseError(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, section)),
                expectedCode, expectedPath);
        }

        string http3 = Fixtures.WithClientField(Fixtures.ClientJson,
            "\"quicStream\": { \"profile\": \"http3Exit\", \"enableDatagrams\": true, \"udpFec\": { \"enabled\": true } }");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(http3), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.udpFec");

        string both = Fixtures.WithClientField(Fixtures.ClientJson,
            "\"quicStream\": { \"enableDatagrams\": true, \"fec\": { \"enabled\": true }, \"udpFec\": { \"enabled\": true } }");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(both), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.udpFec");

        var valid = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, minimalSection)));
        Fixtures.AssertValid(valid);
        Assert.True(valid.QuicStream!.UdpFec.Enabled);
    }

    [Fact]
    public void Server_udp_fec_section_roundtrips_and_rejects_invalid_values_and_combined_profiles()
    {
        const string section = """
          "quicStream": {
            "bind": "0.0.0.0",
            "port": 4433,
            "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
            "udpExit": { "allow": [{ "cidr": "127.0.0.1/32", "ports": [5353] }] },
            "udpFec": { "enabled": true, "mode": "tail", "smallDatagramBytes": 100, "smallMaxPacketsPerSecond": 75, "tailMinLoss": 0.02 }
          }
          """;
        var config = Fixtures.Parse(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, section)));
        Fixtures.AssertValid(config);
        QuicStreamUdpFecConfig udpFec = config.QuicStream!.UdpFec;
        Assert.True(udpFec.Enabled);
        Assert.Equal(100, udpFec.SmallDatagramBytes);
        Assert.Equal(75, udpFec.SmallMaxPacketsPerSecond);
        Assert.Equal(0.02, udpFec.TailMinLoss);
        string serialized = ConfigCodec.Serialize(config);
        Assert.Contains("\"udpFec\"", serialized, StringComparison.Ordinal);
        Assert.Contains("\"mode\": \"tail\"", serialized, StringComparison.Ordinal);
        Assert.Equal(config, Fixtures.Parse(ConfigCodec.ParseServer(serialized)));

        var badSmall = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"smallDatagramBytes\": 100", "\"smallDatagramBytes\": -1", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(badSmall), ConfigErrorCodes.OutOfRange, "$.quicStream.udpFec.smallDatagramBytes");
        var badPps = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"smallMaxPacketsPerSecond\": 75", "\"smallMaxPacketsPerSecond\": 10001", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(badPps), ConfigErrorCodes.OutOfRange, "$.quicStream.udpFec.smallMaxPacketsPerSecond");
        var badLoss = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"tailMinLoss\": 0.02", "\"tailMinLoss\": -0.1", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(badLoss), ConfigErrorCodes.OutOfRange, "$.quicStream.udpFec.tailMinLoss");
        var badMode = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"mode\": \"tail\"", "\"mode\": \"both\"", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(badMode), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.udpFec.mode");
        var unknown = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"enabled\": true", "\"enabled\": true, \"unknownKnob\": true", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(unknown), ConfigErrorCodes.UnknownField, "$.quicStream.udpFec.unknownKnob");
        var wrongType = Fixtures.WithServerField(Fixtures.ServerJson, section.Replace("\"smallDatagramBytes\": 100", "\"smallDatagramBytes\": \"100\"", StringComparison.Ordinal));
        Fixtures.AssertParseError(ConfigCodec.ParseServer(wrongType), ConfigErrorCodes.InvalidType, "$.quicStream.udpFec.smallDatagramBytes");

        string combined = section.Replace("\"udpFec\":", "\"fec\": { \"enabled\": true }, \"udpFec\":", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, combined)), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.udpFec");

        string http3 = section.Replace("\"port\": 4433", "\"port\": 443, \"profile\": \"http3Exit\"", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, http3)), ConfigErrorCodes.OptionNotAllowed, "$.quicStream.udpFec");
    }
}
