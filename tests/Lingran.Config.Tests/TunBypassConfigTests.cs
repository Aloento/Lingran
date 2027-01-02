using Lingran.Config;

namespace Lingran.Config.Tests;

public sealed class TunBypassConfigTests
{
    private static ClientConfig WithTun(TunConfig tun) => Fixtures.Client() with { Tun = tun };

    [Fact]
    public void Tun_defaults_enable_lan_bypass_and_mtu_1400()
    {
        var tun = new TunConfig();
        Assert.True(tun.BypassLan);
        Assert.Equal(1400, tun.Mtu);
        ClientConfig client = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"tun\": { \"mode\": \"full\", \"includeIpv6\": false }")));
        Assert.True(client.Tun.BypassLan);
        Assert.Equal(1400, client.Tun.Mtu);
        Fixtures.AssertValid(client);
    }

    [Fact]
    public void Tun_bypass_lan_and_mtu_parse_roundtrip_and_are_emitted()
    {
        ClientConfig client = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson,
            "\"tun\": { \"mode\": \"full\", \"includeIpv6\": true, \"bypassLan\": false, \"mtu\": 1280 }")));
        Assert.False(client.Tun.BypassLan);
        Assert.Equal(1280, client.Tun.Mtu);
        Fixtures.AssertValid(client);
        string json = ConfigCodec.Serialize(client);
        Assert.Contains("\"bypassLan\": false", json, StringComparison.Ordinal);
        Assert.Contains("\"mtu\": 1280", json, StringComparison.Ordinal);
        ClientConfig reparsed = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Assert.Equal(client, reparsed);
        Assert.Equal(client.GetHashCode(), reparsed.GetHashCode());
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
    }

    [Theory]
    [InlineData(1279)]
    [InlineData(1501)]
    [InlineData(0)]
    public void Tun_mtu_must_stay_within_the_proxy_tun_range(int mtu)
    {
        Fixtures.AssertSingle(WithTun(new TunConfig { Mode = TunMode.Full, Mtu = mtu }), ConfigErrorCodes.OutOfRange, "$.tun.mtu");
    }

    [Theory]
    [InlineData(1280)]
    [InlineData(1400)]
    [InlineData(1500)]
    public void Tun_mtu_accepts_the_inclusive_bounds(int mtu)
    {
        Fixtures.AssertValid(WithTun(new TunConfig { Mode = TunMode.Full, Mtu = mtu }));
    }

    [Fact]
    public void Tun_bypass_lan_must_be_a_boolean_and_unknown_fields_stay_rejected()
    {
        Fixtures.AssertParseError(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"tun\": { \"mode\": \"full\", \"bypassLan\": \"yes\" }")), ConfigErrorCodes.InvalidType, "$.tun.bypassLan");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"tun\": { \"mode\": \"full\", \"mtu\": \"1400\" }")), ConfigErrorCodes.InvalidType, "$.tun.mtu");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"tun\": { \"mode\": \"full\", \"bypass-lan\": true }")), ConfigErrorCodes.UnknownField, "$.tun.bypass-lan");
    }

    [Fact]
    public void Tun_bypass_lan_participates_in_equality()
    {
        var a = new TunConfig { Mode = TunMode.Full, BypassLan = true };
        var b = new TunConfig { Mode = TunMode.Full, BypassLan = false };
        Assert.NotEqual(a, b);
        Assert.NotEqual(a with { Mtu = 1300 }, a);
    }
}
