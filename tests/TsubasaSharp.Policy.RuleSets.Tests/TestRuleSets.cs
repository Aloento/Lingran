using System.Net;
using TsubasaSharp.RuleSets;

namespace TsubasaSharp.Policy.RuleSets.Tests;

public enum RuleSetFixture
{
    Valid,
    UnsupportedVersion,
    AdGuard,
    UnsupportedRegex,
    Corrupt,
}

/// <summary>Reserved-name, programmatically built SRS v5 fixtures shared by adapter tests.</summary>
internal static class TestRuleSets
{
    public const string Id = "fixture-rules";
    public const string Version = "1.0.0";

    private static readonly byte[] ValidPayload = RuleSetTestCodec.Frame(
        RuleSetTestCodec.Default(RuleSetTestCodec.DomainExact("blocked.example")));

    private static readonly byte[] UnsupportedVersionPayload = CreateUnsupportedVersionPayload();
    private static readonly byte[] AdGuardPayload = RuleSetTestCodec.Frame(
        RuleSetTestCodec.Default(RuleSetTestCodec.AdGuard(
            RuleSetTestCodec.AdGuardStored("adguard.example", floating: false, terminal: 0))));
    private static readonly byte[] UnsupportedRegexPayload = RuleSetTestCodec.Frame(
        RuleSetTestCodec.Default(RuleSetTestCodec.DomainRegex("(?=a)a")));
    private static readonly byte[] CorruptPayload = [0x53, 0x52, 0x53, 0x05];

    public static byte[] Payload(RuleSetFixture fixture) => fixture switch
    {
        RuleSetFixture.Valid => (byte[])ValidPayload.Clone(),
        RuleSetFixture.UnsupportedVersion => (byte[])UnsupportedVersionPayload.Clone(),
        RuleSetFixture.AdGuard => (byte[])AdGuardPayload.Clone(),
        RuleSetFixture.UnsupportedRegex => (byte[])UnsupportedRegexPayload.Clone(),
        RuleSetFixture.Corrupt => (byte[])CorruptPayload.Clone(),
        _ => throw new ArgumentOutOfRangeException(nameof(fixture)),
    };

    public static RuleSetAsset Asset(RuleSetFixture fixture = RuleSetFixture.Valid, string version = Version) =>
        new(Id, version, Payload(fixture));

    public static RuleSetCatalog Catalog(RuleSetFixture fixture = RuleSetFixture.Valid) => new([Asset(fixture)], RuleSetLimits.Default);

    public static FlowFacts Facts(string? domain)
    {
        FlowFactsBuilder builder = new();
        if (domain is not null)
        {
            builder.SetExplicitRequestDomain(domain);
        }

        return builder.Build();
    }

    public static FlowFactsBuilder FullFactsBuilder() => new FlowFactsBuilder()
        .SetExplicitRequestDomain("blocked.example")
        .SetDestinationAddress("203.0.113.10")
        .SetSourceAddress("192.0.2.5")
        .SetDestinationPort(443)
        .SetSourcePort(53000)
        .SetTransport(TransportProtocol.Tcp)
        .SetApplicationProtocol(ApplicationProtocol.Tls)
        .SetProcessName("fixture-process")
        .SetPackageName("fixture.package")
        .SetNetworkType(NetworkType.Wifi)
        .SetWifiSsid("fixture-ssid")
        .SetInterfaceName("fixture-interface")
        .AddInterfaceAddress(IPAddress.Parse("192.0.2.25"), "fixture-interface");

    private static byte[] CreateUnsupportedVersionPayload()
    {
        byte[] payload = (byte[])ValidPayload.Clone();
        payload[3] = 4;
        return payload;
    }
}
