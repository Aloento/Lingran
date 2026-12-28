using System.Net;
using System.Text;
using static TsubasaSharp.V1.RuleSets.Tests.SrsTestCodec;

namespace TsubasaSharp.V1.RuleSets.Tests;

public class DecodeAndMatchTests
{
    private static CompiledRuleSet Load(params byte[][] rules) => SrsV5.Load(Frame(rules));

    [Fact]
    public void EmptyRuleSet_IsNotMatched()
    {
        CompiledRuleSet set = SrsV5.Load(FrameRaw(Raw()));
        Assert.Empty(set.Rules);
        Assert.Equal((byte)5, CompiledRuleSet.FormatVersion);
        Assert.Equal(0, set.Statistics.RuleCount);
        RuleSetMatchResult result = set.Match(new MatchFacts());
        Assert.Equal(MatchOutcome.NotMatched, result.Outcome);
        Assert.Null(result.RuleIndex);
        Assert.Equal(0, result.SkippedRules);
    }

    [Theory]
    [InlineData(true, false, MatchOutcome.NotMatched)]
    [InlineData(false, true, MatchOutcome.Matched)]
    public void EmptyDefaultRule_MatchesAnyFacts_InvertFlipsIt(bool inverted, bool expected, MatchOutcome outcome)
    {
        byte[] rule = inverted ? DefaultInverted() : Default();
        CompiledRuleSet set = Load(rule);
        RuleSetMatchResult result = set.Match(new MatchFacts());
        Assert.Equal(outcome, result.Outcome);
        Assert.Equal(expected, result.IsMatched);
        Assert.Equal(expected ? 0 : null, result.RuleIndex);
    }

    [Fact]
    public void EmptyLogicalRules_FollowBooleanIdentities()
    {
        Assert.Equal(MatchOutcome.Matched, Load(LogicalAnd()).Match(new MatchFacts()).Outcome);
        Assert.Equal(MatchOutcome.NotMatched, Load(LogicalOr()).Match(new MatchFacts()).Outcome);
        Assert.Equal(MatchOutcome.Matched, Load(Logical(false, true)).Match(new MatchFacts()).Outcome);
        Assert.Equal(MatchOutcome.NotMatched, Load(Logical(true, true)).Match(new MatchFacts()).Outcome);
        Assert.Equal(MatchOutcome.Matched, Load(LogicalOr(Default())).Match(new MatchFacts()).Outcome);
    }

    private static MatchFacts AllFacts() => new()
    {
        Domain = "www.Example.COM.",
        SourceAddress = IPAddress.Parse("10.0.0.5"),
        DestinationAddress = IPAddress.Parse("2001:db8::5"),
        SourcePort = 1234,
        DestinationPort = 443,
        QueryType = 1,
        Network = "TCP",
        ProcessName = "app.exe",
        ProcessPath = "C:\\bin\\app.exe",
        PackageName = "org.example.test",
        WifiSsid = "Home",
        WifiBssid = "aa:bb:cc:dd:ee:ff",
        NetworkType = NetworkType.Wifi,
        NetworkIsExpensive = true,
        NetworkIsConstrained = true,
        InterfaceAddresses = new Dictionary<NetworkType, IReadOnlyList<IPAddress>>
        {
            [NetworkType.Wifi] = new[] { IPAddress.Parse("2001:db8:1::1") },
        },
        DefaultInterfaceAddresses = new[] { IPAddress.Parse("10.1.0.9") },
    };

    private static byte[][] AllItems() =>
    [
        DomainSuffix("example.com"),
        DomainKeyword("ample"),
        DomainRegex(@"^www\."),
        SourceIpCidr("10.0.0.0/24"),
        IpCidr("2001:db8::/32"),
        SourcePort(1234),
        SourcePortRange("1200:1300"),
        Port(443),
        PortRange("400:500"),
        QueryType(1),
        Network("tcp"),
        ProcessName("app.exe"),
        ProcessPath("C:\\bin\\app.exe"),
        PackageName("org.example.test"),
        WifiSsid("Home"),
        WifiBssid("AA:BB:CC:DD:EE:FF"),
        ProcessPathRegex(@"app\.exe$"),
        PackageNameRegex(@"^org\.example\."),
        NetworkType(0),
        NetworkIsExpensive,
        NetworkIsConstrained,
        InterfaceAddresses((NetworkType.Wifi, ["2001:db8::/32"])),
        DefaultInterfaceAddresses("10.1.0.0/16"),
    ];

    [Fact]
    public void AllV5ConditionFamilies_DecodeAndMatchTogether()
    {
        CompiledRuleSet set = Load(Default(AllItems()));
        CompiledRule rule = Assert.Single(set.Rules);
        Assert.Equal(RuleKind.Default, rule.Kind);
        Assert.False(rule.IsInverted);
        Assert.Equal(0, rule.ChildCount);
        Assert.Equal(18, rule.ConditionGroupCount);
        Assert.Equal(3, set.Statistics.Regexes);
        Assert.Equal(1, set.Statistics.MatcherKeys);
        Assert.True(set.Statistics.Strings >= 10);
        Assert.True(set.Statistics.SetEntries > 8);
        Assert.Equal(new RuleSetMatchResult(MatchOutcome.Matched, 0, 0), set.Match(AllFacts()));
    }

    [Fact]
    public void AllV5ConditionFamilies_MissingOrWrongFacts_CauseSkipOrMismatch()
    {
        CompiledRuleSet set = Load(Default(AllItems()));
        Assert.Equal(MatchOutcome.Skipped, set.Rules[0].Match(new MatchFacts()));

        // Each required fact family moves the result away from Matched when absent.
        MatchFacts[] missing =
        [
            new MatchFacts { Domain = null, SourceAddress = AllFacts().SourceAddress, DestinationAddress = AllFacts().DestinationAddress, SourcePort = 1234, DestinationPort = 443, QueryType = 1, Network = "tcp", ProcessName = "app.exe", ProcessPath = "C:\\bin\\app.exe", PackageName = "org.example.test", WifiSsid = "Home", WifiBssid = "aa:bb:cc:dd:ee:ff", NetworkType = NetworkType.Wifi, NetworkIsExpensive = true, NetworkIsConstrained = true, InterfaceAddresses = AllFacts().InterfaceAddresses, DefaultInterfaceAddresses = AllFacts().DefaultInterfaceAddresses },
            new MatchFacts { Domain = "www.example.com", DestinationAddress = AllFacts().DestinationAddress, SourcePort = 1234, DestinationPort = 443, QueryType = 1, Network = "tcp", ProcessName = "app.exe", ProcessPath = "C:\\bin\\app.exe", PackageName = "org.example.test", WifiSsid = "Home", WifiBssid = "aa:bb:cc:dd:ee:ff", NetworkType = NetworkType.Wifi, NetworkIsExpensive = true, NetworkIsConstrained = true, InterfaceAddresses = AllFacts().InterfaceAddresses, DefaultInterfaceAddresses = AllFacts().DefaultInterfaceAddresses },
            new MatchFacts { Domain = "www.example.com", SourceAddress = AllFacts().SourceAddress, SourcePort = 1234, DestinationPort = 443, QueryType = 1, Network = "tcp", ProcessName = "app.exe", ProcessPath = "C:\\bin\\app.exe", PackageName = "org.example.test", WifiSsid = "Home", WifiBssid = "aa:bb:cc:dd:ee:ff", NetworkType = NetworkType.Wifi, NetworkIsExpensive = true, NetworkIsConstrained = true, InterfaceAddresses = AllFacts().InterfaceAddresses, DefaultInterfaceAddresses = AllFacts().DefaultInterfaceAddresses },
            new MatchFacts { Domain = "www.example.com", SourceAddress = AllFacts().SourceAddress, DestinationAddress = AllFacts().DestinationAddress, DestinationPort = 443, QueryType = 1, Network = "tcp", ProcessName = "app.exe", ProcessPath = "C:\\bin\\app.exe", PackageName = "org.example.test", WifiSsid = "Home", WifiBssid = "aa:bb:cc:dd:ee:ff", NetworkType = NetworkType.Wifi, NetworkIsExpensive = true, NetworkIsConstrained = true, InterfaceAddresses = AllFacts().InterfaceAddresses, DefaultInterfaceAddresses = AllFacts().DefaultInterfaceAddresses },
            new MatchFacts { Domain = "www.example.com", SourceAddress = AllFacts().SourceAddress, DestinationAddress = AllFacts().DestinationAddress, SourcePort = 1234, QueryType = 1, Network = "tcp", ProcessName = "app.exe", ProcessPath = "C:\\bin\\app.exe", PackageName = "org.example.test", WifiSsid = "Home", WifiBssid = "aa:bb:cc:dd:ee:ff", NetworkType = NetworkType.Wifi, NetworkIsExpensive = true, NetworkIsConstrained = true, InterfaceAddresses = AllFacts().InterfaceAddresses, DefaultInterfaceAddresses = AllFacts().DefaultInterfaceAddresses },
        ];
        // Domain and destination CIDR are one OR group. With Domain missing, a matching destination CIDR
        // already proves the group true; conversely the domain proves the group true without a destination.
        Assert.Equal(MatchOutcome.Matched, set.Rules[0].Match(missing[0]));
        Assert.Equal(MatchOutcome.Skipped, set.Rules[0].Match(missing[1]));
        Assert.Equal(MatchOutcome.Matched, set.Rules[0].Match(missing[2]));
        Assert.Equal(MatchOutcome.Skipped, set.Rules[0].Match(missing[3]));
        Assert.Equal(MatchOutcome.Skipped, set.Rules[0].Match(missing[4]));

        MatchFacts portWrong = CloneWith(AllFacts(), destinationPort: 8443);
        Assert.Equal(MatchOutcome.NotMatched, set.Rules[0].Match(portWrong));
        MatchFacts regexWrong = CloneWith(AllFacts(), processPath: "C:\\bin\\other.exe");
        Assert.Equal(MatchOutcome.NotMatched, set.Rules[0].Match(regexWrong));
        MatchFacts bssidWrong = CloneWith(AllFacts(), bssid: "00:11:22:33:44:55");
        Assert.Equal(MatchOutcome.NotMatched, set.Rules[0].Match(bssidWrong));
    }

    private static MatchFacts CloneWith(MatchFacts f, int? destinationPort = null, string? processPath = null, string? bssid = null) => new()
    {
        Domain = f.Domain,
        SourceAddress = f.SourceAddress,
        DestinationAddress = f.DestinationAddress,
        SourcePort = f.SourcePort,
        DestinationPort = destinationPort ?? f.DestinationPort,
        QueryType = f.QueryType,
        Network = f.Network,
        ProcessName = f.ProcessName,
        ProcessPath = processPath ?? f.ProcessPath,
        PackageName = f.PackageName,
        WifiSsid = f.WifiSsid,
        WifiBssid = bssid ?? f.WifiBssid,
        NetworkType = f.NetworkType,
        NetworkIsExpensive = f.NetworkIsExpensive,
        NetworkIsConstrained = f.NetworkIsConstrained,
        InterfaceAddresses = f.InterfaceAddresses,
        DefaultInterfaceAddresses = f.DefaultInterfaceAddresses,
    };

    [Fact]
    public void DomainExactSemantics_IdnTrailingDotCaseAndBoundaries()
    {
        CompiledRuleSet exact = Load(Default(DomainExact("example.com")));
        Assert.Equal(MatchOutcome.Matched, exact.Rules[0].Match(new MatchFacts { Domain = "example.com" }));
        Assert.Equal(MatchOutcome.Matched, exact.Rules[0].Match(new MatchFacts { Domain = "EXAMPLE.COM." }));
        Assert.Equal(MatchOutcome.NotMatched, exact.Rules[0].Match(new MatchFacts { Domain = "sub.example.com" }));
        Assert.Equal(MatchOutcome.NotMatched, exact.Rules[0].Match(new MatchFacts { Domain = "badexample.test" }));
        Assert.Equal(MatchOutcome.Skipped, exact.Rules[0].Match(new MatchFacts()));
        Assert.Equal(MatchOutcome.Skipped, exact.Rules[0].Match(new MatchFacts { Domain = "bad..example" }));
        Assert.Equal(MatchOutcome.Skipped, exact.Rules[0].Match(new MatchFacts { Domain = "example.com.." }));

        CompiledRuleSet idn = Load(Default(DomainExact("xn--bcher-kva.example")));
        Assert.Equal(MatchOutcome.Matched, idn.Rules[0].Match(new MatchFacts { Domain = "bücher.example" }));
        Assert.Equal(MatchOutcome.Matched, idn.Rules[0].Match(new MatchFacts { Domain = "BÜCHER.EXAMPLE." }));
        Assert.Equal(MatchOutcome.Matched, idn.Rules[0].Match(new MatchFacts { Domain = "XN--BCHER-KVA.example" }));

        CompiledRuleSet inverted = Load(DefaultInverted(DomainExact("example.com")));
        Assert.Equal(MatchOutcome.Matched, inverted.Rules[0].Match(new MatchFacts { Domain = "other.test" }));
        Assert.Equal(MatchOutcome.NotMatched, inverted.Rules[0].Match(new MatchFacts { Domain = "example.com" }));
        Assert.Equal(MatchOutcome.Skipped, inverted.Rules[0].Match(new MatchFacts()));
        Assert.Equal(MatchOutcome.Skipped, inverted.Rules[0].Match(new MatchFacts { Domain = "bad..name" }));
    }

    [Fact]
    public void DomainSuffixSemantics_LabelBoundariesAndStrictDotVariant()
    {
        CompiledRuleSet suffix = Load(Default(DomainSuffix("example.com")));
        Assert.Equal(MatchOutcome.Matched, suffix.Rules[0].Match(new MatchFacts { Domain = "example.com" }));
        Assert.Equal(MatchOutcome.Matched, suffix.Rules[0].Match(new MatchFacts { Domain = "a.b.EXAMPLE.com." }));
        Assert.Equal(MatchOutcome.NotMatched, suffix.Rules[0].Match(new MatchFacts { Domain = "badexample.test" }));
        Assert.Equal(MatchOutcome.NotMatched, suffix.Rules[0].Match(new MatchFacts { Domain = "example.test.invalid" }));
        Assert.Equal(MatchOutcome.NotMatched, suffix.Rules[0].Match(new MatchFacts { Domain = "xexample.test" }));

        CompiledRuleSet idnSuffix = Load(Default(DomainSuffix("xn--bcher-kva.example")));
        Assert.Equal(MatchOutcome.Matched, idnSuffix.Rules[0].Match(new MatchFacts { Domain = "www.bücher.example." }));
        Assert.Equal(MatchOutcome.NotMatched, idnSuffix.Rules[0].Match(new MatchFacts { Domain = "badexample.example" }));

        CompiledRuleSet strict = Load(Default(DomainStrictSuffix("test")));
        Assert.Equal(MatchOutcome.NotMatched, strict.Rules[0].Match(new MatchFacts { Domain = "test" }));
        Assert.Equal(MatchOutcome.Matched, strict.Rules[0].Match(new MatchFacts { Domain = "www.test" }));
        Assert.Equal(MatchOutcome.Matched, strict.Rules[0].Match(new MatchFacts { Domain = "a.b.TEST." }));
        Assert.Equal(MatchOutcome.NotMatched, strict.Rules[0].Match(new MatchFacts { Domain = "xtest" }));
        Assert.Equal(MatchOutcome.NotMatched, strict.Rules[0].Match(new MatchFacts { Domain = "test.invalid" }));
    }

    [Fact]
    public void DomainMatcher_MixedExactAndSuffixKeys_AndKeywordRegex()
    {
        CompiledRuleSet set = Load(Default(DomainKeys(
            Encoding.ASCII.GetBytes("tset.a"),
            Encoding.ASCII.GetBytes("tset.b\n"))));
        Assert.Equal(MatchOutcome.Matched, set.Rules[0].Match(new MatchFacts { Domain = "a.test" }));
        Assert.Equal(MatchOutcome.NotMatched, set.Rules[0].Match(new MatchFacts { Domain = "x.a.test" }));
        Assert.Equal(MatchOutcome.Matched, set.Rules[0].Match(new MatchFacts { Domain = "b.test" }));
        Assert.Equal(MatchOutcome.Matched, set.Rules[0].Match(new MatchFacts { Domain = "x.y.b.test" }));
        Assert.Equal(MatchOutcome.NotMatched, set.Rules[0].Match(new MatchFacts { Domain = "xb.test" }));

        CompiledRuleSet keyword = Load(Default(DomainKeyword("GOO")));
        Assert.Equal(MatchOutcome.Matched, keyword.Rules[0].Match(new MatchFacts { Domain = "google.test" }));
        Assert.Equal(MatchOutcome.Matched, keyword.Rules[0].Match(new MatchFacts { Domain = "X.GOO" }));
        Assert.Equal(MatchOutcome.NotMatched, keyword.Rules[0].Match(new MatchFacts { Domain = "example.com" }));

        CompiledRuleSet regex = Load(Default(DomainRegex(@"^www\..*\.test$")));
        Assert.Equal(MatchOutcome.Matched, regex.Rules[0].Match(new MatchFacts { Domain = "WWW.foo.test." }));
        Assert.Equal(MatchOutcome.NotMatched, regex.Rules[0].Match(new MatchFacts { Domain = "foo.test" }));
    }

    [Fact]
    public void DomainOrIpGroup_UnknownAndFalseCombineAsThreeValuedOr()
    {
        CompiledRuleSet set = Load(Default(DomainExact("example.com"), IpCidr("10.0.0.0/8")));
        Assert.Equal(MatchOutcome.Matched, set.Rules[0].Match(new MatchFacts { Domain = "example.com" }));
        Assert.Equal(MatchOutcome.Matched, set.Rules[0].Match(new MatchFacts { DestinationAddress = IPAddress.Parse("10.1.2.3") }));
        Assert.Equal(MatchOutcome.Matched, set.Rules[0].Match(new MatchFacts { Domain = "bad..name", DestinationAddress = IPAddress.Parse("10.1.2.3") }));
        Assert.Equal(MatchOutcome.NotMatched, set.Rules[0].Match(new MatchFacts { Domain = "other.test", DestinationAddress = IPAddress.Parse("192.0.2.1") }));
        Assert.Equal(MatchOutcome.Skipped, set.Rules[0].Match(new MatchFacts { Domain = "other.test" }));
        Assert.Equal(MatchOutcome.Skipped, set.Rules[0].Match(new MatchFacts { DestinationAddress = IPAddress.Parse("192.0.2.1") }));
        Assert.Equal(MatchOutcome.Skipped, set.Rules[0].Match(new MatchFacts()));
    }

    [Fact]
    public void IpCidrSemantics_IPv4IPv6AndMappedNormalization()
    {
        CompiledRuleSet v4 = Load(Default(SourceIpCidr("192.168.1.0/24")));
        Assert.Equal(MatchOutcome.Matched, v4.Rules[0].Match(new MatchFacts { SourceAddress = IPAddress.Parse("192.168.1.42") }));
        Assert.Equal(MatchOutcome.Matched, v4.Rules[0].Match(new MatchFacts { SourceAddress = IPAddress.Parse("::ffff:192.168.1.42") }));
        Assert.Equal(MatchOutcome.NotMatched, v4.Rules[0].Match(new MatchFacts { SourceAddress = IPAddress.Parse("198.51.100.42") }));
        Assert.Equal(MatchOutcome.Skipped, v4.Rules[0].Match(new MatchFacts()));

        CompiledRuleSet v6 = Load(Default(IpCidr("2001:db8::/32")));
        Assert.Equal(MatchOutcome.Matched, v6.Rules[0].Match(new MatchFacts { DestinationAddress = IPAddress.Parse("2001:db8:abcd::1") }));
        Assert.Equal(MatchOutcome.NotMatched, v6.Rules[0].Match(new MatchFacts { DestinationAddress = IPAddress.Parse("2001:db9::1") }));
        Assert.Equal(MatchOutcome.Skipped, v6.Rules[0].Match(new MatchFacts { SourceAddress = IPAddress.Parse("2001:db8::1") }));

        CompiledRuleSet mappedRule = Load(Default(IpCidr("::ffff:10.0.0.0/120")));
        Assert.Equal(MatchOutcome.Matched, mappedRule.Rules[0].Match(new MatchFacts { DestinationAddress = IPAddress.Parse("10.0.0.99") }));
        Assert.Equal(MatchOutcome.Matched, mappedRule.Rules[0].Match(new MatchFacts { DestinationAddress = IPAddress.Parse("::ffff:10.0.0.99") }));
        Assert.Equal(MatchOutcome.NotMatched, mappedRule.Rules[0].Match(new MatchFacts { DestinationAddress = IPAddress.Parse("10.0.1.1") }));

        CompiledRuleSet v4Rule = Load(Default(IpCidr("10.0.0.0/8")));
        Assert.Equal(MatchOutcome.Matched, v4Rule.Rules[0].Match(new MatchFacts { DestinationAddress = IPAddress.Parse("::ffff:10.9.8.7") }));

        CompiledRuleSet sourceOnly = Load(Default(SourceIpCidr("10.0.0.0/8")));
        Assert.Equal(MatchOutcome.Matched, sourceOnly.Rules[0].Match(new MatchFacts { SourceAddress = IPAddress.Parse("10.0.0.1") }));
    }

    [Fact]
    public void PortsAndQueryTypeSemantics()
    {
        CompiledRuleSet set = Load(Default(
            SourcePort(80, 443), SourcePortRange("100:200"),
            Port(53), PortRange("8000:8080", ":25", "1000:")));
        CompiledRule rule = set.Rules[0];
        MatchFacts Match(int sp, int dp) => new() { SourcePort = sp, DestinationPort = dp };
        Assert.Equal(MatchOutcome.Matched, rule.Match(Match(80, 25)));
        Assert.Equal(MatchOutcome.Matched, rule.Match(Match(150, 8080)));
        Assert.Equal(MatchOutcome.Matched, rule.Match(Match(443, 2000)));
        Assert.Equal(MatchOutcome.NotMatched, rule.Match(Match(90, 443)));
        Assert.Equal(MatchOutcome.NotMatched, rule.Match(Match(443, 26)));
        Assert.Equal(MatchOutcome.Skipped, rule.Match(new MatchFacts { SourcePort = 443 }));
        Assert.Equal(MatchOutcome.Skipped, rule.Match(Match(443, 70000)));
        Assert.Equal(MatchOutcome.Skipped, rule.Match(Match(-1, 25)));

        CompiledRuleSet query = Load(Default(QueryType(1, 65, 32768)));
        Assert.Equal(MatchOutcome.Matched, query.Rules[0].Match(new MatchFacts { QueryType = 65 }));
        Assert.Equal(MatchOutcome.NotMatched, query.Rules[0].Match(new MatchFacts { QueryType = 28 }));
        Assert.Equal(MatchOutcome.Skipped, query.Rules[0].Match(new MatchFacts()));
    }

    [Fact]
    public void EmptyListItems_DoNotConstrain()
    {
        CompiledRuleSet set = Load(Default(
            SourcePort(), Port(), SourcePortRange(), PortRange(), QueryType(), Network(),
            DomainExact(), DomainKeyword(), ProcessName(), ProcessPathRegex(), PackageNameRegex(),
            WifiSsid(), NetworkType()));
        CompiledRule rule = Assert.Single(set.Rules);
        Assert.Equal(0, rule.ConditionGroupCount);
        Assert.Equal(MatchOutcome.Matched, rule.Match(new MatchFacts()));
    }

    [Theory]
    [InlineData("tcp", MatchOutcome.Matched)]
    [InlineData("UDP", MatchOutcome.Skipped)]
    [InlineData("icmp", MatchOutcome.Skipped)]
    public void NetworkSemantics(string network, MatchOutcome expected)
    {
        CompiledRuleSet tcp = Load(Default(Network("tcp")));
        Assert.Equal(expected == MatchOutcome.Matched ? MatchOutcome.Matched : MatchOutcome.NotMatched,
            tcp.Rules[0].Match(new MatchFacts { Network = network }));
        Assert.Equal(MatchOutcome.Skipped, tcp.Rules[0].Match(new MatchFacts()));
    }

    [Fact]
    public void LegacyV1ToV4FilesAreRejected()
    {
        foreach (byte version in new byte[] { 1, 2, 3, 4, 0, 6, 255 })
        {
            RuleSetFormatException ex = Assert.Throws<RuleSetFormatException>(() => SrsV5.Load(FrameRaw(Raw(), version)));
            Assert.Equal(RuleSetErrorCode.UnsupportedVersion, ex.Code);
        }
    }
}
