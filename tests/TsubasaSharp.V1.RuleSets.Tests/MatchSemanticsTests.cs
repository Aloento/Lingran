using System.Net;
using System.Text;
using static TsubasaSharp.V1.RuleSets.Tests.SrsTestCodec;

namespace TsubasaSharp.V1.RuleSets.Tests;

public class MatchSemanticsTests
{
    private static CompiledRuleSet Load(params byte[][] rules) => SrsV5.Load(Frame(rules));

    [Fact]
    public void ProcessPackageWifiAndNetworkFacts_HaveDefinedCaseSemantics()
    {
        CompiledRuleSet proc = Load(Default(ProcessName("app.exe"), ProcessPath("C:\\bin\\app.exe")));
        Assert.Equal(MatchOutcome.Matched, proc.Rules[0].Match(new MatchFacts { ProcessName = "app.exe", ProcessPath = "C:\\bin\\app.exe" }));
        Assert.Equal(MatchOutcome.NotMatched, proc.Rules[0].Match(new MatchFacts { ProcessName = "APP.EXE", ProcessPath = "C:\\bin\\app.exe" }));
        Assert.Equal(MatchOutcome.NotMatched, proc.Rules[0].Match(new MatchFacts { ProcessName = "app.exe", ProcessPath = "c:\\bin\\app.exe" }));
        Assert.Equal(MatchOutcome.Skipped, proc.Rules[0].Match(new MatchFacts { ProcessName = "app.exe" }));

        CompiledRuleSet regex = Load(Default(ProcessPathRegex(@"\.exe$"), PackageNameRegex(@"^org\.example\.")));
        Assert.Equal(MatchOutcome.Matched, regex.Rules[0].Match(new MatchFacts { ProcessPath = "C:\\x\\a.exe", PackageName = "org.example.tool" }));
        Assert.Equal(MatchOutcome.NotMatched, regex.Rules[0].Match(new MatchFacts { ProcessPath = "C:\\x\\a.EXE", PackageName = "org.example.tool" }));
        Assert.Equal(MatchOutcome.NotMatched, regex.Rules[0].Match(new MatchFacts { ProcessPath = "C:\\x\\a.exe", PackageName = "org.other.tool" }));
        Assert.Equal(MatchOutcome.Skipped, regex.Rules[0].Match(new MatchFacts { ProcessPath = "C:\\x\\a.exe" }));

        CompiledRuleSet package = Load(Default(PackageName("org.example.test")));
        Assert.Equal(MatchOutcome.Matched, package.Rules[0].Match(new MatchFacts { PackageName = "org.example.test" }));
        Assert.Equal(MatchOutcome.NotMatched, package.Rules[0].Match(new MatchFacts { PackageName = "ORG.EXAMPLE.TEST" }));
        Assert.Equal(MatchOutcome.Skipped, package.Rules[0].Match(new MatchFacts()));

        CompiledRuleSet wifi = Load(Default(WifiSsid("Home"), WifiBssid("AA:BB:CC:DD:EE:FF")));
        Assert.Equal(MatchOutcome.Matched, wifi.Rules[0].Match(new MatchFacts { WifiSsid = "Home", WifiBssid = "aa:bb:cc:dd:ee:ff" }));
        Assert.Equal(MatchOutcome.NotMatched, wifi.Rules[0].Match(new MatchFacts { WifiSsid = "home", WifiBssid = "aa:bb:cc:dd:ee:ff" }));
        Assert.Equal(MatchOutcome.NotMatched, wifi.Rules[0].Match(new MatchFacts { WifiSsid = "Home", WifiBssid = "AA-BB-CC-DD-EE-FF" }));
        Assert.Equal(MatchOutcome.Skipped, wifi.Rules[0].Match(new MatchFacts { WifiSsid = "Home" }));

        CompiledRuleSet types = Load(Default(NetworkType(0, 2)));
        Assert.Equal(MatchOutcome.Matched, types.Rules[0].Match(new MatchFacts { NetworkType = NetworkType.Wifi }));
        Assert.Equal(MatchOutcome.Matched, types.Rules[0].Match(new MatchFacts { NetworkType = NetworkType.Ethernet }));
        Assert.Equal(MatchOutcome.NotMatched, types.Rules[0].Match(new MatchFacts { NetworkType = NetworkType.Cellular }));
        Assert.Equal(MatchOutcome.Skipped, types.Rules[0].Match(new MatchFacts()));

        CompiledRuleSet flags = Load(Default(NetworkIsExpensive, NetworkIsConstrained));
        Assert.Equal(MatchOutcome.Matched, flags.Rules[0].Match(new MatchFacts { NetworkIsExpensive = true, NetworkIsConstrained = true }));
        Assert.Equal(MatchOutcome.NotMatched, flags.Rules[0].Match(new MatchFacts { NetworkIsExpensive = false, NetworkIsConstrained = true }));
        Assert.Equal(MatchOutcome.NotMatched, flags.Rules[0].Match(new MatchFacts { NetworkIsExpensive = true, NetworkIsConstrained = false }));
        Assert.Equal(MatchOutcome.Skipped, flags.Rules[0].Match(new MatchFacts { NetworkIsExpensive = true }));

        CompiledRuleSet notExpensive = Load(DefaultInverted(NetworkIsExpensive));
        Assert.Equal(MatchOutcome.Matched, notExpensive.Rules[0].Match(new MatchFacts { NetworkIsExpensive = false }));
        Assert.Equal(MatchOutcome.NotMatched, notExpensive.Rules[0].Match(new MatchFacts { NetworkIsExpensive = true }));
        Assert.Equal(MatchOutcome.Skipped, notExpensive.Rules[0].Match(new MatchFacts()));
    }

    [Fact]
    public void InterfaceAddresses_MapLookupAndDefaultInterfaces()
    {
        CompiledRuleSet wifi = Load(Default(InterfaceAddresses((NetworkType.Wifi, ["2001:db8::/32"]))));
        IReadOnlyDictionary<NetworkType, IReadOnlyList<IPAddress>> Wifi(params string[] addresses) => new Dictionary<NetworkType, IReadOnlyList<IPAddress>>
        {
            [NetworkType.Wifi] = addresses.Select(IPAddress.Parse).ToArray(),
        };
        Assert.Equal(MatchOutcome.Matched, wifi.Rules[0].Match(new MatchFacts { InterfaceAddresses = Wifi("2001:db8::1") }));
        Assert.Equal(MatchOutcome.Matched, wifi.Rules[0].Match(new MatchFacts { InterfaceAddresses = Wifi("::ffff:192.0.2.1", "2001:db8:1::1") }));
        Assert.Equal(MatchOutcome.NotMatched, wifi.Rules[0].Match(new MatchFacts { InterfaceAddresses = Wifi("2001:db9::1") }));
        Assert.Equal(MatchOutcome.NotMatched, wifi.Rules[0].Match(new MatchFacts { InterfaceAddresses = Wifi() }));
        Assert.Equal(MatchOutcome.Skipped, wifi.Rules[0].Match(new MatchFacts()));
        Assert.Equal(MatchOutcome.Skipped, wifi.Rules[0].Match(new MatchFacts { InterfaceAddresses = new Dictionary<NetworkType, IReadOnlyList<IPAddress>> { [NetworkType.Ethernet] = [IPAddress.Parse("2001:db8::1")] } }));

        CompiledRuleSet either = Load(Default(InterfaceAddresses(
            (NetworkType.Wifi, ["2001:db8:1::/48"]),
            (NetworkType.Ethernet, ["10.0.0.0/8"]))));
        IReadOnlyDictionary<NetworkType, IReadOnlyList<IPAddress>> Both(string wifiAddress) => new Dictionary<NetworkType, IReadOnlyList<IPAddress>>
        {
            [NetworkType.Wifi] = [IPAddress.Parse(wifiAddress)],
            [NetworkType.Ethernet] = [IPAddress.Parse("192.0.2.5")],
        };
        Assert.Equal(MatchOutcome.Matched, either.Rules[0].Match(new MatchFacts { InterfaceAddresses = Both("2001:db8:1::2") }));
        Assert.Equal(MatchOutcome.NotMatched, either.Rules[0].Match(new MatchFacts { InterfaceAddresses = Both("2001:db8:2::2") }));
        Assert.Equal(MatchOutcome.Skipped, either.Rules[0].Match(new MatchFacts { InterfaceAddresses = new Dictionary<NetworkType, IReadOnlyList<IPAddress>> { [NetworkType.Wifi] = [IPAddress.Parse("2001:db8:2::2")] } }));

        CompiledRuleSet defaultIf = Load(Default(DefaultInterfaceAddresses("10.1.0.0/16")));
        Assert.Equal(MatchOutcome.Matched, defaultIf.Rules[0].Match(new MatchFacts { DefaultInterfaceAddresses = [IPAddress.Parse("10.1.99.1")] }));
        Assert.Equal(MatchOutcome.Matched, defaultIf.Rules[0].Match(new MatchFacts { DefaultInterfaceAddresses = [IPAddress.Parse("192.0.2.1"), IPAddress.Parse("::ffff:10.1.3.4")] }));
        Assert.Equal(MatchOutcome.NotMatched, defaultIf.Rules[0].Match(new MatchFacts { DefaultInterfaceAddresses = [IPAddress.Parse("10.2.0.1")] }));
        Assert.Equal(MatchOutcome.NotMatched, defaultIf.Rules[0].Match(new MatchFacts { DefaultInterfaceAddresses = Array.Empty<IPAddress>() }));
        Assert.Equal(MatchOutcome.Skipped, defaultIf.Rules[0].Match(new MatchFacts()));

        // Host bits in a wire prefix are not allowed to leak into matching: 192.168.1.1/24 means .0/24.
        byte[] unmasked = Cat([22], Varint(1), Varint(4), [192, 168, 1, 1], [24]);
        CompiledRuleSet manual = Load(Cat([0], unmasked, [0xFF, 0]));
        Assert.Equal(MatchOutcome.Matched, manual.Rules[0].Match(new MatchFacts { DefaultInterfaceAddresses = [IPAddress.Parse("192.168.1.200")] }));
        Assert.Equal(MatchOutcome.NotMatched, manual.Rules[0].Match(new MatchFacts { DefaultInterfaceAddresses = [IPAddress.Parse("192.168.0.200")] }));
    }

    [Fact]
    public void LogicalAndOr_ThreeValuedNestingAndInversion()
    {
        byte[] domain = Default(DomainExact("example.com"));
        byte[] port = Default(Port(443));
        byte[] and = LogicalAnd(domain, port);
        CompiledRuleSet set = Load(and);
        CompiledRule rule = Assert.Single(set.Rules);
        Assert.Equal(RuleKind.LogicalAnd, rule.Kind);
        Assert.Equal(2, rule.ChildCount);
        Assert.Equal(1, set.Statistics.LogicalRuleCount);
        Assert.Equal(1, set.Statistics.MaxObservedDepth);
        Assert.Equal(MatchOutcome.Matched, rule.Match(new MatchFacts { Domain = "example.com", DestinationPort = 443 }));
        Assert.Equal(MatchOutcome.NotMatched, rule.Match(new MatchFacts { Domain = "example.com", DestinationPort = 80 }));
        // A missing destination port leaves AND unknown; an explicit false port above makes it false.
        Assert.Equal(MatchOutcome.Skipped, rule.Match(new MatchFacts { Domain = "example.com" }));

        CompiledRuleSet or = Load(LogicalOr(domain, port));
        Assert.Equal(MatchOutcome.Matched, or.Rules[0].Match(new MatchFacts { Domain = "example.com" }));
        Assert.Equal(MatchOutcome.Matched, or.Rules[0].Match(new MatchFacts { DestinationPort = 443 }));
        Assert.Equal(MatchOutcome.Skipped, or.Rules[0].Match(new MatchFacts()));
        Assert.Equal(MatchOutcome.NotMatched, or.Rules[0].Match(new MatchFacts { Domain = "other.test", DestinationPort = 80 }));

        CompiledRuleSet unknownOr = Load(LogicalOr(domain, port));
        Assert.Equal(MatchOutcome.Skipped, unknownOr.Rules[0].Match(new MatchFacts { Domain = "other.test" }));
        // The matching domain proves OR true even though the other branch is honestly false.
        Assert.Equal(MatchOutcome.Matched, unknownOr.Rules[0].Match(new MatchFacts { Domain = "example.com", DestinationPort = 80, DestinationAddress = null }));
        // Domain missing (unknown) OR port false -> unknown -> Skipped, not NotMatched.
        Assert.Equal(MatchOutcome.Skipped, unknownOr.Rules[0].Match(new MatchFacts { DestinationPort = 80 }));

        CompiledRuleSet invertedAnd = Load(Logical( true, true, domain, port));
        Assert.Equal(MatchOutcome.NotMatched, invertedAnd.Rules[0].Match(new MatchFacts { Domain = "example.com", DestinationPort = 443 }));
        Assert.Equal(MatchOutcome.Matched, invertedAnd.Rules[0].Match(new MatchFacts { Domain = "example.com", DestinationPort = 80 }));
        Assert.Equal(MatchOutcome.Skipped, invertedAnd.Rules[0].Match(new MatchFacts { Domain = "example.com" }));

        // Nested: (domain AND (port 443 OR package tool)) AND NOT? Keep it symmetric to check depth 2.
        byte[] nested = LogicalAnd(domain, LogicalOr(port, Default(PackageName("org.example.tool"))));
        CompiledRuleSet nestedSet = Load(nested);
        Assert.Equal(2, nestedSet.Statistics.MaxObservedDepth);
        Assert.Equal(3, nestedSet.Statistics.DefaultRuleCount);
        Assert.Equal(2, nestedSet.Statistics.LogicalRuleCount);
        Assert.Equal(5, nestedSet.Statistics.RuleCount);
        Assert.Equal(MatchOutcome.Matched, nestedSet.Rules[0].Match(new MatchFacts { Domain = "example.com", PackageName = "org.example.tool" }));
        Assert.Equal(MatchOutcome.Matched, nestedSet.Rules[0].Match(new MatchFacts { Domain = "example.com", DestinationPort = 80, PackageName = "org.example.tool" }));
        Assert.Equal(MatchOutcome.Matched, nestedSet.Rules[0].Match(new MatchFacts { Domain = "example.com", DestinationPort = 443, PackageName = "org.example.tool" }));
        Assert.Equal(MatchOutcome.NotMatched, nestedSet.Rules[0].Match(new MatchFacts { Domain = "example.com", DestinationPort = 80, PackageName = "org.other" }));
        Assert.Equal(MatchOutcome.Skipped, nestedSet.Rules[0].Match(new MatchFacts { Domain = "example.com", DestinationPort = 80 }));
        Assert.Equal(MatchOutcome.Skipped, nestedSet.Rules[0].Match(new MatchFacts { PackageName = "org.example.tool" }));
    }

    [Fact]
    public void LogicalAnd_FalseWinsOverUnknown_OrTrueWins()
    {
        byte[] missingDomain = Default(DomainExact("example.com"));
        byte[] wrongPort = Default(Port(80));
        CompiledRuleSet and = Load(LogicalAnd(missingDomain, wrongPort));
        Assert.Equal(MatchOutcome.NotMatched, and.Rules[0].Match(new MatchFacts { DestinationPort = 443 }));
        Assert.Equal(MatchOutcome.Skipped, and.Rules[0].Match(new MatchFacts { DestinationPort = 80 }));

        CompiledRuleSet or = Load(LogicalOr(missingDomain, wrongPort));
        Assert.Equal(MatchOutcome.Skipped, or.Rules[0].Match(new MatchFacts { DestinationPort = 443 }));
        Assert.Equal(MatchOutcome.Matched, or.Rules[0].Match(new MatchFacts { DestinationPort = 80 }));
    }

    [Fact]
    public void TopLevelMatch_FirstMatchWins_AndSkippedTracking()
    {
        CompiledRuleSet set = Load(
            Default(DomainExact("a.test")),
            Default(Port(443)),
            Default(DomainExact("b.test")),
            Default(ProcessName("tool.exe")));
        Assert.Equal(4, set.Rules.Count);
        Assert.Equal(1, set.Rules[1].Index);
        Assert.Equal(new RuleSetMatchResult(MatchOutcome.Matched, 2, 1), set.Match(new MatchFacts { Domain = "b.test" }));
        Assert.Equal(new RuleSetMatchResult(MatchOutcome.Skipped, null, 4), set.Match(new MatchFacts()));
        Assert.Equal(new RuleSetMatchResult(MatchOutcome.Matched, 0, 0), set.Match(new MatchFacts { Domain = "a.test" }));
        Assert.Equal(new RuleSetMatchResult(MatchOutcome.NotMatched, null, 0), set.Match(new MatchFacts { Domain = "other.test", DestinationPort = 80, ProcessName = "x" }));
        Assert.Equal(new RuleSetMatchResult(MatchOutcome.Matched, 1, 0), set.Match(new MatchFacts { Domain = "other.test", DestinationPort = 443 }));
    }

    [Fact]
    public void AdGuardMatcher_OwnApproximationOfStoredGlobMarkers()
    {
        byte[] defaultRule = AdGuard(AdGuardStored("example.com", floating: false, 0));
        RuleSetFormatException denied = Assert.Throws<RuleSetFormatException>(() => Load(Default(defaultRule)));
        Assert.Equal(RuleSetErrorCode.UnsupportedFeature, denied.Code);
        Assert.Equal("adguard", denied.Field);

        // Everything below exercises a PROVISIONAL opt-in approximation, not verified v5 semantics.
        RuleSetLimits provisional = RuleSetLimits.Default with { AllowProvisionalAdGuard = true };
        CompiledRuleSet LoadProvisional(params byte[][] rules) => SrsV5.Load(Frame(rules), provisional);

        // 0x08 prefix + reversed hostname + 0x0A: a floating domain suffix on label boundaries.
        byte[] floatingBoundary = AdGuard(AdGuardStored("example.com", floating: true, 0x0A));
        CompiledRuleSet set = LoadProvisional(Default(floatingBoundary));
        Assert.Equal(MatchOutcome.Matched, set.Rules[0].Match(new MatchFacts { Domain = "example.com" }));
        Assert.Equal(MatchOutcome.Matched, set.Rules[0].Match(new MatchFacts { Domain = "sub.EXAMPLE.com." }));
        Assert.Equal(MatchOutcome.Matched, set.Rules[0].Match(new MatchFacts { Domain = "a.b.example.com" }));
        Assert.Equal(MatchOutcome.NotMatched, set.Rules[0].Match(new MatchFacts { Domain = "badexample.test" }));
        // A floating rule may also match the pattern at its left label boundary at the start of a prefix domain.
        Assert.Equal(MatchOutcome.Matched, set.Rules[0].Match(new MatchFacts { Domain = "example.com.evil" }));

        byte[] anchoredBoundary = AdGuard(AdGuardStored("example.com", floating: false, 0x0A));
        CompiledRuleSet anchored = LoadProvisional(Default(anchoredBoundary));
        Assert.Equal(MatchOutcome.Matched, anchored.Rules[0].Match(new MatchFacts { Domain = "example.com" }));
        Assert.Equal(MatchOutcome.Matched, anchored.Rules[0].Match(new MatchFacts { Domain = "sub.example.com" }));
        Assert.Equal(MatchOutcome.NotMatched, anchored.Rules[0].Match(new MatchFacts { Domain = "example.com.evil" }));
        Assert.Equal(MatchOutcome.Skipped, anchored.Rules[0].Match(new MatchFacts()));

        byte[] anchoredExact = AdGuard(AdGuardStored("example.com", floating: false, 0));
        CompiledRuleSet exact = LoadProvisional(Default(anchoredExact));
        Assert.Equal(MatchOutcome.Matched, exact.Rules[0].Match(new MatchFacts { Domain = "example.com" }));
        Assert.Equal(MatchOutcome.NotMatched, exact.Rules[0].Match(new MatchFacts { Domain = "sub.example.com" }));

        byte[] wildcard = AdGuard(AdGuardStored("*.example.com", floating: false, 0x0A));
        CompiledRuleSet glob = LoadProvisional(Default(wildcard));
        Assert.Equal(MatchOutcome.Matched, glob.Rules[0].Match(new MatchFacts { Domain = "www.example.com" }));
        Assert.Equal(MatchOutcome.Matched, glob.Rules[0].Match(new MatchFacts { Domain = "a.b.example.com" }));
        Assert.Equal(MatchOutcome.NotMatched, glob.Rules[0].Match(new MatchFacts { Domain = "example.com" }));
        Assert.Equal(MatchOutcome.NotMatched, glob.Rules[0].Match(new MatchFacts { Domain = "badexample.test" }));

        byte[] free = AdGuard(AdGuardStored("example.com", floating: false, 0x0D));
        CompiledRuleSet freeSet = LoadProvisional(Default(free));
        Assert.Equal(MatchOutcome.Matched, freeSet.Rules[0].Match(new MatchFacts { Domain = "example.com" }));
        Assert.Equal(MatchOutcome.Matched, freeSet.Rules[0].Match(new MatchFacts { Domain = "example.com.evil" }));
    }

    [Fact]
    public void NonBacktrackingRegex_AcceptsLinearAndRejectsUnsupportedConstructs()
    {
        CompiledRuleSet linear = Load(Default(ProcessPathRegex(@"^(a+)+$")));
        string pathological = new string('a', 200_000) + "!";
        long before = GC.GetAllocatedBytesForCurrentThread();
        long started = System.Diagnostics.Stopwatch.GetTimestamp();
        MatchOutcome outcome = linear.Rules[0].Match(new MatchFacts { ProcessPath = pathological });
        TimeSpan elapsed = System.Diagnostics.Stopwatch.GetElapsedTime(started);
        Assert.Equal(MatchOutcome.NotMatched, outcome);
        Assert.True(elapsed < TimeSpan.FromSeconds(2), "Non-backtracking regex took " + elapsed);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(allocated < 2_000_000, "Regex match unexpectedly allocated " + allocated + " bytes");
        Assert.Equal(MatchOutcome.Matched, linear.Rules[0].Match(new MatchFacts { ProcessPath = new string('a', 10_000) }));
        CompiledRuleSet named = Load(Default(DomainRegex(@"(?<name>a)")));
        Assert.Equal(MatchOutcome.Matched, named.Rules[0].Match(new MatchFacts { Domain = "a" }));

        RuleSetFormatException unsupported = Assert.Throws<RuleSetFormatException>(() => Load(Default(DomainRegex(@"(?=example)"))));
        Assert.Equal(RuleSetErrorCode.UnsupportedRegex, unsupported.Code);
        RuleSetFormatException backref = Assert.Throws<RuleSetFormatException>(() => Load(Default(ProcessPathRegex(@"(a)\1"))));
        Assert.Equal(RuleSetErrorCode.UnsupportedRegex, backref.Code);
        RuleSetFormatException invalid = Assert.Throws<RuleSetFormatException>(() => Load(Default(PackageNameRegex(@"("))));
        Assert.Equal(RuleSetErrorCode.InvalidRegex, invalid.Code);
    }
}
