using System.Net.Sockets;
using TsubasaSharp.KernelGateway;
using Xunit;

namespace TsubasaSharp.KernelGateway.Tests;

public sealed class KernelGatewayPlannerTests
{
    internal static KernelGatewayNetworks Networks(bool ipv6 = true, bool clientToClient = false,
        string[]? allowed = null, string[]? clients = null)
    {
        allowed ??= ipv6 ? ["203.0.113.0/24", "2001:db8:100::/48"] : ["203.0.113.0/24"];
        clients ??= ipv6 ? ["10.111.222.0/24", "fd74:7375:6261::/64"] : ["10.111.222.0/24"];
        return new KernelGatewayNetworks
        {
            AllowedNetworks = allowed.Select(KernelGatewayCidr.Parse).ToArray(),
            ClientNetworks = clients.Select(KernelGatewayCidr.Parse).ToArray(),
            LocalAddresses = ipv6 ? [System.Net.IPAddress.Parse("10.111.222.2"), System.Net.IPAddress.Parse("fd74:7375:6261::2")]
                : [System.Net.IPAddress.Parse("10.111.222.2")],
            EnableIpv6 = ipv6,
            ClientToClient = clientToClient,
        };
    }

    internal static KernelGatewayJournal Journal(KernelGatewaySettings? settings = null)
    {
        KernelGatewayNetworks networks = Networks();
        KernelGatewayPlan plan = KernelGatewayPlanner.Plan(settings ?? new KernelGatewaySettings(), networks,
            KernelGatewayPlanner.PlanSysctls(networks, "0", "0"));
        return new KernelGatewayJournal
        {
            TransactionId = Guid.NewGuid().ToString("N"),
            CreatedAtUtc = new DateTimeOffset(2026, 12, 27, 12, 34, 56, TimeSpan.Zero),
            InterfaceName = plan.InterfaceName,
            NftTableName = plan.NftTableName,
            OwnershipMarker = plan.OwnershipMarker,
            RouteTable = plan.RouteTable,
            RulePriority = plan.RulePriority,
            UdpFullCone = plan.UdpFullCone,
            Sysctls = plan.Sysctls,
            Rules = plan.Rules,
            Routes = plan.Routes,
            FirewallRules = plan.FirewallRules,
        };
    }

    [Fact]
    public void Plan_Default_OwnsRulesRoutesFirewallAndInetTable()
    {
        KernelGatewayNetworks networks = Networks();
        KernelGatewayPlan plan = KernelGatewayPlanner.Plan(new KernelGatewaySettings(), networks,
            KernelGatewayPlanner.PlanSysctls(networks, "0", "0"));

        Assert.Equal("tsubasa_gw_tsubasa0", plan.NftTableName);
        Assert.Equal("tsubasa-gateway:tsubasa_gw_tsubasa0", plan.OwnershipMarker);
        Assert.Equal(65000, plan.RouteTable);
        Assert.Equal(100, plan.RulePriority);
        Assert.False(plan.UdpFullCone);
        Assert.Equal(2, plan.Rules.Count);
        Assert.Equal(2, plan.Routes.Count);
        Assert.Equal(4, plan.FirewallRules.Count);
        Assert.Contains(plan.FirewallRules, r => r is { Family: AddressFamily.InterNetwork, Direction: "in" });
        Assert.Contains(plan.FirewallRules, r => r is { Family: AddressFamily.InterNetworkV6, Direction: "out" });
        Assert.Contains("ip saddr { 10.111.222.0/24 } ip daddr { 203.0.113.0/24 } accept", plan.NftScript);
        Assert.Contains("ip6 saddr { fd74:7375:6261::/64 } ip6 daddr { 2001:db8:100::/48 } accept", plan.NftScript);
        Assert.Contains("ct state established,related accept", plan.NftScript);
        Assert.True(plan.NftScript.IndexOf("ct state established,related accept", StringComparison.Ordinal) <
            plan.NftScript.IndexOf("ip saddr { 10.111.222.0/24 } ip daddr { 10.111.222.0/24 } drop", StringComparison.Ordinal));
        Assert.Contains("ip saddr { 10.111.222.0/24 } ip daddr { 10.111.222.0/24 } drop", plan.NftScript);
        Assert.Contains("oifname != \"tsubasa0\" oifname != \"lo\" masquerade", plan.NftScript);
        Assert.Contains("iifname \"tsubasa0\" counter drop comment \"tsubasa-gateway:tsubasa_gw_tsubasa0\"", plan.NftScript);
        Assert.DoesNotContain("udp_fullcone", plan.NftScript);
        Assert.Equal(2, plan.Sysctls.Count);
        Assert.All(plan.Sysctls, change => Assert.True(change.Changed));
        Assert.Equal("1", plan.Sysctls[0].AppliedValue);
    }

    [Fact]
    public void Plan_DisableIpv6_OmitsFamilyRoutesRulesFirewallAndNftRules()
    {
        KernelGatewayNetworks networks = Networks(ipv6: false);
        IReadOnlyList<KernelGatewaySysctlChange> sysctls = KernelGatewayPlanner.PlanSysctls(networks, "1", null);
        KernelGatewayPlan plan = KernelGatewayPlanner.Plan(new KernelGatewaySettings(), networks, sysctls);

        Assert.False(plan.EnableIpv6);
        Assert.Single(plan.Rules);
        Assert.Equal(AddressFamily.InterNetwork, plan.Rules[0].Family);
        Assert.Single(plan.Routes);
        Assert.Equal(2, plan.FirewallRules.Count);
        Assert.All(plan.FirewallRules, rule => Assert.Equal(AddressFamily.InterNetwork, rule.Family));
        Assert.DoesNotContain("ip6 ", plan.NftScript);
        Assert.DoesNotContain("fd74:", plan.NftScript);
        Assert.Single(plan.Sysctls);
        Assert.False(plan.Sysctls[0].Changed);
    }

    [Fact]
    public void Plan_ClientToClient_ChangesOnlyForwardPolicy()
    {
        KernelGatewayNetworks blocked = Networks(clientToClient: false);
        KernelGatewayNetworks allowed = Networks(clientToClient: true);
        KernelGatewayPlan deniedPlan = KernelGatewayPlanner.Plan(new KernelGatewaySettings(), blocked, KernelGatewayPlanner.PlanSysctls(blocked, "0", "0"));
        KernelGatewayPlan allowedPlan = KernelGatewayPlanner.Plan(new KernelGatewaySettings(), allowed, KernelGatewayPlanner.PlanSysctls(allowed, "0", "0"));

        Assert.Contains("ip saddr { 10.111.222.0/24 } ip daddr { 10.111.222.0/24 } drop", deniedPlan.NftScript);
        Assert.Contains("ip6 saddr { fd74:7375:6261::/64 } ip6 daddr { fd74:7375:6261::/64 } drop", deniedPlan.NftScript);
        Assert.DoesNotContain("ip daddr { 10.111.222.0/24 } drop", allowedPlan.NftScript);
        Assert.DoesNotContain("ip6 daddr { fd74:7375:6261::/64 } drop", allowedPlan.NftScript);
        Assert.Contains("ip saddr { 10.111.222.0/24 } ip daddr { 203.0.113.0/24, 10.111.222.0/24 } accept", allowedPlan.NftScript);
        Assert.Equal(allowedPlan.Rules, deniedPlan.Rules);
        Assert.Equal(allowedPlan.Routes, deniedPlan.Routes);
        Assert.Equal(allowedPlan.FirewallRules, deniedPlan.FirewallRules);
    }

    [Fact]
    public void Plan_UdpFullCone_AddsConntrackBackedDynamicMapAndBidirectionalDnat()
    {
        KernelGatewayNetworks networks = Networks();
        var plan = KernelGatewayPlanner.Plan(new KernelGatewaySettings { UdpFullCone = true }, networks,
            KernelGatewayPlanner.PlanSysctls(networks, "0", "0"));

        Assert.True(plan.UdpFullCone);
        Assert.Contains("map udp_fullcone {", plan.NftScript);
        Assert.Contains("type inet_service : ipv4_addr . inet_service;", plan.NftScript);
        Assert.Contains("timeout 2h;", plan.NftScript);
        Assert.Contains("fib daddr type local dnat ip to udp dport map @udp_fullcone", plan.NftScript);
        Assert.DoesNotContain("udp dport @udp_fullcone", plan.NftScript);
        Assert.Contains("update @udp_fullcone { udp sport : ct original ip saddr . ct original proto-src }", plan.NftScript);
        Assert.Contains("type filter hook postrouting priority srcnat + 1; policy accept;", plan.NftScript);
    }

    [Fact]
    public void Plan_UdpFullCone_RequiresIpv4ClientNetwork()
    {
        KernelGatewayNetworks networks = Networks(clients: ["fd74:7375:6261::/64"]);
        var plan = KernelGatewayPlanner.Plan(new KernelGatewaySettings { UdpFullCone = true }, networks,
            KernelGatewayPlanner.PlanSysctls(networks, "0", "0"));

        Assert.False(plan.UdpFullCone);
        Assert.DoesNotContain("udp_fullcone", plan.NftScript);
    }

    [Fact]
    public void Plan_DeduplicatesNetworksAndIgnoresDisabledIpv6WhenBuildingSets()
    {
        KernelGatewayNetworks networks = Networks(ipv6: true,
            allowed: ["203.0.113.0/24", "203.0.113.0/24", "2001:db8:100::/48"],
            clients: ["10.111.222.0/24", "10.111.222.0/24"]);
        KernelGatewayPlan plan = KernelGatewayPlanner.Plan(new KernelGatewaySettings(), networks,
            KernelGatewayPlanner.PlanSysctls(networks, "0", "0"));

        Assert.Single(plan.Rules);
        Assert.Equal(AddressFamily.InterNetwork, plan.Rules[0].Family);
        Assert.Single(plan.Routes);
        Assert.Contains("ip daddr { 203.0.113.0/24 } accept", plan.NftScript);
        Assert.DoesNotContain("203.0.113.0/24, 203.0.113.0/24", plan.NftScript);
    }

    [Fact]
    public void PlanSysctls_PreservesPriorValuesAndRejectsUnknownOrMissingKernelState()
    {
        KernelGatewayNetworks networks = Networks();
        IReadOnlyList<KernelGatewaySysctlChange> changes = KernelGatewayPlanner.PlanSysctls(networks, " 1\n", "0\n");
        Assert.Equal("1", changes[0].PreviousValue);
        Assert.False(changes[0].Changed);
        Assert.Equal("0", changes[1].PreviousValue);
        Assert.True(changes[1].Changed);
        Assert.Equal("1", changes[1].AppliedValue);

        KernelGatewayException invalid = Assert.Throws<KernelGatewayException>(() => KernelGatewayPlanner.PlanSysctls(networks, "2", "0"));
        Assert.Contains("unsupported value", invalid.Message);
        KernelGatewayException missing = Assert.Throws<KernelGatewayException>(() => KernelGatewayPlanner.PlanSysctls(networks, "0", null));
        Assert.Contains("net.ipv6.conf.all.forwarding is unavailable", missing.Message);
    }

    [Fact]
    public void NamesAndSettings_ValidateStrictly()
    {
        Assert.Equal("tsubasa_gw_tsubasa_0", KernelGatewayPlanner.GetNftTableName("Tsubasa-0"));
        Assert.Equal("tsubasa-gateway:tsubasa_gw_tsubasa_0", KernelGatewayPlanner.GetOwnershipMarker("tsubasa_gw_tsubasa_0"));
        Assert.Throws<ArgumentException>(() => KernelGatewayPlanner.GetNftTableName("-bad"));
        Assert.Throws<ArgumentException>(() => KernelGatewayPlanner.GetOwnershipMarker(""));
        Assert.True(KernelGatewaySettings.IsValidInterfaceName("tsubasa0"));
        Assert.True(KernelGatewaySettings.IsValidInterfaceName("a.1-b_2"));
        Assert.False(KernelGatewaySettings.IsValidInterfaceName(""));
        Assert.False(KernelGatewaySettings.IsValidInterfaceName("-tun0"));
        Assert.False(KernelGatewaySettings.IsValidInterfaceName("a" + new string('x', 15)));
        Assert.False(KernelGatewaySettings.IsValidInterfaceName("tun0:1"));
        Assert.True(KernelGatewaySettings.IsValidRouteTable(65000));
        Assert.True(KernelGatewaySettings.IsValidRouteTable(2_000_000_000));
        Assert.False(KernelGatewaySettings.IsValidRouteTable(0));
        Assert.False(KernelGatewaySettings.IsValidRouteTable(253));
        Assert.False(KernelGatewaySettings.IsValidRouteTable(254));
        Assert.False(KernelGatewaySettings.IsValidRouteTable(255));
        Assert.False(KernelGatewaySettings.IsValidRouteTable(2_000_000_001));
        Assert.True(KernelGatewaySettings.IsValidRulePriority(1));
        Assert.True(KernelGatewaySettings.IsValidRulePriority(32765));
        Assert.False(KernelGatewaySettings.IsValidRulePriority(0));
        Assert.False(KernelGatewaySettings.IsValidRulePriority(32766));
        Assert.Throws<ArgumentException>(() => new KernelGatewaySettings { InterfaceName = "-bad" }.Validate());
        Assert.Throws<ArgumentException>(() => new KernelGatewaySettings { RouteTable = 253 }.Validate());
        Assert.Throws<ArgumentException>(() => new KernelGatewaySettings { RulePriority = 0 }.Validate());
        Assert.Throws<ArgumentException>(() => new KernelGatewaySettings { JournalPath = " " }.Validate());
        Assert.Throws<ArgumentException>(() => new KernelGatewaySettings { JournalPath = "a\nb" }.Validate());
        Assert.Throws<ArgumentException>(() => KernelGatewayPlanner.Plan(new KernelGatewaySettings { RouteTable = 253 }, Networks(),
            KernelGatewayPlanner.PlanSysctls(Networks(), "0", "0")));
    }

    [Fact]
    public void CommandArgs_TargetOnlyTheConfiguredTableInterfaceAndMarker()
    {
        Assert.Equal(["link", "set", "dev", "tsubasa0", "up"], KernelGatewayPlanner.BuildLinkUpArgs("tsubasa0"));
        Assert.Equal(["route", "add", "10.111.222.0/24", "dev", "tsubasa0", "table", "65000"],
            KernelGatewayPlanner.BuildRouteAddArgs(new KernelGatewayRouteSpec(AddressFamily.InterNetwork, "10.111.222.0/24", 65000), "tsubasa0"));
        Assert.Equal(["-6", "route", "flush", "table", "65000"], KernelGatewayPlanner.BuildRouteFlushArgs(AddressFamily.InterNetworkV6, 65000));
        Assert.Equal(["route", "flush", "table", "65000"], KernelGatewayPlanner.BuildRouteFlushArgs(AddressFamily.InterNetwork, 65000));
        Assert.Equal(["-6", "-j", "route", "show", "table", "65000"], KernelGatewayPlanner.BuildRouteShowArgs(AddressFamily.InterNetworkV6, 65000));
        var rule = new KernelGatewayRuleSpec(AddressFamily.InterNetwork, "10.111.222.0/24", 100, 65000);
        Assert.Equal(["rule", "add", "priority", "100", "to", "10.111.222.0/24", "lookup", "65000"], KernelGatewayPlanner.BuildRuleAddArgs(rule));
        Assert.Equal(["rule", "del", "priority", "100", "to", "10.111.222.0/24", "lookup", "65000"], KernelGatewayPlanner.BuildRuleDeleteArgs(rule));
        Assert.Equal(["-6", "-j", "rule", "show"], KernelGatewayPlanner.BuildRuleShowArgs(AddressFamily.InterNetworkV6));
        Assert.Equal("iptables", KernelGatewayPlanner.GetFirewallExecutable(AddressFamily.InterNetwork));
        Assert.Equal("ip6tables", KernelGatewayPlanner.GetFirewallExecutable(AddressFamily.InterNetworkV6));
        Assert.Throws<ArgumentOutOfRangeException>(() => KernelGatewayPlanner.GetFirewallExecutable((AddressFamily)99));
        Assert.Throws<ArgumentException>(() => KernelGatewayPlanner.BuildLinkUpArgs("-bad"));
    }

    [Fact]
    public void FirewallArgs_UsePositionOnlyForInsertNeverForCheckOrDelete()
    {
        var rule = new KernelGatewayFirewallRuleSpec(AddressFamily.InterNetwork, "tsubasa0", "in");
        const string marker = "tsubasa-gateway:owned";
        string[] common = ["-w", "FORWARD", "-i", "tsubasa0", "-m", "comment", "--comment", marker, "-j", "ACCEPT"];

        string[] insert = KernelGatewayPlanner.BuildFirewallRuleArgs(rule, marker).ToArray();
        Assert.Equal(["-w", "-I", "FORWARD", "1", .. common[2..]], insert);
        string[] check = KernelGatewayPlanner.BuildFirewallRuleArgs(rule, marker, check: true).ToArray();
        Assert.Equal(["-w", "-C", .. common[1..]], check);
        Assert.DoesNotContain("1", check);
        string[] delete = KernelGatewayPlanner.BuildFirewallRuleArgs(rule, marker, delete: true).ToArray();
        Assert.Equal(["-w", "-D", .. common[1..]], delete);
        Assert.DoesNotContain("1", delete);

        var outgoing6 = new KernelGatewayFirewallRuleSpec(AddressFamily.InterNetworkV6, "tsubasa0", "out");
        Assert.Equal(["-w", "-I", "FORWARD", "1", "-o", "tsubasa0", "-m", "comment", "--comment", marker, "-j", "ACCEPT"],
            KernelGatewayPlanner.BuildFirewallRuleArgs(outgoing6, marker));
        Assert.Throws<ArgumentException>(() => KernelGatewayPlanner.BuildFirewallRuleArgs(rule, marker, delete: true, check: true));
        Assert.Throws<ArgumentException>(() => KernelGatewayPlanner.BuildFirewallRuleArgs(rule with { Direction = "both" }, marker));
        Assert.Throws<ArgumentException>(() => KernelGatewayPlanner.BuildFirewallRuleArgs(rule, " "));
        Assert.Throws<ArgumentException>(() => KernelGatewayPlanner.BuildFirewallRuleArgs(rule with { InterfaceName = "-bad" }, marker));
    }

    [Fact]
    public void Networks_PreserveSpecialPurposeDestinationBlocksAndExplicitOverrides()
    {
        KernelGatewayNetworks networks = Networks(allowed: ["203.0.113.0/24", "127.0.0.0/8", "169.254.169.0/24"]);
        Assert.True(networks.ContainsClientNetwork(System.Net.IPAddress.Parse("10.111.222.5")));
        Assert.False(networks.ContainsClientNetwork(System.Net.IPAddress.Parse("10.111.223.5")));
        Assert.True(networks.IsAllowedDestination(System.Net.IPAddress.Parse("203.0.113.1")));
        Assert.False(networks.IsBlockedDestination(System.Net.IPAddress.Parse("203.0.113.1")));
        Assert.True(networks.IsBlockedDestination(System.Net.IPAddress.Parse("10.111.222.5")));
        Assert.True(networks.IsBlockedDestination(System.Net.IPAddress.Parse("169.254.1.1")));
        Assert.False(networks.IsBlockedDestination(System.Net.IPAddress.Parse("169.254.169.1")));
        Assert.False(networks.IsBlockedDestination(System.Net.IPAddress.Parse("127.0.0.1")));
        Assert.True(networks.IsBlockedDestination(System.Net.IPAddress.Parse("0.1.2.3")));
        Assert.True(networks.IsBlockedDestination(System.Net.IPAddress.Parse("240.0.0.1")));
        Assert.True(networks.IsBlockedDestination(System.Net.IPAddress.Parse("255.255.255.255")));
        Assert.True(networks.IsBlockedDestination(System.Net.IPAddress.Parse("::1")));
        Assert.True(networks.IsBlockedDestination(System.Net.IPAddress.Parse("ff02::1")));
        Assert.False(networks.IsBlockedDestination(System.Net.IPAddress.Parse("2001:db8:100::1")));

        KernelGatewayNetworks defaultRoute = Networks(ipv6: false, allowed: ["0.0.0.0/0"], clients: ["10.111.222.0/24"]);
        Assert.True(defaultRoute.IsBlockedDestination(System.Net.IPAddress.Parse("127.0.0.1")));
        Assert.Throws<ArgumentException>(() => (networks with { AllowedNetworks = [] }).Validate());
        Assert.Throws<ArgumentException>(() => (networks with { ClientNetworks = [] }).Validate());
        Assert.Throws<ArgumentNullException>(() => (networks with { AllowedNetworks = null! }).Validate());
    }

    [Fact]
    public void Networks_KernelClientGatePreservesPolicyAndAdmitsFullConeRepliesToKernel()
    {
        var remote = System.Net.IPAddress.Parse("10.250.2.2");
        var allowed = System.Net.IPAddress.Parse("203.0.113.7");
        var client = System.Net.IPAddress.Parse("10.111.222.5");
        var blocked = System.Net.IPAddress.Parse("169.254.1.1");
        var remote6 = System.Net.IPAddress.Parse("2001:db8:999::1");
        KernelGatewayNetworks strict = Networks();
        Assert.True(strict.IsKernelClientDestinationAllowed(allowed, false));
        Assert.False(strict.IsKernelClientDestinationAllowed(remote, false));
        Assert.False(strict.IsKernelClientDestinationAllowed(client, false));
        Assert.False(strict.IsKernelClientDestinationAllowed(blocked, true));
        Assert.False(strict.IsKernelClientDestinationAllowed(remote6, true));

        Assert.True(strict.IsKernelClientDestinationAllowed(remote, true));
        KernelGatewayNetworks c2c = Networks(clientToClient: true);
        Assert.True(c2c.IsKernelClientDestinationAllowed(client, false));
        Assert.False(c2c.IsKernelClientDestinationAllowed(remote, false));

        KernelGatewayNetworks defaultRoute = Networks(ipv6: false, allowed: ["0.0.0.0/0"]);
        Assert.True(defaultRoute.IsKernelClientDestinationAllowed(remote, false));
        Assert.False(defaultRoute.IsKernelClientDestinationAllowed(blocked, true));
        Assert.False(defaultRoute.IsKernelClientDestinationAllowed(System.Net.IPAddress.Parse("127.0.0.1"), true));
    }
}
