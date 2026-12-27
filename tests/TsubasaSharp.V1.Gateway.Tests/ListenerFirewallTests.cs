using System.Net.Sockets;

namespace TsubasaSharp.V1.Gateway.Tests;

public sealed class ListenerFirewallTests
{
    private static readonly DateTimeOffset Now = new(2027, 1, 2, 3, 4, 5, TimeSpan.Zero);

    private static GatewayListenerSpec Spec(
        string id,
        int port,
        GatewayListenerNetwork network = GatewayListenerNetwork.Tcp,
        string? bind = "192.0.2.10",
        string? interfaceName = null,
        GatewayListenerReachability reachability = GatewayListenerReachability.Public,
        bool enabled = true,
        string host = "vpn.example.test")
    {
        string[] hosts = [host];
        GatewayListenerProtocol[] protocols = network == GatewayListenerNetwork.Tcp
            ? [GatewayListenerProtocol.Http1, GatewayListenerProtocol.Http2]
            : [GatewayListenerProtocol.Http3];
        string[] carriers = [network == GatewayListenerNetwork.Tcp ? "tcp" : "udp"];
        return new GatewayListenerSpec(id, bind is null ? null : IPAddress.Parse(bind), interfaceName, port, network,
            protocols, carriers, hosts, new GatewayListenerTls("leaf-2026", hosts), reachability, enabled);
    }

    private static GatewayListenerManifest Manifest(params GatewayListenerSpec[] listeners) =>
        new(new Uri("https://vpn.example.test/"), listeners);

    private static ListenerFirewallPlan Plan(string owner = "edge-1", params GatewayListenerSpec[] listeners) =>
        ListenerFirewallPlanBuilder.Build(Manifest(listeners), owner, null, Now);

    [Fact]
    public void Build_UsesOnlyEnabledNonLoopbackDeclaredPortsAndOwnsItsTable()
    {
        GatewayListenerManifest manifest = Manifest(
            Spec("edge", 9443),
            Spec("disabled", 443, enabled: false),
            Spec("management", 8081, bind: "127.0.0.1", reachability: GatewayListenerReachability.Loopback,
                host: "localhost"));

        ListenerFirewallPlan plan = ListenerFirewallPlanBuilder.Build(manifest, "edge-1", null, Now);

        Assert.Equal("tsubasa_listener_edge-1", plan.TableName);
        Assert.Equal("tsubasa-sharp-listener-v1 owner=edge-1", plan.OwnershipMarker);
        ListenerFirewallRule rule = Assert.Single(plan.Rules);
        Assert.Equal(ListenerFirewallRuleKind.Listener, rule.Kind);
        Assert.False(rule.IsTemporary);
        Assert.Contains("tcp dport 9443 accept", rule.RuleText);
        Assert.Contains("comment \"tsubasa-sharp-listener-v1 listener=edge\"", rule.RuleText);
        Assert.Equal(0, plan.TemporaryRuleCount);
        Assert.Null(plan.NextLeaseExpiry);
        Assert.False(plan.HasIpv6Rules);

        string create = plan.BuildCreateScript();
        Assert.Contains("table inet tsubasa_listener_edge-1 {", create);
        Assert.Contains("comment \"tsubasa-sharp-listener-v1 owner=edge-1\"", create);
        Assert.Contains("chain input {", create);
        Assert.Contains("type filter hook input priority -20; policy accept;", create);
        Assert.DoesNotContain("dport 443", create);
        Assert.DoesNotContain("dport 8081", create);
        Assert.DoesNotContain("disabled", create);

        string replace = plan.BuildReplaceScript();
        Assert.StartsWith("flush chain inet tsubasa_listener_edge-1 input\n", replace);
        Assert.Contains("add rule inet tsubasa_listener_edge-1 input ", replace);
        Assert.DoesNotContain("table inet", replace);
        Assert.Equal(create, ListenerFirewallPlanBuilder.Build(manifest, "edge-1", null, Now).BuildCreateScript());
        Assert.Equal(replace, ListenerFirewallPlanBuilder.Build(manifest, "edge-1", null, Now).BuildReplaceScript());
    }

    [Fact]
    public void Build_RendersIpv4Ipv6WildcardSpecificAddressAndInterfaceRules()
    {
        GatewayListenerManifest manifest = Manifest(
            Spec("v4", 10001, bind: "192.0.2.10"),
            Spec("v4-any", 10002, bind: "0.0.0.0"),
            Spec("v6", 10003, network: GatewayListenerNetwork.Udp, bind: "::"),
            Spec("v6-addr", 10004, network: GatewayListenerNetwork.Udp, bind: "2001:db8::20"),
            Spec("iface", 10005, bind: null, interfaceName: "eth0"),
            Spec("iface-v4", 10006, bind: "192.0.2.30", interfaceName: "eth1"));

        ListenerFirewallPlan plan = ListenerFirewallPlanBuilder.Build(manifest, "edge-2", null, Now);

        string Rule(int port) => plan.Rules.Single(rule => rule.RuleText.Contains(" " + port + " ", StringComparison.Ordinal)).RuleText;
        Assert.StartsWith("ip daddr 192.0.2.10 tcp dport 10001 accept ", Rule(10001));
        Assert.StartsWith("meta nfproto ipv4 tcp dport 10002 accept ", Rule(10002));
        Assert.StartsWith("meta nfproto ipv6 udp dport 10003 accept ", Rule(10003));
        Assert.StartsWith("ip6 daddr 2001:db8::20 udp dport 10004 accept ", Rule(10004));
        Assert.StartsWith("iifname \"eth0\" tcp dport 10005 accept ", Rule(10005));
        Assert.DoesNotContain("ip daddr", Rule(10005));
        Assert.DoesNotContain("ip6 daddr", Rule(10005));
        Assert.DoesNotContain("meta nfproto", Rule(10005));
        Assert.StartsWith("iifname \"eth1\" ip daddr 192.0.2.30 tcp dport 10006 accept ", Rule(10006));
        Assert.True(plan.HasIpv6Rules);
        Assert.False(Plan("v4-only", Spec("v4", 10007)).HasIpv6Rules);
    }

    [Fact]
    public void Build_EscapesNftStringQuotesBackslashesAndCommandCharacters()
    {
        const string interfaceName = "eth\"x\\;$";
        ListenerFirewallPlan plan = Plan("edge-escape",
            Spec("edge", 9444, bind: null, interfaceName: interfaceName));
        string rule = Assert.Single(plan.Rules).RuleText;

        Assert.Contains("iifname \"eth\\\"x\\\\;$\"", rule);
        Assert.Contains("comment \"tsubasa-sharp-listener-v1 listener=edge\"", rule);
        Assert.Equal("\"a\\\"b\\\\c\"", ListenerFirewallNaming.Quote("a\"b\\c"));
        Assert.Throws<ArgumentException>(() => ListenerFirewallNaming.Quote("bad\nname"));
        Assert.Throws<ArgumentException>(() => ListenerFirewallNaming.Quote("bad\0name"));
    }

    [Fact]
    public void Build_AddsTaggedUnexpiredAcmeLeasesOnlyAndExpiresThem()
    {
        var http = new ListenerFirewallLease("acme-http", GatewayAcmeChallengeKind.Http01, null, "eth0", Now.AddMinutes(5));
        var tls = new ListenerFirewallLease("acme-tls", GatewayAcmeChallengeKind.TlsAlpn01, IPAddress.Any, null, Now.AddMinutes(10));
        var expired = new ListenerFirewallLease("acme-old", GatewayAcmeChallengeKind.Http01, null, "eth0", Now.AddSeconds(-1));

        var manifest = new GatewayListenerManifest(null, Array.Empty<GatewayListenerSpec>());
        ListenerFirewallPlan plan = ListenerFirewallPlanBuilder.Build(manifest, "edge-3", [http, tls, expired], Now);

        Assert.Equal(2, plan.Rules.Count);
        Assert.Equal(2, plan.TemporaryRuleCount);
        Assert.Equal(Now.AddMinutes(5), plan.NextLeaseExpiry);
        Assert.True(plan.HasIpv6Rules);
        Assert.All(plan.Rules, static rule => Assert.True(rule.IsTemporary));
        ListenerFirewallRule httpRule = plan.Rules.Single(rule => rule.LeaseId == "acme-http");
        Assert.Equal(ListenerFirewallRuleKind.AcmeHttp01, httpRule.Kind);
        Assert.Contains("iifname \"eth0\" tcp dport 80 accept", httpRule.RuleText);
        Assert.Contains("comment \"tsubasa-sharp-acme-v1 id=acme-http expires=" + http.ExpiresAt.ToUnixTimeSeconds(), httpRule.RuleText);
        ListenerFirewallRule tlsRule = plan.Rules.Single(rule => rule.LeaseId == "acme-tls");
        Assert.Equal(ListenerFirewallRuleKind.AcmeTlsAlpn01, tlsRule.Kind);
        Assert.StartsWith("meta nfproto ipv4 tcp dport 443 accept ", tlsRule.RuleText);
        Assert.DoesNotContain("acme-old", plan.BuildCreateScript());

        ListenerFirewallPlan onlyExpired = ListenerFirewallPlanBuilder.Build(manifest, "edge-3", [expired], Now);
        Assert.Empty(onlyExpired.Rules);
        Assert.Equal(0, onlyExpired.TemporaryRuleCount);
        Assert.Null(onlyExpired.NextLeaseExpiry);
        Assert.DoesNotContain("acme-old", onlyExpired.BuildCreateScript());
    }

    [Fact]
    public void Build_RejectsMalformedOwnerAndUsesValidatedIdentifiersOnly()
    {
        GatewayListenerManifest manifest = Manifest(Spec("edge", 9443));
        Assert.Throws<ArgumentException>(() => ListenerFirewallPlanBuilder.Build(manifest, "edge one", null, Now));
        Assert.Throws<ArgumentException>(() => ListenerFirewallPlanBuilder.Build(manifest, "Edge", null, Now));
        Assert.Throws<ArgumentException>(() => ListenerFirewallPlanBuilder.Build(manifest, "edge;drop", null, Now));

        ListenerFirewallPlan plan = ListenerFirewallPlanBuilder.Build(manifest, "edge_1-a", null, Now);
        Assert.Equal("tsubasa_listener_edge_1-a", plan.TableName);
        Assert.Equal("tsubasa-sharp-listener-v1 owner=edge_1-a", plan.OwnershipMarker);
    }

    [Fact]
    public void Executor_AppliesReplacesRevokesAndPreservesUnrelatedTables()
    {
        var fake = new RecordingNftRunner();
        fake.SeedForeignTable("unrelated_table");
        string unrelatedBefore = fake.TableOutput("unrelated_table")!;
        ListenerFirewallPlan plan = Plan();
        var executor = new ListenerFirewallExecutor(fake, platformSupported: true);

        ListenerFirewallOperationResult first = executor.Apply(plan);
        Assert.Equal(ListenerFirewallOperationStatus.Applied, first.Status);
        Assert.True(first.Succeeded);
        Assert.True(first.TableChanged);
        Assert.True(fake.HasTable(plan.TableName));
        Assert.Equal(plan.Rules.Select(static rule => rule.RuleText), fake.RuleTexts(plan.TableName));
        Assert.Equal(unrelatedBefore, fake.TableOutput("unrelated_table"));
        NftCall[] firstCalls = fake.Calls;
        Assert.Equal(new[] { "--version" }, firstCalls[0].Arguments);
        Assert.Equal(new[] { "list", "table", "inet", plan.TableName }, firstCalls[1].Arguments);
        Assert.True(firstCalls[2].IsScript);
        Assert.StartsWith("table inet " + plan.TableName + " {\n", firstCalls[2].Stdin!);

        int callsAfterFirst = fake.Calls.Length;
        ListenerFirewallOperationResult second = executor.Apply(plan);
        Assert.Equal(ListenerFirewallOperationStatus.Applied, second.Status);
        Assert.Equal(plan.Rules.Count, fake.RuleTexts(plan.TableName).Length);
        NftCall[] allCalls = fake.Calls;
        Assert.True(allCalls.Length > callsAfterFirst);
        Assert.Equal(new[] { "list", "table", "inet", plan.TableName }, allCalls[callsAfterFirst + 1].Arguments);
        Assert.True(allCalls[callsAfterFirst + 2].IsScript);
        Assert.StartsWith("flush chain inet " + plan.TableName + " input\n", allCalls[callsAfterFirst + 2].Stdin!);
        Assert.DoesNotContain("table inet", allCalls[callsAfterFirst + 2].Stdin!);
        Assert.Equal(unrelatedBefore, fake.TableOutput("unrelated_table"));

        ListenerFirewallOperationResult revoked = executor.Revoke(plan);
        Assert.Equal(ListenerFirewallOperationStatus.Removed, revoked.Status);
        Assert.True(revoked.TableChanged);
        Assert.False(fake.HasTable(plan.TableName));
        Assert.Equal(unrelatedBefore, fake.TableOutput("unrelated_table"));
        int deleteCalls = fake.Calls.Count(call => call.Arguments.SequenceEqual(new[]
        {
            "delete", "table", "inet", plan.TableName,
        }));
        Assert.Equal(1, deleteCalls);

        ListenerFirewallOperationResult absent = executor.Revoke(plan);
        Assert.Equal(ListenerFirewallOperationStatus.AlreadyAbsent, absent.Status);
        Assert.True(absent.Succeeded);
        Assert.False(absent.TableChanged);
        Assert.Equal(unrelatedBefore, fake.TableOutput("unrelated_table"));
    }

    [Fact]
    public void Executor_RefusesForeignTableAndNeverDeletesOrFlushesIt()
    {
        var fake = new RecordingNftRunner();
        ListenerFirewallPlan plan = Plan();
        fake.SeedForeignTable(plan.TableName);
        string before = fake.TableOutput(plan.TableName)!;
        var executor = new ListenerFirewallExecutor(fake, platformSupported: true);

        ListenerFirewallOperationResult apply = executor.Apply(plan);
        Assert.Equal(ListenerFirewallOperationStatus.ForeignTable, apply.Status);
        Assert.False(apply.Succeeded);
        Assert.False(apply.TableChanged);
        Assert.Equal(before, fake.TableOutput(plan.TableName));
        Assert.Equal(2, fake.Calls.Length);
        Assert.DoesNotContain(fake.Calls, static call => call.IsScript);

        ListenerFirewallOperationResult revoke = executor.RevokeByOwner(plan.OwnerId);
        Assert.Equal(ListenerFirewallOperationStatus.ForeignTable, revoke.Status);
        Assert.False(revoke.Succeeded);
        Assert.Equal(before, fake.TableOutput(plan.TableName));
        Assert.DoesNotContain(fake.Calls, call => call.Arguments.Length > 0 && call.Arguments[0] == "delete");
        Assert.Equal(4, fake.Calls.Length);
    }

    [Fact]
    public void Executor_RevokeByOwnerWorksWithoutLoadingManifestAndRequiresOwnership()
    {
        var fake = new RecordingNftRunner();
        ListenerFirewallPlan plan = Plan();
        var executor = new ListenerFirewallExecutor(fake, platformSupported: true);
        Assert.Equal(ListenerFirewallOperationStatus.Applied, executor.Apply(plan).Status);

        ListenerFirewallOperationResult revoked = executor.RevokeByOwner(plan.OwnerId);
        Assert.Equal(ListenerFirewallOperationStatus.Removed, revoked.Status);
        Assert.False(fake.HasTable(plan.TableName));

        fake.SeedForeignTable("tsubasa_listener_someone");
        Assert.Equal(ListenerFirewallOperationStatus.ForeignTable, executor.RevokeByOwner("someone").Status);
        Assert.True(fake.HasTable("tsubasa_listener_someone"));
    }

    [Fact]
    public void Executor_UnsupportedPlatformAndUnavailableNftDoNotMutateAnything()
    {
        var unsupportedFake = new RecordingNftRunner();
        ListenerFirewallPlan plan = Plan();
        var unsupported = new ListenerFirewallExecutor(unsupportedFake, platformSupported: false);
        ListenerFirewallOperationResult blocked = unsupported.Apply(plan);
        Assert.Equal(ListenerFirewallOperationStatus.UnsupportedPlatform, blocked.Status);
        Assert.False(blocked.TableChanged);
        Assert.Empty(unsupportedFake.Calls);

        var missingFake = new RecordingNftRunner { NftAvailable = false };
        var missing = new ListenerFirewallExecutor(missingFake, platformSupported: true);
        ListenerFirewallOperationResult unavailable = missing.Apply(plan);
        Assert.Equal(ListenerFirewallOperationStatus.NftUnavailable, unavailable.Status);
        Assert.False(unavailable.TableChanged);
        Assert.Single(missingFake.Calls);
        Assert.Equal(new[] { "--version" }, missingFake.Calls[0].Arguments);

        var badVersion = new RecordingNftRunner { VersionExitCode = 1 };
        var bad = new ListenerFirewallExecutor(badVersion, platformSupported: true);
        Assert.Equal(ListenerFirewallOperationStatus.NftUnavailable, bad.Apply(plan).Status);
        Assert.Single(badVersion.Calls);
        Assert.False(badVersion.HasTable(plan.TableName));
    }

    [Fact]
    public void Executor_MapsPermissionIpv6AndGenericFailuresWithoutAssumingSuccess()
    {
        ListenerFirewallPlan v4Plan = Plan("edge-v4");
        var permissionFake = new RecordingNftRunner { CreateError = "Error: Could not process rule: Operation not permitted" };
        var permission = new ListenerFirewallExecutor(permissionFake, platformSupported: true);
        ListenerFirewallOperationResult denied = permission.Apply(v4Plan);
        Assert.Equal(ListenerFirewallOperationStatus.PermissionDenied, denied.Status);
        Assert.False(denied.TableChanged);
        Assert.False(permissionFake.HasTable(v4Plan.TableName));

        ListenerFirewallPlan v6Plan = Plan("edge-v6", Spec("v6", 10443, bind: "::", network: GatewayListenerNetwork.Udp));
        Assert.True(v6Plan.HasIpv6Rules);
        var ipv6Fake = new RecordingNftRunner { CreateError = "Error: Address family not supported by protocol" };
        var ipv6 = new ListenerFirewallExecutor(ipv6Fake, platformSupported: true);
        Assert.Equal(ListenerFirewallOperationStatus.Ipv6Unavailable, ipv6.Apply(v6Plan).Status);
        Assert.False(ipv6Fake.HasTable(v6Plan.TableName));

        var genericFake = new RecordingNftRunner { CreateError = "Error: Address family not supported by protocol" };
        var generic = new ListenerFirewallExecutor(genericFake, platformSupported: true);
        ListenerFirewallOperationResult notIpv6Plan = generic.Apply(v4Plan);
        Assert.Equal(ListenerFirewallOperationStatus.CommandFailed, notIpv6Plan.Status);
        Assert.False(notIpv6Plan.TableChanged);

        var replaceFake = new RecordingNftRunner();
        var replace = new ListenerFirewallExecutor(replaceFake, platformSupported: true);
        Assert.Equal(ListenerFirewallOperationStatus.Applied, replace.Apply(v4Plan).Status);
        string[] rulesBefore = replaceFake.RuleTexts(v4Plan.TableName);
        replaceFake.ReplaceError = "Error: syntax error, unexpected newline";
        ListenerFirewallOperationResult replaceFailed = replace.Apply(v4Plan);
        Assert.Equal(ListenerFirewallOperationStatus.CommandFailed, replaceFailed.Status);
        Assert.False(replaceFailed.TableChanged);
        Assert.Equal(rulesBefore, replaceFake.RuleTexts(v4Plan.TableName));
    }
}
