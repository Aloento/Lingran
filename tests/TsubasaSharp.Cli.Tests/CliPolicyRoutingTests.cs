using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using TsubasaSharp.ClientHost;
using TsubasaSharp.ClientHost.Tests;
using TsubasaSharp.Config;
using TsubasaSharp.Dns;
using TsubasaSharp.Policy;

namespace TsubasaSharp.Cli.Tests;

public sealed class CliPolicyRoutingTests
{
    private static JsonObject Rule(string id, JsonObject match, string action, string? pool = null)
    {
        var rule = new JsonObject { ["id"] = id, ["match"] = match, ["action"] = action };
        if (pool is not null)
            rule["pool"] = pool;
        return rule;
    }

    private static JsonObject PolicyDocument()
    {
        JsonObject document = CliTestConfig.TwoNodes();
        document["policy"] = new JsonObject
        {
            ["defaultPool"] = "primary",
            ["ruleSetIds"] = new JsonArray("airlane-private"),
            ["rulesVersion"] = 1,
            ["rules"] = new JsonArray(
                Rule("private-first", new JsonObject
                {
                    ["ruleSet"] = "airlane-private",
                    ["domainExact"] = new JsonArray("probe.example"),
                    ["transport"] = "tcp",
                    ["destinationPorts"] = new JsonArray(443),
                }, "route", "secondary"),
                Rule("block-domain", new JsonObject { ["domainExact"] = new JsonArray("blocked.example") }, "block"),
                Rule("block-probe-after-route", new JsonObject { ["domainSuffix"] = new JsonArray("probe.example") }, "block"),
                Rule("udp-port-reject", new JsonObject
                {
                    ["transport"] = "udp",
                    ["destinationPorts"] = new JsonArray(53),
                }, "reject"),
                Rule("resolved-cidr-block", new JsonObject
                {
                    ["destinationCidr"] = new JsonArray("198.51.100.0/24"),
                    ["destinationPorts"] = new JsonArray(443),
                    ["transport"] = "tcp",
                }, "block"),
                Rule("explicit-route", new JsonObject
                {
                    ["domainExact"] = new JsonArray("route.example"),
                    ["transport"] = "tcp",
                    ["destinationPorts"] = new JsonArray(443, 8443),
                }, "route", "primary")),
        };
        return document;
    }

    private static ClientHostPlan Plan(JsonObject document)
    {
        ClientHostConfigResult result = ClientHostConfigLoader.Parse(document.ToJsonString());
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics));
        return result.GetPlanOrThrow();
    }

    private static CliPolicyBuild Build(JsonObject document) => CliPolicyBridge.Build(Plan(document));

    private static FlowFacts Facts(
        string? domain,
        string? address,
        int port,
        TransportProtocol? transport = TransportProtocol.Tcp)
    {
        var builder = new FlowFactsBuilder();
        if (domain is not null)
            builder.SetExplicitRequestDomain(domain);
        if (address is not null)
            builder.SetDestinationAddress(address);
        builder.SetDestinationPort(port);
        builder.SetSourceAddress("198.51.100.20");
        builder.SetSourcePort(50000);
        if (transport is { } protocol)
            builder.SetTransport(protocol);
        return builder.Build();
    }

    private static PolicyDecision Evaluate(CliPolicyBuild build, FlowFacts facts) =>
        PolicyEvaluator.Evaluate(build.Snapshot, facts, build.ValidationContext);

    [Fact]
    public void Policy_bridge_compiles_ordered_rules_with_real_builtin_rule_sets()
    {
        CliPolicyBuild build = Build(PolicyDocument());
        Assert.True(build.IsValid, string.Join(" | ", build.Errors));
        Assert.NotNull(build.Snapshot);
        Assert.Equal("primary", build.Probe?.Exit?.PoolId);
        Assert.Equal(PolicyDecisionKind.Reject, build.UdpProbe?.Kind);
        Assert.Equal("udp-port-reject", build.UdpProbe?.MatchedRuleId);

        PolicyDecision routed = Evaluate(build, Facts("probe.example", "198.51.100.5", 443));
        Assert.Equal(PolicyDecisionKind.Route, routed.Kind);
        Assert.Equal("private-first", routed.MatchedRuleId);
        Assert.Equal("secondary", routed.Exit?.PoolId);
        Assert.Equal("edge-b", routed.Exit?.SelectedNodeId);

        PolicyDecision blocked = Evaluate(build, Facts("blocked.example", "203.0.113.99", 443));
        Assert.Equal(PolicyDecisionKind.Block, blocked.Kind);
        Assert.Equal("block-domain", blocked.MatchedRuleId);
        Assert.Null(blocked.Exit);

        PolicyDecision unmatched = Evaluate(build, Facts("unmatched.example", "203.0.113.99", 443));
        Assert.Equal(PolicyDecisionKind.Route, unmatched.Kind);
        Assert.Equal(CliPolicyBridge.DefaultRuleId, unmatched.MatchedRuleId);
        Assert.Equal("primary", unmatched.Exit?.PoolId);

        PolicyDecision explicitTcp = Evaluate(build, Facts("route.example", null, 443));
        Assert.Equal("explicit-route", explicitTcp.MatchedRuleId);
        PolicyDecision wrongTransport = Evaluate(build, Facts("route.example", null, 443, TransportProtocol.Udp));
        Assert.Equal(CliPolicyBridge.DefaultRuleId, wrongTransport.MatchedRuleId);

        PolicyDecision missingDomain = Evaluate(build, Facts(null, "203.0.113.99", 443));
        Assert.Equal(CliPolicyBridge.DefaultRuleId, missingDomain.MatchedRuleId);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown,
            Assert.Single(missingDomain.Trace, trace => trace.RuleId == "explicit-route").Outcome);

        PolicyDecision udp53 = Evaluate(build, Facts("unmatched.example", "203.0.113.99", 53, TransportProtocol.Udp));
        Assert.Equal(PolicyDecisionKind.Reject, udp53.Kind);
        Assert.Equal("udp-port-reject", udp53.MatchedRuleId);

        PolicyDecision cidrOnly = Evaluate(build, Facts(null, "198.51.100.5", 443));
        Assert.Equal(PolicyDecisionKind.Block, cidrOnly.Kind);
        Assert.Equal("resolved-cidr-block", cidrOnly.MatchedRuleId);

        PolicyDecision again = Evaluate(build, Facts("probe.example", "198.51.100.5", 443));
        Assert.Equal(routed.MatchedRuleId, again.MatchedRuleId);
        Assert.Equal(routed.Exit?.PoolId, again.Exit?.PoolId);
        Assert.Equal(routed.SnapshotFingerprint, again.SnapshotFingerprint);
    }

    [Fact]
    public void Policy_bridge_rejects_unknown_and_mismatched_rule_sets()
    {
        JsonObject unknown = PolicyDocument();
        unknown["policy"]!["ruleSetIds"] = new JsonArray("not-a-builtin");
        unknown["policy"]!["rules"]![0]!["match"]!["ruleSet"] = "not-a-builtin";
        CliPolicyBuild unknownBuild = Build(unknown);
        Assert.False(unknownBuild.IsValid);
        Assert.Null(unknownBuild.Snapshot);
        Assert.Contains(unknownBuild.Errors, e => e.Code == "cli.policy_rule_set_unknown" && e.Path == "$.policy.ruleSetIds[0]");

        JsonObject mismatch = PolicyDocument();
        mismatch["policy"]!["rules"]![0]!["match"]!["ruleSetVersion"] = "v0";
        CliPolicyBuild mismatchBuild = Build(mismatch);
        Assert.False(mismatchBuild.IsValid);
        Assert.Null(mismatchBuild.Snapshot);
        Assert.Contains(mismatchBuild.Errors, e => e.Code == "policy.RuleSetVersionMismatch" && e.Path == "$.policy");
    }

    [Fact]
    public void Policy_bridge_accepts_a_probe_that_is_explicitly_blocked()
    {
        JsonObject document = CliTestConfig.SingleNode();
        document["policy"] = new JsonObject
        {
            ["defaultPool"] = "primary",
            ["rulesVersion"] = 1,
            ["rules"] = new JsonArray(
                Rule("block-probe", new JsonObject
                {
                    ["destinationCidr"] = new JsonArray("203.0.113.0/24"),
                }, "block")),
        };
        CliPolicyBuild build = Build(document);
        Assert.True(build.IsValid, string.Join(" | ", build.Errors));
        Assert.Equal(PolicyDecisionKind.Block, build.Probe?.Kind);
        Assert.Equal(PolicyDecisionKind.Block, build.UdpProbe?.Kind);
    }

    [Fact]
    public void Policy_bridge_defends_programmatic_invalid_rules_without_partial_snapshots()
    {
        ClientHostPlan basePlan = Plan(CliTestConfig.SingleNode());
        ClientHostPlan WithRule(ClientPolicyRuleConfig rule) => new(
            basePlan.LocalProxyEndPoint, basePlan.Nodes, basePlan.Pools, basePlan.DefaultPoolId,
            basePlan.RuleSetIds, [rule]);

        ClientPolicyRuleConfig Valid() => new()
        {
            Id = "candidate",
            Match = new ClientPolicyRuleMatchConfig { DomainExact = ["candidate.example"] },
            Action = ClientPolicyRuleAction.Route,
            Pool = "primary",
        };

        CliPolicyBuild invalidAction = CliPolicyBridge.Build(WithRule(Valid() with { Action = (ClientPolicyRuleAction)99 }));
        Assert.Contains(invalidAction.Errors, e => e.Code == "cli.policy_rule_invalid" && e.Path == "$.policy.rules[0].action");
        Assert.Null(invalidAction.Snapshot);

        CliPolicyBuild blockPool = CliPolicyBridge.Build(WithRule(Valid() with { Action = ClientPolicyRuleAction.Block }));
        Assert.Contains(blockPool.Errors, e => e.Code == "cli.policy_rule_invalid" && e.Path == "$.policy.rules[0].pool");
        Assert.Null(blockPool.Snapshot);

        CliPolicyBuild noPool = CliPolicyBridge.Build(WithRule(Valid() with { Pool = null }));
        Assert.Contains(noPool.Errors, e => e.Code == "cli.policy_rule_invalid" && e.Path == "$.policy.rules[0].pool");
        Assert.Null(noPool.Snapshot);

        CliPolicyBuild unknownPool = CliPolicyBridge.Build(WithRule(Valid() with { Pool = "not-a-pool" }));
        Assert.Contains(unknownPool.Errors, e => e.Code == "cli.policy_rule_invalid" && e.Path == "$.policy.rules[0].pool");
        Assert.Null(unknownPool.Snapshot);

        CliPolicyBuild undeclaredSet = CliPolicyBridge.Build(WithRule(Valid() with
        {
            Match = new ClientPolicyRuleMatchConfig { RuleSet = "airlane-private" },
        }));
        Assert.Contains(undeclaredSet.Errors, e => e.Code == "cli.policy_rule_invalid" && e.Path == "$.policy.rules[0].match.ruleSet");
        Assert.Null(undeclaredSet.Snapshot);
    }

    [Fact]
    public void Compiled_snapshots_are_independent_and_a_failed_compile_does_not_replace_last_good()
    {
        CliPolicyBuild first = Build(PolicyDocument());
        Assert.True(first.IsValid, string.Join(" | ", first.Errors));
        FlowFacts probe = Facts("probe.example", "198.51.100.5", 443);
        PolicyDecision firstDecision = Evaluate(first, probe);
        Assert.Equal("secondary", firstDecision.Exit?.PoolId);

        JsonObject changedDocument = PolicyDocument();
        changedDocument["policy"]!["rules"]!.AsArray().Insert(0,
            Rule("block-probe-before-route", new JsonObject { ["domainSuffix"] = new JsonArray("probe.example") }, "block"));
        CliPolicyBuild second = Build(changedDocument);
        Assert.True(second.IsValid, string.Join(" | ", second.Errors));
        Assert.NotSame(first.Snapshot, second.Snapshot);
        Assert.Equal(PolicyDecisionKind.Block, Evaluate(second, probe).Kind);

        JsonObject invalidDocument = PolicyDocument();
        invalidDocument["policy"]!["rules"]![0]!["match"]!["ruleSetVersion"] = "not-this-release";
        CliPolicyBuild invalid = Build(invalidDocument);
        Assert.False(invalid.IsValid);
        Assert.Null(invalid.Snapshot);
        Assert.NotEmpty(invalid.Errors);

        PolicyDecision lastGood = Evaluate(first, probe);
        Assert.Equal(firstDecision.MatchedRuleId, lastGood.MatchedRuleId);
        Assert.Equal(firstDecision.Exit?.PoolId, lastGood.Exit?.PoolId);
        Assert.Equal(firstDecision.SnapshotFingerprint, lastGood.SnapshotFingerprint);
    }

    [Fact]
    public void Startup_validation_health_is_synthetic_and_runtime_context_has_no_invented_health()
    {
        CliPolicyBuild build = Build(PolicyDocument());
        Assert.True(build.IsValid, string.Join(" | ", build.Errors));
        PolicyEvaluationContext validation = Assert.IsType<PolicyEvaluationContext>(build.ValidationContext);
        PolicyEvaluationContext runtime = Assert.IsType<PolicyEvaluationContext>(build.RuntimeContext);
        Assert.NotSame(validation, runtime);
        Assert.NotSame(validation.Sticky, runtime.Sticky);
        Assert.Equal(new[] { "edge-a", "edge-b" }, validation.Health.Observations.Select(observation => observation.ExitNodeId));
        Assert.All(validation.Health.Observations, observation => Assert.Equal(ExitHealth.Healthy, observation.Health));
        Assert.True(build.Probe?.UsesPolicyExit);

        // The validation probe is allowed to assume candidates exist. The runtime context must
        // never install those observations: ClientHost supplies fresh health from live runtimes.
        Assert.Empty(runtime.Health.Observations);
        Assert.Equal(0, runtime.Sticky!.Count);
        Assert.Null(runtime.EvaluationTime);
        Assert.Null(runtime.MaxObservationAge);
        PolicyDecision runtimeDecision = PolicyEvaluator.Evaluate(
            build.Snapshot!, Facts("route.example", "203.0.113.99", 443), runtime);
        Assert.Equal(PolicyDecisionKind.FailClosed, runtimeDecision.Kind);
        Assert.False(runtimeDecision.UsesPolicyExit);
        Assert.NotNull(runtimeDecision.Failure);
    }

    [Fact]
    public void Load_balance_startup_validation_uses_its_own_sticky_table()
    {
        JsonObject document = CliTestConfig.TwoNodes();
        document["pools"]![0]!["selector"] = "loadBalance";
        CliPolicyBuild build = Build(document);
        Assert.True(build.IsValid, string.Join(" | ", build.Errors));
        PolicyEvaluationContext validation = Assert.IsType<PolicyEvaluationContext>(build.ValidationContext);
        PolicyEvaluationContext runtime = Assert.IsType<PolicyEvaluationContext>(build.RuntimeContext);
        Assert.NotNull(validation.Sticky);
        Assert.NotNull(runtime.Sticky);
        Assert.NotSame(validation.Sticky, runtime.Sticky);
        Assert.True(build.Probe?.UsesPolicyExit);
        Assert.Equal("edge-a", build.Probe?.Exit?.SelectedNodeId);
        Assert.Empty(runtime.Health.Observations);
        Assert.Equal(0, runtime.Sticky!.Count);
    }

    private sealed class RuleHost : IAsyncDisposable
    {
        public required TsubasaSharp.ClientHost.ClientHost Host { get; init; }
        public required int Port { get; init; }
        public required Dictionary<string, TestOnlyCarrierFactory> Factories { get; init; }

        public async ValueTask DisposeAsync()
        {
            await Host.DisposeAsync();
            foreach (TestOnlyCarrierFactory factory in Factories.Values)
                await factory.DisposeAsync();
        }
    }

    private static int SetEphemeralPort(JsonObject document)
    {
        int port = ClientHostTestData.ReserveLoopbackPort();
        document["localProxy"]!["port"] = port;
        return port;
    }

    private static async Task<RuleHost> StartRuleHostAsync(
        JsonObject document,
        IClientHostDomainResolver? resolver = null)
    {
        // ReserveLoopbackPort releases its probe socket before ClientHost binds the same
        // ephemeral port. Another parallel test process can take that port in between, so
        // retry with a fresh configuration for this startup-only collision. A real start
        // failure is rethrown after the bounded attempts.
        for (int attempt = 1; attempt <= 8; attempt++)
        {
            SetEphemeralPort(document);
            ClientHostPlan plan = Plan(document);
            CliPolicyBuild build = CliPolicyBridge.Build(plan);
            RuleHost host = await CreateRuleHostAsync(plan, build, resolver);
            try
            {
                await host.Host.StartAsync();
                return host;
            }
            catch (ClientHostStartException ex) when (
                ex.Code == "client_host.entry_start_failed" && attempt < 8)
            {
                await host.DisposeAsync();
                await Task.Delay(10 * attempt);
            }
            catch
            {
                await host.DisposeAsync();
                throw;
            }
        }

        throw new InvalidOperationException("The bounded fresh-port startup attempts were exhausted.");
    }

    private static async Task<RuleHost> CreateRuleHostAsync(
        ClientHostPlan plan,
        CliPolicyBuild build,
        IClientHostDomainResolver? resolver = null)
    {
        Assert.True(build.IsValid, string.Join(" | ", build.Errors));
        var secretResolver = new TestOnlySecretResolver();
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, secretResolver);
        Assert.True(secretResult.IsValid, string.Join(" | ", secretResult.Diagnostics));
        var factories = new Dictionary<string, TestOnlyCarrierFactory>(StringComparer.Ordinal);
        var exits = new List<ClientHostExit>();
        foreach (ClientHostNode node in plan.Nodes)
        {
            var factory = new TestOnlyCarrierFactory();
            var gate = new TestOnlyAuthenticationGate();
            factories[node.Id] = factory;
            exits.Add(new ClientHostExit(node.Id, [factory], gate));
        }

        TsubasaSharp.ClientHost.ClientHost host = TsubasaSharp.ClientHost.ClientHost.Create(
            plan,
            build.Snapshot!,
            exits,
            secretResult.GetSecretsOrThrow(),
            ClientHostTestData.CreateOptions(context: build.RuntimeContext, domainResolver: resolver));
        return new RuleHost
        {
            Host = host,
            Port = plan.LocalProxyEndPoint.Port,
            Factories = factories,
        };
    }

    private static DomainDnsFixture DnsFixtureForProbe() => DomainDnsFixture.Create((query, type) =>
    {
        DnsQuestion question = query.Questions[0];
        if (question.Name.Equals(DnsName.Parse("probe.example")) && type == DnsRecordType.A)
        {
            return ValueTask.FromResult<DnsMessage?>(
                DomainDns.Reply(query, answers: DomainDns.A(question.Name, "192.0.2.10")));
        }
        return ValueTask.FromResult<DnsMessage?>(DomainDns.Reply(query));
    });

    [Fact]
    public async Task Client_host_routes_an_ordered_builtin_rule_set_domain_through_the_named_pool()
    {
        JsonObject document = PolicyDocument();
        await using DomainDnsFixture dns = DnsFixtureForProbe();
        await using RuleHost host = await StartRuleHostAsync(document, dns.Resolver);
        int port = host.Port;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            port, domain: "probe.example", destinationPort: 443, cancellationToken: timeout.Token);
        using (client)
        {
            Assert.Equal(0, reply);
            byte[] payload = ClientHostWireClient.CreatePayload(128);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(payload, timeout.Token);
            byte[] echoed = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echoed, timeout.Token);
            Assert.Equal(payload, echoed);
        }

        Assert.Equal(0, host.Factories["edge-a"].AcceptedFlowCount);
        Assert.Equal(1, host.Factories["edge-b"].AcceptedFlowCount);
        Assert.Null(host.Factories["edge-a"].LastExitRequest);
        Assert.Equal(0, host.Factories["edge-a"].EchoedBytes);
        Assert.Equal(IPAddress.Parse("192.0.2.10"), host.Factories["edge-b"].LastExitRequest?.DestinationAddress);
        Assert.True(dns.QueryCount >= 2);
        Assert.Empty(dns.ServerErrors);
        Assert.Empty(host.Factories["edge-a"].ServerErrors);
        Assert.Empty(host.Factories["edge-b"].ServerErrors);
    }

    [Fact]
    public async Task Client_host_blocks_after_resolution_when_the_resolved_ip_rule_matches()
    {
        JsonObject document = PolicyDocument();
        document["policy"]!["rules"] = new JsonArray(
            Rule("block-resolved-address", new JsonObject
            {
                ["destinationCidr"] = new JsonArray("203.0.113.0/24"),
                ["transport"] = "tcp",
                ["destinationPorts"] = new JsonArray(443),
            }, "block"));
        await using DomainDnsFixture dns = DomainDnsFixture.Create((query, type) => DomainDns.Answer(query, type));
        await using RuleHost host = await StartRuleHostAsync(document, dns.Resolver);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            host.Port, domain: DomainNames.Dual, destinationPort: 443, cancellationToken: timeout.Token);
        using (client)
            Assert.Equal(2, reply);

        Assert.True(dns.QueryCount >= 2);
        Assert.Empty(dns.ServerErrors);
        Assert.All(host.Factories.Values, factory =>
        {
            Assert.Equal(0, factory.AcceptedFlowCount);
            Assert.Null(factory.LastExitRequest);
            Assert.Equal(0, factory.EchoedBytes);
        });
    }
}
