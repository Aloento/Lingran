using TsubasaSharp.V1.Policy.RuleSets;
using TsubasaSharp.V1.RuleSets.Builtin;

namespace TsubasaSharp.V1.Policy.Entry.Tests;

public sealed class EntryFlowPolicyGateTests
{
    [Fact]
    public async Task Block_rule_evaluates_truthful_normalized_domain_facts_and_denies_without_downstream()
    {
        EntryPolicySnapshotProvider provider = new();
        EntryPolicyGeneration generation = GateFixtures.Publish(
            provider,
            GateFixtures.BlockDomainDocument("gate-block-domain"),
            "block-generation");
        RecordingDispatcher downstream = new();
        List<EntryPolicyEvaluation> observed = [];
        EntryFlowPolicyGate gate = new(
            provider,
            downstream,
            new EntryFlowPolicyGateOptions { Observer = evaluation => observed.Add(evaluation) });
        EntryFlowRequest request = GateFixtures.TcpDomain("APP.EXAMPLE.");

        Assert.Equal("APP.EXAMPLE.", request.Host);
        Assert.Equal(EntryTargetKind.Domain, request.TargetKind);
        Assert.Null(request.DestinationAddress);

        EntryFlowDispatchException exception = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
        {
            await gate.DispatchTcpAsync(request);
        });
        Assert.Equal(EntryFlowFailure.Denied, exception.Failure);
        EntryPolicyEvaluation evaluation = Assert.Single(observed);
        Assert.Same(request, evaluation.Request);
        Assert.Equal(EntryPolicyDisposition.Block, evaluation.Disposition);
        Assert.False(evaluation.CanDelegate);
        Assert.Equal(1, evaluation.GenerationNumber);
        Assert.Equal("block-generation", evaluation.GenerationId);
        Assert.Equal(generation.Fingerprint, evaluation.SnapshotFingerprint);
        Assert.Same(generation, evaluation.ActiveGeneration);
        Assert.Equal(PolicyDecisionKind.Block, evaluation.Decision!.Kind);
        Assert.Equal(PolicyDecisionBasis.Rule, evaluation.Decision.Basis);
        Assert.Equal(generation.Fingerprint, evaluation.Decision.SnapshotFingerprint);
        Assert.Equal("block-domain", evaluation.MatchedRuleId);
        Assert.False(evaluation.Decision.PermitsDirectEgress);
        RuleTrace trace = Assert.Single(evaluation.Decision.Trace);
        Assert.Equal("block-domain", trace.RuleId);
        Assert.Equal(RuleTraceOutcome.Matched, trace.Outcome);
        Assert.Equal("matched:first-match", trace.Reason);
        Assert.Equal(MatcherTraceStatus.True, trace.Matcher.Status);

        FlowFacts facts = Assert.IsType<FlowFacts>(evaluation.Facts);
        Assert.True(facts.Domain.IsKnown);
        Assert.Equal(GateFixtures.Domain, facts.Domain.Value);
        Assert.Equal(DomainSource.ExplicitRequest, facts.Domain.Source);
        Assert.Equal(300, facts.Domain.Priority);
        Assert.False(facts.DestinationAddress.HasValue);
        Assert.False(facts.ApplicationProtocol.HasValue);
        Assert.False(facts.ProcessName.HasValue);
        Assert.False(facts.PackageName.HasValue);
        Assert.Equal(TransportProtocol.Tcp, facts.Transport.Value);
        Assert.Equal(FactSource.ExplicitRequest, facts.Transport.Origin.Source);
        Assert.Equal(443, facts.DestinationPort.Value);
        Assert.Equal(FactSource.ExplicitRequest, facts.DestinationPort.Origin.Source);
        Assert.Equal(IPAddress.Loopback, facts.SourceAddress.Value);
        Assert.Equal(FactSource.PacketHeader, facts.SourceAddress.Origin.Source);
        Assert.Equal(41000, facts.SourcePort.Value);
        Assert.Equal(FactSource.PacketHeader, facts.SourcePort.Origin.Source);

        string[] expectedFactNames =
        [
            "domain",
            "destinationAddress",
            "sourceAddress",
            "destinationPort",
            "sourcePort",
            "transport",
            "applicationProtocol",
            "processName",
            "packageName",
            "networkType",
            "wifiSsid",
            "interfaceName",
            "interfaceAddresses",
            "fakeIpBinding",
        ];
        Assert.Equal(14, evaluation.FactProvenance.Length);
        Assert.Equal(expectedFactNames, evaluation.FactProvenance.Select(p => p.Name));

        EntryPolicyFactProvenance domain = evaluation.FactProvenance.Single(p => p.Name == "domain");
        Assert.True(domain.IsKnown);
        Assert.Equal("app.example", domain.Value);
        Assert.Equal("ExplicitRequest", domain.Source);
        Assert.Equal(300, domain.Priority);
        Assert.Equal("EntryFlowRequest.Destination.Host", domain.Detail);
        Assert.Null(domain.MissingReason);

        EntryPolicyFactProvenance destinationPort = evaluation.FactProvenance.Single(p => p.Name == "destinationPort");
        Assert.True(destinationPort.IsKnown);
        Assert.Equal("443", destinationPort.Value);
        Assert.Equal("ExplicitRequest", destinationPort.Source);
        Assert.Equal(300, destinationPort.Priority);
        Assert.Equal("EntryFlowRequest.Destination.Port", destinationPort.Detail);

        EntryPolicyFactProvenance transport = evaluation.FactProvenance.Single(p => p.Name == "transport");
        Assert.Equal("Tcp", transport.Value);
        Assert.Equal("ExplicitRequest", transport.Source);
        Assert.Equal("EntryFlowRequest.Transport", transport.Detail);

        EntryPolicyFactProvenance sourceAddress = evaluation.FactProvenance.Single(p => p.Name == "sourceAddress");
        Assert.True(sourceAddress.IsKnown);
        Assert.Equal("127.0.0.1", sourceAddress.Value);
        Assert.Equal("PacketHeader", sourceAddress.Source);
        Assert.Equal(100, sourceAddress.Priority);
        Assert.Equal("EntryFlowRequest.SourceEndPoint.Address (entry client peer)", sourceAddress.Detail);

        EntryPolicyFactProvenance destinationAddress = evaluation.FactProvenance.Single(p => p.Name == "destinationAddress");
        Assert.False(destinationAddress.IsKnown);
        Assert.Null(destinationAddress.Value);
        Assert.Null(destinationAddress.Source);
        Assert.Equal(0, destinationAddress.Priority);
        Assert.Null(destinationAddress.Detail);
        Assert.Equal(
            "No numeric destination was supplied. The gate never resolves a domain or fills this fact from network I/O.",
            destinationAddress.MissingReason);
        Assert.Contains(evaluation.MissingFacts, fact => fact.Name == "applicationProtocol");
        Assert.Contains(
            "does not inspect payloads",
            evaluation.FactProvenance.Single(p => p.Name == "applicationProtocol").MissingReason ?? string.Empty,
            StringComparison.Ordinal);
        Assert.Empty(evaluation.UnknownFactSkips);
        Assert.Empty(evaluation.SkippedRules);

        Assert.Equal(0, downstream.TcpCalls);
        Assert.Equal(0, downstream.UdpCalls);
        EntryPolicyCounterSnapshot counters = gate.Counters;
        Assert.Equal(1L, counters.Evaluations);
        Assert.Equal(1L, counters.Block);
        Assert.Equal(0L, counters.Route);
        Assert.Equal(0L, counters.Reject);
        Assert.Equal(0L, counters.DirectUnsupported);
        Assert.Equal(0L, counters.DnsUnsupported);
        Assert.Equal(0L, counters.FailClosed);
        Assert.Equal(0L, counters.InvalidTarget);
        Assert.Equal(0L, counters.DownstreamDispatches);

        string explanation = evaluation.Explain();
        Assert.Contains("Entry policy gate evaluation", explanation, StringComparison.Ordinal);
        Assert.Contains("protocol=Socks5Connect", explanation, StringComparison.Ordinal);
        Assert.Contains("host=\"APP.EXAMPLE.\"", explanation, StringComparison.Ordinal);
        Assert.Contains("Gate disposition: Block", explanation, StringComparison.Ordinal);
        Assert.Contains("Policy generation: 1, id=block-generation", explanation, StringComparison.Ordinal);
        Assert.Contains("Rule evaluation (in order", explanation, StringComparison.Ordinal);
        Assert.Contains("block-domain", explanation, StringComparison.Ordinal);
        Assert.Contains("EntryFlowRequest.Destination.Host", explanation, StringComparison.Ordinal);
        Assert.Contains("Unavailable flow facts (never fabricated, resolved, or inferred):", explanation, StringComparison.Ordinal);
        Assert.Contains("No numeric destination was supplied.", explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void First_match_reject_wins_before_a_later_block_rule()
    {
        EntryPolicySnapshotProvider provider = new();
        PolicyDocument document = GateFixtures.Document(
            "first-match-reject",
            GateFixtures.Rule("reject-first", PolicyMatcher.DomainSuffix("example"), PolicyActionDefinition.Reject()),
            GateFixtures.Rule("block-second", PolicyMatcher.DomainExact(GateFixtures.Domain), PolicyActionDefinition.Block()),
            GateFixtures.CatchAll(PolicyActionDefinition.Direct(), "default-direct"));
        GateFixtures.Publish(provider, document, "first-match-generation");
        RecordingDispatcher downstream = new();
        EntryFlowPolicyGate gate = new(provider, downstream);

        EntryPolicyEvaluation evaluation = gate.Evaluate(GateFixtures.TcpDomain());
        Assert.Equal(EntryPolicyDisposition.Reject, evaluation.Disposition);
        Assert.Equal("reject-first", evaluation.MatchedRuleId);
        RuleTrace trace = Assert.Single(evaluation.Decision!.Trace);
        Assert.Equal("reject-first", trace.RuleId);
        Assert.Equal(RuleTraceOutcome.Matched, trace.Outcome);
        Assert.False(evaluation.CanDelegate);
        Assert.DoesNotContain(evaluation.Decision.Trace, item => item.RuleId == "block-second");

        EntryFlowDispatchException exception = Assert.Throws<EntryFlowDispatchException>(() =>
        {
            gate.DispatchTcpAsync(GateFixtures.TcpDomain());
        });
        Assert.Equal(EntryFlowFailure.Denied, exception.Failure);
        Assert.Equal(0, downstream.TcpCalls);
        Assert.Equal(2L, gate.Counters.Evaluations);
        Assert.Equal(2L, gate.Counters.Reject);
        Assert.Equal(0L, gate.Counters.Block);
        Assert.Equal(0L, gate.Counters.DownstreamDispatches);
    }

    [Fact]
    public async Task Route_rule_delegates_each_entry_protocol_exactly_once_with_the_original_request()
    {
        EntryPolicySnapshotProvider provider = new();
        ExitCandidateDefinition[] candidates = [new ExitCandidateDefinition("node-a"), new ExitCandidateDefinition("node-b")];
        ExitPoolDefinition pool = new("entry-exit-pool", candidates);
        RoutePolicyDefinition route = new("entry-route-auto", "entry-exit-pool", ExitSelector.Auto());
        PolicyDocument document = new()
        {
            Id = "entry-route-policy",
            Rules =
            [
                GateFixtures.Rule("route-all-example", PolicyMatcher.DomainSuffix("example"), PolicyActionDefinition.Route("entry-route-auto")),
                GateFixtures.CatchAll(PolicyActionDefinition.Block(), "block-rest"),
            ],
            ExitPools = [pool],
            RoutePolicies = [route],
        };
        EntryPolicyGeneration generation = GateFixtures.Publish(provider, document, "route-generation");
        RecordingDispatcher downstream = new();
        List<EntryPolicyEvaluation> observed = [];
        PolicyEvaluationContext context = GateFixtures.HealthyContext(("node-a", 80), ("node-b", 20));
        EntryFlowPolicyGate gate = new(
            provider,
            downstream,
            new EntryFlowPolicyGateOptions
            {
                EvaluationContext = context,
                Observer = evaluation => observed.Add(evaluation),
            });
        using CancellationTokenSource cancellation = new();
        CancellationToken token = cancellation.Token;
        EntryFlowRequest socksTcp = GateFixtures.TcpDomain(GateFixtures.Domain, EntryProtocol.Socks5Connect);
        EntryFlowRequest httpTcp = GateFixtures.TcpDomain(GateFixtures.Domain, EntryProtocol.HttpConnect);
        EntryFlowRequest udp = GateFixtures.UdpDomain(GateFixtures.Domain, port: 5353);

        IEntryTcpFlow socksTcpFlow = await gate.DispatchTcpAsync(socksTcp, token);
        IEntryTcpFlow httpTcpFlow = await gate.DispatchTcpAsync(httpTcp, token);
        IEntryUdpFlow udpFlow = await gate.DispatchUdpAsync(udp, token);

        Assert.Same(downstream.TcpFlow, socksTcpFlow);
        Assert.Same(downstream.TcpFlow, httpTcpFlow);
        Assert.Same(downstream.UdpFlow, udpFlow);
        Assert.Equal(2, downstream.TcpCalls);
        Assert.Equal(1, downstream.UdpCalls);
        Assert.Collection(
            downstream.TcpRequests,
            request => Assert.Same(socksTcp, request),
            request => Assert.Same(httpTcp, request));
        Assert.Same(udp, Assert.Single(downstream.UdpRequests));
        Assert.All(downstream.TcpTokens, observedToken => Assert.Equal(token, observedToken));
        Assert.Equal(token, Assert.Single(downstream.UdpTokens));

        Assert.Equal(3, observed.Count);
        Assert.Equal(EntryProtocol.Socks5Connect, observed[0].Request.Protocol);
        Assert.Equal(EntryProtocol.HttpConnect, observed[1].Request.Protocol);
        Assert.Equal(EntryProtocol.Socks5UdpAssociate, observed[2].Request.Protocol);
        Assert.Same(socksTcp, observed[0].Request);
        Assert.Same(httpTcp, observed[1].Request);
        Assert.Same(udp, observed[2].Request);
        Assert.All(observed, evaluation =>
        {
            Assert.Equal(EntryPolicyDisposition.Route, evaluation.Disposition);
            Assert.True(evaluation.CanDelegate);
            Assert.Equal("route-all-example", evaluation.MatchedRuleId);
            Assert.Equal(generation.Generation, evaluation.GenerationNumber);
            Assert.Equal("route-generation", evaluation.GenerationId);
            Assert.Equal(generation.Fingerprint, evaluation.SnapshotFingerprint);
            Assert.Equal(PolicyDecisionKind.Route, evaluation.Decision!.Kind);
            Assert.True(evaluation.Decision.UsesPolicyExit);
            ExitSelection exit = Assert.IsType<ExitSelection>(evaluation.Exit);
            Assert.Equal(ExitSelectionStatus.Selected, exit.Status);
            Assert.Equal("entry-route-auto", exit.RoutePolicyId);
            Assert.Equal("entry-exit-pool", exit.PoolId);
            Assert.Equal(ExitSelectorKind.Auto, exit.Selector);
            Assert.Equal("node-b", exit.SelectedNodeId);
            Assert.Equal(ExitHealth.Healthy, exit.Assessments.Single(a => a.NodeId == "node-b").Health);
        });
        Assert.Equal(TransportProtocol.Tcp, observed[0].Facts!.Transport.Value);
        Assert.Equal(TransportProtocol.Tcp, observed[1].Facts!.Transport.Value);
        Assert.Equal(TransportProtocol.Udp, observed[2].Facts!.Transport.Value);
        Assert.Equal(5353, observed[2].Facts!.DestinationPort.Value);
        Assert.False(observed[2].Facts!.DestinationAddress.HasValue);
        Assert.Equal(FactSource.ExplicitRequest, observed[2].Facts!.Transport.Origin.Source);
        Assert.Equal("EntryFlowRequest.Transport", observed[2].Facts!.Transport.Origin.Detail);

        EntryPolicyCounterSnapshot counters = gate.Counters;
        Assert.Equal(3L, counters.Evaluations);
        Assert.Equal(3L, counters.Route);
        Assert.Equal(0L, counters.Block);
        Assert.Equal(3L, counters.DownstreamDispatches);
    }

    [Fact]
    public async Task GlobalProxy_default_route_enforces_selector_health_and_fails_closed_without_measurements()
    {
        EntryPolicySnapshotProvider provider = new();
        ExitCandidateDefinition[] candidates = [new ExitCandidateDefinition("node-a"), new ExitCandidateDefinition("node-b")];
        ExitPoolDefinition pool = new("default-exit-pool", candidates);
        RoutePolicyDefinition route = new("default-route", "default-exit-pool", ExitSelector.Auto());
        PolicyDocument document = new()
        {
            Id = "entry-global-proxy-default",
            Mode = PolicyMode.GlobalProxy,
            GlobalRoutePolicyId = "default-route",
            ExitPools = [pool],
            RoutePolicies = [route],
        };
        GateFixtures.Publish(provider, document, "global-proxy-generation");

        RecordingDispatcher healthyDownstream = new();
        List<EntryPolicyEvaluation> healthyObserved = [];
        EntryFlowPolicyGate healthyGate = new(
            provider,
            healthyDownstream,
            new EntryFlowPolicyGateOptions
            {
                EvaluationContext = GateFixtures.HealthyContext(("node-a", 80), ("node-b", 15)),
                Observer = evaluation => healthyObserved.Add(evaluation),
            });
        using CancellationTokenSource cancellation = new();
        IEntryUdpFlow flow = await healthyGate.DispatchUdpAsync(GateFixtures.UdpDomain(), cancellation.Token);
        Assert.Same(healthyDownstream.UdpFlow, flow);
        Assert.Equal(0, healthyDownstream.TcpCalls);
        Assert.Equal(1, healthyDownstream.UdpCalls);
        EntryPolicyEvaluation routed = Assert.Single(healthyObserved);
        Assert.Equal(EntryPolicyDisposition.Route, routed.Disposition);
        Assert.Equal(PolicyMode.GlobalProxy, routed.Decision!.Mode);
        Assert.True(routed.Decision.UsesPolicyExit);
        Assert.Equal("default-route", routed.Exit!.RoutePolicyId);
        Assert.Equal("default-exit-pool", routed.Exit.PoolId);
        Assert.Equal(ExitSelectorKind.Auto, routed.Exit.Selector);
        Assert.Equal("node-b", routed.Exit.SelectedNodeId);
        Assert.NotNull(routed.MatchedRuleId);
        Assert.NotEmpty(routed.Decision.Trace);
        Assert.Equal(1L, healthyGate.Counters.Route);
        Assert.Equal(1L, healthyGate.Counters.DownstreamDispatches);

        RecordingDispatcher closedDownstream = new();
        EntryFlowPolicyGate closedGate = new(provider, closedDownstream);
        EntryPolicyEvaluation failed = closedGate.Evaluate(GateFixtures.TcpDomain());
        Assert.Equal(EntryPolicyDisposition.FailClosed, failed.Disposition);
        Assert.Equal(PolicyDecisionKind.FailClosed, failed.Decision!.Kind);
        Assert.False(failed.Decision.UsesPolicyExit);
        Assert.False(failed.CanDelegate);
        Assert.Equal(PolicyFailureKind.NoEligibleExit, failed.Failure!.Kind);
        Assert.Equal(ExitSelectionStatus.Failed, failed.Exit!.Status);
        Assert.Equal("default-route", failed.Exit.RoutePolicyId);
        Assert.Equal("default-exit-pool", failed.Exit.PoolId);
        Assert.Contains("No Healthy exit candidate", failed.Reason, StringComparison.Ordinal);
        EntryFlowDispatchException exception = Assert.Throws<EntryFlowDispatchException>(() =>
        {
            closedGate.DispatchTcpAsync(GateFixtures.TcpDomain());
        });
        Assert.Equal(EntryFlowFailure.Denied, exception.Failure);
        Assert.Equal(0, closedDownstream.TcpCalls);
        Assert.Equal(0, closedDownstream.UdpCalls);
        Assert.Equal(2L, closedGate.Counters.Evaluations);
        Assert.Equal(2L, closedGate.Counters.FailClosed);
        Assert.Equal(0L, closedGate.Counters.Route);
        Assert.Equal(0L, closedGate.Counters.DownstreamDispatches);
    }

    [Fact]
    public void Builtin_release_v20261227_airlane_private_blocks_domain_and_numeric_ip_without_dns()
    {
        BuiltinPolicyRuleSetCatalog catalog = BuiltinPolicyRuleSetCatalog.OpenDefault();
        Assert.Equal("v20261227", catalog.ReleaseId);
        Assert.Equal(16, catalog.Entries.Count);
        Assert.Contains(catalog.Entries, entry => entry.Id == "airlane-private");

        PolicyDocument document = GateFixtures.Document(
            "entry-builtin-v5-ruleset",
            GateFixtures.Rule(
                "builtin-private-block",
                PolicyMatcher.RuleSet("airlane-private", catalog.ReleaseId),
                PolicyActionDefinition.Block()),
            GateFixtures.CatchAll(PolicyActionDefinition.Direct(), "default-direct"));
        EntryPolicySnapshotProvider provider = new();
        GateFixtures.Publish(
            provider,
            document,
            "builtin-v20261227",
            new PolicyCompileOptions { RuleSets = catalog });
        RecordingDispatcher downstream = new();
        EntryFlowPolicyGate gate = new(provider, downstream);
        using CancellationTokenSource cancellation = new();

        EntryPolicyEvaluation blockedDomain = gate.Evaluate(GateFixtures.TcpDomain("probe.example"));
        Assert.Equal(EntryPolicyDisposition.Block, blockedDomain.Disposition);
        Assert.Equal("builtin-private-block", blockedDomain.MatchedRuleId);
        Assert.True(blockedDomain.Facts!.Domain.IsKnown);
        Assert.Equal("probe.example", blockedDomain.Facts.Domain.Value);
        Assert.False(blockedDomain.Facts.DestinationAddress.HasValue);
        RuleTrace domainTrace = Assert.Single(blockedDomain.Decision!.Trace);
        Assert.Equal(RuleTraceOutcome.Matched, domainTrace.Outcome);
        Assert.Contains("matched rule 0", domainTrace.Matcher.Detail ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        EntryPolicyEvaluation blockedAddress = gate.Evaluate(GateFixtures.TcpAddress("203.0.113.0"));
        Assert.Equal(EntryPolicyDisposition.Block, blockedAddress.Disposition);
        Assert.Equal("builtin-private-block", blockedAddress.MatchedRuleId);
        Assert.False(blockedAddress.Facts!.Domain.IsKnown);
        Assert.Equal(IPAddress.Parse("203.0.113.0"), blockedAddress.Facts.DestinationAddress.Value);
        Assert.Equal(FactSource.ExplicitRequest, blockedAddress.Facts.DestinationAddress.Origin.Source);
        EntryPolicyFactProvenance numericDomain = blockedAddress.FactProvenance.Single(p => p.Name == "domain");
        Assert.False(numericDomain.IsKnown);
        Assert.Null(numericDomain.Value);
        Assert.Equal(
            "No domain was supplied. Numeric entries do not fill a domain from DNS, SNI, HTTP Host, or process hints.",
            numericDomain.MissingReason);
        RuleTrace addressTrace = Assert.Single(blockedAddress.Decision!.Trace);
        Assert.Equal(RuleTraceOutcome.Matched, addressTrace.Outcome);
        Assert.Contains("matched rule 1", addressTrace.Matcher.Detail ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(0, downstream.TcpCalls);
        Assert.Equal(0, downstream.UdpCalls);
        Assert.Equal(0L, gate.Counters.DownstreamDispatches);
        Assert.Equal(2L, gate.Counters.Block);
    }

    [Fact]
    public async Task Unknown_facts_skip_their_rules_and_a_direct_fallback_is_denied_not_delegated()
    {
        EntryPolicySnapshotProvider provider = new();
        PolicyDocument document = GateFixtures.Document(
            "gate-unknown-facts-and-direct",
            GateFixtures.Rule("block-tls", PolicyMatcher.ApplicationProtocol(ApplicationProtocol.Tls), PolicyActionDefinition.Block()),
            GateFixtures.Rule("block-process", PolicyMatcher.ProcessName("example-process"), PolicyActionDefinition.Block()),
            GateFixtures.CatchAll(PolicyActionDefinition.Direct(), "default-direct"));
        GateFixtures.Publish(provider, document, "unknown-facts-generation");
        RecordingDispatcher downstream = new();
        List<EntryPolicyEvaluation> observed = [];
        EntryFlowPolicyGate gate = new(
            provider,
            downstream,
            new EntryFlowPolicyGateOptions { Observer = evaluation => observed.Add(evaluation) });

        EntryFlowDispatchException exception = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
        {
            await gate.DispatchTcpAsync(GateFixtures.TcpDomain());
        });
        Assert.Equal(EntryFlowFailure.Denied, exception.Failure);
        EntryPolicyEvaluation evaluation = Assert.Single(observed);
        Assert.Equal(EntryPolicyDisposition.DirectUnsupported, evaluation.Disposition);
        Assert.False(evaluation.CanDelegate);
        Assert.Equal(PolicyDecisionKind.Direct, evaluation.Decision!.Kind);
        Assert.Equal(PolicyDecisionBasis.Rule, evaluation.Decision.Basis);
        Assert.Equal("default-direct", evaluation.MatchedRuleId);
        Assert.Equal(3, evaluation.Decision.Trace.Length);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown, evaluation.Decision.Trace[0].Outcome);
        Assert.Equal("block-tls", evaluation.Decision.Trace[0].RuleId);
        Assert.Equal("skipped:unknown-or-missing-fact", evaluation.Decision.Trace[0].Reason);
        Assert.Equal(MatcherTraceStatus.Unknown, evaluation.Decision.Trace[0].Matcher.Status);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown, evaluation.Decision.Trace[1].Outcome);
        Assert.Equal("block-process", evaluation.Decision.Trace[1].RuleId);
        Assert.Equal("skipped:unknown-or-missing-fact", evaluation.Decision.Trace[1].Reason);
        Assert.Equal(RuleTraceOutcome.Matched, evaluation.Decision.Trace[2].Outcome);
        Assert.Equal("default-direct", evaluation.Decision.Trace[2].RuleId);
        Assert.Equal(2, evaluation.UnknownFactSkips.Length);
        Assert.Equal(2, evaluation.SkippedRules.Length);
        Assert.Equal("block-tls", evaluation.UnknownFactSkips[0].RuleId);
        Assert.Equal("block-process", evaluation.UnknownFactSkips[1].RuleId);
        Assert.False(evaluation.Facts!.ApplicationProtocol.HasValue);
        Assert.False(evaluation.Facts.ProcessName.HasValue);
        Assert.Contains(
            "does not inspect payloads",
            evaluation.FactProvenance.Single(p => p.Name == "applicationProtocol").MissingReason ?? string.Empty,
            StringComparison.Ordinal);
        Assert.Contains("no process introspection", evaluation.Explain(), StringComparison.Ordinal);
        Assert.Equal(0, downstream.TcpCalls);
        Assert.Equal(0, downstream.UdpCalls);
        Assert.Equal(1L, gate.Counters.Evaluations);
        Assert.Equal(1L, gate.Counters.DirectUnsupported);
        Assert.Equal(0L, gate.Counters.DownstreamDispatches);
    }

    [Fact]
    public void Explicit_Direct_action_and_ExplicitDirect_mode_are_denied_without_downstream_calls()
    {
        EntryPolicySnapshotProvider provider = new();
        PolicyDocument directDocument = GateFixtures.Document(
            "gate-direct-action",
            GateFixtures.Rule("direct-domain", PolicyMatcher.DomainExact(GateFixtures.Domain), PolicyActionDefinition.Direct()),
            GateFixtures.CatchAll(PolicyActionDefinition.Block(), "block-rest"));
        GateFixtures.Publish(provider, directDocument, "direct-action-generation");
        RecordingDispatcher directDownstream = new();
        EntryFlowPolicyGate directGate = new(provider, directDownstream);
        EntryPolicyEvaluation directEvaluation = directGate.Evaluate(GateFixtures.TcpDomain());
        Assert.Equal(EntryPolicyDisposition.DirectUnsupported, directEvaluation.Disposition);
        Assert.Equal(PolicyDecisionKind.Direct, directEvaluation.Decision!.Kind);
        Assert.Equal("direct-domain", directEvaluation.MatchedRuleId);
        Assert.Contains("no Direct enforcement provider", directEvaluation.Reason, StringComparison.Ordinal);
        EntryFlowDispatchException directException = Assert.Throws<EntryFlowDispatchException>(() =>
        {
            directGate.DispatchTcpAsync(GateFixtures.TcpDomain());
        });
        Assert.Equal(EntryFlowFailure.Denied, directException.Failure);
        Assert.Equal(0, directDownstream.TcpCalls);
        Assert.Equal(2L, directGate.Counters.DirectUnsupported);
        Assert.Equal(0L, directGate.Counters.DownstreamDispatches);

        EntryPolicySnapshotProvider modeProvider = new();
        PolicyDocument modeDocument = new()
        {
            Id = "gate-explicit-direct-mode",
            Mode = PolicyMode.ExplicitDirect,
        };
        GateFixtures.Publish(modeProvider, modeDocument, "explicit-direct-mode-generation");
        RecordingDispatcher modeDownstream = new();
        EntryFlowPolicyGate modeGate = new(modeProvider, modeDownstream);
        EntryPolicyEvaluation modeEvaluation = modeGate.Evaluate(GateFixtures.TcpDomain());
        Assert.Equal(EntryPolicyDisposition.DirectUnsupported, modeEvaluation.Disposition);
        Assert.Equal(PolicyDecisionKind.Direct, modeEvaluation.Decision!.Kind);
        Assert.Equal(PolicyMode.ExplicitDirect, modeEvaluation.Decision.Mode);
        EntryFlowDispatchException modeException = Assert.Throws<EntryFlowDispatchException>(() =>
        {
            modeGate.DispatchTcpAsync(GateFixtures.TcpDomain());
        });
        Assert.Equal(EntryFlowFailure.Denied, modeException.Failure);
        Assert.Equal(0, modeDownstream.TcpCalls);
        Assert.Equal(2L, modeGate.Counters.DirectUnsupported);
        Assert.Equal(0L, modeGate.Counters.DownstreamDispatches);
    }

    [Fact]
    public void Builtin_platform_protected_Direct_is_denied_by_this_slice_instead_of_bypassing_TS1()
    {
        EntryPolicySnapshotProvider provider = new();
        GateFixtures.Publish(provider, GateFixtures.BlockDomainDocument("gate-protection-direct"), "protection-generation");
        RecordingDispatcher downstream = new();
        EntryFlowPolicyGate gate = new(provider, downstream);
        EntryFlowRequest request = GateFixtures.TcpAddress("127.0.0.1");

        EntryPolicyEvaluation evaluation = gate.Evaluate(request);
        Assert.Equal(EntryTargetKind.IPv4, request.TargetKind);
        Assert.Equal(EntryPolicyDisposition.DirectUnsupported, evaluation.Disposition);
        Assert.False(evaluation.CanDelegate);
        Assert.Equal(PolicyDecisionKind.Direct, evaluation.Decision!.Kind);
        Assert.Equal(PolicyDecisionBasis.BuiltinProtection, evaluation.Decision.Basis);
        Assert.Equal(PolicyProtectionKind.PlatformProtected, evaluation.Decision.Protection);
        Assert.Null(evaluation.MatchedRuleId);
        Assert.Empty(evaluation.Decision.Trace);
        Assert.Contains("no Direct enforcement provider", evaluation.Reason, StringComparison.Ordinal);
        Assert.Equal(0, downstream.TcpCalls);

        Assert.Throws<EntryFlowDispatchException>(() =>
        {
            gate.DispatchTcpAsync(request);
        });
        Assert.Equal(0, downstream.TcpCalls);
        Assert.Equal(2L, gate.Counters.DirectUnsupported);
        Assert.Equal(0L, gate.Counters.DownstreamDispatches);
    }

    [Fact]
    public void Dns_action_is_not_executed_and_is_denied_without_downstream()
    {
        EntryPolicySnapshotProvider provider = new();
        PolicyDocument document = GateFixtures.Document(
            "gate-dns-action",
            GateFixtures.Rule("dns-domain", PolicyMatcher.DomainExact(GateFixtures.Domain), PolicyActionDefinition.Dns("reserved-dns-behavior")),
            GateFixtures.CatchAll(PolicyActionDefinition.Block(), "block-rest"));
        GateFixtures.Publish(provider, document, "dns-generation");
        RecordingDispatcher downstream = new();
        List<EntryPolicyEvaluation> observed = [];
        EntryFlowPolicyGate gate = new(
            provider,
            downstream,
            new EntryFlowPolicyGateOptions { Observer = evaluation => observed.Add(evaluation) });

        Assert.Throws<EntryFlowDispatchException>(() =>
        {
            gate.DispatchTcpAsync(GateFixtures.TcpDomain());
        });
        EntryPolicyEvaluation evaluation = Assert.Single(observed);
        Assert.Equal(EntryPolicyDisposition.DnsUnsupported, evaluation.Disposition);
        Assert.Equal(PolicyDecisionKind.Dns, evaluation.Decision!.Kind);
        Assert.Equal("reserved-dns-behavior", evaluation.Decision.Action!.TargetId);
        Assert.False(evaluation.CanDelegate);
        Assert.Contains("executes no DNS action", evaluation.Reason, StringComparison.Ordinal);
        Assert.Equal(0, downstream.TcpCalls);
        Assert.Equal(0, downstream.UdpCalls);
        Assert.Equal(1L, gate.Counters.DnsUnsupported);
        Assert.Equal(0L, gate.Counters.DownstreamDispatches);
    }

    [Fact]
    public async Task Missing_terminal_match_rule_is_rejected_and_gate_remains_fail_closed()
    {
        EntryPolicySnapshotProvider provider = new();
        PolicyDocument document = GateFixtures.Document(
            "gate-no-terminal-match",
            GateFixtures.Rule("other-only", PolicyMatcher.DomainExact(GateFixtures.OtherDomain), PolicyActionDefinition.Block()));

        EntryPolicyPublishResult rejected = provider.Publish(document, generationId: "no-terminal-generation");

        Assert.False(rejected.Succeeded);
        Assert.False(rejected.KeptLastGood);
        Assert.Null(rejected.ActiveGeneration);
        Assert.Contains(
            rejected.Diagnostics,
            diagnostic => diagnostic.Code == PolicyDiagnosticCode.MissingTerminalMatch
                && diagnostic.Severity == PolicyDiagnosticSeverity.Error);
        Assert.Null(provider.Current);
        RecordingDispatcher downstream = new();
        EntryFlowPolicyGate gate = new(provider, downstream);

        EntryPolicyEvaluation evaluation = gate.Evaluate(GateFixtures.TcpDomain());
        Assert.Equal(EntryPolicyDisposition.FailClosed, evaluation.Disposition);
        Assert.Equal(PolicyDecisionKind.FailClosed, evaluation.Decision!.Kind);
        Assert.Equal(PolicyFailureKind.NoSnapshotLoaded, evaluation.Failure!.Kind);
        Assert.Empty(evaluation.Decision.Trace);
        Assert.False(evaluation.CanDelegate);
        EntryFlowDispatchException exception = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
        {
            await gate.DispatchTcpAsync(GateFixtures.TcpDomain());
        });
        Assert.Equal(EntryFlowFailure.Denied, exception.Failure);
        Assert.Equal(0, downstream.TcpCalls);
        Assert.Equal(2L, gate.Counters.FailClosed);
        Assert.Equal(0L, gate.Counters.DownstreamDispatches);
    }

    [Theory]
    [InlineData("bad host")]
    [InlineData("192.0.2.10")]
    public void Invalid_domain_entries_fail_closed_as_InvalidTarget_without_engine_evaluation_or_downstream(string host)
    {
        EntryPolicySnapshotProvider provider = new();
        GateFixtures.Publish(provider, GateFixtures.BlockDomainDocument("gate-invalid-target"), "invalid-target-generation");
        RecordingDispatcher downstream = new();
        List<EntryPolicyEvaluation> observed = [];
        EntryFlowPolicyGate gate = new(
            provider,
            downstream,
            new EntryFlowPolicyGateOptions { Observer = evaluation => observed.Add(evaluation) });
        EntryFlowRequest request = GateFixtures.TcpDomain(host: host);
        Assert.Equal(EntryTargetKind.Domain, request.TargetKind);
        Assert.Null(request.DestinationAddress);

        EntryFlowDispatchException exception = Assert.Throws<EntryFlowDispatchException>(() =>
        {
            gate.DispatchTcpAsync(request);
        });
        Assert.Equal(EntryFlowFailure.InvalidTarget, exception.Failure);
        EntryPolicyEvaluation evaluation = Assert.Single(observed);
        Assert.Equal(EntryPolicyDisposition.InvalidTarget, evaluation.Disposition);
        Assert.False(evaluation.CanDelegate);
        Assert.Null(evaluation.Facts);
        Assert.Null(evaluation.Decision);
        Assert.Null(evaluation.MatchedRuleId);
        Assert.Null(evaluation.Failure);
        Assert.Empty(evaluation.FactProvenance);
        Assert.Empty(evaluation.MissingFacts);
        Assert.Empty(evaluation.SkippedRules);
        Assert.Equal(1, evaluation.GenerationNumber);
        Assert.Equal("invalid-target-generation", evaluation.GenerationId);
        Assert.Equal(host, request.Host);
        Assert.Contains("does not reinterpret it as an IP literal", evaluation.Reason, StringComparison.Ordinal);
        Assert.Contains("Policy evaluation: not performed", evaluation.Explain(), StringComparison.Ordinal);
        Assert.Equal(0, downstream.TcpCalls);
        Assert.Equal(0, downstream.UdpCalls);
        Assert.Equal(1L, gate.Counters.Evaluations);
        Assert.Equal(1L, gate.Counters.InvalidTarget);
        Assert.Equal(0L, gate.Counters.Block);
        Assert.Equal(0L, gate.Counters.DownstreamDispatches);
    }
}
