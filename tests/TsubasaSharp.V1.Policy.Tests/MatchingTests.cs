namespace TsubasaSharp.V1.Policy.Tests;

public sealed class MatchingTests
{
    [Fact]
    public void First_match_wins_and_later_rules_are_not_evaluated()
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("block-exact", PolicyMatcher.DomainExact("blocked.example"), PolicyActionDefinition.Block()),
            Rule("direct-suffix", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Direct()),
            Rule("allow-rest", PolicyMatcher.DomainKeyword("test"), PolicyActionDefinition.Direct()),
            CatchAll(PolicyActionDefinition.Reject()),
        ]);

        PolicyDecision blocked = PolicyEvaluator.Evaluate(snapshot, Facts("blocked.example"));
        Assert.Equal(PolicyDecisionKind.Block, blocked.Kind);
        Assert.Equal("block-exact", blocked.MatchedRuleId);
        Assert.Equal(0, blocked.MatchedRuleIndex);
        Assert.Single(blocked.Trace);
        Assert.Equal("matched:first-match", blocked.Trace[0].Reason);

        PolicyDecision allowed = PolicyEvaluator.Evaluate(snapshot, Facts("api.example.com"));
        Assert.Equal(PolicyDecisionKind.Direct, allowed.Kind);
        Assert.Equal("direct-suffix", allowed.MatchedRuleId);
        Assert.Equal(1, allowed.MatchedRuleIndex);
        Assert.Equal([0, 1], allowed.Trace.Select(t => t.Index).ToArray());
        Assert.Equal(RuleTraceOutcome.SkippedNotMatched, allowed.Trace[0].Outcome);
        Assert.Equal("skipped:not-matched", allowed.Trace[0].Reason);

        PolicyDecision fallback = PolicyEvaluator.Evaluate(snapshot, Facts("unrelated.test"));
        Assert.Equal("allow-rest", fallback.MatchedRuleId);
        Assert.Equal(2, fallback.MatchedRuleIndex);
        Assert.Equal(3, fallback.Trace.Length);

        PolicyDecision terminal = PolicyEvaluator.Evaluate(snapshot, Facts("unrelated.invalid"));
        Assert.Equal(PolicyDecisionKind.Reject, terminal.Kind);
        Assert.Equal("match", terminal.MatchedRuleId);
        Assert.Equal(3, terminal.MatchedRuleIndex);
        Assert.Equal(4, terminal.Trace.Length);
        Assert.True(terminal.MatchedRuleIndex is int index && index == snapshot.Rules[^1].Index);
    }

    [Fact]
    public void Unconditional_explicit_match_is_recorded_as_terminal()
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot([CatchAll(PolicyActionDefinition.Direct(), "default-match")]);
        Assert.True(snapshot.Rules[0].IsTerminalMatchAll);
        Assert.Equal("MATCH", snapshot.Rules[0].MatcherSummary);

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, FlowFacts.Empty);
        Assert.Equal(PolicyDecisionKind.Direct, decision.Kind);
        Assert.Equal("default-match", decision.MatchedRuleId);
        Assert.Equal("match-all", decision.Trace.Single().Matcher.Reason);
    }

    [Fact]
    public void Missing_facts_skip_dependent_rule_with_unknown_reason_and_never_match_wildcard()
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("needs-domain", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Block()),
            Rule("needs-ip", PolicyMatcher.DestinationPrefix("192.0.2.0/24"), PolicyActionDefinition.Block()),
            Rule("needs-port", PolicyMatcher.DestinationPort(443), PolicyActionDefinition.Block()),
            Rule("not-missing", PolicyMatcher.Not(PolicyMatcher.DomainSuffix("example.com")), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, FlowFacts.Empty);
        Assert.Equal(PolicyDecisionKind.Direct, decision.Kind);
        Assert.Equal("match", decision.MatchedRuleId);
        Assert.Equal(5, decision.Trace.Length);
        Assert.True(decision.Trace.Take(4).All(t => t.Outcome == RuleTraceOutcome.SkippedUnknown));
        Assert.True(decision.Trace.Take(4).All(t => t.Reason == "skipped:unknown-or-missing-fact"));
        Assert.Equal("missing:domain", decision.Trace[0].Matcher.Reason);
        Assert.Equal("missing:destination-address", decision.Trace[1].Matcher.Reason);
        Assert.Equal("missing:destination-port", decision.Trace[2].Matcher.Reason);
        Assert.Equal("not:operand-unknown", decision.Trace[3].Matcher.Reason);
        Assert.Equal("missing:domain", decision.Trace[3].Matcher.Detail);
        Assert.Equal("missing:domain", decision.Trace[3].Matcher.Children.Single().Reason);
    }

    [Fact]
    public void Ambiguous_domain_skips_domain_rules_but_ip_rule_can_still_match()
    {
        FlowFacts facts = new FlowFactsBuilder()
            .AddResolvedL3Domain("one.example", "sni")
            .AddResolvedL3Domain("two.example", "http")
            .SetDestinationAddress("203.0.113.8")
            .Build();
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("domain", PolicyMatcher.DomainSuffix("example"), PolicyActionDefinition.Block()),
            Rule("ip", PolicyMatcher.DestinationPrefix("203.0.113.0/24"), PolicyActionDefinition.Reject()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts);
        Assert.Equal(PolicyDecisionKind.Reject, decision.Kind);
        Assert.Equal("ip", decision.MatchedRuleId);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown, decision.Trace[0].Outcome);
        Assert.Equal("domain:ambiguous", decision.Trace[0].Matcher.Reason);
        Assert.Contains("one.example", decision.Trace[0].Matcher.Detail, StringComparison.Ordinal);
        Assert.Contains("two.example", decision.Trace[0].Matcher.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void Nested_and_or_not_short_circuits_and_preserves_evaluated_children()
    {
        MatcherDefinition matcher = PolicyMatcher.And(
            PolicyMatcher.Or(
                PolicyMatcher.DomainSuffix("corp.example"),
                PolicyMatcher.And(PolicyMatcher.DestinationPort(443), PolicyMatcher.Transport(TransportProtocol.Tcp))),
            PolicyMatcher.Not(PolicyMatcher.ProcessName("curl")));
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("complex", matcher, PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);

        FlowFacts noDomain = new FlowFactsBuilder()
            .SetDestinationAddress("203.0.113.9")
            .SetDestinationPort(443)
            .SetTransport(TransportProtocol.Tcp)
            .SetProcessName("C:/Tools/firefox.exe")
            .Build();
        PolicyDecision byPort = PolicyEvaluator.Evaluate(snapshot, noDomain);
        Assert.Equal(PolicyDecisionKind.Block, byPort.Kind);
        Assert.Equal("complex", byPort.MatchedRuleId);
        MatcherTrace andTrace = byPort.Trace.Single().Matcher;
        Assert.Equal("and", andTrace.Kind);
        Assert.Equal(MatcherTraceStatus.True, andTrace.Status);
        Assert.Equal(2, andTrace.Children.Length);
        MatcherTrace orTrace = andTrace.Children[0];
        Assert.Equal("or", orTrace.Kind);
        Assert.Equal(MatcherTraceStatus.True, orTrace.Status);
        Assert.Equal("or:operand-true", orTrace.Reason);
        Assert.Equal(2, orTrace.Children.Length);
        Assert.Equal("missing:domain", orTrace.Children[0].Reason);
        Assert.Equal(MatcherTraceStatus.True, orTrace.Children[1].Status);
        Assert.Equal("not", andTrace.Children[1].Kind);
        Assert.Equal("not:operand-false", andTrace.Children[1].Reason);

        FlowFacts curl = noDomain.ToBuilder().SetProcessName("curl.exe").Build();
        PolicyDecision notMatched = PolicyEvaluator.Evaluate(snapshot, curl);
        Assert.Equal(PolicyDecisionKind.Direct, notMatched.Kind);
        Assert.Equal(RuleTraceOutcome.SkippedNotMatched, notMatched.Trace[0].Outcome);
        Assert.Equal("and:operand-false", notMatched.Trace[0].Matcher.Reason);

        FlowFacts unknown = new FlowFactsBuilder().SetDestinationPort(443).SetTransport(TransportProtocol.Tcp).Build();
        PolicyDecision skipped = PolicyEvaluator.Evaluate(snapshot, unknown);
        Assert.Equal(PolicyDecisionKind.Direct, skipped.Kind);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown, skipped.Trace[0].Outcome);
        Assert.Equal("and:operand-unknown", skipped.Trace[0].Matcher.Reason);
    }

    [Fact]
    public void Or_is_true_when_any_operand_is_true_even_if_an_earlier_operand_is_unknown()
    {
        FlowFacts facts = new FlowFactsBuilder().SetDestinationPort(8443).Build();
        MatcherDefinition matcher = PolicyMatcher.Or(
            PolicyMatcher.DomainSuffix("example.com"),
            PolicyMatcher.DestinationPort(8443));
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("or", matcher, PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts);
        Assert.Equal(PolicyDecisionKind.Block, decision.Kind);
        Assert.Equal("or:operand-true", decision.Trace[0].Matcher.Reason);
        Assert.Equal(2, decision.Trace[0].Matcher.Children.Length);
    }

    [Theory]
    [InlineData("example.test", true)]
    [InlineData("api.example.test", true)]
    [InlineData("EXAMPLE.TEST.", true)]
    [InlineData("notexample.test", false)]
    [InlineData("example.test.evil.test", false)]
    [InlineData("example.invalid", false)]
    public void Domain_suffix_hits_apex_and_label_subdomains_only(string domain, bool matches)
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("suffix", PolicyMatcher.DomainSuffix(".Example.TEST."), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);
        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, Facts(domain));
        Assert.Equal(matches ? PolicyDecisionKind.Block : PolicyDecisionKind.Direct, decision.Kind);
        Assert.Equal(matches ? "suffix" : "match", decision.MatchedRuleId);
    }

    [Theory]
    [InlineData("api.example.com", true)]
    [InlineData("api.example.com.evil.test", false)]
    [InlineData("www.example.com", false)]
    public void Domain_exact_does_not_match_subdomains_or_suffix_tricks(string domain, bool matches)
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("exact", PolicyMatcher.DomainExact("Api.Example.COM."), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);
        Assert.Equal(matches ? PolicyDecisionKind.Block : PolicyDecisionKind.Direct, PolicyEvaluator.Evaluate(snapshot, Facts(domain)).Kind);
    }

    [Theory]
    [InlineData("cdn-tracker.example", true)]
    [InlineData("TRACKER.example.", true)]
    [InlineData("tracker", true)]
    [InlineData("cdn-tra-cker.example", false)]
    public void Domain_keyword_is_normalized_substring_match(string domain, bool matches)
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("keyword", PolicyMatcher.DomainKeyword("Tracker"), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);
        Assert.Equal(matches ? PolicyDecisionKind.Block : PolicyDecisionKind.Direct, PolicyEvaluator.Evaluate(snapshot, Facts(domain)).Kind);
    }

    [Theory]
    [InlineData("api12.example.com", true)]
    [InlineData("API12.EXAMPLE.COM", true)]
    [InlineData("apiX.example.com", false)]
    [InlineData("xapi12.example.com", false)]
    public void Bounded_regular_expression_is_case_insensitive_and_matches_normalized_domain(string domain, bool matches)
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("regex", PolicyMatcher.DomainRegex(@"^api[0-9]+\.example\.com$"), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);
        Assert.Equal(matches ? PolicyDecisionKind.Block : PolicyDecisionKind.Direct, PolicyEvaluator.Evaluate(snapshot, Facts(domain)).Kind);
    }

    [Fact]
    public void Nested_quantifiers_use_nonbacktracking_engine_and_complete_quickly()
    {
        string domain = new string('a', 63) + "." + new string('b', 63) + ".example";
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("linear", PolicyMatcher.DomainRegex(@"^(a+)+$"), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);
        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, Facts(domain));
        Assert.Equal(PolicyDecisionKind.Direct, decision.Kind);
        Assert.Equal("domain:regex-mismatch", decision.Trace[0].Matcher.Reason);
    }

    [Fact]
    public void Destination_cidr_handles_ipv4_ipv6_and_mapped_facts()
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("v4", PolicyMatcher.DestinationPrefix("192.0.2.0/24"), PolicyActionDefinition.Block()),
            Rule("v6", PolicyMatcher.DestinationPrefix("2001:db8:1::/48"), PolicyActionDefinition.Reject()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);

        Assert.Equal(PolicyDecisionKind.Block, PolicyEvaluator.Evaluate(snapshot, Facts(destination: "192.0.2.255")).Kind);
        Assert.Equal(PolicyDecisionKind.Block, PolicyEvaluator.Evaluate(snapshot, Facts(destination: "::ffff:192.0.2.9")).Kind);
        Assert.Equal(PolicyDecisionKind.Block, PolicyEvaluator.Evaluate(snapshot, Facts(destination: "192.0.2.0")).Kind);
        Assert.Equal(PolicyDecisionKind.Direct, PolicyEvaluator.Evaluate(snapshot, Facts(destination: "198.51.100.1")).Kind);
        Assert.Equal(PolicyDecisionKind.Reject, PolicyEvaluator.Evaluate(snapshot, Facts(destination: "2001:db8:1:ffff::1")).Kind);
        Assert.Equal(PolicyDecisionKind.Direct, PolicyEvaluator.Evaluate(snapshot, Facts(destination: "2001:db8:2::1")).Kind);
        Assert.Equal(PolicyDecisionKind.Direct, PolicyEvaluator.Evaluate(snapshot, FlowFacts.Empty).Kind);
    }

    [Fact]
    public void Source_and_interface_address_prefixes_match_only_when_supplied()
    {
        FlowFacts facts = new FlowFactsBuilder()
            .SetSourceAddress("198.51.100.23")
            .AddInterfaceAddress(IPAddress.Parse("203.0.113.20"), "eth0", FactOrigin.System("address-list"))
            .SetDestinationAddress("8.8.8.8")
            .Build();
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("src", PolicyMatcher.SourcePrefix("198.51.100.0/24"), PolicyActionDefinition.Block()),
            Rule("if", PolicyMatcher.InterfaceAddressPrefix("203.0.113.0/24"), PolicyActionDefinition.Reject()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);

        PolicyDecision first = PolicyEvaluator.Evaluate(snapshot, facts);
        Assert.Equal(PolicyDecisionKind.Block, first.Kind);
        PolicyDecision withoutSource = PolicyEvaluator.Evaluate(snapshot, facts.ToBuilder().SetSourceAddress((IPAddress?)null).Build());
        Assert.Equal(PolicyDecisionKind.Reject, withoutSource.Kind);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown, withoutSource.Trace[0].Outcome);
        Assert.Equal("missing:source-address", withoutSource.Trace[0].Matcher.Reason);
        PolicyDecision empty = PolicyEvaluator.Evaluate(snapshot, FlowFacts.Empty);
        Assert.Equal(PolicyDecisionKind.Direct, empty.Kind);
        Assert.Equal("missing:interface-address", empty.Trace[1].Matcher.Reason);
    }

    [Fact]
    public void Port_ranges_are_inclusive_and_check_both_source_and_destination()
    {
        FlowFacts facts = new FlowFactsBuilder().SetSourcePort(50000).SetDestinationPort(8443).Build();
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("dst", PolicyMatcher.DestinationPortRange(8443, 8443), PolicyActionDefinition.Block()),
            Rule("src", PolicyMatcher.SourcePortRange(50000, 60000), PolicyActionDefinition.Reject()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);

        Assert.Equal(PolicyDecisionKind.Block, PolicyEvaluator.Evaluate(snapshot, facts).Kind);
        Assert.Equal(PolicyDecisionKind.Block, PolicyEvaluator.Evaluate(snapshot, facts.ToBuilder().SetDestinationPort(8443).SetSourcePort(49999).Build()).Kind);
        PolicyDecision src = PolicyEvaluator.Evaluate(snapshot, facts.ToBuilder().SetDestinationPort(8442).SetSourcePort(50000).Build());
        Assert.Equal(PolicyDecisionKind.Reject, src.Kind);
        Assert.Equal("src", src.MatchedRuleId);
        PolicyDecision missing = PolicyEvaluator.Evaluate(snapshot, FlowFacts.Empty);
        Assert.Equal("missing:destination-port", missing.Trace[0].Matcher.Reason);
        Assert.Equal("missing:source-port", missing.Trace[1].Matcher.Reason);
    }

    [Fact]
    public void Domain_process_package_network_wifi_interface_transport_and_application_conditions_match()
    {
        FlowFacts facts = new FlowFactsBuilder()
            .SetExplicitRequestDomain("Api.Example.com.")
            .SetDestinationAddress("203.0.113.10")
            .SetDestinationPort(443)
            .SetTransport(TransportProtocol.Tcp)
            .SetApplicationProtocol(ApplicationProtocol.Tls)
            .SetProcessName("C:/Program Files/Browser/BROWSER.EXE")
            .SetPackageName("com.example.Browser")
            .SetNetworkType(NetworkType.Wifi)
            .SetWifiSsid("HomeNet")
            .SetInterfaceName("WLAN0")
            .AddInterfaceAddress(IPAddress.Parse("192.168.1.25"), "wlan0")
            .Build();
        MatcherDefinition matcher = PolicyMatcher.And(
            PolicyMatcher.DomainSuffix("example.com"),
            PolicyMatcher.DestinationPrefix("203.0.113.0/24"),
            PolicyMatcher.DestinationPort(443),
            PolicyMatcher.Transport(TransportProtocol.Tcp),
            PolicyMatcher.ApplicationProtocol(ApplicationProtocol.Tls),
            PolicyMatcher.ProcessName("browser"),
            PolicyMatcher.PackageName("COM.EXAMPLE.BROWSER"),
            PolicyMatcher.NetworkType(NetworkType.Wifi),
            PolicyMatcher.WifiSsid("HomeNet"),
            PolicyMatcher.InterfaceName("wlan0"),
            PolicyMatcher.InterfaceAddressPrefix("192.168.1.0/24"));
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("all-facts", matcher, PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);

        PolicyDecision hit = PolicyEvaluator.Evaluate(snapshot, facts);
        Assert.Equal(PolicyDecisionKind.Block, hit.Kind);
        Assert.Equal("and:all-true", hit.Trace[0].Matcher.Reason);
        Assert.Equal(11, hit.Trace[0].Matcher.Children.Length);

        FlowFacts missingProcess = facts.ToBuilder().SetProcessName(null).Build();
        PolicyDecision skipped = PolicyEvaluator.Evaluate(snapshot, missingProcess);
        Assert.Equal(PolicyDecisionKind.Direct, skipped.Kind);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown, skipped.Trace[0].Outcome);
        Assert.Equal("missing:process-name", skipped.Trace[0].Matcher.Detail);

        FlowFacts wrongSsidCase = facts.ToBuilder().SetWifiSsid("homenet").Build();
        Assert.Equal(PolicyDecisionKind.Direct, PolicyEvaluator.Evaluate(snapshot, wrongSsidCase).Kind);
        FlowFacts wrongTransport = facts.ToBuilder().SetTransport(TransportProtocol.Udp).Build();
        Assert.Equal(PolicyDecisionKind.Direct, PolicyEvaluator.Evaluate(snapshot, wrongTransport).Kind);
        FlowFacts wrongNetwork = facts.ToBuilder().SetNetworkType(NetworkType.Cellular).Build();
        Assert.Equal(PolicyDecisionKind.Direct, PolicyEvaluator.Evaluate(snapshot, wrongNetwork).Kind);
    }

    [Fact]
    public void Action_kinds_are_explicit_and_never_synthesize_success_or_invent_exit()
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("dns", PolicyMatcher.DomainExact("dns.example"), PolicyActionDefinition.Dns("secure-resolver")),
            Rule("block", PolicyMatcher.DomainExact("block.example"), PolicyActionDefinition.Block()),
            Rule("reject", PolicyMatcher.DomainExact("reject.example"), PolicyActionDefinition.Reject()),
            Rule("direct", PolicyMatcher.DomainExact("direct.example"), PolicyActionDefinition.Direct()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);

        PolicyDecision dns = PolicyEvaluator.Evaluate(snapshot, Facts("dns.example"));
        Assert.Equal(PolicyDecisionKind.Dns, dns.Kind);
        Assert.Equal("secure-resolver", dns.Action?.TargetId);
        Assert.False(dns.UsesPolicyExit);
        Assert.False(dns.PermitsDirectEgress);
        Assert.Null(dns.Exit);

        foreach ((string domain, PolicyDecisionKind kind) in new[]
        {
            ("block.example", PolicyDecisionKind.Block),
            ("reject.example", PolicyDecisionKind.Reject),
            ("direct.example", PolicyDecisionKind.Direct),
        })
        {
            PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, Facts(domain));
            Assert.Equal(kind, decision.Kind);
            Assert.Null(decision.Exit);
            Assert.False(decision.UsesPolicyExit);
            Assert.Equal(kind == PolicyDecisionKind.Direct, decision.PermitsDirectEgress);
        }
    }
}
