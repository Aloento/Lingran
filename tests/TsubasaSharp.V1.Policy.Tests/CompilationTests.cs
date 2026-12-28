using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy.Tests;

public sealed class CompilationTests
{
    [Fact]
    public void RuleBasedDocumentWithoutTerminalMatchIsRejected()
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("only", PolicyMatcher.DomainExact("example.com"), PolicyActionDefinition.Direct()),
        ]);

        Assert.False(result.Succeeded);
        Assert.Null(result.Snapshot);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.MissingTerminalMatch && d.Severity == PolicyDiagnosticSeverity.Error);
    }

    [Fact]
    public void EmptyRuleListIsRejectedAsMissingTerminalMatch()
    {
        PolicyCompilationResult result = TestPolicies.CompileRule([]);
        Assert.False(result.Succeeded);
        Assert.Null(result.Snapshot);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.MissingTerminalMatch);
    }

    [Fact]
    public void MatchAllMustBeUniqueAndLast()
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.CatchAll(PolicyActionDefinition.Direct(), "early"),
            TestPolicies.Rule("later", PolicyMatcher.DomainExact("example.com"), PolicyActionDefinition.Block()),
            TestPolicies.CatchAll(PolicyActionDefinition.Direct(), "last"),
        ]);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.MatchAllNotLast && d.RuleId == "early");
    }

    [Fact]
    public void DuplicateMatchAllIsRejected()
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.CatchAll(PolicyActionDefinition.Direct(), "match-a"),
            TestPolicies.CatchAll(PolicyActionDefinition.Direct(), "match-b"),
        ]);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.MatchAllNotLast && d.RuleId == "match-a");
    }

    [Fact]
    public void NullRuleAndNullMatcherAreRejectedTogether()
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            null!,
            new PolicyRuleDefinition(null!, PolicyActionDefinition.Direct(), "null-matcher"),
            TestPolicies.CatchAll(PolicyActionDefinition.Direct()),
        ]);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.NullRule);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.NullMatcher && d.RuleId == "null-matcher");
    }

    [Fact]
    public void CompositeMatchersRejectEmptyOperands()
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("empty-and", PolicyMatcher.And(), PolicyActionDefinition.Direct()),
            TestPolicies.Rule("empty-or", PolicyMatcher.Or(), PolicyActionDefinition.Direct()),
            TestPolicies.Rule("null-child", new AndMatcherDefinition(new MatcherDefinition[] { null! }), PolicyActionDefinition.Direct()),
            TestPolicies.CatchAll(PolicyActionDefinition.Direct()),
        ]);

        Assert.False(result.Succeeded);
        Assert.Equal(2, result.Diagnostics.Count(d => d.Code == PolicyDiagnosticCode.EmptyCompositeMatcher));
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.NullMatcherOperand && d.RuleId == "null-child");
    }

    [Theory]
    [InlineData("(?=example)")]
    [InlineData("(?<=ex)ample")]
    [InlineData("(example)\\1")]
    [InlineData("(?>example)")]
    [InlineData("[unterminated")]
    public void NonLinearOrMalformedRegexRejectsWholeSnapshot(string pattern)
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("regex", PolicyMatcher.DomainRegex(pattern), PolicyActionDefinition.Direct()),
            TestPolicies.CatchAll(PolicyActionDefinition.Block()),
        ]);

        Assert.False(result.Succeeded);
        Assert.Null(result.Snapshot);
        PolicyDiagnostic diagnostic = result.Diagnostics.SingleOrDefault(d => d.Code == PolicyDiagnosticCode.InvalidRegexPattern)!;
        Assert.NotNull(diagnostic);
        Assert.Equal("regex", diagnostic.RuleId);
        Assert.Equal("rules[0].matcher", diagnostic.MatcherPath);
    }

    [Fact]
    public void RegexLengthBudgetIsEnforced()
    {
        PolicyCompileOptions options = new() { Limits = PolicyLimits.Default with { MaxRegexLength = 8 } };
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("long", PolicyMatcher.DomainRegex("abcdefghi"), PolicyActionDefinition.Direct()),
            TestPolicies.CatchAll(PolicyActionDefinition.Block()),
        ],
            options: options);

        Assert.False(result.Succeeded);
        Assert.Null(result.Snapshot);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.RegexPatternTooLong && d.RuleId == "long");
    }

    [Fact]
    public void MatcherDepthBudgetIsEnforced()
    {
        MatcherDefinition nested = PolicyMatcher.MatchAll();
        for (int i = 0; i < 4; i++)
        {
            nested = PolicyMatcher.Not(nested);
        }

        PolicyCompileOptions options = new() { Limits = PolicyLimits.Default with { MaxMatcherDepth = 4 } };
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("deep", nested, PolicyActionDefinition.Direct()),
            TestPolicies.CatchAll(PolicyActionDefinition.Block()),
        ],
            options: options);

        Assert.False(result.Succeeded);
        Assert.Null(result.Snapshot);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.MatcherDepthExceeded && d.RuleId == "deep");
    }

    [Fact]
    public void MatcherNodeBudgetIsEnforcedAndReportedOnce()
    {
        PolicyCompileOptions options = new() { Limits = PolicyLimits.Default with { MaxMatcherNodes = 3 } };
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("wide", PolicyMatcher.And(
                PolicyMatcher.DomainExact("a.example"),
                PolicyMatcher.DomainExact("b.example"),
                PolicyMatcher.DomainExact("c.example")), PolicyActionDefinition.Direct()),
            TestPolicies.CatchAll(PolicyActionDefinition.Block()),
        ],
            options: options);

        Assert.False(result.Succeeded);
        Assert.Single(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.MatcherNodeLimitExceeded);
    }

    [Theory]
    [InlineData("example.com:443")]
    [InlineData("*.example.com")]
    [InlineData("exa mple.com")]
    [InlineData("192.0.2.1")]
    public void InvalidExactDomainPatternIsRejected(string pattern)
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("bad-domain", PolicyMatcher.DomainExact(pattern), PolicyActionDefinition.Direct()),
            TestPolicies.CatchAll(PolicyActionDefinition.Block()),
        ]);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.InvalidDomainPattern && d.RuleId == "bad-domain");
    }

    [Theory]
    [InlineData("")]
    [InlineData("bad keyword")]
    [InlineData("exa/mple")]
    public void InvalidDomainKeywordIsRejected(string pattern)
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("bad-keyword", PolicyMatcher.DomainKeyword(pattern), PolicyActionDefinition.Direct()),
            TestPolicies.CatchAll(PolicyActionDefinition.Block()),
        ]);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.InvalidDomainKeyword && d.RuleId == "bad-keyword");
    }

    [Theory]
    [InlineData("192.0.2.0")]
    [InlineData("192.0.2.0/33")]
    [InlineData("2001:db8::/129")]
    [InlineData("not-a-prefix")]
    [InlineData("2001:db8::1%eth0/64")]
    public void InvalidCidrIsRejected(string prefix)
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("bad-cidr", PolicyMatcher.DestinationPrefix(prefix), PolicyActionDefinition.Direct()),
            TestPolicies.CatchAll(PolicyActionDefinition.Block()),
        ]);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.InvalidCidrPrefix && d.RuleId == "bad-cidr");
    }

    [Theory]
    [InlineData(-1, 10)]
    [InlineData(0, 65536)]
    [InlineData(100, 99)]
    public void InvalidPortRangeIsRejected(int start, int end)
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("bad-port", PolicyMatcher.DestinationPortRange(start, end), PolicyActionDefinition.Direct()),
            TestPolicies.CatchAll(PolicyActionDefinition.Block()),
        ]);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.InvalidPortRange && d.RuleId == "bad-port");
    }

    [Fact]
    public void UndefinedEnumsInMatcherAreRejected()
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("bad-enum", new TransportMatcherDefinition((TransportProtocol)999), PolicyActionDefinition.Direct()),
            TestPolicies.CatchAll(PolicyActionDefinition.Block()),
        ]);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.InvalidEnumValue && d.RuleId == "bad-enum");
    }

    [Fact]
    public void MissingRouteTargetIsRejected()
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("route", PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("missing")),
        ]);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.UnknownRoutePolicy && d.RuleId == "route");
    }

    [Fact]
    public void DnsActionRequiresNonEmptyBehaviorId()
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("dns", PolicyMatcher.MatchAll(), PolicyActionDefinition.Dns(" ")),
        ]);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.InvalidActionTarget && d.RuleId == "dns");
    }

    [Fact]
    public void ExitPoolValidationCollectsAllStructuralErrors()
    {
        PolicyDocument document = new()
        {
            Id = "invalid-pools",
            Rules = [TestPolicies.CatchAll(PolicyActionDefinition.Direct())],
            ExitPools =
            [
                TestPolicies.Pool("empty"),
                new ExitPoolDefinition("bad-weight", [new ExitCandidateDefinition("node-a", Weight: 0), new ExitCandidateDefinition("node-b", Weight: double.NaN)]),
                new ExitPoolDefinition("duplicate-node", [new ExitCandidateDefinition("node-a"), new ExitCandidateDefinition("node-a")]),
                TestPolicies.TwoNodes("empty"),
            ],
        };

        PolicyCompilationResult result = TestPolicies.Compile(document);

        Assert.False(result.Succeeded);
        Assert.Null(result.Snapshot);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.EmptyExitPool);
        Assert.Equal(2, result.Diagnostics.Count(d => d.Code == PolicyDiagnosticCode.InvalidExitWeight));
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.DuplicateNodeInPool);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.DuplicateExitPoolId);
    }

    [Fact]
    public void RoutePolicyValidationRejectsMissingPoolUnknownManualNodeAndBadWeights()
    {
        PolicyDocument document = new()
        {
            Id = "invalid-routes",
            Rules = [TestPolicies.CatchAll(PolicyActionDefinition.Direct())],
            ExitPools = [TestPolicies.TwoNodes()],
            RoutePolicies =
            [
                TestPolicies.Route("no-pool", new AutoSelectorDefinition(), "missing"),
                TestPolicies.Route("manual-missing", new ManualSelectorDefinition("node-x")),
                new RoutePolicyDefinition("weights", "pool", new SmartSelectorDefinition(new SmartSelectorWeights { Health = 0, Latency = 0, SuccessRate = 0 })),
                new RoutePolicyDefinition("mismatched", "pool", new AutoSelectorDefinition { Kind = ExitSelectorKind.Manual }),
                new RoutePolicyDefinition("empty-pool-ref", " ", new AutoSelectorDefinition()),
            ],
        };

        PolicyCompilationResult result = TestPolicies.Compile(document);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.UnknownExitPool && d.RoutePolicyId == "no-pool");
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.ManualExitNodeNotFound && d.RoutePolicyId == "manual-missing");
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.InvalidSmartWeights && d.RoutePolicyId == "weights");
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.InvalidSelector && d.RoutePolicyId == "mismatched");
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.MissingRoutePolicyReference && d.RoutePolicyId == "empty-pool-ref");
    }

    [Fact]
    public void ValidManualSelectorCompilesWithExplicitWarning()
    {
        PolicyDocument document = TestPolicies.RuleDocument(
            [TestPolicies.CatchAll(PolicyActionDefinition.Direct())],
            [TestPolicies.TwoNodes()],
            [TestPolicies.Route("manual-route", new ManualSelectorDefinition("node-a"))]);

        PolicyCompilationResult result = TestPolicies.Compile(document);

        Assert.True(result.Succeeded, TestPolicies.Diagnostics(result));
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.ManualSelectorMaySelectUnhealthy && d.Severity == PolicyDiagnosticSeverity.Warning && d.RoutePolicyId == "manual-route");
        Assert.Contains(result.Snapshot!.Diagnostics, d => d.Code == PolicyDiagnosticCode.ManualSelectorMaySelectUnhealthy);
    }

    [Fact]
    public void GlobalProxyModeInjectsTerminalRouteRuleAndRejectsRules()
    {
        PolicyCompilationResult valid = TestPolicies.Compile(new PolicyDocument
        {
            Id = "global",
            Mode = PolicyMode.GlobalProxy,
            GlobalRoutePolicyId = "route",
            ExitPools = [TestPolicies.TwoNodes()],
            RoutePolicies = [TestPolicies.Route("route", new AutoSelectorDefinition())],
        });

        Assert.True(valid.Succeeded, TestPolicies.Diagnostics(valid));
        CompiledPolicyRule only = Assert.Single(valid.Snapshot!.Rules);
        Assert.Equal(PolicyCompiler.GlobalRuleId, only.Id);
        Assert.Equal(PolicyActionKind.Route, only.Action.Kind);
        Assert.True(only.IsTerminalMatchAll);

        PolicyCompilationResult invalid = TestPolicies.Compile(new PolicyDocument
        {
            Id = "global-with-rules",
            Mode = PolicyMode.GlobalProxy,
            GlobalRoutePolicyId = "route",
            Rules = [TestPolicies.CatchAll(PolicyActionDefinition.Direct())],
            ExitPools = [TestPolicies.TwoNodes()],
            RoutePolicies = [TestPolicies.Route("route", new AutoSelectorDefinition())],
        });

        Assert.False(invalid.Succeeded);
        Assert.Contains(invalid.Diagnostics, d => d.Code == PolicyDiagnosticCode.RulesNotAllowedInMode);
    }

    [Fact]
    public void GlobalProxyModeRequiresAnExistingRoutePolicy()
    {
        PolicyCompilationResult missingId = TestPolicies.Compile(new PolicyDocument { Id = "p", Mode = PolicyMode.GlobalProxy });
        PolicyCompilationResult missingRoute = TestPolicies.Compile(new PolicyDocument { Id = "p", Mode = PolicyMode.GlobalProxy, GlobalRoutePolicyId = "absent" });

        Assert.False(missingId.Succeeded);
        Assert.Contains(missingId.Diagnostics, d => d.Code == PolicyDiagnosticCode.MissingGlobalRoutePolicy);
        Assert.False(missingRoute.Succeeded);
        Assert.Contains(missingRoute.Diagnostics, d => d.Code == PolicyDiagnosticCode.GlobalRoutePolicyNotFound);
    }

    [Fact]
    public void ExplicitDirectModeInjectsMatchAndWarns()
    {
        PolicyCompilationResult result = TestPolicies.Compile(new PolicyDocument { Id = "direct", Mode = PolicyMode.ExplicitDirect });

        Assert.True(result.Succeeded, TestPolicies.Diagnostics(result));
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.ExplicitDirectModeActive && d.Severity == PolicyDiagnosticSeverity.Warning);
        CompiledPolicyRule only = Assert.Single(result.Snapshot!.Rules);
        Assert.Equal(PolicyCompiler.ExplicitDirectRuleId, only.Id);
        Assert.Equal(PolicyActionKind.Direct, only.Action.Kind);
        Assert.True(only.IsTerminalMatchAll);
    }

    [Fact]
    public void UndefinedModeIsRejected()
    {
        PolicyCompilationResult result = TestPolicies.Compile(new PolicyDocument { Id = "p", Mode = (PolicyMode)777 });

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.InvalidMode);
    }

    [Fact]
    public void InvalidAdditionalProtectionPrefixIsRejected()
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
            [TestPolicies.CatchAll(PolicyActionDefinition.Direct())],
            options: new PolicyCompileOptions { AdditionalProtectedPrefixes = ["not-a-cidr"] });

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.InvalidProtectionPrefix);
    }

    [Fact]
    public void CompilationIsDeterministicAndFingerprintChangesWithSemantics()
    {
        PolicyDocument document = TestPolicies.RuleDocument(
            [TestPolicies.Rule("block", PolicyMatcher.DomainExact("example.com"), PolicyActionDefinition.Block()), TestPolicies.CatchAll(PolicyActionDefinition.Direct())]);

        CompiledPolicySnapshot first = TestPolicies.Snapshot(document);
        CompiledPolicySnapshot second = TestPolicies.Snapshot(document);
        PolicyDocument changedDocument = TestPolicies.RuleDocument(
            [TestPolicies.Rule("block", PolicyMatcher.DomainExact("example.org"), PolicyActionDefinition.Block()), TestPolicies.CatchAll(PolicyActionDefinition.Direct())], id: document.Id);
        CompiledPolicySnapshot changed = TestPolicies.Snapshot(changedDocument);

        Assert.Equal(first.Fingerprint, second.Fingerprint);
        Assert.Equal(first.Revision, first.Fingerprint);
        Assert.Matches("^[0-9a-f]{64}$", first.Fingerprint);
        Assert.NotEqual(first.Fingerprint, changed.Fingerprint);
    }
}

public sealed class CompilationRuleSetReferenceTests
{
    [Fact]
    public void MissingOrUnavailableRuleSetRejectsWholeCompilation()
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("reference", PolicyMatcher.RuleSet("blocklist"), PolicyActionDefinition.Block()),
            TestPolicies.CatchAll(PolicyActionDefinition.Direct()),
        ],
            options: new PolicyCompileOptions { RuleSets = new FakeCatalog(_ => RuleSetResolution.NotFound("missing in catalog")) });

        Assert.False(result.Succeeded);
        Assert.Null(result.Snapshot);
        PolicyDiagnostic diagnostic = Assert.Single(result.Diagnostics, d => d.Code == PolicyDiagnosticCode.RuleSetNotFound);
        Assert.Equal("reference", diagnostic.RuleId);
        Assert.Equal("blocklist", diagnostic.RuleSetId);
        Assert.Equal("rules[0].matcher", diagnostic.MatcherPath);
    }

    [Theory]
    [InlineData(RuleSetResolutionStatus.Unavailable, PolicyDiagnosticCode.RuleSetUnavailable)]
    [InlineData(RuleSetResolutionStatus.Unsupported, PolicyDiagnosticCode.RuleSetUnsupported)]
    [InlineData(RuleSetResolutionStatus.VersionMismatch, PolicyDiagnosticCode.RuleSetVersionMismatch)]
    public void RuleSetResolutionProblemsMapToStableDiagnostics(RuleSetResolutionStatus status, PolicyDiagnosticCode expected)
    {
        PolicyCompilationResult result = TestPolicies.CompileRule(
        [
            TestPolicies.Rule("reference", PolicyMatcher.RuleSet("blocklist", "2.0"), PolicyActionDefinition.Block()),
            TestPolicies.CatchAll(PolicyActionDefinition.Direct()),
        ],
            options: new PolicyCompileOptions { RuleSets = new FakeCatalog(_ => new RuleSetResolution(status, null, "1.0", "problem")) });

        Assert.False(result.Succeeded);
        Assert.Contains(result.Diagnostics, d => d.Code == expected && d.RuleSetId == "blocklist" && d.RuleId == "reference");
    }

    [Fact]
    public void CatalogExceptionRejectsCompilationAndLastGoodRemainsAvailable()
    {
        CompiledPolicySnapshot baseline = TestPolicies.RuleSnapshot(
        [
            TestPolicies.Rule("block", PolicyMatcher.DomainExact("baseline.example"), PolicyActionDefinition.Block()),
            TestPolicies.CatchAll(PolicyActionDefinition.Direct()),
        ]);
        PolicyHandler handler = new(baseline);
        PolicyPublishResult failed = handler.Publish(
            TestPolicies.RuleDocument(
            [
                TestPolicies.Rule("reference", PolicyMatcher.RuleSet("blocklist"), PolicyActionDefinition.Block()),
                TestPolicies.CatchAll(PolicyActionDefinition.Direct()),
            ]),
            new PolicyCompileOptions { RuleSets = new FakeCatalog(_ => throw new InvalidOperationException("catalog offline")) });

        Assert.False(failed.Succeeded);
        Assert.Contains(failed.Diagnostics, d => d.Code == PolicyDiagnosticCode.RuleSetCatalogError);
        Assert.Same(baseline, handler.CurrentSnapshot);
        PolicyAssignment assignment = handler.Evaluate(TestPolicies.Facts("baseline.example"));
        Assert.Equal(PolicyDecisionKind.Block, assignment.Kind);
        Assert.Equal(baseline.Fingerprint, handler.CurrentSnapshot!.Fingerprint);
    }

    [Fact]
    public void ResolvedRuleSetIsInvokedAtRuntimeAndCanFailClosed()
    {
        FakeMatcher matcher = new("blocklist", "1.2.3", facts => facts.Domain.Value == "listed.example"
            ? RuleSetMatchResult.Matched("listed in fake catalog")
            : RuleSetMatchResult.NotMatched("not listed in fake catalog"));
        IRuleSetCatalog catalog = new FakeCatalog(_ => RuleSetResolution.Resolved(matcher));
        CompiledPolicySnapshot snapshot = TestPolicies.RuleSnapshot(
        [
            TestPolicies.Rule("reference", PolicyMatcher.RuleSet("blocklist", "1.2.3"), PolicyActionDefinition.Block()),
            TestPolicies.CatchAll(PolicyActionDefinition.Direct()),
        ],
            options: new PolicyCompileOptions { RuleSets = catalog });

        PolicyDecision matched = PolicyEvaluator.Evaluate(snapshot, TestPolicies.Facts("listed.example"));
        PolicyDecision skipped = PolicyEvaluator.Evaluate(snapshot, TestPolicies.Facts("other.example"));

        Assert.Equal(PolicyDecisionKind.Block, matched.Kind);
        Assert.Equal("reference", matched.MatchedRuleId);
        Assert.Equal(MatcherTraceStatus.True, matched.Trace[0].Matcher.Status);
        Assert.Equal(PolicyDecisionKind.Direct, skipped.Kind);
        Assert.Equal(RuleTraceOutcome.SkippedNotMatched, skipped.Trace[0].Outcome);
    }

    private sealed class FakeCatalog(Func<string, RuleSetResolution> resolve) : IRuleSetCatalog
    {
        public RuleSetResolution Resolve(string ruleSetId, string? requiredVersion) => resolve(ruleSetId);
    }

    private sealed class FakeMatcher(string id, string version, Func<FlowFacts, RuleSetMatchResult> match) : IRuleSetMatcher
    {
        public string Id => id;
        public string Version => version;
        public RuleSetMatchResult Match(FlowFacts facts) => match(facts);
    }
}
