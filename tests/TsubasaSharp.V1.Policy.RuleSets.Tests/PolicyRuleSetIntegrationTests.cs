namespace TsubasaSharp.V1.Policy.RuleSets.Tests;

public sealed class PolicyRuleSetIntegrationTests
{
    private static PolicyDocument CreateDocument(string? requiredVersion) => new()
    {
        Id = "ruleset-adapter-integration",
        Rules =
        [
            new PolicyRuleDefinition(
                PolicyMatcher.RuleSet(TestRuleSets.Id, requiredVersion),
                PolicyActionDefinition.Block(),
                "ruleset-block"),
            new PolicyRuleDefinition(PolicyMatcher.MatchAll(), PolicyActionDefinition.Direct(), "default-direct"),
        ],
    };

    private static PolicyCompilationResult Compile(RuleSetCatalog catalog, string? requiredVersion) =>
        PolicyCompiler.Compile(CreateDocument(requiredVersion), new PolicyCompileOptions { RuleSets = catalog });

    [Fact]
    public void Compiled_policy_evaluates_real_compiled_ruleset_facts_with_all_three_outcomes()
    {
        PolicyCompilationResult compilation = Compile(TestRuleSets.Catalog(), TestRuleSets.Version);
        Assert.True(compilation.Succeeded, Describe(compilation));
        Assert.False(compilation.HasErrors);
        CompiledPolicySnapshot snapshot = Assert.IsType<CompiledPolicySnapshot>(compilation.Snapshot);

        PolicyDecision blocked = PolicyEvaluator.Evaluate(snapshot, TestRuleSets.Facts("blocked.example"));
        Assert.Equal(PolicyDecisionKind.Block, blocked.Kind);
        Assert.Equal("ruleset-block", blocked.MatchedRuleId);
        Assert.Single(blocked.Trace);
        Assert.Equal(RuleTraceOutcome.Matched, blocked.Trace[0].Outcome);
        Assert.Equal(MatcherTraceStatus.True, blocked.Trace[0].Matcher.Status);
        Assert.Contains("matched rule 0", blocked.Trace[0].Matcher.Detail ?? string.Empty);

        PolicyDecision allowed = PolicyEvaluator.Evaluate(snapshot, TestRuleSets.Facts("allowed.example"));
        Assert.Equal(PolicyDecisionKind.Direct, allowed.Kind);
        Assert.Equal("default-direct", allowed.MatchedRuleId);
        Assert.Equal(2, allowed.Trace.Length);
        Assert.Equal(RuleTraceOutcome.SkippedNotMatched, allowed.Trace[0].Outcome);
        Assert.Equal(MatcherTraceStatus.False, allowed.Trace[0].Matcher.Status);
        Assert.Contains("no rule matched", allowed.Trace[0].Matcher.Detail ?? string.Empty);

        PolicyDecision unknown = PolicyEvaluator.Evaluate(snapshot, FlowFacts.Empty);
        Assert.Equal(PolicyDecisionKind.Direct, unknown.Kind);
        Assert.Equal("default-direct", unknown.MatchedRuleId);
        Assert.Equal(2, unknown.Trace.Length);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown, unknown.Trace[0].Outcome);
        Assert.Equal(MatcherTraceStatus.Unknown, unknown.Trace[0].Matcher.Status);
        Assert.Contains("skipped", unknown.Trace[0].Matcher.Detail ?? string.Empty);
    }

    [Fact]
    public void Required_version_mismatch_rejects_the_whole_policy_compilation()
    {
        PolicyCompilationResult compilation = Compile(TestRuleSets.Catalog(), "2.0.0");

        Assert.False(compilation.Succeeded);
        Assert.Null(compilation.Snapshot);
        PolicyDiagnostic diagnostic = AssertDiagnostic(compilation, PolicyDiagnosticCode.RuleSetVersionMismatch);
        Assert.Contains("2.0.0", diagnostic.Message);
        Assert.Contains(TestRuleSets.Version, diagnostic.Message);
    }

    [Theory]
    [InlineData(RuleSetFixture.UnsupportedVersion, PolicyDiagnosticCode.RuleSetUnsupported)]
    [InlineData(RuleSetFixture.AdGuard, PolicyDiagnosticCode.RuleSetUnsupported)]
    [InlineData(RuleSetFixture.UnsupportedRegex, PolicyDiagnosticCode.RuleSetUnsupported)]
    [InlineData(RuleSetFixture.Corrupt, PolicyDiagnosticCode.RuleSetUnavailable)]
    public void Load_failure_diagnostic_never_becomes_a_negative_match(RuleSetFixture fixture, PolicyDiagnosticCode expectedCode)
    {
        PolicyCompilationResult compilation = Compile(TestRuleSets.Catalog(fixture), TestRuleSets.Version);

        Assert.False(compilation.Succeeded);
        Assert.Null(compilation.Snapshot);
        AssertDiagnostic(compilation, expectedCode);
    }

    [Fact]
    public void Missing_rule_set_rejects_compilation_before_matcher_creation()
    {
        PolicyCompilationResult compilation = Compile(RuleSetCatalog.Empty, null);

        Assert.False(compilation.Succeeded);
        Assert.Null(compilation.Snapshot);
        AssertDiagnostic(compilation, PolicyDiagnosticCode.RuleSetNotFound);
    }

    private static PolicyDiagnostic AssertDiagnostic(PolicyCompilationResult compilation, PolicyDiagnosticCode expectedCode)
    {
        PolicyDiagnostic diagnostic = Assert.Single(
            compilation.Diagnostics,
            d => d.Severity == PolicyDiagnosticSeverity.Error && d.Code == expectedCode);
        Assert.Equal(TestRuleSets.Id, diagnostic.RuleSetId);
        Assert.Equal("ruleset-block", diagnostic.RuleId);
        Assert.Equal("rules[0].matcher", diagnostic.MatcherPath);
        Assert.False(string.IsNullOrWhiteSpace(diagnostic.Message));
        return diagnostic;
    }

    private static string Describe(PolicyCompilationResult result) =>
        string.Join(Environment.NewLine, result.Diagnostics.Select(d => $"{d.Severity} {d.Code}: {d.Message}"));
}
