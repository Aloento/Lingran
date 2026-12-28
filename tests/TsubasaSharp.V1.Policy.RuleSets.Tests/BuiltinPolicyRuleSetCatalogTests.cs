using TsubasaSharp.V1.RuleSets.Builtin;

namespace TsubasaSharp.V1.Policy.RuleSets.Tests;

public sealed class BuiltinPolicyRuleSetCatalogTests
{
    private const string PrivateSetId = "airlane-private";
    private const string OtherVersion = "v00000000";
    private const string NegativeDestination = "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";

    [Fact]
    public void OpenDefault_wraps_the_compiled_default_release_without_decoding_assets_again()
    {
        BuiltinRuleSetCatalog source = BuiltinRuleSetCatalog.OpenDefault();
        BuiltinPolicyRuleSetCatalog catalog = BuiltinPolicyRuleSetCatalog.OpenDefault();

        Assert.Same(catalog, BuiltinPolicyRuleSetCatalog.OpenDefault());
        Assert.Same(source, catalog.BuiltinCatalog);
        Assert.Equal(source.ReleaseId, catalog.ReleaseId);
        Assert.Equal(BuiltinRuleSets.ReleaseId, catalog.ReleaseId);
        Assert.Equal("v20261227", catalog.ReleaseId);
        Assert.Equal(16, source.Count);
        Assert.Equal(16, catalog.Entries.Count);
        Assert.Equal(
            source.Sets.Select(static set => set.Id).OrderBy(static id => id, StringComparer.Ordinal).ToArray(),
            catalog.Entries.Select(static entry => entry.Id).ToArray());
        Assert.All(catalog.Entries, static entry =>
        {
            Assert.Equal(RuleSetCatalogEntryStatus.Available, entry.Status);
            Assert.Equal("v20261227", entry.Version);
            Assert.Null(entry.Message);
        });
        Assert.False(TsubasaSharp.V1.RuleSets.RuleSetLimits.Default.AllowProvisionalAdGuard);
    }

    [Fact]
    public void Entries_are_an_immutable_ordinal_snapshot_and_the_same_source_can_be_wrapped()
    {
        BuiltinRuleSetCatalog source = BuiltinRuleSetCatalog.OpenDefault();
        BuiltinPolicyRuleSetCatalog catalog = BuiltinPolicyRuleSetCatalog.OpenDefault();
        BuiltinPolicyRuleSetCatalog second = new(source);

        Assert.NotSame(catalog, second);
        Assert.Same(source, second.BuiltinCatalog);
        Assert.Equal(catalog.Entries, second.Entries);
        Assert.False(catalog.Entries is RuleSetCatalogEntry[]);
        ICollection<RuleSetCatalogEntry> exposed = Assert.IsAssignableFrom<ICollection<RuleSetCatalogEntry>>(catalog.Entries);
        Assert.True(exposed.IsReadOnly);
        Assert.Throws<NotSupportedException>(() => exposed.Add(catalog.Entries[0]));
        Assert.Throws<ArgumentNullException>(() => new BuiltinPolicyRuleSetCatalog(null!));
    }

    [Fact]
    public void Every_built_in_id_resolves_at_the_release_version_and_reports_a_mismatch_without_a_matcher()
    {
        BuiltinPolicyRuleSetCatalog catalog = BuiltinPolicyRuleSetCatalog.OpenDefault();
        string release = catalog.ReleaseId;
        string[] ids = catalog.Entries.Select(static entry => entry.Id).ToArray();
        Assert.Equal(16, ids.Length);
        Assert.Equal(ids.Length, ids.Distinct(StringComparer.Ordinal).Count());

        foreach (string id in ids)
        {
            RuleSetResolution any = catalog.Resolve(id, null);
            RuleSetResolution whitespace = catalog.Resolve(id, " \t");
            RuleSetResolution equal = catalog.Resolve(id, release);
            Assert.Equal(RuleSetResolutionStatus.Resolved, any.Status);
            Assert.Equal(RuleSetResolutionStatus.Resolved, whitespace.Status);
            Assert.Equal(RuleSetResolutionStatus.Resolved, equal.Status);
            Assert.NotNull(any.Matcher);
            Assert.Same(any.Matcher, whitespace.Matcher);
            Assert.Same(any.Matcher, equal.Matcher);
            Assert.Equal(id, any.Matcher!.Id);
            Assert.Equal(release, any.Matcher.Version);
            Assert.Equal(release, any.ResolvedVersion);
            Assert.Null(any.Message);

            RuleSetResolution mismatch = catalog.Resolve(id, OtherVersion);
            Assert.Equal(RuleSetResolutionStatus.VersionMismatch, mismatch.Status);
            Assert.Null(mismatch.Matcher);
            Assert.Equal(release, mismatch.ResolvedVersion);
            Assert.Contains(id, mismatch.Message ?? string.Empty);
            Assert.Contains(OtherVersion, mismatch.Message ?? string.Empty);
            Assert.Contains(release, mismatch.Message ?? string.Empty);
        }
    }

    [Fact]
    public void Unknown_ids_are_not_found_ordinally_without_a_matcher()
    {
        BuiltinPolicyRuleSetCatalog catalog = BuiltinPolicyRuleSetCatalog.OpenDefault();

        RuleSetResolution missing = catalog.Resolve("airlane-missing", null);
        RuleSetResolution wrongCase = catalog.Resolve("AIRLANE-PRIVATE", catalog.ReleaseId);

        Assert.Equal(RuleSetResolutionStatus.NotFound, missing.Status);
        Assert.Equal(RuleSetResolutionStatus.NotFound, wrongCase.Status);
        Assert.Null(missing.Matcher);
        Assert.Null(wrongCase.Matcher);
        Assert.Null(missing.ResolvedVersion);
        Assert.Null(wrongCase.ResolvedVersion);
        Assert.Equal("Rule set 'airlane-missing' was not found in the catalog.", missing.Message);
        Assert.Throws<ArgumentNullException>(() => catalog.Resolve(null!, null));
    }

    [Fact]
    public void Private_set_matcher_maps_reserved_domain_positive_negative_unknown_and_failure_outcomes()
    {
        BuiltinPolicyRuleSetCatalog catalog = BuiltinPolicyRuleSetCatalog.OpenDefault();
        IRuleSetMatcher matcher = Assert.IsAssignableFrom<IRuleSetMatcher>(
            catalog.Resolve(PrivateSetId, catalog.ReleaseId).Matcher);

        RuleSetMatchResult matched = matcher.Match(WithDomain("probe.example"));
        Assert.Equal(RuleSetMatchStatus.Matched, matched.Status);
        Assert.Equal("matched rule 0 after 0 skipped rule(s)", matched.Reason);
        Assert.Null(matched.Detail);

        RuleSetMatchResult notMatched = matcher.Match(Facts("not-listed.example.com", NegativeDestination));
        Assert.Equal(RuleSetMatchStatus.NotMatched, notMatched.Status);
        Assert.Equal("no rule matched after 0 skipped rule(s)", notMatched.Reason);

        RuleSetMatchResult unknown = matcher.Match(FlowFacts.Empty);
        Assert.Equal(RuleSetMatchStatus.Unknown, unknown.Status);
        Assert.Contains("skipped because required facts were unknown", unknown.Reason ?? string.Empty);

        RuleSetMatchResult failed = matcher.Match(null!);
        Assert.Equal(RuleSetMatchStatus.Failed, failed.Status);
        Assert.Contains("null-facts", failed.Reason ?? string.Empty);
    }

    [Fact]
    public void Builtin_catalog_compiles_and_evaluates_matched_not_matched_and_unknown_flows()
    {
        BuiltinPolicyRuleSetCatalog catalog = BuiltinPolicyRuleSetCatalog.OpenDefault();
        PolicyCompilationResult compilation = Compile(catalog, catalog.ReleaseId);

        Assert.True(compilation.Succeeded, Describe(compilation));
        Assert.False(compilation.HasErrors);
        CompiledPolicySnapshot snapshot = Assert.IsType<CompiledPolicySnapshot>(compilation.Snapshot);

        PolicyDecision blocked = PolicyEvaluator.Evaluate(snapshot, WithDomain("probe.example"));
        Assert.Equal(PolicyDecisionKind.Block, blocked.Kind);
        Assert.Equal("builtin-ruleset-block", blocked.MatchedRuleId);
        RuleTrace matchedTrace = Assert.Single(blocked.Trace);
        Assert.Equal(RuleTraceOutcome.Matched, matchedTrace.Outcome);
        Assert.Equal(MatcherTraceStatus.True, matchedTrace.Matcher.Status);
        Assert.Contains("matched rule 0", matchedTrace.Matcher.Detail ?? string.Empty);

        PolicyDecision allowed = PolicyEvaluator.Evaluate(snapshot, Facts("not-listed.example.com", NegativeDestination));
        Assert.Equal(PolicyDecisionKind.Direct, allowed.Kind);
        Assert.Equal("builtin-default-direct", allowed.MatchedRuleId);
        Assert.Equal(2, allowed.Trace.Length);
        Assert.Equal(RuleTraceOutcome.SkippedNotMatched, allowed.Trace[0].Outcome);
        Assert.Equal(MatcherTraceStatus.False, allowed.Trace[0].Matcher.Status);

        PolicyDecision unknown = PolicyEvaluator.Evaluate(snapshot, FlowFacts.Empty);
        Assert.Equal(PolicyDecisionKind.Direct, unknown.Kind);
        Assert.Equal("builtin-default-direct", unknown.MatchedRuleId);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown, unknown.Trace[0].Outcome);
        Assert.Equal(MatcherTraceStatus.Unknown, unknown.Trace[0].Matcher.Status);
    }

    [Fact]
    public void Builtin_release_version_mismatch_rejects_policy_compilation_before_evaluation()
    {
        BuiltinPolicyRuleSetCatalog catalog = BuiltinPolicyRuleSetCatalog.OpenDefault();

        PolicyCompilationResult compilation = Compile(catalog, OtherVersion);

        Assert.False(compilation.Succeeded);
        Assert.Null(compilation.Snapshot);
        Assert.True(compilation.HasErrors);
        PolicyDiagnostic diagnostic = Assert.Single(
            compilation.Diagnostics,
            item => item.Severity == PolicyDiagnosticSeverity.Error
                && item.Code == PolicyDiagnosticCode.RuleSetVersionMismatch);
        Assert.Equal(PrivateSetId, diagnostic.RuleSetId);
        Assert.Equal("builtin-ruleset-block", diagnostic.RuleId);
        Assert.Equal("rules[0].matcher", diagnostic.MatcherPath);
        Assert.Contains(OtherVersion, diagnostic.Message);
        Assert.Contains(catalog.ReleaseId, diagnostic.Message);
    }

    private static FlowFacts WithDomain(string domain) => Facts(domain, destination: null);

    private static FlowFacts Facts(string domain, string? destination)
    {
        FlowFactsBuilder builder = new();
        builder.SetExplicitRequestDomain(domain);
        if (destination is not null)
        {
            builder.SetDestinationAddress(destination);
        }

        return builder.Build();
    }

    private static PolicyCompilationResult Compile(IRuleSetCatalog ruleSets, string? requiredVersion)
    {
        PolicyDocument document = new()
        {
            Id = "builtin-ruleset-integration",
            Rules =
            [
                new PolicyRuleDefinition(
                    PolicyMatcher.RuleSet(PrivateSetId, requiredVersion),
                    PolicyActionDefinition.Block(),
                    "builtin-ruleset-block"),
                new PolicyRuleDefinition(
                    PolicyMatcher.MatchAll(),
                    PolicyActionDefinition.Direct(),
                    "builtin-default-direct"),
            ],
        };
        return PolicyCompiler.Compile(document, new PolicyCompileOptions { RuleSets = ruleSets });
    }

    private static string Describe(PolicyCompilationResult result) =>
        string.Join(Environment.NewLine, result.Diagnostics.Select(static diagnostic =>
            $"{diagnostic.Severity} {diagnostic.Code}: {diagnostic.Message}"));
}
