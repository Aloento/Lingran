using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.ClientHost;
using TsubasaSharp.ClientHost.Tests;
using TsubasaSharp.Config;
using TsubasaSharp.Policy;
using TsubasaSharp.Policy.RuleSets;
using TsubasaSharp.RuleSets.Feed;
using TsubasaSharp.RuleSets.Feed.Tests.TestSupport;
using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.Cli.Tests;

public sealed class CliRuleSetFeedTests
{
    private const string BuiltinDomain = "a.builtin.airlane-private.example.test";
    private const string CandidateDomain = "a.candidate.airlane-private.example.test";

    private static JsonObject StoreBackedConfig(int port, string candidateDomain)
    {
        JsonObject document = CliTestConfig.SingleNode(port: port);
        document["pools"] = new JsonArray(
            new JsonObject
            {
                ["id"] = "primary",
                ["members"] = new JsonArray("edge-a"),
                ["selector"] = "failover",
            },
            new JsonObject
            {
                ["id"] = "secondary",
                ["members"] = new JsonArray("edge-a"),
                ["selector"] = "failover",
            });
        document["policy"] = new JsonObject
        {
            ["defaultPool"] = "primary",
            ["ruleSetIds"] = new JsonArray("airlane-private"),
            ["rulesVersion"] = 1,
            ["rules"] = new JsonArray(
                new JsonObject
                {
                    ["id"] = "feed-private-route",
                    ["match"] = new JsonObject
                    {
                        ["ruleSet"] = "airlane-private",
                        ["domainExact"] = new JsonArray(candidateDomain),
                        ["transport"] = "tcp",
                        ["destinationPorts"] = new JsonArray(443),
                    },
                    ["action"] = "route",
                    ["pool"] = "secondary",
                })
        };
        return document;
    }

    private static ClientHostPlan Plan(JsonObject document)
    {
        ClientHostConfigResult result = ClientHostConfigLoader.Parse(document.ToJsonString());
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics));
        return result.GetPlanOrThrow();
    }

    private static PolicyDecision Evaluate(CliPolicyBuild build, string domain)
    {
        var facts = new FlowFactsBuilder();
        facts.SetExplicitRequestDomain(domain);
        facts.SetDestinationPort(443);
        facts.SetSourceAddress("198.51.100.20");
        facts.SetSourcePort(50000);
        facts.SetTransport(TransportProtocol.Tcp);
        return PolicyEvaluator.Evaluate(build.Snapshot, facts.Build(), build.ValidationContext);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string what)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(25);
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline) throw new TimeoutException("Timed out waiting for " + what + ".");
            await Task.Delay(20);
        }
    }

    private static JsonNode? TryReadJson(string path)
    {
        try
        {
            string text = File.ReadAllText(path);
            return text.Length == 0 ? null : JsonNode.Parse(text);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    private static long? ReadCurrentBundleVersion(string storeRoot)
    {
        JsonNode? state = TryReadJson(Path.Combine(storeRoot, "state.json"));
        try
        {
            return state?["current"]?["bundleVersion"]?.GetValue<long>();
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static string? ReadLastAttemptStatus(string storeRoot)
    {
        JsonNode? state = TryReadJson(Path.Combine(storeRoot, "feed-state.json"));
        try
        {
            return state?["lastAttempt"]?["status"]?.GetValue<string>();
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    [Fact]
    public async Task Store_backed_check_config_compiles_active_bundle_and_update_requires_reload_of_the_catalog()
    {
        using var temp = new TempDirectory();
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(FeedRelease.Create("v20261228", "candidate"), metadataEtag: "cli-etag");
        RuleSetFeedOptions options = FeedTest.Options();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        JsonObject config = StoreBackedConfig(port, CandidateDomain);
        string configPath = directory.WriteConfig(config);
        using var environment = new CliEnvironmentScope(
            CliTestConfig.EnvironmentNameA, ClientHostTestData.CreateSyntheticToken());
        var runtime = new CliRuleSetRuntime(clock, handler, options, new Random(1));

        CliHarnessResult before = await CliHarness.RunAsync(
            ["check-config", "--config", configPath, "--rule-set-store", temp.RootPath],
            ruleSetRuntime: runtime);
        Assert.True(before.ExitCode == 0, before.AllOutput);
        Assert.Contains("rule-sets: active v20261227 sets=16 bundle=", before.StandardOutput);
        Assert.Contains("check-config: accepted", before.StandardOutput);
        Assert.Equal(0, handler.Count);

        {
            ActiveBundlePolicyRuleSetCatalog catalog27 = await ActiveBundlePolicyRuleSetCatalog.LoadAsync(store);
            Assert.Equal("v20261227", catalog27.Version);
            CliPolicyBuild build27 = CliPolicyBridge.Build(Plan(config), catalog27);
            Assert.True(build27.IsValid, string.Join(" | ", build27.Errors));
            PolicyDecision notYet = Evaluate(build27, CandidateDomain);
            Assert.Equal(CliPolicyBridge.DefaultRuleId, notYet.MatchedRuleId);
            Assert.Equal("primary", notYet.Exit?.PoolId);
            CliPolicyBuild builtinBuild27 = CliPolicyBridge.Build(
                Plan(StoreBackedConfig(port, BuiltinDomain)), catalog27);
            Assert.True(builtinBuild27.IsValid, string.Join(" | ", builtinBuild27.Errors));
            PolicyDecision builtinMatch = Evaluate(builtinBuild27, BuiltinDomain);
            Assert.Equal(PolicyDecisionKind.Route, builtinMatch.Kind);
            Assert.Equal("feed-private-route", builtinMatch.MatchedRuleId);
            Assert.Equal("secondary", builtinMatch.Exit?.PoolId);
        }

        RuleSetFeedResult updated;
        using (var service = new RuleSetFeedService(store, options, clock, handler, new Random(1)))
        {
            updated = await service.CheckAndApplyAsync();
            Assert.Equal(RuleSetFeedStatus.Updated, updated.Status);
            Assert.Equal("v20261228", updated.ReleaseTag);
            Assert.Equal("v20261228", service.State.LastReleaseTag);
        }
        Assert.Equal(18, handler.Count);
        Assert.Equal(20261228, store.State.Current!.BundleVersion);

        CliHarnessResult after = await CliHarness.RunAsync(
            ["check-config", "--config", configPath, "--rule-set-store", temp.RootPath],
            ruleSetRuntime: runtime);
        Assert.True(after.ExitCode == 0, after.AllOutput);
        Assert.Contains("rule-sets: active v20261228 sets=16 bundle=", after.StandardOutput);
        Assert.Equal(18, handler.Count);
        {
            ActiveBundlePolicyRuleSetCatalog catalog28 = await ActiveBundlePolicyRuleSetCatalog.LoadAsync(store);
            Assert.Equal("v20261228", catalog28.Version);
            CliPolicyBuild build28 = CliPolicyBridge.Build(Plan(config), catalog28);
            Assert.True(build28.IsValid, string.Join(" | ", build28.Errors));
            PolicyDecision candidateMatch = Evaluate(build28, CandidateDomain);
            Assert.Equal(PolicyDecisionKind.Route, candidateMatch.Kind);
            Assert.Equal("feed-private-route", candidateMatch.MatchedRuleId);
            Assert.Equal("secondary", candidateMatch.Exit?.PoolId);
            CliPolicyBuild builtinBuild28 = CliPolicyBridge.Build(
                Plan(StoreBackedConfig(port, BuiltinDomain)), catalog28);
            Assert.True(builtinBuild28.IsValid, string.Join(" | ", builtinBuild28.Errors));
            PolicyDecision noLongerPresent = Evaluate(builtinBuild28, BuiltinDomain);
            Assert.Equal(CliPolicyBridge.DefaultRuleId, noLongerPresent.MatchedRuleId);
            Assert.Equal("primary", noLongerPresent.Exit?.PoolId);
        }

        await store.RollbackAsync();
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Equal(20261228, store.State.RolledBackFrom!.BundleVersion);
        CliHarnessResult rolledBack = await CliHarness.RunAsync(
            ["check-config", "--config", configPath, "--rule-set-store", temp.RootPath],
            ruleSetRuntime: runtime);
        Assert.True(rolledBack.ExitCode == 0, rolledBack.AllOutput);
        Assert.Contains("rule-sets: active v20261227 sets=16 bundle=", rolledBack.StandardOutput);
        Assert.Equal(18, handler.Count);
        {
            ActiveBundlePolicyRuleSetCatalog catalogRolledBack = await ActiveBundlePolicyRuleSetCatalog.LoadAsync(store);
            Assert.Equal("v20261227", catalogRolledBack.Version);
            CliPolicyBuild buildRolledBack = CliPolicyBridge.Build(Plan(config), catalogRolledBack);
            Assert.True(buildRolledBack.IsValid, string.Join(" | ", buildRolledBack.Errors));
            Assert.Equal(CliPolicyBridge.DefaultRuleId, Evaluate(buildRolledBack, CandidateDomain).MatchedRuleId);
            CliPolicyBuild builtinBuildRolledBack = CliPolicyBridge.Build(
                Plan(StoreBackedConfig(port, BuiltinDomain)), catalogRolledBack);
            Assert.True(builtinBuildRolledBack.IsValid, string.Join(" | ", builtinBuildRolledBack.Errors));
            Assert.Equal("feed-private-route", Evaluate(builtinBuildRolledBack, BuiltinDomain).MatchedRuleId);
        }
    }

    [Fact]
    public async Task Explicit_store_is_fail_closed_when_missing_or_tampered_while_default_check_config_is_unchanged()
    {
        using var temp = new TempDirectory();
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(
            CliTestConfig.EnvironmentNameA, ClientHostTestData.CreateSyntheticToken());
        string configPath = directory.WriteConfig(StoreBackedConfig(
            ClientHostTestData.ReserveLoopbackPort(), CandidateDomain));
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var handler = new FakeGitHubHandler();
        RuleSetFeedOptions options = FeedTest.Options();
        var runtime = new CliRuleSetRuntime(clock, handler, options, new Random(1));

        string missingRoot = Path.Combine(temp.RootPath, "missing-store");
        CliHarnessResult missing = await CliHarness.RunAsync(
            ["check-config", "--config", configPath, "--rule-set-store", missingRoot], ruleSetRuntime: runtime);
        Assert.Equal(1, missing.ExitCode);
        Assert.Contains("cli.policy_rule_set_store_invalid", missing.AllOutput);
        Assert.Contains("check-config: rejected", missing.StandardError);
        Assert.False(Directory.Exists(missingRoot));
        Assert.Equal(0, handler.Count);

        CliHarnessResult missingRun = await CliHarness.RunAsync(
            ["run", "--config", configPath, "--rule-set-store", missingRoot], ruleSetRuntime: runtime);
        Assert.Equal(1, missingRun.ExitCode);
        Assert.Contains("cli.policy_rule_set_store_invalid", missingRun.AllOutput);
        Assert.Contains("run: rejected", missingRun.StandardError);
        Assert.DoesNotContain("run: starting", missingRun.AllOutput);
        Assert.False(Directory.Exists(missingRoot));
        Assert.Equal(0, handler.Count);

        string tamperedRoot = Path.Combine(temp.RootPath, "tampered-store");
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(tamperedRoot, options);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        string[] files = Directory.GetFiles(tamperedRoot, "airlane-private.srs", SearchOption.AllDirectories);
        string activeSet = Assert.Single(files);
        byte[] bytes = File.ReadAllBytes(activeSet);
        bytes[0] ^= 0x40;
        File.WriteAllBytes(activeSet, bytes);

        CliHarnessResult tampered = await CliHarness.RunAsync(
            ["check-config", "--config", configPath, "--rule-set-store", tamperedRoot], ruleSetRuntime: runtime);
        Assert.Equal(1, tampered.ExitCode);
        Assert.Contains("cli.policy_rule_set_store_invalid", tampered.AllOutput);
        Assert.Contains("invalid", tampered.AllOutput);
        Assert.Contains("check-config: rejected", tampered.StandardError);
        Assert.Equal(0, handler.Count);

        CliHarnessResult defaultPath = await CliHarness.RunAsync(
            ["check-config", "--config", configPath], ruleSetRuntime: runtime);
        Assert.True(defaultPath.ExitCode == 0, defaultPath.AllOutput);
        Assert.Contains("check-config: accepted", defaultPath.StandardOutput);
        Assert.DoesNotContain("rule-sets: active", defaultPath.StandardOutput);
        Assert.Equal(0, handler.Count);
    }

    [Fact]
    public async Task Scheduler_in_composed_host_reports_updated_candidate_and_keeps_live_startup_snapshot_until_restart()
    {
        using var temp = new TempDirectory();
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(FeedRelease.Create("v20261228", "candidate"), metadataEtag: "host-etag");
        RuleSetFeedOptions options = FeedTest.Options();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);
        var runtime = new CliRuleSetRuntime(clock, handler, options, new Random(1));
        await using HostBuild host = await ClientHostTestData.CreateHostAsync();
        ActiveBundlePolicyRuleSetCatalog catalog27 = await ActiveBundlePolicyRuleSetCatalog.LoadAsync(store);
        var activation = new CliRuleSetActivation(store, catalog27);
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        using var error = new StringWriter(CultureInfo.InvariantCulture);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(40));

        Task<int> running = CliCommandLine.ServeComposedHostAsync(
            host.Host, activation, runtime, null, output, error, cancellation.Token);
        int exitCode;
        try
        {
            await WaitUntilAsync(
                () => ReadCurrentBundleVersion(temp.RootPath) == 20261228,
                "the host scheduler to activate the converted candidate");
            await Task.Delay(100);
            Assert.False(running.IsCompleted, "The host must stay active after a successful update.");
            cancellation.Cancel();
            using var stopDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            exitCode = await running.WaitAsync(stopDeadline.Token);
        }
        finally
        {
            cancellation.Cancel();
            try { await running.WaitAsync(TimeSpan.FromSeconds(30)); } catch { }
        }

        string stdout = output.ToString();
        string stderr = error.ToString();
        string all = stdout + stderr;
        Assert.True(exitCode == 0, all);
        Assert.Contains("rule-sets: active v20261227 sets=16 bundle=", stdout);
        Assert.Contains("rule-sets: updated v20261228", stdout);
        Assert.Contains("restart required, live policy remains v20261227", stdout);
        Assert.Contains("run: starting", stdout);
        Assert.Contains("run: listening on 127.0.0.1:", stdout);
        Assert.Contains("run: stopped", stdout);
        Assert.DoesNotContain("cli.rule_set_feed", all);
        Assert.Equal(18, handler.Count);
        int initialSnapshot = stdout.IndexOf("rule-sets: active v20261227", StringComparison.Ordinal);
        int updated = stdout.IndexOf("rule-sets: updated v20261228", StringComparison.Ordinal);
        int stopped = stdout.IndexOf("run: stopped", StringComparison.Ordinal);
        // Cancellation may arrive after the durable update committed but before the scheduler's
        // synchronous result callback has finished printing. The update must still be reported
        // before the host finishes stopping; it need not precede the stop-request banner.
        Assert.True(initialSnapshot >= 0 && initialSnapshot < updated && updated < stopped, all);
        Assert.DoesNotContain("https://", all);
        Assert.DoesNotContain("If-None-Match", all);
        Assert.Equal(20261228, ReadCurrentBundleVersion(temp.RootPath));

        var reloadedStore = new RuleSetBundleStore(temp.RootPath, options.RuleSetLimits);
        ActiveBundlePolicyRuleSetCatalog reloaded = await ActiveBundlePolicyRuleSetCatalog.LoadAsync(reloadedStore);
        Assert.Equal("v20261228", reloaded.Version);
        int port = ClientHostTestData.ReserveLoopbackPort();
        CliPolicyBuild build = CliPolicyBridge.Build(
            Plan(StoreBackedConfig(port, CandidateDomain)), reloaded);
        Assert.True(build.IsValid, string.Join(" | ", build.Errors));
        Assert.Equal("feed-private-route", Evaluate(build, CandidateDomain).MatchedRuleId);
        Assert.Equal("secondary", Evaluate(build, CandidateDomain).Exit?.PoolId);
    }

    [Fact]
    public async Task Failed_scheduled_check_in_composed_host_is_bounded_keeps_host_running_and_preserves_last_good_bundle()
    {
        using var temp = new TempDirectory();
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var handler = new FakeGitHubHandler();
        handler.Add(FeedTest.MetadataUri, _ => new HttpResponseMessage(HttpStatusCode.InternalServerError));
        RuleSetFeedOptions options = FeedTest.Options();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);
        var runtime = new CliRuleSetRuntime(clock, handler, options, new Random(1));
        await using HostBuild host = await ClientHostTestData.CreateHostAsync();
        ActiveBundlePolicyRuleSetCatalog catalog = await ActiveBundlePolicyRuleSetCatalog.LoadAsync(store);
        var activation = new CliRuleSetActivation(store, catalog);
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        using var error = new StringWriter(CultureInfo.InvariantCulture);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(40));

        Task<int> running = CliCommandLine.ServeComposedHostAsync(
            host.Host, activation, runtime, null, output, error, cancellation.Token);
        int exitCode;
        try
        {
            await WaitUntilAsync(
                () => ReadLastAttemptStatus(temp.RootPath) == "Failed",
                "the scheduled feed check to record a failed attempt");
            await Task.Delay(100);
            Assert.False(running.IsCompleted, "A feed failure must not stop the host or its last-good snapshot.");
            cancellation.Cancel();
            using var stopDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            exitCode = await running.WaitAsync(stopDeadline.Token);
        }
        finally
        {
            cancellation.Cancel();
            try { await running.WaitAsync(TimeSpan.FromSeconds(30)); } catch { }
        }

        string stdout = output.ToString();
        string stderr = error.ToString();
        string all = stdout + stderr;
        Assert.True(exitCode == 0, all);
        Assert.Contains("rule-sets: failed reason=HttpStatusError active-bundle=", stdout);
        Assert.Contains("live policy remains v20261227", stdout);
        Assert.Contains("error: cli.rule_set_feed_failed", stderr);
        Assert.Contains("(HttpStatusError)", stderr);
        Assert.Contains("run: stopped", stdout);
        Assert.DoesNotContain("cli.rule_set_feed_scheduler", all);
        Assert.DoesNotContain("https://", all);
        Assert.Equal(1, handler.Count);
        Assert.Equal(20261227, ReadCurrentBundleVersion(temp.RootPath));

        JsonNode? feedState = TryReadJson(Path.Combine(temp.RootPath, "feed-state.json"));
        Assert.NotNull(feedState);
        Assert.Equal(1, feedState!["consecutiveFailures"]!.GetValue<int>());
        Assert.Equal("HttpStatusError", feedState["lastAttempt"]!["reason"]!.GetValue<string>());

        var reloadedStore = new RuleSetBundleStore(temp.RootPath, options.RuleSetLimits);
        Assert.Equal(20261227, reloadedStore.State.Current!.BundleVersion);
        ActiveBundlePolicyRuleSetCatalog reloaded = await ActiveBundlePolicyRuleSetCatalog.LoadAsync(reloadedStore);
        Assert.Equal("v20261227", reloaded.Version);
    }

    [Fact]
    public async Task Bootstrap_command_initializes_pinned_store_offline_and_check_config_is_accepted_and_idempotent()
    {
        using var temp = new TempDirectory();
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(
            CliTestConfig.EnvironmentNameA, ClientHostTestData.CreateSyntheticToken());
        string configPath = directory.WriteConfig(StoreBackedConfig(
            ClientHostTestData.ReserveLoopbackPort(), CandidateDomain));
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var handler = new FakeGitHubHandler();
        RuleSetFeedOptions options = FeedTest.Options();
        var runtime = new CliRuleSetRuntime(clock, handler, options, new Random(1));
        string root = Path.Combine(temp.RootPath, "bootstrap-store");

        CliHarnessResult initialized = await CliHarness.RunAsync(
            ["rule-sets-bootstrap", "--store", root], ruleSetRuntime: runtime);

        Assert.True(initialized.ExitCode == 0, initialized.AllOutput);
        Assert.Contains("rule-sets: bootstrap initialized v20261227 sets=16 bundle=v20261227-954837001d34d92e", initialized.StandardOutput);
        Assert.Contains("rule-sets-bootstrap: completed", initialized.StandardOutput);
        Assert.Equal("", initialized.StandardError);
        Assert.Equal(0, handler.Count);
        Assert.Equal(20261227, ReadCurrentBundleVersion(root));
        string statePath = Path.Combine(root, "state.json");
        byte[] stateAfterFirst = await File.ReadAllBytesAsync(statePath);

        CliHarnessResult check = await CliHarness.RunAsync(
            ["check-config", "--config", configPath, "--rule-set-store", root], ruleSetRuntime: runtime);

        Assert.True(check.ExitCode == 0, check.AllOutput);
        Assert.Contains("rule-sets: active v20261227 sets=16 bundle=v20261227-954837001d34d92e", check.StandardOutput);
        Assert.Contains("check-config: accepted", check.StandardOutput);
        Assert.Equal(0, handler.Count);
        Assert.Equal(stateAfterFirst, await File.ReadAllBytesAsync(statePath));

        CliHarnessResult again = await CliHarness.RunAsync(
            ["rule-sets-bootstrap", "--store", root], ruleSetRuntime: runtime);

        Assert.True(again.ExitCode == 0, again.AllOutput);
        Assert.Contains("rule-sets: bootstrap already initialized builtin v20261227 bundle=v20261227-954837001d34d92e; active v20261227 bundle=v20261227-954837001d34d92e", again.StandardOutput);
        Assert.Contains("rule-sets-bootstrap: completed", again.StandardOutput);
        Assert.Equal("", again.StandardError);
        Assert.Equal(0, handler.Count);
        Assert.Equal(stateAfterFirst, await File.ReadAllBytesAsync(statePath));
    }

    [Fact]
    public async Task Check_config_preserves_existing_staging_and_does_not_recreate_it_or_write_state()
    {
        using var temp = new TempDirectory();
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(
            CliTestConfig.EnvironmentNameA, ClientHostTestData.CreateSyntheticToken());
        string configPath = directory.WriteConfig(StoreBackedConfig(
            ClientHostTestData.ReserveLoopbackPort(), CandidateDomain));
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var handler = new FakeGitHubHandler();
        RuleSetFeedOptions options = FeedTest.Options();
        var runtime = new CliRuleSetRuntime(clock, handler, options, new Random(1));
        string root = Path.Combine(temp.RootPath, "read-only-store");
        _ = await RuleSetEmbeddedStoreBootstrap.InitializeAsync(root, options);
        string statePath = Path.Combine(root, "state.json");
        byte[] stateBefore = await File.ReadAllBytesAsync(statePath);
        string staging = Path.Combine(root, "staging");
        Directory.CreateDirectory(staging);
        string sentinel = Path.Combine(staging, "concurrent-run-sentinel");
        await File.WriteAllTextAsync(sentinel, "do not delete");

        CliHarnessResult withStaging = await CliHarness.RunAsync(
            ["check-config", "--config", configPath, "--rule-set-store", root], ruleSetRuntime: runtime);

        Assert.True(withStaging.ExitCode == 0, withStaging.AllOutput);
        Assert.Contains("rule-sets: active v20261227 sets=16 bundle=", withStaging.StandardOutput);
        Assert.Equal(0, handler.Count);
        Assert.True(File.Exists(sentinel), "check-config must not clean another writer's staging content.");
        Assert.Equal("do not delete", await File.ReadAllTextAsync(sentinel));
        Assert.Equal(stateBefore, await File.ReadAllBytesAsync(statePath));

        Directory.Delete(staging, recursive: true);
        CliHarnessResult withoutStaging = await CliHarness.RunAsync(
            ["check-config", "--config", configPath, "--rule-set-store", root], ruleSetRuntime: runtime);

        Assert.True(withoutStaging.ExitCode == 0, withoutStaging.AllOutput);
        Assert.Contains("rule-sets: active v20261227 sets=16 bundle=", withoutStaging.StandardOutput);
        Assert.Equal(0, handler.Count);
        Assert.False(Directory.Exists(staging), "check-config must not recreate a missing staging directory.");
        Assert.Equal(stateBefore, await File.ReadAllBytesAsync(statePath));
    }

    [Fact]
    public async Task Bootstrap_usage_rejects_unrelated_or_missing_options_without_echoing_values()
    {
        var cases = new (string[] Args, string Expected)[]
        {
            (["rule-sets-bootstrap"], "rule-sets-bootstrap requires --store <directory>."),
            (["rule-sets-bootstrap", "--store"], "--store requires a non-empty directory path."),
            (["rule-sets-bootstrap", "--store", "SENTINEL_STORE_A", "--store", "SENTINEL_STORE_B"], "--store may be specified only once."),
            (["rule-sets-bootstrap", "--config", "SENTINEL_CONFIG", "--store", "SENTINEL_STORE_A"], "unknown option for this command."),
            (["rule-sets-bootstrap", "--check-secrets", "--store", "SENTINEL_STORE_A"], "unknown option."),
            (["rule-sets-bootstrap", "--rule-set-store", "SENTINEL_RULE_STORE", "--store", "SENTINEL_STORE_A"], "unknown option for this command."),
            (["check-config", "--config", "SENTINEL_CONFIG", "--store", "SENTINEL_STORE_A"], "unknown option."),
        };

        foreach ((string[] args, string expected) in cases)
        {
            CliHarnessResult result = await CliHarness.RunAsync(args);

            Assert.True(result.ExitCode == 2, "Expected exit 2 for: " + string.Join(' ', args));
            Assert.Equal("", result.StandardOutput);
            Assert.Contains("error: " + expected, result.StandardError);
            Assert.DoesNotContain("SENTINEL_", result.AllOutput);
        }
    }
}
