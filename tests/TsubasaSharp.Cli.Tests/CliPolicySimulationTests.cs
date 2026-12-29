using System.Diagnostics.Tracing;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.Policy;
using TsubasaSharp.Policy.RuleSets;
using TsubasaSharp.RuleSets.Feed;
using TsubasaSharp.RuleSets.Feed.Tests.TestSupport;
using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.Cli.Tests;

public sealed class CliPolicySimulationTests
{
    private const string CandidateDomain = "a.candidate.airlane-private.example.test";
    private const string BuiltinDomain = "a.builtin.airlane-private.example.test";

    private static JsonObject Rule(string id, JsonObject match, string action, string? pool = null)
    {
        var rule = new JsonObject { ["id"] = id, ["match"] = match, ["action"] = action };
        if (pool is not null)
            rule["pool"] = pool;
        return rule;
    }

    private static JsonObject Config(params JsonObject[] rules)
    {
        JsonObject document = CliTestConfig.TwoNodes();
        var policy = new JsonObject { ["defaultPool"] = "primary" };
        if (rules.Length != 0)
        {
            policy["rulesVersion"] = 1;
            var array = new JsonArray();
            foreach (JsonObject rule in rules)
                array.Add(rule);
            policy["rules"] = array;
        }
        document["policy"] = policy;
        return document;
    }

    private static JsonObject Flow(
        string? domain = null, string? destinationAddress = null, string? sourceAddress = null,
        int? destinationPort = null, int? sourcePort = null, string? transport = null)
    {
        var flow = new JsonObject();
        if (domain is not null) flow["domain"] = domain;
        if (destinationAddress is not null) flow["destinationAddress"] = destinationAddress;
        if (sourceAddress is not null) flow["sourceAddress"] = sourceAddress;
        if (destinationPort is not null) flow["destinationPort"] = destinationPort;
        if (sourcePort is not null) flow["sourcePort"] = sourcePort;
        if (transport is not null) flow["transport"] = transport;
        return flow;
    }

    private static string FactsJson(params JsonObject[] flows)
    {
        var array = new JsonArray();
        foreach (JsonObject flow in flows)
            array.Add(flow.DeepClone());
        return new JsonObject { ["version"] = 1, ["flows"] = array }.ToJsonString();
    }

    private static string[] SimulateArgs(string configPath, string factsPath, string? store = null)
    {
        var args = new List<string> { "simulate-policy", "--config", configPath, "--facts", factsPath };
        if (store is not null)
        {
            args.Add("--rule-set-store");
            args.Add(store);
        }
        return [.. args];
    }

    [Fact]
    public async Task Help_and_usage_cover_simulate_policy_and_reject_foreign_options()
    {
        CliHarnessResult help = await CliHarness.RunAsync(["help"]);
        Assert.Equal(0, help.ExitCode);
        Assert.Contains("simulate-policy", help.StandardOutput);
        Assert.Contains("--facts <file>", help.StandardOutput);
        Assert.Contains("Offline what-if only", help.StandardOutput);
        CliHarnessResult subHelp = await CliHarness.RunAsync(["simulate-policy", "--help"]);
        Assert.Equal(0, subHelp.ExitCode);
        Assert.Contains("simulate-policy", subHelp.StandardOutput);
        Assert.Equal("", subHelp.StandardError);

        var cases = new (string[] Args, string Expected)[]
        {
            (["simulate-policy"], "--config <file> is required."),
            (["simulate-policy", "--config", "SENTINEL-config.json"], "--facts <file> is required."),
            (["simulate-policy", "--config", "SENTINEL-config.json", "--facts"], "--facts requires a non-empty file path."),
            (["simulate-policy", "--config", "SENTINEL-config.json", "--facts", "  "], "--facts requires a non-empty file path."),
            (["simulate-policy", "--config", "SENTINEL-config.json", "--facts", "--another"], "--facts requires a non-empty file path."),
            (["simulate-policy", "--config", "SENTINEL-config.json", "--facts", "a.json", "--facts", "b.json"], "--facts may be specified only once."),
            (["simulate-policy", "--config", "SENTINEL-config.json", "--facts", "a.json", "--secret-file-root", "d"], "unknown option for this command."),
            (["simulate-policy", "--config", "SENTINEL-config.json", "--facts", "a.json", "--trust-root", "t"], "unknown option for this command."),
            (["simulate-policy", "--config", "SENTINEL-config.json", "--facts", "a.json", "--dns-trust-root", "t"], "unknown option for this command."),
            (["simulate-policy", "--config", "SENTINEL-config.json", "--facts", "a.json", "--system-proxy-consent", "windows"], "unknown option for this command."),
            (["simulate-policy", "--config", "SENTINEL-config.json", "--facts", "a.json", "--system-proxy-app-data", "d"], "unknown option for this command."),
            (["simulate-policy", "--config", "SENTINEL-config.json", "--facts", "a.json", "--system-proxy-service", "s"], "unknown option for this command."),
            (["simulate-policy", "--config", "SENTINEL-config.json", "--facts", "a.json", "--check-secrets"], "unknown option."),
            (["simulate-policy", "--config", "SENTINEL-config.json", "--facts", "a.json", "--store", "s"], "unknown option."),
            (["check-config", "--config", "SENTINEL-config.json", "--facts", "a.json"], "unknown option."),
            (["run", "--config", "SENTINEL-config.json", "--facts", "a.json"], "unknown option."),
        };
        foreach ((string[] args, string expected) in cases)
        {
            CliHarnessResult result = await CliHarness.RunAsync(args);
            Assert.True(result.ExitCode == 2, "Expected exit 2 for: " + string.Join(' ', args));
            Assert.Equal("", result.StandardOutput);
            Assert.StartsWith("error: ", result.StandardError);
            Assert.Contains("error: " + expected, result.StandardError);
            Assert.Contains("Usage:", result.StandardError);
            Assert.DoesNotContain("SENTINEL", result.AllOutput);
        }
    }

    [Fact]
    public async Task Simulation_compiles_real_rules_and_reports_block_reject_route_default_and_unknowns()
    {
        using var directory = new CliTempDirectory();
        JsonObject config = Config(
            Rule("block-domain", new JsonObject { ["domainExact"] = new JsonArray("blocked.example") }, "block"),
            Rule("reject-udp-53", new JsonObject { ["transport"] = "udp", ["destinationPorts"] = new JsonArray(53) }, "reject"),
            Rule("route-probe", new JsonObject
            {
                ["domainSuffix"] = new JsonArray("probe.example"),
                ["transport"] = "tcp",
                ["destinationPorts"] = new JsonArray(443),
            }, "route", "secondary"));
        string configPath = directory.WriteConfig(config);
        string factsPath = directory.WriteText("facts.json", FactsJson(
            Flow("blocked.example", destinationAddress: "203.0.113.5", destinationPort: 443, transport: "tcp"),
            Flow(destinationPort: 53, transport: "udp"),
            Flow("probe.example", destinationPort: 443, transport: "tcp"),
            Flow(),
            Flow(destinationAddress: "203.0.113.44", destinationPort: 443, transport: "tcp")));
        string[] args = SimulateArgs(configPath, factsPath);

        CliHarnessResult result = await CliHarness.RunAsync(args);
        Assert.True(result.ExitCode == 0, result.AllOutput);
        Assert.Equal("", result.StandardError);
        Assert.StartsWith("simulate-policy: offline what-if only;", result.StandardOutput);
        Assert.Contains("flows: 5", result.StandardOutput);
        Assert.Contains("flow [0]: decision=Block; basis=Rule; matched-rule=[0] block-domain; skipped-unknown=0; warnings=0; host-gate=deny", result.StandardOutput);
        Assert.Contains("flow [1]: decision=Reject; basis=Rule; matched-rule=[1] reject-udp-53; skipped-unknown=1; warnings=0; host-gate=deny", result.StandardOutput);
        Assert.Contains("flow [2]: decision=Route; basis=Rule; matched-rule=[2] route-probe; pool=secondary; selector=Failover; exit-status=Selected; selected-exit=edge-b; eligible-exits=edge-b; skipped-unknown=0; warnings=0; host-gate=permit-route", result.StandardOutput);
        Assert.Contains("flow [3]: decision=Route; basis=Rule; matched-rule=[3] _cli.default (default); pool=primary; selector=Failover; exit-status=Selected; selected-exit=edge-a; eligible-exits=edge-a,edge-b; skipped-unknown=3; warnings=0; host-gate=permit-route", result.StandardOutput);
        Assert.Contains("flow [4]: decision=Route; basis=Rule; matched-rule=[3] _cli.default (default); pool=primary; selector=Failover; exit-status=Selected; selected-exit=edge-a; eligible-exits=edge-a,edge-b; skipped-unknown=2; warnings=0; host-gate=permit-route", result.StandardOutput);
        Assert.Contains("[2] route-probe: SkippedUnknown (skipped:unknown-or-missing-fact)", result.StandardOutput);
        Assert.Contains("domain -> Unknown: missing:domain", result.StandardOutput);
        Assert.Contains("Rule evaluation (in order; stops at first match or fail-closed matcher failure):", result.StandardOutput);
        Assert.Contains("Exit candidate assessments:", result.StandardOutput);
        Assert.Contains("  - edge-b: health=Healthy; eligible=yes;", result.StandardOutput);
        Assert.Contains("Flow facts (caller supplied; evaluation performs no resolution or probing):", result.StandardOutput);
        Assert.Contains("destination IP: unknown", result.StandardOutput);
        Assert.Contains("source port: unknown", result.StandardOutput);
        Assert.Contains("simulate-policy: completed", result.StandardOutput);

        CliHarnessResult again = await CliHarness.RunAsync(args);
        Assert.Equal(0, again.ExitCode);
        Assert.Equal(result.StandardOutput, again.StandardOutput);
        Assert.Equal(result.StandardError, again.StandardError);
    }

    [Fact]
    public async Task Domain_and_resolved_address_facts_are_a_what_if_not_a_dns_answer()
    {
        using var directory = new CliTempDirectory();
        JsonObject config = Config(
            Rule("combined-route", new JsonObject
            {
                ["domainExact"] = new JsonArray("combined.example"),
                ["destinationCidr"] = new JsonArray("198.51.100.0/24"),
                ["destinationPorts"] = new JsonArray(443),
                ["transport"] = "tcp",
            }, "route", "secondary"),
            Rule("resolved-block", new JsonObject
            {
                ["destinationCidr"] = new JsonArray("203.0.113.0/24"),
                ["destinationPorts"] = new JsonArray(443),
                ["transport"] = "tcp",
            }, "block"));
        string configPath = directory.WriteConfig(config);
        string factsPath = directory.WriteText("facts.json", FactsJson(
            Flow("COMBINED.example.", destinationAddress: "198.51.100.5", destinationPort: 443, transport: "tcp"),
            Flow("combined.example", destinationPort: 443, transport: "tcp"),
            Flow(destinationAddress: "203.0.113.9", destinationPort: 443, transport: "tcp"),
            Flow(destinationAddress: "198.51.100.5", destinationPort: 443, transport: "tcp"),
            Flow("combined.example", destinationAddress: "203.0.113.9", destinationPort: 443, transport: "tcp")));
        string[] args = SimulateArgs(configPath, factsPath);

        CliHarnessResult result = await CliHarness.RunAsync(args);
        Assert.True(result.ExitCode == 0, result.AllOutput);
        Assert.Contains("flow [0]: decision=Route; basis=Rule; matched-rule=[0] combined-route; pool=secondary; selector=Failover; exit-status=Selected; selected-exit=edge-b; eligible-exits=edge-b; skipped-unknown=0; warnings=0; host-gate=permit-route", result.StandardOutput);
        Assert.Contains("flow [1]: decision=Route; basis=Rule; matched-rule=[2] _cli.default (default); pool=primary; selector=Failover; exit-status=Selected; selected-exit=edge-a; eligible-exits=edge-a,edge-b; skipped-unknown=2; warnings=0; host-gate=permit-route", result.StandardOutput);
        Assert.Contains("flow [2]: decision=Block; basis=Rule; matched-rule=[1] resolved-block; skipped-unknown=0; warnings=0; host-gate=deny", result.StandardOutput);
        Assert.Contains("flow [3]: decision=Route; basis=Rule; matched-rule=[2] _cli.default (default); pool=primary; selector=Failover; exit-status=Selected; selected-exit=edge-a; eligible-exits=edge-a,edge-b; skipped-unknown=1; warnings=0; host-gate=permit-route", result.StandardOutput);
        Assert.Contains("flow [4]: decision=Block; basis=Rule; matched-rule=[1] resolved-block; skipped-unknown=0; warnings=0; host-gate=deny", result.StandardOutput);
        Assert.Contains("A domain plus destinationAddress models a separate post-resolution what-if fact, not a verified DNS answer.", result.StandardOutput);
        Assert.Contains("destination IP: 198.51.100.5; source=PacketHeader; priority=100", result.StandardOutput);
        Assert.Contains("domain: combined.example; source=ExplicitRequest; priority=300", result.StandardOutput);
    }

    [Fact]
    public async Task Protected_private_and_fake_ip_destinations_use_real_protection_or_fail_closed()
    {
        using var directory = new CliTempDirectory();
        string configPath = directory.WriteConfig(Config());
        string factsPath = directory.WriteText("facts.json", FactsJson(
            Flow(destinationAddress: "127.0.0.1", destinationPort: 80, transport: "tcp"),
            Flow(destinationAddress: "10.1.2.3", destinationPort: 443, transport: "tcp"),
            Flow(destinationAddress: "198.18.0.5", destinationPort: 443, transport: "tcp")));

        CliHarnessResult result = await CliHarness.RunAsync(SimulateArgs(configPath, factsPath));
        Assert.True(result.ExitCode == 0, result.AllOutput);
        Assert.Contains("flow [0]: decision=Direct; basis=BuiltinProtection; protection=PlatformProtected; matched-rule=none; skipped-unknown=0; warnings=0; host-gate=deny", result.StandardOutput);
        Assert.Contains("flow [1]: decision=Direct; basis=PrivateDefaultDirect; protection=PrivateDefaultDirect; matched-rule=[0] _cli.default (default); skipped-unknown=0; warnings=0; host-gate=deny", result.StandardOutput);
        Assert.Contains("flow [2]: decision=FailClosed; basis=None; matched-rule=none; skipped-unknown=0; failure=FakeIpUnmapped; warnings=0; host-gate=deny", result.StandardOutput);
        Assert.Contains("Failure: FakeIpUnmapped", result.StandardOutput);
        Assert.DoesNotContain("selected-exit=", result.StandardOutput);
    }

    [Fact]
    public void Strict_facts_parser_rejects_unknown_duplicate_malformed_and_impossible_values()
    {
        static byte[] Bytes(string text) => Encoding.UTF8.GetBytes(text);
        var invalid = new (string Json, string Path)[]
        {
            ("", "$"),
            ("null", "$"),
            ("[]", "$"),
            ("{}", "$.version"),
            ("{\"version\":1}", "$.flows"),
            ("{\"version\":2,\"flows\":[{}]}", "$.version"),
            ("{\"version\":\"1\",\"flows\":[{}]}", "$.version"),
            ("{\"version\":1.5,\"flows\":[{}]}", "$.version"),
            ("{\"version\":1,\"flows\":{}}", "$.flows"),
            ("{\"version\":1,\"flows\":[]}", "$.flows"),
            ("{\"version\":1,\"flows\":[{}],\"extra\":true}", "$"),
            ("{\"version\":1,\"version\":1,\"flows\":[{}]}", "$"),
            ("{\"version\":1,\"flows\":[null]}", "$.flows[0]"),
            ("{\"version\":1,\"flows\":[{\"domain\":null}]}", "$.flows[0].domain"),
            ("{\"version\":1,\"flows\":[{\"applicationProtocol\":\"tls\"}]}", "$.flows[0]"),
            ("{\"version\":1,\"flows\":[{\"domain\":\"a.example\",\"domain\":\"b.example\"}]}", "$.flows[0]"),
            ("{\"version\":1,\"flows\":[{\"domain\":\"*.example\"}]}", "$.flows[0].domain"),
            ("{\"version\":1,\"flows\":[{\"domain\":\"203.0.113.1\"}]}", "$.flows[0].domain"),
            ("{\"version\":1,\"flows\":[{\"domain\":\"a/b.example\"}]}", "$.flows[0].domain"),
            ("{\"version\":1,\"flows\":[{\"destinationAddress\":\"203.0.113.0/24\"}]}", "$.flows[0].destinationAddress"),
            ("{\"version\":1,\"flows\":[{\"destinationAddress\":\"203.0.113.01\"}]}", "$.flows[0].destinationAddress"),
            ("{\"version\":1,\"flows\":[{\"destinationAddress\":123}]}", "$.flows[0].destinationAddress"),
            ("{\"version\":1,\"flows\":[{\"destinationAddress\":\"fe80::1%1\"}]}", "$.flows[0].destinationAddress"),
            ("{\"version\":1,\"flows\":[{\"sourceAddress\":\"not-an-ip\"}]}", "$.flows[0].sourceAddress"),
            ("{\"version\":1,\"flows\":[{\"sourcePort\":0}]}", "$.flows[0].sourcePort"),
            ("{\"version\":1,\"flows\":[{\"destinationPort\":65536}]}", "$.flows[0].destinationPort"),
            ("{\"version\":1,\"flows\":[{\"destinationPort\":\"443\"}]}", "$.flows[0].destinationPort"),
            ("{\"version\":1,\"flows\":[{\"destinationPort\":443.5}]}", "$.flows[0].destinationPort"),
            ("{\"version\":1,\"flows\":[{\"destinationPort\":-1}]}", "$.flows[0].destinationPort"),
            ("{\"version\":1,\"flows\":[{\"transport\":\"TCP\"}]}", "$.flows[0].transport"),
            ("{\"version\":1,\"flows\":[{\"transport\":\"icmp\"}]}", "$.flows[0].transport"),
            ("{\"version\":1,\"flows\":[{\"transport\":6}]}", "$.flows[0].transport"),
            ("{\"version\":1,\"flows\":[{\"destinationPort\":443,\"destinationPort\":443}]}", "$.flows[0]"),
            ("{\"version\":1,\"flows\":[{}]", "$"),
            ("{\"version\":1,\"flows\":[{},] }", "$"),
            ("{\"version\":1,\"flows\":[{}]} trailing", "$"),
            ("{\"version\":1,/*x*/\"flows\":[{}]}", "$"),
        };
        foreach ((string json, string path) in invalid)
        {
            CliPolicyFactsLoadResult parsed = CliPolicyFacts.Parse(Bytes(json));
            Assert.False(parsed.IsValid, "Expected rejection for: " + json);
            CliDiagnostic diagnostic = Assert.Single(parsed.Diagnostics);
            Assert.Equal(CliPolicyFacts.DocumentInvalidCode, diagnostic.Code);
            Assert.Equal(path, diagnostic.Path);
            Assert.False(string.IsNullOrWhiteSpace(diagnostic.Message));
        }

        CliPolicyFactsLoadResult tooMany = CliPolicyFacts.Parse(Bytes(
            "{\"version\":1,\"flows\":[" + string.Join(',', Enumerable.Repeat("{}", CliPolicyFacts.MaxFlows + 1)) + "]}"));
        Assert.Equal(CliPolicyFacts.DocumentInvalidCode, Assert.Single(tooMany.Diagnostics).Code);
        Assert.Equal("$.flows", tooMany.Diagnostics[0].Path);

        CliPolicyFactsLoadResult tooLarge = CliPolicyFacts.Parse(Bytes(new string(' ', CliPolicyFacts.MaxDocumentBytes + 1)));
        Assert.Equal(CliPolicyFacts.DocumentTooLargeCode, Assert.Single(tooLarge.Diagnostics).Code);
        Assert.Equal("$", tooLarge.Diagnostics[0].Path);

        CliPolicyFactsLoadResult valid = CliPolicyFacts.Parse(Bytes(
            "{\"version\":1,\"flows\":[{\"domain\":\"Example.COM.\",\"destinationAddress\":\"2001:db8::1\",\"sourceAddress\":\"198.51.100.20\",\"destinationPort\":443,\"sourcePort\":50000,\"transport\":\"tcp\"},{}]}"));
        Assert.True(valid.IsValid, string.Join(" | ", valid.Diagnostics));
        Assert.Equal(2, valid.Flows.Count);
        Assert.True(valid.Flows[0].Domain.IsKnown);
        Assert.Equal("example.com", valid.Flows[0].Domain.Value);
        Assert.True(valid.Flows[0].DestinationAddress.HasValue);
        Assert.True(valid.Flows[0].SourceAddress.HasValue);
        Assert.True(valid.Flows[0].DestinationPort.HasValue);
        Assert.True(valid.Flows[0].SourcePort.HasValue);
        Assert.True(valid.Flows[0].Transport.HasValue);
        Assert.False(valid.Flows[0].ApplicationProtocol.HasValue);
        Assert.False(valid.Flows[1].Domain.IsKnown);
        Assert.False(valid.Flows[1].DestinationAddress.HasValue);
        Assert.False(valid.Flows[1].Transport.HasValue);
    }

    [Fact]
    public async Task Invalid_facts_and_invalid_config_or_policy_are_rejected_without_partial_output()
    {
        using var directory = new CliTempDirectory();
        string configPath = directory.WriteConfig(Config());
        var cases = new (string Json, string Path)[]
        {
            ("{\"version\":1,\"flows\":[{\"domain\":\"*.sentinel.example\"}]}", "$.flows[0].domain"),
            ("{\"version\":1,\"flows\":[{\"destinationAddress\":\"203.0.113.0/24\"}]}", "$.flows[0].destinationAddress"),
            ("{\"version\":1,\"flows\":[{}],\"extra\":true}", "$"),
            ("{ \"version\": 1, \"flows\": [", "$"),
        };
        foreach ((string json, string path) in cases)
        {
            string factsPath = directory.WriteText("facts.json", json);
            CliHarnessResult result = await CliHarness.RunAsync(SimulateArgs(configPath, factsPath));
            Assert.Equal(1, result.ExitCode);
            Assert.Equal("", result.StandardOutput);
            Assert.Contains("error: cli.policy_facts_invalid [" + path + "]", result.StandardError);
            Assert.Contains("simulate-policy: rejected", result.StandardError);
            Assert.DoesNotContain("Exception", result.StandardError);
            Assert.DoesNotContain("*.sentinel.example", result.AllOutput);
        }

        string missingFacts = Path.Combine(directory.Root, "sentinel-missing-facts.json");
        CliHarnessResult missing = await CliHarness.RunAsync(SimulateArgs(configPath, missingFacts));
        Assert.Equal(1, missing.ExitCode);
        Assert.Equal("", missing.StandardOutput);
        Assert.Contains("error: cli.policy_facts_unreadable [$]", missing.StandardError);
        Assert.Contains("simulate-policy: rejected", missing.StandardError);
        Assert.DoesNotContain("sentinel-missing-facts", missing.AllOutput);
        Assert.DoesNotContain(directory.Root, missing.AllOutput);

        string validFactsPath = directory.WriteText("valid-facts.json", FactsJson(Flow()));
        string invalidConfig = directory.WriteText("invalid-config.json", "{");
        CliHarnessResult badConfig = await CliHarness.RunAsync(SimulateArgs(invalidConfig, validFactsPath));
        Assert.Equal(1, badConfig.ExitCode);
        Assert.Equal("", badConfig.StandardOutput);
        Assert.Contains("simulate-policy: rejected", badConfig.StandardError);
        Assert.DoesNotContain("Exception", badConfig.StandardError);

        JsonObject unknownPool = Config(Rule("bad-route", new JsonObject
            { ["domainExact"] = new JsonArray("bad.example") }, "route", "not-a-pool"));
        string invalidPolicy = directory.WriteConfig(unknownPool);
        CliHarnessResult badPolicy = await CliHarness.RunAsync(SimulateArgs(invalidPolicy, validFactsPath));
        Assert.Equal(1, badPolicy.ExitCode);
        Assert.Equal("", badPolicy.StandardOutput);
        Assert.Contains("simulate-policy: rejected", badPolicy.StandardError);
        Assert.Contains("error: ", badPolicy.StandardError);
    }

    private static string StoreHash(string root)
    {
        return string.Join('\n', Directory.GetFiles(root, "*", SearchOption.AllDirectories)
            .OrderBy(static path => path, StringComparer.Ordinal)
            .Select(path => Path.GetRelativePath(root, path) + ":" +
                Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)))));
    }

    private static JsonObject StoreBackedConfig(string candidateDomain)
    {
        JsonObject document = CliTestConfig.TwoNodes();
        var rules = new JsonArray();
        rules.Add(Rule("feed-private-route", new JsonObject
        {
            ["ruleSet"] = "airlane-private",
            ["domainExact"] = new JsonArray(candidateDomain),
            ["transport"] = "tcp",
            ["destinationPorts"] = new JsonArray(443),
        }, "route", "secondary"));
        rules.Add(Rule("feed-builtin-route", new JsonObject
        {
            ["ruleSet"] = "airlane-private",
            ["domainExact"] = new JsonArray(BuiltinDomain),
            ["transport"] = "tcp",
            ["destinationPorts"] = new JsonArray(443),
        }, "route", "secondary"));
        document["policy"] = new JsonObject
        {
            ["defaultPool"] = "primary",
            ["ruleSetIds"] = new JsonArray("airlane-private"),
            ["rulesVersion"] = 1,
            ["rules"] = rules,
        };
        return document;
    }

    [Fact]
    public async Task Explicit_store_uses_its_active_bundle_read_only_and_does_not_fall_back_to_builtin()
    {
        using var temp = new TempDirectory();
        using var directory = new CliTempDirectory();
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var handler = new FakeGitHubHandler();
        RuleSetFeedOptions options = FeedTest.Options();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);
        handler.AddFeedRelease(FeedRelease.Create("v20261228", "candidate"), metadataEtag: "cli-etag");
        using (var service = new RuleSetFeedService(store, options, clock, handler, new Random(1)))
        {
            RuleSetFeedResult updated = await service.CheckAndApplyAsync();
            Assert.Equal(RuleSetFeedStatus.Updated, updated.Status);
            Assert.Equal("v20261228", updated.ReleaseTag);
        }
        int handlerCount = handler.Count;
        var runtime = new CliRuleSetRuntime(clock, handler, options, new Random(1));
        Directory.CreateDirectory(Path.Combine(temp.RootPath, "staging"));
        string sentinel = Path.Combine(temp.RootPath, "staging", "do-not-touch");
        await File.WriteAllTextAsync(sentinel, "keep");
        string before = StoreHash(temp.RootPath);
        string configPath = directory.WriteConfig(StoreBackedConfig(CandidateDomain));
        string factsPath = directory.WriteText("facts.json", FactsJson(
            Flow(CandidateDomain, destinationPort: 443, transport: "tcp"),
            Flow(BuiltinDomain, destinationPort: 443, transport: "tcp"),
            Flow()));

        CliHarnessResult withStore = await CliHarness.RunAsync(
            SimulateArgs(configPath, factsPath, temp.RootPath), ruleSetRuntime: runtime);
        Assert.True(withStore.ExitCode == 0, withStore.AllOutput);
        Assert.Equal("", withStore.StandardError);
        Assert.Contains("rule-sets: active v20261228 sets=16 bundle=", withStore.StandardOutput);
        Assert.Contains("(loaded read-only; no feed access)", withStore.StandardOutput);
        Assert.Contains("flow [0]: decision=Route; basis=Rule; matched-rule=[0] feed-private-route; pool=secondary; selector=Failover; exit-status=Selected; selected-exit=edge-b; eligible-exits=edge-b; skipped-unknown=0; warnings=0; host-gate=permit-route", withStore.StandardOutput);
        Assert.Contains("flow [1]: decision=Route; basis=Rule; matched-rule=[2] _cli.default (default); pool=primary; selector=Failover; exit-status=Selected; selected-exit=edge-a;", withStore.StandardOutput);
        Assert.Contains("flow [2]: decision=Route; basis=Rule; matched-rule=[2] _cli.default (default); pool=primary;", withStore.StandardOutput);
        Assert.Equal(handlerCount, handler.Count);
        Assert.Equal(before, StoreHash(temp.RootPath));
        Assert.Equal("keep", await File.ReadAllTextAsync(sentinel));

        CliHarnessResult embedded = await CliHarness.RunAsync(SimulateArgs(configPath, factsPath), ruleSetRuntime: runtime);
        Assert.True(embedded.ExitCode == 0, embedded.AllOutput);
        Assert.Contains("rule-sets: embedded catalog when the policy references a rule set", embedded.StandardOutput);
        Assert.Contains("flow [0]: decision=Route; basis=Rule; matched-rule=[0] feed-private-route; pool=secondary;", embedded.StandardOutput);
        Assert.Contains("flow [1]: decision=Route; basis=Rule; matched-rule=[1] feed-builtin-route; pool=secondary;", embedded.StandardOutput);
        Assert.Equal(handlerCount, handler.Count);
        Assert.Equal(before, StoreHash(temp.RootPath));
    }

    [Fact]
    public async Task Missing_tampered_or_unknown_explicit_store_is_rejected_never_replaced_by_builtin()
    {
        using var temp = new TempDirectory();
        using var directory = new CliTempDirectory();
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var handler = new FakeGitHubHandler();
        RuleSetFeedOptions options = FeedTest.Options();
        var runtime = new CliRuleSetRuntime(clock, handler, options, new Random(1));
        string configPath = directory.WriteConfig(StoreBackedConfig(CandidateDomain));
        string factsPath = directory.WriteText("facts.json", FactsJson(
            Flow(CandidateDomain, destinationPort: 443, transport: "tcp")));

        string missingRoot = Path.Combine(temp.RootPath, "missing-store");
        CliHarnessResult missing = await CliHarness.RunAsync(
            SimulateArgs(configPath, factsPath, missingRoot), ruleSetRuntime: runtime);
        Assert.Equal(1, missing.ExitCode);
        Assert.Equal("", missing.StandardOutput);
        Assert.Contains("error: cli.policy_rule_set_store_invalid [$.ruleSetStore]", missing.StandardError);
        Assert.Contains("simulate-policy: rejected", missing.StandardError);
        Assert.False(Directory.Exists(missingRoot));
        Assert.Equal(0, handler.Count);

        string tamperedRoot = Path.Combine(temp.RootPath, "tampered-store");
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(tamperedRoot, options);
        string activeSet = Assert.Single(Directory.GetFiles(tamperedRoot, "airlane-private.srs", SearchOption.AllDirectories));
        byte[] bytes = File.ReadAllBytes(activeSet);
        bytes[0] ^= 0x40;
        File.WriteAllBytes(activeSet, bytes);
        CliHarnessResult tampered = await CliHarness.RunAsync(
            SimulateArgs(configPath, factsPath, tamperedRoot), ruleSetRuntime: runtime);
        Assert.Equal(1, tampered.ExitCode);
        Assert.Equal("", tampered.StandardOutput);
        Assert.Contains("cli.policy_rule_set_store_invalid", tampered.StandardError);
        Assert.Contains("simulate-policy: rejected", tampered.StandardError);
        Assert.Equal(0, handler.Count);

        JsonObject unknownSet = StoreBackedConfig(CandidateDomain);
        unknownSet["policy"]!["ruleSetIds"] = new JsonArray("airlane-private", "not-a-builtin");
        unknownSet["policy"]!["rules"]![0]!["match"]!["ruleSet"] = "not-a-builtin";
        string unknownConfig = directory.WriteConfig(unknownSet);
        CliHarnessResult unknown = await CliHarness.RunAsync(
            SimulateArgs(unknownConfig, factsPath), ruleSetRuntime: runtime);
        Assert.Equal(1, unknown.ExitCode);
        Assert.Equal("", unknown.StandardOutput);
        Assert.Contains("cli.policy_rule_set_unknown", unknown.StandardError);
        Assert.Contains("simulate-policy: rejected", unknown.StandardError);
        Assert.Equal(0, handler.Count);
    }

    private sealed class NetworkEventWatcher : EventListener
    {
        private readonly List<string> _events = [];

        internal string[] Events
        {
            get
            {
                lock (_events)
                    return [.. _events];
            }
        }

        protected override void OnEventSourceCreated(EventSource eventSource)
        {
            if (eventSource.Name.StartsWith("System.Net", StringComparison.Ordinal))
                EnableEvents(eventSource, EventLevel.Verbose, EventKeywords.All);
        }

        protected override void OnEventWritten(EventWrittenEventArgs eventData)
        {
            lock (_events)
                _events.Add(eventData.EventSource.Name + "/" + eventData.EventName);
        }
    }

    [Fact]
    public async Task Simulation_needs_no_environment_secret_or_socket_and_ignores_runtime_only_features()
    {
        using var directory = new CliTempDirectory();
        TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            JsonObject config = CliTestConfig.SingleNode(port: port);
            config["systemProxy"] = new JsonObject { ["enabled"] = true };
            string configPath = directory.WriteConfig(config);
            string factsPath = directory.WriteText("facts.json", FactsJson(Flow(destinationPort: 443, transport: "tcp")));
            string[] args = SimulateArgs(configPath, factsPath);

            CliHarnessResult result;
            using (new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null))
            {
                using var watcher = new NetworkEventWatcher();
                result = await CliHarness.RunAsync(args);
                Assert.True(result.ExitCode == 0, result.AllOutput);
                Assert.Empty(watcher.Events);
                Assert.False(listener.Pending(), "offline simulation must not connect to or rebind the listener");
            }
            Assert.Equal("", result.StandardError);
            Assert.Contains("runtime-only: systemProxy.enabled is present in the config and ignored by this offline policy simulation; it does not authorize an OS change.", result.StandardOutput);
            Assert.Contains("host-gate=permit-route", result.StandardOutput);

            CliHarnessResult withSecret;
            using (new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, "SENTINEL_TSUBASA_SECRET_VALUE"))
            using (var watcher = new NetworkEventWatcher())
            {
                withSecret = await CliHarness.RunAsync(args);
                Assert.True(withSecret.ExitCode == 0, withSecret.AllOutput);
                Assert.Empty(watcher.Events);
            }
            Assert.Equal(result.StandardOutput, withSecret.StandardOutput);
            Assert.Equal(result.StandardError, withSecret.StandardError);
            Assert.DoesNotContain("SENTINEL_TSUBASA_SECRET_VALUE", withSecret.AllOutput);

            using var cancellation = new CancellationTokenSource();
            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                CliHarness.RunAsync(args, cancellation.Token));
        }
        finally
        {
            listener.Stop();
        }
    }
}
