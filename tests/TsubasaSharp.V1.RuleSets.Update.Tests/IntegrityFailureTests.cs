using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

namespace TsubasaSharp.V1.RuleSets.Update.Tests;

public sealed class IntegrityFailureTests
{
    [Fact]
    public async Task HashMismatch_AfterSuccessfulUpgrade_KeepsLastGoodAndPreviousIntactAcrossRestart()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate2 = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate2));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri), clock, server);
        TestAssert.Updated(await service.CheckAndApplyAsync(CancellationToken.None));
        Assert.Equal(17, server.Requests.Count);

        SyntheticBundle candidate3 = Fixture.SyntheticBundle(3);
        string zeroHash = new('0', 64);
        SyntheticBundle badCandidate = candidate3 with
        {
            ManifestJson = candidate3.ManifestWith(r => Fixture.FindSet(r, "airlane-gfw")["sha256"] = zeroHash),
        };
        server.Handler = TestHttp.StaticFeed(badCandidate);
        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Failed(result, RuleSetUpdateReason.HashMismatch);
        Assert.Equal(3, result.CandidateVersion);
        Assert.Equal(2, store.State.Current!.BundleVersion);
        Assert.Equal(1, store.State.Previous!.BundleVersion);
        Assert.Equal(1, store.State.Builtin!.BundleVersion);
        Assert.Equal(2, store.State.LastSuccess!.BundleVersion);
        Assert.Equal(RuleSetUpdateReason.HashMismatch, store.State.LastAttempt!.Reason);
        Assert.Equal(1, store.State.ConsecutiveFailures);
        Assert.Equal(Fixture.Now.AddMinutes(15), store.State.NextEarliestAttemptAt);
        Assert.Equal(34, server.Requests.Count); // another manifest and all 16 sets were fetched for verification
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(temp.RootPath, "staging")));
        Assert.Equal(2, Directory.EnumerateDirectories(Path.Combine(temp.RootPath, "bundles")).Count());

        RuleSetBundleStore restarted = new(temp.RootPath);
        Assert.Equal(2, restarted.State.Current!.BundleVersion);
        Assert.Equal(1, restarted.State.Previous!.BundleVersion);
        RuleSetBundle active = await restarted.LoadActiveAsync(CancellationToken.None);
        Assert.Equal(2, active.Descriptor.BundleVersion);
        Assert.Equal(16, active.Sets.Count);
        Assert.Equal(16, active.Sets.Sum(compiled => compiled.Rules.Count));
    }

    [Fact]
    public async Task SizeMismatch_DeclaredOneByteTooLong_FailsWithoutActivation()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        JsonObject root = Fixture.CloneManifest(candidate.ManifestJson);
        JsonObject set = Fixture.FindSet(root, "airlane-gfw");
        set["bytes"] = candidate.Sets["airlane-gfw"].LongLength + 1;
        root["totalBytes"] = root["totalBytes"]!.GetValue<long>() + 1;
        SyntheticBundle served = candidate with { ManifestJson = Fixture.Serialize(root) };
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(served));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri), clock, server);

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Failed(result, RuleSetUpdateReason.SizeMismatch);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Equal(3, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
        Assert.Equal("/airlane-gfw.srs", server.Requests[^1].PathAndQuery);
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(temp.RootPath, "staging")));
        Assert.Single(Directory.EnumerateDirectories(Path.Combine(temp.RootPath, "bundles")));
    }

    [Fact]
    public async Task ManifestRuleCountThatCompiledV5CannotMatch_FailsRuleCountMismatch()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        JsonObject root = Fixture.CloneManifest(candidate.ManifestJson);
        Fixture.FindSet(root, "airlane-cn")["rules"] = 2;
        root["totalRules"] = root["totalRules"]!.GetValue<long>() + 1;
        SyntheticBundle served = candidate with { ManifestJson = Fixture.Serialize(root) };
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(served));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri), clock, server);

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Failed(result, RuleSetUpdateReason.RuleCountMismatch);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Equal(16, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
        Assert.Equal(RuleSetUpdateReason.RuleCountMismatch, store.State.LastAttempt!.Reason);
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(temp.RootPath, "staging")));
        Assert.Single(Directory.EnumerateDirectories(Path.Combine(temp.RootPath, "bundles")));
    }

    [Fact]
    public async Task InvalidV5Data_OldFormatJsonListTruncatedAndEmptySet_AreRejectedBeforeActivation()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri), clock, server);

        byte[] oldV4 = SrsTestCodec.FrameRaw(
            SrsTestCodec.Raw(SrsTestCodec.Default(SrsTestCodec.DomainExact("old.example.test"))), version: 4);
        byte[] jsonList = Encoding.UTF8.GetBytes("[{\"type\":\"domain\",\"value\":\"list.example.test\"}]");
        byte[] emptyV5 = SrsTestCodec.Frame();
        byte[] validV5 = candidate.Sets["airlane-ads"];
        byte[] truncatedV5 = validV5[..(validV5.Length / 2)];

        async Task Case(byte[] data, RuleSetUpdateReason expected)
        {
            SyntheticBundle served = Fixture.ReplaceSetData(candidate, "airlane-ads", data);
            server.Handler = TestHttp.StaticFeed(served);
            RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);
            TestAssert.Failed(result, expected);
            Assert.Equal(1, store.State.Current!.BundleVersion);
            Assert.Equal(expected, store.State.LastAttempt!.Reason);
            Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(temp.RootPath, "staging")));
            Assert.Single(Directory.EnumerateDirectories(Path.Combine(temp.RootPath, "bundles")));
        }

        await Case(oldV4, RuleSetUpdateReason.InvalidRuleSet);
        await Case(jsonList, RuleSetUpdateReason.InvalidRuleSet);
        await Case(truncatedV5, RuleSetUpdateReason.InvalidRuleSet);
        await Case(emptyV5, RuleSetUpdateReason.EmptySet);
        Assert.Equal(16 * 4, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task MissingSet404_AfterPartialDownload_FailsWithoutBundleOrStagingLeftovers()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        Func<HttpContext, Task> feed = TestHttp.StaticFeed(candidate);
        server.Handler = async context =>
        {
            if (context.Request.Path.Value == "/airlane-google.srs")
            {
                context.Response.StatusCode = 404;
                return;
            }
            await feed(context);
        };
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri), clock, server);

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Failed(result, RuleSetUpdateReason.HttpStatusError);
        Assert.Equal(404, result.HttpStatusCode);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Equal(5, server.Requests.Count); // manifest, cn, ads, gfw, then google 404
        Assert.Equal("/airlane-google.srs", server.Requests[^1].PathAndQuery);
        Assert.Equal(4, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(temp.RootPath, "staging")));
        Assert.Single(Directory.EnumerateDirectories(Path.Combine(temp.RootPath, "bundles")));

        RuleSetBundleStore restarted = new(temp.RootPath);
        RuleSetBundle active = await restarted.LoadActiveAsync(CancellationToken.None);
        Assert.Equal(1, active.Descriptor.BundleVersion);
        Assert.Equal(1, restarted.State.Current!.BundleVersion);
    }

    [Fact]
    public async Task RuleCountAnomaly_StopsBeforeSetDownload_AndExplicitOverrideAllowsUpgrade()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(version: 1, rulesPerSet: 1);
        var special = new Dictionary<string, int>(StringComparer.Ordinal) { ["airlane-cn"] = 5 };
        SyntheticBundle candidate = Fixture.SyntheticBundle(version: 2, rulesPerSet: 1, specialRuleCounts: special);
        Assert.Equal(20, candidate.Parse().TotalRules);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri);
        using var service = TestScenario.CreateService(store, options, clock, server);

        RuleSetUpdateResult blocked = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Failed(blocked, RuleSetUpdateReason.RuleCountAnomaly);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Single(server.Requests);
        Assert.Equal("/manifest.json", server.Requests[0].PathAndQuery);
        Assert.Equal(1, store.State.ConsecutiveFailures);
        Assert.Equal(Fixture.Now.AddMinutes(15), store.State.NextEarliestAttemptAt);

        using var overrideService = TestScenario.CreateService(store, options with
        {
            RuleCountGuard = new RuleSetCountGuard { AllowAbnormalChange = true },
        }, clock, server);
        RuleSetUpdateResult allowed = await overrideService.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Updated(allowed);
        Assert.Equal(2, store.State.Current!.BundleVersion);
        Assert.Equal(20, store.State.Current.TotalRules);
        Assert.Equal(0, store.State.ConsecutiveFailures);
        Assert.Equal(16, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
    }
}
