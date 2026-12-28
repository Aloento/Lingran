using System.Text.Json.Nodes;
using TsubasaSharp.V1.RuleSets;
using TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

namespace TsubasaSharp.V1.RuleSets.Update.Tests;

public sealed class UpgradeFlowTests
{
    [Fact]
    public async Task CanonicalUpgrade_HashesAndCompilesAll16RealSetsBeforeAtomicActivation()
    {
        SyntheticBundle candidate = Fixture.CanonicalBundle(2);
        SyntheticBundle builtin = candidate.With(1);
        const string etag = "\"canonical-v2\"";
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate, etag, honorConditional: true));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri);
        using var service = TestScenario.CreateService(store, options, clock, server);

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Updated(result);
        Assert.Equal(RuleSetPublisherAuthentication.TlsOnly, result.PublisherAuthentication);
        Assert.Equal(2, result.CandidateVersion);
        Assert.Equal(Fixture.Sha256(candidate.ManifestJson), result.CandidateManifestSha256);
        Assert.Equal(200, result.HttpStatusCode);
        Assert.Equal(Fixture.Now, result.At);
        Assert.Equal(2, result.ActiveBundle!.BundleVersion);
        Assert.Equal(2, store.State.Current!.BundleVersion);
        Assert.Equal(1, store.State.Builtin!.BundleVersion);
        Assert.Equal(1, store.State.Previous!.BundleVersion);
        Assert.Equal(38, store.State.Current.TotalRules);
        Assert.Equal(1_950_339, store.State.Current.TotalBytes);
        Assert.Equal(etag, store.State.ManifestETag);
        Assert.Equal(0, store.State.ConsecutiveFailures);
        Assert.Equal(Fixture.Now.AddHours(12), store.State.NextEarliestAttemptAt);
        Assert.Equal(Fixture.Now, store.State.LastSuccess!.At);
        Assert.Equal(2, store.State.LastSuccess.BundleVersion);
        Assert.Equal(Fixture.Sha256(candidate.ManifestJson), store.State.LastSuccess.ManifestSha256);
        Assert.Equal(RuleSetUpdateStatus.Updated, store.State.LastAttempt!.Status);

        RuleSetBundle active = await store.LoadActiveAsync(CancellationToken.None);
        Assert.Equal(2, active.Descriptor.BundleVersion);
        Assert.Equal(16, active.Sets.Count);
        Assert.Equal(38, active.Sets.Sum(compiled => compiled.Rules.Count));
        Assert.All(active.Sets, compiled => Assert.Equal(compiled.Rules.Count, compiled.Statistics.RuleCount));
        Assert.Equal(2, Directory.EnumerateDirectories(Path.Combine(temp.RootPath, "bundles")).Count());
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(temp.RootPath, "staging")));

        // One unconditional manifest request, then exactly 16 GETs in manifest order. No explicit "stock Linux" headers here.
        Assert.Equal(17, server.Requests.Count);
        Assert.Equal("/manifest.json", server.Requests[0].PathAndQuery);
        Assert.Null(server.Requests[0].Header("If-None-Match"));
        string[] expectedSetPaths = candidate.Parse().Sets.Select(s => "/" + s.FileName).ToArray();
        Assert.Equal(expectedSetPaths, server.Requests.Skip(1).Select(r => r.PathAndQuery).ToArray());
        Assert.All(server.Requests, request =>
        {
            Assert.Equal("GET", request.Method);
            Assert.Null(request.Header("Authorization"));
            Assert.Null(request.Header("Cookie"));
            Assert.Null(request.Header("DPoP"));
            Assert.Null(request.Header("Proxy-Authorization"));
        });
        Assert.All(server.Requests.Skip(1), request => Assert.Null(request.Header("If-None-Match")));
    }

    [Fact]
    public async Task RestartWithPersistedETag_Receives304WithoutDownloadingAnySet()
    {
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        SyntheticBundle builtin = candidate.With(1);
        const string etag = "\"synthetic-v2\"";
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate, etag, honorConditional: true));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri);
        using (var clock = new ManualTimeProvider(Fixture.Now))
        using (var first = TestScenario.CreateService(store, options, clock, server))
        {
            TestAssert.Updated(await first.CheckAndApplyAsync(CancellationToken.None));
        }

        RuleSetBundleStore restartedStore = new(temp.RootPath);
        Assert.Equal(2, restartedStore.State.Current!.BundleVersion);
        Assert.Equal(etag, restartedStore.State.ManifestETag);
        RuleSetUpdateLastSuccess successBefore = restartedStore.State.LastSuccess!;
        using (var clock2 = new ManualTimeProvider(Fixture.Now.AddHours(13)))
        using (var second = TestScenario.CreateService(restartedStore, options, clock2, server))
        {
            RuleSetUpdateResult result = await second.CheckAndApplyAsync(CancellationToken.None);

            TestAssert.NoUpdate(result, RuleSetUpdateReason.NotModified304);
            Assert.True(result.IsNoUpdate);
            Assert.False(result.Succeeded);
            Assert.Equal(304, result.HttpStatusCode);
            Assert.Equal(2, result.ActiveBundle!.BundleVersion);
            Assert.Equal(clock2.UtcNow, result.At);
            Assert.Equal(2, restartedStore.State.Current!.BundleVersion);
            Assert.Equal(18, server.Requests.Count); // 17 for the upgrade plus one conditional manifest check
            Assert.Equal(16, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
            Assert.Equal("/manifest.json", server.Requests[^1].PathAndQuery);
            Assert.Equal(etag, server.Requests[^1].Header("If-None-Match"));
            Assert.Equal(RuleSetUpdateStatus.NoUpdate, restartedStore.State.LastAttempt!.Status);
            Assert.Equal(RuleSetUpdateReason.NotModified304, restartedStore.State.LastAttempt.Reason);
            Assert.Equal(successBefore, restartedStore.State.LastSuccess);
            Assert.Equal(0, restartedStore.State.ConsecutiveFailures);
            Assert.Equal(clock2.UtcNow.AddHours(12), restartedStore.State.NextEarliestAttemptAt);
            Assert.Equal(2, (await restartedStore.LoadActiveAsync(CancellationToken.None)).Descriptor.BundleVersion);
        }
    }

    [Fact]
    public async Task SameVersionReplay_IsNoUpdate_WhileChangedSameVersionPayloadIsRejected()
    {
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        SyntheticBundle builtin = candidate.With(1);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri), clock, server);
        TestAssert.Updated(await service.CheckAndApplyAsync(CancellationToken.None));
        Assert.Equal(17, server.Requests.Count);

        RuleSetUpdateResult replay = await service.CheckAndApplyAsync(CancellationToken.None);
        TestAssert.NoUpdate(replay, RuleSetUpdateReason.AlreadyCurrent);
        Assert.Equal(200, replay.HttpStatusCode);
        Assert.Equal(2, replay.CandidateVersion);
        Assert.Equal(Fixture.Sha256(candidate.ManifestJson), replay.CandidateManifestSha256);
        Assert.Equal(18, server.Requests.Count);
        Assert.Equal(16, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
        Assert.Equal(2, store.State.Current!.BundleVersion);

        SyntheticBundle changed = candidate with { ManifestJson = candidate.ManifestWith(r => r["generator"] = "tests/1.1") };
        server.Handler = TestHttp.StaticFeed(changed);
        RuleSetUpdateResult different = await service.CheckAndApplyAsync(CancellationToken.None);
        TestAssert.Failed(different, RuleSetUpdateReason.SameVersionDifferentPayload);
        Assert.Equal(19, server.Requests.Count);
        Assert.Equal(16, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
        Assert.Equal(2, store.State.Current!.BundleVersion);
        Assert.Equal(1, store.State.Previous!.BundleVersion);
    }

    [Fact]
    public async Task DowngradeIsRejected_AndManuallyRolledBackVersionIsNotReinstalledAfterRestart()
    {
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        SyntheticBundle builtin = candidate.With(1);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri);
        using (var service = TestScenario.CreateService(store, options, clock, server))
        {
            TestAssert.Updated(await service.CheckAndApplyAsync(CancellationToken.None));
            Assert.Equal(17, server.Requests.Count);

            server.Handler = TestHttp.StaticFeed(builtin);
            RuleSetUpdateResult downgrade = await service.CheckAndApplyAsync(CancellationToken.None);
            TestAssert.Failed(downgrade, RuleSetUpdateReason.VersionDowngrade);
            Assert.Equal(2, store.State.Current!.BundleVersion);
            Assert.Equal(16, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
        }

        RuleSetBundle rolledBack = await store.RollbackAsync(CancellationToken.None);
        Assert.Equal(1, rolledBack.Descriptor.BundleVersion);
        Assert.Null(store.State.Previous);
        Assert.Equal(2, store.State.RolledBackFrom!.BundleVersion);
        Assert.Equal(1, store.State.Current!.BundleVersion);

        RuleSetBundleStore restarted = new(temp.RootPath);
        Assert.Equal(1, restarted.State.Current!.BundleVersion);
        Assert.Equal(2, restarted.State.RolledBackFrom!.BundleVersion);
        server.Handler = TestHttp.StaticFeed(candidate);
        using (var afterRestart = TestScenario.CreateService(restarted, options, clock, server))
        {
            RuleSetUpdateResult replay = await afterRestart.CheckAndApplyAsync(CancellationToken.None);
            TestAssert.Failed(replay, RuleSetUpdateReason.RolledBackVersionRejected);
            Assert.Equal(1, restarted.State.Current!.BundleVersion);
            Assert.Equal(19, server.Requests.Count); // upgrade + downgrade + replay manifests; never another set fetch
            Assert.Equal(16, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));

            SyntheticBundle changed = candidate with { ManifestJson = candidate.ManifestWith(r => r["generator"] = "tests/changed") };
            server.Handler = TestHttp.StaticFeed(changed);
            RuleSetUpdateResult different = await afterRestart.CheckAndApplyAsync(CancellationToken.None);
            TestAssert.Failed(different, RuleSetUpdateReason.SameVersionDifferentPayload);
            Assert.Equal(1, restarted.State.Current!.BundleVersion);
            Assert.Equal(16, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
        }
    }

    [Fact]
    public async Task ManifestMetadataMismatches_FailBeforeAnySetDownload()
    {
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        SyntheticBundle builtin = candidate.With(1);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri), clock, server);

        async Task Case(Action<JsonObject> mutate, RuleSetUpdateReason expected)
        {
            SyntheticBundle served = candidate with { ManifestJson = candidate.ManifestWith(mutate) };
            server.Handler = TestHttp.StaticFeed(served);
            RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);
            TestAssert.Failed(result, expected);
            Assert.Equal(1, store.State.Current!.BundleVersion);
            Assert.Equal(0, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
        }

        await Case(r => r["source"] = "some-other-source", RuleSetUpdateReason.SourceMismatch);
        await Case(r => r["channel"] = "beta", RuleSetUpdateReason.ChannelMismatch);
        await Case(r => r["publishedAt"] = "2026-12-30T00:00:00Z", RuleSetUpdateReason.PublishedInFuture);
        await Case(r => r["minClientVersion"] = "1.0.1", RuleSetUpdateReason.ClientVersionTooOld);
        Assert.Equal(4, server.Requests.Count);
    }

    [Fact]
    public async Task ManifestByteLimits_RejectTotalThenSetSizeBeforeAnyDownload()
    {
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        SyntheticBundle builtin = candidate.With(1);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        RuleSetUpdateManifest parsed = candidate.Parse();
        long largestSet = parsed.Sets.Max(s => s.Bytes);
        Assert.True(parsed.TotalBytes - 1 >= largestSet);

        using (var clock = new ManualTimeProvider(Fixture.Now))
        using (var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri) with
               {
                   MaxSetBytes = largestSet,
                   MaxTotalBytes = parsed.TotalBytes - 1,
               }, clock, server))
        {
            RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);
            TestAssert.Failed(result, RuleSetUpdateReason.TotalBytesExceeded);
            Assert.Equal(1, store.State.Current!.BundleVersion);
            Assert.Equal(0, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
        }

        using (var clock = new ManualTimeProvider(Fixture.Now))
        using (var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri) with { MaxSetBytes = 1 }, clock, server))
        {
            RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);
            TestAssert.Failed(result, RuleSetUpdateReason.SetTooLarge);
            Assert.Equal(1, store.State.Current!.BundleVersion);
            Assert.Equal(0, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));
        }
    }
}
