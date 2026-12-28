using System.Text;
using TsubasaSharp.RuleSets.Feed.Tests.TestSupport;
using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.RuleSets.Feed.Tests;

public sealed class RuleSetFeedServiceTests
{
    [Fact]
    public async Task PositiveCheck_ConvertsAllSets_Switches_AndHonoursDailyGateAndEtag()
    {
        RuleSetFeedOptions options = FeedTest.Options();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);
        RuleSetBundleDescriptor builtin = store.State.Current!;
        Assert.Equal(20261227, builtin.BundleVersion);

        FeedRelease release = FeedRelease.Create("v20261228", "candidate");
        var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(release, metadataEtag: "feed-1");
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));

        RuleSetFeedResult result = await service.CheckAndApplyAsync();

        Assert.Equal(RuleSetFeedStatus.Updated, result.Status);
        Assert.Equal(RuleSetFeedReason.Updated, result.Reason);
        Assert.True(result.Succeeded);
        Assert.Equal("v20261228", result.ReleaseTag);
        Assert.Equal(20261228, result.BundleVersion);
        Assert.Equal(FeedTest.Sha256(release.Manifest), result.SourceManifestSha256);
        Assert.Equal(store.State.Current!.ManifestSha256, result.BundleManifestSha256);
        Assert.Equal(FeedTest.Now, result.At);
        Assert.NotNull(result.UpdateResult);
        Assert.Equal(RuleSetUpdateStatus.Updated, result.UpdateResult!.Status);
        Assert.Equal(RuleSetUpdateReason.Updated, result.UpdateResult.Reason);

        Assert.Equal(20261228, store.State.Current!.BundleVersion);
        Assert.Equal(builtin.BundleVersion, store.State.Previous!.BundleVersion);
        Assert.Equal(16, store.State.Current.SetCount);
        Assert.True(store.State.Current.TotalRules > 0);
        Assert.Null(store.State.RolledBackFrom);

        RuleSetBundle active = await store.LoadActiveAsync();
        Assert.Equal(20261228, active.Descriptor.BundleVersion);
        Assert.Equal(16, active.Descriptor.SetCount);
        Assert.Equal(16, active.Descriptor.Sets.Count);
        Assert.All(active.Descriptor.Sets, set => Assert.True(set.Rules > 0));
        Assert.Equal(16, active.Sets.Count);

        Assert.Equal(18, handler.Count);
        Assert.Equal(1, handler.Requests.Count(uri => uri.AbsolutePath.EndsWith("/manifest.json", StringComparison.Ordinal)));
        Assert.Equal(16, handler.Requests.Count(uri =>
            uri.AbsolutePath.EndsWith(".json", StringComparison.Ordinal) &&
            !uri.AbsolutePath.EndsWith("/manifest.json", StringComparison.Ordinal)));
        Assert.All(handler.Requests, uri =>
        {
            Assert.Equal("https", uri.Scheme);
            Assert.Contains(uri.Host, new[] { "api.github.com", "github.com" });
        });

        Assert.Equal(RuleSetFeedStatus.Updated, service.State.LastAttempt!.Status);
        Assert.Equal("v20261228", service.State.LastReleaseTag);
        Assert.Equal(20261228, service.State.LastBundleVersion);
        Assert.Equal(FeedTest.Sha256(release.Manifest), service.State.LastSourceManifestSha256);
        Assert.Equal(0, service.State.ConsecutiveFailures);
        Assert.Equal(FeedTest.Now, service.State.LastSuccessAt);
        Assert.Equal(FeedTest.Now.AddHours(24), service.State.NextEarliestCheckAt);
        Assert.Equal("\"feed-1\"", service.State.MetadataETag);

        string stateText = await File.ReadAllTextAsync(Path.Combine(temp.RootPath, "feed-state.json"));
        Assert.DoesNotContain(temp.RootPath, stateText, StringComparison.Ordinal);
        Assert.DoesNotContain("api.github.com", stateText, StringComparison.Ordinal);

        int afterUpdate = handler.Count;
        Assert.Null(await service.CheckIfDueAsync());
        Assert.Equal(afterUpdate, handler.Count);

        clock.Advance(TimeSpan.FromHours(24));
        RuleSetFeedResult? due = await service.CheckIfDueAsync();
        Assert.NotNull(due);
        Assert.Equal(RuleSetFeedStatus.NoUpdate, due!.Status);
        Assert.Equal(RuleSetFeedReason.NotModified304, due.Reason);
        Assert.Equal("v20261228", due.ReleaseTag);
        Assert.Equal(20261228, due.BundleVersion);
        Assert.Equal(result.SourceManifestSha256, due.SourceManifestSha256);
        Assert.Equal(result.BundleManifestSha256, due.BundleManifestSha256);
        Assert.Equal(20261228, due.ActiveBundle!.BundleVersion);
        Assert.Null(due.UpdateResult);
        Assert.Equal(afterUpdate + 1, handler.Count);
        Assert.Equal(FeedTest.Now.AddHours(24), service.State.LastSuccessAt);
        Assert.Equal(FeedTest.Now.AddHours(24), service.State.LastAttempt!.At);
        Assert.Equal(RuleSetFeedReason.NotModified304, service.State.LastAttempt.Reason);
        Assert.Equal(FeedTest.Now.AddHours(48), service.State.NextEarliestCheckAt);
        Assert.Equal(20261228, store.State.Current!.BundleVersion);
    }

    [Fact]
    public async Task TamperedSourceHash_IsRejected_WithoutChangingActiveBundle_AndBacksOff()
    {
        RuleSetFeedOptions options = FeedTest.Options();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);

        FeedRelease release = FeedRelease.Create("v20261228", "candidate");
        release.Sources["airlane-cn"] = FeedTest.ReplaceAscii(release.Sources["airlane-cn"], "candidate", "alternatf");
        var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(release);
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));

        RuleSetFeedResult result = await service.CheckAndApplyAsync();

        Assert.Equal(RuleSetFeedStatus.Failed, result.Status);
        Assert.Equal(RuleSetFeedReason.HashMismatch, result.Reason);
        Assert.Null(result.ReleaseTag);
        Assert.False(result.Succeeded);
        Assert.Equal(20261227, result.ActiveBundle!.BundleVersion);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Null(store.State.Previous);
        Assert.Null(service.State.LastReleaseTag);
        Assert.Null(service.State.LastSuccessAt);
        Assert.Equal(1, service.State.ConsecutiveFailures);
        Assert.Equal(RuleSetFeedStatus.Failed, service.State.LastAttempt!.Status);
        Assert.Equal(RuleSetFeedReason.HashMismatch, service.State.LastAttempt.Reason);
        Assert.Equal(FeedTest.Now.AddMinutes(5), service.State.NextEarliestCheckAt);
        Assert.Equal(3, handler.Count);
        Assert.Equal(1, handler.Requests.Count(uri => uri.AbsolutePath.EndsWith("/manifest.json", StringComparison.Ordinal)));
        Assert.Equal(20261227, (await store.LoadActiveAsync()).Descriptor.BundleVersion);

        Assert.Null(await service.CheckIfDueAsync());
        clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromTicks(1));
        Assert.Null(await service.CheckIfDueAsync());
        Assert.Equal(3, handler.Count);
    }

    [Fact]
    public async Task TamperedManifestHash_IsRejectedBeforeAnySourceDownload()
    {
        RuleSetFeedOptions options = FeedTest.Options();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);

        FeedRelease release = FeedRelease.Create("v20261228", "candidate");
        release.Manifest = FeedTest.ReplaceAscii(release.Manifest, "AirLane airlane-cn", "AirLane airlane-cx");
        var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(release);
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));

        RuleSetFeedResult result = await service.CheckAndApplyAsync();

        Assert.Equal(RuleSetFeedStatus.Failed, result.Status);
        Assert.Equal(RuleSetFeedReason.HashMismatch, result.Reason);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Null(store.State.Previous);
        Assert.Equal(1, service.State.ConsecutiveFailures);
        Assert.Equal(2, handler.Count);
        Assert.DoesNotContain(handler.Requests, uri => uri.AbsolutePath.EndsWith(".json", StringComparison.Ordinal) &&
            !uri.AbsolutePath.EndsWith("/manifest.json", StringComparison.Ordinal));
    }

    [Fact]
    public async Task PartialRelease_MissingOneJsonAsset_IsRejectedWithoutAnyDownloadOrSwitch()
    {
        RuleSetFeedOptions options = FeedTest.Options();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);

        FeedRelease release = FeedRelease.Create("v20261228", "candidate");
        Dictionary<string, byte[]> assets = release.ReleaseAssets();
        Assert.True(assets.Remove("airlane-gaming.json"));
        release.Metadata = FeedTest.ReleaseMetadata(release.Tag, release.PublishedAt, assets);
        var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(release);
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));

        RuleSetFeedResult result = await service.CheckAndApplyAsync();

        Assert.Equal(RuleSetFeedStatus.Failed, result.Status);
        Assert.Equal(RuleSetFeedReason.MissingAsset, result.Reason);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Null(store.State.Previous);
        Assert.Equal(1, service.State.ConsecutiveFailures);
        Assert.Equal(1, handler.Count);
        Assert.Equal(20261227, (await store.LoadActiveAsync()).Descriptor.BundleVersion);
    }

    [Fact]
    public async Task LegacyOnlyReleaseWithoutJsonAssets_IsRejectedAndNeverDownloadsSrs()
    {
        RuleSetFeedOptions options = FeedTest.Options();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);

        FeedRelease release = FeedRelease.Create("v20261228", "candidate");
        var legacyAssets = new Dictionary<string, byte[]>(StringComparer.Ordinal)
        {
            ["manifest.json"] = release.Manifest,
        };
        byte[] legacyV2 = [0x53, 0x52, 0x53, 0x02, 0, 0, 0, 0];
        foreach (string id in RuleSetCatalog.SetIds.ToArray())
            legacyAssets[id + ".srs"] = legacyV2;
        release.Metadata = FeedTest.ReleaseMetadata(release.Tag, release.PublishedAt, legacyAssets);

        var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(release);
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));

        RuleSetFeedResult result = await service.CheckAndApplyAsync();

        Assert.Equal(RuleSetFeedStatus.Failed, result.Status);
        Assert.Equal(RuleSetFeedReason.MissingAsset, result.Reason);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Equal(1, service.State.ConsecutiveFailures);
        Assert.Equal(1, handler.Count);
        Assert.DoesNotContain(handler.Requests, uri => uri.AbsolutePath.EndsWith(".srs", StringComparison.Ordinal));
    }

    [Fact]
    public async Task LegacyOnlyUpstreamManifest_IsRejectedAsUnsupportedFormat()
    {
        RuleSetFeedOptions options = FeedTest.Options();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);

        FeedRelease release = FeedRelease.Create("v20261228", "candidate");
        release.Manifest = FeedTest.UpstreamManifest(release.Sources, includeJsonFiles: false);
        release.RebuildMetadata();
        var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(release);
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));

        RuleSetFeedResult result = await service.CheckAndApplyAsync();

        Assert.Equal(RuleSetFeedStatus.Failed, result.Status);
        Assert.Equal(RuleSetFeedReason.UnsupportedFormat, result.Reason);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Null(store.State.Previous);
        Assert.Equal(1, service.State.ConsecutiveFailures);
        Assert.Equal(2, handler.Count);
        Assert.DoesNotContain(handler.Requests, uri => uri.AbsolutePath.EndsWith(".srs", StringComparison.Ordinal));
    }

    [Fact]
    public async Task UnsupportedSourceCondition_IsRejectedByCanonicalConverter_WithoutSwitch()
    {
        RuleSetFeedOptions options = FeedTest.Options();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);

        FeedRelease release = FeedRelease.Create("v20261228", "candidate");
        release.Sources["airlane-ai"] = Encoding.UTF8.GetBytes(
            "{\"version\":3,\"rules\":[{\"unsupported_condition\":[\"value\"]}]}");
        release.Manifest = FeedTest.UpstreamManifest(release.Sources);
        release.RebuildMetadata();
        var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(release);
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));

        RuleSetFeedResult result = await service.CheckAndApplyAsync();

        Assert.Equal(RuleSetFeedStatus.Failed, result.Status);
        Assert.Equal(RuleSetFeedReason.UnsupportedFormat, result.Reason);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Null(store.State.Previous);
        Assert.Equal(1, service.State.ConsecutiveFailures);
        Assert.Equal(18, handler.Count);
        Assert.Equal(20261227, (await store.LoadActiveAsync()).Descriptor.BundleVersion);
    }

    [Fact]
    public async Task DowngradeAndRolledBackReplay_AreRejected_LeavingActiveBundleUntouched()
    {
        RuleSetFeedOptions options = FeedTest.Options();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);
        using var clock = new ManualTimeProvider(FeedTest.Now);

        FeedRelease candidate = FeedRelease.Create("v20261228", "candidate");
        var firstHandler = new FakeGitHubHandler();
        firstHandler.AddFeedRelease(candidate);
        using (var service = new RuleSetFeedService(store, options, clock, firstHandler, new Random(1)))
        {
            RuleSetFeedResult updated = await service.CheckAndApplyAsync();
            Assert.Equal(RuleSetFeedStatus.Updated, updated.Status);
            Assert.Equal(20261228, store.State.Current!.BundleVersion);
        }

        FeedRelease downgrade = FeedRelease.Create("v20261227", "old", FeedTest.BuiltinPublishedAt);
        var downgradeHandler = new FakeGitHubHandler();
        downgradeHandler.AddFeedRelease(downgrade);
        using (var service = new RuleSetFeedService(store, options, clock, downgradeHandler, new Random(1)))
        {
            RuleSetFeedResult rejected = await service.CheckAndApplyAsync();
            Assert.Equal(RuleSetFeedStatus.Failed, rejected.Status);
            Assert.Equal(RuleSetFeedReason.VersionDowngrade, rejected.Reason);
            Assert.Equal(1, downgradeHandler.Count);
            Assert.Equal(20261228, rejected.ActiveBundle!.BundleVersion);
        }
        Assert.Equal(20261228, store.State.Current!.BundleVersion);

        RuleSetBundle rolledBack = await store.RollbackAsync();
        Assert.Equal(20261227, rolledBack.Descriptor.BundleVersion);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Equal(20261228, store.State.RolledBackFrom!.BundleVersion);

        var replayHandler = new FakeGitHubHandler();
        replayHandler.AddFeedRelease(candidate);
        using (var service = new RuleSetFeedService(store, options, clock, replayHandler, new Random(1)))
        {
            RuleSetFeedResult replay = await service.CheckAndApplyAsync();
            Assert.Equal(RuleSetFeedStatus.Failed, replay.Status);
            Assert.Equal(RuleSetFeedReason.RolledBackVersionRejected, replay.Reason);
            Assert.Equal(20261227, replay.ActiveBundle!.BundleVersion);
            Assert.Equal(2, service.State.ConsecutiveFailures);
        }
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Equal(20261228, store.State.RolledBackFrom.BundleVersion);
        Assert.Equal(20261227, (await store.LoadActiveAsync()).Descriptor.BundleVersion);
    }

    [Theory]
    [InlineData("ExpectedSource", "invalid source")]
    [InlineData("ExpectedChannel", "invalid–channel")]
    public async Task InvalidLabel_IsRejectedAtConstruction_WithParameterName_AndNoRequest(string parameterName, string invalidLabel)
    {
        RuleSetFeedOptions defaults = FeedTest.Options();
        RuleSetFeedOptions options = parameterName == "ExpectedSource"
            ? defaults with { ExpectedSource = invalidLabel }
            : defaults with { ExpectedChannel = invalidLabel };
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, defaults);
        FeedRelease release = FeedRelease.Create("v20261228", "candidate");
        var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(release);
        using var clock = new ManualTimeProvider(FeedTest.Now);

        ArgumentException exception = Assert.Throws<ArgumentException>(
            () => new RuleSetFeedService(store, options, clock, handler, new Random(1)));

        Assert.Equal(parameterName, exception.ParamName);
        Assert.Contains(parameterName + " is invalid.", exception.Message, StringComparison.Ordinal);
        Assert.Equal(0, handler.Count);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task UppercaseDomainKeyword_EncoderFailure_IsReportedAsUnsupportedFormat()
    {
        RuleSetFeedOptions options = FeedTest.Options();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);

        FeedRelease release = FeedRelease.Create("v20261228", "candidate");
        release.Sources["airlane-ai"] = FeedTest.ReplaceAscii(
            release.Sources["airlane-ai"],
            "kw-candidate-airlane-ai",
            "KW-CANDIDATE-AIRLANE-AI");
        release.Manifest = FeedTest.UpstreamManifest(release.Sources);
        release.RebuildMetadata();
        var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(release);
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));

        RuleSetFeedResult result = await service.CheckAndApplyAsync();

        Assert.Equal(RuleSetFeedStatus.Failed, result.Status);
        Assert.Equal(RuleSetFeedReason.UnsupportedFormat, result.Reason);
        Assert.NotEqual(RuleSetFeedReason.InternalError, result.Reason);
        Assert.Contains("canonical v5 encoding", result.Detail, StringComparison.Ordinal);
        Assert.Contains("domain_keyword must already be lowercase ASCII", result.Detail, StringComparison.Ordinal);
        Assert.Equal(20261227, result.ActiveBundle!.BundleVersion);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Null(store.State.Previous);
        Assert.Equal(1, service.State.ConsecutiveFailures);
        Assert.Equal(18, handler.Count);
        Assert.Equal(20261227, (await store.LoadActiveAsync()).Descriptor.BundleVersion);
    }

    [Fact]
    public async Task AfterRollback_NotModifiedMetadata_IsRevalidated_AndReplayIsRejected()
    {
        RuleSetFeedOptions options = FeedTest.Options();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);
        using var clock = new ManualTimeProvider(FeedTest.Now);
        FeedRelease candidate = FeedRelease.Create("v20261228", "candidate");

        var firstHandler = new FakeGitHubHandler();
        firstHandler.AddFeedRelease(candidate, metadataEtag: "feed-1");
        DateTimeOffset initialSuccessAt;
        using (var initial = new RuleSetFeedService(store, options, clock, firstHandler, new Random(1)))
        {
            RuleSetFeedResult updated = await initial.CheckAndApplyAsync();
            Assert.Equal(RuleSetFeedStatus.Updated, updated.Status);
            Assert.Equal("\"feed-1\"", initial.State.MetadataETag);
            initialSuccessAt = initial.State.LastSuccessAt!.Value;
        }
        Assert.Equal(20261228, store.State.Current!.BundleVersion);
        Assert.Equal(20261227, (await store.RollbackAsync()).Descriptor.BundleVersion);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Equal(20261228, store.State.RolledBackFrom!.BundleVersion);

        clock.Advance(TimeSpan.FromHours(25));
        DateTimeOffset replayAt = clock.GetUtcNow();
        var replayHandler = new FakeGitHubHandler();
        replayHandler.AddFeedRelease(candidate, metadataEtag: "feed-1");
        int metadataCalls = 0;
        int conditionalCalls = 0;
        replayHandler.Add(FeedTest.MetadataUri, request =>
        {
            metadataCalls++;
            if (request.Headers.IfNoneMatch.Count != 0)
            {
                conditionalCalls++;
                return FeedTest.NotModifiedResponse("\"feed-1\"");
            }
            return FeedTest.BytesResponse(candidate.Metadata, "\"feed-1\"");
        });
        using var service = new RuleSetFeedService(store, options, clock, replayHandler, new Random(1));

        RuleSetFeedResult? result = await service.CheckIfDueAsync();

        Assert.NotNull(result);
        Assert.Equal(RuleSetFeedStatus.Failed, result!.Status);
        Assert.Equal(RuleSetFeedReason.RolledBackVersionRejected, result.Reason);
        Assert.Null(result.ReleaseTag);
        Assert.Equal(20261227, result.BundleVersion);
        Assert.Equal(20261227, result.ActiveBundle!.BundleVersion);
        Assert.Equal(1, conditionalCalls);
        Assert.Equal(2, metadataCalls);
        Assert.Equal(19, replayHandler.Count);
        Assert.Equal(RuleSetFeedStatus.Failed, service.State.LastAttempt!.Status);
        Assert.Equal(RuleSetFeedReason.RolledBackVersionRejected, service.State.LastAttempt.Reason);
        Assert.Equal(1, service.State.ConsecutiveFailures);
        Assert.Equal(initialSuccessAt, service.State.LastSuccessAt);
        Assert.Equal(replayAt.AddMinutes(5), service.State.NextEarliestCheckAt);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Equal(20261228, store.State.RolledBackFrom!.BundleVersion);
        Assert.Equal(20261227, (await store.LoadActiveAsync()).Descriptor.BundleVersion);
    }

    [Fact]
    public async Task DisallowedRedirectHost_IsRejected_WithoutFollowingIt()
    {
        RuleSetFeedOptions options = FeedTest.Options();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);

        var handler = new FakeGitHubHandler();
        handler.Add(FeedTest.MetadataUri, _ => FeedTest.RedirectResponse("https://evil.example/releases/latest"));
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));

        RuleSetFeedResult result = await service.CheckAndApplyAsync();

        Assert.Equal(RuleSetFeedStatus.Failed, result.Status);
        Assert.Equal(RuleSetFeedReason.RedirectRejected, result.Reason);
        Assert.Equal(1, handler.Count);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Equal(1, service.State.ConsecutiveFailures);
        Assert.DoesNotContain("evil.example", service.State.LastAttempt!.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("evil.example", result.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AllowlistedGithubRedirect_IsFollowedAndValidated()
    {
        RuleSetFeedOptions options = FeedTest.Options();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);

        FeedRelease release = FeedRelease.Create("v20261228", "candidate");
        var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(release, redirectDownloads: true);
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));

        RuleSetFeedResult result = await service.CheckAndApplyAsync();

        Assert.Equal(RuleSetFeedStatus.Updated, result.Status);
        Assert.Equal(20261228, store.State.Current!.BundleVersion);
        Assert.Equal(35, handler.Count);
        Assert.Contains(handler.Requests, uri => uri.Host == "release-assets.githubusercontent.com");
        Assert.All(handler.Requests, uri =>
        {
            Assert.Equal("https", uri.Scheme);
            Assert.Contains(uri.Host, new[]
            {
                "api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
            });
        });
    }
}
