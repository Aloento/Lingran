using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.Policy.RuleSets;
using TsubasaSharp.RuleSets.Builtin;
using TsubasaSharp.RuleSets.Documents;
using TsubasaSharp.RuleSets.Feed.Tests.TestSupport;
using TsubasaSharp.RuleSets.Tool.V5;
using TsubasaSharp.RuleSets.Update;
using UpdateRuleSetCatalog = TsubasaSharp.RuleSets.Update.RuleSetCatalog;

namespace TsubasaSharp.RuleSets.Feed.Tests;

public sealed class RuleSetEmbeddedStoreBootstrapTests
{
    private const string PinnedUpdateManifest = "7d40a8d226eb171c4aed474a8c74eba414885d5bf1fabb653f12fabf672d4bb2";

    private static string BundlePath(string root, RuleSetBundleDescriptor descriptor) =>
        Path.Combine(root, "bundles", descriptor.BundleId);

    private static FeedRelease CreateCountCompatibleCandidate(RuleSetBundleDescriptor current)
    {
        var sources = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (RuleSetBundleSetSummary set in current.Sets)
        {
            var rules = new JsonArray();
            for (int i = 0; i < set.Rules; i++)
            {
                JsonObject one = JsonNode.Parse(FeedTest.CreateSource(set.Id, $"candidate{i}"))!.AsObject();
                rules.Add(one["rules"]![0]!.DeepClone());
            }
            var root = new JsonObject
            {
                ["version"] = 3,
                ["rules"] = rules,
            };
            sources.Add(set.Id, Encoding.UTF8.GetBytes(root.ToJsonString()));
        }
        return FeedRelease.FromParts("v20261228", FeedTest.CandidatePublishedAt, FeedTest.UpstreamManifest(sources), sources);
    }

    private static void AssertSameDescriptor(RuleSetBundleDescriptor expected, RuleSetBundleDescriptor actual)
    {
        Assert.Equal(expected.BundleId, actual.BundleId);
        Assert.Equal(expected.BundleVersion, actual.BundleVersion);
        Assert.Equal(expected.ManifestSha256, actual.ManifestSha256);
        Assert.Equal(expected.PublishedAt, actual.PublishedAt);
        Assert.Equal(expected.SetCount, actual.SetCount);
        Assert.Equal(expected.TotalBytes, actual.TotalBytes);
        Assert.Equal(expected.TotalRules, actual.TotalRules);
        Assert.Equal(expected.Source, actual.Source);
        Assert.Equal(expected.Channel, actual.Channel);
        Assert.Equal(expected.Sets.ToArray(), actual.Sets.ToArray());
    }

    [Fact]
    public async Task Initialize_creates_the_verified_embedded_v20261227_store_and_matches_the_pinned_manifest()
    {
        using var temp = new TempDirectory();
        string root = Path.Combine(temp.RootPath, "fresh-store");
        RuleSetFeedOptions options = FeedTest.Options();

        RuleSetEmbeddedBootstrapResult result = await RuleSetEmbeddedStoreBootstrap.InitializeAsync(root, options);

        Assert.False(result.AlreadyInitialized);
        Assert.Equal(20261227, result.BuiltinBundle.BundleVersion);
        AssertSameDescriptor(result.BuiltinBundle, result.ActiveBundle);
        Assert.Equal("v20261227-7d40a8d226eb171c", result.ActiveBundle.BundleId);
        Assert.Equal(PinnedUpdateManifest, result.ActiveBundle.ManifestSha256);
        Assert.Equal(16, result.ActiveBundle.SetCount);
        Assert.Equal(1_950_339L, result.ActiveBundle.TotalBytes);
        Assert.Equal(38L, result.ActiveBundle.TotalRules);
        Assert.Equal(BuiltinRuleSets.ReleasePublishedAt, result.ActiveBundle.PublishedAt);
        Assert.Equal(new DateTimeOffset(2026, 12, 27, 6, 56, 9, TimeSpan.Zero), result.ActiveBundle.PublishedAt);

        RuleSetUpdateState state = RuleSetBundleStore.ReadStateReadOnly(root);
        AssertSameDescriptor(result.BuiltinBundle, state.Builtin!);
        AssertSameDescriptor(result.ActiveBundle, state.Current!);
        Assert.Null(state.Previous);
        Assert.Null(state.RolledBackFrom);
        Assert.Null(state.ManifestETag);
        Assert.Null(state.LastAttempt);
        Assert.Null(state.LastSuccess);

        string bundlePath = BundlePath(root, result.ActiveBundle);
        byte[] manifestBytes = await File.ReadAllBytesAsync(Path.Combine(bundlePath, "manifest.json"));
        Assert.Equal(PinnedUpdateManifest, FeedTest.Sha256(manifestBytes));
        RuleSetUpdateManifest manifest = RuleSetUpdateManifestParser.Parse(manifestBytes);
        Assert.Equal(20261227, manifest.BundleVersion);
        Assert.Equal(BuiltinRuleSets.ReleasePublishedAt, manifest.PublishedAt);
        Assert.Contains("\"schema\":\"tsubasa.ruleset-v5-update\"", Encoding.UTF8.GetString(manifestBytes), StringComparison.Ordinal);
        Assert.Equal("tsubasa-rules-v5", manifest.Source);
        Assert.Equal("stable", manifest.Channel);
        Assert.Equal(16, manifest.Sets.Count);
        Assert.Equal(16, manifest.Sets.Select(static set => set.Id).Distinct(StringComparer.Ordinal).Count());
        foreach (RuleSetUpdateSet set in manifest.Sets)
        {
            byte[] bytes = await File.ReadAllBytesAsync(Path.Combine(bundlePath, set.FileName));
            Assert.Equal(set.Bytes, bytes.LongLength);
            Assert.Equal(set.Sha256, FeedTest.Sha256(bytes));
            Assert.Equal("SRS\x05"u8.ToArray(), bytes[..4]);
        }
    }

    [Fact]
    public async Task Initialize_is_idempotent_and_never_resets_an_update_or_a_rollback_marker()
    {
        using var temp = new TempDirectory();
        RuleSetFeedOptions options = FeedTest.Options();
        RuleSetEmbeddedBootstrapResult first = await RuleSetEmbeddedStoreBootstrap.InitializeAsync(temp.RootPath, options);
        byte[] stateAfterFirst = await File.ReadAllBytesAsync(Path.Combine(temp.RootPath, "state.json"));

        RuleSetEmbeddedBootstrapResult second = await RuleSetEmbeddedStoreBootstrap.InitializeAsync(temp.RootPath, options);
        Assert.True(second.AlreadyInitialized);
        AssertSameDescriptor(first.BuiltinBundle, second.BuiltinBundle);
        AssertSameDescriptor(first.ActiveBundle, second.ActiveBundle);
        Assert.Equal(stateAfterFirst, await File.ReadAllBytesAsync(Path.Combine(temp.RootPath, "state.json")));

        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(CreateCountCompatibleCandidate(first.ActiveBundle));
        RuleSetFeedResult updated;
        using (var service = new RuleSetFeedService(
            new RuleSetBundleStore(temp.RootPath, options.RuleSetLimits), options, clock, handler, new Random(1)))
        {
            updated = await service.CheckAndApplyAsync();
            Assert.True(updated.Status == RuleSetFeedStatus.Updated,
                $"Feed update failed: {updated.Status}/{updated.Reason}: {updated.Detail} Update={updated.UpdateResult?.Status}/{updated.UpdateResult?.Reason}: {updated.UpdateResult?.Detail} Requests={handler.Count}.");
        }
        Assert.Equal(20261228, updated.ActiveBundle!.BundleVersion);
        Assert.Equal(first.ActiveBundle.TotalRules, updated.ActiveBundle.TotalRules);
        Assert.Equal(first.ActiveBundle.Sets.Select(static s => (s.Id, s.Rules)), updated.ActiveBundle.Sets.Select(static s => (s.Id, s.Rules)));
        byte[] stateAfterUpdate = await File.ReadAllBytesAsync(Path.Combine(temp.RootPath, "state.json"));

        RuleSetEmbeddedBootstrapResult afterUpdate = await RuleSetEmbeddedStoreBootstrap.InitializeAsync(temp.RootPath, options);
        Assert.True(afterUpdate.AlreadyInitialized);
        Assert.Equal(20261227, afterUpdate.BuiltinBundle.BundleVersion);
        Assert.Equal(20261228, afterUpdate.ActiveBundle.BundleVersion);
        Assert.Equal(stateAfterUpdate, await File.ReadAllBytesAsync(Path.Combine(temp.RootPath, "state.json")));

        RuleSetBundleStore store = new(temp.RootPath, options.RuleSetLimits);
        _ = await store.RollbackAsync();
        RuleSetUpdateState rolledBack = store.State;
        Assert.Equal(20261227, rolledBack.Current!.BundleVersion);
        Assert.Equal(20261228, rolledBack.RolledBackFrom!.BundleVersion);
        byte[] stateAfterRollback = await File.ReadAllBytesAsync(Path.Combine(temp.RootPath, "state.json"));

        RuleSetEmbeddedBootstrapResult afterRollback = await RuleSetEmbeddedStoreBootstrap.InitializeAsync(temp.RootPath, options);
        Assert.True(afterRollback.AlreadyInitialized);
        Assert.Equal(20261227, afterRollback.ActiveBundle.BundleVersion);
        Assert.Equal(stateAfterRollback, await File.ReadAllBytesAsync(Path.Combine(temp.RootPath, "state.json")));
        Assert.Equal(20261228, RuleSetBundleStore.ReadStateReadOnly(temp.RootPath).RolledBackFrom!.BundleVersion);
    }

    [Fact]
    public async Task Initialize_rejects_a_tampered_embedded_bundle_without_repairing_or_rewriting_it()
    {
        using var temp = new TempDirectory();
        RuleSetFeedOptions options = FeedTest.Options();
        RuleSetEmbeddedBootstrapResult initialized = await RuleSetEmbeddedStoreBootstrap.InitializeAsync(temp.RootPath, options);
        string setPath = Path.Combine(BundlePath(temp.RootPath, initialized.ActiveBundle), "airlane-private.srs");
        byte[] tampered = await File.ReadAllBytesAsync(setPath);
        tampered[^1] ^= 0x40;
        await File.WriteAllBytesAsync(setPath, tampered);
        byte[] stateBefore = await File.ReadAllBytesAsync(Path.Combine(temp.RootPath, "state.json"));

        RuleSetBundleException error = await Assert.ThrowsAsync<RuleSetBundleException>(() =>
            RuleSetEmbeddedStoreBootstrap.InitializeAsync(temp.RootPath, options));

        Assert.True(error.Reason is RuleSetUpdateReason.HashMismatch or RuleSetUpdateReason.BundleInvalid,
            $"Unexpected tamper rejection reason: {error.Reason}.");
        Assert.Equal(tampered, await File.ReadAllBytesAsync(setPath));
        Assert.Equal(stateBefore, await File.ReadAllBytesAsync(Path.Combine(temp.RootPath, "state.json")));
        Assert.Equal(20261227, RuleSetBundleStore.ReadStateReadOnly(temp.RootPath).Current!.BundleVersion);
    }

    [Fact]
    public async Task Initialize_rejects_unknown_nonempty_and_file_destinations_without_creating_state()
    {
        using var temp = new TempDirectory();
        RuleSetFeedOptions options = FeedTest.Options();
        string nonempty = Path.Combine(temp.RootPath, "nonempty");
        Directory.CreateDirectory(nonempty);
        string sentinel = Path.Combine(nonempty, "keep.txt");
        await File.WriteAllTextAsync(sentinel, "operator data");

        RuleSetBundleException unknown = await Assert.ThrowsAsync<RuleSetBundleException>(() =>
            RuleSetEmbeddedStoreBootstrap.InitializeAsync(nonempty, options));

        Assert.Equal(RuleSetUpdateReason.BundleInvalid, unknown.Reason);
        Assert.Single(Directory.EnumerateFileSystemEntries(nonempty));
        Assert.Equal("operator data", await File.ReadAllTextAsync(sentinel));
        Assert.False(File.Exists(Path.Combine(nonempty, "state.json")));

        string fileTarget = Path.Combine(temp.RootPath, "existing-file");
        await File.WriteAllTextAsync(fileTarget, "do not replace");
        RuleSetBundleException file = await Assert.ThrowsAsync<RuleSetBundleException>(() =>
            RuleSetEmbeddedStoreBootstrap.InitializeAsync(fileTarget, options));
        Assert.Equal(RuleSetUpdateReason.BundleInvalid, file.Reason);
        Assert.Equal("do not replace", await File.ReadAllTextAsync(fileTarget));

        string empty = Path.Combine(temp.RootPath, "existing-empty");
        Directory.CreateDirectory(empty);
        RuleSetEmbeddedBootstrapResult result = await RuleSetEmbeddedStoreBootstrap.InitializeAsync(empty, options);
        Assert.False(result.AlreadyInitialized);
        Assert.Equal(20261227, result.ActiveBundle.BundleVersion);
    }

    [Fact]
    public async Task Active_bundle_loader_uses_store_limits_for_policy_compilation()
    {
        using var temp = new TempDirectory();
        RuleSetLimits custom = RuleSetLimits.Default with { MaxStringLength = 128 * 1024 };
        RuleSetFeedOptions options = FeedTest.Options() with { RuleSetLimits = custom };
        FeedRelease release = FeedRelease.Create("v20261227", "builtin", FeedTest.BuiltinPublishedAt);
        RuleSetFeedConversion conversion = RuleSetFeedConverter.Convert(
            release.Manifest, UpstreamRuleSetManifestParser.Parse(release.Manifest), release.Sources,
            release.Tag, release.BundleVersion, release.PublishedAt, options);
        char[] keywordCharacters = new char[65537];
        uint state = 0x9E3779B9u;
        for (int i = 0; i < keywordCharacters.Length; i++)
        {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            keywordCharacters[i] = (char)('a' + (int)(state % 26));
        }
        var largeRule = new RuleDocument
        {
            FormatVersion = RuleDocument.CurrentFormatVersion,
            SetId = "airlane-private",
            SourceFormatVersion = 3,
            Rules = [
                new RuleDocumentRule
                {
                    AnyOf = [
                        new RuleCondition
                        {
                            Kind = RuleConditionKind.DomainKeyword,
                            Values = [new string(keywordCharacters)],
                        },
                    ],
                },
            ],
        };
        byte[] largeEncoding = SrsV5Encoder.Encode(largeRule);
        RuleSetFormatException defaultRejected = Assert.Throws<RuleSetFormatException>(() => SrsV5.Load(largeEncoding));
        Assert.Equal(RuleSetErrorCode.LimitExceeded, defaultRejected.Code);
        Assert.Contains("MaxStringLength", defaultRejected.Message, StringComparison.Ordinal);

        var sets = new Dictionary<string, byte[]>(conversion.Sets, StringComparer.Ordinal)
        {
            ["airlane-private"] = largeEncoding,
        };
        var ordered = new List<(string Id, byte[] Bytes, int Rules)>();
        long totalBytes = 0;
        int totalRules = 0;
        foreach (string id in UpdateRuleSetCatalog.SetIds)
        {
            byte[] bytes = sets[id];
            int rules = SrsV5.Load(bytes, custom).Rules.Count;
            ordered.Add((id, bytes, rules));
            totalBytes += bytes.LongLength;
            totalRules += rules;
        }
        byte[] manifest = RuleSetFeedConverter.WriteUpdateManifest(
            options, 20261227, release.PublishedAt, ordered, totalBytes, totalRules);
        var store = new RuleSetBundleStore(temp.RootPath, custom);
        _ = await store.InitializeBuiltinAsync(new RuleSetBundleSource
        {
            ManifestJson = manifest,
            Sets = sets,
        });

        ActiveBundlePolicyRuleSetCatalog catalog = await ActiveBundlePolicyRuleSetCatalog.LoadAsync(store);
        Assert.Equal("v20261227", catalog.Version);
        Assert.Equal(16, catalog.Entries.Count);
        Assert.All(catalog.Entries, static entry => Assert.Equal(RuleSetCatalogEntryStatus.Available, entry.Status));

        ActiveBundlePolicyRuleSetCatalog readOnly = await ActiveBundlePolicyRuleSetCatalog.LoadReadOnlyAsync(
            temp.RootPath, custom, options.MaxManifestBytes);
        Assert.Equal(catalog.Version, readOnly.Version);
        Assert.Equal(16, readOnly.Entries.Count);
        Assert.All(readOnly.Entries, static entry => Assert.Equal(RuleSetCatalogEntryStatus.Available, entry.Status));
    }

    [Fact]
    public async Task Feed_update_uses_the_configured_manifest_cap_in_the_update_transaction()
    {
        Dictionary<string, byte[]> sources = FeedTest.Sources("limit");
        var sets = new JsonArray();
        foreach (string id in UpdateRuleSetCatalog.SetIds)
        {
            sets.Add(new JsonObject
            {
                ["id"] = id,
                ["displayName"] = "x",
                ["entries"] = 0,
                ["sources"] = 0,
                ["files"] = new JsonObject
                {
                    ["json"] = new JsonObject { ["sha256"] = FeedTest.Sha256(sources[id]) },
                },
            });
        }
        var root = new JsonObject
        {
            ["version"] = 1,
            ["generatedAt"] = "2026-12-28T07:51:59.132Z",
            ["formats"] = new JsonArray("json"),
            ["sets"] = sets,
        };
        byte[] compactManifest = Encoding.UTF8.GetBytes(root.ToJsonString());
        FeedRelease release = FeedRelease.FromParts(
            "v20261228", FeedTest.CandidatePublishedAt, compactManifest, sources);
        RuleSetFeedOptions probe = FeedTest.Options();
        RuleSetFeedConversion conversion = RuleSetFeedConverter.Convert(
            release.Manifest, UpstreamRuleSetManifestParser.Parse(release.Manifest), release.Sources,
            release.Tag, release.BundleVersion, release.PublishedAt, probe);
        Assert.True(release.Manifest.Length < conversion.UpdateManifestBytes.Length,
            "The compact upstream manifest must fit below the generated update manifest.");
        long cap = conversion.UpdateManifestBytes.Length - 1;
        Assert.True(release.Manifest.Length <= cap);
        RuleSetFeedOptions options = probe with { MaxManifestBytes = cap };

        using var temp = new TempDirectory();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);
        using var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(release);
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));

        RuleSetFeedResult result = await service.CheckAndApplyAsync();

        Assert.Equal(RuleSetFeedStatus.Failed, result.Status);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
        Assert.Equal(18, handler.Count);
    }
}

