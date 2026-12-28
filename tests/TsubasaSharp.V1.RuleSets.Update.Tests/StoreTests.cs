using TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

namespace TsubasaSharp.V1.RuleSets.Update.Tests;

public sealed class StoreTests
{
    private static async Task CommitAsync(RuleSetBundleStore store, SyntheticBundle bundle, DateTimeOffset at)
    {
        RuleSetUpdateManifest manifest = RuleSetUpdateManifestParser.Parse(bundle.ManifestJson);
        _ = RuleSetBundleValidator.Validate(manifest, bundle.Sets, store.Limits);
        await store.CommitVerifiedAsync(manifest, bundle.ManifestJson, bundle.Sets, at, CancellationToken.None);
    }

    private static string BundleDirectory(TempDirectory temp, RuleSetBundleDescriptor descriptor) =>
        Path.Combine(temp.RootPath, "bundles", descriptor.BundleId);

    [Fact]
    public async Task Commit_RetainsBuiltinCurrentPrevious_PrunesOlderBundles_AndDescribesRollbackDelta()
    {
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, Fixture.SyntheticBundle(1));
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Null(store.State.Previous);

        SyntheticBundle bundle2 = Fixture.SyntheticBundle(2);
        await CommitAsync(store, bundle2, Fixture.Now.AddMinutes(1));
        RuleSetBundleDescriptor descriptor2 = store.State.Current!;
        Assert.Equal(2, descriptor2.BundleVersion);
        Assert.Equal(1, store.State.Previous!.BundleVersion);
        Assert.Equal(1, store.State.Builtin!.BundleVersion);
        Assert.Equal(Fixture.Now.AddMinutes(1), store.State.LastSuccess!.At);
        Assert.Equal(2, store.State.LastSuccess.BundleVersion);

        RuleSetBundleDiff diff = store.DescribeRollback()!;
        Assert.Equal(2, diff.From.BundleVersion);
        Assert.Equal(1, diff.To.BundleVersion);
        Assert.Equal(16, diff.Sets.Count);
        RuleSetBundleSetDiff cn = diff.Sets.Single(set => set.Id == "airlane-cn");
        Assert.True(cn.ContentChanged);
        Assert.Equal(1, cn.OldRules);
        Assert.Equal(1, cn.NewRules);
        Assert.Equal(bundle2.Sets["airlane-cn"].LongLength - Fixture.SyntheticBundle(1).Sets["airlane-cn"].LongLength, -cn.BytesDelta);

        await CommitAsync(store, Fixture.SyntheticBundle(3), Fixture.Now.AddMinutes(2));
        Assert.Equal(3, store.State.Current!.BundleVersion);
        Assert.Equal(2, store.State.Previous!.BundleVersion);
        Assert.Equal(3, Directory.GetDirectories(Path.Combine(temp.RootPath, "bundles")).Length);

        await CommitAsync(store, Fixture.SyntheticBundle(4), Fixture.Now.AddMinutes(3));
        Assert.Equal(4, store.State.Current!.BundleVersion);
        Assert.Equal(3, store.State.Previous!.BundleVersion);
        Assert.Equal(1, store.State.Builtin!.BundleVersion);
        Assert.Equal(3, Directory.GetDirectories(Path.Combine(temp.RootPath, "bundles")).Length);
        Assert.False(Directory.Exists(BundleDirectory(temp, descriptor2)));
        Assert.Equal(new[]
        {
            store.State.Builtin.BundleId, store.State.Current.BundleId, store.State.Previous.BundleId,
        }.Order(StringComparer.Ordinal), Directory.GetDirectories(Path.Combine(temp.RootPath, "bundles"))
            .Select(Path.GetFileName).Order(StringComparer.Ordinal));
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(temp.RootPath, "staging")));

        string stateJson = await File.ReadAllTextAsync(Path.Combine(temp.RootPath, "state.json"));
        Assert.Contains("tsubasa.ruleset-v5-update-state", stateJson, StringComparison.Ordinal);
        Assert.DoesNotContain(temp.RootPath, stateJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(temp.RootPath.Replace("\\", "\\\\"), stateJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\"root\"", stateJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\"rootPath\"", stateJson, StringComparison.OrdinalIgnoreCase);

        RuleSetBundleStore restarted = new(temp.RootPath);
        Assert.Equal(4, restarted.State.Current!.BundleVersion);
        Assert.Equal(3, restarted.State.Previous!.BundleVersion);
        Assert.Equal(1, restarted.State.Builtin!.BundleVersion);
        RuleSetBundle active = await restarted.LoadActiveAsync(CancellationToken.None);
        Assert.Equal(4, active.Descriptor.BundleVersion);
        Assert.Equal(16, active.Sets.Sum(compiled => compiled.Rules.Count));
    }

    [Fact]
    public async Task Rollback_ValidatesPreviousSwitchesAtomically_AndSecondRollbackHasNoPrevious()
    {
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, Fixture.SyntheticBundle(1));
        await CommitAsync(store, Fixture.SyntheticBundle(2), Fixture.Now.AddMinutes(1));
        await CommitAsync(store, Fixture.SyntheticBundle(3), Fixture.Now.AddMinutes(2));
        RuleSetBundleDescriptor current3 = store.State.Current!;
        RuleSetBundleDescriptor previous2 = store.State.Previous!;

        RuleSetBundleDiff diff = store.DescribeRollback()!;
        Assert.Equal(current3.BundleId, diff.From.BundleId);
        Assert.Equal(previous2.BundleId, diff.To.BundleId);
        Assert.Equal(16, diff.Sets.Count);

        RuleSetBundle rolledBack = await store.RollbackAsync(CancellationToken.None);

        Assert.Equal(2, rolledBack.Descriptor.BundleVersion);
        Assert.Equal(2, store.State.Current!.BundleVersion);
        Assert.Null(store.State.Previous);
        Assert.Equal(3, store.State.RolledBackFrom!.BundleVersion);
        Assert.Null(store.DescribeRollback());
        Assert.False(Directory.Exists(BundleDirectory(temp, current3)));
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(temp.RootPath, "staging")));
        RuleSetBundleException noPrevious = await Assert.ThrowsAsync<RuleSetBundleException>(() => store.RollbackAsync());
        Assert.Equal(RuleSetUpdateReason.NoPreviousBundle, noPrevious.Reason);
        Assert.Equal(2, store.State.Current!.BundleVersion);

        RuleSetBundleStore restarted = new(temp.RootPath);
        Assert.Equal(2, restarted.State.Current!.BundleVersion);
        Assert.Equal(3, restarted.State.RolledBackFrom!.BundleVersion);
        Assert.Null(restarted.State.Previous);
        RuleSetBundle active = await restarted.LoadActiveAsync(CancellationToken.None);
        Assert.Equal(2, active.Descriptor.BundleVersion);
    }

    [Fact]
    public async Task LoadActive_FallsBackToPreviousThenBuiltin_WhenCurrentIsCorrupted_AndFailsClosed()
    {
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, Fixture.SyntheticBundle(1));
        await CommitAsync(store, Fixture.SyntheticBundle(2), Fixture.Now.AddMinutes(1));
        await CommitAsync(store, Fixture.SyntheticBundle(3), Fixture.Now.AddMinutes(2));
        RuleSetBundleDescriptor v1 = store.State.Builtin!;
        RuleSetBundleDescriptor v2 = store.State.Previous!;
        RuleSetBundleDescriptor v3 = store.State.Current!;

        await File.WriteAllBytesAsync(Path.Combine(BundleDirectory(temp, v3), "airlane-cn.srs"), [1, 2, 3]);
        RuleSetBundle fallback2 = await store.LoadActiveAsync(CancellationToken.None);
        Assert.Equal(2, fallback2.Descriptor.BundleVersion);
        Assert.Equal(2, store.State.Current!.BundleVersion);
        Assert.Null(store.State.Previous);
        Assert.Equal(3, store.State.RolledBackFrom!.BundleVersion);
        Assert.Equal(1, store.State.Builtin!.BundleVersion);
        Assert.False(Directory.Exists(BundleDirectory(temp, v3)));

        await File.WriteAllBytesAsync(Path.Combine(BundleDirectory(temp, v2), "airlane-ads.srs"), [1, 2, 3]);
        RuleSetBundle fallback1 = await store.LoadActiveAsync(CancellationToken.None);
        Assert.Equal(1, fallback1.Descriptor.BundleVersion);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Null(store.State.Previous);
        Assert.Equal(2, store.State.RolledBackFrom!.BundleVersion);
        Assert.True(Directory.Exists(BundleDirectory(temp, v1)));

        await File.WriteAllBytesAsync(Path.Combine(BundleDirectory(temp, v1), "airlane-gfw.srs"), [1, 2, 3]);
        RuleSetBundleException failed = await Assert.ThrowsAsync<RuleSetBundleException>(() => store.LoadActiveAsync());
        Assert.Equal(RuleSetUpdateReason.BundleInvalid, failed.Reason);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        RuleSetBundleStore restarted = new(temp.RootPath);
        RuleSetBundleException afterRestart = await Assert.ThrowsAsync<RuleSetBundleException>(() => restarted.LoadActiveAsync());
        Assert.Equal(RuleSetUpdateReason.BundleInvalid, afterRestart.Reason);
    }

    [Fact]
    public async Task Rollback_WithCorruptedPrevious_FailsWithoutChangingActiveOrState()
    {
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, Fixture.SyntheticBundle(1));
        await CommitAsync(store, Fixture.SyntheticBundle(2), Fixture.Now.AddMinutes(1));
        await CommitAsync(store, Fixture.SyntheticBundle(3), Fixture.Now.AddMinutes(2));
        RuleSetBundleDescriptor previous = store.State.Previous!;
        File.Delete(Path.Combine(BundleDirectory(temp, previous), "airlane-ai.srs"));

        RuleSetBundleException error = await Assert.ThrowsAsync<RuleSetBundleException>(() => store.RollbackAsync());

        Assert.Equal(RuleSetUpdateReason.BundleInvalid, error.Reason);
        Assert.Equal(3, store.State.Current!.BundleVersion);
        Assert.Equal(2, store.State.Previous!.BundleVersion);
        Assert.Null(store.State.RolledBackFrom);
        RuleSetBundle active = await store.LoadActiveAsync(CancellationToken.None);
        Assert.Equal(3, active.Descriptor.BundleVersion);
    }

    [Fact]
    public async Task InitializeBuiltin_IsIdempotent_DoesNotResetAnUpdate_CleansStaging_AndRejectsCorruptState()
    {
        using var temp = new TempDirectory();
        var empty = new RuleSetBundleStore(temp.RootPath);
        Assert.Null(empty.State.Current);
        string orphan = Path.Combine(temp.RootPath, "staging", "orphan-before-restart");
        Directory.CreateDirectory(orphan);
        await File.WriteAllTextAsync(Path.Combine(orphan, "partial.srs"), "partial");

        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(temp.RootPath, "staging")));
        await CommitAsync(store, Fixture.SyntheticBundle(2), Fixture.Now.AddMinutes(1));
        Assert.Equal(2, store.State.Current!.BundleVersion);

        var source = new RuleSetBundleSource { ManifestJson = builtin.ManifestJson, Sets = builtin.Sets };
        RuleSetBundle namedBuiltin = await store.InitializeBuiltinAsync(source, CancellationToken.None);

        Assert.Equal(1, namedBuiltin.Descriptor.BundleVersion);
        Assert.Equal(2, store.State.Current!.BundleVersion);
        Assert.Equal(1, store.State.Builtin!.BundleVersion);
        Assert.Equal(1, store.State.Previous!.BundleVersion);
        Assert.Equal(2, (await store.LoadActiveAsync(CancellationToken.None)).Descriptor.BundleVersion);

        string statePath = Path.Combine(temp.RootPath, "state.json");
        await File.WriteAllTextAsync(statePath, "{ definitely not state json");
        string before = await File.ReadAllTextAsync(statePath);
        RuleSetBundleException error = Assert.Throws<RuleSetBundleException>(() => new RuleSetBundleStore(temp.RootPath));
        Assert.Equal(RuleSetUpdateReason.StateReadError, error.Reason);
        Assert.Equal(before, await File.ReadAllTextAsync(statePath));
    }
}
