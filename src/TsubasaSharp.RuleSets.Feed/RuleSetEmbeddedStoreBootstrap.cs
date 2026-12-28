using TsubasaSharp.RuleSets.Builtin;
using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.RuleSets.Feed;

/// <summary>The validated built-in bundle and the active bundle after an idempotent bootstrap.</summary>
public sealed record RuleSetEmbeddedBootstrapResult(
    RuleSetBundleDescriptor BuiltinBundle,
    RuleSetBundleDescriptor ActiveBundle,
    bool AlreadyInitialized);

/// <summary>
/// Explicit, offline store bootstrap from the single embedded v20261227 catalog. It generates an
/// app-owned update envelope with the existing Feed writer and hands it to the existing Update
/// validator/store. No upstream legacy .srs bytes, network, process, converter or CLI-supplied
/// source are involved. The store's existing state commit remains the atomic switch.
/// </summary>
public static class RuleSetEmbeddedStoreBootstrap
{
    /// <summary>
    /// Initializes a missing/empty directory, resumes a store-owned staging/bundle leftover, or
    /// idempotently revalidates an already initialized store. An existing accepted update or
    /// rollback marker is never reset. Unknown non-empty destinations are rejected untouched.
    /// </summary>
    public static async Task<RuleSetEmbeddedBootstrapResult> InitializeAsync(
        string storeDirectory,
        RuleSetFeedOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(storeDirectory);
        RuleSetFeedOptions effective = options ?? new RuleSetFeedOptions();
        effective.Validate();
        cancellationToken.ThrowIfCancellationRequested();

        string fullPath;
        try { fullPath = Path.GetFullPath(storeDirectory); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw InvalidDestination("The bootstrap store path is invalid.", ex);
        }

        RuleSetUpdateState before = InspectDestination(fullPath);
        BuiltinRuleSetCatalog embedded = BuiltinRuleSetCatalog.OpenDefault();
        if (!RuleSetFeedTag.TryParse(embedded.ReleaseId, out RuleSetFeedTag tag))
            throw new InvalidOperationException("The embedded release id is not a valid feed tag.");

        RuleSetBundleSource source = CreateSource(embedded, tag.BundleVersion, effective);
        var store = new RuleSetBundleStore(fullPath, effective.RuleSetLimits);
        _ = await store.InitializeBuiltinAsync(source, cancellationToken).ConfigureAwait(false);
        RuleSetUpdateState after = store.State;
        if (after.Builtin is null || after.Current is null)
            throw InvalidDestination("The bootstrap did not leave an initialized active bundle.");

        return new RuleSetEmbeddedBootstrapResult(after.Builtin, after.Current, before.Builtin is not null);
    }

    private static RuleSetBundleSource CreateSource(
        BuiltinRuleSetCatalog embedded,
        long bundleVersion,
        RuleSetFeedOptions options)
    {
        var ordered = new List<(string Id, byte[] Bytes, int Rules)>(RuleSetCatalog.ExpectedSetCount);
        var setDictionary = new Dictionary<string, byte[]>(RuleSetCatalog.ExpectedSetCount, StringComparer.Ordinal);
        long totalBytes = 0;
        long totalRules = 0;
        foreach (string id in RuleSetCatalog.SetIds)
        {
            BuiltinRuleSetInfo info = embedded.GetInfo(id);
            byte[] bytes = embedded.CopyVerifiedEncoding(id);
            if (bytes.LongLength != info.ByteCount || !string.Equals(FeedHex.Sha256(bytes), info.Sha256, StringComparison.Ordinal))
                throw new InvalidOperationException("The verified embedded encoding snapshot no longer matches its catalog info.");
            ordered.Add((id, bytes, info.RuleCount));
            setDictionary.Add(id, bytes);
            totalBytes = checked(totalBytes + bytes.LongLength);
            totalRules = checked(totalRules + info.RuleCount);
        }

        byte[] manifestJson = RuleSetFeedConverter.WriteUpdateManifest(
            options,
            bundleVersion,
            BuiltinRuleSets.ReleasePublishedAt,
            ordered,
            totalBytes,
            totalRules);
        return new RuleSetBundleSource { ManifestJson = manifestJson, Sets = setDictionary };
    }

    private static RuleSetUpdateState InspectDestination(string fullPath)
    {
        if (File.Exists(fullPath))
            throw InvalidDestination("The bootstrap destination is a file, not a directory.");

        RuleSetUpdateState state = RuleSetBundleStore.ReadStateReadOnly(fullPath);
        if (state.Builtin is not null)
        {
            if (state.Current is null)
                throw InvalidDestination("The existing store has a builtin bundle but no active current bundle.");
            return state;
        }
        if (state.Current is not null)
            throw InvalidDestination("The existing store has a current bundle but no builtin bundle.");
        if (!Directory.Exists(fullPath))
            return RuleSetUpdateState.Empty;

        foreach (string entry in Directory.EnumerateFileSystemEntries(fullPath))
        {
            string name = Path.GetFileName(entry);
            if (name is "bundles" or "staging" && Directory.Exists(entry))
                continue;
            throw InvalidDestination("The bootstrap destination is not an empty directory or a recognizable bootstrap-store leftover.");
        }
        return RuleSetUpdateState.Empty;
    }

    private static RuleSetBundleException InvalidDestination(string message, Exception? inner = null) =>
        new(RuleSetUpdateReason.BundleInvalid, message, inner);
}
