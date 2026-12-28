using System.Globalization;
using System.Security.Cryptography;
using TsubasaSharp.RuleSets;
using TsubasaSharp.RuleSets.Update;
using UpdateRuleSetCatalog = TsubasaSharp.RuleSets.Update.RuleSetCatalog;

namespace TsubasaSharp.Policy.RuleSets;

/// <summary>
/// Immutable compiled view of exactly the update store's persisted <c>Current</c> bundle. Unlike
/// <see cref="RuleSetBundleStore.LoadActiveAsync"/>, loading never falls back to previous/builtin
/// and never mutates store state. Every manifest field, size, SHA-256, v5 encoding, rule count and
/// fixed catalog id is revalidated from the files under the descriptor's bundle id; any mismatch
/// throws <see cref="RuleSetBundleException"/> with <see cref="RuleSetUpdateReason.BundleInvalid"/>.
/// </summary>
public sealed class ActiveBundlePolicyRuleSetCatalog : IRuleSetCatalog
{
    /// <summary>Manifest read limit used by the legacy overload; matches the shipped feed default upper bound.</summary>
    public const long DefaultMaxManifestBytes = 1024 * 1024;
    /// <summary>Largest manifest read limit accepted by FeedOptions/UpdateOptions (16 MiB).</summary>
    public const long MaximumManifestBytes = 16 * 1024 * 1024;
    private readonly RuleSetCatalog _catalog;

    private ActiveBundlePolicyRuleSetCatalog(
        RuleSetBundleDescriptor descriptor,
        string version,
        RuleSetCatalog catalog)
    {
        Descriptor = descriptor;
        Version = version;
        _catalog = catalog;
    }

    /// <summary>The verified descriptor taken from <see cref="RuleSetBundleStore.State"/> when loaded.</summary>
    public RuleSetBundleDescriptor Descriptor { get; }
    /// <summary>The matcher version used by this catalog, for example <c>v20261228</c>.</summary>
    public string Version { get; }
    /// <summary>All 16 loaded sets as available entries, sorted ordinal by id.</summary>
    public IReadOnlyList<RuleSetCatalogEntry> Entries => _catalog.Entries;

    /// <summary>Resolves only against the validated active bundle captured at load time.</summary>
    public RuleSetResolution Resolve(string ruleSetId, string? requiredVersion) =>
        _catalog.Resolve(ruleSetId, requiredVersion);

    /// <summary>
    /// Loads and compiles the store's current bundle. A missing current bundle, invalid state or
    /// invalid/unsupported set fails closed; there is no builtin or previous-bundle fallback.
    /// The returned catalog is a fixed snapshot and is not changed by later store updates.
    /// </summary>
    public static async Task<ActiveBundlePolicyRuleSetCatalog> LoadAsync(
        RuleSetBundleStore store,
        CancellationToken cancellationToken = default)
        => await LoadAsync(store, DefaultMaxManifestBytes, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Loads the active bundle with an explicit manifest cap. Callers that configured a
    /// non-default feed manifest limit must pass the same value; otherwise use the overload
    /// with the default. The decoding limits always come from <see cref="RuleSetBundleStore.Limits"/>.
    /// </summary>
    public static Task<ActiveBundlePolicyRuleSetCatalog> LoadAsync(
        RuleSetBundleStore store,
        long maxManifestBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        ValidateManifestLimit(maxManifestBytes);
        return LoadCoreAsync(store.RootPath, store.State.Current, store.Limits, maxManifestBytes, cancellationToken);
    }

    /// <summary>
    /// Read-only CLI inspection path: reads state.json and the active bundle without constructing
    /// a writer, creating the store layout or cleaning staging. There is no builtin/previous fallback.
    /// </summary>
    public static Task<ActiveBundlePolicyRuleSetCatalog> LoadReadOnlyAsync(
        string rootPath,
        RuleSetLimits limits,
        long maxManifestBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootPath);
        ArgumentNullException.ThrowIfNull(limits);
        ValidateManifestLimit(maxManifestBytes);
        string fullPath = Path.GetFullPath(rootPath);
        RuleSetUpdateState state = RuleSetBundleStore.ReadStateReadOnly(fullPath);
        return LoadCoreAsync(fullPath, state.Current, limits, maxManifestBytes, cancellationToken);
    }

    private static async Task<ActiveBundlePolicyRuleSetCatalog> LoadCoreAsync(
        string rootPath,
        RuleSetBundleDescriptor? current,
        RuleSetLimits limits,
        long maxManifestBytes,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        RuleSetBundleDescriptor descriptor = current
            ?? throw Invalid("The update store has no current bundle.");
        ValidateDescriptor(descriptor);

        string version = "v" + descriptor.BundleVersion.ToString(CultureInfo.InvariantCulture);
        string bundleDirectory = Path.Combine(rootPath, "bundles", descriptor.BundleId);
        byte[] manifestBytes = await ReadBoundedAsync(
            Path.Combine(bundleDirectory, "manifest.json"),
            maxManifestBytes,
            "The active bundle manifest",
            cancellationToken).ConfigureAwait(false);

        if (!string.Equals(Sha256Hex(manifestBytes), descriptor.ManifestSha256, StringComparison.Ordinal))
            throw Invalid("The active bundle manifest sha256 does not match the update state.");

        RuleSetUpdateManifest manifest;
        try { manifest = RuleSetUpdateManifestParser.Parse(manifestBytes); }
        catch (RuleSetUpdateFormatException ex)
        {
            throw Invalid("The active bundle manifest is invalid (" + ex.Reason.ToString() + ").", ex);
        }

        ValidateManifestMatchesDescriptor(descriptor, manifest);

        var assets = new List<RuleSetAsset>(UpdateRuleSetCatalog.ExpectedSetCount);
        long checkedBytes = 0;
        long checkedRules = 0;
        foreach (RuleSetUpdateSet set in manifest.Sets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!string.Equals(set.FileName, UpdateRuleSetCatalog.FileNameFor(set.Id), StringComparison.Ordinal))
                throw Invalid("The active bundle set file name does not match its catalog id.");
            if (set.Bytes > limits.MaxCompressedBytes)
                throw Invalid("The active bundle set '" + set.Id + "' exceeds the store's compressed-size limit.");

            byte[] bytes = await ReadBoundedAsync(
                Path.Combine(bundleDirectory, set.FileName),
                set.Bytes,
                "The active rule set '" + set.Id + "'",
                cancellationToken).ConfigureAwait(false);
            if (bytes.LongLength != set.Bytes)
                throw Invalid("The active rule set '" + set.Id + "' size does not match the manifest.");
            if (!string.Equals(Sha256Hex(bytes), set.Sha256, StringComparison.Ordinal))
                throw Invalid("The active rule set '" + set.Id + "' sha256 does not match the manifest.");

            CompiledRuleSet compiled;
            try { compiled = SrsV5.Load(bytes, limits); }
            catch (RuleSetFormatException ex)
            {
                bool unsupported = ex.Code is RuleSetErrorCode.UnsupportedVersion or RuleSetErrorCode.UnsupportedFeature or RuleSetErrorCode.UnsupportedRegex;
                throw Invalid("The active rule set '" + set.Id + (unsupported ? "' is not supported (" : "' is invalid (") + ex.Code.ToString() + ").", ex);
            }

            if (compiled.Rules.Count <= 0 || compiled.Rules.Count != set.Rules || compiled.Statistics.RuleCount != set.Rules)
                throw Invalid("The active rule set '" + set.Id + "' rule count does not match the manifest.");

            checkedBytes = checked(checkedBytes + bytes.LongLength);
            checkedRules = checked(checkedRules + set.Rules);
            assets.Add(new RuleSetAsset(set.Id, version, bytes));
        }

        if (checkedBytes != manifest.TotalBytes || checkedRules != manifest.TotalRules)
            throw Invalid("The active bundle totals do not match its manifest entries.");
        if (assets.Count != UpdateRuleSetCatalog.ExpectedSetCount)
            throw Invalid("The active bundle does not contain exactly the fixed 16 rule sets.");

        RuleSetCatalog catalog;
        try { catalog = new RuleSetCatalog(assets, limits); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw Invalid("The active bundle could not be compiled into a policy catalog.", ex);
        }
        if (catalog.Entries.Count != UpdateRuleSetCatalog.ExpectedSetCount ||
            catalog.Entries.Any(static entry => entry.Status != RuleSetCatalogEntryStatus.Available))
            throw Invalid("The active bundle contains a rule set that is not available.");

        return new ActiveBundlePolicyRuleSetCatalog(descriptor, version, catalog);
    }

    private static void ValidateManifestLimit(long maxManifestBytes)
    {
        if (maxManifestBytes < 1 || maxManifestBytes > MaximumManifestBytes)
            throw new ArgumentOutOfRangeException(nameof(maxManifestBytes));
    }

    private static void ValidateDescriptor(RuleSetBundleDescriptor descriptor)
    {
        if (descriptor.BundleVersion < 1 ||
            !IsLowerHex(descriptor.ManifestSha256, 64) ||
            !string.Equals(descriptor.BundleId, RuleSetBundleDescriptor.ComputeId(descriptor.BundleVersion, descriptor.ManifestSha256), StringComparison.Ordinal))
            throw Invalid("The update state's current bundle identity is invalid.");
        if (descriptor.SetCount != UpdateRuleSetCatalog.ExpectedSetCount ||
            descriptor.Sets is null || descriptor.Sets.Count != UpdateRuleSetCatalog.ExpectedSetCount)
            throw Invalid("The update state's current bundle does not contain the fixed 16-set catalog.");
        if (descriptor.TotalBytes <= 0 || descriptor.TotalRules <= 0)
            throw Invalid("The update state's current bundle totals are invalid.");

        var ids = new HashSet<string>(StringComparer.Ordinal);
        long totalBytes = 0;
        long totalRules = 0;
        foreach (RuleSetBundleSetSummary set in descriptor.Sets)
        {
            if (!UpdateRuleSetCatalog.IsExpected(set.Id) || !ids.Add(set.Id))
                throw Invalid("The update state's current bundle set ids are not the fixed catalog.");
            if (set.Bytes <= 0 || set.Rules <= 0 || !IsLowerHex(set.Sha256, 64))
                throw Invalid("The update state's current bundle contains an invalid set summary.");
            totalBytes = checked(totalBytes + set.Bytes);
            totalRules = checked(totalRules + set.Rules);
        }
        if (ids.Count != UpdateRuleSetCatalog.ExpectedSetCount ||
            totalBytes != descriptor.TotalBytes || totalRules != descriptor.TotalRules)
            throw Invalid("The update state's current bundle summaries do not equal its totals.");
    }

    private static void ValidateManifestMatchesDescriptor(RuleSetBundleDescriptor descriptor, RuleSetUpdateManifest manifest)
    {
        if (descriptor.BundleVersion != manifest.BundleVersion ||
            descriptor.PublishedAt != manifest.PublishedAt ||
            descriptor.TotalBytes != manifest.TotalBytes ||
            descriptor.TotalRules != manifest.TotalRules ||
            descriptor.SetCount != manifest.Sets.Count ||
            !string.Equals(descriptor.Source, manifest.Source, StringComparison.Ordinal) ||
            !string.Equals(descriptor.Channel, manifest.Channel, StringComparison.Ordinal))
            throw Invalid("The update state's current bundle does not match its manifest.");

        var summaries = new Dictionary<string, RuleSetBundleSetSummary>(StringComparer.Ordinal);
        foreach (RuleSetBundleSetSummary summary in descriptor.Sets) summaries.Add(summary.Id, summary);
        foreach (RuleSetUpdateSet set in manifest.Sets)
        {
            if (!summaries.Remove(set.Id, out RuleSetBundleSetSummary? summary) ||
                summary.Bytes != set.Bytes ||
                summary.Rules != set.Rules ||
                !string.Equals(summary.Sha256, set.Sha256, StringComparison.Ordinal))
                throw Invalid("The update state's current bundle set summaries do not match its manifest.");
        }
        if (summaries.Count != 0) throw Invalid("The update state's current bundle sets do not match its manifest.");
    }

    private static async Task<byte[]> ReadBoundedAsync(
        string path,
        long maximumBytes,
        string description,
        CancellationToken cancellationToken)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) throw Invalid(description + " is missing from the active bundle.");
            if (info.Length > maximumBytes) throw Invalid(description + " exceeds its size limit or manifest size.");
            byte[] bytes = await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
            if (bytes.LongLength > maximumBytes) throw Invalid(description + " exceeds its size limit or manifest size.");
            return bytes;
        }
        catch (OperationCanceledException) { throw; }
        catch (IOException ex) { throw Invalid(description + " could not be read.", ex); }
        catch (UnauthorizedAccessException ex) { throw Invalid(description + " could not be read.", ex); }
    }

    private static string Sha256Hex(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    private static bool IsLowerHex(string? value, int length)
    {
        if (value is null || value.Length != length) return false;
        foreach (char c in value)
            if (!(c is >= '0' and <= '9' or >= 'a' and <= 'f')) return false;
        return true;
    }

    private static RuleSetBundleException Invalid(string message, Exception? inner = null) =>
        new(RuleSetUpdateReason.BundleInvalid, message, inner);
}
