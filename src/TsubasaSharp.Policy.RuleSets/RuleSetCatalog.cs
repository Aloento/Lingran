using System.Collections.Immutable;
using TsubasaSharp.RuleSets;

namespace TsubasaSharp.Policy.RuleSets;

/// <summary>
/// Immutable, eager-loading catalog of compiled SRS v5 rule sets. Assets are decoded exactly once at
/// construction with the caller-supplied limits (or <see cref="RuleSetLimits.Default"/> for the legacy
/// constructor); later resolution performs no I/O, parsing, or network access. A future built-in asset
/// loader plugs in by supplying <see cref="RuleSetAsset"/> values.
/// </summary>
public sealed class RuleSetCatalog : IRuleSetCatalog
{
    private sealed record LoadedEntry(CompiledRuleSetMatcher? Matcher, RuleSetCatalogEntry Snapshot);

    private readonly Dictionary<string, LoadedEntry> _byId;
    private readonly ImmutableArray<RuleSetCatalogEntry> _entries;

    /// <summary>A catalog with no assets; every lookup is NotFound.</summary>
    public static RuleSetCatalog Empty { get; } = new(Array.Empty<RuleSetAsset>());

    /// <summary>
    /// Loads every asset atomically. Asset ids are ordinal and must be unique; load failures are recorded
    /// instead of thrown. Only <see cref="RuleSetErrorCode.UnsupportedVersion"/>,
    /// <see cref="RuleSetErrorCode.UnsupportedFeature"/>, and <see cref="RuleSetErrorCode.UnsupportedRegex"/>
    /// are classified as Unsupported; every other decoding or unexpected failure is Unavailable.
    /// </summary>
    public RuleSetCatalog(IEnumerable<RuleSetAsset> assets) : this(assets, RuleSetLimits.Default)
    {
    }

    /// <summary>
    /// Loads every asset with the supplied resource limits. Use this overload when the caller's
    /// store was validated under non-default limits so activation uses the same decode contract.
    /// </summary>
    public RuleSetCatalog(IEnumerable<RuleSetAsset> assets, RuleSetLimits limits)
    {
        ArgumentNullException.ThrowIfNull(assets);
        ArgumentNullException.ThrowIfNull(limits);

        Dictionary<string, LoadedEntry> loaded = new(StringComparer.Ordinal);
        foreach (RuleSetAsset? asset in assets)
        {
            if (asset is null)
            {
                throw new ArgumentException("Catalog assets must not contain null entries.", nameof(assets));
            }

            if (loaded.ContainsKey(asset.Id))
            {
                throw new ArgumentException($"Rule set id '{asset.Id}' appears more than once in the catalog.", nameof(assets));
            }

            loaded.Add(asset.Id, Load(asset, limits));
        }

        _byId = loaded;
        _entries = [.. loaded.Values
            .Select(entry => entry.Snapshot)
            .OrderBy(entry => entry.Id, StringComparer.Ordinal)];
    }

    /// <summary>All loaded, unsupported, and unavailable entries sorted by ordinal id, with fixed diagnostics.</summary>
    public IReadOnlyList<RuleSetCatalogEntry> Entries => _entries;

    /// <summary>
    /// Resolves by ordinal id. Null or whitespace <paramref name="requiredVersion"/> means any version.
    /// Unknown ids are NotFound. A declared version that differs from a nonempty requirement is VersionMismatch,
    /// reporting that declared version even when its payload could not be loaded. Otherwise a successful load
    /// resolves, and an unsupported or unavailable load reports that state with its fixed diagnostic.
    /// </summary>
    public RuleSetResolution Resolve(string ruleSetId, string? requiredVersion)
    {
        ArgumentNullException.ThrowIfNull(ruleSetId);
        if (!_byId.TryGetValue(ruleSetId, out LoadedEntry? entry))
        {
            return RuleSetResolution.NotFound($"Rule set '{ruleSetId}' was not found in the catalog.");
        }

        string? requestedVersion = string.IsNullOrWhiteSpace(requiredVersion) ? null : requiredVersion;
        if (requestedVersion is not null && !string.Equals(requestedVersion, entry.Snapshot.Version, StringComparison.Ordinal))
        {
            return RuleSetResolution.VersionMismatch(
                entry.Snapshot.Version,
                $"Rule set '{ruleSetId}' has version '{entry.Snapshot.Version}', not required version '{requestedVersion}'.");
        }

        return entry.Snapshot.Status switch
        {
            RuleSetCatalogEntryStatus.Available when entry.Matcher is not null => RuleSetResolution.Resolved(entry.Matcher),
            RuleSetCatalogEntryStatus.Unsupported => RuleSetResolution.Unsupported(entry.Snapshot.Message),
            RuleSetCatalogEntryStatus.Unavailable => RuleSetResolution.Unavailable(entry.Snapshot.Message),
            _ => RuleSetResolution.Unavailable(entry.Snapshot.Message ?? $"Rule set '{ruleSetId}' version '{entry.Snapshot.Version}' is unavailable."),
        };
    }

    private static LoadedEntry Load(RuleSetAsset asset, RuleSetLimits limits)
    {
        try
        {
            CompiledRuleSet ruleSet = SrsV5.Load(asset.Encoded, limits);
            CompiledRuleSetMatcher matcher = new(asset.Id, asset.Version, ruleSet);
            return new LoadedEntry(
                matcher,
                new RuleSetCatalogEntry(asset.Id, asset.Version, RuleSetCatalogEntryStatus.Available));
        }
        catch (RuleSetFormatException ex) when (IsUnsupported(ex.Code))
        {
            string message = $"Rule set '{asset.Id}' version '{asset.Version}' is not supported: {ex.Message}";
            return new LoadedEntry(
                null,
                new RuleSetCatalogEntry(asset.Id, asset.Version, RuleSetCatalogEntryStatus.Unsupported, message));
        }
        catch (Exception ex)
        {
            string message = $"Rule set '{asset.Id}' version '{asset.Version}' could not be loaded: {ex.Message}";
            return new LoadedEntry(
                null,
                new RuleSetCatalogEntry(asset.Id, asset.Version, RuleSetCatalogEntryStatus.Unavailable, message));
        }
    }

    private static bool IsUnsupported(RuleSetErrorCode code) => code is
        RuleSetErrorCode.UnsupportedVersion or
        RuleSetErrorCode.UnsupportedFeature or
        RuleSetErrorCode.UnsupportedRegex;
}
