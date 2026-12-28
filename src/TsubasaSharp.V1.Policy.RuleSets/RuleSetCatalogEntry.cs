namespace TsubasaSharp.V1.Policy.RuleSets;

/// <summary>The load result of one catalog asset, fixed when the catalog is constructed.</summary>
public enum RuleSetCatalogEntryStatus
{
    Available = 1,
    Unsupported = 2,
    Unavailable = 3,
}

/// <summary>
/// Immutable public description of one asset load attempt. <see cref="Message"/> is null for available
/// entries and a diagnostic for entries that could not be loaded.
/// </summary>
public sealed record RuleSetCatalogEntry(
    string Id,
    string Version,
    RuleSetCatalogEntryStatus Status,
    string? Message = null);
