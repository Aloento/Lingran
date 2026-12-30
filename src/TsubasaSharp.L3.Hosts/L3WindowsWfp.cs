namespace TsubasaSharp.L3.Hosts;

/// <summary>Read-back projection of a WFP filter (subset of FWPM_FILTER0) used to verify owned objects.</summary>
internal sealed record L3WindowsWfpFilterInfo(
    ulong FilterId,
    Guid FilterKey,
    Guid LayerKey,
    Guid SubLayerKey,
    Guid ProviderKey,
    uint ActionType,
    int ConditionCount,
    string? DisplayName);

/// <summary>
/// Narrow abstraction over the Windows Filtering Platform management API (fwpuclnt.dll). The native engine adds
/// provider/sublayer/filters inside an explicit transaction; tests inject a fake with identical semantics.
/// </summary>
internal interface IL3WindowsWfp : IDisposable
{
    bool ProviderExists(Guid key);
    bool SublayerExists(Guid key);
    bool FilterExists(ulong filterId);
    L3WindowsWfpFilterInfo? GetFilter(ulong filterId);
    void BeginTransaction();
    void CommitTransaction();
    void AbortTransaction();
    void AddProvider(Guid key, string name);
    void AddSublayer(Guid key, Guid providerKey, string name, ushort weight);
    ulong AddFilter(Guid providerKey, Guid sublayerKey, Guid filterKey, L3WindowsWfpFilterSpec spec);
    void DeleteFilter(ulong filterId);
    void DeleteSublayer(Guid key);
    void DeleteProvider(Guid key);
}
