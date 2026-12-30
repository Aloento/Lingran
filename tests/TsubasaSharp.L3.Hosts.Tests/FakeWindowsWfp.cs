// privacy-scan: allow-file ip.cgnat reason="Synthetic Windows L3 tunnel test-fixture IP literals; not deployed hosts"
using System.Net;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.L3.Hosts.Tests;

internal sealed class FakeWindowsWfpState
{
    public Dictionary<Guid, string> Providers { get; } = new();
    public Dictionary<Guid, FakeWindowsWfpSublayer> Sublayers { get; } = new();
    public Dictionary<ulong, FakeWindowsWfpFilter> Filters { get; } = new();
    public ulong NextFilterId { get; set; } = 100;
    public Func<string, Exception?>? FailWhen { get; set; }

    public FakeWindowsWfpState Clone()
    {
        var copy = new FakeWindowsWfpState { NextFilterId = NextFilterId, FailWhen = FailWhen };
        foreach ((Guid key, string value) in Providers) copy.Providers[key] = value;
        foreach ((Guid key, FakeWindowsWfpSublayer value) in Sublayers) copy.Sublayers[key] = value;
        foreach ((ulong key, FakeWindowsWfpFilter value) in Filters) copy.Filters[key] = value;
        return copy;
    }
}

internal sealed record FakeWindowsWfpSublayer(Guid Key, Guid ProviderKey, string Name, ushort Weight);

internal sealed record FakeWindowsWfpFilter(L3WindowsWfpFilterInfo Info, L3WindowsWfpFilterSpec Spec);

internal sealed class FakeWindowsWfp : IL3WindowsWfp
{
    private readonly FakeWindowsWfpState _state;
    private Dictionary<Guid, string>? _providers;
    private Dictionary<Guid, FakeWindowsWfpSublayer>? _sublayers;
    private Dictionary<ulong, FakeWindowsWfpFilter>? _filters;
    private ulong _nextFilterId;
    private bool _inTransaction;

    public FakeWindowsWfp(FakeWindowsWfpState state) => _state = state;

    private void Check(string operation)
    {
        Exception? failure = _state.FailWhen?.Invoke(operation);
        if (failure is not null) throw failure;
    }

    public bool ProviderExists(Guid key)
    {
        Check("ProviderExists");
        return _state.Providers.ContainsKey(key);
    }

    public bool SublayerExists(Guid key)
    {
        Check("SublayerExists");
        return _state.Sublayers.ContainsKey(key);
    }

    public bool FilterExists(ulong filterId) => GetFilter(filterId) is not null;

    public L3WindowsWfpFilterInfo? GetFilter(ulong filterId)
    {
        Check("GetFilter");
        return _state.Filters.TryGetValue(filterId, out FakeWindowsWfpFilter? filter) ? filter.Info : null;
    }

    public void BeginTransaction()
    {
        Check("BeginTransaction");
        if (_inTransaction) throw new InvalidOperationException("transaction already active");
        _providers = new Dictionary<Guid, string>(_state.Providers);
        _sublayers = new Dictionary<Guid, FakeWindowsWfpSublayer>(_state.Sublayers);
        _filters = new Dictionary<ulong, FakeWindowsWfpFilter>(_state.Filters);
        _nextFilterId = _state.NextFilterId;
        _inTransaction = true;
    }

    public void CommitTransaction()
    {
        Check("CommitTransaction");
        if (!_inTransaction) throw new L3GatewayException("FwpmTransactionCommit0 failed: no transaction in progress");
        _state.NextFilterId = _nextFilterId;
        _inTransaction = false;
        _providers = null;
        _sublayers = null;
        _filters = null;
    }

    public void AbortTransaction()
    {
        Check("AbortTransaction");
        if (!_inTransaction) return;
        _state.Providers.Clear();
        foreach ((Guid key, string value) in _providers!) _state.Providers[key] = value;
        _state.Sublayers.Clear();
        foreach ((Guid key, FakeWindowsWfpSublayer value) in _sublayers!) _state.Sublayers[key] = value;
        _state.Filters.Clear();
        foreach ((ulong key, FakeWindowsWfpFilter value) in _filters!) _state.Filters[key] = value;
        _inTransaction = false;
        _providers = null;
        _sublayers = null;
        _filters = null;
    }

    public void AddProvider(Guid key, string name)
    {
        Check("AddProvider");
        if (_state.Providers.ContainsKey(key)) throw new L3GatewayException("FwpmProviderAdd0 failed: FWP_E_ALREADY_EXISTS");
        _state.Providers[key] = name;
    }

    public void AddSublayer(Guid key, Guid providerKey, string name, ushort weight)
    {
        Check("AddSublayer");
        if (_state.Sublayers.ContainsKey(key)) throw new L3GatewayException("FwpmSubLayerAdd0 failed: FWP_E_ALREADY_EXISTS");
        if (!_state.Providers.ContainsKey(providerKey)) throw new L3GatewayException("FwpmSubLayerAdd0 failed: FWP_E_PROVIDER_NOT_FOUND");
        _state.Sublayers[key] = new FakeWindowsWfpSublayer(key, providerKey, name, weight);
    }

    public ulong AddFilter(Guid providerKey, Guid sublayerKey, Guid filterKey, L3WindowsWfpFilterSpec spec)
    {
        Check("AddFilter:" + spec.Tag);
        if (_state.Filters.Values.Any(f => f.Info.FilterKey == filterKey)) throw new L3GatewayException("FwpmFilterAdd0 failed: FWP_E_ALREADY_EXISTS");
        if (!_state.Providers.ContainsKey(providerKey)) throw new L3GatewayException("FwpmFilterAdd0 failed: FWP_E_PROVIDER_NOT_FOUND");
        if (!_state.Sublayers.ContainsKey(sublayerKey)) throw new L3GatewayException("FwpmFilterAdd0 failed: FWP_E_SUBLAYER_NOT_FOUND");
        ulong id = _nextFilterId++;
        uint action = spec.Action == L3WindowsWfpFilterAction.Block ? L3WindowsWfpNative.ActionBlockValue : L3WindowsWfpNative.ActionPermitValue;
        var info = new L3WindowsWfpFilterInfo(id, filterKey, L3WindowsWfpFields.Layer(spec.Layer), sublayerKey, providerKey, action, spec.Conditions.Count, spec.Tag);
        _state.Filters[id] = new FakeWindowsWfpFilter(info, spec);
        return id;
    }

    public void DeleteFilter(ulong filterId)
    {
        Check("DeleteFilter:" + filterId);
        _state.Filters.Remove(filterId);
    }

    public void DeleteSublayer(Guid key)
    {
        Check("DeleteSublayer");
        if (_state.Filters.Values.Any(f => f.Info.SubLayerKey == key)) throw new L3GatewayException("FwpmSubLayerDeleteByKey0 failed: FWP_E_IN_USE");
        _state.Sublayers.Remove(key);
    }

    public void DeleteProvider(Guid key)
    {
        Check("DeleteProvider");
        if (_state.Sublayers.Values.Any(s => s.ProviderKey == key)) throw new L3GatewayException("FwpmProviderDeleteByKey0 failed: FWP_E_IN_USE");
        if (_state.Filters.Values.Any(f => f.Info.ProviderKey == key)) throw new L3GatewayException("FwpmProviderDeleteByKey0 failed: FWP_E_IN_USE");
        _state.Providers.Remove(key);
    }

    public void Dispose() { }
}

internal static class WindowsHostTestOptions
{
    public static L3WindowsGatewayOptions Create(
        string directory,
        byte families = L3AddressFamilies.IPv4,
        L3PolicyTable? policy = null,
        string? wintunDllPath = null,
        string egressInterface = "Ethernet",
        string? tunName = null)
    {
        return new L3WindowsGatewayOptions
        {
            StateDirectory = directory,
            EgressInterface = egressInterface,
            TunName = tunName ?? "tsl3s0",
            WintunDllPath = wintunDllPath,
            LeaseOptions = L3LeaseOptions.CreateDefault(families),
            Policy = policy ?? L3PolicyTable.Create([]),
        };
    }

    public static L3LeaseSnapshot Lease(
        IPAddress? v4 = null,
        IPAddress? v6 = null,
        byte families = L3AddressFamilies.IPv4,
        L3LeaseState state = L3LeaseState.Active) => new()
    {
        LeaseId = 1,
        State = state,
        FamilyMask = families,
        Mtu = 1500,
        TtlSeconds = 60,
        Ipv4Address = v4 ?? IPAddress.Parse("100.64.10.2"),
        Ipv6Address = v6 ?? IPAddress.Parse("fd00:10::2"),
        CreatedAt = TimeSpan.Zero,
        ExpiresAt = TimeSpan.FromSeconds(120),
    };
}
