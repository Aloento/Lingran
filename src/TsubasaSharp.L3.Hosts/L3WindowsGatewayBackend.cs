using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Tun.Primitives;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Windows kernel gateway backend for QUIC-L3/1. Owns one Wintun adapter, the IPv4/IPv6 forwarding switches it
/// changes on the TUN and egress interfaces, owned pool routes pointing at the TUN, an owned WFP provider/sublayer
/// with fail-closed block filters, WinNAT instances for the enabled families, and the gateway address on the TUN.
/// Every owned change is journaled before/after it is applied; rollback and crash recovery touch only objects this
/// deployment owns, verify each removal by readback, and keep the journal on failure (fault closed).
/// <para>
/// Hard limits that are enforced by failing closed rather than weakened: static WFP filters at the IPFORWARD layer
/// cannot match L4 protocol/ports or connection state, so any non-empty allowlist is rejected at preflight; and
/// WinNAT has no per-session delete API, so lease cleanup reports false (quarantine) while any NAT session for the
/// lease addresses exists. NAT66 is attempted with New-NetNat and verified by readback; a host that rejects IPv6
/// NAT fails startup and is rolled back.
/// </para>
/// </summary>
public class L3WindowsGatewayBackend : IL3GatewayBackend
{
    private const int TunAdapterWaitAttempts = 50;
    private const int AdapterAbsenceWaitAttempts = 30;
    private static readonly TimeSpan AdapterPollDelay = TimeSpan.FromMilliseconds(100);

    private readonly L3WindowsGatewayOptions _options;
    private readonly IL3WindowsHostSystem _host;
    private readonly Func<IL3WindowsWfp> _openWfp;
    private readonly Func<L3WindowsGatewayOptions, ITunDevice> _openTun;
    private readonly bool _enforceHost;
    private readonly bool _useWinDivert;
    private readonly object _stateGate = new();
    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private string? _engineFault;
    private FileStream? _lockStream;
    private ITunDevice? _ownedTun;
    private L3PlatformTunDevice? _serverTun;
    private L3WindowsGatewayJournal? _journal;
    private L3GatewayBackendState _state = L3GatewayBackendState.Stopped;
    private string? _lastError;
    private bool _disposed;
    private int _egressMtu;
    private IPAddress? _winDivertExternalV4;
    private IPAddress? _winDivertExternalV6;
    private IReadOnlyList<IPAddress> _winDivertDenyDestinations = [];
    private L3WindowsWinDivertEngine? _engine;

    public L3WindowsGatewayBackend(L3WindowsGatewayOptions options)
        : this(options, CreateDefaultHost(options), openWfp: null, openTun: null, enforceHost: true) { }

    protected L3WindowsGatewayBackend(L3WindowsGatewayOptions options, bool useWinDivert)
        : this(options, CreateDefaultHost(options), openWfp: null, openTun: null, enforceHost: true, useWinDivert) { }

    private static IL3WindowsHostSystem CreateDefaultHost(L3WindowsGatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new L3WindowsPowerShellSystem(options.PowerShellPath);
    }

    internal L3WindowsGatewayBackend(
        L3WindowsGatewayOptions options,
        IL3WindowsHostSystem host,
        Func<IL3WindowsWfp>? openWfp,
        Func<L3WindowsGatewayOptions, ITunDevice>? openTun,
        bool enforceHost,
        bool useWinDivert = false)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(host);
        if (enforceHost)
        {
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("L3WindowsGatewayBackend requires Windows.");
            if (!Environment.IsPrivilegedProcess)
                throw new L3GatewayException("The Windows L3 gateway requires an elevated account (Administrator or LocalSystem) to configure Wintun, WFP, WinNAT and forwarding.");
        }
        _options = options;
        _host = host;
        _openWfp = openWfp ?? L3WindowsWfpNative.Open;
        _openTun = openTun ?? CreateWintunDevice;
        _enforceHost = enforceHost;
        _useWinDivert = useWinDivert;
    }

    public event Action<string>? Faulted;

    public L3WindowsGatewayOptions Options => _options;
    public L3GatewayBackendState State { get { lock (_stateGate) return _state; } }
    public string? LastError { get { lock (_stateGate) return _lastError; } }

    /// <summary>Non-owning TUN adapter to hand to L3QuicServer; the backend closes the OS device after platform rollback.</summary>
    public IL3TunDevice TunDevice
    {
        get
        {
            lock (_stateGate) return _serverTun ?? throw new InvalidOperationException("The gateway has not been started.");
        }
    }

    public IL3LeaseCleaner LeaseCleaner => this;
    public L3LeaseOptions LeaseOptions => _options.LeaseOptions;
    public L3PolicyTable Policy => _options.Policy;

    internal L3WindowsWinDivertEngine? EngineForTest => Volatile.Read(ref _engine);

    private static ITunDevice CreateWintunDevice(L3WindowsGatewayOptions options)
    {
        return TunDeviceFactory.Create(new TunDeviceOptions
        {
            InterfaceName = options.TunName,
            WintunMode = WintunAdapterMode.Create,
            WintunTunnelType = options.TunTunnelType,
            WintunDllPath = options.WintunDllPath,
        });
    }

    public async ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try { await StartCoreAsync(cancellationToken).ConfigureAwait(false); }
        finally { _lifecycleGate.Release(); }
    }

    private async ValueTask StartCoreAsync(CancellationToken cancellationToken)
    {
        lock (_stateGate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_state is not (L3GatewayBackendState.Stopped or L3GatewayBackendState.RolledBack)) throw new InvalidOperationException($"The gateway backend is {_state}.");
            _engineFault = null;
        }
        _options.Validate();
        if (_options.WintunDllPath is not null && !File.Exists(_options.WintunDllPath))
            throw new L3GatewayException($"wintun.dll was not found at '{_options.WintunDllPath}'.");
        if (_useWinDivert)
        {
            if (string.IsNullOrWhiteSpace(_options.WinDivertDllDirectory))
                throw new L3GatewayException("WinDivertDllDirectory is required for the WinDivert gateway backend.");
            await L3WinDivertSupply.ValidateAsync(_options.WinDivertDllDirectory, cancellationToken).ConfigureAwait(false);
        }
        if (_enforceHost && _options.PowerShellPath.IndexOfAny(['\\', '/']) >= 0 && !File.Exists(_options.PowerShellPath))
            throw new L3GatewayException($"PowerShell executable was not found at '{_options.PowerShellPath}'.");
        Directory.CreateDirectory(_options.StateDirectory);
        AcquireLock();
        try
        {
            await RecoverIfNeededAsync(cancellationToken).ConfigureAwait(false);
            await PreflightAsync(cancellationToken).ConfigureAwait(false);
            await ApplyAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // If cancellation arrived during ApplyAsync, ApplyAsync already rolled back before rethrowing.
            ReleaseLockIfIdle();
            throw;
        }
        catch (Exception ex) when (ex is not L3GatewayException)
        {
            SetFault(ex);
            ReleaseLockIfIdle();
            throw new L3GatewayException("Gateway startup failed: " + ex.Message, ex);
        }
        catch
        {
            ReleaseLockIfIdle();
            throw;
        }
    }

    private void ReleaseLockIfIdle()
    {
        lock (_stateGate)
        {
            if (_state is L3GatewayBackendState.Stopped or L3GatewayBackendState.RolledBack && _journal is null && _ownedTun is null && _serverTun is null)
            {
                _lockStream?.Dispose();
                _lockStream = null;
            }
        }
    }

    private void AcquireLock()
    {
        if (_lockStream is not null) return;
        string lockPath = Path.Combine(_options.StateDirectory, _options.LockFileName);
        try
        {
            var streamOptions = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None };
            _lockStream = new FileStream(lockPath, streamOptions);
        }
        catch (IOException ex)
        {
            throw new L3GatewayException("Another gateway instance holds the state lock or the lock file is inaccessible: " + ex.Message, ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new L3GatewayException("The state lock file is inaccessible: " + ex.Message, ex);
        }
    }

    private string JournalPath => Path.Combine(_options.StateDirectory, _options.JournalFileName);

    private async Task RecoverIfNeededAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(JournalPath)) return;
        string json = await File.ReadAllTextAsync(JournalPath, cancellationToken).ConfigureAwait(false);
        L3WindowsGatewayJournal journal = L3WindowsGatewayJournal.Deserialize(json);
        if (!journal.Matches(_options))
            throw new L3GatewayException("An existing Windows gateway journal belongs to different gateway options; restore the original configuration to recover it before changing settings.");
        if (journal.WinDivert != _useWinDivert)
            throw new L3GatewayException("An existing Windows gateway journal belongs to the other Windows gateway mode (WinNAT vs WinDivert); restore the original configuration to recover it before changing modes.");
        _journal = journal;
        await RollbackOwnedAsync(journal, cancellationToken).ConfigureAwait(false);
        DeleteJournal();
        _journal = null;
        lock (_stateGate) { _state = L3GatewayBackendState.Stopped; _lastError = null; }
    }

    private async Task PreflightAsync(CancellationToken cancellationToken)
    {
        // Policy enforceability is checked before any OS mutation or mutation-capable command.
        if (!_useWinDivert) L3WindowsPolicyGate.EnsureEnforceable(_options.Policy);

        // --- Adapters: egress present/up, TUN name absent (exclusive adapter naming). ---
        IReadOnlyList<L3WindowsAdapterInfo> adapters = await _host.GetAdaptersAsync(cancellationToken).ConfigureAwait(false);
        L3WindowsAdapterInfo? egress = adapters.FirstOrDefault(a => string.Equals(a.Name, _options.EgressInterface, StringComparison.OrdinalIgnoreCase));
        if (egress is null) throw new L3GatewayException($"Egress adapter '{_options.EgressInterface}' was not found.");
        if (egress.InterfaceIndex == 0) throw new L3GatewayException("Egress adapter reports interface index 0.");
        if (!egress.IsUp) throw new L3GatewayException($"Egress adapter '{_options.EgressInterface}' is not Up (status '{egress.Status}').");
        L3WindowsAdapterInfo? conflict = adapters.FirstOrDefault(a => string.Equals(a.Name, _options.TunName, StringComparison.OrdinalIgnoreCase));
        if (conflict is not null)
            throw new L3GatewayException($"Adapter '{_options.TunName}' already exists (description '{conflict.InterfaceDescription}'); refusing to take over a foreign adapter.");

        // --- Interface rows: egress must have a connected entry per enabled family and a usable MTU. ---
        IReadOnlyList<L3WindowsIpInterfaceInfo> interfaces = await _host.GetIpInterfacesAsync(cancellationToken).ConfigureAwait(false);
        int egressMtu = int.MaxValue;
        foreach ((bool enabled, bool ipv6) in EnabledFamilies())
        {
            if (!enabled) continue;
            string family = ipv6 ? "IPv6" : "IPv4";
            L3WindowsIpInterfaceInfo? row = interfaces.FirstOrDefault(i => i.InterfaceIndex == egress.InterfaceIndex && i.Ipv6 == ipv6);
            if (row is null) throw new L3GatewayException($"Egress adapter '{_options.EgressInterface}' has no {family} interface entry.");
            if (!string.Equals(row.ConnectionState, "Connected", StringComparison.OrdinalIgnoreCase))
                throw new L3GatewayException($"Egress {family} interface is not Connected (state '{row.ConnectionState}').");
            if (!ipv6 && row.NlMtu < 576) throw new L3GatewayException($"Egress MTU {row.NlMtu} is below the IPv4 minimum 576.");
            if (ipv6 && row.NlMtu < 1280) throw new L3GatewayException($"Egress MTU {row.NlMtu} is below the IPv6 minimum 1280.");
            egressMtu = Math.Min(egressMtu, checked((int)row.NlMtu));
        }
        if (egressMtu == int.MaxValue || egressMtu <= 0) throw new L3GatewayException("No egress MTU could be determined for the enabled address families.");
        _egressMtu = egressMtu;

        // --- Addresses: usable egress address per family; pool must not contain egress addresses or overlap egress subnets. ---
        IReadOnlyList<L3WindowsAddressInfo> addresses = await _host.GetAddressesAsync(cancellationToken).ConfigureAwait(false);
        foreach ((bool enabled, bool ipv6) in EnabledFamilies())
        {
            if (!enabled) continue;
            string family = ipv6 ? "IPv6" : "IPv4";
            AddressFamily addressFamily = ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
            List<L3WindowsAddressInfo> onEgress = addresses.Where(a => a.InterfaceIndex == egress.InterfaceIndex && a.Address.AddressFamily == addressFamily).ToList();
            if (!onEgress.Any(a => IsUsableEgressAddress(a.Address)))
                throw new L3GatewayException($"Egress adapter '{_options.EgressInterface}' has no usable {family} unicast address.");
            L3IpPrefix pool = ipv6 ? _options.LeaseOptions.Ipv6Pool! : _options.LeaseOptions.Ipv4Pool!;
            if (onEgress.Any(a => pool.Contains(a.Address)))
                throw new L3GatewayException($"Lease pool {pool} contains a local address of the egress adapter; routing/NAT would be ambiguous.");
            int maxPrefix = ipv6 ? 128 : 32;
            foreach (L3WindowsAddressInfo egressAddress in onEgress)
            {
                if (egressAddress.PrefixLength < 0 || egressAddress.PrefixLength > maxPrefix) continue;
                L3IpPrefix subnet = PrefixOf(egressAddress.Address, egressAddress.PrefixLength);
                if (subnet.PrefixLength > 0 && PrefixesOverlap(pool, subnet))
                    throw new L3GatewayException($"Lease pool {pool} overlaps the egress subnet {subnet}; routing/NAT would be ambiguous.");
            }
        }
        if (_useWinDivert) PreflightWinDivert(egress, addresses);

        // --- Routes: default route via egress per enabled family; no foreign route overlaps the pool. ---
        foreach ((bool enabled, bool ipv6) in EnabledFamilies())
        {
            if (!enabled) continue;
            string family = ipv6 ? "IPv6" : "IPv4";
            L3IpPrefix pool = ipv6 ? _options.LeaseOptions.Ipv6Pool! : _options.LeaseOptions.Ipv4Pool!;
            IReadOnlyList<L3WindowsRouteInfo> routes = await _host.GetRoutesAsync(ipv6, cancellationToken).ConfigureAwait(false);
            bool defaultViaEgress = false;
            foreach (L3WindowsRouteInfo route in routes)
            {
                if (route.Ipv6 != ipv6) throw new L3GatewayException($"Route inventory for {family} contains a row of the other address family.");
                if (!TryParseAnyPrefix(route.DestinationPrefix, out IPAddress? network, out int length))
                    throw new L3GatewayException($"Route inventory contains an unparseable {family} destination prefix '{route.DestinationPrefix}'.");
                if (length == 0)
                {
                    if (route.InterfaceIndex == egress.InterfaceIndex) defaultViaEgress = true;
                    continue; // default routes never conflict with our more specific pool route
                }
                var destination = new L3IpPrefix(network!, length);
                if (PrefixesOverlap(pool, destination))
                    throw new L3GatewayException($"An existing {family} route {destination} (interface {route.InterfaceIndex}) overlaps the lease pool {pool}; refusing to override a foreign route.");
            }
            if (!defaultViaEgress) throw new L3GatewayException($"Egress adapter '{_options.EgressInterface}' has no {family} default route.");
        }

        // --- WinNAT: own names must be absent; no pre-existing NAT session may reference any pool address. ---
        if (!_useWinDivert)
        {
            IReadOnlyList<L3WindowsNatInfo> nats = await _host.GetNatsAsync(cancellationToken).ConfigureAwait(false);
            foreach (L3WindowsJournalNatEntry planned in PlannedNats())
            {
                L3WindowsNatInfo? existing = nats.FirstOrDefault(n => string.Equals(n.Name, planned.Name, StringComparison.OrdinalIgnoreCase));
                if (existing is not null)
                    throw new L3GatewayException($"A WinNAT instance named '{existing.Name}' already exists; refusing to modify or delete a NAT instance this deployment did not journal.");
            }
            await VerifyNoPoolNatSessionsAsync(cancellationToken).ConfigureAwait(false);
        }

        // --- WFP: own provider/sublayer keys must be free; opening the engine also proves BFE access. ---
        using (IL3WindowsWfp wfp = _openWfp())
        {
            if (wfp.ProviderExists(_options.WfpProviderKey))
                throw new L3GatewayException($"WFP provider {_options.WfpProviderKey} already exists; refusing to modify a foreign provider.");
            if (wfp.SublayerExists(_options.WfpSublayerKey))
                throw new L3GatewayException($"WFP sublayer {_options.WfpSublayerKey} already exists; refusing to modify a foreign sublayer.");
        }
        lock (_stateGate) { _state = L3GatewayBackendState.Stopped; }
    }

    private IEnumerable<L3WindowsJournalNatEntry> PlannedNats()
    {
        if (_options.HasIpv4) yield return new L3WindowsJournalNatEntry { Name = _options.NatNameFor(false), InternalPrefix = _options.LeaseOptions.Ipv4Pool!.ToString(), AddressFamily = "IPv4" };
        if (_options.HasIpv6) yield return new L3WindowsJournalNatEntry { Name = _options.NatNameFor(true), InternalPrefix = _options.LeaseOptions.Ipv6Pool!.ToString(), AddressFamily = "IPv6" };
    }

    private IEnumerable<(bool Enabled, bool Ipv6)> EnabledFamilies()
    {
        yield return (_options.HasIpv4, false);
        yield return (_options.HasIpv6, true);
    }

    private async Task VerifyNoPoolNatSessionsAsync(CancellationToken cancellationToken)
    {
        IReadOnlyList<L3WindowsNatSessionInfo> sessions = await _host.GetNatSessionsAsync(cancellationToken).ConfigureAwait(false);
        foreach (L3WindowsNatSessionInfo session in sessions)
        {
            if (session.InternalSourceIPAddress is null)
                throw new L3GatewayException("WinNAT returned a session without an internal source address; cannot prove the lease pool has no stale NAT sessions.");
            if (IsInEnabledPool(session.InternalSourceIPAddress))
                throw new L3GatewayException($"WinNAT already has a session for pool address {session.InternalSourceIPAddress}; per-session deletion is not supported, so stale state cannot be cleaned before startup.");
        }
    }

    private bool IsInEnabledPool(IPAddress address)
    {
        if (_options.HasIpv4 && address.AddressFamily == AddressFamily.InterNetwork && _options.LeaseOptions.Ipv4Pool!.Contains(address)) return true;
        if (_options.HasIpv6 && address.AddressFamily == AddressFamily.InterNetworkV6 && _options.LeaseOptions.Ipv6Pool!.Contains(address)) return true;
        return false;
    }

    private async Task ApplyAsync(CancellationToken cancellationToken)
    {
        L3WindowsGatewayJournal journal = L3WindowsGatewayJournal.Create(_options, _egressMtu, _useWinDivert);
        _journal = journal;
        SaveJournal(journal);
        try
        {
            // 1. Create the Wintun adapter (exclusive name was proven free in preflight).
            ITunDevice tun = _openTun(_options);
            _ownedTun = tun;
            string actualName = tun.InterfaceName ?? string.Empty;
            if (!string.Equals(actualName, _options.TunName, StringComparison.Ordinal))
                throw new L3GatewayException($"Opened TUN reports name '{actualName}', expected '{_options.TunName}'.");
            _serverTun = new L3PlatformTunDevice(tun, actualName, _options.LeaseOptions.Mtu, ownsInner: false);

            L3WindowsAdapterInfo adapter = await ResolveTunAdapterAsync(cancellationToken).ConfigureAwait(false);
            journal.TunInterfaceIndex = adapter.InterfaceIndex;
            journal.TunNetLuid = adapter.NetLuid;
            journal.TunAdapterGuid = adapter.InterfaceGuid;
            SaveJournal(journal);

            IReadOnlyList<L3WindowsAdapterInfo> adapters = await _host.GetAdaptersAsync(cancellationToken).ConfigureAwait(false);
            L3WindowsAdapterInfo egress = adapters.FirstOrDefault(a => string.Equals(a.Name, _options.EgressInterface, StringComparison.OrdinalIgnoreCase))
                ?? throw new L3GatewayException($"Egress adapter '{_options.EgressInterface}' disappeared during apply.");
            if (egress.InterfaceIndex == adapter.InterfaceIndex)
                throw new L3GatewayException("TUN adapter resolved to the same interface index as the egress adapter.");

            // 2. TUN MTU/autoconfig/gateway address and forwarding switches, journaled before mutation.
            IReadOnlyList<L3WindowsIpInterfaceInfo> interfaces = await _host.GetIpInterfacesAsync(cancellationToken).ConfigureAwait(false);
            foreach ((bool enabled, bool ipv6) in EnabledFamilies())
            {
                if (!enabled) continue;
                string family = ipv6 ? "IPv6" : "IPv4";
                L3WindowsIpInterfaceInfo tunRow = interfaces.FirstOrDefault(i => i.InterfaceIndex == adapter.InterfaceIndex && i.Ipv6 == ipv6)
                    ?? throw new L3GatewayException($"TUN adapter '{_options.TunName}' has no {family} interface entry; Wintun {family} may be unavailable.");
                if (tunRow.NlMtu != _options.LeaseOptions.Mtu)
                    await _host.SetMtuAsync(adapter.InterfaceIndex, ipv6, _options.LeaseOptions.Mtu, cancellationToken).ConfigureAwait(false);
                if (!tunRow.AutoconfigDisabled)
                    await _host.DisableAutoconfigAsync(adapter.InterfaceIndex, ipv6, cancellationToken).ConfigureAwait(false);

                IPAddress gateway = ipv6 ? _options.LeaseOptions.Ipv6Gateway! : _options.LeaseOptions.Ipv4Gateway!;
                await _host.AddAddressAsync(adapter.InterfaceIndex, gateway, ipv6 ? 128 : 32, cancellationToken).ConfigureAwait(false);

                L3WindowsIpInterfaceInfo egressRow = interfaces.FirstOrDefault(i => i.InterfaceIndex == egress.InterfaceIndex && i.Ipv6 == ipv6)
                    ?? throw new L3GatewayException($"Egress adapter '{_options.EgressInterface}' has no {family} interface entry during apply.");
                await EnsureForwardingAsync(journal, adapter.InterfaceIndex, _options.TunName, ipv6, tunRow.ForwardingEnabled, cancellationToken).ConfigureAwait(false);
                await EnsureForwardingAsync(journal, egress.InterfaceIndex, _options.EgressInterface, ipv6, egressRow.ForwardingEnabled, cancellationToken).ConfigureAwait(false);
            }

            // 3. Owned pool routes to the TUN; default routes are never touched.
            foreach ((bool enabled, bool ipv6) in EnabledFamilies())
            {
                if (!enabled) continue;
                L3IpPrefix pool = ipv6 ? _options.LeaseOptions.Ipv6Pool! : _options.LeaseOptions.Ipv4Pool!;
                IPAddress nextHop = ipv6 ? IPAddress.IPv6Any : IPAddress.Any;
                await _host.AddRouteAsync(adapter.InterfaceIndex, pool, nextHop, _options.RouteMetric, cancellationToken).ConfigureAwait(false);
            }

            // 4. WFP provider/sublayer/filters in one transaction; journal each returned id before commit so even a
            //    pre-commit crash leaves only benign nonexistent ids to clean and a post-commit crash is fully recorded.
            IReadOnlyList<L3WindowsAddressInfo> hostAddresses = await _host.GetAddressesAsync(cancellationToken).ConfigureAwait(false);
            L3WindowsWfpFilterPlan plan = L3WindowsWfpPlan.Build(_options, adapter.InterfaceIndex, egress.InterfaceIndex, adapter.NetLuid, hostAddresses.Select(a => a.Address), policyEnforcedByEngine: _useWinDivert);
            using (IL3WindowsWfp wfp = _openWfp())
            {
                wfp.BeginTransaction();
                try
                {
                    wfp.AddProvider(_options.WfpProviderKey, _options.WfpProviderName);
                    wfp.AddSublayer(_options.WfpSublayerKey, _options.WfpProviderKey, _options.WfpSublayerName, _options.WfpSublayerWeight);
                    foreach (L3WindowsWfpFilterSpec spec in plan.Filters)
                    {
                        Guid key = L3WindowsWfpPlan.ComputeFilterKey(_options.WfpProviderKey, spec.Tag);
                        ulong id = wfp.AddFilter(_options.WfpProviderKey, _options.WfpSublayerKey, key, spec);
                        journal.Filters.Add(new L3WindowsJournalFilterEntry { Tag = spec.Tag, Key = key, FilterId = id });
                        SaveJournal(journal);
                    }
                    wfp.CommitTransaction();
                }
                catch
                {
                    try { wfp.AbortTransaction(); } catch (Exception) { }
                    throw;
                }
                VerifyWfp(wfp, plan, journal);
            }

            // 5. WinNAT per enabled family. IPv6 is a real probe: if WinNAT rejects NAT66 the whole start rolls back.
            if (!_useWinDivert)
            {
                foreach ((bool enabled, bool ipv6) in EnabledFamilies())
                {
                    if (!enabled) continue;
                    L3IpPrefix pool = ipv6 ? _options.LeaseOptions.Ipv6Pool! : _options.LeaseOptions.Ipv4Pool!;
                    string name = _options.NatNameFor(ipv6);
                    try
                    {
                        await _host.AddNatAsync(name, pool.ToString(), cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                    {
                        throw new L3GatewayException($"WinNAT could not create the {(ipv6 ? "IPv6 (NAT66)" : "IPv4 (NAT44)")} instance '{name}' for {pool}: {ex.Message}", ex);
                    }
                    IReadOnlyList<L3WindowsNatInfo> nats = await _host.GetNatsAsync(cancellationToken).ConfigureAwait(false);
                    L3WindowsNatInfo? nat = nats.FirstOrDefault(n => string.Equals(n.Name, name, StringComparison.OrdinalIgnoreCase));
                    if (nat is null) throw new L3GatewayException($"WinNAT readback failed: instance '{name}' was not found after creation.");
                    if (!PrefixTextEquals(nat.InternalIPInterfaceAddressPrefix, pool.ToString()))
                        throw new L3GatewayException($"WinNAT readback mismatch for '{name}': internal prefix '{nat.InternalIPInterfaceAddressPrefix}', expected '{pool}'.");
                }
            }

            // 6. Startup hygiene and full readback verification.
            if (!_useWinDivert) await VerifyNoPoolNatSessionsAsync(cancellationToken).ConfigureAwait(false);
            await VerifyAppliedAsync(journal, plan, adapter.InterfaceIndex, adapter.NetLuid, egress.InterfaceIndex, cancellationToken).ConfigureAwait(false);
            if (_useWinDivert)
            {
                StartWinDivertEngine(adapter.InterfaceIndex, egress.InterfaceIndex, hostAddresses);
                lock (_stateGate)
                {
                    L3WindowsWinDivertEngine? started = Volatile.Read(ref _engine);
                    if (_engineFault is not null || started is null || !started.Healthy)
                        throw new L3GatewayException("WinDivert engine became unhealthy during apply: " + (_engineFault ?? started?.LastFault));
                    _state = L3GatewayBackendState.Running;
                    _lastError = null;
                }
            }
            else
            {
                lock (_stateGate) { _state = L3GatewayBackendState.Running; _lastError = null; }
            }
        }
        catch (Exception ex)
        {
            lock (_stateGate) _lastError = ex.Message;
            try
            {
                await RollbackOwnedAsync(journal, CancellationToken.None).ConfigureAwait(false);
                DeleteJournal();
                _journal = null;
                lock (_stateGate) { _state = L3GatewayBackendState.RolledBack; }
            }
            catch (Exception rollbackEx)
            {
                lock (_stateGate) { _state = L3GatewayBackendState.Faulted; _lastError = ex.Message + " | rollback failed: " + rollbackEx.Message; }
                throw new L3GatewayException("Gateway apply failed and rollback also failed; journal retained and gateway is faulted. Apply: " + ex.Message + " Rollback: " + rollbackEx.Message, new AggregateException(ex, rollbackEx));
            }
            if (ex is OperationCanceledException) throw;
            throw new L3GatewayException("Gateway apply failed and was rolled back: " + ex.Message, ex);
        }
    }

    private async Task<L3WindowsAdapterInfo> ResolveTunAdapterAsync(CancellationToken cancellationToken)
    {
        for (int attempt = 0; attempt < TunAdapterWaitAttempts; attempt++)
        {
            IReadOnlyList<L3WindowsAdapterInfo> adapters = await _host.GetAdaptersAsync(cancellationToken).ConfigureAwait(false);
            L3WindowsAdapterInfo? match = adapters.FirstOrDefault(a => string.Equals(a.Name, _options.TunName, StringComparison.OrdinalIgnoreCase));
            if (match is not null)
            {
                if (match.InterfaceIndex == 0) throw new L3GatewayException($"TUN adapter '{_options.TunName}' reports interface index 0.");
                if (match.NetLuid == 0) throw new L3GatewayException($"TUN adapter '{_options.TunName}' reports interface LUID 0.");
                if (!IsExpectedTunnelDescription(match.InterfaceDescription))
                    throw new L3GatewayException($"Adapter '{_options.TunName}' is not the Wintun adapter created for tunnel type '{_options.TunTunnelType}' (description '{match.InterfaceDescription}').");
                return match;
            }
            await Task.Delay(AdapterPollDelay, cancellationToken).ConfigureAwait(false);
        }
        throw new L3GatewayException($"Wintun adapter '{_options.TunName}' did not appear in the adapter inventory after creation.");
    }

    // WintunCreateAdapter registers the device with the tunnel type as its description prefix
    // (observed on a GitHub windows-latest Windows 10.0.26100 runner: '<TunTunnelType> Tunnel');
    // other Wintun builds report 'Wintun Userspace Tunnel'. Accept both so the identity check does not
    // depend on the DLL build.
    private bool IsExpectedTunnelDescription(string description)
    {
        return description.Contains("Wintun", StringComparison.OrdinalIgnoreCase)
            || string.Equals(description, _options.TunTunnelType + " Tunnel", StringComparison.OrdinalIgnoreCase);
    }

    private async Task EnsureForwardingAsync(
        L3WindowsGatewayJournal journal,
        uint interfaceIndex,
        string interfaceAlias,
        bool ipv6,
        bool currentForwarding,
        CancellationToken cancellationToken)
    {
        var entry = new L3WindowsJournalInterfaceEntry
        {
            InterfaceAlias = interfaceAlias,
            InterfaceIndex = interfaceIndex,
            AddressFamily = ipv6 ? "IPv6" : "IPv4",
            OriginalForwarding = currentForwarding,
            AppliedForwarding = true,
            Changed = !currentForwarding,
        };
        journal.Interfaces.Add(entry);
        // Journal the original value BEFORE flipping the switch so a crash mid-change can restore it.
        SaveJournal(journal);
        if (!currentForwarding)
            await _host.SetForwardingAsync(interfaceIndex, ipv6, true, cancellationToken).ConfigureAwait(false);
    }

    private void VerifyWfp(IL3WindowsWfp wfp, L3WindowsWfpFilterPlan plan, L3WindowsGatewayJournal journal)
    {
        if (!wfp.ProviderExists(_options.WfpProviderKey)) throw new L3GatewayException("WFP readback failed: the owned provider is missing.");
        if (!wfp.SublayerExists(_options.WfpSublayerKey)) throw new L3GatewayException("WFP readback failed: the owned sublayer is missing.");
        if (journal.Filters.Count != plan.Filters.Count)
            throw new L3GatewayException($"WFP readback failed: journaled filter count {journal.Filters.Count} != planned {plan.Filters.Count}.");
        foreach (L3WindowsWfpFilterSpec spec in plan.Filters)
        {
            L3WindowsJournalFilterEntry? entry = journal.Filters.FirstOrDefault(f => string.Equals(f.Tag, spec.Tag, StringComparison.Ordinal));
            if (entry is null) throw new L3GatewayException($"WFP readback failed: filter '{spec.Tag}' is missing from the journal.");
            L3WindowsWfpFilterInfo? info = wfp.GetFilter(entry.FilterId);
            if (info is null) throw new L3GatewayException($"WFP readback failed: filter '{spec.Tag}' (id {entry.FilterId}) was not found.");
            Guid expectedLayer = L3WindowsWfpFields.Layer(spec.Layer);
            uint expectedAction = spec.Action == L3WindowsWfpFilterAction.Block ? L3WindowsWfpNative.ActionBlockValue : L3WindowsWfpNative.ActionPermitValue;
            if (info.FilterKey != entry.Key || info.LayerKey != expectedLayer || info.SubLayerKey != _options.WfpSublayerKey || info.ProviderKey != _options.WfpProviderKey
                || info.ActionType != expectedAction || info.ConditionCount != spec.Conditions.Count || !string.Equals(info.DisplayName, spec.Tag, StringComparison.Ordinal))
            {
                throw new L3GatewayException($"WFP readback mismatch for filter '{spec.Tag}' (id {entry.FilterId}): key/layer/sublayer/provider/action/conditions/name do not match the plan.");
            }
        }
    }

    private async Task VerifyAppliedAsync(
        L3WindowsGatewayJournal journal,
        L3WindowsWfpFilterPlan plan,
        uint tunIndex,
        ulong tunLuid,
        uint egressIndex,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<L3WindowsAdapterInfo> adapters = await _host.GetAdaptersAsync(cancellationToken).ConfigureAwait(false);
        L3WindowsAdapterInfo? tunAdapter = adapters.FirstOrDefault(a => a.InterfaceIndex == tunIndex && string.Equals(a.Name, _options.TunName, StringComparison.OrdinalIgnoreCase));
        if (tunAdapter is null) throw new L3GatewayException($"TUN adapter verification failed: '{_options.TunName}' (interface {tunIndex}) was not found.");
        if (tunAdapter.NetLuid != tunLuid) throw new L3GatewayException("TUN adapter LUID changed during apply.");
        if (!tunAdapter.IsUp) throw new L3GatewayException($"TUN adapter '{_options.TunName}' is not Up (status '{tunAdapter.Status}').");
        if (!IsExpectedTunnelDescription(tunAdapter.InterfaceDescription))
            throw new L3GatewayException($"TUN adapter '{_options.TunName}' is not the expected Wintun adapter (description '{tunAdapter.InterfaceDescription}').");
        L3WindowsAdapterInfo? egress = adapters.FirstOrDefault(a => a.InterfaceIndex == egressIndex && string.Equals(a.Name, _options.EgressInterface, StringComparison.OrdinalIgnoreCase));
        if (egress is null) throw new L3GatewayException($"Egress adapter '{_options.EgressInterface}' disappeared during apply.");

        IReadOnlyList<L3WindowsIpInterfaceInfo> interfaces = await _host.GetIpInterfacesAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<L3WindowsAddressInfo> addresses = await _host.GetAddressesAsync(cancellationToken).ConfigureAwait(false);
        foreach ((bool enabled, bool ipv6) in EnabledFamilies())
        {
            if (!enabled) continue;
            string family = ipv6 ? "IPv6" : "IPv4";
            L3WindowsIpInterfaceInfo tunRow = interfaces.FirstOrDefault(i => i.InterfaceIndex == tunIndex && i.Ipv6 == ipv6)
                ?? throw new L3GatewayException($"TUN {family} interface row is missing on readback.");
            if (!tunRow.ForwardingEnabled) throw new L3GatewayException($"TUN {family} forwarding is not Enabled on readback.");
            if (!tunRow.AutoconfigDisabled) throw new L3GatewayException($"TUN {family} autoconfiguration is not disabled on readback (DHCP / router discovery / managed / other stateful).");
            if (tunRow.NlMtu != _options.LeaseOptions.Mtu) throw new L3GatewayException($"TUN {family} MTU is {tunRow.NlMtu}, expected {_options.LeaseOptions.Mtu}.");
            L3WindowsIpInterfaceInfo egressRow = interfaces.FirstOrDefault(i => i.InterfaceIndex == egressIndex && i.Ipv6 == ipv6)
                ?? throw new L3GatewayException($"Egress {family} interface row is missing on readback.");
            if (!egressRow.ForwardingEnabled) throw new L3GatewayException($"Egress {family} forwarding is not Enabled on readback.");

            IPAddress gateway = ipv6 ? _options.LeaseOptions.Ipv6Gateway! : _options.LeaseOptions.Ipv4Gateway!;
            int gatewayPrefix = ipv6 ? 128 : 32;
            AddressFamily addressFamily = ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
            bool hasGateway = addresses.Any(a => a.InterfaceIndex == tunIndex && a.Address.AddressFamily == addressFamily && a.Address.Equals(gateway) && a.PrefixLength == gatewayPrefix);
            if (!hasGateway) throw new L3GatewayException($"TUN {family} is missing the gateway address {gateway}/{gatewayPrefix} on readback.");

            L3IpPrefix pool = ipv6 ? _options.LeaseOptions.Ipv6Pool! : _options.LeaseOptions.Ipv4Pool!;
            IPAddress zero = ipv6 ? IPAddress.IPv6Any : IPAddress.Any;
            IReadOnlyList<L3WindowsRouteInfo> routes = await _host.GetRoutesAsync(ipv6, cancellationToken).ConfigureAwait(false);
            List<L3WindowsRouteInfo> matching = routes.Where(r => PrefixTextEquals(r.DestinationPrefix, pool.ToString())).ToList();
            if (matching.Count != 1 || matching[0].InterfaceIndex != tunIndex || !matching[0].NextHop.Equals(zero))
                throw new L3GatewayException($"Pool route verification failed for {pool}: expected exactly one route via TUN interface {tunIndex} with on-link next hop {zero}.");
            if (routes.Any(r => r.InterfaceIndex == tunIndex && TryParseAnyPrefix(r.DestinationPrefix, out _, out int length) && length == 0))
                throw new L3GatewayException("TUN adapter unexpectedly owns a default route; refusing to continue.");
        }
        foreach (L3WindowsJournalInterfaceEntry entry in journal.Interfaces)
        {
            bool ipv6 = string.Equals(entry.AddressFamily, "IPv6", StringComparison.Ordinal);
            L3WindowsIpInterfaceInfo? row = interfaces.FirstOrDefault(i => i.InterfaceIndex == entry.InterfaceIndex && i.Ipv6 == ipv6);
            if (row is null) throw new L3GatewayException($"Interface record {entry.InterfaceAlias} ({entry.AddressFamily}) disappeared during verification.");
            if (!row.ForwardingEnabled) throw new L3GatewayException($"Forwarding verification failed for {entry.InterfaceAlias} ({entry.AddressFamily}).");
        }
        if (journal.Nats.Count > 0)
        {
            IReadOnlyList<L3WindowsNatInfo> nats = await _host.GetNatsAsync(cancellationToken).ConfigureAwait(false);
            foreach (L3WindowsJournalNatEntry entry in journal.Nats)
            {
                L3WindowsNatInfo? nat = nats.FirstOrDefault(n => string.Equals(n.Name, entry.Name, StringComparison.OrdinalIgnoreCase));
                if (nat is null) throw new L3GatewayException($"WinNAT instance '{entry.Name}' is missing on readback.");
                if (!PrefixTextEquals(nat.InternalIPInterfaceAddressPrefix, entry.InternalPrefix))
                    throw new L3GatewayException($"WinNAT instance '{entry.Name}' internal prefix '{nat.InternalIPInterfaceAddressPrefix}' does not match '{entry.InternalPrefix}'.");
            }
        }
        using IL3WindowsWfp wfp = _openWfp();
        VerifyWfp(wfp, plan, journal);
    }

    /// <summary>Stops the gateway and removes all owned kernel state. Returns false if rollback failed; the journal then stays for recovery.</summary>
    public async ValueTask<bool> RollbackAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try { return await RollbackCoreAsync(cancellationToken).ConfigureAwait(false); }
        finally { _lifecycleGate.Release(); }
    }

    private async ValueTask<bool> RollbackCoreAsync(CancellationToken cancellationToken)
    {
        L3WindowsGatewayJournal? journal;
        lock (_stateGate)
        {
            if (_state == L3GatewayBackendState.RolledBack) return true;
            if (_state == L3GatewayBackendState.Stopped && _journal is null && _ownedTun is null && _serverTun is null) return true;
            journal = _journal;
        }
        if (journal is null) return false;
        try
        {
            await RollbackOwnedAsync(journal, cancellationToken).ConfigureAwait(false);
            DeleteJournal();
            lock (_stateGate) { _journal = null; _state = L3GatewayBackendState.RolledBack; _lastError = null; _engineFault = null; }
            return true;
        }
        catch (Exception ex)
        {
            lock (_stateGate) { _state = L3GatewayBackendState.Faulted; _lastError = ex.Message; }
            return false;
        }
    }

    private async Task RollbackOwnedAsync(L3WindowsGatewayJournal journal, CancellationToken cancellationToken)
    {
        var failures = new List<string>();
        async Task TryAsync(string what, Func<Task> action)
        {
            try { await action().ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested) { failures.Add(what + ": " + ex.Message); }
        }

        // 0. Stop the WinDivert data-plane engine first so nothing is translated while kernel state is removed. The
        //    static WFP deny backstop is deliberately retained until the routing/forwarding/TUN path is gone.
        try { DisposeWinDivertEngine(); }
        catch (Exception ex) { failures.Add("WinDivert engine: " + ex.Message); }

        // 1. Close the TUN device and verify the Wintun adapter is gone. After a process-start crash recovery no
        //    _ownedTun exists, but journaled adapter absence is still re-verified.
        bool adapterExpected = _ownedTun is not null || journal.TunInterfaceIndex is not null;
        ITunDevice? tun = _ownedTun;
        if (tun is not null)
        {
            await TryAsync("TUN close", async () =>
            {
                await tun.DisposeAsync().ConfigureAwait(false);
                _ownedTun = null;
                lock (_stateGate) _serverTun = null;
            }).ConfigureAwait(false);
        }
        if (adapterExpected)
        {
            await TryAsync("TUN adapter absence", async () =>
            {
                for (int attempt = 0; attempt < AdapterAbsenceWaitAttempts; attempt++)
                {
                    IReadOnlyList<L3WindowsAdapterInfo> adapters = await _host.GetAdaptersAsync(cancellationToken).ConfigureAwait(false);
                    if (!adapters.Any(a => string.Equals(a.Name, journal.TunName, StringComparison.OrdinalIgnoreCase))) return;
                    await Task.Delay(AdapterPollDelay, cancellationToken).ConfigureAwait(false);
                }
                throw new L3GatewayException($"Wintun adapter '{journal.TunName}' is still present after closing the TUN device.");
            }).ConfigureAwait(false);
        }

        // 2. Owned pool routes on any still-existing TUN adapter (if the TUN closed, its routes vanished with it).
        await TryAsync("routes", async () =>
        {
            if (journal.TunInterfaceIndex is null) return;
            IReadOnlyList<L3WindowsAdapterInfo> adapters = await _host.GetAdaptersAsync(cancellationToken).ConfigureAwait(false);
            L3WindowsAdapterInfo? tunAdapter = adapters.FirstOrDefault(a => string.Equals(a.Name, journal.TunName, StringComparison.OrdinalIgnoreCase));
            if (tunAdapter is null) return;
            if (journal.TunAdapterGuid is { } recordedGuid && tunAdapter.InterfaceGuid != recordedGuid)
                throw new L3GatewayException($"Adapter '{journal.TunName}' exists with a different GUID than the journal; refusing to touch routes on a foreign adapter.");
            if (tunAdapter.InterfaceIndex != journal.TunInterfaceIndex.Value)
                throw new L3GatewayException($"Adapter '{journal.TunName}' exists with a different interface index than the journal; refusing to touch routes on a foreign adapter.");
            uint tunIndex = journal.TunInterfaceIndex.Value;
            foreach ((bool enabled, bool ipv6) in EnabledFamilies())
            {
                if (!enabled) continue;
                L3IpPrefix pool = ipv6 ? _options.LeaseOptions.Ipv6Pool! : _options.LeaseOptions.Ipv4Pool!;
                IPAddress zero = ipv6 ? IPAddress.IPv6Any : IPAddress.Any;
                IReadOnlyList<L3WindowsRouteInfo> routes = await _host.GetRoutesAsync(ipv6, cancellationToken).ConfigureAwait(false);
                List<L3WindowsRouteInfo> matching = routes.Where(r => r.InterfaceIndex == tunIndex && PrefixTextEquals(r.DestinationPrefix, pool.ToString())).ToList();
                if (matching.Count == 0) continue;
                if (matching.Any(r => !r.NextHop.Equals(zero)))
                    throw new L3GatewayException($"A route for {pool} via TUN interface {tunIndex} has a foreign next hop; refusing to delete it.");
                await _host.RemoveRouteAsync(tunIndex, pool, zero, cancellationToken).ConfigureAwait(false);
                IReadOnlyList<L3WindowsRouteInfo> after = await _host.GetRoutesAsync(ipv6, cancellationToken).ConfigureAwait(false);
                if (after.Any(r => r.InterfaceIndex == tunIndex && PrefixTextEquals(r.DestinationPrefix, pool.ToString())))
                    throw new L3GatewayException($"Pool route {pool} via TUN interface {tunIndex} still exists after delete.");
            }
        }).ConfigureAwait(false);

        // 3. Restore only forwarding switches recorded in the journal. A vanished TUN row is already gone with the
        //    adapter; egress rows must still exist and be restored with readback.
        foreach (L3WindowsJournalInterfaceEntry entry in journal.Interfaces)
        {
            await TryAsync("forwarding " + entry.InterfaceAlias + "/" + entry.AddressFamily, async () =>
            {
                bool ipv6 = string.Equals(entry.AddressFamily, "IPv6", StringComparison.Ordinal);
                IReadOnlyList<L3WindowsIpInterfaceInfo> interfaces = await _host.GetIpInterfacesAsync(cancellationToken).ConfigureAwait(false);
                L3WindowsIpInterfaceInfo? row = interfaces.FirstOrDefault(i => i.InterfaceIndex == entry.InterfaceIndex && i.Ipv6 == ipv6);
                if (row is null)
                {
                    if (string.Equals(entry.InterfaceAlias, _options.TunName, StringComparison.OrdinalIgnoreCase)) return;
                    throw new L3GatewayException($"Interface {entry.InterfaceAlias} ({entry.AddressFamily}) was not found while restoring forwarding.");
                }
                if (row.ForwardingEnabled == entry.OriginalForwarding) return;
                if (row.ForwardingEnabled != entry.AppliedForwarding)
                    throw new L3GatewayException($"current forwarding state is neither the original '{entry.OriginalForwarding}' nor the applied '{entry.AppliedForwarding}'");
                await _host.SetForwardingAsync(entry.InterfaceIndex, ipv6, entry.OriginalForwarding, cancellationToken).ConfigureAwait(false);
                IReadOnlyList<L3WindowsIpInterfaceInfo> after = await _host.GetIpInterfacesAsync(cancellationToken).ConfigureAwait(false);
                L3WindowsIpInterfaceInfo? restored = after.FirstOrDefault(i => i.InterfaceIndex == entry.InterfaceIndex && i.Ipv6 == ipv6);
                if (restored is null || restored.ForwardingEnabled != entry.OriginalForwarding)
                    throw new L3GatewayException($"restore readback did not equal original '{entry.OriginalForwarding}'");
            }).ConfigureAwait(false);
        }

        // 4. WinNAT: remove instances with the journaled names (preflight proved they were absent before apply) and
        //    verify no instance with those names remains. WinDivert journals own no WinNAT state.
        if (journal.Nats.Count > 0) await TryAsync("WinNAT", async () =>
        {
            IReadOnlyList<L3WindowsNatInfo> nats = await _host.GetNatsAsync(cancellationToken).ConfigureAwait(false);
            var problems = new List<string>();
            foreach (L3WindowsJournalNatEntry entry in journal.Nats)
            {
                if (!nats.Any(n => string.Equals(n.Name, entry.Name, StringComparison.OrdinalIgnoreCase))) continue;
                try { await _host.RemoveNatAsync(entry.Name, cancellationToken).ConfigureAwait(false); }
                catch (Exception ex) { problems.Add($"remove '{entry.Name}' failed: {ex.Message}"); }
            }
            if (problems.Count == 0)
            {
                IReadOnlyList<L3WindowsNatInfo> after = await _host.GetNatsAsync(cancellationToken).ConfigureAwait(false);
                foreach (L3WindowsJournalNatEntry entry in journal.Nats)
                {
                    if (after.Any(n => string.Equals(n.Name, entry.Name, StringComparison.OrdinalIgnoreCase)))
                        problems.Add($"NAT instance '{entry.Name}' still exists after delete");
                }
            }
            if (problems.Count > 0) throw new L3GatewayException(string.Join("; ", problems));
        }).ConfigureAwait(false);

        // 5. WFP deny backstop LAST: delete it only after engine stop, TUN/adapter absence, pool routes, forwarding
        //    restore and WinNAT removal all succeeded. If any earlier step failed, keep the deny-only WFP filters in
        //    place so an intact pool route/forwarding/TUN path can never leak untranslated pool traffic; the journal
        //    stays for a retry. This closes the previous teardown window where WFP was removed first.
        if (failures.Count > 0)
        {
            failures.Add("WFP deny backstop retained because earlier teardown steps failed");
            throw new L3GatewayException("Rollback failed; journal retained. " + string.Join(" | ", failures));
        }
        await TryAsync("WFP", () =>
        {
            using IL3WindowsWfp wfp = _openWfp();
            var problems = new List<string>();
            foreach (L3WindowsJournalFilterEntry entry in journal.Filters)
            {
                try
                {
                    wfp.DeleteFilter(entry.FilterId);
                    if (wfp.FilterExists(entry.FilterId)) problems.Add($"filter {entry.FilterId} ('{entry.Tag}') still exists after delete");
                }
                catch (Exception ex)
                {
                    problems.Add($"filter {entry.FilterId} ('{entry.Tag}') delete failed: {ex.Message}");
                }
            }
            if (problems.Count == 0)
            {
                try
                {
                    if (wfp.SublayerExists(journal.WfpSublayerKey))
                    {
                        wfp.DeleteSublayer(journal.WfpSublayerKey);
                        if (wfp.SublayerExists(journal.WfpSublayerKey)) problems.Add("WFP sublayer still exists after delete");
                    }
                }
                catch (Exception ex) { problems.Add("WFP sublayer delete failed: " + ex.Message); }
                try
                {
                    if (wfp.ProviderExists(journal.WfpProviderKey))
                    {
                        wfp.DeleteProvider(journal.WfpProviderKey);
                        if (wfp.ProviderExists(journal.WfpProviderKey)) problems.Add("WFP provider still exists after delete");
                    }
                }
                catch (Exception ex) { problems.Add("WFP provider delete failed: " + ex.Message); }
            }
            if (problems.Count > 0) throw new L3GatewayException(string.Join("; ", problems));
            return Task.CompletedTask;
        }).ConfigureAwait(false);
        if (failures.Count > 0) throw new L3GatewayException("Rollback failed; journal retained. " + string.Join(" | ", failures));
    }

    /// <summary>
    /// Per-lease cleanup hook. WinNAT exposes no per-session deletion API, so the only safe result is: confirm no
    /// active WinNAT session references the lease's addresses. Any session for the lease (or an unidentified session)
    /// returns false, which quarantines the lease in the server; startup cleanup likewise refuses stale pool sessions.
    /// </summary>
    public async ValueTask<bool> ClearLeaseAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken = default)
    {
        if (State != L3GatewayBackendState.Running) return false;
        if (!L3AddressFamilies.IsValidMask(lease.FamilyMask)) return false;
        if (lease.State == L3LeaseState.Reserved) return true; // never active: no kernel state was created
        if (lease.State is not (L3LeaseState.Active or L3LeaseState.Revoking or L3LeaseState.Flushing)) return false;
        bool hasV4 = (lease.FamilyMask & L3AddressFamilies.IPv4) != 0;
        bool hasV6 = (lease.FamilyMask & L3AddressFamilies.IPv6) != 0;
        if (hasV4 && !_options.HasIpv4) return false;
        if (hasV6 && !_options.HasIpv6) return false;
        // Validate every enabled family before querying, so a malformed dual-stack snapshot cannot partially clear.
        if (hasV4 && (lease.Ipv4Address is null || lease.Ipv4Address.AddressFamily != AddressFamily.InterNetwork || lease.Ipv4Address.Equals(IPAddress.Any) || !_options.LeaseOptions.Ipv4Pool!.Contains(lease.Ipv4Address))) return false;
        if (hasV6 && (lease.Ipv6Address is null || lease.Ipv6Address.AddressFamily != AddressFamily.InterNetworkV6 || lease.Ipv6Address.Equals(IPAddress.IPv6Any) || !_options.LeaseOptions.Ipv6Pool!.Contains(lease.Ipv6Address))) return false;
        if (_useWinDivert)
        {
            L3WindowsWinDivertEngine? engine = Volatile.Read(ref _engine);
            if (engine is null || !engine.Healthy) return false;
            try
            {
                return engine.TryClearLease(lease.Ipv4Address, lease.Ipv6Address, hasV4, hasV6, out _) && engine.Healthy;
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                return false;
            }
        }
        IReadOnlyList<L3WindowsNatSessionInfo> sessions;
        try
        {
            sessions = await _host.GetNatSessionsAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            return false;
        }
        foreach (L3WindowsNatSessionInfo session in sessions)
        {
            if (session.InternalSourceIPAddress is null) return false;
            if (hasV4 && session.InternalSourceIPAddress.AddressFamily == AddressFamily.InterNetwork && session.InternalSourceIPAddress.Equals(lease.Ipv4Address)) return false;
            if (hasV6 && session.InternalSourceIPAddress.AddressFamily == AddressFamily.InterNetworkV6 && session.InternalSourceIPAddress.Equals(lease.Ipv6Address)) return false;
        }
        return true;
    }

        private void PreflightWinDivert(L3WindowsAdapterInfo egress, IReadOnlyList<L3WindowsAddressInfo> addresses)
        {
            if (string.IsNullOrWhiteSpace(_options.WinDivertDllDirectory))
                throw new L3GatewayException("WinDivertDllDirectory is required for the WinDivert gateway backend.");
            List<IPAddress> usableV4 = addresses.Where(a => a.InterfaceIndex == egress.InterfaceIndex && a.Address.AddressFamily == AddressFamily.InterNetwork && IsUsableEgressAddress(a.Address)).Select(a => a.Address).ToList();
            List<IPAddress> usableV6 = addresses.Where(a => a.InterfaceIndex == egress.InterfaceIndex && a.Address.AddressFamily == AddressFamily.InterNetworkV6 && IsUsableEgressAddress(a.Address)).Select(a => a.Address).ToList();
            IPAddress? externalV4 = _options.HasIpv4 ? (_options.WinDivertExternalIpv4 ?? usableV4.FirstOrDefault()) : null;
            if (_options.HasIpv4 && (externalV4 is null || !usableV4.Contains(externalV4)))
                throw new L3GatewayException($"WinDivert external IPv4 address '{_options.WinDivertExternalIpv4}' is not a usable unicast address of egress adapter '{_options.EgressInterface}'.");
            IPAddress? externalV6 = _options.HasIpv6 ? (_options.WinDivertExternalIpv6 ?? usableV6.FirstOrDefault()) : null;
            if (_options.HasIpv6 && (externalV6 is null || !usableV6.Contains(externalV6)))
                throw new L3GatewayException($"WinDivert external IPv6 address '{_options.WinDivertExternalIpv6}' is not a usable unicast address of egress adapter '{_options.EgressInterface}'.");
            _winDivertExternalV4 = externalV4;
            _winDivertExternalV6 = externalV6;
            var deny = new HashSet<IPAddress>(addresses.Select(a => a.Address));
            if (_options.HasIpv4)
            {
                deny.Add(_options.LeaseOptions.Ipv4Gateway!);
                deny.Add(externalV4!);
            }
            if (_options.HasIpv6)
            {
                deny.Add(_options.LeaseOptions.Ipv6Gateway!);
                deny.Add(externalV6!);
            }
            _winDivertDenyDestinations = deny.ToArray();
        }
    
        private void StartWinDivertEngine(uint tunIndex, uint egressIndex, IReadOnlyList<L3WindowsAddressInfo> hostAddresses)
        {
            string directory = _options.WinDivertDllDirectory ?? throw new L3GatewayException("WinDivertDllDirectory is required for the WinDivert gateway backend.");
            var pools = new List<L3IpPrefix>();
            if (_options.HasIpv4) pools.Add(_options.LeaseOptions.Ipv4Pool!);
            if (_options.HasIpv6) pools.Add(_options.LeaseOptions.Ipv6Pool!);
            var deny = new HashSet<IPAddress>(_winDivertDenyDestinations);
            foreach (L3WindowsAddressInfo address in hostAddresses) deny.Add(address.Address);
            var engineOptions = new L3WinDivertEngineOptions(directory, pools, deny.ToArray(), _winDivertExternalV4, _winDivertExternalV6, egressIndex, tunIndex, _options.Policy,
                TimeSpan.FromSeconds(_options.WinDivertUdpIdleSeconds), TimeSpan.FromSeconds(_options.WinDivertTcpIdleSeconds), TimeSpan.FromSeconds(_options.WinDivertIcmpIdleSeconds),
                _options.WinDivertPortRangeStart, _options.WinDivertPortRangeEnd, (uint)_egressMtu, _options.LeaseOptions.Mtu);
            var engine = new L3WindowsWinDivertEngine(engineOptions);
            engine.Faulted += OnEngineFaulted;
            Interlocked.Exchange(ref _engine, engine);
            if (!engine.Healthy) throw new L3GatewayException("WinDivert engine is not healthy after start: " + engine.LastFault);
        }
    
        private void DisposeWinDivertEngine()
        {
            L3WindowsWinDivertEngine? engine = Interlocked.Exchange(ref _engine, null);
            if (engine is null) return;
            engine.Faulted -= OnEngineFaulted;
            try
            {
                engine.Dispose();
            }
            catch
            {
                // Keep the engine referenced after a stuck-reader disposal failure so every retry still fails closed
                // (WFP is retained because teardown did not complete).
                Volatile.Write(ref _engine, engine);
                throw;
            }
        }
    
        private void OnEngineFaulted(string reason)
        {
            bool schedule = false;
            lock (_stateGate)
            {
                if (_disposed) return;
                // Record the fault even before the state transitions to Running: StartAsync re-checks this under the
                // same state lock before publishing Running, so a fault between health check and Running cannot be lost.
                _engineFault ??= reason;
                if (_state == L3GatewayBackendState.Running)
                {
                    _state = L3GatewayBackendState.Faulted;
                    _lastError = "WinDivert engine fault: " + reason;
                    schedule = true;
                }
                else if (_state == L3GatewayBackendState.Faulted && _journal is not null)
                {
                    schedule = true;
                }
            }
            try { Faulted?.Invoke(reason); } catch (Exception) { }
            if (schedule)
            {
                _ = Task.Run(async () =>
                {
                    try { await RollbackAsync(CancellationToken.None).ConfigureAwait(false); }
                    catch (Exception) { }
                });
            }
        }

        /// <summary>Test seam: inject the same engine fault transition the WinDivert reader raises.</summary>
        internal void InjectEngineFaultForTest(string reason) => OnEngineFaulted(reason);
    
    private static bool IsUsableEgressAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = address.GetAddressBytes();
            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.Broadcast) || IPAddress.IsLoopback(address) || b[0] >= 224) return false;
            if (b[0] == 169 && b[1] == 254) return false;
            return true;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.Equals(IPAddress.IPv6Any) || IPAddress.IsLoopback(address) || address.IsIPv6LinkLocal || address.IsIPv6Multicast) return false;
            return true;
        }
        return false;
    }

    private static bool TryParseAnyPrefix(string text, out IPAddress? network, out int length)
    {
        network = null;
        length = 0;
        if (string.IsNullOrWhiteSpace(text)) return false;
        string trimmed = text.Trim();
        int slash = trimmed.IndexOf('/');
        if (slash <= 0 || slash == trimmed.Length - 1) return false;
        if (!IPAddress.TryParse(trimmed.AsSpan(0, slash), out IPAddress? address)) return false;
        if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)) return false;
        if (!int.TryParse(trimmed.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out int prefixLength)) return false;
        int max = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefixLength < 0 || prefixLength > max) return false;
        try
        {
            var prefix = new L3IpPrefix(address, prefixLength);
            network = prefix.Network;
            length = prefix.PrefixLength;
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static bool PrefixTextEquals(string? left, string right)
    {
        if (left is null) return false;
        string l = left.Trim();
        if (string.Equals(l, right, StringComparison.OrdinalIgnoreCase)) return true;
        return TryParseAnyPrefix(l, out IPAddress? leftNetwork, out int leftLength)
            && TryParseAnyPrefix(right, out IPAddress? rightNetwork, out int rightLength)
            && leftLength == rightLength
            && leftNetwork!.Equals(rightNetwork);
    }

    private static L3IpPrefix PrefixOf(IPAddress address, int prefixLength)
    {
        byte[] bytes = address.GetAddressBytes();
        int whole = prefixLength / 8, remaining = prefixLength % 8;
        if (remaining > 0) bytes[whole] &= (byte)(0xFF << (8 - remaining));
        for (int i = whole + (remaining > 0 ? 1 : 0); i < bytes.Length; i++) bytes[i] = 0;
        return new L3IpPrefix(new IPAddress(bytes), prefixLength);
    }

    private static bool PrefixesOverlap(L3IpPrefix left, L3IpPrefix right)
    {
        if (left.Network.AddressFamily != right.Network.AddressFamily) return false;
        return left.PrefixLength <= right.PrefixLength ? left.Contains(right) : right.Contains(left);
    }

    private void SaveJournal(L3WindowsGatewayJournal journal)
    {
        journal.UpdatedAtUtc = DateTimeOffset.UtcNow;
        string json = JsonSerializer.Serialize(journal);
        string temp = JournalPath + ".tmp";
        var streamOptions = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None };
        using (var stream = new FileStream(temp, streamOptions))
        {
            stream.Write(System.Text.Encoding.UTF8.GetBytes(json));
            stream.Flush(flushToDisk: true);
        }
        File.Move(temp, JournalPath, overwrite: true);
    }

    private void DeleteJournal()
    {
        try { File.Delete(JournalPath); } catch (IOException ex) { throw new L3GatewayException("Could not delete the gateway journal: " + ex.Message, ex); }
    }

    private void SetFault(Exception ex)
    {
        lock (_stateGate) { _state = L3GatewayBackendState.Faulted; _lastError = ex.Message; }
    }

    public async ValueTask DisposeAsync()
    {
        await _lifecycleGate.WaitAsync().ConfigureAwait(false);
        try
        {
            bool needRollback;
            lock (_stateGate)
            {
                if (_disposed) return;
                _disposed = true;
                needRollback = _state is L3GatewayBackendState.Running or L3GatewayBackendState.Faulted
                    || _journal is not null || _ownedTun is not null || _serverTun is not null;
            }
            if (needRollback)
            {
                await RollbackCoreAsync(CancellationToken.None).ConfigureAwait(false);
            }
            ITunDevice? tun = Interlocked.Exchange(ref _ownedTun, null);
            if (tun is not null)
            {
                try { await tun.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            _lockStream?.Dispose();
            _lockStream = null;
            lock (_stateGate) _serverTun = null;
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }
}
