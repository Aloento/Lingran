using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Tun.Primitives;

namespace TsubasaSharp.L3.Hosts;

/// <summary>Removes kernel conntrack entries associated with lease addresses or a pool before addresses are reused.</summary>
public interface IL3ConntrackCleaner
{
    ValueTask<bool> ClearPoolAsync(L3IpPrefix prefix, CancellationToken cancellationToken = default);
    ValueTask<bool> ClearAddressAsync(IPAddress address, CancellationToken cancellationToken = default);
}

public enum L3GatewayBackendState { Stopped, Prepared, Running, RolledBack, Faulted }

/// <summary>
/// Linux kernel gateway backend for QUIC-L3/1. Owns one non-persistent TUN interface, a dedicated routing table,
/// a dedicated ip-rule priority, an owned nftables inet table (forwarding, mandatory public-only drops, allowlist,
/// anti-spoof, NAT, MTU-derived conditional MSS clamp) and the forwarding sysctls it changed. Every owned change
/// is journaled before/after it is applied so rollback and crash recovery touch only objects this backend created.
/// Failures during rollback keep the journal and fault closed.
/// </summary>
public sealed class L3LinuxGatewayBackend : IL3GatewayBackend
{
    private readonly L3LinuxGatewayOptions _options;
    private readonly IL3CommandRunner _runner;
    private readonly IL3Sysctl _sysctl;
    private readonly IL3ConntrackCleaner _conntrack;
    private readonly Func<string, ITunDevice> _openTun;
    private readonly bool _enforceHost;
    private readonly object _stateGate = new();
    private FileStream? _lockStream;
    private ITunDevice? _ownedTun;
    private L3PlatformTunDevice? _serverTun;
    private L3GatewayJournal? _journal;
    private L3GatewayBackendState _state = L3GatewayBackendState.Stopped;
    private string? _lastError;
    private bool _disposed;
    private int _egressMtu;

    public L3LinuxGatewayBackend(L3LinuxGatewayOptions options)
        : this(options, new L3ProcessCommandRunner(), sysctl: null, conntrack: null, openTun: null, enforceHost: true) { }

    internal L3LinuxGatewayBackend(
        L3LinuxGatewayOptions options,
        IL3CommandRunner runner,
        IL3Sysctl? sysctl,
        IL3ConntrackCleaner? conntrack,
        Func<string, ITunDevice>? openTun,
        bool enforceHost)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(runner);
        if (enforceHost)
        {
            if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("L3LinuxGatewayBackend requires Linux.");
            if (!Environment.IsPrivilegedProcess) throw new L3GatewayException("The Linux L3 gateway requires root privileges (CAP_NET_ADMIN) to configure TUN, routes, nftables and sysctls.");
        }
        _options = options;
        _runner = runner;
        _sysctl = sysctl ?? new L3ProcSysctl();
        _conntrack = conntrack ?? new L3NetlinkConntrackCleaner();
        _openTun = openTun ?? (name => TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = name }));
        _enforceHost = enforceHost;
    }

    public L3LinuxGatewayOptions Options => _options;
    public L3LeaseOptions LeaseOptions => _options.LeaseOptions;
    public L3PolicyTable Policy => _options.Policy;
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

    public async ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        lock (_stateGate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_state is not (L3GatewayBackendState.Stopped or L3GatewayBackendState.RolledBack)) throw new InvalidOperationException($"The gateway backend is {_state}.");
        }
        _options.Validate();
        if (_enforceHost)
        {
            if (!File.Exists(_options.IpCommandPath)) throw new L3GatewayException($"ip command not found at '{_options.IpCommandPath}'.");
            if (!File.Exists(_options.NftCommandPath)) throw new L3GatewayException($"nft command not found at '{_options.NftCommandPath}'.");
        }
        Directory.CreateDirectory(_options.StateDirectory);
        if (!OperatingSystem.IsWindows()) TrySetDirectoryMode(_options.StateDirectory);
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
            SetFault(null, ex);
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
            if (_state is L3GatewayBackendState.Stopped or L3GatewayBackendState.RolledBack && _journal is null && _ownedTun is null && _serverTun is null) { _lockStream?.Dispose(); _lockStream = null; }
        }
    }

    private void AcquireLock()
    {
        if (_lockStream is not null) return;
        string lockPath = Path.Combine(_options.StateDirectory, _options.LockFileName);
        try
        {
            var streamOptions = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            _lockStream = new FileStream(lockPath, streamOptions);
        }
        catch (IOException ex)
        {
            throw new L3GatewayException("Another gateway instance holds the state lock or the lock file is inaccessible: " + ex.Message, ex);
        }
    }

    private static void TrySetDirectoryMode(string directory)
    {
        if (OperatingSystem.IsWindows()) return;
        try { File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private string JournalPath => Path.Combine(_options.StateDirectory, _options.JournalFileName);

    private async Task RecoverIfNeededAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(JournalPath)) return;
        string json = await File.ReadAllTextAsync(JournalPath, cancellationToken).ConfigureAwait(false);
        L3GatewayJournal journal = L3GatewayJournal.Deserialize(json);
        if (!journal.Matches(_options))
            throw new L3GatewayException("An existing gateway journal belongs to different gateway options; restore the original configuration to recover it before changing settings.");
        _journal = journal;
        await RollbackOwnedAsync(journal, cancellationToken).ConfigureAwait(false);
        DeleteJournal();
        _journal = null;
        lock (_stateGate) { _state = L3GatewayBackendState.Stopped; _lastError = null; }
    }

    private async Task PreflightAsync(CancellationToken cancellationToken)
    {
        // Tools and egress state must be fully usable before any mutation.
        await CheckEgressAsync(cancellationToken).ConfigureAwait(false);
        await CheckTunAbsentAsync(cancellationToken).ConfigureAwait(false);
        L3CommandResult tables = await RunAsync(_options.NftCommandPath, ["list", "tables"], cancellationToken).ConfigureAwait(false);
        if (!tables.Succeeded) throw new L3GatewayException($"nft is unavailable: {Describe(tables)}");
        L3CommandResult table = await RunAsync(_options.NftCommandPath, ["list", "table", "inet", _options.NftTableName], cancellationToken).ConfigureAwait(false);
        if (table.Succeeded) throw new L3GatewayException($"nftables table 'inet {_options.NftTableName}' already exists; refusing to modify a foreign table.");
        // Only global sysctls exist before the TUN is created. Per-TUN controls are read, journaled and
        // applied after TUN creation in ApplyAsync (they vanish with the interface after a crash).
        foreach (string key in PlannedGlobalSysctlKeys())
        {
            try { _ = await _sysctl.ReadAsync(key, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                throw new L3GatewayException($"Required global sysctl '{key}' is not readable: {ex.Message}", ex);
            }
        }
        if (_options.HasIpv4) await CheckFamilyConflictsAsync(4, _options.LeaseOptions.Ipv4Pool!, cancellationToken).ConfigureAwait(false);
        if (_options.HasIpv6) await CheckFamilyConflictsAsync(6, _options.LeaseOptions.Ipv6Pool!, cancellationToken).ConfigureAwait(false);
        L3NftTablePlan plan = L3LinuxNftables.BuildPlan(_options, _egressMtu);
        // Kernel/nft feature probe (syntax and MSS-clamp support) with nft -c; this does not mutate state.
        await RunNftScriptAsync(plan.Script, checkOnly: true, cancellationToken).ConfigureAwait(false);
        lock (_stateGate) { _state = L3GatewayBackendState.Stopped; }
    }

    private async Task CheckEgressAsync(CancellationToken cancellationToken)
    {
        L3CommandResult link = await RunAsync(_options.IpCommandPath, ["link", "show", "dev", _options.EgressInterface], cancellationToken).ConfigureAwait(false);
        if (!link.Succeeded) throw new L3GatewayException($"Egress interface '{_options.EgressInterface}' is unavailable: {Describe(link)}");
        if (!TryParseLink(link.StandardOutput, out int mtu, out bool isUp, out bool down))
            throw new L3GatewayException($"Could not parse egress link state for '{_options.EgressInterface}': {Describe(link)}");
        if (!isUp || down) throw new L3GatewayException($"Egress interface '{_options.EgressInterface}' is not UP.");
        if (_options.HasIpv6 && mtu < 1280) throw new L3GatewayException($"Egress MTU {mtu} is below the IPv6 minimum 1280.");
        if (_options.HasIpv4 && mtu < 576) throw new L3GatewayException($"Egress MTU {mtu} is below the IPv4 minimum 576.");
        _egressMtu = mtu;
        int effective = Math.Min(_options.LeaseOptions.Mtu, mtu);
        if (_options.HasIpv4 && (effective - 40 is < 536 or > 1460)) throw new L3GatewayException("Computed IPv4 MSS clamp is outside 536..1460.");
        if (_options.HasIpv6 && (effective - 60 is < 1220 or > 1440)) throw new L3GatewayException("Computed IPv6 MSS clamp is outside 1220..1440.");

        // Egress must carry at least one usable address and a default route in every enabled family.
        var egressPrefixes = new List<(int Family, L3IpPrefix Prefix)>();
        foreach ((int family, bool enabled, bool v6) in new[] { (4, _options.HasIpv4, false), (6, _options.HasIpv6, true) })
        {
            if (!enabled) continue;
            L3CommandResult addr = await RunAsync(_options.IpCommandPath, [$"-{family}", "addr", "show", "dev", _options.EgressInterface], cancellationToken).ConfigureAwait(false);
            if (!addr.Succeeded) throw new L3GatewayException($"Could not read IPv{family} addresses of egress '{_options.EgressInterface}': {Describe(addr)}");
            List<(IPAddress Address, int PrefixLength)> addresses = ParseAddresses(addr.StandardOutput, v6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork);
            bool usable = false;
            foreach ((IPAddress address, int prefixLength) in addresses)
            {
                if (IsUsableEgressAddress(address)) usable = true;
                if (prefixLength > 0) egressPrefixes.Add((family, PrefixOf(address, prefixLength)));
            }
            if (!usable) throw new L3GatewayException($"Egress interface '{_options.EgressInterface}' has no usable IPv{family} address.");
            L3CommandResult defaults = await RunAsync(_options.IpCommandPath, [$"-{family}", "route", "show", "default"], cancellationToken).ConfigureAwait(false);
            if (!defaults.Succeeded || !HasDefaultRouteVia(defaults.StandardOutput, _options.EgressInterface))
                throw new L3GatewayException($"IPv{family} default route via egress '{_options.EgressInterface}' is missing: {Describe(defaults)}");
            // Any local host address inside the client pool would collide with leases or the gateway.
            L3CommandResult allLocal = await RunAsync(_options.IpCommandPath, [$"-{family}", "addr", "show"], cancellationToken).ConfigureAwait(false);
            if (!allLocal.Succeeded) throw new L3GatewayException($"Could not read local IPv{family} addresses: {Describe(allLocal)}");
            L3IpPrefix pool = family == 4 ? _options.LeaseOptions.Ipv4Pool! : _options.LeaseOptions.Ipv6Pool!;
            foreach ((IPAddress local, int _) in ParseAddresses(allLocal.StandardOutput, pool.Network.AddressFamily))
            {
                if (pool.Contains(local)) throw new L3GatewayException($"Lease pool {pool} overlaps local host address {local}.");
            }
        }
        L3IpPrefix? v4Pool = _options.HasIpv4 ? _options.LeaseOptions.Ipv4Pool : null;
        L3IpPrefix? v6Pool = _options.HasIpv6 ? _options.LeaseOptions.Ipv6Pool : null;
        foreach ((int family, L3IpPrefix egressPrefix) in egressPrefixes)
        {
            L3IpPrefix? pool = family == 4 ? v4Pool : v6Pool;
            if (pool is not null && PrefixesOverlap(pool, egressPrefix))
                throw new L3GatewayException($"Lease pool {pool} overlaps the egress subnet {egressPrefix}; routing/NAT would be ambiguous.");
        }
    }

    private async Task CheckTunAbsentAsync(CancellationToken cancellationToken)
    {
        L3CommandResult tun = await RunAsync(_options.IpCommandPath, ["link", "show", "dev", _options.TunName], cancellationToken).ConfigureAwait(false);
        if (tun.Succeeded) throw new L3GatewayException($"Interface '{_options.TunName}' already exists; refusing to take over a foreign TUN device.");
        string text = tun.StandardError + " " + tun.StandardOutput;
        if (!(text.Contains("does not exist", StringComparison.OrdinalIgnoreCase) || text.Contains("Cannot find device", StringComparison.OrdinalIgnoreCase) || text.Contains("No such device", StringComparison.OrdinalIgnoreCase)))
            throw new L3GatewayException($"Could not prove that interface '{_options.TunName}' is absent: {Describe(tun)}");
    }

    private async Task CheckFamilyConflictsAsync(int family, L3IpPrefix pool, CancellationToken cancellationToken)
    {
        // A dedicated priority must be completely free; any rule at that priority is foreign, regardless of selector.
        L3CommandResult rules = await RunAsync(_options.IpCommandPath, [$"-{family}", "rule", "show"], cancellationToken).ConfigureAwait(false);
        if (!rules.Succeeded) throw new L3GatewayException($"Could not read IPv{family} policy rules: {Describe(rules)}");
        if (ContainsPriority(rules.StandardOutput, _options.RulePriority))
            throw new L3GatewayException($"IPv{family} rule priority {_options.RulePriority} is already in use; refusing to collide with a foreign rule.");
        L3CommandResult routes = await RunAsync(_options.IpCommandPath, [$"-{family}", "route", "show", "table", _options.RouteTable.ToString(CultureInfo.InvariantCulture)], cancellationToken).ConfigureAwait(false);
        // iproute2 exits 2 with "FIB table does not exist" for a table that has never been created; that is the
        // normal fresh-host state, not a read failure. Any other non-zero exit must still fail closed.
        if (!routes.Succeeded && !IsMissingRouteTable(routes))
            throw new L3GatewayException($"Could not read IPv{family} routing table {_options.RouteTable}: {Describe(routes)}");
        if (routes.Succeeded && !string.IsNullOrWhiteSpace(routes.StandardOutput))
            throw new L3GatewayException($"IPv{family} routing table {_options.RouteTable} is not empty; refusing to reuse a foreign table.");
        _ = pool;
    }

    private IEnumerable<string> PlannedGlobalSysctlKeys()
    {
        if (_options.HasIpv4) yield return "net.ipv4.ip_forward";
        if (_options.HasIpv6) yield return "net.ipv6.conf.all.forwarding";
    }

    private IEnumerable<(string Key, string Value)> PlannedSysctls()
    {
        if (_options.HasIpv4)
        {
            yield return ("net.ipv4.ip_forward", "1");
            yield return ($"net.ipv4.conf.{_options.TunName}.rp_filter", "2");
        }
        if (_options.HasIpv6)
        {
            yield return ("net.ipv6.conf.all.forwarding", "1");
            yield return ($"net.ipv6.conf.{_options.TunName}.accept_ra", "0");
            yield return ($"net.ipv6.conf.{_options.TunName}.autoconf", "0");
        }
        else
        {
            yield return ($"net.ipv4.conf.{_options.TunName}.disable_ipv6", "1");
        }
    }

    private async Task ApplyAsync(CancellationToken cancellationToken)
    {
        L3NftTablePlan plan;
        try { plan = L3LinuxNftables.BuildPlan(_options, _egressMtu); }
        catch (Exception ex) when (ex is not L3GatewayException) { throw new L3GatewayException("nftables plan is invalid: " + ex.Message, ex); }
        L3GatewayJournal journal = L3GatewayJournal.Create(_options, _egressMtu);
        _journal = journal;
        SaveJournal(journal);
        try
        {
            ITunDevice inner = _openTun(_options.TunName);
            _ownedTun = inner;
            string actualName = inner.InterfaceName ?? _options.TunName;
            if (!string.Equals(actualName, _options.TunName, StringComparison.Ordinal))
                throw new L3GatewayException($"Opened TUN reports name '{actualName}', expected '{_options.TunName}'.");
            _serverTun = new L3PlatformTunDevice(inner, actualName, _options.LeaseOptions.Mtu, ownsInner: false);

            await RunCheckedAsync(_options.IpCommandPath, ["link", "set", "dev", _options.TunName, "mtu", _options.LeaseOptions.Mtu.ToString(CultureInfo.InvariantCulture), "up"], cancellationToken).ConfigureAwait(false);
            if (_options.HasIpv4)
            {
                await AddAddressAsync(4, _options.LeaseOptions.Ipv4Gateway!, 32, cancellationToken).ConfigureAwait(false);
                await AddAddressAsync(4, _options.LeaseOptions.Ipv4Pool!.Network, _options.LeaseOptions.Ipv4Pool.PrefixLength, cancellationToken).ConfigureAwait(false);
            }
            if (_options.HasIpv6)
            {
                await AddAddressAsync(6, _options.LeaseOptions.Ipv6Gateway!, 128, cancellationToken).ConfigureAwait(false);
                await AddAddressAsync(6, _options.LeaseOptions.Ipv6Pool!.Network, _options.LeaseOptions.Ipv6Pool.PrefixLength, cancellationToken).ConfigureAwait(false);
            }

            // Per-TUN sysctls are read only now that the interface (and its /proc/sys directory) exists.
            foreach ((string key, string value) in PlannedSysctls())
                await ApplySysctlAsync(journal, key, value, cancellationToken).ConfigureAwait(false);

            if (_options.HasIpv4) await AddRouteAndRuleAsync(4, _options.LeaseOptions.Ipv4Pool!, cancellationToken).ConfigureAwait(false);
            if (_options.HasIpv6) await AddRouteAndRuleAsync(6, _options.LeaseOptions.Ipv6Pool!, cancellationToken).ConfigureAwait(false);

            await RunNftScriptAsync(plan.Script, checkOnly: false, cancellationToken).ConfigureAwait(false);

            // Startup hygiene: no stale conntrack state for pool addresses may survive into a new listener.
            if (_options.HasIpv4 && !await _conntrack.ClearPoolAsync(_options.LeaseOptions.Ipv4Pool!, cancellationToken).ConfigureAwait(false))
                throw new L3GatewayException("Could not clear stale IPv4 conntrack entries for the lease pool.");
            if (_options.HasIpv6 && !await _conntrack.ClearPoolAsync(_options.LeaseOptions.Ipv6Pool!, cancellationToken).ConfigureAwait(false))
                throw new L3GatewayException("Could not clear stale IPv6 conntrack entries for the lease pool.");

            await VerifyAppliedAsync(journal, plan, cancellationToken).ConfigureAwait(false);
            lock (_stateGate) { _state = L3GatewayBackendState.Running; _lastError = null; }
        }
        catch (Exception ex)
        {
            _lastError = ex.Message;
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

    private async Task AddAddressAsync(int family, IPAddress address, int prefixLength, CancellationToken cancellationToken)
    {
        await RunCheckedAsync(_options.IpCommandPath, [$"-{family}", "addr", "add", address.ToString() + "/" + prefixLength.ToString(CultureInfo.InvariantCulture), "dev", _options.TunName], cancellationToken).ConfigureAwait(false);
    }

    private async Task ApplySysctlAsync(L3GatewayJournal journal, string key, string value, CancellationToken cancellationToken)
    {
        string original = await _sysctl.ReadAsync(key, cancellationToken).ConfigureAwait(false);
        if (!IsNumeric(original)) throw new L3GatewayException($"Sysctl '{key}' returned a non-numeric value.");
        journal.Sysctls.Add(new L3SysctlJournalEntry { Key = key, Original = original, Applied = value });
        journal.UpdatedAtUtc = DateTimeOffset.UtcNow;
        SaveJournal(journal);
        if (!string.Equals(original, value, StringComparison.Ordinal)) await _sysctl.WriteAsync(key, value, cancellationToken).ConfigureAwait(false);
        string actual = await _sysctl.ReadAsync(key, cancellationToken).ConfigureAwait(false);
        if (!string.Equals(actual, value, StringComparison.Ordinal)) throw new L3GatewayException($"Sysctl '{key}' did not take the value '{value}' (read '{actual}').");
    }

    private async Task AddRouteAndRuleAsync(int family, L3IpPrefix pool, CancellationToken cancellationToken)
    {
        string poolText = pool.ToString();
        string table = _options.RouteTable.ToString(CultureInfo.InvariantCulture);
        await RunCheckedAsync(_options.IpCommandPath, [$"-{family}", "route", "add", poolText, "dev", _options.TunName, "table", table], cancellationToken).ConfigureAwait(false);
        await RunCheckedAsync(_options.IpCommandPath, [$"-{family}", "rule", "add", "priority", _options.RulePriority.ToString(CultureInfo.InvariantCulture), "to", poolText, "lookup", table], cancellationToken).ConfigureAwait(false);
    }

    private async Task RunNftScriptAsync(string script, bool checkOnly, CancellationToken cancellationToken)
    {
        string scriptPath = Path.Combine(_options.StateDirectory, $"nft-{Guid.NewGuid():N}.nft");
        var streamOptions = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        try
        {
            await using (var stream = new FileStream(scriptPath, streamOptions))
            {
                byte[] bytes = System.Text.Encoding.UTF8.GetBytes(script);
                await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
            string[] arguments = checkOnly ? ["-c", "-f", scriptPath] : ["-f", scriptPath];
            L3CommandResult result = await RunAsync(_options.NftCommandPath, arguments, cancellationToken).ConfigureAwait(false);
            if (!result.Succeeded)
                throw new L3GatewayException(checkOnly ? "nftables feature probe (nft -c -f) failed: " + Describe(result) : "nftables apply failed: " + Describe(result));
        }
        finally
        {
            try { File.Delete(scriptPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private async Task VerifyAppliedAsync(L3GatewayJournal journal, L3NftTablePlan plan, CancellationToken cancellationToken)
    {
        foreach ((string key, string value) in PlannedSysctls())
        {
            string actual = await _sysctl.ReadAsync(key, cancellationToken).ConfigureAwait(false);
            if (!string.Equals(actual, value, StringComparison.Ordinal)) throw new L3GatewayException($"Sysctl verification failed for '{key}': expected '{value}', read '{actual}'.");
        }
        L3CommandResult link = await RunAsync(_options.IpCommandPath, ["link", "show", "dev", _options.TunName], cancellationToken).ConfigureAwait(false);
        if (!link.Succeeded || !TryParseLink(link.StandardOutput, out int linkMtu, out bool linkUp, out bool linkDown) || !linkUp || linkDown || linkMtu != _options.LeaseOptions.Mtu)
            throw new L3GatewayException("TUN link verification failed: " + Describe(link));
        if (_options.HasIpv4) await VerifyFamilyAsync(4, _options.LeaseOptions.Ipv4Pool!, _options.LeaseOptions.Ipv4Gateway!, cancellationToken).ConfigureAwait(false);
        if (_options.HasIpv6) await VerifyFamilyAsync(6, _options.LeaseOptions.Ipv6Pool!, _options.LeaseOptions.Ipv6Gateway!, cancellationToken).ConfigureAwait(false);
        await VerifyNftAsync(plan, cancellationToken).ConfigureAwait(false);
        _ = journal;
    }

    private async Task VerifyFamilyAsync(int family, L3IpPrefix pool, IPAddress gateway, CancellationToken cancellationToken)
    {
        L3CommandResult tunAddresses = await RunAsync(_options.IpCommandPath, [$"-{family}", "addr", "show", "dev", _options.TunName], cancellationToken).ConfigureAwait(false);
        if (!tunAddresses.Succeeded)
            throw new L3GatewayException($"IPv{family} TUN address verification failed: {Describe(tunAddresses)}");
        string gatewayToken = gateway.ToString() + (family == 4 ? "/32" : "/128");
        bool hasGateway = false;
        bool hasPool = false;
        foreach (string token in tunAddresses.StandardOutput.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            if (token == gatewayToken) hasGateway = true;
            if (token == pool.ToString()) hasPool = true;
        }
        if (!hasGateway || !hasPool) throw new L3GatewayException($"IPv{family} TUN is missing the gateway or pool address.");
        string table = _options.RouteTable.ToString(CultureInfo.InvariantCulture);
        L3CommandResult route = await RunAsync(_options.IpCommandPath, [$"-{family}", "route", "show", "table", table], cancellationToken).ConfigureAwait(false);
        List<string> routes = ParseNonEmptyLines(route.StandardOutput);
        if (!route.Succeeded || routes.Count != 1 || !RouteLineMatchesOwned(routes[0], pool.ToString(), _options.TunName))
            throw new L3GatewayException($"IPv{family} pool route verification failed: {Describe(route)}");
        L3CommandResult rule = await RunAsync(_options.IpCommandPath, [$"-{family}", "rule", "show"], cancellationToken).ConfigureAwait(false);
        if (!rule.Succeeded || !ContainsRule(rule.StandardOutput, _options.RulePriority, _options.RouteTable, pool.ToString()) || CountPriorityRules(rule.StandardOutput, _options.RulePriority) != 1)
            throw new L3GatewayException($"IPv{family} policy rule verification failed: {Describe(rule)}");
    }

    private async Task VerifyNftAsync(L3NftTablePlan plan, CancellationToken cancellationToken)
    {
        L3CommandResult nft = await RunAsync(_options.NftCommandPath, ["-j", "list", "table", "inet", _options.NftTableName], cancellationToken).ConfigureAwait(false);
        if (!nft.Succeeded) throw new L3GatewayException("nftables readback failed: " + Describe(nft));
        try
        {
            using JsonDocument document = JsonDocument.Parse(nft.StandardOutput);
            if (!document.RootElement.TryGetProperty("nftables", out JsonElement items) || items.ValueKind != JsonValueKind.Array) throw new L3GatewayException("nftables readback has no nftables array.");
            int tables = 0;
            var chains = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            var rules = new Dictionary<string, List<JsonElement>>(StringComparer.Ordinal) { ["input"] = [], ["forward"] = [], ["postrouting"] = [] };
            foreach (JsonElement item in items.EnumerateArray())
            {
                if (item.TryGetProperty("table", out JsonElement table))
                {
                    if (table.GetProperty("family").GetString() != "inet" || table.GetProperty("name").GetString() != _options.NftTableName) throw new L3GatewayException("nftables readback contains a foreign table.");
                    tables++;
                }
                else if (item.TryGetProperty("chain", out JsonElement chain))
                {
                    if (chain.GetProperty("family").GetString() != "inet" || chain.GetProperty("table").GetString() != _options.NftTableName) throw new L3GatewayException("nftables readback chain belongs to another table.");
                    string name = chain.GetProperty("name").GetString() ?? string.Empty;
                    if (!chains.TryAdd(name, chain)) throw new L3GatewayException("nftables readback contains a duplicate chain.");
                }
                else if (item.TryGetProperty("rule", out JsonElement rule))
                {
                    if (rule.GetProperty("family").GetString() != "inet" || rule.GetProperty("table").GetString() != _options.NftTableName) throw new L3GatewayException("nftables readback rule belongs to another table.");
                    string chainName = rule.GetProperty("chain").GetString() ?? string.Empty;
                    if (!rules.TryGetValue(chainName, out List<JsonElement>? list)) throw new L3GatewayException("nftables readback contains an unexpected chain rule.");
                    list.Add(rule);
                }
                else if (!item.TryGetProperty("metainfo", out _))
                {
                    throw new L3GatewayException("nftables readback contains an unexpected object.");
                }
            }
            if (tables != 1 || chains.Count != 3) throw new L3GatewayException("nftables readback is missing the owned table or chains.");
            VerifyChain(chains, "input", "filter", "input", 0);
            VerifyChain(chains, "forward", "filter", "forward", 0);
            VerifyChain(chains, "postrouting", "nat", "postrouting", 100);
            VerifyRules(rules["input"], plan.InputRuleTags, "input", 0, plan.InputRuleTags.Count, 0, 0);
            VerifyRules(rules["forward"], plan.ForwardRuleTags, "forward", plan.ForwardAcceptCount, plan.ForwardDropCount, plan.ForwardMssCount, 0);
            VerifyRules(rules["postrouting"], plan.PostroutingRuleTags, "postrouting", 0, 0, 0, plan.PostroutingMasqueradeCount);
            var mssValues = new List<int>();
            foreach (JsonElement rule in rules["forward"])
            {
                foreach (JsonElement expr in rule.GetProperty("expr").EnumerateArray())
                {
                    if (expr.ValueKind == JsonValueKind.Object && expr.TryGetProperty("mangle", out JsonElement mangle) && mangle.TryGetProperty("value", out JsonElement value) && value.TryGetInt32(out int mss)) mssValues.Add(mss);
                }
            }
            var expectedMss = new List<int>();
            if (plan.Ipv4Mss is { } m4) { expectedMss.Add(m4); expectedMss.Add(m4); }
            if (plan.Ipv6Mss is { } m6) { expectedMss.Add(m6); expectedMss.Add(m6); }
            mssValues.Sort(); expectedMss.Sort();
            if (!mssValues.SequenceEqual(expectedMss)) throw new L3GatewayException("nftables readback MSS clamp values do not match the calculated MTU clamps.");
        }
        catch (JsonException ex) { throw new L3GatewayException("nftables JSON readback is malformed: " + ex.Message, ex); }
        catch (KeyNotFoundException ex) { throw new L3GatewayException("nftables JSON readback is missing a field: " + ex.Message, ex); }
        catch (InvalidOperationException ex) { throw new L3GatewayException("nftables JSON readback has an unexpected shape: " + ex.Message, ex); }
    }

    private void VerifyChain(Dictionary<string, JsonElement> chains, string name, string type, string hook, int priority)
    {
        if (!chains.TryGetValue(name, out JsonElement chain) || chain.GetProperty("type").GetString() != type || chain.GetProperty("hook").GetString() != hook || chain.GetProperty("policy").GetString() != "accept")
            throw new L3GatewayException($"nftables chain '{name}' has an unexpected type, hook or policy.");
        JsonElement prio = chain.GetProperty("prio");
        bool prioOk = prio.ValueKind == JsonValueKind.Number ? prio.GetInt32() == priority : prio.ValueKind == JsonValueKind.String && prio.GetString() == priority.ToString(CultureInfo.InvariantCulture);
        if (!prioOk) throw new L3GatewayException($"nftables chain '{name}' has an unexpected priority.");
    }

    private static void VerifyRules(List<JsonElement> rules, IReadOnlyList<string> expectedTags, string chain, int accepts, int drops, int mangles, int masquerades)
    {
        if (rules.Count != expectedTags.Count) throw new L3GatewayException($"nftables chain '{chain}' rule count mismatch: expected {expectedTags.Count}, read {rules.Count}.");
        int acceptCount = 0, dropCount = 0, mangleCount = 0, masqueradeCount = 0;
        for (int i = 0; i < rules.Count; i++)
        {
            JsonElement rule = rules[i];
            if (!rule.TryGetProperty("comment", out JsonElement comment) || comment.GetString() != expectedTags[i])
                throw new L3GatewayException($"nftables chain '{chain}' rule manifest mismatch at index {i}.");
            if (!rule.TryGetProperty("expr", out JsonElement expr) || expr.ValueKind != JsonValueKind.Array || expr.GetArrayLength() == 0)
                throw new L3GatewayException($"nftables chain '{chain}' rule {i} has no expressions.");
            foreach (JsonElement expression in expr.EnumerateArray())
            {
                if (expression.ValueKind != JsonValueKind.Object) continue;
                foreach (JsonProperty property in expression.EnumerateObject())
                {
                    switch (property.Name)
                    {
                        case "accept": acceptCount++; break;
                        case "drop": dropCount++; break;
                        case "mangle": mangleCount++; break;
                        case "masquerade": masqueradeCount++; break;
                    }
                }
            }
        }
        if (acceptCount != accepts || dropCount != drops || mangleCount != mangles || masqueradeCount != masquerades)
            throw new L3GatewayException($"nftables chain '{chain}' verdict counts do not match the plan (accept {acceptCount}/{accepts}, drop {dropCount}/{drops}, mangle {mangleCount}/{mangles}, masquerade {masqueradeCount}/{masquerades}).");
    }

    /// <summary>Stops the gateway and removes all owned kernel state. Returns false if rollback failed; the journal then stays for recovery.</summary>
    public async ValueTask<bool> RollbackAsync(CancellationToken cancellationToken = default)
    {
        L3GatewayJournal? journal;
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
            lock (_stateGate) { _journal = null; _state = L3GatewayBackendState.RolledBack; _lastError = null; }
            return true;
        }
        catch (Exception ex)
        {
            lock (_stateGate) { _state = L3GatewayBackendState.Faulted; _lastError = ex.Message; }
            return false;
        }
    }

    private async Task RollbackOwnedAsync(L3GatewayJournal journal, CancellationToken cancellationToken)
    {
        var failures = new List<string>();
        async Task TryAsync(string what, Func<Task> action)
        {
            try { await action().ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested) { failures.Add(what + ": " + ex.Message); }
        }

        // 1. nftables table (only the recorded named table).
        await TryAsync("nftables", async () =>
        {
            L3CommandResult tables = await RunAsync(_options.NftCommandPath, ["list", "tables"], cancellationToken).ConfigureAwait(false);
            if (!tables.Succeeded) throw new L3GatewayException("nft list tables failed: " + Describe(tables));
            string tablePrefix = "table inet " + journal.NftTableName;
            if (!ContainsExactLinePrefix(tables.StandardOutput, tablePrefix)) return;
            L3CommandResult deleted = await RunAsync(_options.NftCommandPath, ["delete", "table", "inet", journal.NftTableName], cancellationToken).ConfigureAwait(false);
            if (!deleted.Succeeded) throw new L3GatewayException("nft delete failed: " + Describe(deleted));
            L3CommandResult after = await RunAsync(_options.NftCommandPath, ["list", "tables"], cancellationToken).ConfigureAwait(false);
            if (!after.Succeeded || ContainsExactLinePrefix(after.StandardOutput, tablePrefix)) throw new L3GatewayException("nft table still present after delete or verification failed.");
        }).ConfigureAwait(false);

        // 2. Delete only the recorded rule/route identities; never flush an entire table.
        if ((journal.EnabledFamilies & L3AddressFamilies.IPv4) != 0)
            await TryAsync("IPv4 rule/route", () => RemoveRuleAndRouteAsync(4, journal.Ipv4Pool!, journal.TunName, journal.RulePriority, journal.RouteTable, cancellationToken)).ConfigureAwait(false);
        if ((journal.EnabledFamilies & L3AddressFamilies.IPv6) != 0)
            await TryAsync("IPv6 rule/route", () => RemoveRuleAndRouteAsync(6, journal.Ipv6Pool!, journal.TunName, journal.RulePriority, journal.RouteTable, cancellationToken)).ConfigureAwait(false);

        // 3. Restore only sysctls recorded in the journal. Per-TUN entries whose interface vanished in a
        // crash are already gone with the interface and must not block recovery of globals.
        foreach (L3SysctlJournalEntry entry in journal.Sysctls)
        {
            await TryAsync("sysctl " + entry.Key, async () =>
            {
                string current;
                try { current = await _sysctl.ReadAsync(entry.Key, cancellationToken).ConfigureAwait(false); }
                catch (Exception ex) when (journal.IsPerTunSysctl(entry.Key) && ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    return;
                }
                if (string.Equals(current, entry.Original, StringComparison.Ordinal)) return;
                if (!string.Equals(current, entry.Applied, StringComparison.Ordinal))
                    throw new L3GatewayException($"current value '{current}' is neither the original '{entry.Original}' nor the applied '{entry.Applied}'");
                await _sysctl.WriteAsync(entry.Key, entry.Original, cancellationToken).ConfigureAwait(false);
                string restored = await _sysctl.ReadAsync(entry.Key, cancellationToken).ConfigureAwait(false);
                if (!string.Equals(restored, entry.Original, StringComparison.Ordinal)) throw new L3GatewayException($"restore readback '{restored}' != original '{entry.Original}'");
            }).ConfigureAwait(false);
        }

        // 4. Close the TUN device (interface disappears once no handle remains). Keep the reference if
        // dispose fails so a later rollback attempt can retry the close.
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

        if (failures.Count > 0) throw new L3GatewayException("Rollback failed; journal retained. " + string.Join(" | ", failures));
    }

    private async Task RemoveRuleAndRouteAsync(int family, string pool, string tunName, int priority, int tableNumber, CancellationToken cancellationToken)
    {
        string table = tableNumber.ToString(CultureInfo.InvariantCulture);
        L3CommandResult rules = await RunAsync(_options.IpCommandPath, [$"-{family}", "rule", "show"], cancellationToken).ConfigureAwait(false);
        if (!rules.Succeeded) throw new L3GatewayException("ip rule show failed: " + Describe(rules));
        if (ContainsRule(rules.StandardOutput, priority, tableNumber, pool))
        {
            L3CommandResult deleted = await RunAsync(_options.IpCommandPath, [$"-{family}", "rule", "del", "priority", priority.ToString(CultureInfo.InvariantCulture), "to", pool, "lookup", table], cancellationToken).ConfigureAwait(false);
            if (!deleted.Succeeded) throw new L3GatewayException("ip rule del failed: " + Describe(deleted));
            L3CommandResult after = await RunAsync(_options.IpCommandPath, [$"-{family}", "rule", "show"], cancellationToken).ConfigureAwait(false);
            if (!after.Succeeded || ContainsRule(after.StandardOutput, priority, tableNumber, pool)) throw new L3GatewayException("policy rule still present after delete or verification failed.");
        }
        L3CommandResult routes = await RunAsync(_options.IpCommandPath, [$"-{family}", "route", "show", "table", table], cancellationToken).ConfigureAwait(false);
        // A fresh namespace has never allocated this FIB table, so even reading it fails with iproute2's exact
        // "FIB table does not exist" error. That is an empty owned table; any other read failure stays fatal.
        if (!routes.Succeeded && !IsMissingRouteTable(routes)) throw new L3GatewayException("ip route show table failed: " + Describe(routes));
        List<string> poolRoutes = routes.Succeeded ? ParseNonEmptyLines(routes.StandardOutput).Where(line => RouteLineStartsWithPool(line, pool)).ToList() : [];
        if (poolRoutes.Count > 0)
        {
            if (!poolRoutes.Any(line => RouteLineMatchesOwned(line, pool, tunName)))
                throw new L3GatewayException($"Owned route for {pool} is missing but a foreign/unknown route occupies the same prefix in table {table}; refusing to delete it.");
            L3CommandResult deleted = await RunAsync(_options.IpCommandPath, [$"-{family}", "route", "del", pool, "dev", tunName, "table", table], cancellationToken).ConfigureAwait(false);
            if (!deleted.Succeeded) throw new L3GatewayException("ip route del failed: " + Describe(deleted));
            L3CommandResult after = await RunAsync(_options.IpCommandPath, [$"-{family}", "route", "show", "table", table], cancellationToken).ConfigureAwait(false);
            if (!after.Succeeded || ParseNonEmptyLines(after.StandardOutput).Any(line => RouteLineStartsWithPool(line, pool)))
                throw new L3GatewayException("owned route for " + pool + " still present after delete or verification failed.");
        }
    }

    /// <summary>Per-lease cleanup hook: removes kernel conntrack entries for the lease's assigned families only. Any failure returns false, quarantining the lease.</summary>
    public async ValueTask<bool> ClearLeaseAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken = default)
    {
        if (State != L3GatewayBackendState.Running) return false;
        if (!L3AddressFamilies.IsValidMask(lease.FamilyMask)) return false;
        if (lease.State == L3LeaseState.Reserved) return true; // never active: no kernel state was created
        if (lease.State is not (L3LeaseState.Active or L3LeaseState.Revoking or L3LeaseState.Flushing)) return false;
        bool hasV4 = (lease.FamilyMask & L3AddressFamilies.IPv4) != 0;
        bool hasV6 = (lease.FamilyMask & L3AddressFamilies.IPv6) != 0;
        // Validate every enabled family before invoking cleanup, so a malformed dual-stack snapshot
        // cannot partially clear one family and then report failure (and reuse the first address).
        if (hasV4 && (lease.Ipv4Address is null || lease.Ipv4Address.AddressFamily != AddressFamily.InterNetwork || lease.Ipv4Address.Equals(IPAddress.Any) || !_options.LeaseOptions.Ipv4Pool!.Contains(lease.Ipv4Address))) return false;
        if (hasV6 && (lease.Ipv6Address is null || lease.Ipv6Address.AddressFamily != AddressFamily.InterNetworkV6 || lease.Ipv6Address.Equals(IPAddress.IPv6Any) || !_options.LeaseOptions.Ipv6Pool!.Contains(lease.Ipv6Address))) return false;
        bool ok = true;
        if (hasV4) ok &= await _conntrack.ClearAddressAsync(lease.Ipv4Address!, cancellationToken).ConfigureAwait(false);
        if (hasV6) ok &= await _conntrack.ClearAddressAsync(lease.Ipv6Address!, cancellationToken).ConfigureAwait(false);
        return ok;
    }

    private async Task<L3CommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        return await _runner.RunAsync(executable, arguments, cancellationToken).ConfigureAwait(false);
    }

    private async Task RunCheckedAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        L3CommandResult result = await RunAsync(executable, arguments, cancellationToken).ConfigureAwait(false);
        if (!result.Succeeded) throw new L3GatewayException($"'{executable} {string.Join(' ', arguments)}' failed ({result.ExitCode}): {Describe(result)}");
    }

    private static string Describe(L3CommandResult result)
    {
        string text = (result.StandardError + " " + result.StandardOutput).Trim();
        if (text.Length > 512) text = text[..512];
        return $"exit {result.ExitCode}: {text}";
    }

    private static bool IsMissingRouteTable(L3CommandResult result)
    {
        string text = result.StandardError + " " + result.StandardOutput;
        return text.Contains("FIB table does not exist", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsNumeric(string value) => value.Length is > 0 and <= 16 && value.All(char.IsAsciiDigit);

    private static bool ContainsExactLinePrefix(string output, string prefix)
    {
        return output.Split('\n').Any(line => line.Trim().StartsWith(prefix, StringComparison.Ordinal) && (line.Trim().Length == prefix.Length || char.IsWhiteSpace(line.Trim()[prefix.Length])));
    }

    private static List<string> ParseNonEmptyLines(string output) => output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Where(static line => line.Length > 0).ToList();

    private static bool RouteLineStartsWithPool(string line, string pool)
    {
        return line == pool || line.StartsWith(pool + " ", StringComparison.Ordinal) || line.StartsWith(pool + "\t", StringComparison.Ordinal);
    }

    private static bool RouteLineMatchesOwned(string line, string pool, string tunName)
    {
        if (!RouteLineStartsWithPool(line, pool)) return false;
        string[] tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i + 1 < tokens.Length; i++)
        {
            if (tokens[i] == "dev" && tokens[i + 1] == tunName) return true;
        }
        return false;
    }

    /// <summary>True when any rule line has our priority; used by preflight because a dedicated priority must be completely free.</summary>
    internal static bool ContainsPriority(string output, int priority)
    {
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.Trim();
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;
            if (int.TryParse(line[..colon], NumberStyles.None, CultureInfo.InvariantCulture, out int value) && value == priority) return true;
        }
        return false;
    }

    internal static int CountPriorityRules(string output, int priority)
    {
        int count = 0;
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.Trim();
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;
            if (int.TryParse(line[..colon], NumberStyles.None, CultureInfo.InvariantCulture, out int value) && value == priority) count++;
        }
        return count;
    }

    /// <summary>True only when a rule has our priority, our 'to pool' selector and our lookup table; foreign rules are never treated as ours.</summary>
    internal static bool ContainsRule(string output, int priority, int table, string pool)
    {
        string tableText = table.ToString(CultureInfo.InvariantCulture);
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.Trim();
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;
            if (!int.TryParse(line[..colon], NumberStyles.None, CultureInfo.InvariantCulture, out int value) || value != priority) continue;
            string[] tokens = line[(colon + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            bool rightPool = false;
            bool rightTable = false;
            for (int i = 0; i + 1 < tokens.Length; i++)
            {
                if (tokens[i] == "to" && tokens[i + 1] == pool) rightPool = true;
                if (tokens[i] == "lookup" && tokens[i + 1] == tableText) rightTable = true;
            }
            if (rightPool && rightTable) return true;
        }
        return false;
    }

    private static bool TryParseLink(string output, out int mtu, out bool isUp, out bool isDown)
    {
        mtu = 0; isUp = false; isDown = false;
        string line = ParseNonEmptyLines(output).FirstOrDefault() ?? string.Empty;
        string[] tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        int l = line.IndexOf('<'), r = l >= 0 ? line.IndexOf('>', l + 1) : -1;
        if (l >= 0 && r > l)
        {
            string[] flags = line[(l + 1)..r].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            isUp = flags.Contains("UP", StringComparer.Ordinal) && !flags.Contains("NO-CARRIER", StringComparer.Ordinal);
        }
        for (int i = 0; i + 1 < tokens.Length; i++)
        {
            if (tokens[i] == "mtu" && int.TryParse(tokens[i + 1], NumberStyles.None, CultureInfo.InvariantCulture, out int parsed)) mtu = parsed;
            if (tokens[i] == "state") isDown = tokens[i + 1] == "DOWN";
        }
        return mtu > 0;
    }

    private static List<(IPAddress Address, int PrefixLength)> ParseAddresses(string output, AddressFamily family)
    {
        var result = new List<(IPAddress, int)>();
        string wanted = family == AddressFamily.InterNetwork ? "inet" : "inet6";
        foreach (string line in ParseNonEmptyLines(output))
        {
            string[] tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i + 1 < tokens.Length; i++)
            {
                if (tokens[i] != wanted) continue;
                string[] parts = tokens[i + 1].Split('/');
                if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out IPAddress? address) || address.AddressFamily != family || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int prefixLength)) continue;
                int max = family == AddressFamily.InterNetwork ? 32 : 128;
                if (prefixLength <= max) result.Add((address, prefixLength));
            }
        }
        return result;
    }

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

    private static bool HasDefaultRouteVia(string output, string egress)
    {
        foreach (string line in ParseNonEmptyLines(output))
        {
            string[] tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0 || tokens[0] != "default") continue;
            for (int i = 0; i + 1 < tokens.Length; i++)
            {
                if (tokens[i] == "dev" && tokens[i + 1] == egress) return true;
            }
        }
        return false;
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

    private void SaveJournal(L3GatewayJournal journal)
    {
        journal.UpdatedAtUtc = DateTimeOffset.UtcNow;
        string json = JsonSerializer.Serialize(journal);
        string temp = JournalPath + ".tmp";
        var streamOptions = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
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

    private void SetFault(L3GatewayJournal? journal, Exception ex)
    {
        lock (_stateGate) { _state = L3GatewayBackendState.Faulted; _lastError = ex.Message; }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        if (State is L3GatewayBackendState.Running or L3GatewayBackendState.Faulted)
        {
            await RollbackAsync(CancellationToken.None).ConfigureAwait(false);
        }
        ITunDevice? tun = Interlocked.Exchange(ref _ownedTun, null);
        if (tun is not null)
        {
            try { await tun.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        _lockStream?.Dispose();
        _lockStream = null;
        _serverTun = null;
    }
}
