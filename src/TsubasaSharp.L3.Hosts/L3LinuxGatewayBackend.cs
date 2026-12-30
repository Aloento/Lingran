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
/// a dedicated ip-rule priority, an owned nftables inet table (forwarding, allowlist, anti-spoof, NAT, MSS clamp)
/// and the forwarding sysctls it changed. Every owned change is journaled before/after it is applied so rollback and
/// crash recovery touch only objects this backend created. Failures during rollback keep the journal and fault closed.
/// </summary>
public sealed class L3LinuxGatewayBackend : IAsyncDisposable, IL3LeaseCleaner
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
    }

    private async Task PreflightAsync(CancellationToken cancellationToken)
    {
        // Tools must function (not just exist): permission errors surface before any mutation.
        L3CommandResult egress = await RunAsync(_options.IpCommandPath, ["link", "show", "dev", _options.EgressInterface], cancellationToken).ConfigureAwait(false);
        if (!egress.Succeeded) throw new L3GatewayException($"Egress interface '{_options.EgressInterface}' is unavailable: {Describe(egress)}");
        L3CommandResult tun = await RunAsync(_options.IpCommandPath, ["link", "show", "dev", _options.TunName], cancellationToken).ConfigureAwait(false);
        if (tun.Succeeded) throw new L3GatewayException($"Interface '{_options.TunName}' already exists; refusing to take over a foreign TUN device.");
        L3CommandResult tables = await RunAsync(_options.NftCommandPath, ["list", "tables"], cancellationToken).ConfigureAwait(false);
        if (!tables.Succeeded) throw new L3GatewayException($"nft is unavailable: {Describe(tables)}");
        L3CommandResult table = await RunAsync(_options.NftCommandPath, ["list", "table", "inet", _options.NftTableName], cancellationToken).ConfigureAwait(false);
        if (table.Succeeded) throw new L3GatewayException($"nftables table 'inet {_options.NftTableName}' already exists; refusing to modify a foreign table.");
        if (_options.HasIpv4) await CheckFamilyConflictsAsync(4, _options.LeaseOptions.Ipv4Pool!, cancellationToken).ConfigureAwait(false);
        if (_options.HasIpv6) await CheckFamilyConflictsAsync(6, _options.LeaseOptions.Ipv6Pool!, cancellationToken).ConfigureAwait(false);
        foreach (string key in PlannedSysctlKeys())
        {
            try { _ = await _sysctl.ReadAsync(key, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                throw new L3GatewayException($"Required sysctl '{key}' is not readable: {ex.Message}", ex);
            }
        }
        lock (_stateGate) { _state = L3GatewayBackendState.Stopped; } // still idle but lock is held
    }

    private async Task CheckFamilyConflictsAsync(int family, L3IpPrefix pool, CancellationToken cancellationToken)
    {
        L3CommandResult rules = await RunAsync(_options.IpCommandPath, [$"-{family}", "rule", "show"], cancellationToken).ConfigureAwait(false);
        if (!rules.Succeeded) throw new L3GatewayException($"Could not read IPv{family} policy rules: {Describe(rules)}");
        if (ContainsRule(rules.StandardOutput, _options.RulePriority, _options.RouteTable, pool.ToString()))
            throw new L3GatewayException($"IPv{family} rule priority {_options.RulePriority} already routes through table {_options.RouteTable}; refusing to collide with a foreign rule.");
        L3CommandResult routes = await RunAsync(_options.IpCommandPath, [$"-{family}", "route", "show", "table", _options.RouteTable.ToString(CultureInfo.InvariantCulture)], cancellationToken).ConfigureAwait(false);
        if (!routes.Succeeded) throw new L3GatewayException($"Could not read IPv{family} routing table {_options.RouteTable}: {Describe(routes)}");
        if (!string.IsNullOrWhiteSpace(routes.StandardOutput))
            throw new L3GatewayException($"IPv{family} routing table {_options.RouteTable} is not empty; refusing to reuse a foreign table.");
        _ = pool;
    }

    private IEnumerable<string> PlannedSysctlKeys()
    {
        if (_options.HasIpv4)
        {
            yield return "net.ipv4.ip_forward";
            yield return $"net.ipv4.conf.{_options.TunName}.rp_filter";
        }
        if (_options.HasIpv6)
        {
            yield return "net.ipv6.conf.all.forwarding";
            yield return $"net.ipv6.conf.{_options.TunName}.accept_ra";
            yield return $"net.ipv6.conf.{_options.TunName}.autoconf";
        }
        else
        {
            yield return $"net.ipv4.conf.{_options.TunName}.disable_ipv6";
        }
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
        L3GatewayJournal journal = L3GatewayJournal.Create(_options);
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

            foreach ((string key, string value) in PlannedSysctls())
                await ApplySysctlAsync(journal, key, value, cancellationToken).ConfigureAwait(false);

            if (_options.HasIpv4) await AddRouteAndRuleAsync(4, _options.LeaseOptions.Ipv4Pool!, cancellationToken).ConfigureAwait(false);
            if (_options.HasIpv6) await AddRouteAndRuleAsync(6, _options.LeaseOptions.Ipv6Pool!, cancellationToken).ConfigureAwait(false);

            await LoadNftablesAsync(cancellationToken).ConfigureAwait(false);

            // Startup hygiene: no stale conntrack state for pool addresses may survive into a new listener.
            if (_options.HasIpv4 && !await _conntrack.ClearPoolAsync(_options.LeaseOptions.Ipv4Pool!, cancellationToken).ConfigureAwait(false))
                throw new L3GatewayException("Could not clear stale IPv4 conntrack entries for the lease pool.");
            if (_options.HasIpv6 && !await _conntrack.ClearPoolAsync(_options.LeaseOptions.Ipv6Pool!, cancellationToken).ConfigureAwait(false))
                throw new L3GatewayException("Could not clear stale IPv6 conntrack entries for the lease pool.");

            await VerifyAppliedAsync(journal, cancellationToken).ConfigureAwait(false);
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

    private async Task LoadNftablesAsync(CancellationToken cancellationToken)
    {
        string script = L3LinuxNftables.BuildScript(_options);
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
            await RunCheckedAsync(_options.NftCommandPath, ["-f", scriptPath], cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            try { File.Delete(scriptPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private async Task VerifyAppliedAsync(L3GatewayJournal journal, CancellationToken cancellationToken)
    {
        foreach ((string key, string value) in PlannedSysctls())
        {
            string actual = await _sysctl.ReadAsync(key, cancellationToken).ConfigureAwait(false);
            if (!string.Equals(actual, value, StringComparison.Ordinal)) throw new L3GatewayException($"Sysctl verification failed for '{key}': expected '{value}', read '{actual}'.");
        }
        L3CommandResult link = await RunAsync(_options.IpCommandPath, ["link", "show", "dev", _options.TunName], cancellationToken).ConfigureAwait(false);
        if (!link.Succeeded || !link.StandardOutput.Contains("mtu " + _options.LeaseOptions.Mtu.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal))
            throw new L3GatewayException("TUN link verification failed: " + Describe(link));
        if (_options.HasIpv4) await VerifyFamilyAsync(4, _options.LeaseOptions.Ipv4Pool!, cancellationToken).ConfigureAwait(false);
        if (_options.HasIpv6) await VerifyFamilyAsync(6, _options.LeaseOptions.Ipv6Pool!, cancellationToken).ConfigureAwait(false);
        L3CommandResult nft = await RunAsync(_options.NftCommandPath, ["list", "table", "inet", _options.NftTableName], cancellationToken).ConfigureAwait(false);
        if (!nft.Succeeded || nft.StandardOutput.Contains("chain forward", StringComparison.Ordinal) == false || nft.StandardOutput.Contains("chain postrouting", StringComparison.Ordinal) == false)
            throw new L3GatewayException("nftables table verification failed: " + Describe(nft));
        _ = journal;
    }

    private async Task VerifyFamilyAsync(int family, L3IpPrefix pool, CancellationToken cancellationToken)
    {
        string table = _options.RouteTable.ToString(CultureInfo.InvariantCulture);
        L3CommandResult route = await RunAsync(_options.IpCommandPath, [$"-{family}", "route", "show", "table", table], cancellationToken).ConfigureAwait(false);
        if (!route.Succeeded || !route.StandardOutput.Contains(pool.ToString(), StringComparison.Ordinal)) throw new L3GatewayException($"IPv{family} pool route verification failed: {Describe(route)}");
        L3CommandResult rule = await RunAsync(_options.IpCommandPath, [$"-{family}", "rule", "show"], cancellationToken).ConfigureAwait(false);
        if (!rule.Succeeded || !ContainsRule(rule.StandardOutput, _options.RulePriority, _options.RouteTable, pool.ToString())) throw new L3GatewayException($"IPv{family} policy rule verification failed: {Describe(rule)}");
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

        // 1. nftables table (only our named table).
        await TryAsync("nftables", async () =>
        {
            L3CommandResult tables = await RunAsync(_options.NftCommandPath, ["list", "tables"], cancellationToken).ConfigureAwait(false);
            if (!tables.Succeeded) throw new L3GatewayException("nft list tables failed: " + Describe(tables));
            string tablePrefix = "table inet " + _options.NftTableName;
            if (!ContainsExactLinePrefix(tables.StandardOutput, tablePrefix)) return;
            L3CommandResult deleted = await RunAsync(_options.NftCommandPath, ["delete", "table", "inet", _options.NftTableName], cancellationToken).ConfigureAwait(false);
            if (!deleted.Succeeded) throw new L3GatewayException("nft delete failed: " + Describe(deleted));
            L3CommandResult after = await RunAsync(_options.NftCommandPath, ["list", "tables"], cancellationToken).ConfigureAwait(false);
            if (!after.Succeeded || ContainsExactLinePrefix(after.StandardOutput, tablePrefix)) throw new L3GatewayException("nft table still present after delete or verification failed.");
        }).ConfigureAwait(false);

        // 2. ip rules and private-table routes for enabled families (only our priority+table).
        if (_options.HasIpv4) await TryAsync("IPv4 rule/route", () => RemoveRuleAndRoutesAsync(4, _options.RulePriority, _options.RouteTable, cancellationToken)).ConfigureAwait(false);
        if (_options.HasIpv6) await TryAsync("IPv6 rule/route", () => RemoveRuleAndRoutesAsync(6, _options.RulePriority, _options.RouteTable, cancellationToken)).ConfigureAwait(false);

        // 3. Restore only sysctls whose current value is still the value we applied (or already original).
        foreach (L3SysctlJournalEntry entry in journal.Sysctls)
        {
            await TryAsync("sysctl " + entry.Key, async () =>
            {
                string current = await _sysctl.ReadAsync(entry.Key, cancellationToken).ConfigureAwait(false);
                if (string.Equals(current, entry.Original, StringComparison.Ordinal)) return;
                if (!string.Equals(current, entry.Applied, StringComparison.Ordinal))
                    throw new L3GatewayException($"current value '{current}' is neither the original '{entry.Original}' nor the applied '{entry.Applied}'");
                await _sysctl.WriteAsync(entry.Key, entry.Original, cancellationToken).ConfigureAwait(false);
                string restored = await _sysctl.ReadAsync(entry.Key, cancellationToken).ConfigureAwait(false);
                if (!string.Equals(restored, entry.Original, StringComparison.Ordinal)) throw new L3GatewayException($"restore readback '{restored}' != original '{entry.Original}'");
            }).ConfigureAwait(false);
        }

        // 4. Close the TUN device (interface disappears once no handle remains).
        ITunDevice? tun = Interlocked.Exchange(ref _ownedTun, null);
        if (tun is not null)
        {
            await TryAsync("TUN close", async () => { await tun.DisposeAsync().ConfigureAwait(false); }).ConfigureAwait(false);
        }
        lock (_stateGate) _serverTun = null;

        if (failures.Count > 0) throw new L3GatewayException("Rollback failed; journal retained. " + string.Join(" | ", failures));
    }

    private async Task RemoveRuleAndRoutesAsync(int family, int priority, int tableNumber, CancellationToken cancellationToken)
    {
        string table = tableNumber.ToString(CultureInfo.InvariantCulture);
        L3CommandResult rules = await RunAsync(_options.IpCommandPath, [$"-{family}", "rule", "show"], cancellationToken).ConfigureAwait(false);
        if (!rules.Succeeded) throw new L3GatewayException("ip rule show failed: " + Describe(rules));
        string pool = (family == 4 ? _options.LeaseOptions.Ipv4Pool! : _options.LeaseOptions.Ipv6Pool!).ToString();
        if (ContainsRule(rules.StandardOutput, priority, tableNumber, pool))
        {
            L3CommandResult deleted = await RunAsync(_options.IpCommandPath, [$"-{family}", "rule", "del", "priority", priority.ToString(CultureInfo.InvariantCulture), "to", pool, "lookup", table], cancellationToken).ConfigureAwait(false);
            if (!deleted.Succeeded) throw new L3GatewayException("ip rule del failed: " + Describe(deleted));
            L3CommandResult after = await RunAsync(_options.IpCommandPath, [$"-{family}", "rule", "show"], cancellationToken).ConfigureAwait(false);
            if (!after.Succeeded || ContainsRule(after.StandardOutput, priority, tableNumber, pool)) throw new L3GatewayException("policy rule still present after delete or verification failed.");
        }
        L3CommandResult routes = await RunAsync(_options.IpCommandPath, [$"-{family}", "route", "show", "table", table], cancellationToken).ConfigureAwait(false);
        if (!routes.Succeeded) throw new L3GatewayException("ip route show table failed: " + Describe(routes));
        if (!string.IsNullOrWhiteSpace(routes.StandardOutput))
        {
            L3CommandResult flushed = await RunAsync(_options.IpCommandPath, [$"-{family}", "route", "flush", "table", table], cancellationToken).ConfigureAwait(false);
            if (!flushed.Succeeded) throw new L3GatewayException("ip route flush failed: " + Describe(flushed));
            L3CommandResult after = await RunAsync(_options.IpCommandPath, [$"-{family}", "route", "show", "table", table], cancellationToken).ConfigureAwait(false);
            if (!after.Succeeded || !string.IsNullOrWhiteSpace(after.StandardOutput)) throw new L3GatewayException("routing table not empty after flush or verification failed.");
        }
    }

    /// <summary>Per-lease cleanup hook: removes kernel conntrack entries for the lease's addresses. Any failure returns false, quarantining the lease.</summary>
    public async ValueTask<bool> ClearLeaseAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken = default)
    {
        if (State != L3GatewayBackendState.Running) return false;
        bool ok = true;
        if (lease.Ipv4Address is { } v4) ok &= await _conntrack.ClearAddressAsync(v4, cancellationToken).ConfigureAwait(false);
        if (lease.Ipv6Address is { } v6) ok &= await _conntrack.ClearAddressAsync(v6, cancellationToken).ConfigureAwait(false);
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

    private static bool IsNumeric(string value) => value.Length is > 0 and <= 16 && value.All(char.IsAsciiDigit);

    private static bool ContainsExactLinePrefix(string output, string prefix)
    {
        return output.Split('\n').Any(line => line.Trim().StartsWith(prefix, StringComparison.Ordinal) && (line.Trim().Length == prefix.Length || char.IsWhiteSpace(line.Trim()[prefix.Length])));
    }

    /// <summary>True only when a rule has our priority, our "to pool" selector and our lookup table; foreign rules are never treated as ours.</summary>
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