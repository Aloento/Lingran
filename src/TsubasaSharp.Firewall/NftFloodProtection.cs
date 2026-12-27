using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Firewall;

/// <summary>
/// Owns one Linux nftables table named tsubasa_PORT. The table protects only the server's TCP/UDP
/// port with per-source IPv4 address and IPv6 /64 rate limits plus a global limit. Established
/// conntrack entries and authenticated session remotes are exempt. The table is recreated when a
/// host firewall reload removes it, and only our marked table is ever replaced or deleted.
/// </summary>
public sealed class NftFloodProtection : IAsyncDisposable
{
    private readonly int _port;
    private readonly string _tableName;
    private readonly FloodProtectionLimits _limits;
    private readonly FloodProtectionOptions _options;
    private readonly INftCommandRunner _runner;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _wake = new(0, 1);
    private readonly SemaphoreSlim _io = new(1, 1);
    private readonly object _stateGate = new();
    private readonly object _disposeGate = new();
    private readonly Dictionary<uint, IPAddress> _sessions = new();
    private readonly Dictionary<IPAddress, int> _counts = new();
    private readonly HashSet<IPAddress> _applied = new();
    private long _nextVerifyAtMs;
    private long _nextRefreshAtMs;
    private bool _tablePresent = true;
    private bool _foreignTableObserved;
    private string? _lastProblem;
    private int _disposed;
    private Task _worker = Task.CompletedTask;
    private Task? _disposeTask;

    /// <summary>Name of the nftables table this instance exclusively owns and protects.</summary>
    public string TableName => _tableName;

    /// <summary>The server listen port whose TCP/UDP traffic is matched by the table.</summary>
    public int Port => _port;

    private NftFloodProtection(int port, FloodProtectionOptions options, INftCommandRunner runner, bool startWorker)
    {
        _port = port;
        _tableName = NftFloodTableScript.TableName(port);
        _limits = options.Limits;
        _options = options;
        _runner = runner;
        long now = Environment.TickCount64;
        _nextVerifyAtMs = AddInterval(now, options.VerificationInterval);
        _nextRefreshAtMs = AddInterval(now, options.TrustedRefreshInterval);
        if (startWorker) _worker = Task.Run(WorkerLoopAsync);
    }

    /// <summary>
    /// Installs the anti-flood table for <paramref name="listenPort"/> on Linux when the process has
    /// CAP_NET_ADMIN and nft is usable. Environment and permission problems, a foreign same-named
    /// table, and nft install failures are returned as inactive outcomes instead of throwing, so the
    /// server can continue unprotected. Invalid ports/options throw.</summary>
    /// </summary>
    public static FloodProtectionResult Start(int listenPort, FloodProtectionOptions? options = null)
        => StartCore(listenPort, options ?? new FloodProtectionOptions(), new ProcessNftCommandRunner(),
            OperatingSystem.IsLinux(), LinuxCapabilities.HasNetAdmin());

    internal static FloodProtectionResult StartCore(int listenPort, FloodProtectionOptions options, INftCommandRunner runner,
        bool isLinux, bool hasNetAdmin, bool startWorker = true)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(runner);
        options.Validate();
        string table = NftFloodTableScript.TableName(listenPort);
        if (!isLinux)
            return new FloodProtectionResult(FloodProtectionOutcome.UnsupportedPlatform, null,
                "Linux nftables flood protection is available only on Linux; no firewall changes were made.");
        if (!hasNetAdmin)
            return new FloodProtectionResult(FloodProtectionOutcome.MissingCapability, null,
                "CAP_NET_ADMIN is not effective for this process; no firewall changes were made.");

        NftCommandResult version = runner.Run(["--version"], null, CancellationToken.None);
        if (version.NotFound || !version.Succeeded)
            return new FloodProtectionResult(FloodProtectionOutcome.NftUnavailable, null,
                "nft is unavailable or failed its version probe (" + version.Describe() + "); no firewall changes were made.");

        NftCommandResult existing = runner.Run(["list", "table", "inet", table], null, CancellationToken.None);
        if (existing.Succeeded)
        {
            if (!NftFloodTableScript.IsOwnedTableOutput(existing.Stdout))
                return new FloodProtectionResult(FloodProtectionOutcome.ForeignTable, null,
                    $"table 'inet {table}' already exists without the Tsubasa-Sharp ownership marker; it was left untouched.");
        }
        else if (!NftFloodTableScript.IsMissingObjectError(existing.Stderr))
        {
            return new FloodProtectionResult(FloodProtectionOutcome.InstallFailed, null,
                $"could not inspect table 'inet {table}' ({existing.Describe()}); no firewall changes were made.");
        }

        string script = NftFloodTableScript.BuildCreateScript(listenPort, options.Limits);
        NftCommandResult created = runner.Run(["-f", "-"], script, CancellationToken.None);
        if (!created.Succeeded)
            return new FloodProtectionResult(FloodProtectionOutcome.InstallFailed, null,
                $"nft could not install table 'inet {table}' ({created.Describe()}); the server continues without firewall protection.");

        var protection = new NftFloodProtection(listenPort, options, runner, startWorker);
        return new FloodProtectionResult(FloodProtectionOutcome.Active, protection,
            $"table 'inet {table}' installed for TCP/UDP port {listenPort.ToString(CultureInfo.InvariantCulture)}.");
    }

    /// <summary>
    /// Records whether a session's authenticated primary remote address should be exempted. Pass
    /// null when the session ends or loses authentication. An address is exempt while at least one
    /// authenticated session still uses it; set updates happen on the caller-independent firewall
    /// worker, never synchronously on the gateway's receive/event path.
    /// </summary>
    public void UpdateSession(uint sessionId, IPAddress? authenticatedRemoteAddress)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        IPAddress? address = NormalizeTrustedAddress(authenticatedRemoteAddress);
        bool changed = false;
        lock (_stateGate)
        {
            if (_sessions.TryGetValue(sessionId, out IPAddress? previous))
            {
                if (address is not null && previous.Equals(address)) return;
                _sessions.Remove(sessionId);
                if (_counts.TryGetValue(previous, out int oldCount))
                {
                    if (oldCount <= 1) _counts.Remove(previous);
                    else _counts[previous] = oldCount - 1;
                }
                changed = true;
            }
            if (address is not null)
            {
                _sessions[sessionId] = address;
                _counts.TryGetValue(address, out int count);
                _counts[address] = count + 1;
                changed = true;
            }
        }
        if (changed) Signal();
    }

    internal static IPAddress? NormalizeTrustedAddress(IPAddress? address)
    {
        if (address is null) return null;
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] bytes = address.GetAddressBytes();
            if (bytes[0] == 0 || bytes[0] >= 224) return null;
            return new IPAddress(bytes);
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            byte[] bytes = address.GetAddressBytes();
            bool allZero = true;
            foreach (byte value in bytes)
            {
                if (value == 0) continue;
                allZero = false;
                break;
            }
            if (allZero || bytes[0] == 0xFF) return null;
            return new IPAddress(bytes);
        }
        return null;
    }

    /// <summary>Processes already-recorded session changes once, without waiting for the periodic worker.</summary>
    internal Task SynchronizeTrustedAsync() => RunSerializedAsync(forceVerify: false, forceRefresh: false);

    /// <summary>Forces the same table check and trusted-element reconciliation used by the periodic worker.</summary>
    internal Task VerifyTableAsync() => RunSerializedAsync(forceVerify: true, forceRefresh: true);

    private async Task RunSerializedAsync(bool forceVerify, bool forceRefresh)
    {
        await _io.WaitAsync().ConfigureAwait(false);
        try
        {
            await ProcessLockedAsync(Environment.TickCount64, forceVerify, forceRefresh, CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            _io.Release();
        }
    }

    private async Task WorkerLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                long now = Environment.TickCount64;
                long next = Math.Min(Volatile.Read(ref _nextVerifyAtMs), Volatile.Read(ref _nextRefreshAtMs));
                int waitMs = (int)Math.Clamp(next - now, 1, 60_000);
                await _wake.WaitAsync(waitMs, _cts.Token).ConfigureAwait(false);
                if (_cts.IsCancellationRequested) break;
                try
                {
                    await _io.WaitAsync(_cts.Token).ConfigureAwait(false);
                    try
                    {
                        await ProcessLockedAsync(Environment.TickCount64, forceVerify: false, forceRefresh: false, _cts.Token).ConfigureAwait(false);
                    }
                    finally
                    {
                        _io.Release();
                    }
                }
                catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Log("firewall watcher failed: " + ex.GetType().Name + ": " + ex.Message);
                }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            Log("firewall watcher stopped: " + ex.GetType().Name + ": " + ex.Message);
        }
    }

    private async Task ProcessLockedAsync(long now, bool forceVerify, bool forceRefresh, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (forceVerify || now >= Volatile.Read(ref _nextVerifyAtMs))
        {
            Volatile.Write(ref _nextVerifyAtMs, AddInterval(now, _options.VerificationInterval));
            VerifyTableLocked(cancellationToken);
        }
        SynchronizeTrustedLocked(cancellationToken);
        if (forceRefresh || now >= Volatile.Read(ref _nextRefreshAtMs))
        {
            Volatile.Write(ref _nextRefreshAtMs, AddInterval(now, _options.TrustedRefreshInterval));
            RefreshTrustedLocked(cancellationToken);
        }
        await Task.CompletedTask.ConfigureAwait(false);
    }

    private void VerifyTableLocked(CancellationToken cancellationToken)
    {
        NftCommandResult listed = _runner.Run(["list", "table", "inet", _tableName], null, cancellationToken);
        if (listed.Succeeded)
        {
            if (!NftFloodTableScript.IsOwnedTableOutput(listed.Stdout))
            {
                if (!_foreignTableObserved)
                    Log($"table 'inet {_tableName}' exists without the Tsubasa-Sharp ownership marker; it is left untouched");
                _foreignTableObserved = true;
                _tablePresent = false;
                _applied.Clear();
                return;
            }
            _foreignTableObserved = false;
            _tablePresent = true;
            return;
        }
        if (!NftFloodTableScript.IsMissingObjectError(listed.Stderr))
        {
            LogProblem($"could not inspect firewall table 'inet {_tableName}' ({listed.Describe()}); it will be checked again");
            return;
        }

        bool wasPresent = _tablePresent;
        _tablePresent = false;
        _applied.Clear();
        string script = NftFloodTableScript.BuildCreateScript(_port, _limits);
        NftCommandResult created = _runner.Run(["-f", "-"], script, cancellationToken);
        if (created.Succeeded)
        {
            _tablePresent = true;
            _foreignTableObserved = false;
            _lastProblem = null;
            Log(wasPresent
                ? $"firewall table 'inet {_tableName}' was removed by a host firewall reload and has been restored"
                : $"firewall table 'inet {_tableName}' was missing and has been restored");
        }
        else
        {
            LogProblem($"could not restore firewall table 'inet {_tableName}' ({created.Describe()}); the server continues without it and will retry");
        }
    }

    private void SynchronizeTrustedLocked(CancellationToken cancellationToken)
    {
        if (!_tablePresent) return;
        HashSet<IPAddress> desired;
        lock (_stateGate)
        {
            desired = new HashSet<IPAddress>(_counts.Keys);
        }
        foreach (IPAddress address in desired)
        {
            if (_applied.Contains(address)) continue;
            string script = NftFloodTableScript.BuildAddTrustedElementScript(_port, address, _limits.TrustedEntryTimeout);
            NftCommandResult added = _runner.Run(["-f", "-"], script, cancellationToken);
            if (added.Succeeded)
            {
                _applied.Add(address);
            }
            else
            {
                LogProblem($"could not exempt authenticated remote {address} in firewall table 'inet {_tableName}' ({added.Describe()})");
            }
        }
        foreach (IPAddress address in _applied.ToArray())
        {
            if (desired.Contains(address)) continue;
            string script = NftFloodTableScript.BuildDeleteTrustedElementScript(_port, address);
            NftCommandResult deleted = _runner.Run(["-f", "-"], script, cancellationToken);
            if (deleted.Succeeded || NftFloodTableScript.IsMissingObjectError(deleted.Stderr))
            {
                _applied.Remove(address);
            }
            else
            {
                LogProblem($"could not remove expired firewall exemption for {address} from table 'inet {_tableName}' ({deleted.Describe()})");
            }
        }
    }

    private void RefreshTrustedLocked(CancellationToken cancellationToken)
    {
        if (!_tablePresent || _applied.Count == 0) return;
        foreach (IPAddress address in _applied.ToArray())
        {
            string script = NftFloodTableScript.BuildAddTrustedElementScript(_port, address, _limits.TrustedEntryTimeout);
            NftCommandResult refreshed = _runner.Run(["-f", "-"], script, cancellationToken);
            if (!refreshed.Succeeded)
            {
                LogProblem($"could not refresh firewall exemption for {address} in table 'inet {_tableName}' ({refreshed.Describe()})");
                _applied.Remove(address);
            }
        }
    }

    /// <summary>Stops the worker and removes only the table carrying our ownership marker; never throws for nft failures.</summary>
    public ValueTask DisposeAsync()
    {
        lock (_disposeGate)
        {
            _disposeTask ??= DisposeCoreAsync();
            return new ValueTask(_disposeTask);
        }
    }

    private async Task DisposeCoreAsync()
    {
        Volatile.Write(ref _disposed, 1);
        try
        {
            _cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        Signal();
        try
        {
            await _worker.ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
        await _io.WaitAsync().ConfigureAwait(false);
        try
        {
            NftCommandResult listed = _runner.Run(["list", "table", "inet", _tableName], null, CancellationToken.None);
            if (listed.Succeeded)
            {
                if (!NftFloodTableScript.IsOwnedTableOutput(listed.Stdout))
                {
                    Log($"table 'inet {_tableName}' exists without the Tsubasa-Sharp ownership marker; it is left untouched during cleanup");
                    return;
                }
                NftCommandResult deleted = _runner.Run(["delete", "table", "inet", _tableName], null, CancellationToken.None);
                if (deleted.Succeeded || NftFloodTableScript.IsMissingObjectError(deleted.Stderr))
                    Log($"removed firewall table 'inet {_tableName}'");
                else
                    Log($"could not remove firewall table 'inet {_tableName}' during cleanup ({deleted.Describe()})");
            }
            else if (!NftFloodTableScript.IsMissingObjectError(listed.Stderr))
            {
                Log($"could not inspect firewall table 'inet {_tableName}' during cleanup ({listed.Describe()})");
            }
        }
        catch (Exception ex)
        {
            Log("firewall cleanup failed: " + ex.GetType().Name + ": " + ex.Message);
        }
        finally
        {
            _io.Release();
            _cts.Dispose();
            _wake.Dispose();
            _io.Dispose();
        }
    }

    private void Signal()
    {
        try
        {
            _wake.Release();
        }
        catch (SemaphoreFullException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private void Log(string message)
    {
        Action<string>? sink = _options.Log;
        if (sink is null) return;
        try
        {
            sink(message);
        }
        catch (Exception)
        {
        }
    }

    private void LogProblem(string message)
    {
        if (string.Equals(_lastProblem, message, StringComparison.Ordinal)) return;
        _lastProblem = message;
        Log(message);
    }

    private static long AddInterval(long now, TimeSpan interval)
    {
        double milliseconds = Math.Ceiling(interval.TotalMilliseconds);
        if (milliseconds < 1) milliseconds = 1;
        if (milliseconds > int.MaxValue) milliseconds = int.MaxValue;
        return now + (long)milliseconds;
    }
}
