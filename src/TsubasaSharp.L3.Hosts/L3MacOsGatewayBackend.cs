using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Tun.Primitives;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// macOS (Darwin) kernel gateway backend for QUIC-L3/1. Owns one utun interface (kernel-assigned or explicit),
/// one PF filter anchor plus derived NAT anchor hooked into pf.conf by a journaled reversible insertion, the pool
/// routes, and the forwarding sysctls. Forwarding, NAT44/NAT66, stateful return plus related ICMP error translation,
/// and all kernel ICMP generation are performed by the macOS kernel/PF. The single documented exception is the
/// bounded IPv4 PMTU fallback adapter: because XNU drops ip_forward Fragmentation Needed errors, oversized IPv4 DF
/// lease packets are stopped before the kernel and answered with one RFC 792 type 3 code 4 message through the TUN
/// return path. No packet is forwarded, rewritten, relayed, or logged in user space. Every owned change is
/// journaled and read back; failures fault closed and retain the journal for recovery.
/// </summary>
public sealed class L3MacOsGatewayBackend : IL3GatewayBackend
{
    private readonly L3MacOsGatewayOptions _options;
    private readonly IL3CommandRunner _runner;
    private readonly IL3Sysctl _sysctl;
    private readonly IL3MacOsStateCleaner _stateCleaner;
    private readonly Func<string, ITunDevice> _openTun;
    private readonly bool _enforceHost;
    private readonly object _stateGate = new();
    private FileStream? _lockStream;
    private ITunDevice? _ownedTun;
    private L3MacOsPmtuFallbackTunDevice? _serverTun;
    private HashSet<IPAddress> _localIpv4Addresses = [];
    private L3MacOsGatewayJournal? _journal;
    private L3GatewayBackendState _state = L3GatewayBackendState.Stopped;
    private string? _lastError;
    private bool _disposed;
    private int _egressMtu;
    private byte[]? _preflightPfConfBytes;
    private string? _preflightPfConfApplied;
    private readonly Dictionary<int, string> _baselineDefaultRoutes = [];

    public L3MacOsGatewayBackend(L3MacOsGatewayOptions options)
        : this(options, new L3ProcessCommandRunner(), CreateHostSysctl(), openTun: null, stateCleaner: null, enforceHost: true) { }

    internal L3MacOsGatewayBackend(
        L3MacOsGatewayOptions options,
        IL3CommandRunner runner,
        IL3Sysctl sysctl,
        Func<string, ITunDevice>? openTun,
        IL3MacOsStateCleaner? stateCleaner,
        bool enforceHost = false)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(runner);
        ArgumentNullException.ThrowIfNull(sysctl);
        _options = options;
        _runner = runner;
        _sysctl = sysctl;
        _openTun = openTun ?? (name => TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = name }));
        _stateCleaner = stateCleaner ?? new L3MacOsPfStateCleaner(runner, options.PfctlPath);
        _enforceHost = enforceHost;
    }

    private static IL3Sysctl CreateHostSysctl()
    {
        if (!OperatingSystem.IsMacOS()) throw new PlatformNotSupportedException("L3MacOsGatewayBackend requires macOS.");
        if (!OperatingSystem.IsMacOSVersionAtLeast(14)) throw new PlatformNotSupportedException("L3MacOsGatewayBackend requires macOS 14 (Sonoma) or newer.");
        if (!Environment.IsPrivilegedProcess) throw new L3GatewayException("The macOS L3 gateway requires root privileges (effective uid 0) to open utun, configure PF, routes and forwarding sysctls.");
        return new L3DarwinSysctl();
    }

    public L3MacOsGatewayOptions Options => _options;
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
            if (_state is not (L3GatewayBackendState.Stopped or L3GatewayBackendState.RolledBack))
                throw new InvalidOperationException($"The gateway backend is {_state}.");
        }
        _options.Validate();
        if (_enforceHost)
        {
            if (!File.Exists(_options.PfctlPath)) throw new L3GatewayException($"pfctl not found at '{_options.PfctlPath}'.");
            if (!File.Exists(_options.IfconfigPath)) throw new L3GatewayException($"ifconfig not found at '{_options.IfconfigPath}'.");
            if (!File.Exists(_options.RoutePath)) throw new L3GatewayException($"route not found at '{_options.RoutePath}'.");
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
        L3MacOsGatewayJournal journal = L3MacOsGatewayJournal.Deserialize(json);
        if (!journal.Matches(_options))
            throw new L3GatewayException("An existing gateway journal belongs to different gateway options; restore the original configuration to recover it before changing settings.");
        _journal = journal;
        try
        {
            await RollbackOwnedAsync(journal, cancellationToken).ConfigureAwait(false);
            DeleteJournal();
            _journal = null;
            lock (_stateGate) { _state = L3GatewayBackendState.Stopped; _lastError = null; }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            lock (_stateGate) { _state = L3GatewayBackendState.Faulted; _lastError = ex.Message; }
            throw;
        }
    }

    private async Task PreflightAsync(CancellationToken cancellationToken)
    {
        // Tools, egress and PF must be fully usable before any system mutation. Only owned temp files in the
        // state directory are written during feature probes.
        L3CommandResult names = await RunAsync(_options.IfconfigPath, ["-l"], cancellationToken).ConfigureAwait(false);
        if (!names.Succeeded) throw new L3GatewayException("ifconfig -l failed: " + Describe(names));
        var interfaceNames = names.StandardOutput.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
        if (!interfaceNames.Contains(_options.EgressInterface))
            throw new L3GatewayException($"Egress interface '{_options.EgressInterface}' does not exist.");
        if (_options.TunName != "auto" && interfaceNames.Contains(_options.TunName))
            throw new L3GatewayException($"TUN interface '{_options.TunName}' already exists; refusing to take over a foreign interface.");

        L3CommandResult egressResult = await RunAsync(_options.IfconfigPath, [_options.EgressInterface], cancellationToken).ConfigureAwait(false);
        if (!egressResult.Succeeded) throw new L3GatewayException($"Egress interface '{_options.EgressInterface}' is unavailable: " + Describe(egressResult));
        L3MacLinkInfo? egress = L3MacOsSystemProbe.FindInterface(egressResult.StandardOutput, _options.EgressInterface);
        if (egress is null) throw new L3GatewayException($"Could not parse egress link state for '{_options.EgressInterface}'.");
        if (!egress.IsUp || !egress.IsRunning) throw new L3GatewayException($"Egress interface '{_options.EgressInterface}' is not UP and RUNNING.");
        if (egress.IsLoopback) throw new L3GatewayException("The gateway egress interface must not be a loopback interface.");
        if (_options.TunName != "auto" && _options.EgressInterface == _options.TunName) throw new L3GatewayException("Egress interface equals the configured TUN.");
        _egressMtu = egress.Mtu;
        if (_options.HasIpv4 && _egressMtu < 576) throw new L3GatewayException($"Egress MTU {_egressMtu} is below the IPv4 minimum 576.");
        if (_options.HasIpv6 && _egressMtu < 1280) throw new L3GatewayException($"Egress MTU {_egressMtu} is below the IPv6 minimum 1280.");
        foreach ((bool enabled, bool v6) in new[] { (_options.HasIpv4, false), (_options.HasIpv6, true) })
        {
            if (!enabled) continue;
            AddressFamily family = v6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
            if (!egress.Addresses.Any(a => a.Address.AddressFamily == family && L3MacOsSystemProbe.IsUsableEgressAddress(a.Address)))
                throw new L3GatewayException($"Egress interface '{_options.EgressInterface}' has no usable IPv{(v6 ? 6 : 4)} address.");
        }

        // Pool conflicts against every local address/subnet on the host, including egress subnets.
        L3CommandResult allIfconfig = await RunAsync(_options.IfconfigPath, [], cancellationToken).ConfigureAwait(false);
        if (!allIfconfig.Succeeded) throw new L3GatewayException("ifconfig failed: " + Describe(allIfconfig));
        List<L3MacLinkInfo> hostLinks = L3MacOsSystemProbe.ParseInterfaces(allIfconfig.StandardOutput);
        var localIpv4Addresses = new HashSet<IPAddress>();
        foreach (L3MacLinkInfo link in hostLinks)
        {
            foreach (var local in link.Addresses)
                if (local.Address.AddressFamily == AddressFamily.InterNetwork) localIpv4Addresses.Add(local.Address);
        }
        _localIpv4Addresses = localIpv4Addresses;
        foreach ((bool enabled, bool v6, L3IpPrefix? pool) in new[] { (_options.HasIpv4, false, _options.LeaseOptions.Ipv4Pool), (_options.HasIpv6, true, _options.LeaseOptions.Ipv6Pool) })
        {
            if (!enabled || pool is null) continue;
            foreach (L3MacLinkInfo link in hostLinks)
            {
                foreach (L3MacAddress local in link.Addresses)
                {
                    if (pool.Network.AddressFamily != local.Address.AddressFamily) continue;
                    if (pool.Contains(local.Address) || L3MacOsSystemProbe.Overlaps(pool, local.Address, local.PrefixLength))
                        throw new L3GatewayException($"IPv{(v6 ? 6 : 4)} lease pool {pool} overlaps local address {local.Address}/{local.PrefixLength} on '{link.Name}'.");
                }
            }
        }

        // Default routes are never modified. Record the exact baseline (or absence) for every enabled family; an
        // egress without a default route is valid when scoped routes carry its policy destinations. PF pins all
        // pool-sourced forwarding and NAT to the configured egress regardless of a default route on another
        // interface (proven by the non-egress outbound drop), and apply verifies the baseline is unchanged.
        _baselineDefaultRoutes.Clear();
        if (_options.HasIpv4)
            _baselineDefaultRoutes[4] = await ReadDefaultRouteSignatureAsync(ipv6: false, cancellationToken).ConfigureAwait(false);
        if (_options.HasIpv6)
            _baselineDefaultRoutes[6] = await ReadDefaultRouteSignatureAsync(ipv6: true, cancellationToken).ConfigureAwait(false);

        // Refuse to add the pool route when ANY existing non-default route overlaps the pool. A more-specific route
        // inside the pool (for example a /32 host route), a split prefix or a covering non-default prefix would win
        // longest-prefix matching and take return traffic away from the owned TUN, so the full bounded routing table is
        // read and checked instead of relying on the single route returned for the pool network address.
        foreach ((bool enabled, bool v6, L3IpPrefix? pool) in new[] { (_options.HasIpv4, false, _options.LeaseOptions.Ipv4Pool), (_options.HasIpv6, true, _options.LeaseOptions.Ipv6Pool) })
        {
            if (!enabled || pool is null) continue;
            await AssertNoOverlappingRoutesAsync(v6, pool, cancellationToken).ConfigureAwait(false);
        }

        await PreflightPfAsync(cancellationToken).ConfigureAwait(false);
        lock (_stateGate) { _state = L3GatewayBackendState.Stopped; }
    }

    private async Task PreflightPfAsync(CancellationToken cancellationToken)
    {
        L3CommandResult info = await RunPfAsync(["-si"], cancellationToken).ConfigureAwait(false);
        if (!info.Succeeded) throw new L3GatewayException("pfctl -si failed: " + Describe(info));
        _ = ReadPfEnabledStatus(info.StandardOutput + "\n" + info.StandardError)
            ?? throw new L3GatewayException("Could not read PF status from pfctl -si: " + Describe(info));

        L3CommandResult mainFilter = await RunPfAsync(["-sr"], cancellationToken).ConfigureAwait(false);
        if (!mainFilter.Succeeded) throw new L3GatewayException("pfctl -sr failed: " + Describe(mainFilter));
        L3CommandResult mainNat = await RunPfAsync(["-sn"], cancellationToken).ConfigureAwait(false);
        if (!mainNat.Succeeded) throw new L3GatewayException("pfctl -sn failed: " + Describe(mainNat));
        if (ContainsPfHook(mainFilter.StandardOutput, "anchor", _options.PfAnchorName)
            || ContainsPfHook(mainFilter.StandardOutput, "scrub-anchor", _options.PfScrubAnchorName)
            || ContainsPfHook(mainNat.StandardOutput, "nat-anchor", _options.PfNatAnchorName))
            throw new L3GatewayException("The main PF ruleset already contains this gateway's anchor hook; refusing to reuse foreign PF state.");

        L3CommandResult filterRead = await RunPfAsync(["-a", _options.PfAnchorName, "-sr"], cancellationToken).ConfigureAwait(false);
        if (!filterRead.Succeeded) throw new L3GatewayException("pfctl anchor readback failed: " + Describe(filterRead));
        if (HasRuleLines(filterRead.StandardOutput))
            throw new L3GatewayException($"PF filter anchor '{_options.PfAnchorName}' already has rules; refusing to overwrite foreign state.");
        L3CommandResult natRead = await RunPfAsync(["-a", _options.PfNatAnchorName, "-sn"], cancellationToken).ConfigureAwait(false);
        if (!natRead.Succeeded) throw new L3GatewayException("pfctl NAT anchor readback failed: " + Describe(natRead));
        if (HasRuleLines(natRead.StandardOutput))
            throw new L3GatewayException($"PF NAT anchor '{_options.PfNatAnchorName}' already has rules; refusing to overwrite foreign state.");
        L3CommandResult scrubRead = await RunPfAsync(["-a", _options.PfScrubAnchorName, "-sr"], cancellationToken).ConfigureAwait(false);
        if (!scrubRead.Succeeded) throw new L3GatewayException("pfctl scrub anchor readback failed: " + Describe(scrubRead));
        if (HasRuleLines(scrubRead.StandardOutput))
            throw new L3GatewayException($"PF scrub anchor '{_options.PfScrubAnchorName}' already has rules; refusing to overwrite foreign state.");

        L3CommandResult states = await RunPfAsync(["-ss"], cancellationToken).ConfigureAwait(false);
        if (!states.Succeeded) throw new L3GatewayException("pfctl -ss failed: " + Describe(states));

        byte[] originalBytes;
        try { originalBytes = await ReadPfConfAsync(cancellationToken).ConfigureAwait(false); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new L3GatewayException("Could not read pf.conf: " + ex.Message, ex);
        }
        if (originalBytes.Length > L3MacOsGatewayJournal.MaxPfConfBytes)
            throw new L3GatewayException("pf.conf exceeds the 1 MiB safety limit.");
        string original;
        try { original = new UTF8Encoding(false, true).GetString(originalBytes); }
        catch (DecoderFallbackException ex) { throw new L3GatewayException("pf.conf is not valid UTF-8.", ex); }
        string applied = L3MacOsPfPlanBuilder.InjectAnchorHooks(original, _options.PfAnchorName, _options.PfNatAnchorName, _options.PfScrubAnchorName);

        // Kernel/native syntax probes: complete modified main ruleset, filter anchor and NAT anchor. Nothing is
        // loaded or mutated by -n; failures fail closed before apply.
        string probeMain = await WriteTemporaryFileAsync("pf-probe", applied, cancellationToken).ConfigureAwait(false);
        try
        {
            L3CommandResult check = await RunPfAsync(["-n", "-f", probeMain], cancellationToken).ConfigureAwait(false);
            if (!check.Succeeded) throw new L3GatewayException("PF main ruleset syntax probe failed: " + Describe(check));
        }
        finally { DeleteTempFile(probeMain); }

        string probeTun = _options.TunName == "auto" ? "utun65534" : _options.TunName;
        L3MacOsPfPlan plan = L3MacOsPfPlanBuilder.BuildForTun(_options, probeTun, _egressMtu);
        await ProbeAnchorFileAsync(_options.PfScrubAnchorName, plan.ScrubRules, cancellationToken).ConfigureAwait(false);
        await ProbeAnchorFileAsync(_options.PfAnchorName, plan.FilterRules, cancellationToken).ConfigureAwait(false);
        await ProbeAnchorFileAsync(_options.PfNatAnchorName, plan.NatRules, cancellationToken).ConfigureAwait(false);
        _preflightPfConfBytes = originalBytes;
        _preflightPfConfApplied = applied;
    }

    private async Task ProbeAnchorFileAsync(string anchor, string rules, CancellationToken cancellationToken)
    {
        string path = await WriteTemporaryFileAsync("pf-anchor-probe", rules, cancellationToken).ConfigureAwait(false);
        try
        {
            L3CommandResult result = await RunPfAsync(["-a", anchor, "-n", "-f", path], cancellationToken).ConfigureAwait(false);
            if (!result.Succeeded) throw new L3GatewayException($"PF anchor '{anchor}' syntax probe failed: " + Describe(result));
        }
        finally { DeleteTempFile(path); }
    }

    private async Task ApplyAsync(CancellationToken cancellationToken)
    {
        if (_preflightPfConfBytes is null || _preflightPfConfApplied is null) throw new L3GatewayException("PF preflight data is missing.");
        L3MacOsGatewayJournal journal = L3MacOsGatewayJournal.Create(_options, _egressMtu, _preflightPfConfBytes, _preflightPfConfApplied);
        _journal = journal;
        SaveJournal(journal);
        try
        {
            ITunDevice inner = _openTun(_options.TunName);
            _ownedTun = inner;
            string? actual = inner.InterfaceName;
            if (string.IsNullOrWhiteSpace(actual) || !L3MacOsGatewayOptions.TryParseCanonicalUtun(actual))
                throw new L3GatewayException("The opened utun device did not report a canonical utunN interface name.");
            if (_options.TunName != "auto" && !string.Equals(actual, _options.TunName, StringComparison.Ordinal))
                throw new L3GatewayException($"Opened TUN reports name '{actual}', expected '{_options.TunName}'.");
            if (string.Equals(actual, _options.EgressInterface, StringComparison.Ordinal))
                throw new L3GatewayException("The kernel-assigned utun name equals the configured egress interface.");
            journal.TunNameActual = actual;
            SaveJournal(journal);
            L3PlatformTunDevice platformTun = new(inner, actual, _options.LeaseOptions.Mtu, ownsInner: false);
            _serverTun = new L3MacOsPmtuFallbackTunDevice(platformTun, _options.LeaseOptions, _options.Policy, _egressMtu, _localIpv4Addresses);

            await RunCheckedAsync(_options.IfconfigPath, [actual, "mtu", _options.LeaseOptions.Mtu.ToString(CultureInfo.InvariantCulture), "up"], cancellationToken).ConfigureAwait(false);
            if (_options.HasIpv4)
            {
                string gateway = _options.LeaseOptions.Ipv4Gateway!.ToString();
                await RunCheckedAsync(_options.IfconfigPath, [actual, "inet", gateway + "/32", gateway, "up"], cancellationToken).ConfigureAwait(false);
            }
            if (_options.HasIpv6)
            {
                string gateway = _options.LeaseOptions.Ipv6Gateway!.ToString();
                await RunCheckedAsync(_options.IfconfigPath, [actual, "inet6", gateway + "/128", "up"], cancellationToken).ConfigureAwait(false);
            }

            L3MacOsPfPlan plan = L3MacOsPfPlanBuilder.BuildForTun(_options, actual, _egressMtu);
            await LoadAnchorFileAsync(_options.PfScrubAnchorName, plan.ScrubRules, cancellationToken).ConfigureAwait(false);
            await LoadAnchorFileAsync(_options.PfAnchorName, plan.FilterRules, cancellationToken).ConfigureAwait(false);
            await LoadAnchorFileAsync(_options.PfNatAnchorName, plan.NatRules, cancellationToken).ConfigureAwait(false);
            await VerifyAnchorsAsync(plan, cancellationToken).ConfigureAwait(false);

            journal.PfConfTouched = true;
            SaveJournal(journal);
            byte[] currentPf = await ReadPfConfAsync(cancellationToken).ConfigureAwait(false);
            if (!currentPf.AsSpan().SequenceEqual(_preflightPfConfBytes))
                throw new L3GatewayException("pf.conf changed after preflight; refusing to overwrite it.");
            await AtomicWriteFileAsync(_options.PfConfPath, Encoding.UTF8.GetBytes(_preflightPfConfApplied), cancellationToken).ConfigureAwait(false);
            byte[] afterWrite = await ReadPfConfAsync(cancellationToken).ConfigureAwait(false);
            if (!string.Equals(L3MacOsGatewayJournal.Sha256Hex(afterWrite), journal.PfConfAppliedSha256, StringComparison.Ordinal))
                throw new L3GatewayException("pf.conf write readback hash does not match the planned hook insertion.");
            await RunCheckedAsync(_options.PfctlPath, ["-f", _options.PfConfPath], cancellationToken).ConfigureAwait(false);
            await VerifyMainHooksAsync(cancellationToken).ConfigureAwait(false);

            journal.PfEnableRequested = true;
            SaveJournal(journal);
            L3CommandResult enabled = await RunPfAsync(["-E"], cancellationToken).ConfigureAwait(false);
            if (!enabled.Succeeded)
            {
                // pfctl returned an explicit failure before producing a token; no PF enable reference was acquired.
                // A non-zero exit with a token printed is ambiguous, so only clear the flag on a failed command with no token.
                if (ParsePfToken(enabled.StandardOutput + "\n" + enabled.StandardError) is null)
                {
                    journal.PfEnableRequested = false;
                    SaveJournal(journal);
                }
                throw new L3GatewayException("pfctl -E failed: " + Describe(enabled));
            }
            string token = ParsePfToken(enabled.StandardOutput + "\n" + enabled.StandardError)
                ?? throw new L3GatewayException("pfctl -E did not return a reference token: " + Describe(enabled));
            journal.PfToken = token;
            SaveJournal(journal);
            await VerifyPfEnabledAsync(cancellationToken).ConfigureAwait(false);

            if (_options.HasIpv4 && !await _stateCleaner.ClearPoolAsync(_options.LeaseOptions.Ipv4Pool!, cancellationToken).ConfigureAwait(false))
                throw new L3GatewayException("Could not clear stale IPv4 PF state for the lease pool.");
            if (_options.HasIpv6 && !await _stateCleaner.ClearPoolAsync(_options.LeaseOptions.Ipv6Pool!, cancellationToken).ConfigureAwait(false))
                throw new L3GatewayException("Could not clear stale IPv6 PF state for the lease pool.");

            if (_options.HasIpv4) await AddRouteAsync(ipv6: false, _options.LeaseOptions.Ipv4Pool!, actual, cancellationToken).ConfigureAwait(false);
            if (_options.HasIpv6) await AddRouteAsync(ipv6: true, _options.LeaseOptions.Ipv6Pool!, actual, cancellationToken).ConfigureAwait(false);

            if (_options.HasIpv4) await ApplySysctlAsync(journal, "net.inet.ip.forwarding", "1", cancellationToken).ConfigureAwait(false);
            if (_options.HasIpv6) await ApplySysctlAsync(journal, "net.inet6.ip6.forwarding", "1", cancellationToken).ConfigureAwait(false);

            await VerifyAppliedAsync(journal, plan, actual, cancellationToken).ConfigureAwait(false);
            lock (_stateGate) { _state = L3GatewayBackendState.Running; _lastError = null; }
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

    private async Task LoadAnchorFileAsync(string anchor, string rules, CancellationToken cancellationToken)
    {
        string path = await WriteTemporaryFileAsync("pf-anchor", rules, cancellationToken).ConfigureAwait(false);
        try
        {
            L3CommandResult result = await RunPfAsync(["-a", anchor, "-f", path], cancellationToken).ConfigureAwait(false);
            if (!result.Succeeded) throw new L3GatewayException($"Loading PF anchor '{anchor}' failed: " + Describe(result));
        }
        finally { DeleteTempFile(path); }
    }

    private async Task ApplySysctlAsync(L3MacOsGatewayJournal journal, string key, string value, CancellationToken cancellationToken)
    {
        string original = await _sysctl.ReadAsync(key, cancellationToken).ConfigureAwait(false);
        if (!Regex.IsMatch(original, "^(0|[1-9][0-9]{0,9})$"))
            throw new L3GatewayException($"Sysctl '{key}' returned a non-canonical numeric value '{original}'.");
        journal.Sysctls.Add(new L3SysctlJournalEntry { Key = key, Original = original, Applied = value });
        journal.UpdatedAtUtc = DateTimeOffset.UtcNow;
        SaveJournal(journal);
        if (!string.Equals(original, value, StringComparison.Ordinal))
            await _sysctl.WriteAsync(key, value, cancellationToken).ConfigureAwait(false);
        string actual = await _sysctl.ReadAsync(key, cancellationToken).ConfigureAwait(false);
        if (!string.Equals(actual, value, StringComparison.Ordinal))
            throw new L3GatewayException($"Sysctl '{key}' did not take the value '{value}' (read '{actual}').");
    }

    private async Task AddRouteAsync(bool ipv6, L3IpPrefix pool, string tun, CancellationToken cancellationToken)
    {
        // Re-check immediately before adding so a route installed after preflight cannot hide under the owned prefix.
        // The kernel host route for our own /32 or /128 gateway address, installed by ifconfig on the owned utun,
        // is expected and must not be mistaken for a conflicting inside-pool route.
        await AssertNoOverlappingRoutesAsync(ipv6, pool, cancellationToken, ownedGatewayTun: tun).ConfigureAwait(false);
        await RunCheckedAsync(_options.RoutePath, RouteAddOrDeleteArgs(ipv6, "add", pool, tun), cancellationToken).ConfigureAwait(false);
        await VerifyOwnedRouteAsync(ipv6, pool, tun, cancellationToken).ConfigureAwait(false);
    }

    private static string[] RouteAddOrDeleteArgs(bool ipv6, string action, L3IpPrefix pool, string tun)
    {
        return ipv6
            ? ["-n", action, "-inet6", pool.ToString(), "-interface", tun]
            : ["-n", action, "-net", pool.ToString(), "-interface", tun];
    }

    private async Task VerifyOwnedRouteAsync(bool ipv6, L3IpPrefix pool, string tun, CancellationToken cancellationToken)
    {
        string family = ipv6 ? "IPv6" : "IPv4";
        L3IpPrefix gatewayHost = ipv6
            ? new L3IpPrefix(_options.LeaseOptions.Ipv6Gateway!, 128)
            : new L3IpPrefix(_options.LeaseOptions.Ipv4Gateway!, 32);
        List<L3MacRouteEntry> routes = await ReadRoutingTableAsync(ipv6, cancellationToken).ConfigureAwait(false);
        bool exactOwned = false;
        foreach (L3MacRouteEntry entry in routes)
        {
            if (entry.Prefix.PrefixLength == 0 || !PrefixesOverlap(entry.Prefix, pool)) continue;
            if (entry.Prefix.Equals(pool))
            {
                if (!string.Equals(entry.Interface, tun, StringComparison.Ordinal))
                    throw new L3GatewayException($"Owned route verification failed for {family} {pool}: the pool prefix is routed via '{entry.Interface}', expected '{tun}'.");
                exactOwned = true;
            }
            else if (entry.Prefix.Equals(gatewayHost)
                && (string.Equals(entry.Interface, tun, StringComparison.Ordinal)
                    || (ipv6 && string.Equals(entry.Interface, "lo0", StringComparison.Ordinal))))
            {
                // The kernel installs a host route for the /32 or /128 gateway address assigned to the owned utun.
                // For IPv6 on macOS that local-address route is listed on lo0 rather than on the utun itself.
            }
            else
            {
                throw new L3GatewayException($"Owned route verification failed for {family} {pool} via {tun}: conflicting overlapping route {entry.Prefix} via '{entry.Interface}'.");
            }
        }
        if (!exactOwned)
            throw new L3GatewayException($"Owned route verification failed for {family} {pool} via {tun}: the exact pool route is absent from the routing table.");
    }

    private async Task VerifyAppliedAsync(L3MacOsGatewayJournal journal, L3MacOsPfPlan plan, string tun, CancellationToken cancellationToken)
    {
        foreach (string key in L3MacOsGatewayJournal.PlannedSysctlKeys(_options.LeaseOptions.EnabledFamilies))
        {
            string actual = await _sysctl.ReadAsync(key, cancellationToken).ConfigureAwait(false);
            if (!string.Equals(actual, "1", StringComparison.Ordinal))
                throw new L3GatewayException($"Sysctl verification failed for '{key}': expected '1', read '{actual}'.");
        }

        L3CommandResult tunResult = await RunAsync(_options.IfconfigPath, [tun], cancellationToken).ConfigureAwait(false);
        if (!tunResult.Succeeded) throw new L3GatewayException("TUN interface verification failed: " + Describe(tunResult));
        L3MacLinkInfo? tunLink = L3MacOsSystemProbe.FindInterface(tunResult.StandardOutput, tun);
        if (tunLink is null || !tunLink.IsUp || tunLink.IsLoopback || tunLink.Mtu != _options.LeaseOptions.Mtu)
            throw new L3GatewayException($"TUN link verification failed: expected '{tun}' UP with MTU {_options.LeaseOptions.Mtu}.");
        if (_options.HasIpv4)
        {
            IPAddress gateway = _options.LeaseOptions.Ipv4Gateway!;
            if (!tunLink.Addresses.Any(a => a.Address.Equals(gateway) && a.PrefixLength == 32))
                throw new L3GatewayException($"IPv4 TUN gateway address {gateway}/32 is missing.");
        }
        if (_options.HasIpv6)
        {
            IPAddress gateway = _options.LeaseOptions.Ipv6Gateway!;
            if (!tunLink.Addresses.Any(a => a.Address.Equals(gateway) && a.PrefixLength == 128))
                throw new L3GatewayException($"IPv6 TUN gateway address {gateway}/128 is missing.");
        }

        await VerifyEgressAndDefaultsAsync(cancellationToken).ConfigureAwait(false);
        if (_options.HasIpv4) await VerifyOwnedRouteAsync(false, _options.LeaseOptions.Ipv4Pool!, tun, cancellationToken).ConfigureAwait(false);
        if (_options.HasIpv6) await VerifyOwnedRouteAsync(true, _options.LeaseOptions.Ipv6Pool!, tun, cancellationToken).ConfigureAwait(false);

        await VerifyPfEnabledAsync(cancellationToken).ConfigureAwait(false);
        await VerifyMainHooksAsync(cancellationToken).ConfigureAwait(false);
        await VerifyAnchorsAsync(plan, cancellationToken).ConfigureAwait(false);
        _ = journal;
    }

    private async Task VerifyEgressAndDefaultsAsync(CancellationToken cancellationToken)
    {
        L3CommandResult egressResult = await RunAsync(_options.IfconfigPath, [_options.EgressInterface], cancellationToken).ConfigureAwait(false);
        if (!egressResult.Succeeded) throw new L3GatewayException("Egress interface re-read failed: " + Describe(egressResult));
        L3MacLinkInfo? egress = L3MacOsSystemProbe.FindInterface(egressResult.StandardOutput, _options.EgressInterface);
        if (egress is null || !egress.IsUp || !egress.IsRunning || egress.IsLoopback)
            throw new L3GatewayException("Egress interface is no longer UP and RUNNING.");
        if (egress.Mtu != _egressMtu)
            throw new L3GatewayException($"Egress MTU changed after preflight (validated {_egressMtu}, now {egress.Mtu}); refusing to advertise a stale next-hop MTU.");
        foreach ((bool enabled, bool v6, int family) in new[] { (_options.HasIpv4, false, 4), (_options.HasIpv6, true, 6) })
        {
            if (!enabled) continue;
            string current = await ReadDefaultRouteSignatureAsync(v6, cancellationToken).ConfigureAwait(false);
            if (!_baselineDefaultRoutes.TryGetValue(family, out string? baseline) || !string.Equals(baseline, current, StringComparison.Ordinal))
                throw new L3GatewayException($"IPv{family} default route changed after gateway apply (baseline '{baseline ?? "<unrecorded>"}', now '{current}').");
        }
    }

    private async Task VerifyAnchorsAsync(L3MacOsPfPlan plan, CancellationToken cancellationToken)
    {
        L3CommandResult scrub = await RunPfAsync(["-a", _options.PfScrubAnchorName, "-sr"], cancellationToken).ConfigureAwait(false);
        if (!scrub.Succeeded) throw new L3GatewayException("PF scrub anchor readback failed: " + Describe(scrub));
        List<string> scrubLines = ParseNonEmptyLines(scrub.StandardOutput);
        if (scrubLines.Count != plan.ScrubRuleSignatures.Count)
            throw new L3GatewayException($"PF scrub anchor rule count mismatch: read {scrubLines.Count}, expected {plan.ScrubRuleSignatures.Count}.");
        for (int i = 0; i < plan.ScrubRuleSignatures.Count; i++)
        {
            if (!string.Equals(scrubLines[i], plan.ScrubRuleSignatures[i], StringComparison.Ordinal))
                throw new L3GatewayException($"PF scrub anchor readback mismatch at rule {i}: read '{scrubLines[i]}', expected '{plan.ScrubRuleSignatures[i]}'.");
        }

        L3CommandResult filter = await RunPfAsync(["-a", _options.PfAnchorName, "-sr"], cancellationToken).ConfigureAwait(false);
        if (!filter.Succeeded) throw new L3GatewayException("PF filter anchor readback failed: " + Describe(filter));
        List<string> actualLabels = ExtractDistinctLabels(filter.StandardOutput);
        if (actualLabels.Count != plan.FilterLabels.Count)
            throw new L3GatewayException($"PF filter anchor rule count mismatch: read {actualLabels.Count}, expected {plan.FilterLabels.Count}.");
        for (int i = 0; i < plan.FilterLabels.Count; i++)
        {
            if (!string.Equals(actualLabels[i], plan.FilterLabels[i], StringComparison.Ordinal))
                throw new L3GatewayException($"PF filter anchor readback mismatch at rule {i}: read '{actualLabels[i]}', expected '{plan.FilterLabels[i]}'.");
        }
        // Readback must prove every stateful rule is interface-bound; a silently stripped option would leave PF's
        // default floating states in place and allow egress states to match on another interface.
        List<string> filterLines = ParseNonEmptyLines(filter.StandardOutput);
        foreach (string line in filterLines)
        {
            if (line.Contains("keep state", StringComparison.Ordinal) && !line.Contains("keep state (if-bound)", StringComparison.Ordinal))
                throw new L3GatewayException($"PF filter anchor readback has a stateful rule without if-bound: {line}");
        }
        if (!filterLines.Any(line => line.Contains("keep state (if-bound)", StringComparison.Ordinal)))
            throw new L3GatewayException("PF filter anchor readback contains no if-bound stateful rule; refusing to run without egress-pinned state.");

        L3CommandResult nat = await RunPfAsync(["-a", _options.PfNatAnchorName, "-sn"], cancellationToken).ConfigureAwait(false);
        if (!nat.Succeeded) throw new L3GatewayException("PF NAT anchor readback failed: " + Describe(nat));
        List<string> natLines = ParseNonEmptyLines(nat.StandardOutput);
        if (natLines.Count != plan.NatRuleSignatures.Count)
            throw new L3GatewayException($"PF NAT anchor rule count mismatch: read {natLines.Count}, expected {plan.NatRuleSignatures.Count}.");
        foreach (string signature in plan.NatRuleSignatures)
        {
            if (!natLines.Any(line => line.Contains(signature, StringComparison.Ordinal)))
                throw new L3GatewayException($"PF NAT anchor readback is missing '{signature}'.");
        }
    }

    private async Task VerifyMainHooksAsync(CancellationToken cancellationToken)
    {
        L3CommandResult filter = await RunPfAsync(["-sr"], cancellationToken).ConfigureAwait(false);
        if (!filter.Succeeded) throw new L3GatewayException("pfctl -sr failed: " + Describe(filter));
        L3CommandResult nat = await RunPfAsync(["-sn"], cancellationToken).ConfigureAwait(false);
        if (!nat.Succeeded) throw new L3GatewayException("pfctl -sn failed: " + Describe(nat));
        if (!VerifyHookPlacement(filter.StandardOutput, "scrub-anchor", _options.PfScrubAnchorName))
            throw new L3GatewayException("The scrub anchor hook is missing from the main PF ruleset or is shadowed by an earlier anchor.");
        if (!VerifyHookPlacement(filter.StandardOutput, "anchor", _options.PfAnchorName))
            throw new L3GatewayException("The filter anchor hook is missing from the main PF ruleset or is shadowed by an earlier anchor.");
        if (!VerifyHookPlacement(nat.StandardOutput, "nat-anchor", _options.PfNatAnchorName))
            throw new L3GatewayException("The NAT anchor hook is missing from the main PF ruleset or is shadowed by an earlier anchor.");
    }

    private async Task VerifyHooksAbsentAsync(L3MacOsGatewayJournal journal, CancellationToken cancellationToken)
    {
        L3CommandResult filter = await RunPfAsync(["-sr"], cancellationToken).ConfigureAwait(false);
        if (!filter.Succeeded) throw new L3GatewayException("pfctl -sr failed: " + Describe(filter));
        L3CommandResult nat = await RunPfAsync(["-sn"], cancellationToken).ConfigureAwait(false);
        if (!nat.Succeeded) throw new L3GatewayException("pfctl -sn failed: " + Describe(nat));
        if (ContainsPfHook(filter.StandardOutput, "anchor", journal.PfAnchorName)
            || ContainsPfHook(filter.StandardOutput, "scrub-anchor", journal.PfScrubAnchorName)
            || ContainsPfHook(nat.StandardOutput, "nat-anchor", journal.PfNatAnchorName))
            throw new L3GatewayException("Gateway PF anchor hooks are still present after pf.conf restore.");
    }

    private async Task VerifyPfEnabledAsync(CancellationToken cancellationToken)
    {
        L3CommandResult info = await RunPfAsync(["-si"], cancellationToken).ConfigureAwait(false);
        if (!info.Succeeded) throw new L3GatewayException("pfctl -si failed: " + Describe(info));
        string? status = ReadPfEnabledStatus(info.StandardOutput + "\n" + info.StandardError);
        if (status != "Enabled") throw new L3GatewayException($"PF is not enabled after pfctl -E (status '{status ?? "unknown"}').");
    }

    /// <summary>Stops the gateway and removes owned PF/routes/sysctls. False means rollback failed and the journal stays for recovery.</summary>
    public async ValueTask<bool> RollbackAsync(CancellationToken cancellationToken = default)
    {
        L3MacOsGatewayJournal? journal;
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

    private async Task RollbackOwnedAsync(L3MacOsGatewayJournal journal, CancellationToken cancellationToken)
    {
        var failures = new List<string>();
        async Task TryAsync(string what, Func<Task> action)
        {
            try { await action().ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                failures.Add(what + ": " + ex.Message);
            }
        }

        // 1. Flush only our anchors; PF state is removed below before releasing the enable reference.
        await TryAsync("PF scrub anchor", () => FlushAnchorAsync(journal.PfScrubAnchorName, "-sr", cancellationToken)).ConfigureAwait(false);
        await TryAsync("PF filter anchor", () => FlushAnchorAsync(journal.PfAnchorName, "-sr", cancellationToken)).ConfigureAwait(false);
        await TryAsync("PF NAT anchor", () => FlushAnchorAsync(journal.PfNatAnchorName, "-sn", cancellationToken)).ConfigureAwait(false);

        // 2. Restore exact pf.conf bytes only if the file still has our applied hash (or is already original).
        if (journal.PfConfTouched)
        {
            await TryAsync("pf.conf restore", async () =>
            {
                byte[] original = journal.OriginalPfConfBytes();
                byte[] current = await ReadPfConfAsync(cancellationToken).ConfigureAwait(false);
                string hash = L3MacOsGatewayJournal.Sha256Hex(current);
                if (string.Equals(hash, journal.PfConfAppliedSha256, StringComparison.Ordinal))
                {
                    await AtomicWriteFileAsync(journal.PfConfPath, original, cancellationToken).ConfigureAwait(false);
                    byte[] restored = await ReadPfConfAsync(cancellationToken).ConfigureAwait(false);
                    if (!string.Equals(L3MacOsGatewayJournal.Sha256Hex(restored), journal.PfConfOriginalSha256, StringComparison.Ordinal))
                        throw new L3GatewayException("Restored pf.conf readback hash does not match the original.");
                }
                else if (!string.Equals(hash, journal.PfConfOriginalSha256, StringComparison.Ordinal))
                {
                    throw new L3GatewayException("pf.conf changed outside this gateway; refusing to overwrite it during restore.");
                }
                await RunCheckedAsync(_options.PfctlPath, ["-f", journal.PfConfPath], cancellationToken).ConfigureAwait(false);
                await VerifyHooksAbsentAsync(journal, cancellationToken).ConfigureAwait(false);
                journal.PfConfTouched = false;
                SaveJournal(journal);
            }).ConfigureAwait(false);
        }

        // 3. Remove residual PF states referencing this deployment's pools (and prove absence by readback).
        if ((journal.EnabledFamilies & L3AddressFamilies.IPv4) != 0)
        {
            L3IpPrefix pool = ParseJournalPrefix(journal.Ipv4Pool!, AddressFamily.InterNetwork);
            await TryAsync("IPv4 PF states", async () =>
            {
                if (!await _stateCleaner.ClearPoolAsync(pool, cancellationToken).ConfigureAwait(false))
                    throw new L3GatewayException($"Could not clear or verify PF states for {pool}.");
            }).ConfigureAwait(false);
        }
        if ((journal.EnabledFamilies & L3AddressFamilies.IPv6) != 0)
        {
            L3IpPrefix pool = ParseJournalPrefix(journal.Ipv6Pool!, AddressFamily.InterNetworkV6);
            await TryAsync("IPv6 PF states", async () =>
            {
                if (!await _stateCleaner.ClearPoolAsync(pool, cancellationToken).ConfigureAwait(false))
                    throw new L3GatewayException($"Could not clear or verify PF states for {pool}.");
            }).ConfigureAwait(false);
        }

        // 4. Restore only forwarding sysctls recorded in the journal, and only if they still hold our applied value.
        foreach (L3SysctlJournalEntry entry in journal.Sysctls)
        {
            await TryAsync("sysctl " + entry.Key, async () =>
            {
                string current = await _sysctl.ReadAsync(entry.Key, cancellationToken).ConfigureAwait(false);
                if (string.Equals(current, entry.Original, StringComparison.Ordinal)) return;
                if (!string.Equals(current, entry.Applied, StringComparison.Ordinal))
                    throw new L3GatewayException($"current value '{current}' is neither the original '{entry.Original}' nor the applied '{entry.Applied}'.");
                await _sysctl.WriteAsync(entry.Key, entry.Original, cancellationToken).ConfigureAwait(false);
                string restored = await _sysctl.ReadAsync(entry.Key, cancellationToken).ConfigureAwait(false);
                if (!string.Equals(restored, entry.Original, StringComparison.Ordinal))
                    throw new L3GatewayException($"restore readback '{restored}' != original '{entry.Original}'.");
            }).ConfigureAwait(false);
        }

        // 5. Remove only the owned pool routes if they still point at the journaled utun.
        if (journal.TunNameActual is not null)
        {
            if ((journal.EnabledFamilies & L3AddressFamilies.IPv4) != 0)
            {
                L3IpPrefix pool = ParseJournalPrefix(journal.Ipv4Pool!, AddressFamily.InterNetwork);
                await TryAsync("IPv4 route", () => RemoveOwnedRouteAsync(false, pool, journal.TunNameActual, cancellationToken)).ConfigureAwait(false);
            }
            if ((journal.EnabledFamilies & L3AddressFamilies.IPv6) != 0)
            {
                L3IpPrefix pool = ParseJournalPrefix(journal.Ipv6Pool!, AddressFamily.InterNetworkV6);
                await TryAsync("IPv6 route", () => RemoveOwnedRouteAsync(true, pool, journal.TunNameActual, cancellationToken)).ConfigureAwait(false);
            }
        }

        // 6. Stop the non-owning PMTU fallback adapter (cancelling its TUN pump and dropping queued responses), then
        //    close our utun; the kernel removes the interface, its addresses and any remaining connected state.
        L3MacOsPmtuFallbackTunDevice? fallback = _serverTun;
        if (fallback is not null)
        {
            await TryAsync("PMTU fallback close", async () =>
            {
                await fallback.DisposeAsync().ConfigureAwait(false);
                lock (_stateGate) { if (ReferenceEquals(_serverTun, fallback)) _serverTun = null; }
            }).ConfigureAwait(false);
        }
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

        // 7. Release only our PF enable reference. If -E succeeded but its token was never journaled, this is an
        // unresolvable ownership gap: keep the journal and fail closed instead of guessing or disabling PF globally.
        if (journal.PfEnableRequested)
        {
            await TryAsync("PF enable reference", async () =>
            {
                if (journal.PfToken is null)
                    throw new L3GatewayException("PF enable was requested but its token was not journaled; manual PF reference cleanup is required.");
                L3CommandResult released = await RunPfAsync(["-X", journal.PfToken], cancellationToken).ConfigureAwait(false);
                if (!released.Succeeded) throw new L3GatewayException("pfctl -X failed: " + Describe(released));
                journal.PfToken = null;
                journal.PfEnableRequested = false;
                SaveJournal(journal);
            }).ConfigureAwait(false);
        }

        if (failures.Count > 0) throw new L3GatewayException("Rollback failed; journal retained. " + string.Join(" | ", failures));
    }

    private async Task FlushAnchorAsync(string anchor, string query, CancellationToken cancellationToken)
    {
        L3CommandResult before = await RunPfAsync(["-a", anchor, query], cancellationToken).ConfigureAwait(false);
        if (!before.Succeeded) throw new L3GatewayException("pfctl anchor readback failed: " + Describe(before));
        if (!HasRuleLines(before.StandardOutput)) return;
        L3CommandResult flush = await RunPfAsync(["-a", anchor, "-F", "all"], cancellationToken).ConfigureAwait(false);
        if (!flush.Succeeded) throw new L3GatewayException("pfctl anchor flush failed: " + Describe(flush));
        L3CommandResult after = await RunPfAsync(["-a", anchor, query], cancellationToken).ConfigureAwait(false);
        if (!after.Succeeded || HasRuleLines(after.StandardOutput))
            throw new L3GatewayException($"PF anchor '{anchor}' still has rules after flush or verification failed.");
    }

    private async Task RemoveOwnedRouteAsync(bool ipv6, L3IpPrefix pool, string tun, CancellationToken cancellationToken)
    {
        List<L3MacRouteEntry> before = await ReadRoutingTableAsync(ipv6, cancellationToken).ConfigureAwait(false);
        List<L3MacRouteEntry> exact = before.Where(entry => entry.Prefix.Equals(pool)).ToList();
        if (exact.Count == 0) return;
        L3MacRouteEntry? owned = exact.FirstOrDefault(entry => string.Equals(entry.Interface, tun, StringComparison.Ordinal));
        if (owned is null)
            throw new L3GatewayException($"Owned route for {pool} points at '{exact[0].Interface}', expected '{tun}'; refusing to delete a foreign route.");
        L3CommandResult deleted = await RunAsync(_options.RoutePath, RouteAddOrDeleteArgs(ipv6, "delete", pool, tun), cancellationToken).ConfigureAwait(false);
        if (!deleted.Succeeded) throw new L3GatewayException("Route delete failed: " + Describe(deleted));
        // Fail closed on any routing-table read/parse error: a successful delete exit code is never accepted as proof
        // that the owned route is gone. Only an exact prefix still attached to our utun is treated as residual; foreign
        // overlapping routes are never deleted by rollback.
        List<L3MacRouteEntry> after = await ReadRoutingTableAsync(ipv6, cancellationToken).ConfigureAwait(false);
        if (after.Any(entry => entry.Prefix.Equals(pool) && string.Equals(entry.Interface, tun, StringComparison.Ordinal)))
            throw new L3GatewayException($"Owned route for {pool} is still present on {tun} after delete.");
    }

    /// <summary>Per-lease cleanup: removes PF states for the lease's assigned families and only reports success after absence readback.</summary>
    public async ValueTask<bool> ClearLeaseAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken = default)
    {
        if (State != L3GatewayBackendState.Running) return false;
        if (!L3AddressFamilies.IsValidMask(lease.FamilyMask)) return false;
        if (lease.State == L3LeaseState.Reserved) return true;
        if (lease.State is not (L3LeaseState.Active or L3LeaseState.Revoking or L3LeaseState.Flushing)) return false;
        bool hasV4 = (lease.FamilyMask & L3AddressFamilies.IPv4) != 0;
        bool hasV6 = (lease.FamilyMask & L3AddressFamilies.IPv6) != 0;
        if ((hasV4 && !_options.HasIpv4) || (hasV6 && !_options.HasIpv6)) return false;
        if (hasV4 && (lease.Ipv4Address is null || lease.Ipv4Address.AddressFamily != AddressFamily.InterNetwork
            || lease.Ipv4Address.Equals(IPAddress.Any) || !_options.LeaseOptions.Ipv4Pool!.Contains(lease.Ipv4Address))) return false;
        if (hasV6 && (lease.Ipv6Address is null || lease.Ipv6Address.AddressFamily != AddressFamily.InterNetworkV6
            || lease.Ipv6Address.Equals(IPAddress.IPv6Any) || !_options.LeaseOptions.Ipv6Pool!.Contains(lease.Ipv6Address))) return false;
        if (hasV4)
        {
            L3MacOsPmtuFallbackTunDevice? adapter;
            lock (_stateGate) adapter = _serverTun;
            adapter?.ClearLease(lease.Ipv4Address);
        }
        bool ok = true;
        if (hasV4) ok &= await _stateCleaner.ClearAddressAsync(lease.Ipv4Address!, cancellationToken).ConfigureAwait(false);
        if (hasV6) ok &= await _stateCleaner.ClearAddressAsync(lease.Ipv6Address!, cancellationToken).ConfigureAwait(false);
        return ok;
    }

    private async Task<string> ReadDefaultRouteSignatureAsync(bool ipv6, CancellationToken cancellationToken)
    {
        string[] args = ipv6 ? ["-n", "get", "-inet6", "default"] : ["-n", "get", "default"];
        L3CommandResult result = await RunAsync(_options.RoutePath, args, cancellationToken).ConfigureAwait(false);
        // macOS route(8) can exit 0 while reporting "not in table" on stderr (observed for a missing IPv6
        // default route on GitHub's macOS 26 arm64 runner). Absence is determined from the output, not only
        // from a non-zero exit status.
        if (L3MacOsSystemProbe.IsMissingRouteOutput(result.StandardError + "\n" + result.StandardOutput)) return "<absent>";
        if (!result.Succeeded)
            throw new L3GatewayException($"Could not read a default IPv{(ipv6 ? 6 : 4)} route: " + Describe(result));
        if (!L3MacOsSystemProbe.TryParseRouteGet(result.StandardOutput, out L3MacRouteInfo info)
            || info.Destination != "default" || string.IsNullOrWhiteSpace(info.Interface) || string.IsNullOrWhiteSpace(info.Gateway))
            throw new L3GatewayException($"Could not parse a default IPv{(ipv6 ? 6 : 4)} route: " + Describe(result));
        return info.Gateway + "|" + info.Interface;
    }

    private async Task<L3CommandResult> RouteGetAsync(bool ipv6, string destination, CancellationToken cancellationToken)
    {
        string[] args = ipv6 ? ["-n", "get", "-inet6", destination] : ["-n", "get", destination];
        return await RunAsync(_options.RoutePath, args, cancellationToken).ConfigureAwait(false);
    }

    private async Task<List<L3MacRouteEntry>> ReadRoutingTableAsync(bool ipv6, CancellationToken cancellationToken)
    {
        string family = ipv6 ? "IPv6" : "IPv4";
        string[] args = ipv6 ? ["-rn", "-f", "inet6"] : ["-rn", "-f", "inet"];
        L3CommandResult result = await RunAsync("/usr/sbin/netstat", args, cancellationToken).ConfigureAwait(false);
        if (!result.Succeeded)
            throw new L3GatewayException($"Could not read the {family} routing table: " + Describe(result));
        if (!L3MacOsSystemProbe.TryParseRoutingTable(result.StandardOutput, ipv6, out List<L3MacRouteEntry> routes))
            throw new L3GatewayException($"Could not parse the {family} routing table; refusing to proceed with an unknown routing state.");
        return routes;
    }

    private static bool PrefixesOverlap(L3IpPrefix left, L3IpPrefix right) => left.Contains(right) || right.Contains(left);

    private async Task AssertNoOverlappingRoutesAsync(bool ipv6, L3IpPrefix pool, CancellationToken cancellationToken, string? ownedGatewayTun = null)
    {
        string family = ipv6 ? "IPv6" : "IPv4";
        IPAddress? gateway = ipv6 ? _options.LeaseOptions.Ipv6Gateway : _options.LeaseOptions.Ipv4Gateway;
        int hostBits = ipv6 ? 128 : 32;
        List<L3MacRouteEntry> routes = await ReadRoutingTableAsync(ipv6, cancellationToken).ConfigureAwait(false);
        foreach (L3MacRouteEntry entry in routes)
        {
            // Default routes are expected (their identity is recorded and verified separately) and do not win
            // longest-prefix matching against the pool prefix.
            if (entry.Prefix.PrefixLength == 0 || !PrefixesOverlap(entry.Prefix, pool)) continue;
            // macOS installs the local IPv6 gateway address's host route on lo0 (netstat shows "<gw>/128 ...
            // lo0"), while an IPv4 gateway address's host route is on the owned utun. Either is legitimate only
            // after preflight already rejected every pre-existing overlapping route and only for the gateway /128.
            bool routesToOwnedGateway = ownedGatewayTun is not null && gateway is not null
                && entry.Prefix.PrefixLength == hostBits && entry.Prefix.Network.Equals(gateway)
                && (string.Equals(entry.Interface, ownedGatewayTun, StringComparison.Ordinal)
                    || (ipv6 && string.Equals(entry.Interface, "lo0", StringComparison.Ordinal)));
            if (routesToOwnedGateway) continue;
            if (entry.Prefix.Equals(pool))
                throw new L3GatewayException($"A route for {family} lease pool {pool} already exists via '{entry.Interface}'; refusing to reuse or overwrite it.");
            throw new L3GatewayException($"Existing route {entry.Prefix} via '{entry.Interface}' overlaps {family} lease pool {pool}; refusing to add or reuse a conflicting route.");
        }
    }

    private async Task<L3CommandResult> RunPfAsync(string[] arguments, CancellationToken cancellationToken) =>
        await RunAsync(_options.PfctlPath, arguments, cancellationToken).ConfigureAwait(false);

    private async Task<L3CommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken) =>
        await _runner.RunAsync(executable, arguments, cancellationToken).ConfigureAwait(false);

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

    private async Task<byte[]> ReadPfConfAsync(CancellationToken cancellationToken)
    {
        var info = new FileInfo(_options.PfConfPath);
        if (!info.Exists) throw new FileNotFoundException("pf.conf does not exist.", _options.PfConfPath);
        if (info.Length > L3MacOsGatewayJournal.MaxPfConfBytes) throw new IOException("pf.conf exceeds the 1 MiB safety limit.");
        return await File.ReadAllBytesAsync(_options.PfConfPath, cancellationToken).ConfigureAwait(false);
    }

    private async Task AtomicWriteFileAsync(string path, byte[] bytes, CancellationToken cancellationToken)
    {
        string directory = Path.GetDirectoryName(path) ?? throw new L3GatewayException("Target path has no directory: " + path);
        string temp = Path.Combine(directory, "." + Path.GetFileName(path) + ".tsl3-" + Guid.NewGuid().ToString("N") + ".tmp");
        UnixFileMode? originalMode = null;
        if (!OperatingSystem.IsWindows())
        {
            try { originalMode = File.GetUnixFileMode(path); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = originalMode ?? (UnixFileMode.UserRead | UnixFileMode.UserWrite);
            await using (var stream = new FileStream(temp, options))
            {
                await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }
            if (originalMode.HasValue && !OperatingSystem.IsWindows()) File.SetUnixFileMode(temp, originalMode.Value);
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new L3GatewayException($"Could not atomically write '{path}': {ex.Message}", ex);
        }
        finally
        {
            DeleteTempFile(temp);
        }
    }

    private async Task<string> WriteTemporaryFileAsync(string prefix, string content, CancellationToken cancellationToken)
    {
        string path = Path.Combine(_options.StateDirectory, prefix + "-" + Guid.NewGuid().ToString("N") + ".conf");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        try
        {
            await using var stream = new FileStream(path, options);
            byte[] bytes = new UTF8Encoding(false).GetBytes(content);
            await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
            stream.Flush(flushToDisk: true);
        }
        catch
        {
            DeleteTempFile(path);
            throw;
        }
        return path;
    }

    private static void DeleteTempFile(string path)
    {
        try { File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private void SaveJournal(L3MacOsGatewayJournal journal)
    {
        journal.UpdatedAtUtc = DateTimeOffset.UtcNow;
        string json = System.Text.Json.JsonSerializer.Serialize(journal);
        string temp = JournalPath + ".tmp";
        var streamOptions = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using (var stream = new FileStream(temp, streamOptions))
        {
            stream.Write(Encoding.UTF8.GetBytes(json));
            stream.Flush(flushToDisk: true);
        }
        File.Move(temp, JournalPath, overwrite: true);
    }

    private void DeleteJournal()
    {
        try { File.Delete(JournalPath); }
        catch (IOException ex) { throw new L3GatewayException("Could not delete the gateway journal: " + ex.Message, ex); }
        catch (UnauthorizedAccessException ex) { throw new L3GatewayException("Could not delete the gateway journal: " + ex.Message, ex); }
    }

    private void SetFault(Exception ex)
    {
        lock (_stateGate) { _state = L3GatewayBackendState.Faulted; _lastError = ex.Message; }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        if (State is L3GatewayBackendState.Running or L3GatewayBackendState.Faulted)
            await RollbackAsync(CancellationToken.None).ConfigureAwait(false);
        L3MacOsPmtuFallbackTunDevice? fallback = _serverTun;
        _serverTun = null;
        if (fallback is not null)
        {
            try { await fallback.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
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

    private static L3IpPrefix ParseJournalPrefix(string text, AddressFamily family)
    {
        int slash = text.IndexOf('/');
        if (slash <= 0 || slash == text.Length - 1 || !IPAddress.TryParse(text.AsSpan(0, slash), out IPAddress? address)
            || address.AddressFamily != family || !int.TryParse(text.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out int length))
            throw new L3GatewayException("Invalid pool prefix in gateway journal.");
        return new L3IpPrefix(address, length);
    }

    private static string? ReadPfEnabledStatus(string output)
    {
        Match match = Regex.Match(output, @"Status:\s*(Enabled|Disabled)\b", RegexOptions.CultureInvariant);
        return match.Success ? match.Groups[1].Value : null;
    }

    private static string? ParsePfToken(string output)
    {
        Match match = Regex.Match(output, @"Token\s*:\s*(\d{1,24})\b", RegexOptions.CultureInvariant);
        return match.Success ? match.Groups[1].Value : null;
    }

    private static List<string> ParseNonEmptyLines(string output) =>
        output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(static line => line.Length > 0 && !line.StartsWith("No ALTQ", StringComparison.Ordinal) && !line.StartsWith("ALTQ related", StringComparison.Ordinal))
            .ToList();

    private static bool HasRuleLines(string output) => ParseNonEmptyLines(output).Count > 0;

    private static List<string> ExtractDistinctLabels(string output)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string line in ParseNonEmptyLines(output))
        {
            foreach (Match match in Regex.Matches(line, @"\blabel\s+""([^""]+)""", RegexOptions.CultureInvariant))
            {
                string label = match.Groups[1].Value;
                if (seen.Add(label)) result.Add(label);
            }
        }
        return result;
    }

    private static bool ContainsPfHook(string output, string keyword, string anchor)
    {
        string pattern = "^" + Regex.Escape(keyword) + @"\s+""" + Regex.Escape(anchor) + @"""(?:\s|$)";
        return output.Split('\n').Any(line => Regex.IsMatch(line.TrimEnd('\r').Trim(), pattern, RegexOptions.CultureInvariant));
    }

    private static bool VerifyHookPlacement(string output, string keyword, string anchor)
    {
        string hookPattern = "^" + Regex.Escape(keyword) + @"\s+""([^""]+)""";
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r').Trim();
            Match match = Regex.Match(line, hookPattern, RegexOptions.CultureInvariant);
            if (!match.Success) continue;
            // Our hook must be the first anchor hook of this kind in the loaded main ruleset. Any earlier anchor
            // could evaluate quick pass rules before ours and bypass the mandatory gateway filtering.
            return string.Equals(match.Groups[1].Value, anchor, StringComparison.Ordinal);
        }
        return false;
    }
}
