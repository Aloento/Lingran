using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Tun.Primitives;
using TsubasaSharp.KernelGateway;

namespace TsubasaSharp.KernelGateway;

/// <summary>What the gateway uses to select a backend and report why it did so.</summary>
public sealed record KernelGatewayActivation(
    KernelGatewayMode RequestedMode,
    KernelGatewayBackend Backend,
    KernelGatewayCapability Capability,
    string? FallbackReason,
    IKernelGatewayRuntime? Runtime)
{
    public static KernelGatewayActivation ForUserspace(KernelGatewayMode requestedMode = KernelGatewayMode.Userspace,
        KernelGatewayCapability? capability = null, string? fallbackReason = null)
        => new(requestedMode, KernelGatewayBackend.Userspace, capability ?? KernelGatewayCapabilities.Probe(), fallbackReason, null);
}

/// <summary>Evidence that a previous gateway's journaled artifacts were cleaned before a new start.</summary>
public sealed record KernelGatewayRecoveryReport(
    string TransactionId,
    string InterfaceName,
    string NftTableName,
    DateTimeOffset RecoveredAtUtc,
    int RulesRemoved,
    bool RoutesFlushed,
    bool NftTableRemoved,
    int SysctlsRestored,
    int FirewallRulesRemoved = 0);

/// <summary>The boundary between the gateway datapath and the Linux kernel setup/TUN implementation.</summary>
public interface IKernelGatewayRuntime : IAsyncDisposable
{
    string InterfaceName { get; }
    string NftTableName { get; }
    KernelGatewayPlan? ActivePlan { get; }
    KernelGatewayRecoveryReport? Recovery { get; }
    Task<Exception> RuntimeFailure { get; }
    long PacketsWritten { get; }
    long PacketsRead { get; }
    Task StartAsync(Func<ReadOnlyMemory<byte>, ValueTask> onPacket, CancellationToken cancellationToken = default);
    ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default);
}

/// <summary>
/// Real Linux kernel forwarding: opens a TUN device, owns only a private routing table/rules and an
/// inet nftables table, journals every change before applying it, and removes only marked artifacts.
/// </summary>
public sealed class KernelGatewayRuntime : IKernelGatewayRuntime
{
    private const int MaxPacketBuffer = 65575;
    private readonly KernelGatewaySettings _settings;
    private readonly KernelGatewayNetworks _networks;
    private readonly IKernelCommandRunner _commands;
    private readonly IKernelSysctlStore _sysctls;
    private readonly Func<string, ITunDevice> _openTun;
    private readonly string _nftCommand;
    private readonly string _ipCommand;
    private readonly KernelGatewayJournalStore _journalStore;
    private readonly TaskCompletionSource<Exception> _runtimeFailure = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private KernelGatewayJournalLock? _lock;
    private KernelGatewayJournal? _journal;
    private IReadOnlyList<AddressFamily> _createdFilterTables = [];
    private ITunDevice? _tun;
    private CancellationTokenSource? _loopCts;
    private Task? _readLoop;
    private Func<ReadOnlyMemory<byte>, ValueTask>? _onPacket;
    private KernelGatewayPlan? _plan;
    private KernelGatewayRecoveryReport? _recovery;
    private int _started;
    private int _disposed;
    private int _active;
    private long _packetsWritten;
    private long _packetsRead;
    private long _handlerFailures;
    private long _malformedTunPackets;

    public KernelGatewayRuntime(KernelGatewaySettings settings, KernelGatewayNetworks networks, IKernelCommandRunner? commands = null,
        IKernelSysctlStore? sysctls = null, Func<string, ITunDevice>? openTun = null, string nftCommand = "nft", string ipCommand = "ip")
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(networks);
        settings.Validate();
        networks.Validate();
        _settings = settings;
        _networks = networks;
        _commands = commands ?? new KernelProcessRunner();
        _sysctls = sysctls ?? new ProcSysctlStore();
        _openTun = openTun ?? OpenDefaultTun;
        _nftCommand = nftCommand;
        _ipCommand = ipCommand;
        _journalStore = new KernelGatewayJournalStore(settings.JournalPath);
    }

    public string InterfaceName => _settings.InterfaceName;
    public string NftTableName => KernelGatewayPlanner.GetNftTableName(_settings.InterfaceName);
    public KernelGatewayPlan? ActivePlan => _plan;
    public KernelGatewayRecoveryReport? Recovery => _recovery;
    public Task<Exception> RuntimeFailure => _runtimeFailure.Task;
    public long PacketsWritten => Interlocked.Read(ref _packetsWritten);
    public long PacketsRead => Interlocked.Read(ref _packetsRead);
    public long HandlerFailures => Interlocked.Read(ref _handlerFailures);
    public long MalformedTunPackets => Interlocked.Read(ref _malformedTunPackets);
    public string JournalPath => _journalStore.FilePath;

    private static ITunDevice OpenDefaultTun(string interfaceName)
    {
        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("A Linux TUN device can only be opened on Linux.");
        return LinuxTunDevice.Open(new TunDeviceOptions { InterfaceName = interfaceName });
    }

    public async Task StartAsync(Func<ReadOnlyMemory<byte>, ValueTask> onPacket, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(onPacket);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("kernel gateway runtime already started");
        _onPacket = onPacket;
        _loopCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        try
        {
            KernelGatewayCapability capability = KernelGatewayCapabilities.Probe();
            if (!capability.Available)
                throw new KernelGatewayException("Kernel gateway is not available on this host: " + capability.UnavailableReason);
            _settings.Validate();
            _networks.Validate();
            _lock = _journalStore.AcquireLock();

            KernelGatewayJournal? stale = _journalStore.Read();
            if (stale is not null)
            {
                CleanupOutcome outcome = await CleanupJournalAsync(stale, CancellationToken.None).ConfigureAwait(false);
                _journalStore.Delete();
                _recovery = new KernelGatewayRecoveryReport(stale.TransactionId, stale.InterfaceName, stale.NftTableName,
                    DateTimeOffset.UtcNow, outcome.RulesRemoved, outcome.RoutesFlushed, outcome.NftTableRemoved, outcome.SysctlsRestored, outcome.FirewallRulesRemoved);
            }

            await PreflightAsync(cancellationToken).ConfigureAwait(false);
            ITunDevice tun = _openTun(_settings.InterfaceName);
            _tun = tun;
            if (!string.Equals(tun.InterfaceName, _settings.InterfaceName, StringComparison.Ordinal))
                throw new KernelGatewayException($"TUN device was assigned '{tun.InterfaceName ?? "(unknown)"}' instead of the configured '{_settings.InterfaceName}'.");

            string? ipv4 = _sysctls.Read(KernelGatewayPlanner.Ipv4ForwardSysctl);
            if (ipv4 is null) throw new KernelGatewayException($"Cannot read sysctl {KernelGatewayPlanner.Ipv4ForwardSysctl}.");
            string? ipv6 = _networks.EnableIpv6 ? _sysctls.Read(KernelGatewayPlanner.Ipv6ForwardSysctl) : null;
            IReadOnlyList<KernelGatewaySysctlChange> sysctls = KernelGatewayPlanner.PlanSysctls(_networks, ipv4, ipv6);
            KernelGatewayPlan plan = KernelGatewayPlanner.Plan(_settings, _networks, sysctls);
            _plan = plan;
            var journal = new KernelGatewayJournal
            {
                TransactionId = Guid.NewGuid().ToString("N"),
                CreatedAtUtc = DateTimeOffset.UtcNow,
                InterfaceName = plan.InterfaceName,
                NftTableName = plan.NftTableName,
                OwnershipMarker = plan.OwnershipMarker,
                RouteTable = plan.RouteTable,
                RulePriority = plan.RulePriority,
                UdpFullCone = plan.UdpFullCone,
                Sysctls = plan.Sysctls,
                Rules = plan.Rules,
                Routes = plan.Routes,
                FirewallRules = plan.FirewallRules,
                CreatedFilterTables = _createdFilterTables,
            };
            _journalStore.Write(journal);
            _journal = journal;
            await ApplyAsync(plan, cancellationToken).ConfigureAwait(false);
            Volatile.Write(ref _active, 1);
            CancellationToken loopToken = _loopCts.Token;
            _readLoop = Task.Run(() => ReadLoopAsync(loopToken), CancellationToken.None);
        }
        catch (Exception setupError)
        {
            Exception? cleanupError = await RollbackFailedStartAsync().ConfigureAwait(false);
            if (cleanupError is not null)
            {
                throw new KernelGatewayException("Kernel gateway setup failed and rollback is incomplete: " + cleanupError.Message +
                    " (setup error: " + setupError.Message + ")", new AggregateException(setupError, cleanupError));
            }
            ExceptionDispatchInfo.Capture(setupError).Throw();
            throw;
        }
    }

    public async ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Volatile.Read(ref _active) == 0) throw new InvalidOperationException("kernel gateway runtime is not active");
        ITunDevice tun = _tun ?? throw new InvalidOperationException("kernel gateway TUN device is not open");
        await tun.WritePacketAsync(packet, cancellationToken).ConfigureAwait(false);
        Interlocked.Increment(ref _packetsWritten);
    }

    private IEnumerable<AddressFamily> ManagedFamilies()
    {
        yield return AddressFamily.InterNetwork;
        if (_networks.EnableIpv6) yield return AddressFamily.InterNetworkV6;
    }

    private async Task ApplyAsync(KernelGatewayPlan plan, CancellationToken cancellationToken)
    {
        foreach (KernelGatewaySysctlChange change in plan.Sysctls)
        {
            if (!change.Changed) continue;
            string? current = _sysctls.Read(change.Name);
            if (!string.Equals(current, change.PreviousValue, StringComparison.Ordinal))
                throw new KernelGatewayException($"Sysctl {change.Name} changed during setup (expected '{change.PreviousValue}', found '{current ?? "unavailable"}'); aborting before writing.");
            _sysctls.Write(change.Name, change.AppliedValue);
            if (!string.Equals(_sysctls.Read(change.Name), change.AppliedValue, StringComparison.Ordinal))
                throw new KernelGatewayException($"Sysctl {change.Name} did not read back as '{change.AppliedValue}' after writing.");
        }
        await RunCheckedAsync(_ipCommand, KernelGatewayPlanner.BuildLinkUpArgs(plan.InterfaceName), null, "TUN link up", cancellationToken).ConfigureAwait(false);
        await RunCheckedAsync(_nftCommand, ["-f", "-"], plan.NftScript, "nftables installation", cancellationToken).ConfigureAwait(false);
        foreach (KernelGatewayRouteSpec route in plan.Routes)
            await RunCheckedAsync(_ipCommand, KernelGatewayPlanner.BuildRouteAddArgs(route, plan.InterfaceName), null, "route add", cancellationToken).ConfigureAwait(false);
        foreach (KernelGatewayRuleSpec rule in plan.Rules)
            await RunCheckedAsync(_ipCommand, KernelGatewayPlanner.BuildRuleAddArgs(rule), null, "ip rule add", cancellationToken).ConfigureAwait(false);
        // Compatibility with an existing host filter-FORWARD DROP policy: only our TUN interface and only
        // our comment marker match. The inet nftables table installed above still owns forwarding policy.
        foreach (KernelGatewayFirewallRuleSpec rule in plan.FirewallRules)
        {
            string executable = KernelGatewayPlanner.GetFirewallExecutable(rule.Family);
            await RunCheckedAsync(executable, KernelGatewayPlanner.BuildFirewallRuleArgs(rule, plan.OwnershipMarker), null,
                "filter-FORWARD allow rule insert", cancellationToken).ConfigureAwait(false);
            KernelCommandResult verify = await _commands.RunAsync(executable,
                KernelGatewayPlanner.BuildFirewallRuleArgs(rule, plan.OwnershipMarker, check: true), null, cancellationToken).ConfigureAwait(false);
            if (verify.ExitCode != 0)
                throw new KernelGatewayException($"filter-FORWARD allow rule for {rule.InterfaceName} ({rule.Direction}, {rule.Family}) was not found after insertion: {Describe(verify)}");
        }
    }

    private async Task PreflightAsync(CancellationToken cancellationToken)
    {
        foreach (AddressFamily family in ManagedFamilies())
        {
            IReadOnlyList<ParsedIpRule> rules = await ReadRulesAsync(family, cancellationToken).ConfigureAwait(false);
            foreach (ParsedIpRule rule in rules)
                if (rule.Priority == _settings.RulePriority)
                    throw new KernelGatewayException($"Preflight refused: an ip rule already uses priority {_settings.RulePriority}. Choose another gateway.kernel.rulePriority.");
            if (await ReadRouteTableNonEmptyAsync(family, _settings.RouteTable, cancellationToken).ConfigureAwait(false))
                throw new KernelGatewayException($"Preflight refused: ip route table {_settings.RouteTable} already contains routes. Choose another gateway.kernel.routeTable.");
        }
        IReadOnlyList<string> tables = await ListNftTablesAsync(cancellationToken).ConfigureAwait(false);
        string tableName = NftTableName;
        if (tables.Contains(tableName, StringComparer.Ordinal))
            throw new KernelGatewayException($"Preflight refused: nftables table inet {tableName} already exists (it may belong to another process).");
        // Remember whether iptables-nft will auto-create the built-in ip/ip6 filter table, so cleanup
        // can remove that otherwise-empty table without touching pre-existing host firewall state.
        var createdFilterTables = new List<AddressFamily>();
        foreach (AddressFamily family in ManagedFamilies())
        {
            string nftFamily = family == AddressFamily.InterNetwork ? "ip" : "ip6";
            IReadOnlyList<string> familyTables = await ListNftTablesAsync(cancellationToken, nftFamily).ConfigureAwait(false);
            if (!familyTables.Contains("filter", StringComparer.Ordinal)) createdFilterTables.Add(family);
        }
        _createdFilterTables = createdFilterTables;
        IReadOnlyList<IPAddress> hostAddresses = await ReadHostAddressesAsync(cancellationToken).ConfigureAwait(false);
        foreach (IPAddress local in _networks.LocalAddresses)
            if (hostAddresses.Any(address => address.Equals(local)))
                throw new KernelGatewayException($"Preflight refused: gateway local address {local} is already assigned to this host. Gateway local addresses must be virtual (used only inside the tunnel).");
        if (await LinkExistsAsync(_settings.InterfaceName, cancellationToken).ConfigureAwait(false))
            throw new KernelGatewayException($"Preflight refused: network interface '{_settings.InterfaceName}' already exists; refusing to adopt or modify an existing interface.");
        foreach (AddressFamily family in ManagedFamilies())
        {
            foreach (string direction in new[] { "in", "out" })
            {
                var rule = new KernelGatewayFirewallRuleSpec(family, _settings.InterfaceName, direction);
                if (await FirewallRulePresentAsync(rule, NftTableNameMarker(), cancellationToken).ConfigureAwait(false))
                    throw new KernelGatewayException($"Preflight refused: an iptables {family} FORWARD rule for interface '{_settings.InterfaceName}' with the gateway comment marker already exists; refusing to adopt it.");
            }
        }
    }

    private string NftTableNameMarker() => KernelGatewayPlanner.GetOwnershipMarker(NftTableName);

    private async Task<KernelCommandResult> RunCheckedAsync(string command, IReadOnlyList<string> arguments, string? input, string what, CancellationToken cancellationToken)
    {
        KernelCommandResult result = await _commands.RunAsync(command, arguments, input, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
            throw new KernelGatewayException($"{what} failed (exit {result.ExitCode}): {Describe(result)}");
        return result;
    }

    private static string Describe(KernelCommandResult result)
    {
        string text = string.Join(" ", new[] { result.StdErr.Trim(), result.StdOut.Trim() }.Where(part => part.Length > 0));
        if (text.Length == 0) return "no output";
        return text.Length <= 1800 ? text : text[..1800] + "…";
    }

    private async Task<IReadOnlyList<ParsedIpRule>> ReadRulesAsync(AddressFamily family, CancellationToken cancellationToken)
    {
        KernelCommandResult result = await _commands.RunAsync(_ipCommand, KernelGatewayPlanner.BuildRuleShowArgs(family), null, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0) throw new KernelGatewayException($"ip rule show failed (exit {result.ExitCode}): {Describe(result)}");
        try { return KernelGatewayParsers.ParseIpRules(result.StdOut, family); }
        catch (System.Text.Json.JsonException ex) { throw new KernelGatewayException($"ip rule show returned invalid JSON: {ex.Message}"); }
        catch (FormatException ex) { throw new KernelGatewayException($"ip rule show returned unexpected JSON: {ex.Message}"); }
    }

    private async Task<bool> ReadRouteTableNonEmptyAsync(AddressFamily family, int table, CancellationToken cancellationToken)
    {
        KernelCommandResult result = await _commands.RunAsync(_ipCommand, KernelGatewayPlanner.BuildRouteShowArgs(family, table), null, cancellationToken).ConfigureAwait(false);
        try
        {
            // Must classify missing tables before JSON parsing: older iproute2 prints a partial "[".
            if (KernelGatewayParsers.IsEmptyRouteTableResult(result)) return false;
        }
        catch (System.Text.Json.JsonException ex) { throw new KernelGatewayException($"ip route show returned invalid JSON: {ex.Message}"); }
        catch (FormatException ex) { throw new KernelGatewayException($"ip route show returned unexpected JSON: {ex.Message}"); }
        throw new KernelGatewayException($"ip route show table {table} failed (exit {result.ExitCode}): {Describe(result)}");
    }

    private static bool IsRouteTableMissing(KernelCommandResult result)
        => (result.StdErr + "\n" + result.StdOut).Contains("FIB table does not exist", StringComparison.OrdinalIgnoreCase)
        || (result.StdErr + "\n" + result.StdOut).Contains("No such file or directory", StringComparison.OrdinalIgnoreCase);

    private async Task<IReadOnlyList<string>> ListNftTablesAsync(CancellationToken cancellationToken, string family = "inet")
    {
        KernelCommandResult result = await _commands.RunAsync(_nftCommand, ["-j", "list", "tables"], null, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0) throw new KernelGatewayException($"nft list tables failed (exit {result.ExitCode}): {Describe(result)}");
        try { return KernelGatewayParsers.ParseNftTableNames(result.StdOut, family); }
        catch (System.Text.Json.JsonException ex) { throw new KernelGatewayException($"nft list tables returned invalid JSON: {ex.Message}"); }
        catch (FormatException ex) { throw new KernelGatewayException($"nft list tables returned unexpected JSON: {ex.Message}"); }
    }

    private async Task<IReadOnlyList<IPAddress>> ReadHostAddressesAsync(CancellationToken cancellationToken)
    {
        KernelCommandResult result = await _commands.RunAsync(_ipCommand, ["-j", "addr", "show"], null, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0) throw new KernelGatewayException($"ip addr show failed (exit {result.ExitCode}): {Describe(result)}");
        try { return KernelGatewayParsers.ParseLocalAddresses(result.StdOut); }
        catch (System.Text.Json.JsonException ex) { throw new KernelGatewayException($"ip addr show returned invalid JSON: {ex.Message}"); }
        catch (FormatException ex) { throw new KernelGatewayException($"ip addr show returned unexpected JSON: {ex.Message}"); }
    }

    private async Task<bool> LinkExistsAsync(string interfaceName, CancellationToken cancellationToken)
    {
        KernelCommandResult result = await _commands.RunAsync(_ipCommand, ["-j", "link", "show", "dev", interfaceName], null, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode == 0) return true;
        string text = result.StdErr + "\n" + result.StdOut;
        if (text.Contains("does not exist", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("cannot find device", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("no such device", StringComparison.OrdinalIgnoreCase)) return false;
        throw new KernelGatewayException($"ip link show dev {interfaceName} failed (exit {result.ExitCode}): {Describe(result)}");
    }

    private async Task ReadLoopAsync(CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[MaxPacketBuffer];
        try
        {
            ITunDevice tun = _tun ?? throw new KernelGatewayException("Kernel gateway TUN device is not open.");
            while (!cancellationToken.IsCancellationRequested)
            {
                int count = await tun.ReadPacketAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (count == 0) break;
                if (count < 0)
                {
                    Interlocked.Increment(ref _malformedTunPackets);
                    continue;
                }
                Interlocked.Increment(ref _packetsRead);
                Func<ReadOnlyMemory<byte>, ValueTask>? handler = _onPacket;
                if (handler is null)
                {
                    Interlocked.Increment(ref _handlerFailures);
                    continue;
                }
                try { await handler(buffer.AsMemory(0, count)).ConfigureAwait(false); }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { break; }
                catch (Exception) { Interlocked.Increment(ref _handlerFailures); }
            }
            if (!cancellationToken.IsCancellationRequested)
                _runtimeFailure.TrySetResult(new KernelGatewayException("Kernel gateway TUN read loop stopped unexpectedly because the device closed."));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (Exception ex)
        {
            _runtimeFailure.TrySetResult(new KernelGatewayException("Kernel gateway TUN read loop failed: " + ex.Message, ex));
        }
    }

    private async Task<Exception?> RollbackFailedStartAsync()
    {
        Volatile.Write(ref _active, 0);
        Exception? failure = null;
        KernelGatewayJournal? journal = _journal;
        if (journal is not null)
        {
            try
            {
                await CleanupJournalAsync(journal, CancellationToken.None).ConfigureAwait(false);
                _journalStore.Delete();
                _journal = null;
            }
            catch (Exception ex) { failure = ex; }
        }
        try { await CloseTunAsync().ConfigureAwait(false); }
        catch (Exception ex) { failure = failure is null ? ex : new AggregateException(failure, ex); }
        try { _lock?.Dispose(); _lock = null; }
        catch (Exception ex) { failure = failure is null ? ex : new AggregateException(failure, ex); }
        return failure;
    }

    private async Task CloseTunAsync()
    {
        ITunDevice? tun = Interlocked.Exchange(ref _tun, null);
        if (tun is not null) await tun.DisposeAsync().ConfigureAwait(false);
    }

    private sealed record CleanupOutcome(int RulesRemoved, bool RoutesFlushed, bool NftTableRemoved, int SysctlsRestored, int FirewallRulesRemoved);

    private async Task<CleanupOutcome> CleanupJournalAsync(KernelGatewayJournal journal, CancellationToken cancellationToken)
    {
        var errors = new List<string>();
        int rulesRemoved = 0;
        bool routesFlushed = false;
        bool nftRemoved = false;
        int sysctlsRestored = 0;
        int firewallRulesRemoved = 0;
        try { firewallRulesRemoved = await RemoveFirewallRulesAsync(journal, errors, cancellationToken).ConfigureAwait(false); }
        catch (Exception ex) { errors.Add($"filter-FORWARD allow rules: {ex.Message}"); }
        try { await RemoveCreatedFilterTablesAsync(journal, errors, cancellationToken).ConfigureAwait(false); }
        catch (Exception ex) { errors.Add($"empty filter tables: {ex.Message}"); }
        foreach (AddressFamily family in journal.Rules.Select(rule => rule.Family).Distinct())
        {
            try { rulesRemoved += await RemoveRuleFamilyAsync(family, journal, errors, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) { errors.Add($"rules for {family}: {ex.Message}"); }
        }
        foreach (AddressFamily family in journal.Routes.Select(route => route.Family).Distinct())
        {
            try { if (await FlushRouteFamilyAsync(family, journal, cancellationToken).ConfigureAwait(false)) routesFlushed = true; }
            catch (Exception ex) { errors.Add($"routes for {family}: {ex.Message}"); }
        }
        try { nftRemoved = await RemoveNftTableAsync(journal, cancellationToken).ConfigureAwait(false); }
        catch (Exception ex) { errors.Add($"nftables: {ex.Message}"); }
        foreach (KernelGatewaySysctlChange change in journal.Sysctls)
        {
            try { sysctlsRestored += RestoreSysctl(change, errors); }
            catch (Exception ex) { errors.Add($"sysctl {change.Name}: {ex.Message}"); }
        }
        if (errors.Count > 0)
        {
            string message = string.Join("; ", errors);
            if (message.Length > 3500) message = message[..3500] + "…";
            throw new KernelGatewayException($"Kernel gateway cleanup is incomplete; the journal at '{_journalStore.FilePath}' is kept: {message}");
        }
        return new CleanupOutcome(rulesRemoved, routesFlushed, nftRemoved, sysctlsRestored, firewallRulesRemoved);
    }

    private async Task<int> RemoveFirewallRulesAsync(KernelGatewayJournal journal, List<string> errors, CancellationToken cancellationToken)
    {
        int removed = 0;
        foreach (KernelGatewayFirewallRuleSpec rule in journal.FirewallRules)
        {
            string executable = KernelGatewayPlanner.GetFirewallExecutable(rule.Family);
            string scope = $"{executable} FORWARD rule for interface '{rule.InterfaceName}' ({rule.Direction})";
            KernelCommandResult present;
            try
            {
                present = await _commands.RunAsync(executable,
                    KernelGatewayPlanner.BuildFirewallRuleArgs(rule, journal.OwnershipMarker, check: true), null, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) { errors.Add($"could not inspect {scope}: {ex.Message}"); continue; }
            if (IsIptablesRuleMissing(present)) continue;
            if (present.ExitCode != 0) { errors.Add($"could not inspect {scope} (exit {present.ExitCode}): {Describe(present)}"); continue; }
            KernelCommandResult delete;
            try
            {
                delete = await _commands.RunAsync(executable,
                    KernelGatewayPlanner.BuildFirewallRuleArgs(rule, journal.OwnershipMarker, delete: true), null, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) { errors.Add($"could not delete {scope}: {ex.Message}"); continue; }
            if (delete.ExitCode == 0) { removed++; continue; }
            if (!IsIptablesRuleMissing(delete)) errors.Add($"deleting {scope} failed (exit {delete.ExitCode}): {Describe(delete)}");
        }
        foreach (KernelGatewayFirewallRuleSpec rule in journal.FirewallRules)
        {
            string executable = KernelGatewayPlanner.GetFirewallExecutable(rule.Family);
            try
            {
                if (await FirewallRulePresentAsync(rule, journal.OwnershipMarker, cancellationToken).ConfigureAwait(false))
                    errors.Add($"{executable} FORWARD rule for interface '{rule.InterfaceName}' ({rule.Direction}) is still present after cleanup");
            }
            catch (Exception ex) { errors.Add($"could not verify removal of {executable} FORWARD rule ({rule.Direction}): {ex.Message}"); }
        }
        return removed;
    }

    private async Task RemoveCreatedFilterTablesAsync(KernelGatewayJournal journal, List<string> errors, CancellationToken cancellationToken)
    {
        foreach (AddressFamily family in journal.CreatedFilterTables ?? [])
        {
            string nftFamily = family == AddressFamily.InterNetwork ? "ip" : "ip6";
            string scope = $"nft table {nftFamily} filter";
            KernelCommandResult list;
            try { list = await _commands.RunAsync(_nftCommand, ["-j", "list", "table", nftFamily, "filter"], null, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) { errors.Add($"could not inspect {scope}: {ex.Message}"); continue; }
            if (list.ExitCode != 0) continue; // Never created (or already removed).
            bool onlyEmptyForward;
            try { onlyEmptyForward = KernelGatewayParsers.IsOnlyEmptyFilterForwardTable(list.StdOut, nftFamily); }
            catch (Exception ex) { errors.Add($"could not parse {scope}: {ex.Message}"); continue; }
            // Another process added chains, rules or objects to the table: leave it alone.
            if (!onlyEmptyForward) continue;
            KernelCommandResult delete;
            try { delete = await _commands.RunAsync(_nftCommand, ["delete", "table", nftFamily, "filter"], null, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) { errors.Add($"could not delete {scope}: {ex.Message}"); continue; }
            if (delete.ExitCode != 0) { errors.Add($"deleting {scope} failed (exit {delete.ExitCode}): {Describe(delete)}"); continue; }
            IReadOnlyList<string> remaining;
            try { remaining = await ListNftTablesAsync(cancellationToken, nftFamily).ConfigureAwait(false); }
            catch (Exception ex) { errors.Add($"could not verify removal of {scope}: {ex.Message}"); continue; }
            if (remaining.Contains("filter", StringComparer.Ordinal)) errors.Add($"{scope} is still present after cleanup");
        }
    }
    private async Task<bool> FirewallRulePresentAsync(KernelGatewayFirewallRuleSpec rule, string ownershipMarker, CancellationToken cancellationToken)
    {
        string executable = KernelGatewayPlanner.GetFirewallExecutable(rule.Family);
        KernelCommandResult result = await _commands.RunAsync(executable,
            KernelGatewayPlanner.BuildFirewallRuleArgs(rule, ownershipMarker, check: true), null, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode == 0) return true;
        if (IsIptablesRuleMissing(result)) return false;
        throw new KernelGatewayException($"could not inspect {executable} FORWARD rule for interface '{rule.InterfaceName}' ({rule.Direction}) (exit {result.ExitCode}): {Describe(result)}");
    }

    private static bool IsIptablesRuleMissing(KernelCommandResult result)
    {
        if (result.ExitCode == 1) return true;
        string text = result.StdErr + "\n" + result.StdOut;
        return text.Contains("Bad rule", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("does a matching rule exist", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("No chain/target/match", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<int> RemoveRuleFamilyAsync(AddressFamily family, KernelGatewayJournal journal, List<string> errors, CancellationToken cancellationToken)
    {
        KernelGatewayRuleSpec[] specifications = journal.Rules.Where(rule => rule.Family == family).ToArray();
        if (specifications.Length == 0) return 0;
        ParsedIpRule[] before;
        try { before = (await ReadRulesAsync(family, cancellationToken).ConfigureAwait(false)).ToArray(); }
        catch (Exception ex) { errors.Add($"could not read {family} rules: {ex.Message}"); return 0; }
        int removed = 0;
        foreach (KernelGatewayRuleSpec specification in specifications)
        {
            if (!before.Any(rule => KernelGatewayParsers.RuleMatches(rule, specification))) continue;
            KernelCommandResult result;
            try { result = await _commands.RunAsync(_ipCommand, KernelGatewayPlanner.BuildRuleDeleteArgs(specification), null, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) { errors.Add($"could not delete {family} rule {specification.Destination}: {ex.Message}"); continue; }
            if (result.ExitCode == 0) { removed++; continue; }
            if (!IsIpObjectMissing(result))
                errors.Add($"deleting {family} rule {specification.Destination} failed (exit {result.ExitCode}): {Describe(result)}");
        }
        try
        {
            ParsedIpRule[] after = (await ReadRulesAsync(family, cancellationToken).ConfigureAwait(false)).ToArray();
            foreach (KernelGatewayRuleSpec specification in specifications)
                if (after.Any(rule => KernelGatewayParsers.RuleMatches(rule, specification)))
                    errors.Add($"{family} rule {specification.Destination} is still present after cleanup");
        }
        catch (Exception ex) { errors.Add($"could not verify removal of {family} rules: {ex.Message}"); }
        return removed;
    }

    private static bool IsIpObjectMissing(KernelCommandResult result)
    {
        string text = result.StdErr + "\n" + result.StdOut;
        return text.Contains("No such file or directory", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("Cannot find device", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("No such process", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<bool> FlushRouteFamilyAsync(AddressFamily family, KernelGatewayJournal journal, CancellationToken cancellationToken)
    {
        bool had = await ReadRouteTableNonEmptyAsync(family, journal.RouteTable, cancellationToken).ConfigureAwait(false);
        if (had)
        {
            KernelCommandResult result = await _commands.RunAsync(_ipCommand, KernelGatewayPlanner.BuildRouteFlushArgs(family, journal.RouteTable), null, cancellationToken).ConfigureAwait(false);
            if (result.ExitCode != 0 && !IsIpObjectMissing(result) && !IsRouteTableMissing(result))
                throw new KernelGatewayException($"ip route flush table {journal.RouteTable} failed (exit {result.ExitCode}): {Describe(result)}");
        }
        if (await ReadRouteTableNonEmptyAsync(family, journal.RouteTable, cancellationToken).ConfigureAwait(false))
            throw new KernelGatewayException($"ip route table {journal.RouteTable} still contains routes after cleanup");
        return had;
    }

    private static bool IsNftTableMissing(KernelCommandResult result)
    {
        string text = result.StdErr + "\n" + result.StdOut;
        return text.Contains("No such file or directory", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("does not exist", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<bool> RemoveNftTableAsync(KernelGatewayJournal journal, CancellationToken cancellationToken)
    {
        KernelCommandResult list = await _commands.RunAsync(_nftCommand, ["-j", "list", "table", "inet", journal.NftTableName], null, cancellationToken).ConfigureAwait(false);
        if (list.ExitCode != 0)
        {
            if (IsNftTableMissing(list)) return false;
            throw new KernelGatewayException($"could not list nft table inet {journal.NftTableName}: {Describe(list)}");
        }
        bool owned;
        try { owned = KernelGatewayParsers.NftTableOwned(list.StdOut, journal.OwnershipMarker); }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or FormatException)
        { throw new KernelGatewayException($"nft list table inet {journal.NftTableName} returned invalid JSON: {ex.Message}"); }
        if (!owned)
            throw new KernelGatewayException($"refusing to delete nft table inet {journal.NftTableName}: ownership marker '{journal.OwnershipMarker}' is absent (another process may own it)");
        KernelCommandResult delete = await _commands.RunAsync(_nftCommand, ["delete", "table", "inet", journal.NftTableName], null, cancellationToken).ConfigureAwait(false);
        if (delete.ExitCode != 0 && !IsNftTableMissing(delete))
            throw new KernelGatewayException($"deleting nft table inet {journal.NftTableName} failed (exit {delete.ExitCode}): {Describe(delete)}");
        KernelCommandResult verify = await _commands.RunAsync(_nftCommand, ["-j", "list", "table", "inet", journal.NftTableName], null, cancellationToken).ConfigureAwait(false);
        if (verify.ExitCode == 0)
            throw new KernelGatewayException($"nft table inet {journal.NftTableName} is still present after cleanup");
        if (!IsNftTableMissing(verify))
            throw new KernelGatewayException($"could not verify removal of nft table inet {journal.NftTableName}: {Describe(verify)}");
        return true;
    }

    private int RestoreSysctl(KernelGatewaySysctlChange change, List<string> errors)
    {
        if (!change.Changed) return 0;
        string? current;
        try { current = _sysctls.Read(change.Name); }
        catch (Exception ex) { errors.Add($"could not read sysctl {change.Name}: {ex.Message}"); return 0; }
        if (current is null) { errors.Add($"could not read sysctl {change.Name} for restoration"); return 0; }
        if (string.Equals(current, change.PreviousValue, StringComparison.Ordinal)) return 0;
        if (!string.Equals(current, change.AppliedValue, StringComparison.Ordinal))
        {
            errors.Add($"sysctl {change.Name} is '{current}'; expected '{change.AppliedValue}' to restore '{change.PreviousValue}' — refusing to overwrite a foreign value");
            return 0;
        }
        try { _sysctls.Write(change.Name, change.PreviousValue); }
        catch (Exception ex) { errors.Add($"could not restore sysctl {change.Name}: {ex.Message}"); return 0; }
        string? after;
        try { after = _sysctls.Read(change.Name); }
        catch (Exception ex) { errors.Add($"could not verify sysctl {change.Name}: {ex.Message}"); return 0; }
        if (!string.Equals(after, change.PreviousValue, StringComparison.Ordinal))
        {
            errors.Add($"sysctl {change.Name} did not read back as '{change.PreviousValue}' after restoration");
            return 0;
        }
        return 1;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Volatile.Write(ref _active, 0);
        Exception? failure = null;
        CancellationTokenSource? loopCts = _loopCts;
        if (loopCts is not null)
        {
            try { loopCts.Cancel(); } catch (Exception ex) { failure = ex; }
        }
        Task? loop = _readLoop;
        if (loop is not null)
        {
            try { await loop.ConfigureAwait(false); }
            catch (Exception ex) { failure = failure is null ? ex : new AggregateException(failure, ex); }
        }
        try { await CloseTunAsync().ConfigureAwait(false); }
        catch (Exception ex) { failure = failure is null ? ex : new AggregateException(failure, ex); }
        KernelGatewayJournal? journal = _journal;
        if (journal is not null)
        {
            try
            {
                await CleanupJournalAsync(journal, CancellationToken.None).ConfigureAwait(false);
                _journalStore.Delete();
                _journal = null;
            }
            catch (Exception ex) { failure = failure is null ? ex : new AggregateException(failure, ex); }
        }
        try { _lock?.Dispose(); _lock = null; }
        catch (Exception ex) { failure = failure is null ? ex : new AggregateException(failure, ex); }
        loopCts?.Dispose();
        _loopCts = null;
        _readLoop = null;
        if (failure is not null) ExceptionDispatchInfo.Capture(failure).Throw();
    }
}
