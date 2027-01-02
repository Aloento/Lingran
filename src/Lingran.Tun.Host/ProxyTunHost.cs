using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using Lingran.Client.Net;
using Lingran.Entry;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Platform;
using Lingran.SplitTun.Protection;
using Lingran.SplitTun.Routing;
using Lingran.TcpStack;
using Lingran.Tun.Host.Platforms.Windows;
using Lingran.Tun.Platform;
using Lingran.Tun.Primitives;
using Lingran.Tun.Windows;
using ClientHostService = Lingran.ClientHost.ClientHost;
using ClientTunDevice = Lingran.Client.Net.ITunDevice;
using HostTunDevice = Lingran.Tun.ITunDevice;
using TunParsedIpPacket = Lingran.Tun.Packets.ParsedIpPacket;

namespace Lingran.Tun.Host;

/// <summary>
/// Cross-platform TUN host for the three client carriers. It opens a TUN device, recovers stale route
/// journals, prepares/applies a journaled address/MTU/route transaction, and runs the shared
/// Client.Net TunPipeline with proxy-only TCP, UDP and ICMP adapters. Every flow is opened through the
/// injected openers (typically ClientHost.DispatchTunTcpAsync/DispatchTunUdpAsync/DispatchTunIcmpAsync),
/// so policy, fresh health and the single exit decision are reused with no direct fallback.
/// Normal stop and Run cancellation roll routes back while the device is still open; rollback failure
/// retains the journal and surfaces faulted state. DNS and system proxy settings are never touched.
/// </summary>
public sealed class ProxyTunHost : IAsyncDisposable
{
    private static readonly IPAddress DefaultIpv6Address = IPAddress.Parse("fd00::1");

    private static readonly IpPrefix[] PrivateCaptureRanges =
    [
        IpPrefix.Parse("10.0.0.0/8"),
        IpPrefix.Parse("172.16.0.0/12"),
        IpPrefix.Parse("192.168.0.0/16"),
        IpPrefix.Parse("100.64.0.0/10"),
        IpPrefix.Parse("fc00::/7"),
    ];

    private readonly ProxyTunHostOptions _options;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _statusLock = new();
    private readonly TaskCompletionSource _stopRequested = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private ITunPlatformBackend? _backend;
    private PlatformTunTransactionManager? _manager;
    private IPlatformJournalStore? _journalStore;
    private FilePlatformJournalStore? _ownedJournalStore;
    private WindowsL3PowerShellSession? _windowsSession;
    private PlatformTransactionJournal? _journal;
    private TunPipeline? _pipeline;
    private VpnHoodTcpTerminator? _terminator;
    private ProxyTcpConnectionHandler? _tcpHandler;
    private ProxyUdpTransport? _udpTransport;
    private ProxyIcmpEchoTransport? _icmpTransport;
    private ClientTunDevice? _device;
    private CancellationTokenSource? _stopCts;
    private Task? _pipelineTask;
    private ProxyTunHostState _state = ProxyTunHostState.Created;
    private string? _interfaceName;
    private int? _mtu;
    private string? _transactionId;
    private IReadOnlyList<IpPrefix> _captureRoutes = [];
    private IReadOnlyList<IpPrefix> _bypassRoutes = [];
    private string? _lastErrorCode;
    private int _disposeStarted;

    public ProxyTunHost(ProxyTunHostOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
    }

    /// <summary>
    /// Builds a host whose TCP, UDP and ICMP openers dispatch through the supplied ClientHost. The options
    /// must not already specify explicit flow openers.
    /// </summary>
    public ProxyTunHost(ClientHostService clientHost, ProxyTunHostOptions options)
    {
        ArgumentNullException.ThrowIfNull(clientHost);
        ArgumentNullException.ThrowIfNull(options);
        if (options.OpenTcpFlow is not null || options.OpenUdpFlow is not null || options.OpenIcmpFlow is not null)
            throw new ArgumentException("ClientHost wiring cannot be combined with explicit TCP, UDP or ICMP flow openers.", nameof(options));
        _options = options with
        {
            OpenTcpFlow = (source, destination, cancellationToken) => clientHost.DispatchTunTcpAsync(source, destination, cancellationToken),
            OpenUdpFlow = (source, destination, cancellationToken) => clientHost.DispatchTunUdpAsync(source, destination, cancellationToken),
            OpenIcmpFlow = (source, destination, cancellationToken) => clientHost.DispatchTunIcmpAsync(source, destination, cancellationToken),
        };
    }

    /// <summary>Point-in-time status. Pipeline and terminator statistics are null before start and after stop.</summary>
    public ProxyTunHostStatus Status
    {
        get
        {
            lock (_statusLock)
            {
                return new ProxyTunHostStatus(
                    _state,
                    _interfaceName,
                    _mtu,
                    _transactionId,
                    _captureRoutes,
                    _bypassRoutes,
                    _pipeline?.Counters.GetSnapshot(),
                    _terminator?.GetStatistics(),
                    _tcpHandler?.GetSnapshot(),
                    _udpTransport?.GetSnapshot(),
                    _icmpTransport?.GetSnapshot(),
                    _pipeline?.Nat.GetSnapshot(),
                    _lastErrorCode);
            }
        }
    }

    /// <summary>
    /// Validates options, opens the TUN device, recovers stale journals while the device exists, applies
    /// the journaled address and route transaction, and starts the packet pipeline. On any failure all
    /// acquired resources are cleaned up (including route rollback) before a typed error is thrown.
    /// </summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposeStarted) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_state != ProxyTunHostState.Created)
                throw new InvalidOperationException("A ProxyTunHost can only be started once.");
            ValidateOptions();
            SetState(ProxyTunHostState.Starting);
            _interfaceName = _options.InterfaceName;
            _mtu = _options.Mtu;
            try
            {
                try
                {
                    _backend = _options.Backend ?? await CreateDefaultBackendAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception exception)
                {
                    throw new ProxyTunHostException("tun.backend_unavailable", "The TUN platform backend could not be created.", exception);
                }
                try
                {
                    if (_options.JournalStore is not null)
                    {
                        _journalStore = _options.JournalStore;
                    }
                    else if (_options.StateDirectory is not null)
                    {
                        _ownedJournalStore = FilePlatformJournalStore.Open(_options.StateDirectory);
                        _journalStore = _ownedJournalStore;
                    }
                    else
                    {
                        _journalStore = new InMemoryPlatformJournalStore();
                    }
                }
                catch (WindowsTunHostException exception)
                {
                    throw new ProxyTunHostException(exception.Code, "The TUN journal store could not be opened.", exception);
                }
                _manager = new PlatformTunTransactionManager(_backend, _journalStore);

                ClientTunDevice device;
                try
                {
                    var openOptions = new ProxyTunOpenOptions
                    {
                        InterfaceName = _options.InterfaceName,
                        Mtu = _options.Mtu,
                        AdapterMode = _options.AdapterMode,
                        WintunDllPath = _options.WintunDllPath,
                    };
                    Func<ProxyTunOpenOptions, ClientTunDevice> opener = _options.OpenDevice ?? OpenDefaultDevice;
                    device = opener(openOptions) ?? throw new InvalidOperationException("The TUN device opener returned null.");
                }
                catch (Exception exception)
                {
                    throw new ProxyTunHostException("tun.device_open_failed", DeviceOpenFailureMessage(), exception);
                }
                _device = device;
                string? actualName = device.InterfaceName;
                if (string.IsNullOrWhiteSpace(actualName)) actualName = _options.InterfaceName;
                if (string.IsNullOrWhiteSpace(actualName))
                    throw new ProxyTunHostException("tun.device_no_interface_name", "The TUN device did not report an interface name.");
                _interfaceName = actualName.Trim();

                await RecoverStaleJournalsAsync(cancellationToken).ConfigureAwait(false);

                PlatformTunPlan plan;
                try
                {
                    plan = await BuildPlanAsync(actualName, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (ProxyTunHostException)
                {
                    throw;
                }
                catch (Exception exception)
                {
                    throw new ProxyTunHostException("tun.plan_rejected", "The TUN capture plan or local protection policy was rejected.", exception);
                }

                PlatformTunTransaction? transaction = null;
                try
                {
                    transaction = await _manager.PrepareAsync(plan, cancellationToken).ConfigureAwait(false);
                    _transactionId = transaction.TransactionId;
                    _journal = await _manager.ApplyAsync(transaction, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (PlatformTransactionRollbackException rollbackException)
                {
                    _transactionId = rollbackException.TransactionId;
                    _journal = await LoadFailedApplyJournalAsync(transaction, rollbackException.TransactionId).ConfigureAwait(false);
                    throw new ProxyTunHostException("tun.route_apply_failed",
                        "The TUN route transaction could not be applied; its rollback did not complete and the journal is retained for recovery.", rollbackException);
                }
                catch (Exception exception)
                {
                    throw new ProxyTunHostException("tun.route_apply_failed", "The TUN route transaction could not be prepared or applied.", exception);
                }
                _transactionId = _journal.TransactionId;
                lock (_statusLock)
                {
                    _captureRoutes = plan.CaptureRoutes.Select(static route => route.Prefix).ToArray();
                    _bypassRoutes = plan.BypassRoutes.Select(static route => route.Prefix).ToArray();
                }

                await StartPipelineAsync(plan).ConfigureAwait(false);
                SetState(ProxyTunHostState.Running);
            }
            catch (Exception exception)
            {
                Exception? cleanupFailure = await CleanupAfterFailedStartAsync().ConfigureAwait(false);
                if (cleanupFailure is not null)
                {
                    string code = cleanupFailure is ProxyTunHostException hostException ? hostException.Code : "tun.start_cleanup_failed";
                    SetLastErrorCode(code);
                    throw new ProxyTunHostException(code, "The TUN host could not start and cleanup also failed; the journal is retained for recovery.", new AggregateException(exception, cleanupFailure));
                }
                if (exception is OperationCanceledException && cancellationToken.IsCancellationRequested)
                {
                    SetLastErrorCode("tun.start_canceled");
                    throw;
                }
                if (exception is ProxyTunHostException hostStartException)
                {
                    SetLastErrorCode(hostStartException.Code);
                    if (Volatile.Read(ref _disposeStarted) != 0)
                        throw new ObjectDisposedException(nameof(ProxyTunHost));
                    ExceptionDispatchInfo.Capture(hostStartException).Throw();
                }
                SetLastErrorCode("tun.start_failed");
                throw new ProxyTunHostException("tun.start_failed", "The TUN host could not be started.", exception);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Starts the host and waits until the caller cancels, the pipeline ends unexpectedly, or the host is
    /// stopped externally. Cleanup always runs before this method returns.
    /// </summary>
    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        ProxyTunHostState state = Status.State;
        if (state == ProxyTunHostState.Created)
            await StartAsync(cancellationToken).ConfigureAwait(false);
        else if (state != ProxyTunHostState.Running)
            throw new InvalidOperationException("A ProxyTunHost can run only once and must be Created or Running.");
        Task pipelineTask;
        lock (_statusLock)
        {
            pipelineTask = _pipelineTask ?? throw new InvalidOperationException("The TUN pipeline task is unavailable.");
        }
        ProxyTunHostException? failure = null;
        try
        {
            Task cancellationTask = Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            Task completed = await Task.WhenAny(pipelineTask, cancellationTask).ConfigureAwait(false);
            if (ReferenceEquals(completed, pipelineTask) && !_stopRequested.Task.IsCompleted && !cancellationToken.IsCancellationRequested)
            {
                try
                {
                    await pipelineTask.ConfigureAwait(false);
                    failure = new ProxyTunHostException("tun.pipeline_ended", "The TUN packet pipeline ended before shutdown was requested.");
                }
                catch (Exception exception)
                {
                    failure = new ProxyTunHostException("tun.pipeline_failed", "The TUN packet pipeline faulted.", exception);
                }
            }
            else if (!ReferenceEquals(completed, pipelineTask))
            {
                try { await cancellationTask.ConfigureAwait(false); }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
                _stopCts?.Cancel();
            }
        }
        finally
        {
            try
            {
                await StopAsyncCore(ignorePipelineFault: failure?.Code == "tun.pipeline_failed").ConfigureAwait(false);
            }
            catch (Exception stopException)
            {
                if (failure is null)
                {
                    failure = stopException as ProxyTunHostException
                        ?? new ProxyTunHostException("tun.cleanup_failed", "The TUN host could not clean up completely.", stopException);
                }
                else
                {
                    failure = new ProxyTunHostException("tun.rollback_failed", "The TUN pipeline failed and cleanup also failed; the journal is retained for recovery.", new AggregateException(failure, stopException));
                }
            }
        }
        if (failure is not null)
        {
            SetLastErrorCode(failure.Code);
            throw failure;
        }
    }

    /// <summary>
    /// Stops the pipeline, disposes the TCP terminator, rolls the route transaction back while the device
    /// is still open, then disposes the pipeline (and its owned device). Safe to call after a failed start
    /// or more than once. A failed rollback retains the journal, marks the host Faulted, and throws.
    /// </summary>
    public Task StopAsync() => StopAsyncCore(ignorePipelineFault: false);

    private async Task StopAsyncCore(bool ignorePipelineFault)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_state == ProxyTunHostState.Created)
            {
                SetState(ProxyTunHostState.Stopped);
                return;
            }
            if (_state is ProxyTunHostState.Stopped or ProxyTunHostState.Faulted)
                return;
            if (_state == ProxyTunHostState.Starting)
                return;
            SetState(ProxyTunHostState.Stopping);
            _stopRequested.TrySetResult();
            try { _stopCts?.Cancel(); } catch (ObjectDisposedException) { }
            Exception? rollbackFailure = null;
            Exception? cleanupFailure = null;
            Task? pipelineTask = _pipelineTask;
            if (pipelineTask is not null)
            {
                try { await pipelineTask.ConfigureAwait(false); }
                catch (Exception) when (ignorePipelineFault) { }
                catch (Exception exception) { cleanupFailure = new ProxyTunHostException("tun.pipeline_failed", "The TUN packet pipeline faulted during shutdown.", exception); }
            }
            if (_terminator is not null)
            {
                try { await _terminator.DisposeAsync().ConfigureAwait(false); }
                catch (Exception exception) { cleanupFailure ??= new ProxyTunHostException("tun.cleanup_failed", "The TCP terminator did not dispose cleanly.", exception); }
            }
            if (_journal is not null && _journal.Status != PlatformTransactionStatus.RolledBack)
            {
                try
                {
                    _journal = await _manager!.RollbackAsync(_journal, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    rollbackFailure = new ProxyTunHostException("tun.rollback_failed", "The TUN route transaction rollback failed; the journal is retained for recovery.", exception);
                }
            }
            if (_pipeline is not null)
            {
                try { await _pipeline.DisposeAsync().ConfigureAwait(false); }
                catch (Exception exception) { cleanupFailure ??= new ProxyTunHostException("tun.cleanup_failed", "The TUN packet pipeline or device did not dispose cleanly.", exception); }
            }
            else if (_device is not null)
            {
                try { await _device.DisposeAsync().ConfigureAwait(false); }
                catch (Exception exception) { cleanupFailure ??= new ProxyTunHostException("tun.cleanup_failed", "The TUN device did not dispose cleanly.", exception); }
            }
            await DisposeOwnedWindowsSessionAsync().ConfigureAwait(false);
            DisposeOwnedJournalStore();
            _terminator = null;
            _pipeline = null;
            _device = null;
            _pipelineTask = null;
            CancellationTokenSource? stopCts = _stopCts;
            _stopCts = null;
            stopCts?.Dispose();
            Exception? terminal = rollbackFailure ?? cleanupFailure;
            lock (_statusLock)
            {
                _lastErrorCode = terminal is ProxyTunHostException host ? host.Code : terminal is null ? null : "tun.cleanup_failed";
                _state = terminal is null ? ProxyTunHostState.Stopped : ProxyTunHostState.Faulted;
            }
            if (terminal is not null)
                ExceptionDispatchInfo.Capture(terminal).Throw();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposeStarted, 1) != 0)
            return;
        await StopAsync().ConfigureAwait(false);
    }

    private async ValueTask<Exception?> CleanupAfterFailedStartAsync()
    {
        Exception? failure = null;
        try { _stopCts?.Cancel(); } catch (ObjectDisposedException) { }
        Task? pipelineTask = _pipelineTask;
        if (pipelineTask is not null)
        {
            try { await pipelineTask.ConfigureAwait(false); }
            catch (Exception exception) { failure = new ProxyTunHostException("tun.pipeline_failed", "The TUN packet pipeline faulted during startup cleanup.", exception); }
        }
        if (_terminator is not null)
        {
            try { await _terminator.DisposeAsync().ConfigureAwait(false); }
            catch (Exception exception) { failure ??= new ProxyTunHostException("tun.cleanup_failed", "The TCP terminator did not dispose cleanly during startup cleanup.", exception); }
        }
        if (_journal is not null && _journal.Status != PlatformTransactionStatus.RolledBack)
        {
            try
            {
                _journal = await _manager!.RollbackAsync(_journal, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                failure = new ProxyTunHostException("tun.rollback_failed", "The TUN route transaction rollback failed during startup cleanup; the journal is retained for recovery.", exception);
            }
        }
        if (_pipeline is not null)
        {
            try { await _pipeline.DisposeAsync().ConfigureAwait(false); }
            catch (Exception exception) { failure ??= new ProxyTunHostException("tun.cleanup_failed", "The TUN packet pipeline or device did not dispose cleanly during startup cleanup.", exception); }
        }
        else if (_device is not null)
        {
            try { await _device.DisposeAsync().ConfigureAwait(false); }
            catch (Exception exception) { failure ??= new ProxyTunHostException("tun.cleanup_failed", "The TUN device did not dispose cleanly during startup cleanup.", exception); }
        }
        await DisposeOwnedWindowsSessionAsync().ConfigureAwait(false);
        DisposeOwnedJournalStore();
        _terminator = null;
        _pipeline = null;
        _device = null;
        _pipelineTask = null;
        CancellationTokenSource? stopCts = _stopCts;
        _stopCts = null;
        stopCts?.Dispose();
        lock (_statusLock)
        {
            _lastErrorCode = failure is ProxyTunHostException host ? host.Code : failure is null ? null : "tun.cleanup_failed";
            _state = ProxyTunHostState.Faulted;
        }
        return failure;
    }

    private async ValueTask DisposeOwnedWindowsSessionAsync()
    {
        WindowsL3PowerShellSession? session = _windowsSession;
        _windowsSession = null;
        if (session is not null)
        {
            try { await session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private void DisposeOwnedJournalStore()
    {
        FilePlatformJournalStore? store = _ownedJournalStore;
        _ownedJournalStore = null;
        if (store is not null)
        {
            try { store.Dispose(); } catch (Exception) { }
        }
    }

    private async ValueTask<PlatformTransactionJournal> LoadFailedApplyJournalAsync(PlatformTunTransaction? transaction, string transactionId)
    {
        try
        {
            if (_journalStore is not null)
            {
                PlatformTransactionJournal? persisted = await _journalStore.LoadAsync(transactionId, CancellationToken.None).ConfigureAwait(false);
                if (persisted is not null) return persisted;
            }
        }
        catch (Exception)
        {
        }
        if (transaction is not null)
            return transaction.Journal with { Status = PlatformTransactionStatus.RollbackFailed };
        return new PlatformTransactionJournal
        {
            TransactionId = transactionId,
            PlatformId = _backend?.PlatformId ?? "unknown",
            Description = "TUN route apply rollback failure",
            Status = PlatformTransactionStatus.RollbackFailed,
            Entries = System.Collections.Immutable.ImmutableArray<PlatformJournalEntry>.Empty,
        };
    }

    private async ValueTask RecoverStaleJournalsAsync(CancellationToken cancellationToken)
    {
        try
        {
            if (_journalStore is ITunJournalInventory inventory)
            {
                IReadOnlyList<PlatformTransactionJournal> all = await inventory.LoadAllAsync(cancellationToken).ConfigureAwait(false)
                    ?? throw new InvalidOperationException("The TUN journal inventory returned null.");
                foreach (PlatformTransactionJournal journal in all)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (journal is null)
                        throw new InvalidOperationException("The TUN journal inventory returned a null journal.");
                    if (!string.Equals(journal.PlatformId, _backend!.PlatformId, StringComparison.Ordinal) || !JournalBelongsToCurrentAdapter(journal))
                        continue;
                    switch (journal.Status)
                    {
                        case PlatformTransactionStatus.RolledBack:
                            break;
                        case PlatformTransactionStatus.Prepared:
                            await _journalStore!.SaveAsync(journal with { Status = PlatformTransactionStatus.RolledBack }, cancellationToken).ConfigureAwait(false);
                            break;
                        case PlatformTransactionStatus.Applied:
                        case PlatformTransactionStatus.Applying:
                        case PlatformTransactionStatus.RollingBack:
                        case PlatformTransactionStatus.RollbackFailed:
                            await _manager!.RollbackAsync(journal, cancellationToken).ConfigureAwait(false);
                            break;
                        default:
                            throw new InvalidOperationException("A stored TUN journal has an unsupported status.");
                    }
                }
                return;
            }
            PlatformRecoveryReport report = await _manager!.RecoverAsync(cancellationToken).ConfigureAwait(false);
            if (report.UnresolvedTransactionIds.Length != 0)
                throw new ProxyTunHostException("tun.recovery_failed", "An incomplete TUN transaction could not be restored; the journal is retained.");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (ProxyTunHostException)
        {
            throw;
        }
        catch (Exception exception)
        {
            throw new ProxyTunHostException("tun.recovery_failed", "A previous TUN route transaction could not be recovered before startup; the journal is retained.", exception);
        }
    }

    private bool JournalBelongsToCurrentAdapter(PlatformTransactionJournal journal) =>
        _backend is not ITunJournalAdapterScope scope || scope.OwnsJournal(journal, _interfaceName ?? _options.InterfaceName ?? string.Empty);

    private async ValueTask<PlatformTunPlan> BuildPlanAsync(string interfaceName, CancellationToken cancellationToken)
    {
        var localInterfaces = new List<LocalInterface>(_options.LocalInterfaces);
        if (_backend is WindowsTunPlatformBackend windowsBackend)
            localInterfaces.AddRange(await windowsBackend.ReadLocalInterfacesAsync(cancellationToken).ConfigureAwait(false));
        else if (_options.Backend is null && OperatingSystem.IsWindows())
            localInterfaces.AddRange(ReadLocalInterfaces());
        IPAddress ipv4 = IpAddressNormalizer.Normalize(_options.IPv4Address);
        localInterfaces.Add(new LocalInterface(ipv4, 32));
        IPAddress? ipv6 = null;
        if (_options.EnableIpv6)
        {
            ipv6 = IpAddressNormalizer.Normalize(_options.IPv6Address ?? DefaultIpv6Address);
            localInterfaces.Add(new LocalInterface(ipv6, 128));
        }

        IPAddress[] relayEndpoints = _options.RelayEndpoints.Select(IpAddressNormalizer.Normalize).ToArray();
        CaptureConfiguration capture = ResolveCaptureConfiguration();
        IReadOnlyList<IpPrefix> captureIntent = capture.Mode is CaptureMode.Default or CaptureMode.FullTunnel
            ? (_options.EnableIpv6 ? [IpPrefix.IPv4All, IpPrefix.IPv6All] : [IpPrefix.IPv4All])
            : capture.IncludedRoutes ?? [];
        // BypassLan (default): private LAN ranges are never opted in, so full mode leaves them on the
        // physical network and split routes covering them collapse to bypasses. Setting it false keeps
        // the explicit remote-private opt-in while mandatory never-proxy protections still win.
        IReadOnlyList<IpPrefix> privateOptIns = _options.BypassLan
            ? []
            : IpPrefixMath.Intersect(captureIntent, PrivateCaptureRanges);
        ProtectionPolicy protections = ProtectionPolicy.Create(
            remotePrivateOptIns: privateOptIns,
            relayEndpoints: relayEndpoints,
            localInterfaces: localInterfaces,
            platformReservedPrefixes: _options.PlatformReservedPrefixes);
        CapturePlan capturePlan = CapturePlan.Create(capture, protections);
        if (capturePlan.EffectiveRoutes.Length == 0)
            throw new ProxyTunHostException("tun.no_effective_capture", "No capture route remains after mandatory protections and private-default rules; startup is refused.");
        if (!_options.EnableIpv6 && capturePlan.EffectiveRoutes.Any(static prefix => !prefix.IsIPv4))
            throw new ProxyTunHostException("tun.ipv6_disabled", "IPv6 capture is disabled but the plan contains IPv6 capture routes.");
        var interfaceRequest = new TunInterfaceRequest(interfaceName, ipv4, ipv6, _options.Mtu);
        return PlatformTunPlan.Create(capturePlan, interfaceRequest);
    }

    private CaptureConfiguration ResolveCaptureConfiguration()
    {
        if (_options.EnableIpv6) return _options.Capture;
        CaptureConfiguration capture = _options.Capture;
        if (capture.Mode is CaptureMode.Default or CaptureMode.FullTunnel)
            return CaptureConfiguration.Split(IpPrefix.IPv4All);
        if (capture.Mode == CaptureMode.SplitTunnel && capture.IncludedRoutes is not null)
            return CaptureConfiguration.Split(capture.IncludedRoutes.Where(static prefix => prefix.IsIPv4).ToArray());
        return capture;
    }

    private async Task StartPipelineAsync(PlatformTunPlan plan)
    {
        ClientTunDevice device = _device ?? throw new InvalidOperationException("The TUN device is not open.");
        var gate = new TunDestinationGate(plan.CaptureRoutes.Select(static route => route.Prefix), plan.BypassRoutes.Select(static route => route.Prefix));
        var router = new TunFlowRouter(gate);
        var pipelineOptions = new TunPipelineOptions
        {
            AllowIpv6 = _options.EnableIpv6,
            InterceptDns = false,
            AllowProtectedDestinations = false,
            IcmpEchoTimeout = _options.IcmpTimeout,
            Nat = _options.NatOptions ?? new UdpNatOptions(),
        };
        ProxyUdpTransport udp = new(_options.OpenUdpFlow!, _options.MaxUdpFlows, _options.UdpReceiveQueueCapacity, _options.FlowOpenTimeout);
        ProxyIcmpEchoTransport icmp = new(
            _options.OpenIcmpFlow!,
            _options.MaxConcurrentIcmpEchoes,
            _options.IcmpTimeout + TimeSpan.FromSeconds(1),
            gate.Allows);
        TunPipeline? pipeline = null;
        try
        {
            pipeline = new TunPipeline(
                device,
                router,
                pipelineOptions,
                dnsInterceptor: null,
                directTransport: null,
                proxyTransport: udp,
                tcpTerminator: null,
                clock: null,
                icmpTransport: icmp);
            var handler = new ProxyTcpConnectionHandler(_options.OpenTcpFlow!, gate, _options.FlowOpenTimeout);
            var terminator = new VpnHoodTcpTerminator(handler, _options.TcpOptions);
            _device = null;
            _pipeline = pipeline;
            _terminator = terminator;
            _tcpHandler = handler;
            _udpTransport = udp;
            _icmpTransport = icmp;
            terminator.AttachSink(pipeline);
            pipeline.TcpTerminator = terminator;
            pipeline.IcmpEchoTransport = icmp;
            _stopCts = new CancellationTokenSource();
            _pipelineTask = pipeline.RunAsync(_stopCts.Token).AsTask();
        }
        catch (Exception exception) when (exception is not ProxyTunHostException)
        {
            if (pipeline is null)
            {
                try { await udp.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            throw new ProxyTunHostException("tun.pipeline_start_failed", "The TUN packet pipeline or protocol stack could not be started.", exception);
        }
    }

    private void ValidateOptions()
    {
        ArgumentNullException.ThrowIfNull(_options);
        string? name = _options.InterfaceName;
        if (name is not null)
        {
            if (name.Length == 0 || name.Length > 127 || name != name.Trim() || name.Any(char.IsControl)
                || name.Any(char.IsWhiteSpace) || name.Contains('|', StringComparison.Ordinal) || name.Contains('/', StringComparison.Ordinal))
                throw new ProxyTunHostException("tun.invalid_options", "The TUN interface name must be non-empty, trimmed, at most 127 characters, and contain no whitespace, control characters, '|' or '/'.");
        }
        if (_options.Mtu is < 1280 or > 1500)
            throw new ProxyTunHostException("tun.invalid_options", "The TUN MTU must be between 1280 and 1500.");
        if (!Enum.IsDefined(_options.AdapterMode))
            throw new ProxyTunHostException("tun.invalid_options", "The Wintun adapter mode is not supported.");
        if (_options.WintunDllPath is not null
            && (string.IsNullOrWhiteSpace(_options.WintunDllPath) || _options.WintunDllPath.Contains('\0') || !Path.IsPathFullyQualified(_options.WintunDllPath)))
            throw new ProxyTunHostException("tun.invalid_options", "The wintun.dll path must be absolute or omitted.");
        IPAddress? ipv4 = _options.IPv4Address;
        if (ipv4 is null || !IsUsableTunnelAddress(ipv4, AddressFamily.InterNetwork))
            throw new ProxyTunHostException("tun.invalid_options", "The TUN IPv4 address must be a unicast, non-loopback, non-broadcast, non-multicast IPv4 address.");
        if (_options.EnableIpv6)
        {
            IPAddress? ipv6 = _options.IPv6Address ?? DefaultIpv6Address;
            if (ipv6.AddressFamily != AddressFamily.InterNetworkV6 || !IsUsableTunnelAddress(ipv6, AddressFamily.InterNetworkV6))
                throw new ProxyTunHostException("tun.invalid_options", "The TUN IPv6 address must be a native unicast, non-loopback, non-multicast, non-link-local IPv6 address.");
        }
        if (_options.Capture is null)
            throw new ProxyTunHostException("tun.invalid_options", "A capture configuration is required.");
        switch (_options.Capture.Mode)
        {
            case CaptureMode.Default:
            case CaptureMode.FullTunnel:
                if (_options.Capture.IncludedRoutes is not null)
                    throw new ProxyTunHostException("tun.invalid_options", "Default and full-tunnel capture modes do not accept an include list; use Split for explicit routes.");
                break;
            case CaptureMode.SplitTunnel:
                if (_options.Capture.IncludedRoutes is null)
                    throw new ProxyTunHostException("tun.invalid_options", "The split-tunnel capture mode requires an explicit route list.");
                if (_options.Capture.IncludedRoutes.Count == 0)
                    throw new ProxyTunHostException("tun.no_capture_routes", "At least one capture route is required.");
                foreach (IpPrefix prefix in _options.Capture.IncludedRoutes)
                {
                    if (prefix.Network is null)
                        throw new ProxyTunHostException("tun.invalid_options", "Capture routes must be initialized CIDR prefixes.");
                }
                if (!_options.EnableIpv6 && !_options.Capture.IncludedRoutes.Any(static prefix => prefix.IsIPv4))
                    throw new ProxyTunHostException("tun.no_capture_routes", "At least one IPv4 capture route is required when IPv6 is disabled.");
                break;
            default:
                throw new ProxyTunHostException("tun.invalid_options", "The capture mode is not supported.");
        }
        if (_options.RelayEndpoints is null || _options.RelayEndpoints.Count == 0)
            throw new ProxyTunHostException("tun.relay_required", "At least one actual tunnel relay endpoint is required so its route can be protected.");
        foreach (IPAddress? relay in _options.RelayEndpoints)
        {
            if (relay is null || relay.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                throw new ProxyTunHostException("tun.invalid_options", "Relay endpoints must be IPv4 or IPv6 addresses.");
        }
        if (_options.LocalInterfaces is null || _options.LocalInterfaces.Any(static item => item is null))
            throw new ProxyTunHostException("tun.invalid_options", "Local interface protections cannot contain null entries.");
        if (_options.PlatformReservedPrefixes is null || _options.PlatformReservedPrefixes.Any(static prefix => prefix.Network is null))
            throw new ProxyTunHostException("tun.invalid_options", "Platform-reserved prefixes must be initialized CIDR prefixes.");
        if (_options.JournalStore is not null && _options.StateDirectory is not null)
            throw new ProxyTunHostException("tun.invalid_options", "Specify either a journal store or a state directory, not both.");
        if (_options.StateDirectory is not null
            && (string.IsNullOrWhiteSpace(_options.StateDirectory) || _options.StateDirectory.Length > 1024
                || _options.StateDirectory.Any(char.IsControl) || !Path.IsPathFullyQualified(_options.StateDirectory)))
            throw new ProxyTunHostException("tun.invalid_options", "The TUN state directory must be an absolute path of at most 1024 characters without control characters.");
        if (_options.OpenTcpFlow is null || _options.OpenUdpFlow is null || _options.OpenIcmpFlow is null)
            throw new ProxyTunHostException("tun.invalid_options", "TCP, UDP and ICMP flow openers are all required for the TUN host.");
        if (_options.TcpOptions is not null)
        {
            try { _options.TcpOptions.Validate(); }
            catch (ArgumentException exception)
            {
                throw new ProxyTunHostException("tun.invalid_options", "The TCP terminator limits are invalid; no device or route was touched.", exception);
            }
        }
        if (_options.WindowsOptions is not null)
        {
            try { WindowsL3ClientTunPlanner.ValidateOptions(_options.WindowsOptions); }
            catch (ArgumentException exception)
            {
                throw new ProxyTunHostException("tun.invalid_options", "The Windows TUN metric options are invalid; no device or route was touched.", exception);
            }
        }
        if (_options.NatOptions is not null)
        {
            UdpNatOptions nat = _options.NatOptions;
            if (nat.MaxSessions < 1 || nat.IdleTimeout <= TimeSpan.Zero || nat.FirstLocalPort < 1 || nat.FirstLocalPort > ushort.MaxValue
                || nat.LastLocalPort < nat.FirstLocalPort || nat.LastLocalPort > ushort.MaxValue
                || nat.LastLocalPort - nat.FirstLocalPort + 1 < nat.MaxSessions || nat.ReplyHopLimit == 0)
                throw new ProxyTunHostException("tun.invalid_options", "The UDP NAT options are invalid; no device or route was touched.");
        }
        if (_options.IcmpTimeout <= TimeSpan.Zero || _options.IcmpTimeout.TotalMilliseconds > uint.MaxValue - 1)
            throw new ProxyTunHostException("tun.invalid_options", "The ICMP echo timeout must be positive and fit the platform timer range.");
        if (_options.MaxConcurrentIcmpEchoes < 1)
            throw new ProxyTunHostException("tun.invalid_options", "MaxConcurrentIcmpEchoes must be at least 1.");
        if (_options.MaxUdpFlows < 1 || _options.UdpReceiveQueueCapacity < 1)
            throw new ProxyTunHostException("tun.invalid_options", "The UDP proxy flow and queue limits must be at least 1.");
        if (_options.FlowOpenTimeout <= TimeSpan.Zero)
            throw new ProxyTunHostException("tun.invalid_options", "The flow open timeout must be positive.");
    }

    private static IReadOnlyList<LocalInterface> ReadLocalInterfaces()
    {
        var interfaces = new List<LocalInterface>();
        try
        {
            foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up || adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (UnicastIPAddressInformation unicast in adapter.GetIPProperties().UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                        interfaces.Add(new LocalInterface(unicast.Address, unicast.PrefixLength));
                }
            }
        }
        catch (Exception exception) when (exception is NetworkInformationException or PlatformNotSupportedException)
        {
        }
        return interfaces;
    }

    private static bool IsUsableTunnelAddress(IPAddress address, AddressFamily expectedFamily)
    {
        if (address.AddressFamily != expectedFamily) return false;
        if (expectedFamily == AddressFamily.InterNetwork)
        {
            if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.Broadcast)) return false;
            byte first = address.GetAddressBytes()[0];
            return (first & 0xF0) != 0xE0;
        }
        if (address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.IPv6Loopback) || address.IsIPv6Multicast || address.IsIPv6LinkLocal) return false;
        if (address.IsIPv4MappedToIPv6) return false;
        return true;
    }

    private static string DeviceOpenFailureMessage() =>
        OperatingSystem.IsWindows()
            ? "The Wintun adapter could not be opened or created; elevation and the official wintun.dll next to the process may be required."
            : OperatingSystem.IsMacOS()
                ? "The utun device could not be opened; root or the system networking entitlement is required."
                : "The TUN device could not be opened; root or CAP_NET_ADMIN is required.";

    private async ValueTask<ITunPlatformBackend> CreateDefaultBackendAsync(CancellationToken cancellationToken)
    {
        if (OperatingSystem.IsWindows())
        {
            WindowsPlatformOptions windowsOptions = _options.WindowsOptions ?? new WindowsPlatformOptions();
            WindowsL3ClientTunPlanner.ValidateOptions(windowsOptions);
            var session = new WindowsL3PowerShellSession(WindowsL3ClientTunBackend.DefaultPowerShellExecutable, WindowsL3ClientTunBackend.PowerShellWorkerScript);
            try
            {
                using var warmup = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                warmup.CancelAfter(TimeSpan.FromSeconds(15));
                await session.WarmupAsync(warmup.Token).ConfigureAwait(false);
                var backend = new WindowsL3ClientTunBackend(session, windowsOptions);
                _windowsSession = session;
                return backend;
            }
            catch
            {
                await session.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
        if (OperatingSystem.IsLinux()) return new LinuxTunPlatformBackend();
        if (OperatingSystem.IsMacOS()) return new Platforms.MacOsTunPlatformBackend();
        throw new PlatformNotSupportedException("No TUN platform backend is available for this operating system.");
    }

    private static ClientTunDevice OpenDefaultDevice(ProxyTunOpenOptions options)
    {
        if (OperatingSystem.IsWindows())
        {
            HostTunDevice inner = WindowsTunDevice.Open(new WindowsTunOpenOptions
            {
                InterfaceName = options.InterfaceName ?? "Lingran",
                Mtu = options.Mtu,
                Mode = options.AdapterMode,
                WintunDllPath = options.WintunDllPath,
            });
            return new WindowsDeviceAdapter(inner);
        }
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            return TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = options.InterfaceName });
        }
        throw new PlatformNotSupportedException("No TUN device implementation is available for this operating system.");
    }

    private void SetState(ProxyTunHostState state)
    {
        lock (_statusLock) { _state = state; }
    }

    private void SetLastErrorCode(string? code)
    {
        lock (_statusLock) { _lastErrorCode = code; }
    }

    private sealed class WindowsDeviceAdapter : ClientTunDevice
    {
        private readonly HostTunDevice _inner;

        public WindowsDeviceAdapter(HostTunDevice inner) => _inner = inner;

        public string? InterfaceName => _inner.Name;

        public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            TunParsedIpPacket packet = await _inner.ReadPacketAsync(cancellationToken).ConfigureAwait(false);
            if (packet.Bytes.Length > buffer.Length) return -1;
            packet.Bytes.CopyTo(buffer);
            return packet.Bytes.Length;
        }

        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) =>
            _inner.WritePacketAsync(packet, cancellationToken);

        public ValueTask DisposeAsync() => _inner.DisposeAsync();
    }
}
