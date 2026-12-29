using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Entry;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.TcpStack;
using TsubasaSharp.Tun.Windows;
using TunParsedIpPacket = TsubasaSharp.Tun.Packets.ParsedIpPacket;
using ClientTunDevice = TsubasaSharp.Client.Net.ITunDevice;
using HostTunDevice = TsubasaSharp.Tun.ITunDevice;

namespace TsubasaSharp.Tun.Host;

/// <summary>
/// Foreground Windows TUN host slice: opens Wintun, recovers stale journals, discovers local addresses,
/// builds the split-TUN protection plan, journal-applies adapter MTU/address/metric/routes, and serves
/// IPv4 TCP through the real Client.Net TunPipeline and VpnHood TCP stack. Every accepted TCP flow calls
/// the injected opener (the CLI passes ClientHost.DispatchTunTcpAsync), so policy, fresh health and the
/// single QUIC-STREAM/1 exit decision are reused without a direct fallback. UDP and DNS are rejected.
/// Normal Stop/Run cancellation and startup failure roll routes back while the adapter is still open;
/// rollback failure retains the journal and surfaces faulted state. This class does not implement a
/// Windows service, driver install, DNS proxy, UDP transport, firewall/WFP rules or reconnect logic.
/// </summary>
public sealed class WindowsTunHost : IAsyncDisposable
{
    private static readonly IpPrefix[] PrivateCaptureRanges =
    [
        IpPrefix.Parse("10.0.0.0/8"),
        IpPrefix.Parse("172.16.0.0/12"),
        IpPrefix.Parse("192.168.0.0/16"),
        IpPrefix.Parse("100.64.0.0/10"),
    ];

    private readonly WindowsTunHostOptions _options;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _statusLock = new();
    private ITunPlatformBackend? _backend;
    private PlatformTunTransactionManager? _manager;
    private IPlatformJournalStore? _journalStore;
    private PlatformTransactionJournal? _journal;
    private TunPipeline? _pipeline;
    private VpnHoodTcpTerminator? _terminator;
    private HostTunDevice? _device;
    private CancellationTokenSource? _stopCts;
    private Task? _pipelineTask;
    private readonly TaskCompletionSource _stopRequested = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private WindowsTunHostState _state = WindowsTunHostState.Created;
    private string? _interfaceName;
    private int? _mtu;
    private string? _transactionId;
    private IReadOnlyList<IpPrefix> _captureRoutes = [];
    private IReadOnlyList<IpPrefix> _bypassRoutes = [];
    private string? _lastCleanupErrorCode;
    private int _disposeStarted;

    public WindowsTunHost(WindowsTunHostOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
    }

    /// <summary>Point-in-time status. Pipeline and TCP counters are null before the corresponding component exists.</summary>
    public WindowsTunHostStatus Status
    {
        get
        {
            lock (_statusLock)
            {
                return new WindowsTunHostStatus(
                    _state,
                    _interfaceName,
                    _mtu,
                    _transactionId,
                    _captureRoutes,
                    _bypassRoutes,
                    _pipeline?.Counters.GetSnapshot(),
                    _terminator?.GetStatistics(),
                    _lastCleanupErrorCode);
            }
        }
    }

    /// <summary>
    /// Validates options, opens the adapter, recovers stale journals while the adapter exists, applies the
    /// journaled route transaction, and starts the pipeline. On any failure all acquired resources are
    /// cleaned up (including route rollback) before a typed <see cref="WindowsTunHostException"/> is thrown.
    /// </summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposeStarted) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_state != WindowsTunHostState.Created)
                throw new InvalidOperationException("A WindowsTunHost can only be started once.");
            ValidateOptions();
            SetState(WindowsTunHostState.Starting);
            _interfaceName = _options.InterfaceName;
            _mtu = _options.Mtu;
            try
            {
                try
                {
                    _backend = _options.Backend ?? CreateDefaultBackend();
                }
                catch (Exception exception)
                {
                    throw new WindowsTunHostException("tun.backend_unavailable", "The Windows TUN platform backend could not be created.", exception);
                }
                _journalStore = _options.JournalStore ?? new InMemoryPlatformJournalStore();
                _manager = new PlatformTunTransactionManager(_backend, _journalStore);

                WindowsTunOpenOptions openOptions = new()
                {
                    InterfaceName = _options.InterfaceName,
                    Mtu = _options.Mtu,
                    Mode = _options.AdapterMode,
                    WintunDllPath = _options.WintunDllPath,
                };
                try
                {
                    Func<WindowsTunOpenOptions, HostTunDevice> opener = _options.OpenDevice ?? OpenDefaultDevice;
                    _device = opener(openOptions) ?? throw new InvalidOperationException("The TUN device opener returned null.");
                }
                catch (Exception exception)
                {
                    throw new WindowsTunHostException("tun.device_open_failed", "The Wintun adapter could not be opened or created.", exception);
                }

                await RecoverStaleJournalsAsync(cancellationToken).ConfigureAwait(false);

                PlatformTunPlan plan;
                try
                {
                    plan = await BuildPlanAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (WindowsTunHostException)
                {
                    throw;
                }
                catch (Exception exception)
                {
                    throw new WindowsTunHostException("tun.plan_rejected", "The split-TUN capture plan or local protection policy was rejected.", exception);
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
                    throw new WindowsTunHostException("tun.route_apply_failed",
                        "The Windows TUN route transaction could not be applied; its rollback did not complete and the journal is retained for recovery.", rollbackException);
                }
                catch (Exception exception)
                {
                    throw new WindowsTunHostException("tun.route_apply_failed", "The Windows TUN route transaction could not be prepared or applied.", exception);
                }
                _transactionId = _journal.TransactionId;
                lock (_statusLock)
                {
                    _captureRoutes = plan.CaptureRoutes.Select(static route => route.Prefix).ToArray();
                    _bypassRoutes = plan.BypassRoutes.Select(static route => route.Prefix).ToArray();
                }

                await StartPipelineAsync().ConfigureAwait(false);
                SetState(WindowsTunHostState.Running);
            }
            catch (Exception exception)
            {
                Exception? cleanupFailure = await CleanupAfterFailedStartAsync().ConfigureAwait(false);
                if (cleanupFailure is not null)
                {
                    string code = cleanupFailure is WindowsTunHostException hostException ? hostException.Code : "tun.start_cleanup_failed";
                    throw new WindowsTunHostException(code, "TUN startup failed and cleanup also failed; the journal is retained for recovery.", new AggregateException(exception, cleanupFailure));
                }
                if (exception is OperationCanceledException && cancellationToken.IsCancellationRequested)
                    throw;
                if (exception is WindowsTunHostException hostStartException)
                {
                    if (Volatile.Read(ref _disposeStarted) != 0)
                        throw new ObjectDisposedException(nameof(WindowsTunHost));
                    System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(hostStartException).Throw();
                }
                throw new WindowsTunHostException("tun.start_failed", "The Windows TUN host could not be started.", exception);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Starts the host and waits until the caller cancels, the pipeline ends unexpectedly, or the host is
    /// stopped externally. Cleanup always runs before this method returns. Normal cancellation returns
    /// without throwing after rollback; unexpected pipeline exit and cleanup failures throw a typed error.
    /// </summary>
    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        WindowsTunHostState state = Status.State;
        if (state == WindowsTunHostState.Created)
            await StartAsync(cancellationToken).ConfigureAwait(false);
        else if (state != WindowsTunHostState.Running)
            throw new InvalidOperationException("A WindowsTunHost can run only once and must be Created or Running.");
        Task pipelineTask;
        lock (_statusLock)
        {
            pipelineTask = _pipelineTask ?? throw new InvalidOperationException("The TUN pipeline task is unavailable.");
        }
        WindowsTunHostException? failure = null;
        try
        {
            Task cancellationTask = Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            Task completed = await Task.WhenAny(pipelineTask, cancellationTask).ConfigureAwait(false);
            if (ReferenceEquals(completed, pipelineTask) && !_stopRequested.Task.IsCompleted && !cancellationToken.IsCancellationRequested)
            {
                try
                {
                    await pipelineTask.ConfigureAwait(false);
                    failure = new WindowsTunHostException("tun.pipeline_ended", "The TUN packet pipeline ended before shutdown was requested.");
                }
                catch (Exception exception)
                {
                    failure = new WindowsTunHostException("tun.pipeline_failed", "The TUN packet pipeline faulted.", exception);
                }
            }
            else if (!ReferenceEquals(completed, pipelineTask))
            {
                try
                {
                    await cancellationTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                }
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
                    failure = stopException as WindowsTunHostException
                        ?? new WindowsTunHostException("tun.cleanup_failed", "The TUN host could not clean up completely.", stopException);
                }
                else
                {
                    failure = new WindowsTunHostException("tun.rollback_failed", "The TUN pipeline failed and cleanup also failed; the journal is retained for recovery.", new AggregateException(failure, stopException));
                }
            }
        }
        if (failure is not null)
            throw failure;
    }

    /// <summary>
    /// Stops the pipeline, disposes the TCP terminator, rolls the route transaction back while the adapter is
    /// still open, then disposes the pipeline (and its owned device). Safe to call after failed start or more
    /// than once. A failed rollback retains the journal, marks the host Faulted, and throws.
    /// </summary>
    public Task StopAsync() => StopAsyncCore(ignorePipelineFault: false);

    private async Task StopAsyncCore(bool ignorePipelineFault)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_state == WindowsTunHostState.Created)
            {
                SetState(WindowsTunHostState.Stopped);
                return;
            }
            if (_state is WindowsTunHostState.Stopped or WindowsTunHostState.Faulted)
                return;
            if (_state == WindowsTunHostState.Starting)
                return;
            SetState(WindowsTunHostState.Stopping);
            _stopRequested.TrySetResult();
            try { _stopCts?.Cancel(); } catch (ObjectDisposedException) { }
            Exception? rollbackFailure = null;
            Exception? cleanupFailure = null;
            Task? pipelineTask = _pipelineTask;
            if (pipelineTask is not null)
            {
                try { await pipelineTask.ConfigureAwait(false); }
                catch (Exception) when (ignorePipelineFault) { }
                catch (Exception exception) { cleanupFailure = new WindowsTunHostException("tun.pipeline_failed", "The TUN packet pipeline faulted during shutdown.", exception); }
            }
            if (_terminator is not null)
            {
                try { await _terminator.DisposeAsync().ConfigureAwait(false); }
                catch (Exception exception) { cleanupFailure ??= new WindowsTunHostException("tun.cleanup_failed", "The TCP terminator did not dispose cleanly.", exception); }
            }
            if (_journal is not null && _journal.Status != PlatformTransactionStatus.RolledBack)
            {
                try
                {
                    _journal = await _manager!.RollbackAsync(_journal, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    rollbackFailure = new WindowsTunHostException("tun.rollback_failed", "The TUN route transaction rollback failed; the journal is retained for recovery.", exception);
                }
            }
            if (_pipeline is not null)
            {
                try { await _pipeline.DisposeAsync().ConfigureAwait(false); }
                catch (Exception exception) { cleanupFailure ??= new WindowsTunHostException("tun.cleanup_failed", "The TUN packet pipeline or device did not dispose cleanly.", exception); }
            }
            else if (_device is not null)
            {
                try { await _device.DisposeAsync().ConfigureAwait(false); }
                catch (Exception exception) { cleanupFailure ??= new WindowsTunHostException("tun.cleanup_failed", "The Wintun device did not dispose cleanly.", exception); }
            }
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
                _lastCleanupErrorCode = terminal is WindowsTunHostException host ? host.Code : terminal is null ? null : "tun.cleanup_failed";
                _state = terminal is null ? WindowsTunHostState.Stopped : WindowsTunHostState.Faulted;
            }
            if (terminal is not null)
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(terminal).Throw();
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
            catch (Exception exception) { failure = new WindowsTunHostException("tun.pipeline_failed", "The TUN pipeline faulted during startup cleanup.", exception); }
        }
        if (_terminator is not null)
        {
            try { await _terminator.DisposeAsync().ConfigureAwait(false); }
            catch (Exception exception) { failure ??= new WindowsTunHostException("tun.cleanup_failed", "The TCP terminator did not dispose cleanly during startup cleanup.", exception); }
        }
        if (_journal is not null && _journal.Status != PlatformTransactionStatus.RolledBack)
        {
            try { _journal = await _manager!.RollbackAsync(_journal, CancellationToken.None).ConfigureAwait(false); }
            catch (Exception exception) { failure = new WindowsTunHostException("tun.rollback_failed", "The TUN route transaction rollback failed during startup cleanup; the journal is retained for recovery.", exception); }
        }
        if (_pipeline is not null)
        {
            try { await _pipeline.DisposeAsync().ConfigureAwait(false); }
            catch (Exception exception) { failure ??= new WindowsTunHostException("tun.cleanup_failed", "The TUN pipeline or device did not dispose cleanly during startup cleanup.", exception); }
        }
        else if (_device is not null)
        {
            try { await _device.DisposeAsync().ConfigureAwait(false); }
            catch (Exception exception) { failure ??= new WindowsTunHostException("tun.cleanup_failed", "The Wintun device did not dispose cleanly during startup cleanup.", exception); }
        }
        _terminator = null;
        _pipeline = null;
        _device = null;
        _pipelineTask = null;
        CancellationTokenSource? stopCts = _stopCts;
        _stopCts = null;
        stopCts?.Dispose();
        lock (_statusLock)
        {
            _lastCleanupErrorCode = failure is WindowsTunHostException host ? host.Code : failure is null ? null : "tun.cleanup_failed";
            _state = WindowsTunHostState.Faulted;
        }
        return failure;
    }

    private async ValueTask<PlatformTransactionJournal> LoadFailedApplyJournalAsync(PlatformTunTransaction? transaction, string transactionId)
    {
        try
        {
            if (_journalStore is not null)
            {
                PlatformTransactionJournal? persisted = await _journalStore.LoadAsync(transactionId, CancellationToken.None).ConfigureAwait(false);
                if (persisted is not null)
                    return persisted;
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
                    if (!string.Equals(journal.PlatformId, _backend!.PlatformId, StringComparison.Ordinal)
                        || !JournalBelongsToCurrentAdapter(journal))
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
                throw new WindowsTunHostException("tun.recovery_failed", "An incomplete TUN transaction could not be restored; the journal is retained.");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (WindowsTunHostException)
        {
            throw;
        }
        catch (Exception exception)
        {
            throw new WindowsTunHostException("tun.recovery_failed", "A previous TUN route transaction could not be recovered before startup; the journal is retained.", exception);
        }
    }

    private bool JournalBelongsToCurrentAdapter(PlatformTransactionJournal journal) =>
        _backend is not ITunJournalAdapterScope scope || scope.OwnsJournal(journal, _options.InterfaceName);

    private async ValueTask<PlatformTunPlan> BuildPlanAsync(CancellationToken cancellationToken)
    {
        var localInterfaces = new List<LocalInterface>(_options.LocalInterfaces);
        if (_backend is WindowsTunPlatformBackend windowsBackend)
            localInterfaces.AddRange(await windowsBackend.ReadLocalInterfacesAsync(cancellationToken).ConfigureAwait(false));
        localInterfaces.Add(new LocalInterface(_options.TunnelIPv4Address, 32));

        IPAddress[] relayEndpoints = _options.RelayEndpoints.Select(IpAddressNormalizer.Normalize).ToArray();
        IReadOnlyList<IpPrefix> configuredCapture = _options.Capture.IncludedRoutes!;
        var privateOptIns = IpPrefixMath.Intersect(configuredCapture, PrivateCaptureRanges);
        ProtectionPolicy protections = ProtectionPolicy.Create(
            remotePrivateOptIns: privateOptIns,
            relayEndpoints: relayEndpoints,
            localInterfaces: localInterfaces,
            platformReservedPrefixes: _options.PlatformReservedPrefixes);
        CapturePlan capturePlan = CapturePlan.Create(_options.Capture, protections);
        if (capturePlan.EffectiveRoutes.Length == 0)
            throw new WindowsTunHostException("tun.no_effective_capture", "No capture route remains after mandatory protections and private-default rules; startup is refused.");
        if (capturePlan.EffectiveRoutes.Any(static prefix => !prefix.IsIPv4))
            throw new WindowsTunHostException("tun.ipv6_unsupported", "The Windows TUN host slice supports IPv4 capture only.");
        var interfaceRequest = new TunInterfaceRequest(_options.InterfaceName, _options.TunnelIPv4Address, ipv6Address: null, _options.Mtu);
        return PlatformTunPlan.Create(capturePlan, interfaceRequest);
    }

    private async Task StartPipelineAsync()
    {
        HostTunDevice device = _device ?? throw new InvalidOperationException("The TUN device is not open.");
        HostTunDeviceAdapter adapter = new(device);
        TunPipeline pipeline;
        try
        {
            var pipelineOptions = new TunPipelineOptions
            {
                AllowIpv6 = false,
                InterceptDns = false,
                AllowProtectedDestinations = false,
            };
            pipeline = new TunPipeline(adapter, new FailClosedFlowRouter(), pipelineOptions);
        }
        catch
        {
            await adapter.DisposeAsync().ConfigureAwait(false);
            _device = null;
            throw;
        }
        _device = null;
        _pipeline = pipeline;
        try
        {
            VpnHoodTcpTerminator terminator = new(new HostTcpConnectionHandler(_options.OpenTcpFlow), _options.TcpOptions);
            _terminator = terminator;
            terminator.AttachSink(pipeline);
            pipeline.TcpTerminator = terminator;
            _stopCts = new CancellationTokenSource();
            _pipelineTask = pipeline.RunAsync(_stopCts.Token).AsTask();
        }
        catch (Exception exception)
        {
            throw new WindowsTunHostException("tun.pipeline_start_failed", "The TUN packet pipeline or TCP stack could not be started.", exception);
        }
    }

    private void ValidateOptions()
    {
        ArgumentNullException.ThrowIfNull(_options);
        string? name = _options.InterfaceName;
        if (name is null || string.IsNullOrWhiteSpace(name) || name.Length > WindowsTunOpenOptions.MaximumNameLength || name != name.Trim()
            || name.Any(char.IsControl) || name.Contains('|', StringComparison.Ordinal))
            throw new WindowsTunHostException("tun.invalid_options", "The Wintun adapter name must be non-empty, trimmed, at most 127 characters, and contain no control characters or '|'.");
        if (_options.Mtu is < WindowsTunOpenOptions.MinimumMtu or > WindowsTunOpenOptions.MaximumMtu)
            throw new WindowsTunHostException("tun.invalid_options", "The TUN MTU must be between 576 and 65495.");
        if (!Enum.IsDefined(_options.AdapterMode))
            throw new WindowsTunHostException("tun.invalid_options", "The Wintun adapter mode is not supported.");
        if (_options.WintunDllPath is not null && (string.IsNullOrWhiteSpace(_options.WintunDllPath) || _options.WintunDllPath.Contains('\0') || !Path.IsPathFullyQualified(_options.WintunDllPath)))
            throw new WindowsTunHostException("tun.invalid_options", "The wintun.dll path must be absolute or omitted.");
        IPAddress? tunnelAddress = _options.TunnelIPv4Address;
        bool validTunnelAddress = tunnelAddress is not null
            && tunnelAddress.AddressFamily == AddressFamily.InterNetwork
            && !IPAddress.IsLoopback(tunnelAddress)
            && !tunnelAddress.Equals(IPAddress.Any)
            && !tunnelAddress.Equals(IPAddress.Broadcast)
            && !IsMulticast(tunnelAddress);
        if (!validTunnelAddress)
            throw new WindowsTunHostException("tun.invalid_options", "The TUN IPv4 address must be a unicast, non-loopback, non-broadcast, non-multicast IPv4 address.");
        if (_options.Capture is null || _options.Capture.Mode != CaptureMode.SplitTunnel || _options.Capture.IncludedRoutes is null)
            throw new WindowsTunHostException("tun.ipv6_unsupported", "The Windows TUN host slice accepts only explicit IPv4 capture routes; map full IPv4 to 0.0.0.0/0 and IPv6 is unsupported.");
        if (_options.Capture.IncludedRoutes.Count == 0)
            throw new WindowsTunHostException("tun.no_capture_routes", "At least one IPv4 capture route is required.");
        foreach (IpPrefix prefix in _options.Capture.IncludedRoutes)
        {
            if (prefix.Network is null || !prefix.IsIPv4)
                throw new WindowsTunHostException("tun.ipv6_unsupported", "The Windows TUN host slice captures IPv4 only; IPv6 capture routes are refused.");
        }
        if (_options.RelayEndpoints is null || _options.RelayEndpoints.Count == 0)
            throw new WindowsTunHostException("tun.relay_required", "At least one actual tunnel relay endpoint is required so its route can be protected.");
        foreach (IPAddress? relay in _options.RelayEndpoints)
        {
            if (relay is null || relay.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                throw new WindowsTunHostException("tun.invalid_options", "Relay endpoints must be IPv4 or IPv6 addresses.");
        }
        if (_options.LocalInterfaces is null || _options.LocalInterfaces.Any(static item => item is null))
            throw new WindowsTunHostException("tun.invalid_options", "Local interface protections cannot contain null entries.");
        if (_options.PlatformReservedPrefixes is null || _options.PlatformReservedPrefixes.Any(static prefix => prefix.Network is null))
            throw new WindowsTunHostException("tun.invalid_options", "Platform-reserved prefixes must be initialized CIDR prefixes.");
        if (_options.OpenTcpFlow is null)
            throw new WindowsTunHostException("tun.invalid_options", "A TCP flow opener is required for the TUN host.");
        if (_options.TcpOptions is not null)
        {
            try
            {
                _options.TcpOptions.Validate();
            }
            catch (ArgumentException exception)
            {
                throw new WindowsTunHostException("tun.invalid_options", "The TCP terminator limits are invalid; no device or route was touched.", exception);
            }
        }
    }

    private static bool IsMulticast(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        return address.AddressFamily == AddressFamily.InterNetwork ? (bytes[0] & 0xF0) == 0xE0 : bytes[0] == 0xFF;
    }

    private static ITunPlatformBackend CreateDefaultBackend()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The live Windows TUN route backend requires Windows.");
        return new WindowsTunPlatformBackend();
    }

    private static HostTunDevice OpenDefaultDevice(WindowsTunOpenOptions options) => WindowsTunDevice.Open(options);

    private void SetState(WindowsTunHostState state)
    {
        lock (_statusLock)
        {
            _state = state;
        }
    }

    private sealed class FailClosedFlowRouter : IFlowRouter
    {
        public FlowDecision Decide(FlowKey flow, string? domain) =>
            FlowDecision.Reject("tun.udp_no_transport");
    }

    private sealed class HostTunDeviceAdapter : ClientTunDevice
    {
        private readonly HostTunDevice _inner;

        public HostTunDeviceAdapter(HostTunDevice inner) => _inner = inner;

        public string? InterfaceName => _inner.Name;

        public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            TunParsedIpPacket packet = await _inner.ReadPacketAsync(cancellationToken).ConfigureAwait(false);
            if (packet.Bytes.Length > buffer.Length)
                return -1;
            packet.Bytes.CopyTo(buffer);
            return packet.Bytes.Length;
        }

        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) =>
            _inner.WritePacketAsync(packet, cancellationToken);

        public ValueTask DisposeAsync() => _inner.DisposeAsync();
    }

    private sealed class HostTcpConnectionHandler : ITcpConnectionHandler
    {
        private readonly Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryTcpFlow>> _opener;

        public HostTcpConnectionHandler(Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryTcpFlow>> opener)
        {
            _opener = opener;
        }

        public async ValueTask<Stream> HandleAsync(TcpFlowContext context, CancellationToken cancellationToken)
        {
            IEntryTcpFlow? flow = null;
            try
            {
                flow = await _opener(context.Source, context.Destination, cancellationToken).ConfigureAwait(false);
                if (flow is null)
                    throw new InvalidOperationException("The TUN TCP flow opener returned null.");
                return new EntryTcpFlowStream(flow);
            }
            catch
            {
                if (flow is not null)
                {
                    try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                }
                throw;
            }
        }
    }

    private sealed class EntryTcpFlowStream : Stream, IHalfCloseableStream
    {
        private readonly IEntryTcpFlow _flow;
        private int _disposed;

        public EntryTcpFlowStream(IEntryTcpFlow flow) => _flow = flow;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _flow.ReadAsync(buffer, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _flow.WriteAsync(buffer, cancellationToken);

        public ValueTask CompleteWritingAsync(CancellationToken cancellationToken = default) =>
            _flow.CompleteWritesAsync(cancellationToken);

        public override ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return ValueTask.CompletedTask;
            GC.SuppressFinalize(this);
            return _flow.DisposeAsync();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                try { _flow.DisposeAsync().AsTask().GetAwaiter().GetResult(); } catch (Exception) { }
            }
            base.Dispose(disposing);
        }
    }
}
