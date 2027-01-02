using System.Net;
using System.Text;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Policy;
using Lingran.Tun.Host;

namespace Lingran.Desktop.Runtime;

/// <summary>
/// Thread-safe lifecycle controller for the real desktop client runtime. All public mutations are serialized;
/// configuration is validated and policy-compiled at load time, and Connect composes only the production
/// configured TLS 1.3 ClientHost (default StreamCore with TLS-TCP fallback) over the real loopback entry. No fake carrier or test seam exists in this type.
/// </summary>
public sealed partial class DesktopClientRuntime : IAsyncDisposable
{
    private const int MaxLogEntries = 200;
    private static readonly DesktopRuntimeCarrier StreamCoreTls13 = new() { Name = "streamcore", TlsVersion = "tls1.3" };
    private static readonly DesktopRuntimeCarrier FastTcpRawTls13 = new() { Name = "fasttcp-raw", TlsVersion = "tls1.3" };
    private static readonly DesktopRuntimeCarrier TlsTcpTls13 = new() { Name = "tls-tcp", TlsVersion = "tls1.3" };
    private static readonly DesktopRuntimeError ConnectionLostError = DesktopRuntimeErrors.FromDiagnostic(
        new DesktopRuntimeDiagnostic("desktop_runtime.connection_lost", "$", "No connected TLS 1.3 exit remains; the connected state was cleared."));

    private readonly TimeProvider _timeProvider;
    private readonly DesktopRuntimeTrafficSampler _trafficSampler;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _sync = new();
    private readonly TaskCompletionSource _disposeCompletion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private DesktopRuntimeSnapshot _snapshot;
    private DesktopLoadedConfig? _loaded;
    private IReadOnlyList<DesktopRuntimeDiagnostic> _loadWarnings = [];
    private IReadOnlyList<DesktopRuntimeDiagnostic> _compositionWarnings = [];
    private DesktopRuntimeComposition? _composition;
    private CancellationTokenSource? _operationCts;
    private Task _tunStopTask = Task.CompletedTask;
    private bool _tunStopScheduled;
    private long _logSequence;
    private int _disposed;

    public DesktopClientRuntime(TimeProvider? timeProvider = null, TimeSpan? trafficWindow = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
        _trafficSampler = new DesktopRuntimeTrafficSampler(_timeProvider, trafficWindow);
        DateTimeOffset now = _timeProvider.GetUtcNow();
        _snapshot = new DesktopRuntimeSnapshot
        {
            State = DesktopRuntimeState.Idle,
            Revision = 0,
            StateChangedAtUtc = now,
            CapturedAtUtc = now,
        };
    }

    /// <summary>Raised after a meaningful snapshot change (state, configuration, error, exit health, logs). Never for uptime alone.</summary>
    public event Action<DesktopRuntimeSnapshot>? Changed;

    /// <summary>Test seam for the TUN host created on Connect; production wraps ProxyTunHost on the connected ClientHost.</summary>
    internal Func<global::Lingran.ClientHost.ClientHost, ProxyTunHostOptions, IDesktopTunHost> TunHostFactory { get; set; } = DesktopTunHost.Create;

    /// <summary>Completes when the most recently scheduled background TUN stop (exit change, connection loss or pipeline fault) finished.</summary>
    internal Task PendingTunStop
    {
        get
        {
            lock (_sync)
                return _tunStopTask;
        }
    }

    /// <summary>Current immutable projection. While connected, CapturedAtUtc and Uptime are refreshed on read without raising Changed.</summary>
    public DesktopRuntimeSnapshot Snapshot
    {
        get
        {
            lock (_sync)
            {
                if (_snapshot.State == DesktopRuntimeState.Connected && _snapshot.ConnectedAtUtc is { } connectedAt)
                {
                    DateTimeOffset now = _timeProvider.GetUtcNow();
                    return _snapshot with
                    {
                        CapturedAtUtc = now,
                        Uptime = now >= connectedAt ? now - connectedAt : TimeSpan.Zero,
                    };
                }
                return _snapshot;
            }
        }
    }

    /// <summary>Returns whether the loaded configuration needs privileges the current process does not hold; does not prompt or mutate state.</summary>
    public async Task<DesktopRuntimePrivilegeRequirement> GetPrivilegeRequirementAsync(CancellationToken cancellationToken = default)
    {
        if (IsDisposed)
            return DesktopRuntimePrivilegeRequirement.NotRequired;
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (IsDisposed || _loaded is null)
                return DesktopRuntimePrivilegeRequirement.NotRequired;
            return await DesktopRuntimePrivileges.EvaluateAsync(_loaded, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Load and fully validate a configuration document. Allowed from Idle, Failed and Stopped.</summary>
    public Task<DesktopRuntimeOperationResult> LoadAsync(
        string configurationJson, DesktopRuntimeLoadOptions? options = null, CancellationToken cancellationToken = default)
    {
        if (configurationJson is null)
            return Task.FromResult(InvalidArgument("A configuration document is required."));
        byte[] utf8 = Encoding.UTF8.GetBytes(configurationJson);
        var source = new DesktopRuntimeConfigSource { Kind = "memory" };
        return RunLoadAsync(token => DesktopRuntimeConfigLoader.LoadUtf8Async(utf8, options, token), source, cancellationToken);
    }

    /// <summary>Load and fully validate a configuration file without ever putting its contents in a snapshot or log.</summary>
    public Task<DesktopRuntimeOperationResult> LoadFileAsync(
        string path, DesktopRuntimeLoadOptions? options = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(path))
            return Task.FromResult(InvalidArgument("A configuration file path is required."));
        DesktopRuntimeConfigSource source;
        try
        {
            source = new DesktopRuntimeConfigSource { Kind = "file", Location = Path.GetFullPath(path) };
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            source = new DesktopRuntimeConfigSource { Kind = "file" };
        }
        return RunLoadAsync(
            token => DesktopRuntimeConfigLoader.LoadFileAsync(path, options ?? new DesktopRuntimeLoadOptions(), token),
            source, cancellationToken);
    }

    /// <summary>
    /// Full non-connecting preflight of the loaded configuration: compiles/uses the policy snapshot, resolves
    /// credentials, loads explicit trust roots, creates an explicit DNS host and composes the real ClientHost,
    /// then disposes it. No listener is bound, no connection is opened and the controller state is unchanged.
    /// </summary>
    public async Task<DesktopRuntimeValidationReport> ValidateAsync(CancellationToken cancellationToken = default)
    {
        if (IsDisposed)
            return InvalidReport(DesktopRuntimeErrors.DisposedDiagnostic());
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return InvalidReport(DesktopRuntimeErrors.CancelledDiagnostic("Validation was cancelled."));
        }

        try
        {
            if (IsDisposed)
                return InvalidReport(DesktopRuntimeErrors.DisposedDiagnostic());
            DesktopLoadedConfig? loaded = _loaded;
            if (loaded is null)
                return InvalidReport(DesktopRuntimeErrors.NoConfigurationDiagnostic());

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (!RegisterOperation(linked))
                return InvalidReport(DesktopRuntimeErrors.DisposedDiagnostic());
            try
            {
                DesktopCompositionResult created;
                try
                {
                    created = await DesktopRuntimeComposition.CreateAsync(loaded, linked.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (linked.IsCancellationRequested)
                {
                    return InvalidReport(DesktopRuntimeErrors.CancelledDiagnostic("Validation was cancelled."));
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    return InvalidReport(DesktopRuntimeErrors.UnexpectedDiagnostic("Validation failed unexpectedly."));
                }

                if (linked.IsCancellationRequested)
                {
                    DesktopRuntimeDiagnostic? cancelledCleanup = await TryDisposeCompositionAsync(created.Composition).ConfigureAwait(false);
                    return cancelledCleanup is not null
                        ? InvalidReport(cancelledCleanup)
                        : InvalidReport(DesktopRuntimeErrors.CancelledDiagnostic("Validation was cancelled."));
                }
                if (!created.IsValid || created.Composition is null)
                {
                    DesktopRuntimeDiagnostic primary = created.Diagnostics.FirstOrDefault(static d => d.Severity == DesktopRuntimeDiagnosticSeverity.Error)
                        ?? created.Diagnostics.FirstOrDefault()
                        ?? DesktopRuntimeErrors.UnexpectedDiagnostic("Validation failed without a diagnostic.");
                    return InvalidReport(primary, created.Diagnostics.ToArray());
                }

                DesktopRuntimeDiagnostic? cleanup = await TryDisposeCompositionAsync(created.Composition).ConfigureAwait(false);
                if (cleanup is not null)
                    return InvalidReport(cleanup);

                var diagnostics = _loadWarnings.Concat(created.Diagnostics.Where(static d => d.Severity != DesktopRuntimeDiagnosticSeverity.Error)).ToArray();
                return new DesktopRuntimeValidationReport
                {
                    IsValid = true,
                    CheckedAtUtc = _timeProvider.GetUtcNow(),
                    Diagnostics = diagnostics,
                    CheckedPolicy = true,
                    ResolvedSecrets = true,
                    LoadedTrustRoots = loaded.Options.TrustRootPath is not null || loaded.Options.DnsTrustRootPath is not null,
                    CreatedDnsHost = loaded.Config.Dns.Mode == DnsMode.Custom,
                    ComposedHost = true,
                };
            }
            finally
            {
                ClearOperation(linked);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Connect through the configured real TLS 1.3 ClientHost (default StreamCore with TLS-TCP fallback) and real loopback entry. No-op if already connected.</summary>
    public async Task<DesktopRuntimeOperationResult> ConnectAsync(CancellationToken cancellationToken = default)
    {
        if (IsDisposed)
            return ErrorResult(DesktopRuntimeErrors.DisposedDiagnostic());
        if (cancellationToken.IsCancellationRequested)
            return CancelledResult("Connection was cancelled before it started.");
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return CancelledResult("Connection was cancelled before it started.");
        }

        try
        {
            if (IsDisposed)
                return ErrorResult(DesktopRuntimeErrors.DisposedDiagnostic());
            if (_snapshot.State == DesktopRuntimeState.Connected)
                return new DesktopRuntimeOperationResult { Succeeded = true, Diagnostics = _loadWarnings.Concat(_compositionWarnings).ToArray() };
            if (_snapshot.State is not (DesktopRuntimeState.Idle or DesktopRuntimeState.Failed or DesktopRuntimeState.Stopped))
                return ErrorResult(DesktopRuntimeErrors.InvalidStateDiagnostic("Connect can only start from Idle, Failed or Stopped."));
            DesktopLoadedConfig? loaded = _loaded;
            if (loaded is null)
                return ErrorResult(DesktopRuntimeErrors.NoConfigurationDiagnostic());
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (!RegisterOperation(linked))
                return ErrorResult(DesktopRuntimeErrors.DisposedDiagnostic());
            try
            {
                DesktopRuntimeSnapshot connecting = _snapshot with
                {
                    State = DesktopRuntimeState.Connecting,
                    StateChangedAtUtc = _timeProvider.GetUtcNow(),
                    Error = null,
                    Diagnostics = _loadWarnings.ToArray(),
                    Carrier = null,
                    LocalProxy = null,
                    Exits = [],
                    LocalProxyActiveConnections = null,
                    Traffic = null,
                    ConnectedAtUtc = null,
                    Uptime = null,
                    SystemDns = null,
                    Tun = null,
                };
                connecting = WithLog(connecting, DesktopRuntimeLogLevel.Information,
                    "desktop_runtime.connecting", "Starting the configured TLS 1.3 carrier (default StreamCore with TLS-TCP fallback) and loopback entry.");
                Publish(connecting);

                DesktopCompositionResult created;
                try
                {
                    created = await DesktopRuntimeComposition.CreateAsync(loaded, linked.Token, TunHostFactory).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (linked.IsCancellationRequested)
                {
                    return await CompleteConnectCancelledAsync(null).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    return await CompleteConnectFailureAsync(
                        [DesktopRuntimeErrors.UnexpectedDiagnostic("Host composition failed unexpectedly.")], null).ConfigureAwait(false);
                }

                if (linked.IsCancellationRequested)
                {
                    if (created.Composition is not null)
                        return await CompleteConnectCancelledAsync(created.Composition).ConfigureAwait(false);
                    return await CompleteConnectCancelledAsync(null).ConfigureAwait(false);
                }
                if (!created.IsValid || created.Composition is null)
                {
                    IReadOnlyList<DesktopRuntimeDiagnostic> diagnostics = created.Diagnostics.Count == 0
                        ? [DesktopRuntimeErrors.UnexpectedDiagnostic("Host composition failed without a diagnostic.")]
                        : created.Diagnostics;
                    return await CompleteConnectFailureAsync(diagnostics, null).ConfigureAwait(false);
                }

                DesktopRuntimeComposition composition = created.Composition;
                IReadOnlyList<DesktopRuntimeDiagnostic> compositionWarnings = created.Diagnostics
                    .Where(static d => d.Severity != DesktopRuntimeDiagnosticSeverity.Error).ToArray();
                List<DesktopRuntimeDiagnostic> startDiagnostics = [];
                bool cancelled = false;
                try
                {
                    await composition.Host.StartAsync(linked.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (linked.IsCancellationRequested)
                {
                    cancelled = true;
                }
                catch (OperationCanceledException)
                {
                    startDiagnostics.Add(DesktopRuntimeErrors.UnexpectedDiagnostic("Host startup was cancelled unexpectedly."));
                }
                catch (ClientHostStartException exception)
                {
                    startDiagnostics.Add(new DesktopRuntimeDiagnostic(exception.Code, "$", exception.Message));
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    startDiagnostics.Add(new DesktopRuntimeDiagnostic(
                        DesktopRuntimeErrors.StartFailedCode, "$", "The desktop client host could not be started."));
                }

                if (cancelled || linked.IsCancellationRequested)
                    return await CompleteConnectCancelledAsync(composition).ConfigureAwait(false);
                if (startDiagnostics.Count != 0)
                {
                    startDiagnostics.AddRange(compositionWarnings);
                    return await CompleteConnectFailureAsync(startDiagnostics, composition).ConfigureAwait(false);
                }

                ClientHostStatus status = composition.Host.Status;
                DesktopRuntimeLocalProxy? local = MapLocalProxy(status.LocalProxyEndPoint, composition.IsUdpAssociateAvailable);
                if (status.State != ClientHostState.Running || local is null
                    || status.Exits.Count != loaded.Plan.Nodes.Count
                    || !status.Exits.Any(static exit => exit.State == ClientRuntimeState.Connected))
                {
                    return await CompleteConnectFailureAsync(
                        [new DesktopRuntimeDiagnostic(DesktopRuntimeErrors.StartFailedCode, "$",
                            "The client host did not reach the running state with a live connected TLS 1.3 exit and loopback entry.")],
                        composition).ConfigureAwait(false);
                }

                ExitHealthSnapshot health = composition.Host.CaptureExitHealth();
                IReadOnlyList<DesktopRuntimeExitSnapshot> exits = MapExits(status, health);
                DesktopRuntimeComposition? old = _composition;
                if (old is not null)
                {
                    DesktopRuntimeDiagnostic? oldCleanup = await TryDisposeCompositionAsync(old).ConfigureAwait(false);
                    _composition = null;
                    if (oldCleanup is not null)
                        return await CompleteConnectFailureAsync([oldCleanup], composition).ConfigureAwait(false);
                }

                _composition = composition;
                _compositionWarnings = compositionWarnings;
                _compositionWarnings = compositionWarnings;
                _trafficSampler.Reset();
                DesktopRuntimeTrafficSnapshot initialTraffic = _trafficSampler.Observe(composition.Host.CaptureTraffic());
                DesktopSystemDnsStart systemDnsStart;
                try
                {
                    systemDnsStart = await composition.StartSystemDnsTakeoverAsync(loaded, linked.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (linked.IsCancellationRequested)
                {
                    return await CompleteConnectCancelledAsync(composition).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    string message = "System DNS takeover failed unexpectedly. The proxy connection continues without changing system DNS; if a recovery journal remains, use system-dns-recover before reconnecting.";
                    systemDnsStart = new DesktopSystemDnsStart(false,
                        new DesktopRuntimeSystemDns { Enabled = true, Active = false, Message = message },
                        new DesktopRuntimeDiagnostic(DesktopSystemDns.UnavailableCode, "$.systemDns", message, DesktopRuntimeDiagnosticSeverity.Warning));
                }
                DesktopTunStart tunStart;
                try
                {
                    tunStart = await composition.StartTunAsync(loaded, linked.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (linked.IsCancellationRequested)
                {
                    return await CompleteConnectCancelledAsync(composition).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    const string message = "The TUN host could not be started.";
                    tunStart = new DesktopTunStart(false,
                        new DesktopRuntimeTun
                        {
                            Enabled = true, Active = false, Mode = DesktopTunRuntime.ModeName(loaded.Config.Tun.Mode),
                            IncludeIpv6 = loaded.Config.Tun.IncludeIpv6, Tcp = true, Udp = true, Icmp = true,
                            State = "faulted", Message = message, ErrorCode = "tun.start_failed",
                        },
                        new DesktopRuntimeDiagnostic("tun.start_failed", "$.tun", message));
                }
                if (!tunStart.Active && tunStart.Status.Enabled)
                {
                    DesktopRuntimeDiagnostic tunError = tunStart.Error
                        ?? new DesktopRuntimeDiagnostic(tunStart.Status.ErrorCode ?? "tun.start_failed", "$.tun",
                            tunStart.Status.Message ?? "The TUN host could not be started.");
                    return await CompleteConnectFailureAsync([tunError], composition, tunStart.Status).ConfigureAwait(false);
                }
                DateTimeOffset now = _timeProvider.GetUtcNow();
                IReadOnlyList<DesktopRuntimeDiagnostic> activeWarnings = _loadWarnings.Concat(compositionWarnings).ToArray();
                DesktopRuntimeCarrier? activeCarrier = exits
                    .Where(static exit => exit.State == DesktopRuntimeExitState.Connected)
                    .Select(static exit => exit.Carrier)
                    .FirstOrDefault(static carrier => carrier is not null);
                var connectedDiagnostics = new List<DesktopRuntimeDiagnostic>(_loadWarnings.Count + compositionWarnings.Count + 1);
                connectedDiagnostics.AddRange(_loadWarnings);
                connectedDiagnostics.AddRange(compositionWarnings);
                if (systemDnsStart.Warning is not null)
                    connectedDiagnostics.Add(systemDnsStart.Warning);
                DesktopRuntimeSnapshot connected = _snapshot with
                {
                    State = DesktopRuntimeState.Connected,
                    StateChangedAtUtc = now,
                    ConnectedAtUtc = now,
                    Uptime = TimeSpan.Zero,
                    Error = null,
                    Diagnostics = connectedDiagnostics,
                    Carrier = activeCarrier,
                    LocalProxy = local,
                    Exits = exits,
                    LocalProxyActiveConnections = status.ActiveConnections,
                    Traffic = initialTraffic,
                    SystemDns = systemDnsStart.Status,
                    Tun = tunStart.Status,
                };
                connected = WithLog(connected, DesktopRuntimeLogLevel.Information,
                    "desktop_runtime.connected", "Connected via " + (activeCarrier?.Name ?? "the active carrier") + " over TLS 1.3.");
                if (tunStart.Status.Active)
                    connected = WithLog(connected, DesktopRuntimeLogLevel.Information,
                        "desktop_runtime.tun_active",
                        "TUN capture is active in " + tunStart.Status.Mode + " mode on "
                        + (tunStart.Status.InterfaceName ?? "the default TUN interface")
                        + "; TCP, UDP and ICMP flows are dispatched through the connected ClientHost.");
                if (systemDnsStart.Warning is not null)
                    connected = WithLog(connected, DesktopRuntimeLogLevel.Warning,
                        "desktop_runtime.system_dns_unavailable", systemDnsStart.Warning.Message);
                else if (systemDnsStart.Active)
                    connected = WithLog(connected, DesktopRuntimeLogLevel.Information,
                        "desktop_runtime.system_dns_active",
                        "System DNS takeover is active on " + (systemDnsStart.Status.Target ?? "the configured target") + ". DNS queries use the configured upstream directly, not through the proxy tunnel; stopping the connection restores the original system DNS settings.");
                Publish(connected);
                return new DesktopRuntimeOperationResult { Succeeded = true, Diagnostics = connectedDiagnostics };
            }
            finally
            {
                ClearOperation(linked);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Stop and dispose the real host in order (Entry first), then clear the live snapshot. Idempotent.</summary>
    public async Task<DesktopRuntimeOperationResult> DisconnectAsync(CancellationToken cancellationToken = default)
    {
        if (IsDisposed)
            return ErrorResult(DesktopRuntimeErrors.DisposedDiagnostic());
        bool connecting;
        lock (_sync)
            connecting = _snapshot.State == DesktopRuntimeState.Connecting;
        if (connecting)
            RequestCancel();

        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return CancelledResult("Disconnect was cancelled while waiting.");
        }

        try
        {
            if (IsDisposed)
                return ErrorResult(DesktopRuntimeErrors.DisposedDiagnostic());
            DesktopRuntimeState state = _snapshot.State;
            if (state is DesktopRuntimeState.Idle or DesktopRuntimeState.Stopped)
                return new DesktopRuntimeOperationResult { Succeeded = true, Diagnostics = _loadWarnings };
            if (state == DesktopRuntimeState.Failed && _composition is null)
            {
                DesktopRuntimeSnapshot stopped = _snapshot with
                {
                    State = DesktopRuntimeState.Stopped,
                    StateChangedAtUtc = _timeProvider.GetUtcNow(),
                    Error = null,
                    Diagnostics = _loadWarnings.ToArray(),
                    Carrier = null,
                    LocalProxy = null,
                    Exits = [],
                    LocalProxyActiveConnections = null,
                    Traffic = null,
                    ConnectedAtUtc = null,
                    Uptime = null,
                    SystemDns = null,
                    Tun = null,
                };
                stopped = WithLog(stopped, DesktopRuntimeLogLevel.Information,
                    "desktop_runtime.stopped", "Cleared the failed state.");
                Publish(stopped);
                return new DesktopRuntimeOperationResult { Succeeded = true, Diagnostics = _loadWarnings };
            }
            if (state != DesktopRuntimeState.Connected && _composition is null)
                return ErrorResult(DesktopRuntimeErrors.InvalidStateDiagnostic("Disconnect can only run from Connected, Failed, Idle or Stopped."));

            DesktopRuntimeComposition? composition = _composition;
            _composition = null;
            DesktopRuntimeSnapshot disconnecting = _snapshot with
            {
                State = DesktopRuntimeState.Disconnecting,
                StateChangedAtUtc = _timeProvider.GetUtcNow(),
            };
            disconnecting = WithLog(disconnecting, DesktopRuntimeLogLevel.Information,
                "desktop_runtime.disconnecting", "Stopping the loopback entry and client host.");
            Publish(disconnecting);

            DesktopRuntimeDiagnostic? cleanup = await TryDisposeCompositionAsync(composition).ConfigureAwait(false);
            if (cleanup is null) _compositionWarnings = [];
            if (cleanup is not null)
            {
                DesktopRuntimeError error = DesktopRuntimeErrors.FromDiagnostic(cleanup);
                DesktopRuntimeSnapshot failed = _snapshot with
                {
                    State = DesktopRuntimeState.Failed,
                    StateChangedAtUtc = _timeProvider.GetUtcNow(),
                    Error = error,
                    Diagnostics = [cleanup],
                    Carrier = null,
                    LocalProxy = null,
                    Exits = [],
                    LocalProxyActiveConnections = null,
                    Traffic = null,
                    ConnectedAtUtc = null,
                    Uptime = null,
                    SystemDns = null,
                    Tun = null,
                };
                failed = WithLog(failed, DesktopRuntimeLogLevel.Error, "desktop_runtime.cleanup_failed",
                    "Disconnect cleanup failed; the resources may not be fully released.");
                Publish(failed);
                return new DesktopRuntimeOperationResult { Succeeded = false, Error = error, Diagnostics = [cleanup] };
            }

            DesktopRuntimeSnapshot stoppedSnapshot = _snapshot with
            {
                State = DesktopRuntimeState.Stopped,
                StateChangedAtUtc = _timeProvider.GetUtcNow(),
                Error = null,
                Diagnostics = _loadWarnings.ToArray(),
                Carrier = null,
                LocalProxy = null,
                Exits = [],
                LocalProxyActiveConnections = null,
                Traffic = null,
                ConnectedAtUtc = null,
                Uptime = null,
                SystemDns = null,
                Tun = null,
            };
            stoppedSnapshot = WithLog(stoppedSnapshot, DesktopRuntimeLogLevel.Information,
                "desktop_runtime.disconnected", "Disconnected; loopback entry stopped and resources released.");
            Publish(stoppedSnapshot);
            return new DesktopRuntimeOperationResult { Succeeded = true, Diagnostics = _loadWarnings };
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Read the real ClientHost status and CaptureExitHealth now. Raises Changed only if an observed value differs.</summary>
    public void Refresh()
    {
        if (IsDisposed)
            return;
        if (!_gate.Wait(0))
            return;
        try
        {
            if (_composition is null || _snapshot.State is not (DesktopRuntimeState.Connected or DesktopRuntimeState.Failed))
                return;
            ClientHostStatus status;
            ExitHealthSnapshot health;
            ClientHostTrafficSnapshot trafficCounters;
            try
            {
                status = _composition.Host.Status;
                health = _composition.Host.CaptureExitHealth();
                trafficCounters = _composition.Host.CaptureTraffic();
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return;
            }
            DesktopRuntimeLocalProxy? local = MapLocalProxy(status.LocalProxyEndPoint, _composition.IsUdpAssociateAvailable);
            IReadOnlyList<DesktopRuntimeExitSnapshot> exits = MapExits(status, health);
            (DesktopRuntimeState state, DesktopRuntimeCarrier? carrier) = AssessConnection(status.State, local, exits);
            DesktopRuntimeTrafficSnapshot? traffic = state == DesktopRuntimeState.Connected
                ? _trafficSampler.Observe(trafficCounters)
                : null;
            DesktopRuntimeError? error = state == DesktopRuntimeState.Connected ? null : ConnectionLostError;
            DesktopRuntimeTun? tun = _snapshot.Tun;
            if (_composition.TunStatus is { Active: true } activeTun)
            {
                ProxyTunHostStatus? tunHostStatus = null;
                try { tunHostStatus = _composition.TunHostStatus; }
                catch (Exception exception) when (exception is not OutOfMemoryException) { }
                if (tunHostStatus is null || tunHostStatus.State != ProxyTunHostState.Running)
                {
                    string code = tunHostStatus?.LastErrorCode ?? "tun.pipeline_ended";
                    string message = DesktopTunRuntime.DescribeError(code);
                    tun = activeTun with { Active = false, Tcp = false, Udp = false, Icmp = false, State = "faulted", ErrorCode = code, Message = message };
                    ScheduleTunStop(_composition, code, message, "faulted");
                }
                else if (state != DesktopRuntimeState.Connected)
                {
                    const string code = "desktop_runtime.tun_connection_lost";
                    const string message = "The connected exits are no longer available; TUN capture was stopped.";
                    tun = activeTun with { Active = false, Tcp = false, Udp = false, Icmp = false, State = "faulted", ErrorCode = code, Message = message };
                    ScheduleTunStop(_composition, code, message, "faulted");
                }
                else if (_composition.TunRelaysChanged())
                {
                    const string code = "desktop_runtime.tun_exit_changed";
                    const string message = "The connected exit or its remote endpoint changed; TUN capture was stopped so traffic cannot bypass the new exit.";
                    tun = activeTun with { Active = false, Tcp = false, Udp = false, Icmp = false, State = "stopped", ErrorCode = code, Message = message };
                    ScheduleTunStop(_composition, code, message, "stopped");
                }
            }
            DateTimeOffset now = _timeProvider.GetUtcNow();
            bool changedState = state != _snapshot.State;
            DateTimeOffset? connectedAt = state == DesktopRuntimeState.Connected
                ? changedState ? now : _snapshot.ConnectedAtUtc
                : null;
            if (!changedState
                && ExitsEqual(_snapshot.Exits, exits)
                && _snapshot.LocalProxyActiveConnections == status.ActiveConnections
                && TrafficEqual(_snapshot.Traffic, traffic)
                && Equals(_snapshot.LocalProxy, local)
                && Equals(_snapshot.Carrier, carrier)
                && Equals(_snapshot.Error, error)
                && Equals(_snapshot.ConnectedAtUtc, connectedAt)
                && Equals(_snapshot.Tun, tun))
            {
                return;
            }
            Publish(_snapshot with
            {
                State = state,
                StateChangedAtUtc = changedState ? now : _snapshot.StateChangedAtUtc,
                Exits = exits,
                LocalProxyActiveConnections = status.ActiveConnections,
                Traffic = traffic,
                LocalProxy = local,
                Carrier = carrier,
                Error = error,
                ConnectedAtUtc = connectedAt,
                Tun = tun,
            });
        }
        finally
        {
            _gate.Release();
        }
    }

    private void ScheduleTunStop(DesktopRuntimeComposition composition, string code, string message, string state)
    {
        lock (_sync)
        {
            if (_tunStopScheduled)
                return;
            _tunStopScheduled = true;
            _tunStopTask = Task.Run(() => StopTunAfterChangeAsync(composition, code, message, state));
        }
    }

    private async Task StopTunAfterChangeAsync(DesktopRuntimeComposition composition, string code, string message, string state)
    {
        try
        {
            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (!ReferenceEquals(_composition, composition))
                    return;
                DesktopTunStart stop = await composition.StopTunAsync().ConfigureAwait(false);
                DesktopRuntimeTun status = stop.Status;
                if (stop.Error is not null)
                {
                    status = status with { Active = false, State = "faulted", ErrorCode = stop.Error.Code, Message = stop.Error.Message };
                    code = stop.Error.Code;
                    message = stop.Error.Message;
                    state = "faulted";
                }
                else
                {
                    status = status with { Active = false, State = state, ErrorCode = code, Message = message };
                }
                DesktopRuntimeLogLevel level = state == "stopped" ? DesktopRuntimeLogLevel.Information : DesktopRuntimeLogLevel.Warning;
                Publish(WithLog(_snapshot with { Tun = status }, level, code, message));
            }
            finally
            {
                _gate.Release();
            }
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
        }
        finally
        {
            lock (_sync)
                _tunStopScheduled = false;
        }
    }

    /// <summary>Idempotently request cancellation of the current Load, Validate or Connect operation.</summary>
    public void RequestCancel()
    {
        CancellationTokenSource? cts;
        lock (_sync)
            cts = _operationCts;
        if (cts is null)
            return;
        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    /// <summary>Dispose once; concurrent callers await the same completion. Disposal never throws observer or cleanup failures.</summary>
    public ValueTask DisposeAsync()
    {
        bool initiate = false;
        lock (_sync)
        {
            if (Volatile.Read(ref _disposed) == 0)
            {
                Volatile.Write(ref _disposed, 1);
                initiate = true;
            }
        }
        if (initiate)
            _ = CompleteDisposeAsync();
        return new ValueTask(_disposeCompletion.Task);
    }

    private bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    private async Task<DesktopRuntimeOperationResult> RunLoadAsync(
        Func<CancellationToken, Task<DesktopConfigLoadResult>> load,
        DesktopRuntimeConfigSource source,
        CancellationToken cancellationToken)
    {
        if (IsDisposed)
            return ErrorResult(DesktopRuntimeErrors.DisposedDiagnostic());
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return CancelledResult("Configuration loading was cancelled.");
        }

        try
        {
            if (IsDisposed)
                return ErrorResult(DesktopRuntimeErrors.DisposedDiagnostic());
            if (_snapshot.State is not (DesktopRuntimeState.Idle or DesktopRuntimeState.Failed or DesktopRuntimeState.Stopped))
                return ErrorResult(DesktopRuntimeErrors.InvalidStateDiagnostic("Load can only start from Idle, Failed or Stopped."));

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (!RegisterOperation(linked))
                return ErrorResult(DesktopRuntimeErrors.DisposedDiagnostic());
            try
            {
                _loaded = null;
                _loadWarnings = [];
                DesktopRuntimeSnapshot loading = _snapshot with
                {
                    State = DesktopRuntimeState.Loading,
                    StateChangedAtUtc = _timeProvider.GetUtcNow(),
                    Error = null,
                    Diagnostics = [],
                    Configuration = null,
                    ConfigSource = null,
                    Carrier = null,
                    LocalProxy = null,
                    Exits = [],
                    LocalProxyActiveConnections = null,
                    Traffic = null,
                    ConnectedAtUtc = null,
                    Uptime = null,
                    SystemDns = null,
                    Tun = null,
                };
                loading = WithLog(loading, DesktopRuntimeLogLevel.Information, "desktop_runtime.loading", "Loading configuration.");
                Publish(loading);

                DesktopConfigLoadResult result;
                try
                {
                    result = await load(linked.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (linked.IsCancellationRequested)
                {
                    return CompleteLoadCancelled();
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    return CompleteLoadFailed([DesktopRuntimeErrors.UnexpectedDiagnostic("Configuration loading failed unexpectedly.")]);
                }

                if (linked.IsCancellationRequested)
                    return CompleteLoadCancelled();
                if (result.Config is null)
                {
                    IReadOnlyList<DesktopRuntimeDiagnostic> diagnostics = result.Diagnostics.Count == 0
                        ? [DesktopRuntimeErrors.UnexpectedDiagnostic("Configuration loading failed without a diagnostic.")]
                        : result.Diagnostics;
                    return CompleteLoadFailed(diagnostics);
                }

                _loaded = result.Config;
                _loadWarnings = result.Config.Warnings.ToArray();
                DesktopRuntimeSnapshot loaded = _snapshot with
                {
                    State = DesktopRuntimeState.Idle,
                    StateChangedAtUtc = _timeProvider.GetUtcNow(),
                    Error = null,
                    Diagnostics = _loadWarnings,
                    Configuration = result.Config.Summary,
                    ConfigSource = source,
                    Carrier = null,
                    LocalProxy = null,
                    Exits = [],
                    LocalProxyActiveConnections = null,
                    Traffic = null,
                    ConnectedAtUtc = null,
                    Uptime = null,
                    SystemDns = null,
                    Tun = null,
                };
                loaded = WithLog(loaded, DesktopRuntimeLogLevel.Information, "desktop_runtime.config_loaded", "Configuration validated and loaded.");
                Publish(loaded);
                return new DesktopRuntimeOperationResult { Succeeded = true, Diagnostics = _loadWarnings };
            }
            finally
            {
                ClearOperation(linked);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private DesktopRuntimeOperationResult CompleteLoadFailed(IReadOnlyList<DesktopRuntimeDiagnostic> diagnostics)
    {
        _loaded = null;
        _loadWarnings = [];
        DesktopRuntimeDiagnostic primary = diagnostics.FirstOrDefault(static d => d.Severity == DesktopRuntimeDiagnosticSeverity.Error)
            ?? diagnostics.FirstOrDefault()
            ?? DesktopRuntimeErrors.UnexpectedDiagnostic("Configuration loading failed without a diagnostic.");
        DesktopRuntimeError error = DesktopRuntimeErrors.FromDiagnostic(primary);
        DesktopRuntimeSnapshot failed = _snapshot with
        {
            State = DesktopRuntimeState.Failed,
            StateChangedAtUtc = _timeProvider.GetUtcNow(),
            Error = error,
            Diagnostics = diagnostics,
            Configuration = null,
            ConfigSource = null,
            Carrier = null,
            LocalProxy = null,
            Exits = [],
            LocalProxyActiveConnections = null,
            Traffic = null,
            ConnectedAtUtc = null,
            Uptime = null,
            SystemDns = null,
            Tun = null,
        };
        failed = WithLog(failed, DesktopRuntimeLogLevel.Error, "desktop_runtime.load_failed",
            "Configuration loading failed (" + primary.Code + ").");
        Publish(failed);
        return new DesktopRuntimeOperationResult { Succeeded = false, Error = error, Diagnostics = diagnostics };
    }

    private DesktopRuntimeOperationResult CompleteLoadCancelled()
    {
        _loaded = null;
        _loadWarnings = [];
        DesktopRuntimeDiagnostic diagnostic = DesktopRuntimeErrors.CancelledDiagnostic("Configuration loading was cancelled.");
        DesktopRuntimeError error = DesktopRuntimeErrors.FromDiagnostic(diagnostic);
        DesktopRuntimeSnapshot stopped = _snapshot with
        {
            State = DesktopRuntimeState.Stopped,
            StateChangedAtUtc = _timeProvider.GetUtcNow(),
            Error = error,
            Diagnostics = [diagnostic],
            Configuration = null,
            ConfigSource = null,
            Carrier = null,
            LocalProxy = null,
            Exits = [],
            LocalProxyActiveConnections = null,
            Traffic = null,
            ConnectedAtUtc = null,
            Uptime = null,
            SystemDns = null,
            Tun = null,
        };
        stopped = WithLog(stopped, DesktopRuntimeLogLevel.Warning, DesktopRuntimeErrors.CancelledCode, "Configuration loading was cancelled.");
        Publish(stopped);
        return new DesktopRuntimeOperationResult { Succeeded = false, Error = error, Diagnostics = [diagnostic] };
    }

    private async Task<DesktopRuntimeOperationResult> CompleteConnectFailureAsync(
        IReadOnlyList<DesktopRuntimeDiagnostic> diagnostics, DesktopRuntimeComposition? composition, DesktopRuntimeTun? tun = null)
    {
        _compositionWarnings = [];
        var all = new List<DesktopRuntimeDiagnostic>(diagnostics.Count + 1);
        all.AddRange(diagnostics);
        DesktopRuntimeDiagnostic? cleanup = await TryDisposeCompositionAsync(composition).ConfigureAwait(false);
        if (cleanup is not null)
            all.Add(cleanup);
        if (all.Count == 0)
            all.Add(DesktopRuntimeErrors.UnexpectedDiagnostic("Connection failed without a diagnostic."));
        DesktopRuntimeDiagnostic primary = all.FirstOrDefault(static d => d.Severity == DesktopRuntimeDiagnosticSeverity.Error
            && !string.Equals(d.Code, DesktopRuntimeErrors.CleanupFailedCode, StringComparison.Ordinal)) ?? all[0];
        DesktopRuntimeError error = DesktopRuntimeErrors.FromDiagnostic(primary);
        DesktopRuntimeSnapshot failed = _snapshot with
        {
            State = DesktopRuntimeState.Failed,
            StateChangedAtUtc = _timeProvider.GetUtcNow(),
            Error = error,
            Diagnostics = all,
            Carrier = null,
            LocalProxy = null,
            Exits = [],
            LocalProxyActiveConnections = null,
            Traffic = null,
            ConnectedAtUtc = null,
            Uptime = null,
            SystemDns = null,
            Tun = tun,
        };
        failed = WithLog(failed, DesktopRuntimeLogLevel.Error, "desktop_runtime.connect_failed",
            "Connection failed (" + primary.Code + ").");
        Publish(failed);
        return new DesktopRuntimeOperationResult { Succeeded = false, Error = error, Diagnostics = all };
    }

    private async Task<DesktopRuntimeOperationResult> CompleteConnectCancelledAsync(DesktopRuntimeComposition? composition)
    {
        DesktopRuntimeDiagnostic? cleanup = await TryDisposeCompositionAsync(composition).ConfigureAwait(false);
        if (cleanup is not null)
            return await CompleteConnectFailureAsync([cleanup], null).ConfigureAwait(false);

        DesktopRuntimeDiagnostic diagnostic = DesktopRuntimeErrors.CancelledDiagnostic("Connection was cancelled.");
        DesktopRuntimeError error = DesktopRuntimeErrors.FromDiagnostic(diagnostic);
        DesktopRuntimeSnapshot stopped = _snapshot with
        {
            State = DesktopRuntimeState.Stopped,
            StateChangedAtUtc = _timeProvider.GetUtcNow(),
            Error = error,
            Diagnostics = [diagnostic],
            Carrier = null,
            LocalProxy = null,
            Exits = [],
            LocalProxyActiveConnections = null,
            Traffic = null,
            ConnectedAtUtc = null,
            Uptime = null,
            SystemDns = null,
            Tun = null,
        };
        stopped = WithLog(stopped, DesktopRuntimeLogLevel.Warning, DesktopRuntimeErrors.CancelledCode, "Connection was cancelled.");
        Publish(stopped);
        return new DesktopRuntimeOperationResult { Succeeded = false, Error = error, Diagnostics = [diagnostic] };
    }

    private async Task CompleteDisposeAsync()
    {
        try
        {
            RequestCancel();
            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                DesktopRuntimeComposition? composition = _composition;
                _composition = null;
                DesktopRuntimeDiagnostic? cleanup = await TryDisposeCompositionAsync(composition).ConfigureAwait(false);
                _loaded = null;
                _compositionWarnings = [];
                _loadWarnings = [];
                DesktopRuntimeSnapshot stopped = _snapshot with
                {
                    State = DesktopRuntimeState.Stopped,
                    StateChangedAtUtc = _timeProvider.GetUtcNow(),
                    Error = cleanup is null ? null : DesktopRuntimeErrors.FromDiagnostic(cleanup),
                    Diagnostics = cleanup is null ? [] : [cleanup],
                    Configuration = null,
                    ConfigSource = null,
                    Carrier = null,
                    LocalProxy = null,
                    Exits = [],
                    LocalProxyActiveConnections = null,
                    Traffic = null,
                    ConnectedAtUtc = null,
                    Uptime = null,
                    SystemDns = null,
                    Tun = null,
                };
                stopped = WithLog(stopped,
                    cleanup is null ? DesktopRuntimeLogLevel.Information : DesktopRuntimeLogLevel.Error,
                    "desktop_runtime.disposed",
                    cleanup is null ? "Runtime disposed." : "Runtime disposal finished with a cleanup error.");
                Publish(stopped);
            }
            finally
            {
                _gate.Release();
            }
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            DesktopRuntimeDiagnostic diagnostic = DesktopRuntimeErrors.UnexpectedDiagnostic("Desktop runtime disposal did not complete cleanly.");
            try
            {
                Publish(_snapshot with
                {
                    State = DesktopRuntimeState.Stopped,
                    StateChangedAtUtc = _timeProvider.GetUtcNow(),
                    Error = DesktopRuntimeErrors.FromDiagnostic(diagnostic),
                    Diagnostics = [diagnostic],
                    Configuration = null,
                    ConfigSource = null,
                    Carrier = null,
                    LocalProxy = null,
                    Exits = [],
                    LocalProxyActiveConnections = null,
                    Traffic = null,
                    ConnectedAtUtc = null,
                    Uptime = null,
                    SystemDns = null,
                    Tun = null,
                });
            }
            catch (Exception)
            {
            }
        }
        finally
        {
            _disposeCompletion.TrySetResult();
        }
    }

    private static async Task<DesktopRuntimeDiagnostic?> TryDisposeCompositionAsync(DesktopRuntimeComposition? composition)
    {
        if (composition is null)
            return null;
        try
        {
            await composition.DisposeAsync().ConfigureAwait(false);
            return null;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return DesktopRuntimeErrors.CleanupDiagnostic();
        }
    }

    private bool RegisterOperation(CancellationTokenSource linked)
    {
        lock (_sync)
        {
            if (Volatile.Read(ref _disposed) != 0)
                return false;
            _operationCts = linked;
            return true;
        }
    }

    private void ClearOperation(CancellationTokenSource linked)
    {
        lock (_sync)
        {
            if (ReferenceEquals(_operationCts, linked))
                _operationCts = null;
        }
    }

    private DesktopRuntimeSnapshot WithLog(
        DesktopRuntimeSnapshot snapshot, DesktopRuntimeLogLevel level, string code, string message)
    {
        var entries = new List<DesktopRuntimeLogEntry>(snapshot.LogEntries.Count + 1);
        entries.AddRange(snapshot.LogEntries);
        entries.Add(new DesktopRuntimeLogEntry
        {
            Sequence = ++_logSequence,
            TimestampUtc = _timeProvider.GetUtcNow(),
            Level = level,
            Code = code,
            Message = message,
        });
        if (entries.Count > MaxLogEntries)
            entries.RemoveRange(0, entries.Count - MaxLogEntries);
        return snapshot with { LogEntries = entries };
    }

    private void Publish(DesktopRuntimeSnapshot next)
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();
        if (next.Traffic is null)
            _trafficSampler.Reset();
        Action<DesktopRuntimeSnapshot>? handlers;
        lock (_sync)
        {
            next = next with
            {
                Revision = _snapshot.Revision + 1,
                CapturedAtUtc = now,
                Uptime = next.State == DesktopRuntimeState.Connected && next.ConnectedAtUtc is { } connectedAt
                    ? now >= connectedAt ? now - connectedAt : TimeSpan.Zero
                    : null,
            };
            _snapshot = next;
            handlers = Changed;
        }
        if (handlers is null)
            return;
        foreach (Delegate handler in handlers.GetInvocationList())
        {
            try
            {
                ((Action<DesktopRuntimeSnapshot>)handler)(next);
            }
            catch (Exception)
            {
                // A faulty observer must not corrupt runtime state.
            }
        }
    }

    private static DesktopRuntimeLocalProxy? MapLocalProxy(IPEndPoint? endpoint, bool udpAssociateAvailable)
    {
        if (endpoint is null || !IPAddress.IsLoopback(endpoint.Address))
            return null;
        return new DesktopRuntimeLocalProxy { Address = endpoint.Address.ToString(), Port = endpoint.Port, UdpAssociateAvailable = udpAssociateAvailable };
    }

    /// <summary>Only a running host with a loopback entry and a verified connected exit may be shown as Connected.</summary>
    internal static (DesktopRuntimeState State, DesktopRuntimeCarrier? Carrier) AssessConnection(
        ClientHostState hostState,
        DesktopRuntimeLocalProxy? local,
        IReadOnlyList<DesktopRuntimeExitSnapshot> exits)
    {
        if (hostState != ClientHostState.Running || local is null)
            return (DesktopRuntimeState.Failed, null);
        foreach (DesktopRuntimeExitSnapshot exit in exits)
        {
            if (exit.State == DesktopRuntimeExitState.Connected && exit.Carrier is not null)
                return (DesktopRuntimeState.Connected, exit.Carrier);
        }
        return (DesktopRuntimeState.Failed, null);
    }

    private static IReadOnlyList<DesktopRuntimeExitSnapshot> MapExits(ClientHostStatus status, ExitHealthSnapshot health)
    {
        if (status.Exits.Count == 0)
            return [];
        var result = new DesktopRuntimeExitSnapshot[status.Exits.Count];
        for (int index = 0; index < status.Exits.Count; index++)
        {
            ClientHostExitStatus exit = status.Exits[index];
            ExitObservation observation = health.GetOrUnknown(exit.NodeId);
            result[index] = new DesktopRuntimeExitSnapshot
            {
                NodeId = exit.NodeId,
                State = MapExitState(exit.State),
                Health = MapHealth(observation.Health),
                Carrier = exit.State == ClientRuntimeState.Connected ? MapCarrier(exit.CurrentCarrier) : null,
                ObservedAtUtc = observation.ObservedAt,
            };
        }
        return result;
    }

    private static DesktopRuntimeCarrier? MapCarrier(ClientCarrierKind? carrier) => carrier switch
    {
        ClientCarrierKind.StreamCore => StreamCoreTls13,
        ClientCarrierKind.TlsTcp => TlsTcpTls13,
        ClientCarrierKind.FastTcpRaw => FastTcpRawTls13,
        _ => null,
    };

    internal static DesktopRuntimeExitState MapExitState(ClientRuntimeState state) => state switch
    {
        ClientRuntimeState.Idle => DesktopRuntimeExitState.Idle,
        ClientRuntimeState.Connecting => DesktopRuntimeExitState.Connecting,
        ClientRuntimeState.Connected => DesktopRuntimeExitState.Connected,
        ClientRuntimeState.Reconnecting => DesktopRuntimeExitState.Reconnecting,
        ClientRuntimeState.Unavailable => DesktopRuntimeExitState.Unavailable,
        ClientRuntimeState.Faulted => DesktopRuntimeExitState.Faulted,
        ClientRuntimeState.Closed => DesktopRuntimeExitState.Closed,
        _ => DesktopRuntimeExitState.Unknown,
    };

    internal static DesktopRuntimeValidationState MapHealth(ExitHealth health) => health switch
    {
        ExitHealth.Healthy => DesktopRuntimeValidationState.Healthy,
        ExitHealth.Degraded => DesktopRuntimeValidationState.Degraded,
        ExitHealth.Unhealthy => DesktopRuntimeValidationState.Unhealthy,
        _ => DesktopRuntimeValidationState.Unknown,
    };

    private static bool ExitsEqual(IReadOnlyList<DesktopRuntimeExitSnapshot> left, IReadOnlyList<DesktopRuntimeExitSnapshot> right)
    {
        if (left.Count != right.Count)
            return false;
        for (int index = 0; index < left.Count; index++)
        {
            DesktopRuntimeExitSnapshot a = left[index];
            DesktopRuntimeExitSnapshot b = right[index];
            if (!string.Equals(a.NodeId, b.NodeId, StringComparison.Ordinal)
                || a.State != b.State
                || a.Health != b.Health
                || !Equals(a.Carrier, b.Carrier)
                || a.ObservedAtUtc != b.ObservedAtUtc)
                return false;
        }
        return true;
    }

    private static bool TrafficEqual(DesktopRuntimeTrafficSnapshot? left, DesktopRuntimeTrafficSnapshot? right)
    {
        if (ReferenceEquals(left, right))
            return true;
        if (left is null || right is null)
            return false;
        if (left.UploadedBytes != right.UploadedBytes
            || left.DownloadedBytes != right.DownloadedBytes
            || !left.UploadBytesPerSecond.Equals(right.UploadBytesPerSecond)
            || !left.DownloadBytesPerSecond.Equals(right.DownloadBytesPerSecond)
            || left.ActiveFlows != right.ActiveFlows
            || left.TotalConnections != right.TotalConnections
            || left.Window != right.Window
            || left.Nodes.Count != right.Nodes.Count)
            return false;
        for (int index = 0; index < left.Nodes.Count; index++)
        {
            DesktopRuntimeNodeTrafficSnapshot a = left.Nodes[index];
            DesktopRuntimeNodeTrafficSnapshot b = right.Nodes[index];
            if (!string.Equals(a.NodeId, b.NodeId, StringComparison.Ordinal)
                || a.UploadedBytes != b.UploadedBytes
                || a.DownloadedBytes != b.DownloadedBytes
                || !a.UploadBytesPerSecond.Equals(b.UploadBytesPerSecond)
                || !a.DownloadBytesPerSecond.Equals(b.DownloadBytesPerSecond)
                || a.ActiveFlows != b.ActiveFlows
                || a.TotalConnections != b.TotalConnections)
                return false;
        }
        return true;
    }

    private static DesktopRuntimeOperationResult InvalidArgument(string message) =>
        ErrorResult(new DesktopRuntimeDiagnostic(DesktopRuntimeErrors.InvalidArgumentCode, null, message));

    private static DesktopRuntimeOperationResult ErrorResult(DesktopRuntimeDiagnostic diagnostic) =>
        new()
        {
            Succeeded = false,
            Error = DesktopRuntimeErrors.FromDiagnostic(diagnostic),
            Diagnostics = [diagnostic],
        };

    private static DesktopRuntimeOperationResult CancelledResult(string message) =>
        ErrorResult(DesktopRuntimeErrors.CancelledDiagnostic(message));

    private DesktopRuntimeValidationReport InvalidReport(
        DesktopRuntimeDiagnostic diagnostic, IReadOnlyList<DesktopRuntimeDiagnostic>? all = null) =>
        new()
        {
            IsValid = false,
            CheckedAtUtc = _timeProvider.GetUtcNow(),
            Diagnostics = all is { Count: > 0 } ? all : [diagnostic],
            Error = DesktopRuntimeErrors.FromDiagnostic(diagnostic),
            NotEvaluated = DesktopRuntimeValidationNotEvaluated.All,
        };
}
