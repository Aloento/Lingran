using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Platform;
using TsubasaSharp.Tun.Primitives;

namespace TsubasaSharp.L3.Hosts;

public enum L3TunHostState
{
    Running,
    Stopping,
    Stopped,
    Faulted,
}

/// <summary>
/// Shared client QUIC-L3/1 TUN host. It opens one real OS TUN device (or an injected test device), runs the real
/// <see cref="L3QuicClientSession"/>, and configures MTU/addresses/routes only from the accepted OFFER. Protection
/// policy always keeps relay/loopback/link-local/multicast/private defaults outside TUN unless explicitly selected
/// capture routes include them (never private opt-ins here). Unexpected session loss leaves the TUN and routes in
/// place (blackholing) until explicit <see cref="StopAsync"/>; only normal stop rolls back. DNS and system proxy are
/// never touched.
/// </summary>
public sealed class L3TunHost : IAsyncDisposable
{
    private readonly L3TunHostOptions _options;
    private readonly L3OfferedTunDevice _tun;
    private readonly IL3ClientTunPlatform _platform;
    private L3QuicClientSession _session = null!;
    private readonly byte _requiredFamilies;
    private readonly object _gate = new();
    private int _sessionStarted;
    private int _platformApplied;
    private int _explicitStop;
    private int _disposed;
    private Task? _stopTask;
    private L3TunHostState _state = L3TunHostState.Running;
    private string? _lastErrorCode;
    private string? _lastError;
    private L3QuicTermination? _termination;
    private L3LeaseSnapshot? _lease;
    private Task _completion = Task.CompletedTask;

    private L3TunHost(
        L3TunHostOptions options,
        L3OfferedTunDevice tun,
        IL3ClientTunPlatform platform,
        byte requiredFamilies)
    {
        _options = options;
        _tun = tun;
        _platform = platform;
        _requiredFamilies = requiredFamilies;
    }

    public L3TunHostState State { get { lock (_gate) return _state; } }
    public string InterfaceName => _tun.Name;
    public L3LeaseSnapshot? Lease { get { lock (_gate) return _lease; } }
    public L3QuicClientStatistics Statistics => _session.Statistics;
    public string? LastErrorCode { get { lock (_gate) return _lastErrorCode; } }
    public string? LastError { get { lock (_gate) return _lastError; } }
    public L3QuicTermination? Termination { get { lock (_gate) return _termination; } }
    /// <summary>Completes when the QUIC-L3/1 session ends. On unexpected loss the host is Faulted and keeps the TUN/routes until explicit stop.</summary>
    public Task Completion => Volatile.Read(ref _completion);
    public L3QuicClientSession Session => _session;
    public bool PlatformApplied => Volatile.Read(ref _platformApplied) != 0;

    public static Task<L3TunHost> StartAsync(L3TunHostOptions options, CancellationToken cancellationToken = default)
        => StartCoreAsync(options, startSession: null, cancellationToken);

    internal static Task<L3TunHost> StartAsyncForTesting(
        L3TunHostOptions options,
        Func<L3TunHost, CancellationToken, Task<L3LeaseSnapshot>> startSession,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(startSession);
        return StartCoreAsync(options, startSession, cancellationToken);
    }

    private static async Task<L3TunHost> StartCoreAsync(
        L3TunHostOptions options,
        Func<L3TunHost, CancellationToken, Task<L3LeaseSnapshot>>? startSession,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (options.CreatePlatform is null && !L3ClientTunPlatforms.IsSupported)
        {
            throw new PlatformNotSupportedException(
                "QUIC-L3/1 client TUN address/route configuration is not supported on this platform in this build. "
                + "Refusing to open a partial tunnel without a platform route/protection backend.");
        }
        byte requiredFamilies = options.OfferedFamilies;
        string requestedName = options.ResolveRequestedInterfaceName();
        ITunDevice? rawDevice = null;
        L3OfferedTunDevice? tun = null;
        IL3ClientTunPlatform? platform = null;
        L3TunHost? host = null;
        try
        {
            Func<TunDeviceOptions, ITunDevice> open = options.OpenTunDevice is null
                ? static deviceOptions => TunDeviceFactory.Create(deviceOptions)
                : options.OpenTunDevice;
            rawDevice = open(new TunDeviceOptions
            {
                InterfaceName = requestedName,
                WintunMode = options.WindowsWintunMode,
                WintunDllPath = options.WintunDllPath,
            });
            string? resolvedName = rawDevice.InterfaceName;
            if (string.IsNullOrWhiteSpace(resolvedName))
            {
                if (OperatingSystem.IsMacOS() && options.InterfaceName is null or "auto" or "utun")
                    throw new L3TunHostException("l3.tun_name_unknown", "The macOS utun device did not report its assigned interface name.");
                resolvedName = requestedName;
            }
            tun = new L3OfferedTunDevice(rawDevice, resolvedName, options.RequestedMtu);
            rawDevice = null; // owned by tun now
            var request = new L3ClientPlatformRequest(
                tun.Name,
                options.StateDirectory,
                options.IpCommandPath,
                new LinuxPlatformOptions
                {
                    CaptureTable = options.CaptureTable,
                    BypassRuleBasePriority = options.BypassRuleBasePriority,
                    DispatchRulePriority = options.DispatchRulePriority,
                });
            Func<L3ClientPlatformRequest, IL3ClientTunPlatform> createPlatform = options.CreatePlatform is null
                ? static platformRequest => L3ClientTunPlatforms.Create(platformRequest)
                : options.CreatePlatform;
            platform = createPlatform(request);
            host = new L3TunHost(options, tun, platform, requiredFamilies);
            try
            {
                L3LeaseSnapshot lease;
                if (startSession is null)
                {
                    var hookedSession = new L3QuicClientSession(options.CreateQuicClientOptions(), tun, host.BeforeConfirmAsync);
                    host._session = hookedSession;
                    lease = await hookedSession.StartAsync(cancellationToken).ConfigureAwait(false);
                    Volatile.Write(ref host._sessionStarted, 1);
                }
                else
                {
                    // Internal test seam: exercises production OFFER validation/apply/cleanup lifetime without native QUIC.
                    lease = await startSession(host, cancellationToken).ConfigureAwait(false);
                }
                lock (host._gate) host._lease = lease;
                host._completion = host._session is null ? Task.CompletedTask : host.ObserveClosedAsync();
                return host;
            }
            catch (Exception startException)
            {
                await host.CleanupFailedStartAsync(startException).ConfigureAwait(false);
                throw;
            }
        }
        catch
        {
            if (host is null)
            {
                if (platform is not null) await platform.DisposeAsync().ConfigureAwait(false);
                if (tun is not null) await tun.DisposeAsync().ConfigureAwait(false);
                else if (rawDevice is not null) await rawDevice.DisposeAsync().ConfigureAwait(false);
            }
            throw;
        }
    }

    internal Task ConfirmLeaseForTestingAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken = default)
        => BeforeConfirmAsync(lease, cancellationToken).AsTask();

    private async ValueTask BeforeConfirmAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken)
    {
        Exception? appliedFailure = null;
        bool appliedHere = false;
        bool platformApplyAttempted = false;
        try
        {
            if (lease.FamilyMask != _requiredFamilies)
            {
                throw new L3TunHostException("l3.offer_family_mismatch",
                    "The accepted OFFER does not exactly cover the capture families requested by the client; refusing to install a partial tunnel.");
            }
            if (lease.Mtu < L3Protocol.MinMtu || lease.Mtu > _options.RequestedMtu)
            {
                throw new L3TunHostException("l3.offer_mtu_invalid",
                    "The accepted OFFER MTU is outside the requested 1280.." + _options.RequestedMtu + " byte range.");
            }
            IPAddress? ipv4 = L3AddressFamilies.Contains(lease.FamilyMask, L3AddressFamilies.IPv4) ? lease.Ipv4Address : null;
            IPAddress? ipv6 = L3AddressFamilies.Contains(lease.FamilyMask, L3AddressFamilies.IPv6) ? lease.Ipv6Address : null;
            if (ipv4 is not null && ipv4.AddressFamily != AddressFamily.InterNetwork)
                throw new L3TunHostException("l3.offer_address_invalid", "The accepted OFFER IPv4 address has the wrong address family.");
            if (ipv6 is not null && ipv6.AddressFamily != AddressFamily.InterNetworkV6)
                throw new L3TunHostException("l3.offer_address_invalid", "The accepted OFFER IPv6 address has the wrong address family.");
            IReadOnlyList<LocalInterface> localInterfaces = _options.ResolveLocalInterfaces();
            ProtectionPolicy protections = ProtectionPolicy.Create(
                remotePrivateOptIns: null,
                relayEndpoints: [_options.RemoteEndPoint.Address],
                localInterfaces: localInterfaces,
                platformReservedPrefixes: _options.PlatformReservedPrefixes);
            CapturePlan capturePlan = CapturePlan.Create(_options.Capture, protections);
            PlatformTunPlan plan = PlatformTunPlan.Create(capturePlan, new TunInterfaceRequest(
                _tun.Name,
                ipv4,
                ipv6,
                lease.Mtu));
            platformApplyAttempted = true;
            await _platform.ApplyAsync(lease, plan, cancellationToken).ConfigureAwait(false);
            appliedHere = true;
            Volatile.Write(ref _platformApplied, 1);
            _tun.BindOfferedMtu(lease.Mtu);
        }
        catch (Exception exception) when (exception is not L3TunHostException)
        {
            appliedFailure = exception;
        }
        catch (L3TunHostException exception)
        {
            appliedFailure = exception;
        }

        if (appliedFailure is not null)
        {
            if (appliedHere || platformApplyAttempted || Volatile.Read(ref _platformApplied) != 0)
            {
                try
                {
                    await _platform.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                    Volatile.Write(ref _platformApplied, 0);
                }
                catch (Exception rollbackException)
                {
                    // ApplyAsync may have partially mutated platform state before its compensation failed.
                    // Keep the platform marked as owning potential state so StartAsync cleanup retries
                    // compensation and retains the TUN/platform if rollback is still incomplete.
                    Volatile.Write(ref _platformApplied, 1);
                    throw new L3TunHostException("l3.rollback_failed",
                        "Installing the offered TUN configuration failed and rollback did not complete.",
                        new AggregateException(appliedFailure, rollbackException));
                }
            }
            if (appliedFailure is L3TunHostException known) throw known;
            throw new L3TunHostException("l3.tunnel_prepare_failed",
                "Configuring the accepted lease on the client TUN failed closed (" + appliedFailure.GetType().Name + ").", appliedFailure);
        }
    }

    private async Task ObserveClosedAsync()
    {
        L3QuicTermination termination;
        try
        {
            termination = await _session.Closed.ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            lock (_gate)
            {
                _lastErrorCode = "l3.session_failed";
                _lastError = "The QUIC-L3/1 session ended with an unexpected failure (" + exception.GetType().Name + ").";
                if (Volatile.Read(ref _explicitStop) == 0) _state = L3TunHostState.Faulted;
            }
            return;
        }
        lock (_gate)
        {
            _termination = termination;
            if (Volatile.Read(ref _explicitStop) == 0)
            {
                _state = L3TunHostState.Faulted;
                _lastErrorCode = "l3.session_closed";
                _lastError = "The QUIC-L3/1 session closed unexpectedly (close code 0x" + termination.CloseCode.ToString("X4") + "); the TUN and routes remain installed until explicit stop.";
            }
        }
    }

    private async ValueTask CleanupFailedStartAsync(Exception startException)
    {
        bool rollbackOk = true;
        Exception? rollbackError = null;
        if (Volatile.Read(ref _platformApplied) != 0)
        {
            try
            {
                await _platform.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                Volatile.Write(ref _platformApplied, 0);
            }
            catch (Exception exception) { rollbackOk = false; rollbackError = exception; }
        }
        // If rollback failed, keep the TUN and platform alive (durable journal retained) rather than closing the
        // captured interface underneath blackholed traffic.
        if (!rollbackOk)
        {
            lock (_gate)
            {
                _state = L3TunHostState.Faulted;
                _lastErrorCode = "l3.rollback_failed";
                _lastError = "QUIC-L3/1 startup failed and client TUN rollback also failed; resources are retained for recovery.";
            }
            throw new L3TunHostStartException("l3.rollback_failed",
                "QUIC-L3/1 startup failed and client TUN rollback also failed; the retained host keeps the TUN/platform open so StopAsync can retry rollback.",
                this, new AggregateException(startException, rollbackError!));
        }
        try
        {
            if (_session is not null)
                await _session.DisposeAsync().ConfigureAwait(false);
            await _platform.DisposeAsync().ConfigureAwait(false);
            await _tun.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception cleanupException)
        {
            lock (_gate)
            {
                _state = L3TunHostState.Faulted;
                _lastErrorCode = "l3.start_cleanup_failed";
                _lastError = "QUIC-L3/1 startup failed and cleanup did not complete; the retained host owns the remaining resources.";
            }
            throw new L3TunHostStartException("l3.start_cleanup_failed",
                "QUIC-L3/1 startup failed and cleanup did not complete; the retained host can be passed to StopAsync to retry disposal.",
                this, new AggregateException(startException, cleanupException));
        }
    }

    /// <summary>
    /// Explicit stop: BYE/close the session, keep the TUN open while rolling back owned routes/addresses, then dispose
    /// everything. Rollback failure leaves the TUN open and throws so callers do not report a clean exit.
    /// </summary>
    public async ValueTask StopAsync(CancellationToken cancellationToken = default)
    {
        Task stopTask;
        lock (_gate)
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            if (_stopTask is not null && !_stopTask.IsCompleted)
            {
                // Every concurrent caller waits for the complete stop (close, rollback and dispose), never only
                // for the session Closed task, which can complete before routes/addresses have been removed.
                stopTask = _stopTask;
            }
            else
            {
                Volatile.Write(ref _explicitStop, 1);
                _state = L3TunHostState.Stopping;
                stopTask = StopCoreAsync(cancellationToken);
                _stopTask = stopTask;
            }
        }
        try
        {
            await stopTask.ConfigureAwait(false);
        }
        catch
        {
            // A failed/cancelled stop may have happened before rollback (for example CloseAsync cancellation).
            // Clear the in-flight task so the next StopAsync performs the whole close/rollback/dispose again.
            lock (_gate)
            {
                if (ReferenceEquals(_stopTask, stopTask)) _stopTask = null;
            }
            throw;
        }
    }

    private async Task StopCoreAsync(CancellationToken cancellationToken)
    {
        bool rollbackFailed = false;
        try
        {
            if (Volatile.Read(ref _sessionStarted) != 0)
            {
                try { await _session.CloseAsync(cancellationToken).ConfigureAwait(false); }
                catch (Exception) when (!cancellationToken.IsCancellationRequested) { }
                if (_session.Closed.IsCompleted)
                    await _session.Closed.ConfigureAwait(false);
                // Ensure the transport pumps have stopped before removing routes beneath an active TUN.
                await _session.DisposeAsync().ConfigureAwait(false);
            }
            else if (_session is not null)
            {
                // Start failed before the session became active; dispose its already failed/partial transport on retry.
                await _session.DisposeAsync().ConfigureAwait(false);
            }
            bool rolledBack = true;
            Exception? rollbackException = null;
            if (Volatile.Read(ref _platformApplied) != 0)
            {
                try { await _platform.RollbackAsync(CancellationToken.None).ConfigureAwait(false); }
                catch (Exception exception) { rolledBack = false; rollbackException = exception; }
                if (rolledBack) Volatile.Write(ref _platformApplied, 0);
            }
            if (!rolledBack)
            {
                rollbackFailed = true;
                lock (_gate)
                {
                    _state = L3TunHostState.Faulted;
                    _lastErrorCode = "l3.rollback_failed";
                    _lastError = "Rolling back the client TUN routes/addresses failed; the TUN and durable journal are retained for recovery.";
                }
                throw new L3TunHostException("l3.rollback_failed",
                    "Rolling back the client TUN routes/addresses failed; resources remain open and the durable journal was retained.", rollbackException);
            }
            await _platform.DisposeAsync().ConfigureAwait(false);
            await _tun.DisposeAsync().ConfigureAwait(false);
            lock (_gate)
            {
                _state = L3TunHostState.Stopped;
                Volatile.Write(ref _disposed, 1);
            }
        }
        catch (Exception exception)
        {
            if (!rollbackFailed)
            {
                lock (_gate)
                {
                    _state = L3TunHostState.Faulted;
                    _lastErrorCode = exception is OperationCanceledException ? "l3.stop_cancelled" : "l3.stop_failed";
                    _lastError = "Stopping the QUIC-L3/1 host failed before rollback completed; the TUN and owned routes remain installed and stop can be retried (" + exception.GetType().Name + ").";
                }
            }
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        await StopAsync(CancellationToken.None).ConfigureAwait(false);
    }
}
