using System.Text;
using Foundation;
using NetworkExtension;
using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Tun;
using Lingran.Mobile.iOS.Core;

namespace Lingran.Mobile.iOS.Tunnel;

/// <summary>
/// NEPacketTunnelProvider app extension for Lingran. It is the process that owns the packet
/// tunnel: IosTunnelSession drives the shared L3QuicTunClient adapter, which negotiates an L3 OFFER,
/// applies NEPacketTunnelNetworkSettings, binds the PacketTunnelFlowDevice before CONFIRM, and clears
/// settings on stop. No raw TUN fd exists on iOS. In production StartTunnel loads the operator-supplied
/// L3 profile, trust-root PEM and secret files from the shared App Group container, then creates the
/// real L3QuicTunClient (L3QuicClientSession). Missing or invalid configuration fails closed: startTunnel
/// completes with an error and never reports success or applies routes. <see cref="ConfigureClientFactory"/>
/// is an optional process-local test hook; null restores the production configuration path.
/// A failed start releases its session so a later start is not rejected as already active. A runtime
/// Faulted status after a successful start calls NEPacketTunnelProvider.CancelTunnel(NSError) so
/// NetworkExtension stops the tunnel, and the retired session is disposed asynchronously.
/// This type is intended to be packaged and run inside an Apple-provisioned Network Extension; that
/// device runtime is not verified by the managed unit tests or a simulator build.
/// </summary>
[Register("LingranTunnelProvider")]
public sealed class LingranTunnelProvider : NEPacketTunnelProvider
{
    private const string ErrorDomain = "to.aloen.lingran.tunnel";
    public const string ClientHostFallbackNotice = MobileDataPlaneResolver.ClientHostFallbackNotice;
    private static Func<IL3TunClient?>? _clientFactory;
    private static Func<MobileGlobalTunPlan, IClientHostTunDispatcher?>? _clientHostDispatcherFactory;
    private readonly object _providerGate = new();
    private IosTunnelSession? _session;
    private long _sessionId;
    private long _nextSessionId;
    private bool _startReported;
    private IosL3Configuration? _configuration;
    private CancellationTokenSource? _startCts;
    private IosTunnelStatus _status = new(IosTunnelPhase.Stopped, IosTunnelSession.StoppedMessage);
    private Task _pendingDispose = Task.CompletedTask;

    /// <summary>
    /// Optional test hook that overrides the production factory. With no hook installed (the default),
    /// StartTunnel loads the shared App Group configuration, trust roots and credential, builds the real
    /// L3QuicTunClient (L3QuicClientSession) and the configured tunnel plan. Passing null restores that
    /// production path. This hook is process-local to the extension.
    /// </summary>
    public static void ConfigureClientFactory(Func<IL3TunClient?>? clientFactory) =>
        Volatile.Write(ref _clientFactory, clientFactory);

    /// <summary>
    /// Registers the process-local factory that supplies the shared ClientHost TUN dispatcher for the
    /// explicit clienthost-tun data plane. Null (the default on this build) means the new data plane
    /// is unavailable and explicit selection falls back to the configured, validated L3 path with a
    /// non-secret notice. This is a composition seam for the future shared three-carrier mobile host,
    /// not a fake success path.
    /// </summary>
    public static void ConfigureClientHostTunDispatcherFactory(Func<MobileGlobalTunPlan, IClientHostTunDispatcher?>? factory) =>
        Volatile.Write(ref _clientHostDispatcherFactory, factory);

    /// <summary>Latest non-secret provider status (diagnostics / app message replies).</summary>
    public IosTunnelStatus Status
    {
        get
        {
            lock (_providerGate) return _status;
        }
    }

    /// <summary>Begin a tunnel start when NetworkExtension requests it.</summary>
    public override void StartTunnel(NSDictionary<NSString, NSObject>? options, Action<NSError> completionHandler)
    {
        ArgumentNullException.ThrowIfNull(completionHandler);
        Action<NSError> complete = completionHandler;
        var startCts = new CancellationTokenSource();
        long id = Interlocked.Increment(ref _nextSessionId);
        IosTunnelSession? session = null;
        IosL3Configuration? configuration = null;
        session = new IosTunnelSession(
            new NetworkExtensionTunnelPlatform(this, status => OnSessionStatus(id, session!, status)),
            lease => configuration is null ? IosTunnelPlan.Create(lease) : configuration.CreateTunnelPlan(lease));
        bool alreadyActive;
        lock (_providerGate)
        {
            alreadyActive = _session is not null;
            if (!alreadyActive)
            {
                _session = session;
                _sessionId = id;
                _startReported = false;
                _startCts = startCts;
                _status = new IosTunnelStatus(IosTunnelPhase.Starting, IosTunnelSession.StartingMessage);
            }
        }
        if (alreadyActive)
        {
            startCts.Dispose();
            // Never call a NetworkExtension completion handler while holding the provider lock.
            complete(CreateError("A tunnel session is already active in this provider."));
            return;
        }
        _ = Task.Run(async () =>
        {
            try
            {
            bool started = false;
            string? errorMessage = null;
            string? dataPlaneNotice = null;
            try
            {
                Func<IL3TunClient?> clientFactory;
                if (Volatile.Read(ref _clientFactory) is { } customFactory)
                {
                    clientFactory = customFactory;
                }
                else
                {
                    IosL3Configuration loaded = await LoadConfigurationAsync().ConfigureAwait(false);
                    bool adopted;
                    lock (_providerGate)
                    {
                        adopted = ReferenceEquals(_session, session) && _sessionId == id;
                        if (adopted) _configuration = loaded;
                    }
                    if (!adopted)
                    {
                        loaded.Dispose();
                        throw new OperationCanceledException("Tunnel start was cancelled before configuration was adopted.");
                    }
                    configuration = loaded;
                    clientFactory = CreateProductionClientFactory(loaded, out dataPlaneNotice);
                }
                await session.StartAsync(clientFactory, dataPlaneNotice, startCts.Token).ConfigureAwait(false);
                started = true;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                errorMessage = exception.Message;
            }

            if (!started)
            {
                IosTunnelStatus sessionStatus = session.Status;
                Task? retire = null;
                lock (_providerGate)
                {
                    if (ReferenceEquals(_session, session) && _sessionId == id)
                    {
                        // Clear the failed session before reporting the error so the next
                        // StartTunnel does not hit 'already active'; register its disposal
                        // atomically so a concurrent StopTunnel also awaits it.
                        _session = null;
                        _sessionId = 0;
                        _startReported = false;
                        IosL3Configuration? retiredConfiguration = _configuration;
                        _configuration = null;
                        _status = sessionStatus.Phase is IosTunnelPhase.Faulted or IosTunnelPhase.Stopped
                            ? sessionStatus
                            : new IosTunnelStatus(IosTunnelPhase.Faulted, "iOS tunnel start failed: " + (errorMessage ?? sessionStatus.Message));
                        retire = RegisterRetiredDisposeLocked(session, retiredConfiguration);
                    }
                }
                if (retire is not null)
                {
                    try { await retire.ConfigureAwait(false); } catch (Exception) { }
                }
                // Never call completionHandler(nil) after a failed start; the system tears the tunnel down.
                complete(CreateError(errorMessage ?? sessionStatus.Message));
                return;
            }

            bool startFaulted;
            lock (_providerGate)
            {
                // A fault can arrive between StartAsync returning and this continuation. Never
                // report success for a session that is already Faulted.
                startFaulted = !ReferenceEquals(_session, session)
                    || _sessionId != id
                    || _status.Phase == IosTunnelPhase.Faulted
                    || session.Status.Phase == IosTunnelPhase.Faulted;
            }
            if (startFaulted)
            {
                IosTunnelStatus sessionStatus = session.Status;
                string message = sessionStatus.Phase == IosTunnelPhase.Faulted
                    ? sessionStatus.Message
                    : "Tunnel start was cancelled or faulted before completion.";
                Task? retire = null;
                lock (_providerGate)
                {
                    if (ReferenceEquals(_session, session) && _sessionId == id)
                    {
                        _session = null;
                        _sessionId = 0;
                        _startReported = false;
                        IosL3Configuration? retiredConfiguration = _configuration;
                        _configuration = null;
                        if (sessionStatus.Phase == IosTunnelPhase.Faulted) _status = sessionStatus;
                        retire = RegisterRetiredDisposeLocked(session, retiredConfiguration);
                    }
                }
                if (retire is not null)
                {
                    try { await retire.ConfigureAwait(false); } catch (Exception) { }
                }
                // Start completion itself reports the failure; CancelTunnel is for a tunnel whose
                // start was already reported successful to NetworkExtension.
                complete(CreateError(message));
                return;
            }

            // NetworkExtension expects nil on success. The session only returns after settings
            // were accepted, the packet-flow device was bound and CONFIRM succeeded.
            complete(null!);
            bool cancel = false;
            string cancelMessage = string.Empty;
            lock (_providerGate)
            {
                if (ReferenceEquals(_session, session) && _sessionId == id)
                {
                    _startReported = true;
                    if (_status.Phase == IosTunnelPhase.Faulted || session.Status.Phase == IosTunnelPhase.Faulted)
                    {
                        cancelMessage = session.Status.Phase == IosTunnelPhase.Faulted ? session.Status.Message : _status.Message;
                        _session = null;
                        _sessionId = 0;
                        _startReported = false;
                        if (session.Status.Phase == IosTunnelPhase.Faulted) _status = session.Status;
                        IosL3Configuration? retiredConfiguration = _configuration;
                        _configuration = null;
                        _ = RegisterRetiredDisposeLocked(session, retiredConfiguration);
                        cancel = true;
                    }
                }
            }
            if (cancel) CancelTunnel(CreateError(cancelMessage));
            }
            finally
            {
                lock (_providerGate)
                {
                    if (ReferenceEquals(_startCts, startCts)) _startCts = null;
                }
                startCts.Dispose();
            }
        });
    }

    /// <summary>Stop a tunnel at NetworkExtension's request and clear settings/client state.</summary>
    public override void StopTunnel(NEProviderStopReason reason, Action? completionHandler)
    {
        ArgumentNullException.ThrowIfNull(completionHandler);
        Action complete = completionHandler!;
        IosTunnelSession? session;
        IosL3Configuration? configuration;
        CancellationTokenSource? startCts;
        Task pendingDispose;
        lock (_providerGate)
        {
            session = _session;
            _session = null;
            _sessionId = 0;
            _startReported = false;
            startCts = _startCts;
            _startCts = null;
            configuration = _configuration;
            _configuration = null;
            pendingDispose = _pendingDispose;
            if (session is not null)
            {
                _status = new IosTunnelStatus(IosTunnelPhase.Stopping, "Provider stopped: " + reason);
            }
        }
        // Cancel synchronously before queueing cleanup: a StartTunnel task that was adopted but has
        // not yet entered IosTunnelSession.StartAsync must observe cancellation and never start a new
        // tunnel after StopTunnel has taken the active session away.
        if (startCts is not null)
        {
            try { startCts.Cancel(); } catch (ObjectDisposedException) { }
        }
        _ = Task.Run(async () =>
        {
            try
            {
                if (session is not null)
                {
                    await session.StopAsync("Provider stopped: " + reason, CancellationToken.None).ConfigureAwait(false);
                    await session.DisposeAsync().ConfigureAwait(false);
                }
                configuration?.Dispose();
                try { await pendingDispose.ConfigureAwait(false); } catch (Exception) { }
                lock (_providerGate)
                {
                    if (_session is null)
                    {
                        _status = new IosTunnelStatus(IosTunnelPhase.Stopped, IosTunnelSession.StoppedMessage);
                    }
                }
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                lock (_providerGate)
                {
                    if (_session is null)
                    {
                        _status = new IosTunnelStatus(IosTunnelPhase.Faulted, "Tunnel stop failed: " + exception.Message);
                    }
                }
            }
            finally
            {
                complete();
            }
        });
    }

    /// <summary>
    /// Re-applies the active lease's network settings and toggles NETunnelProvider.Reasserting.
    /// Exposed to the containing app through the "reassert" provider message; the OS path-change
    /// integration is intentionally not assumed here because this provider does not monitor paths.
    /// </summary>
    public async ValueTask ReassertAsync(CancellationToken cancellationToken = default)
    {
        IosTunnelSession? session;
        lock (_providerGate) session = _session;
        if (session is null) throw new InvalidOperationException("No active iOS tunnel session.");
        await session.ReassertAsync("Reassert requested by the containing app.", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Small UTF-8 control channel used by the containing app (status, reassert).</summary>
    public override void HandleAppMessage(NSData message, Action<NSData>? completionHandler)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(completionHandler);
        Action<NSData> reply = completionHandler!;
        string command = Encoding.UTF8.GetString(message.ToArray()).Trim();
        if (command == "status")
        {
            Reply(reply, FormatStatus(Status));
            return;
        }
        if (command == "reassert")
        {
            IosTunnelSession? session;
            lock (_providerGate) session = _session;
            _ = Task.Run(async () =>
            {
                string replyText;
                try
                {
                    if (session is null)
                    {
                        replyText = "error:not-running";
                    }
                    else
                    {
                        await session.ReassertAsync("Reassert requested by the containing app.").ConfigureAwait(false);
                        replyText = "ok";
                    }
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    replyText = "error:" + exception.Message;
                }
                Reply(reply, replyText);
            });
            return;
        }
        Reply(reply, "error:unsupported-command");
    }

    private static Func<IL3TunClient?> CreateProductionClientFactory(IosL3Configuration configuration, out string? dataPlaneNotice)
    {
        dataPlaneNotice = null;
        if (configuration.DataPlane.Kind != MobileDataPlaneKind.ClientHostTun)
            return configuration.CreateClient;

        MobileGlobalTunPlan plan = configuration.CreateGlobalTunPlan();
        MobileDataPlaneResolution resolution = MobileDataPlaneResolver.Resolve(
            configuration.DataPlane, plan, Volatile.Read(ref _clientHostDispatcherFactory));
        if (resolution.Effective == MobileDataPlaneKind.ClientHostTun && resolution.Dispatcher is not null)
        {
            IClientHostTunDispatcher selected = resolution.Dispatcher;
            return () => configuration.CreateClientHostTunClient(selected);
        }
        dataPlaneNotice = resolution.FallbackNotice ?? ClientHostFallbackNotice;
        return configuration.CreateClient;
    }

    private static async Task<IosL3Configuration> LoadConfigurationAsync()
    {
        NSUrl? container = NSFileManager.DefaultManager.GetContainerUrl(IosL3AppGroup.Identifier);
        string? root = container?.Path;
        if (string.IsNullOrWhiteSpace(root))
            throw new IosL3ConfigurationException(["App Group container " + IosL3AppGroup.Identifier + " is unavailable; the extension must be signed with the application-groups entitlement and provisioning profile."]);
        return await IosL3ConfigStore.LoadAsync(IosL3AppGroup.CreatePaths(root)).ConfigureAwait(false);
    }

    private void OnSessionStatus(long id, IosTunnelSession session, IosTunnelStatus status)
    {
        bool cancel = false;
        string message = string.Empty;
        lock (_providerGate)
        {
            if (_sessionId != id || !ReferenceEquals(_session, session)) return;
            _status = status;
            if (status.Phase == IosTunnelPhase.Faulted && _startReported)
            {
                // Runtime fault after a successful start: release the active reference and tell
                // NetworkExtension to stop the tunnel. DisposeAsync is a no-op for a terminal
                // Faulted session, so the retired disposal cannot clear settings of a newer start.
                _session = null;
                _sessionId = 0;
                _startReported = false;
                IosL3Configuration? retiredConfiguration = _configuration;
                _configuration = null;
                _ = RegisterRetiredDisposeLocked(session, retiredConfiguration);
                cancel = true;
                message = status.Message;
            }
        }
        if (cancel)
        {
            // Apple API: stop the network tunnel from the Packet Tunnel Provider with a diagnostic error.
            // The retired session is already registered for StopTunnel to await under the same lock.
            CancelTunnel(CreateError(message));
        }
    }

    // Caller must hold _providerGate so a concurrent StopTunnel cannot miss the retired disposal.
    private Task RegisterRetiredDisposeLocked(IosTunnelSession session, IosL3Configuration? configuration = null)
    {
        Task dispose = Task.Run(async () =>
        {
            try { await session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            finally { configuration?.Dispose(); }
        });
        _pendingDispose = Task.WhenAll(_pendingDispose, dispose);
        return dispose;
    }

    private static string FormatStatus(IosTunnelStatus status) =>
        status.Phase.ToString().ToLowerInvariant() + "|" + status.Message;

    private static void Reply(Action<NSData> completionHandler, string text) =>
        completionHandler(NSData.FromArray(Encoding.UTF8.GetBytes(text)));

    private static NSError CreateError(string message)
    {
        NSDictionary userInfo = NSDictionary.FromObjectsAndKeys(
            [new NSString(message)],
            [NSError.LocalizedDescriptionKey]);
        return NSError.FromDomain(new NSString(ErrorDomain), 1, userInfo);
    }
}
