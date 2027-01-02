using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Tun;
using Lingran.MsQuic.Hosting;

namespace Lingran.Mobile.Android.Platforms.Android;

/// <summary>
/// Loads the Android client configuration from the app-private files directory
/// (<c>files/l3/client.json</c>, <c>trust-roots.pem</c>, optional <c>secrets/&lt;name&gt;</c>) and
/// the mobile-private <c>files/l3/data-plane.json</c> switch. The default switch (or absent file)
/// keeps the existing <see cref="L3QuicTunClient"/> path. Explicit <c>clienthost-tun</c> selects
/// <see cref="ClientHostTunClient"/> only when a shared <see cref="IClientHostTunDispatcher"/>
/// factory has been registered and returns a dispatcher; otherwise it falls back to the already
/// validated existing L3 path and publishes a non-secret notice. There is no DIRECT/slow fallback,
/// and shared unsupported protocols remain fail-closed in the engine. Every failure keeps the host
/// fail-closed with a safe non-secret diagnostic; nothing is ever logged with token or trust material.
/// </summary>
public static class AndroidL3ClientRuntime
{
    public const string ConfigurationDirectoryName = "l3";
    public const string ConfiguredMessage = "L3 client is configured (ALPN h3); VPN is not running.";
    public const string ClientHostConfiguredMessage = "ClientHost TUN data plane is configured (global IPv4/IPv6); VPN is not running.";
    public const string ClientHostFallbackNotice = MobileDataPlaneResolver.ClientHostFallbackNotice;
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static Func<MobileGlobalTunPlan, IClientHostTunDispatcher?>? _clientHostDispatcherFactory;

    /// <summary>
    /// Registers the process-local factory that supplies the shared ClientHost TUN dispatcher for
    /// the explicit clienthost-tun data plane. Null (the default on this build) means the new data
    /// plane is unavailable and explicit selection falls back to the configured L3 path. This is a
    /// composition seam for the future shared three-carrier mobile host, not a fake success path.
    /// </summary>
    public static void ConfigureClientHostTunDispatcherFactory(Func<MobileGlobalTunPlan, IClientHostTunDispatcher?>? factory) =>
        Volatile.Write(ref _clientHostDispatcherFactory, factory);

    /// <summary>App-private directory provisioned with the shared client document and PEM anchors.</summary>
    public static string ConfigurationDirectory
    {
        get
        {
            string? files = global::Android.App.Application.Context?.FilesDir?.AbsolutePath;
            if (string.IsNullOrWhiteSpace(files))
                throw new InvalidOperationException("The Android application files directory is unavailable.");
            return Path.Combine(files, ConfigurationDirectoryName);
        }
    }

    /// <summary>Starts a background reload; failures are reported through the host status only.</summary>
    public static void BeginReload() => _ = ReloadSafelyAsync();

    private static async Task ReloadSafelyAsync()
    {
        try { await ReloadAsync().ConfigureAwait(false); }
        catch (Exception) { /* ReloadAsync already publishes safe diagnostics; never crash the app on config I/O. */ }
    }

    /// <summary>
    /// Loads and installs the selected client once. Idempotent while a client is installed: a configured
    /// client is never replaced under a running service. Returns after status/installation settled.
    /// </summary>
    public static async Task ReloadAsync(CancellationToken cancellationToken = default)
    {
        await Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (LingranVpnHost.Client is not null) return;
            string directory;
            try { directory = ConfigurationDirectory; }
            catch (Exception exception) when (exception is InvalidOperationException or ArgumentException or NotSupportedException)
            {
                Fail("mobile.l3.config_unreadable", "The Android L3 configuration directory is unavailable.");
                return;
            }

            MobileDataPlaneLoadResult switchResult;
            try
            {
                switchResult = await MobileDataPlaneConfigLoader.LoadAsync(
                    Path.Combine(directory, MobileDataPlaneConfigLoader.FileName), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                Fail("mobile.data_plane.config_unreadable", "The Android data-plane switch could not be read (" + exception.GetType().Name + ").");
                return;
            }
            if (!switchResult.IsValid || switchResult.Settings is null)
            {
                Fail(switchResult.Code ?? "mobile.data_plane.config_invalid", switchResult.Message ?? "The Android data-plane switch is invalid.");
                return;
            }
            MobileDataPlaneKind requestedDataPlane = switchResult.Settings.Kind;

            MobileL3LoadResult result;
            try
            {
                result = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(directory, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                Fail("mobile.l3.config_unreadable", "The L3 client configuration could not be loaded (" + exception.GetType().Name + ").");
                return;
            }

            if (!result.IsValid || result.Configuration is null)
            {
                MobileL3Diagnostic diagnostic = result.Diagnostics.Count != 0
                    ? result.Diagnostics[0]
                    : new MobileL3Diagnostic("mobile.l3.config_invalid", "$", "The L3 client configuration is invalid.");
                Fail(diagnostic.Code, diagnostic.Message);
                return;
            }

            MobileL3ClientConfiguration configuration = result.Configuration;
            if (requestedDataPlane == MobileDataPlaneKind.ClientHostTun && configuration.CapturePlan.Mode != VpnCaptureMode.Full)
            {
                configuration.Dispose();
                Fail("mobile.data_plane.capture_invalid", "The clienthost-tun data plane requires full capture; split capture is supported only on the existing L3 path.");
                return;
            }

            if (requestedDataPlane == MobileDataPlaneKind.ClientHostTun)
            {
                MobileGlobalTunPlan plan;
                try { plan = configuration.CreateGlobalTunPlan(); }
                catch (ArgumentException exception)
                {
                    configuration.Dispose();
                    Fail("mobile.data_plane.plan_invalid", "The ClientHost global TUN plan is invalid: " + exception.Message);
                    return;
                }

                MobileDataPlaneResolution resolution = MobileDataPlaneResolver.Resolve(
                    switchResult.Settings, plan, Volatile.Read(ref _clientHostDispatcherFactory));
                if (resolution.Effective == MobileDataPlaneKind.ClientHostTun && resolution.Dispatcher is not null)
                {
                    try
                    {
                        var client = new ClientHostTunClient(resolution.Dispatcher, plan);
                        LingranVpnHost.Install(client, plan.ToCapturePlan(), configuration, MobileDataPlaneKind.ClientHostTun, dataPlaneNotice: null);
                    }
                    catch (Exception exception) when (exception is not OutOfMemoryException)
                    {
                        configuration.Dispose();
                        Fail("mobile.data_plane.client_invalid", "The ClientHost TUN client could not be initialized (" + exception.GetType().Name + ").");
                        return;
                    }
                    LingranVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Stopped, ClientHostConfiguredMessage));
                    return;
                }

                if (!EnsureMsQuicRuntime(configuration)) return;
                try
                {
                    var fallback = new L3QuicTunClient(() => configuration.ClientOptions);
                    LingranVpnHost.Install(fallback, configuration.CapturePlan, configuration, MobileDataPlaneKind.L3Quic, ClientHostFallbackNotice);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    configuration.Dispose();
                    Fail("mobile.l3.options_invalid", "The Android L3 client could not be initialized (" + exception.GetType().Name + ").");
                    return;
                }
                LingranVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Stopped, ClientHostFallbackNotice));
                return;
            }

            if (!EnsureMsQuicRuntime(configuration)) return;
            try
            {
                var client = new L3QuicTunClient(() => configuration.ClientOptions);
                LingranVpnHost.Install(client, configuration.CapturePlan, configuration);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                configuration.Dispose();
                Fail("mobile.l3.options_invalid", "The Android L3 client could not be initialized (" + exception.GetType().Name + ").");
                return;
            }
            LingranVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Stopped, ConfiguredMessage));
        }
        finally
        {
            Gate.Release();
        }
    }

    private static bool EnsureMsQuicRuntime(MobileL3ClientConfiguration configuration)
    {
        try
        {
            MsQuicHostRuntime.EnsureSupported();
            return true;
        }
        catch (MsQuicHostRuntimeException exception)
        {
            configuration.Dispose();
            Fail(exception.Code, "Native MsQuic runtime is unavailable: " + exception.Message);
            return false;
        }
        catch (Exception exception) when (exception is DllNotFoundException or BadImageFormatException or FileLoadException
            or EntryPointNotFoundException or TypeInitializationException or NotSupportedException)
        {
            configuration.Dispose();
            Fail("msquic_host.runtime_unavailable", "Native MsQuic runtime is unavailable: " + exception.Message);
            return false;
        }
    }

    private static void Fail(string code, string message)
    {
        LingranVpnHost.Install(client: null, VpnCapturePlan.Full, ownedConfiguration: null);
        string status = code == "mobile.l3.config_missing"
            ? LingranVpnHost.NotConfiguredMessage
            : "VPN configuration error (" + code + "): " + message;
        LingranVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Error, status));
    }
}
