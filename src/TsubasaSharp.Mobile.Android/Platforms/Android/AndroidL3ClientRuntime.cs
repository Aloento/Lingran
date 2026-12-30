using TsubasaSharp.Mobile.Core.L3;
using TsubasaSharp.Mobile.Core.Tun;
using TsubasaSharp.MsQuic.Hosting;

namespace TsubasaSharp.Mobile.Android.Platforms.Android;

/// <summary>
/// Loads the Android L3 client configuration from the app-private files directory
/// (<c>files/l3/client.json</c>, <c>trust-roots.pem</c>, optional <c>secrets/&lt;name&gt;</c>),
/// verifies the pinned native MsQuic runtime before installing anything, and publishes a real
/// <see cref="L3QuicTunClient"/> (shared L3QuicClientSession, ALPN ts1-quic-l3/1, strict TLS)
/// through <see cref="TsubasaVpnHost"/>. Every failure keeps the host fail-closed with a safe
/// non-secret diagnostic; nothing is ever logged with the token or trust material.
/// </summary>
public static class AndroidL3ClientRuntime
{
    public const string ConfigurationDirectoryName = "l3";
    public const string ConfiguredMessage = "L3 client is configured (ts1-quic-l3/1); VPN is not running.";
    private static readonly SemaphoreSlim Gate = new(1, 1);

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
    /// Loads and installs the L3 client once. Idempotent while a client is installed: a configured
    /// client is never replaced under a running service. Returns after status/installation settled.
    /// </summary>
    public static async Task ReloadAsync(CancellationToken cancellationToken = default)
    {
        await Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (TsubasaVpnHost.Client is not null) return;
            string directory;
            try { directory = ConfigurationDirectory; }
            catch (Exception exception) when (exception is InvalidOperationException or ArgumentException or NotSupportedException)
            {
                Fail("mobile.l3.config_unreadable", "The Android L3 configuration directory is unavailable.");
                return;
            }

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
            try
            {
                MsQuicHostRuntime.EnsureSupported();
            }
            catch (MsQuicHostRuntimeException exception)
            {
                configuration.Dispose();
                Fail(exception.Code, "Native MsQuic runtime is unavailable: " + exception.Message);
                return;
            }
            catch (Exception exception) when (exception is DllNotFoundException or BadImageFormatException or FileLoadException
                or EntryPointNotFoundException or TypeInitializationException or NotSupportedException)
            {
                configuration.Dispose();
                Fail("msquic_host.runtime_unavailable", "Native MsQuic runtime is unavailable: " + exception.Message);
                return;
            }

            try
            {
                var client = new L3QuicTunClient(() => configuration.ClientOptions);
                TsubasaVpnHost.Install(client, configuration.CapturePlan, configuration);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                configuration.Dispose();
                Fail("mobile.l3.options_invalid", "The Android L3 client could not be initialized (" + exception.GetType().Name + ").");
                return;
            }
            TsubasaVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Stopped, ConfiguredMessage));
        }
        finally
        {
            Gate.Release();
        }
    }

    private static void Fail(string code, string message)
    {
        TsubasaVpnHost.Install(client: null, VpnCapturePlan.Full, ownedConfiguration: null);
        string status = code == "mobile.l3.config_missing"
            ? TsubasaVpnHost.NotConfiguredMessage
            : "L3 configuration error (" + code + "): " + message;
        TsubasaVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Error, status));
    }
}
