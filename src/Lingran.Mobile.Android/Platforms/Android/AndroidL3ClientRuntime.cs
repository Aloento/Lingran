using Lingran.Mobile.Core.Configuration;
using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Tun;

namespace Lingran.Mobile.Android.Platforms.Android;

/// <summary>
/// Loads the standard client configuration (<c>client.json</c>, <c>trust-roots.pem</c> and optional
/// credential files under <c>secrets/</c>) from the app-private files directory and installs a
/// mobile full-tunnel client through <see cref="LingranVpnHost"/>. Every failure keeps the host
/// fail-closed with a safe non-secret diagnostic; nothing is ever logged with credential or trust
/// material.
/// </summary>
public static class AndroidL3ClientRuntime
{
    public const string ConfiguredMessage = "VPN is configured and ready to start.";
    private static readonly SemaphoreSlim Gate = new(1, 1);

    /// <summary>App-private directory provisioned with the client document, PEM anchors and optional secret files.</summary>
    public static string ConfigurationDirectory
    {
        get
        {
            string? files = global::Android.App.Application.Context?.FilesDir?.AbsolutePath;
            if (string.IsNullOrWhiteSpace(files))
                throw new InvalidOperationException("The Android application files directory is unavailable.");
            return files;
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
    /// Loads and installs the configured VPN client. A client that is connecting or running is never
    /// replaced under an active service; otherwise the installed client is replaced and disposed.
    /// Returns after status/installation settled.
    /// </summary>
    public static async Task ReloadAsync(CancellationToken cancellationToken = default)
    {
        await Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            IL3TunClient? existing = LingranVpnHost.Client;
            if (existing is not null && existing.Status.State is L3TunClientState.Connecting or L3TunClientState.Running)
                return;

            string directory;
            try { directory = ConfigurationDirectory; }
            catch (Exception exception) when (exception is InvalidOperationException or ArgumentException or NotSupportedException)
            {
                Fail("mobile.config.unreadable", "The Android VPN configuration directory is unavailable.");
                return;
            }

            MobileClientLoadResult result;
            try
            {
                result = await MobileClientConfigurationLoader.LoadFromDirectoryAsync(directory, cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                Fail("mobile.config.unreadable", "The VPN configuration could not be loaded (" + exception.GetType().Name + ").");
                return;
            }

            if (!result.IsValid || result.Configuration is null)
            {
                MobileClientDiagnostic diagnostic = result.Diagnostics.Count != 0
                    ? result.Diagnostics[0]
                    : new MobileClientDiagnostic("mobile.config.invalid", "$", "The VPN configuration is invalid.");
                Fail(diagnostic.Code, diagnostic.Message);
                return;
            }

            MobileClientConfiguration configuration = result.Configuration;
            IL3TunClient client;
            try
            {
                client = configuration.CreateClient();
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                configuration.Dispose();
                Fail("mobile.config.options_invalid", "The VPN client could not be initialized (" + exception.GetType().Name + ").");
                return;
            }

            LingranVpnHost.Install(client, VpnCapturePlan.Full, configuration);
            if (existing is not null)
            {
                try { await existing.DisposeAsync().ConfigureAwait(false); }
                catch (Exception) { }
            }
            string configured = ConfiguredMessage;
            if (result.Warnings.Count > 0) configured += " " + result.Warnings[0].Message;
            LingranVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Stopped, configured));
        }
        finally
        {
            Gate.Release();
        }
    }

    private static void Fail(string code, string message)
    {
        LingranVpnHost.Install(client: null, VpnCapturePlan.Full, ownedConfiguration: null);
        string status = code == "mobile.config.config_missing"
            ? LingranVpnHost.NotConfiguredMessage
            : "VPN configuration error (" + code + "): " + message;
        LingranVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Error, status));
    }
}