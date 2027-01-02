using Lingran.L3;
using Lingran.Mobile.Core.Configuration;
using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Proxy;

namespace Lingran.Mobile.iOS.Core;

/// <summary>Explicit file locations for the iOS VPN configuration inside the shared App Group container.</summary>
public sealed record IosL3ConfigPaths(string ConfigPath, string SecretFileRoot, string TrustRootPemPath);

/// <summary>Non-secret validated profile shown in diagnostics and used to build the tunnel plan.</summary>
public sealed record IosL3Profile(
    string NodeId,
    string EndpointHost,
    string ServerName,
    int Port,
    int RequestedMtu,
    IosTunnelCapture Capture,
    int TrustRootCount)
{
    public override string ToString() =>
        $"node={NodeId} server={ServerName} port={Port} capture={Capture.Mode} mtu={RequestedMtu} trustRoots={TrustRootCount}";
}

/// <summary>Thrown when the iOS VPN configuration, trust roots, endpoint or credential cannot be used.</summary>
public sealed class IosL3ConfigurationException : Exception
{
    public IosL3ConfigurationException(IReadOnlyList<string> diagnostics)
        : base("The iOS VPN configuration is invalid: " + string.Join("; ", diagnostics))
    {
        Diagnostics = diagnostics.ToArray();
    }

    public IReadOnlyList<string> Diagnostics { get; }
}

/// <summary>
/// Validated iOS VPN configuration loaded from the standard client document, trust roots and credential
/// references in the App Group container. It owns the loaded configuration and creates the mobile
/// full-tunnel client (<see cref="ProxyTunClient"/>) plus the full-capture tunnel plan factory. Credentials
/// are never included in ToString, diagnostics or exceptions.
/// </summary>
public sealed class IosL3Configuration : IDisposable
{
    private readonly MobileClientConfiguration _configuration;
    private int _disposed;

    internal IosL3Configuration(MobileClientConfiguration configuration, IosL3Profile profile)
    {
        _configuration = configuration;
        Profile = profile;
    }

    /// <summary>Validated non-secret profile.</summary>
    public IosL3Profile Profile { get; }

    /// <summary>The standard transport endpoint configured for the primary node.</summary>
    public Uri Endpoint => _configuration.PrimaryEndpoint;

    /// <summary>Carrier composition in effect after raw FastTCP availability is resolved.</summary>
    public MobileCarrierMode CarrierMode => _configuration.CarrierMode;

    /// <summary>Non-secret loader warnings, such as the raw FastTCP tier being unavailable.</summary>
    public IReadOnlyList<MobileClientDiagnostic> Warnings => _configuration.Warnings;

    /// <summary>Builds the mobile full-tunnel VPN client.</summary>
    public IL3TunClient CreateClient()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _configuration.CreateClient();
    }

    /// <summary>Builds the full-capture tunnel plan from the fixed dual-stack interface description.</summary>
    public IosTunnelPlan CreateTunnelPlan(L3LeaseSnapshot lease) =>
        IosTunnelPlan.Create(lease, IosTunnelCapture.Full, IosTunnelPlan.DefaultSessionName);

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _configuration.Dispose();
    }
}

/// <summary>Strict loader for the standard client document, trust roots and credential references in the App Group container.</summary>
public static class IosL3ConfigStore
{
    public const int MaxTrustRootBytes = MobileClientFiles.MaxTrustRootBytes;
    public const int MaxTrustRoots = MobileClientFiles.MaxTrustRoots;

    public static async Task<IosL3Configuration> LoadAsync(
        IosL3ConfigPaths paths,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(paths);
        if (string.IsNullOrWhiteSpace(paths.ConfigPath) || string.IsNullOrWhiteSpace(paths.SecretFileRoot) || string.IsNullOrWhiteSpace(paths.TrustRootPemPath))
            throw new IosL3ConfigurationException(["configuration, secret root and trust root paths are required."]);
        cancellationToken.ThrowIfCancellationRequested();

        var options = new MobileClientLoadOptions { RequireOwnerOnlySecretFiles = true };
        MobileClientLoadResult result = await MobileClientConfigurationLoader.LoadAsync(
            new MobileClientConfigPaths(paths.ConfigPath, paths.SecretFileRoot, paths.TrustRootPemPath),
            options,
            cancellationToken).ConfigureAwait(false);
        if (!result.IsValid || result.Configuration is null)
            throw new IosL3ConfigurationException(result.Diagnostics.Select(static d => d.Code + " at " + d.Path + ": " + d.Message).ToArray());

        MobileClientConfiguration configuration = result.Configuration;
        try
        {
            Uri endpoint = configuration.PrimaryEndpoint;
            var profile = new IosL3Profile(
                configuration.PrimaryNodeId,
                endpoint.Host,
                configuration.ServerName,
                endpoint.Port,
                new MobileProxyTunClientOptions().Mtu,
                IosTunnelCapture.Full,
                configuration.TrustRoots.Count);
            return new IosL3Configuration(configuration, profile);
        }
        catch
        {
            configuration.Dispose();
            throw;
        }
    }
}