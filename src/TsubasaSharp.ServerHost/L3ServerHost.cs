using System.Net;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Config;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.QuicStreams;

namespace TsubasaSharp.ServerHost;

/// <summary>
/// Config-driven QUIC-L3/1 server composition: starts the real cover host, copies its active certificate leaf,
/// starts the selected platform kernel gateway backend (Linux by default, macOS, or the Windows WinDivert/Wintun
/// backend; fail-closed elsewhere) and runs the real QUIC-L3/1 listener on the backend's TUN. Disposal closes the L3 server, rolls back the gateway, releases the
/// cloned certificate, then stops the cover host.
/// </summary>
public sealed class L3ServerHost : IAsyncDisposable
{
    private readonly X509Certificate2 _certificate;
    private readonly IReadOnlyList<X509Certificate2> _chain;
    private int _disposed;

    private L3ServerHost(ServerHost host, L3GatewayHost gateway, IPEndPoint tunnelEndpoint,
        X509Certificate2 certificate, IReadOnlyList<X509Certificate2> chain)
    {
        Host = host;
        Gateway = gateway;
        TunnelEndpoint = tunnelEndpoint;
        _certificate = certificate;
        _chain = chain;
    }

    public ServerHost Host { get; }
    public L3GatewayHost Gateway { get; }
    public IPEndPoint TunnelEndpoint { get; }
    public L3QuicServer Server => Gateway.Server;

    public static async Task<L3ServerHost> StartAsync(
        ServerConfig configuration, ServerHostOptions? hostOptions = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        hostOptions ??= new ServerHostOptions();
        L3ServerConfiguredOptions configured = await L3ServerConfiguration.CreateAsync(configuration, hostOptions, cancellationToken).ConfigureAwait(false);
        if (!configured.Succeeded)
            throw new InvalidOperationException(
                "The L3 ServerHost configuration was rejected: " + string.Join(" | ", configured.Diagnostics.Select(static d => d.Code + ": " + d.Message)));
        return await StartConfiguredAsync(configuration, configured, hostOptions, cancellationToken).ConfigureAwait(false);
    }

    internal static async Task<L3ServerHost> StartConfiguredAsync(
        ServerConfig configuration, L3ServerConfiguredOptions configured, ServerHostOptions hostOptions,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configured);
        if (!configured.Succeeded) throw new ArgumentException("The configured L3 options are invalid.", nameof(configured));
        MsQuicHostRuntime.EnsureSupported();
        ServerHostCreateResult created = await ServerHost.CreateAsync(configuration, hostOptions, cancellationToken).ConfigureAwait(false);
        if (!created.Succeeded)
            throw new InvalidOperationException(
                "The ServerHost configuration was rejected: " + string.Join(" | ", created.Diagnostics.Select(static d => d.Code + ": " + d.Message)));
        ServerHost host = created.Host!;
        X509Certificate2? leaf = null;
        IReadOnlyList<X509Certificate2> chain = [];
        L3GatewayHost? gateway = null;
        try
        {
            await host.StartAsync(cancellationToken).ConfigureAwait(false);
            if (!host.CoverServer.TryCopyCurrentServerCertificate(out leaf, out chain, out _) || leaf is null)
                throw new InvalidOperationException("The cover host has no active server certificate to copy for QUIC-L3/1.");
            var quicOptions = configured.CreateQuicServerOptions(leaf);
            IL3GatewayBackend backend;
            if (configured.MacOsGatewayOptions is not null)
            {
                L3GatewayHost.ValidateMatchingConfiguration(configured.MacOsGatewayOptions, quicOptions);
                if (hostOptions.L3MacOsGatewayBackendFactory is not null)
                {
                    backend = hostOptions.L3MacOsGatewayBackendFactory(configured.MacOsGatewayOptions);
                }
                else
                {
                    if (!OperatingSystem.IsMacOS())
                        throw new PlatformNotSupportedException("The macOS L3 gateway backend requires macOS.");
                    backend = new L3MacOsGatewayBackend(configured.MacOsGatewayOptions);
                }
            }
            else if (configured.WindowsGatewayOptions is not null)
            {
                L3GatewayHost.ValidateMatchingConfiguration(configured.WindowsGatewayOptions, quicOptions);
                if (hostOptions.L3WindowsGatewayBackendFactory is not null)
                {
                    backend = hostOptions.L3WindowsGatewayBackendFactory(configured.WindowsGatewayOptions);
                }
                else
                {
                    if (!OperatingSystem.IsWindows())
                        throw new PlatformNotSupportedException("The Windows L3 gateway backend requires Windows.");
                    backend = new L3WindowsWinDivertGatewayBackend(configured.WindowsGatewayOptions);
                }
            }
            else
            {
                L3GatewayHost.ValidateMatchingConfiguration(configured.GatewayOptions!, quicOptions);
                if (hostOptions.L3GatewayBackendFactory is not null)
                {
                    backend = hostOptions.L3GatewayBackendFactory(configured.GatewayOptions!);
                }
                else
                {
                    if (!OperatingSystem.IsLinux())
                        throw new PlatformNotSupportedException("The Linux L3 gateway backend requires Linux.");
                    backend = new L3LinuxGatewayBackend(configured.GatewayOptions!);
                }
            }
            gateway = await L3GatewayHost.StartAsync(backend, quicOptions, cancellationToken).ConfigureAwait(false);
            var endpoint = configured.ListenEndPoint!;
            if (endpoint.Port == 0)
            {
                IPEndPoint local = gateway.Server.LocalEndPoint;
                endpoint = new IPEndPoint(endpoint.Address, local.Port);
            }
            return new L3ServerHost(host, gateway, endpoint, leaf, chain);
        }
        catch
        {
            if (gateway is not null)
            {
                try { await gateway.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (leaf is not null) leaf.Dispose();
            foreach (X509Certificate2 item in chain) item.Dispose();
            try { await host.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        var failures = new List<Exception>(3);
        try { await Gateway.DisposeAsync().ConfigureAwait(false); } catch (Exception exception) { failures.Add(exception); }
        try { _certificate.Dispose(); } catch (Exception exception) { failures.Add(exception); }
        foreach (X509Certificate2 item in _chain)
        {
            try { item.Dispose(); } catch (Exception exception) { failures.Add(exception); }
        }
        try { await Host.DisposeAsync().ConfigureAwait(false); } catch (Exception exception) { failures.Add(exception); }
        if (failures.Count == 1) ExceptionDispatchInfo.Capture(failures[0]).Throw();
        if (failures.Count > 1) throw new AggregateException("Disposing the QUIC-L3/1 server host failed.", failures);
    }
}
