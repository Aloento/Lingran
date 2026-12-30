using TsubasaSharp.L3.Quic;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Owns one platform L3 gateway lifecycle: apply the kernel backend first, then start the QUIC-L3/1 server on the
/// backend's TUN. Shutdown disposes the server (closing sessions and running lease cleanup) before rolling back
/// kernel state. Listener startup failure rolls back the backend; a rollback failure faults closed with the journal
/// retained for recovery on the next start. A post-start backend fault closes the QUIC-L3/1 server/listener.
/// </summary>
public sealed class L3GatewayHost : IAsyncDisposable
{
    private int _disposed;
    private int _faulted;
    private volatile string? _faultReason;
    private readonly L3QuicServer _server;

    private L3GatewayHost(IL3GatewayBackend backend, L3QuicServer server)
    {
        Backend = backend;
        _server = server;
    }

    public IL3GatewayBackend Backend { get; }
    public L3QuicServer Server => _server;
    public bool BackendFaulted => Volatile.Read(ref _faulted) != 0;
    public string? BackendFaultReason => _faultReason;

    public static async Task<L3GatewayHost> StartAsync(L3LinuxGatewayOptions gatewayOptions, L3QuicServerOptions serverOptions, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(gatewayOptions);
        ArgumentNullException.ThrowIfNull(serverOptions);
        ValidateMatchingConfiguration(gatewayOptions, serverOptions);
        return await StartAsync(new L3LinuxGatewayBackend(gatewayOptions), serverOptions, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Starts an already selected platform backend and composes the real QUIC-L3/1 server on it. The host owns the
    /// backend after this call; startup failure rolls the backend back and disposes it.
    /// </summary>
    public static async Task<L3GatewayHost> StartAsync(IL3GatewayBackend backend, L3QuicServerOptions serverOptions, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentNullException.ThrowIfNull(serverOptions);
        try
        {
            // Validate the selected backend itself, not only the options it was expected to be built from: an
            // embedding factory must not be able to compose a kernel allowlist/lease pool different from the server.
            ValidateMatchingConfiguration(backend, serverOptions);
            await backend.StartAsync(cancellationToken).ConfigureAwait(false);
            L3QuicServer? startedServer = null;
            L3GatewayHost? host = null;
            try
            {
                startedServer = await L3QuicServer.StartWithTunAsync(serverOptions, backend.TunDevice, backend.LeaseCleaner, cancellationToken).ConfigureAwait(false);
                host = new L3GatewayHost(backend, startedServer);
                backend.Faulted += host.OnBackendFault;
                if (backend.State == L3GatewayBackendState.Faulted)
                {
                    backend.Faulted -= host.OnBackendFault;
                    await startedServer.DisposeAsync().ConfigureAwait(false);
                    startedServer = null;
                    throw new L3GatewayException("Gateway backend faulted during startup: " + (backend.LastError ?? "unknown fault"));
                }
                return host;
            }
            catch (Exception serverException)
            {
                if (host is not null) backend.Faulted -= host.OnBackendFault;
                if (startedServer is not null)
                {
                    try { await startedServer.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                }
                bool rolledBack = await backend.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                string? rollbackError = backend.LastError;
                await backend.DisposeAsync().ConfigureAwait(false);
                if (!rolledBack)
                {
                    throw new L3GatewayException(
                        "QUIC server startup failed and gateway rollback also failed; journal retained for recovery. Server: "
                        + serverException.Message + " Rollback: " + rollbackError,
                        new AggregateException(serverException, new InvalidOperationException(rollbackError)));
                }
                throw;
            }
        }
        catch
        {
            await backend.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public static void ValidateMatchingConfiguration(L3LinuxGatewayOptions gatewayOptions, L3QuicServerOptions serverOptions)
    {
        gatewayOptions.Validate();
        ValidateMatchingLeaseAndPolicy(gatewayOptions.LeaseOptions, gatewayOptions.Policy, serverOptions);
    }

    public static void ValidateMatchingConfiguration(L3MacOsGatewayOptions gatewayOptions, L3QuicServerOptions serverOptions)
    {
        ArgumentNullException.ThrowIfNull(gatewayOptions);
        gatewayOptions.Validate();
        ValidateMatchingLeaseAndPolicy(gatewayOptions.LeaseOptions, gatewayOptions.Policy, serverOptions);
    }

    public static void ValidateMatchingConfiguration(L3WindowsGatewayOptions gatewayOptions, L3QuicServerOptions serverOptions)
    {
        ArgumentNullException.ThrowIfNull(gatewayOptions);
        gatewayOptions.Validate();
        ValidateMatchingLeaseAndPolicy(gatewayOptions.LeaseOptions, gatewayOptions.Policy, serverOptions);
    }

    /// <summary>Validates a selected backend before it is started or disposed by this host.</summary>
    public static void ValidateMatchingConfiguration(IL3GatewayBackend backend, L3QuicServerOptions serverOptions)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentNullException.ThrowIfNull(backend.LeaseOptions);
        ArgumentNullException.ThrowIfNull(backend.Policy);
        ValidateMatchingLeaseAndPolicy(backend.LeaseOptions, backend.Policy, serverOptions);
    }

    private static void ValidateMatchingLeaseAndPolicy(
        L3LeaseOptions gatewayLease, L3PolicyTable gatewayPolicy, L3QuicServerOptions serverOptions)
    {
        ArgumentNullException.ThrowIfNull(serverOptions);
        ArgumentNullException.ThrowIfNull(serverOptions.LeaseOptions);
        ArgumentNullException.ThrowIfNull(serverOptions.Policy);
        L3LeaseOptions g = gatewayLease;
        L3LeaseOptions s = serverOptions.LeaseOptions;
        if (g.EnabledFamilies != s.EnabledFamilies
            || g.Mtu != s.Mtu
            || g.Ipv4Gateway is null != (s.Ipv4Gateway is null)
            || (g.Ipv4Gateway is not null && !g.Ipv4Gateway.Equals(s.Ipv4Gateway))
            || g.Ipv6Gateway is null != (s.Ipv6Gateway is null)
            || (g.Ipv6Gateway is not null && !g.Ipv6Gateway.Equals(s.Ipv6Gateway))
            || g.Ipv4Pool is null != (s.Ipv4Pool is null)
            || (g.Ipv4Pool is not null && !g.Ipv4Pool.Equals(s.Ipv4Pool))
            || g.Ipv6Pool is null != (s.Ipv6Pool is null)
            || (g.Ipv6Pool is not null && !g.Ipv6Pool.Equals(s.Ipv6Pool)))
            throw new ArgumentException("Gateway lease pool/gateway/MTU/family options must match L3QuicServerOptions.LeaseOptions; one deployment must not route or lease different pools.", nameof(serverOptions));
        if (!ReferenceEquals(gatewayPolicy, serverOptions.Policy))
            throw new ArgumentException("Gateway and QUIC server must share the same L3PolicyTable instance so the kernel allowlist and lease policy cannot drift.", nameof(serverOptions));
    }

    private void OnBackendFault(string reason)
    {
        Volatile.Write(ref _faulted, 1);
        _faultReason = reason;
        L3QuicServer server = _server;
        _ = Task.Run(async () =>
        {
            try { await server.DisposeAsync().ConfigureAwait(false); }
            catch (Exception) { }
        });
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Backend.Faulted -= OnBackendFault;
        Exception? serverError = null;
        try { await Server.DisposeAsync().ConfigureAwait(false); }
        catch (Exception ex) { serverError = ex; }
        bool rolledBack = await Backend.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
        string? rollbackError = Backend.LastError;
        await Backend.DisposeAsync().ConfigureAwait(false);
        if (!rolledBack || serverError is not null)
        {
            throw new L3GatewayException(
                "Gateway shutdown was not clean."
                + (serverError is not null ? " Server: " + serverError.Message : string.Empty)
                + (!rolledBack ? " Rollback failed; journal retained for recovery: " + rollbackError : string.Empty),
                serverError ?? new InvalidOperationException(rollbackError));
        }
    }
}
