using System.Net;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.Dns.Host;

/// <summary>
/// Loopback-first DNS composition of the V1 router, isolated pools, listeners, and optional session-bound
/// Fake-IP resolver. It never changes the operating-system resolver, routes, or TUN interfaces and never
/// invokes an implicit operating-system DNS lookup for upstream bootstrap.
/// </summary>
public sealed partial class DnsHost : IAsyncDisposable
{
    private sealed record PoolStatusSource(
        string Id,
        IReadOnlyList<DnsUpstreamKind> Kinds,
        bool IsLocal,
        int ActiveUpstreamCount,
        DnsBootstrapResolver Bootstrap);

    private readonly DnsServer _server;
    private readonly DnsRouter _router;
    private readonly DnsHostResolverGate _gate;
    private readonly FakeIpManager? _fakeIpManager;
    private readonly int _fakeIpRuleCount;
    private readonly DnsHostOptions _options;
    private readonly PoolStatusSource[] _poolSources;
    private readonly X509Certificate2[] _trustRoots;
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private int _state = (int)DnsHostState.Created;
    private int _disposed;
    private DnsHostError? _lastError;

    private DnsHost(
        DnsServer server,
        DnsRouter router,
        DnsHostResolverGate gate,
        FakeIpManager? fakeIpManager,
        int fakeIpRuleCount,
        DnsHostOptions options,
        PoolStatusSource[] poolSources,
        X509Certificate2[] trustRoots)
    {
        _server = server;
        _router = router;
        _gate = gate;
        _fakeIpManager = fakeIpManager;
        _fakeIpRuleCount = fakeIpRuleCount;
        _options = options;
        _poolSources = poolSources;
        _trustRoots = trustRoots;
    }

    /// <summary>
    /// Gets the session-bound Fake-IP manager with lease administration methods, or null when Fake-IP is
    /// disabled. The host clears every lease when it is disposed.
    /// </summary>
    public FakeIpManager? FakeIpManager => _fakeIpManager;

    /// <summary>Gets the actual bound UDP endpoint while the host is running; otherwise null.</summary>
    public IPEndPoint? UdpEndPoint =>
        (DnsHostState)Volatile.Read(ref _state) == DnsHostState.Running ? _server.UdpEndPoint : null;

    /// <summary>Gets the actual bound TCP endpoint while the host is running; otherwise null.</summary>
    public IPEndPoint? TcpEndPoint =>
        (DnsHostState)Volatile.Read(ref _state) == DnsHostState.Running ? _server.TcpEndPoint : null;

    /// <summary>
    /// Resolves one query in-process through the same router, isolated pools, cache and upstream safety
    /// checks as listener traffic. No local listener is contacted or required, so this method is available
    /// in the Created state as well as while Running. Only valid incremental queries are accepted.
    /// </summary>
    /// <remarks>
    /// Fake-IP hosts reject this entry point: a synthetic lease must never be handed to a consumer as a real
    /// destination address. A host in Stopping, Stopped or Faulted state rejects the call; a shutdown racing
    /// with a resolution cancels it. The method follows the router's single-pool rule and never retries a
    /// different pool, transport or resolver.
    /// </remarks>
    public ValueTask<DnsMessage?> ResolveInProcessAsync(DnsMessage query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_fakeIpManager is not null)
        {
            throw new InvalidOperationException(
                "In-process resolution is not available when Fake-IP is enabled; a Fake-IP lease is not a real destination address.");
        }

        DnsHostState state = (DnsHostState)Volatile.Read(ref _state);
        if (state is not (DnsHostState.Created or DnsHostState.Running))
        {
            throw new InvalidOperationException("The DNS host is not available for in-process resolution.");
        }

        return _gate.ResolveAsync(query, cancellationToken);
    }

    /// <summary>Binds the configured listener(s) and starts serving. A host can be started only once.</summary>
    /// <returns>Success with the actual bound endpoints, or a stable error code. Startup failure leaves the host faulted.</returns>
    /// <exception cref="ObjectDisposedException">The host has been disposed.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was requested before startup completed.</exception>
    public async Task<DnsHostStartResult> StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            DnsHostState current = (DnsHostState)Volatile.Read(ref _state);
            if (current != DnsHostState.Created)
            {
                return current == DnsHostState.Running
                    ? new DnsHostStartResult(
                        _server.UdpEndPoint,
                        _server.TcpEndPoint,
                        new DnsHostError(DnsHostErrorCodes.AlreadyStarted, "The DNS host is already running."))
                    : new DnsHostStartResult(
                        null,
                        null,
                        new DnsHostError(
                            DnsHostErrorCodes.NotStartable,
                            "The DNS host is not in a startable state. A host can be started only once and cannot be restarted after a previous attempt, failure, cancellation, or disposal."));
            }

            Volatile.Write(ref _state, (int)DnsHostState.Starting);
            try
            {
                await _server.StartAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                _lastError = new DnsHostError(
                    DnsHostErrorCodes.StartCancelled,
                    "Startup was cancelled before the DNS host became ready. Dispose the host before trying again.");
                Volatile.Write(ref _state, (int)DnsHostState.Faulted);
                throw;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _lastError = new DnsHostError(
                    DnsHostErrorCodes.BindFailed,
                    "The DNS host could not bind its configured listener; no listener is active.");
                Volatile.Write(ref _state, (int)DnsHostState.Faulted);
                return new DnsHostStartResult(null, null, _lastError);
            }

            Volatile.Write(ref _state, (int)DnsHostState.Running);
            return new DnsHostStartResult(_server.UdpEndPoint, _server.TcpEndPoint, null);
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    /// <summary>Returns a fresh, safe status snapshot. It never includes upstream failure text or the session id.</summary>
    public DnsHostStatus GetStatus()
    {
        DnsHostState state = (DnsHostState)Volatile.Read(ref _state);
        DnsHostError? error = _lastError;
        if (state == DnsHostState.Running && _server.BackgroundError is not null)
        {
            state = DnsHostState.Faulted;
            error = new DnsHostError(
                DnsHostErrorCodes.ListenerFaulted,
                "A DNS listener stopped because of an unexpected socket error.");
        }

        var pools = new DnsHostPoolStatus[_poolSources.Length];
        for (int index = 0; index < _poolSources.Length; index++)
        {
            PoolStatusSource source = _poolSources[index];
            DnsPool pool = _router.GetPool(source.Id);
            DnsPoolHealthSnapshot health = pool.GetHealth();
            pools[index] = new DnsHostPoolStatus(
                source.Id,
                source.Kinds.Count,
                source.ActiveUpstreamCount,
                source.Kinds,
                source.IsLocal,
                health.State,
                health.TotalRequests,
                health.UpstreamQueries,
                health.Succeeded,
                health.Failed,
                health.Timeouts,
                health.CacheHits,
                health.CacheMisses,
                health.RejectedOverloaded,
                health.RejectedCircuitOpen,
                health.ActiveQueries,
                health.ConsecutiveFailures,
                health.LastFailureKind,
                health.LastFailureAt,
                health.CircuitOpenUntil,
                pool.Cache.Count,
                pool.Cache.ApproximateBytes,
                source.Bootstrap.EncryptedCacheCount);
        }

        DnsHostFakeIpStatus? fakeIp = null;
        if (_fakeIpManager is not null)
        {
            FakeIpOptions fakeOptions = _fakeIpManager.Options;
            fakeIp = new DnsHostFakeIpStatus(
                fakeOptions.IPv4Prefix.ToString(),
                fakeOptions.IPv6Prefix?.ToString(),
                _fakeIpRuleCount,
                _fakeIpManager.Count,
                fakeOptions.LeaseTtl,
                fakeOptions.MaxLeases,
                fakeOptions.MaxLeasesPerSession);
        }

        bool active = state == DnsHostState.Running;
        return new DnsHostStatus(
            state,
            active ? _server.UdpEndPoint : null,
            active ? _server.TcpEndPoint : null,
            _router.Options.DefaultPoolId,
            _options.UpstreamStrategy,
            _router.Options.Ipv6Enabled,
            _router.Configuration.Routes.Count,
            _router.Configuration.Blocks.Count,
            pools,
            fakeIp,
            error);
    }

    /// <summary>
    /// Stops accepting queries, closes listeners, cancels in-flight resolution, waits for tracked resolvers to
    /// drain, clears every pool cache and Fake-IP lease, and disposes the host's trust-anchor snapshots.
    /// Safe to call more than once and on a host that was never started.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _disposed, 1);
        await _lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            if ((DnsHostState)Volatile.Read(ref _state) == DnsHostState.Stopped)
            {
                return;
            }

            Volatile.Write(ref _state, (int)DnsHostState.Stopping);
            _gate.BeginShutdown();
            try
            {
                await _server.DisposeAsync().ConfigureAwait(false);
                await _gate.WaitForDrainAsync().ConfigureAwait(false);
                foreach (PoolStatusSource source in _poolSources)
                {
                    _router.GetPool(source.Id).Cache.Clear();
                }

                _fakeIpManager?.Clear();
            }
            finally
            {
                foreach (X509Certificate2 certificate in _trustRoots)
                {
                    certificate.Dispose();
                }

                Volatile.Write(ref _state, (int)DnsHostState.Stopped);
            }
        }
        finally
        {
            _lifecycle.Release();
        }
    }
}
