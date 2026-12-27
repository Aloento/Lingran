using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Carrier;
using TsubasaSharp.Transport;
using TsubasaSharp.TunnelHost;

namespace TsubasaSharp.Cli;

/// <summary>
/// Active raw-IP session over an ordered endpoint list. Only one latest transport session is active.
/// Initial connection tries endpoints in order. With host-managed reconnect enabled, the tunnel host
/// drives session recovery through this provider: it re-resolves the configured endpoint names, tries
/// later endpoints first and wraps through earlier endpoints before retrying the failed one, swaps
/// the session atomically and reports every relay address so the host can re-pin bypass routes.
/// With reconnect disabled this provider makes no further attempts, so transport failure stops the
/// tunnel as documented for <c>--reconnect off</c>.
/// </summary>
internal sealed class TunCarrierFailover : IRawIpTransport, IRawIpTransportRecovery, IRawIpTransportRelayMonitor, IAsyncDisposable
{
    private readonly TunPreparedOptions _prepared;
    private readonly Action<string> _log;
    private readonly Func<EndpointSpec, CancellationToken, Task<IPEndPoint>>? _resolve;
    private readonly EndpointSpec[] _specs;
    private readonly SemaphoreSlim _recoveryGate = new(1, 1);
    private readonly object _gate = new();
    private TunCarrierSession? _active;
    private IPEndPoint[] _endpoints;
    private Action<RawIpDatagram>? _handlers;
    private int _activeIndex;
    private int _disposed;

    private TunCarrierFailover(TunPreparedOptions prepared, TunCarrierSession first, IPEndPoint[] endpoints,
        EndpointSpec[] specs, int index, Action<string> log, Func<EndpointSpec, CancellationToken, Task<IPEndPoint>>? resolve)
    {
        _prepared = prepared;
        _active = first;
        _endpoints = endpoints;
        _specs = specs;
        _activeIndex = index;
        _log = log;
        _resolve = resolve;
        first.Client.DatagramReceived += ForwardDatagram;
    }

    public static async Task<TunCarrierFailover> ConnectAsync(TunPreparedOptions prepared, CancellationToken cancellationToken,
        Action<string>? log = null, Func<EndpointSpec, CancellationToken, Task<IPEndPoint>>? resolve = null)
    {
        ArgumentNullException.ThrowIfNull(prepared);
        if (prepared.ServerEndPoints.Count is < 1 or > EndpointSpecs.MaxClientEndpoints)
            throw new ArgumentException($"expected 1..{EndpointSpecs.MaxClientEndpoints} server endpoints", nameof(prepared));
        log ??= _ => { };
        IPEndPoint[] endpoints = prepared.ServerEndPoints.ToArray();
        EndpointSpec[] specs = prepared.ServerSpecs.Count == endpoints.Length
            ? prepared.ServerSpecs.ToArray()
            : endpoints.Select(static endpoint => new EndpointSpec(endpoint.Address.ToString(), endpoint.Port)).ToArray();
        bool reconnect = prepared.HostOptions.Reconnect.Enabled;
        int candidates = reconnect ? endpoints.Length : 1;
        Exception? last = null;
        for (int index = 0; index < candidates; index++)
        {
            try
            {
                TunCarrierSession first = await TunCarrierSession.ConnectAsync(At(prepared, endpoints[index]), cancellationToken).ConfigureAwait(false);
                return new TunCarrierFailover(prepared, first, endpoints, specs, index, log, resolve);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                last = ex;
                log($"tun failover: endpoint {endpoints[index]} failed ({ex.GetType().Name}: {ex.Message})");
            }
        }
        throw new AggregateException("all configured TUN endpoints failed", last!);
    }

    private static TunPreparedOptions At(TunPreparedOptions prepared, IPEndPoint endpoint) =>
        prepared with { ServerEndPoint = endpoint };

    private TunCarrierSession Active() => Volatile.Read(ref _active) ?? throw new ObjectDisposedException(nameof(TunCarrierFailover));
    public UdpTransportClient Client => Active().Client;
    public string Transport => Active().Transport;
    public string Front => Active().Front;
    public string Backend => Active().Backend;
    public int ActiveServerIndex => Volatile.Read(ref _activeIndex);

    /// <summary>
    /// Host-facing liveness. A resting latest session retains its keys and is not a failure: only a
    /// completed session is dead. This lets the host health monitor use reconnect semantics without
    /// confusing the tuning layer's retained rest with transport loss.
    /// </summary>
    public bool IsEstablished
    {
        get
        {
            TunCarrierSession? session = Volatile.Read(ref _active);
            if (session is null) return false;
            UdpTransportClient client = session.Client;
            return !client.Completion.IsCompleted && (client.IsEstablished || client.IsResting);
        }
    }

    public TunCarrierMetrics GetMetrics() => Active().GetMetrics();
    public Task AddAdditionalUdpPathsAsync(int totalPaths, CancellationToken cancellationToken) => Active().AddAdditionalUdpPathsAsync(totalPaths, cancellationToken);

    public event Action<RawIpDatagram>? DatagramReceived
    {
        add { lock (_gate) _handlers += value; }
        remove { lock (_gate) _handlers -= value; }
    }

    private void ForwardDatagram(RawIpDatagram datagram)
    {
        Action<RawIpDatagram>? handlers;
        lock (_gate) handlers = _handlers;
        handlers?.Invoke(datagram);
    }

    public Task SendAsync(ReadOnlyMemory<byte> rawIp, CancellationToken cancellationToken = default)
    {
        return Active().Client.SendAsync(rawIp, cancellationToken);
    }

    /// <summary>
    /// Reports a DNS answer that moved the active relay to another address. The host then performs
    /// one serialized recovery, re-pins all endpoint bypasses and reapplies routes while keeping TUN.
    /// A transient resolution failure is ignored and retried on the next health poll.
    /// </summary>
    public async Task<IReadOnlyList<IPAddress>?> GetChangedRelayAddressesAsync(CancellationToken cancellationToken)
    {
        if (_resolve is null || !_prepared.HostOptions.Reconnect.Enabled || Volatile.Read(ref _disposed) != 0) return null;
        IPEndPoint[] endpoints;
        int index;
        lock (_gate)
        {
            if (_disposed != 0) return null;
            endpoints = _endpoints;
            index = _activeIndex;
        }
        IPEndPoint current = endpoints[index];
        IPEndPoint resolved;
        try
        {
            resolved = await _resolve(_specs[index], cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) { return null; }
        catch (Exception ex) when (ex is SocketException or IOException or CliOperationException or ArgumentException)
        {
            _log($"tun failover: relay DNS refresh failed ({ex.GetType().Name}: {ex.Message})");
            return null;
        }
        if (resolved.Address.Equals(current.Address) && resolved.Port == current.Port) return null;
        if (resolved.AddressFamily == AddressFamily.InterNetworkV6 && _prepared.Ipv6Policy == TunnelIpv6Policy.Off)
        {
            _log($"tun failover: endpoint {resolved} is IPv6 while IPv6 is disabled; keeping {current}");
            return null;
        }
        return new[] { resolved.Address };
    }

    /// <summary>Refresh every configured endpoint name; keep the previous IP for a transient resolver failure.</summary>
    private async Task<IPEndPoint[]> ResolveEndpointsAsync(IPEndPoint[] current, CancellationToken cancellationToken)
    {
        if (_resolve is null) return current;
        var refreshed = new IPEndPoint[current.Length];
        for (int i = 0; i < current.Length; i++)
        {
            try
            {
                IPEndPoint resolved = await _resolve(_specs[i], cancellationToken).ConfigureAwait(false);
                if (resolved.AddressFamily == AddressFamily.InterNetworkV6 && _prepared.Ipv6Policy == TunnelIpv6Policy.Off)
                {
                    _log($"tun failover: endpoint {resolved} is IPv6 while IPv6 is disabled; keeping {current[i]}");
                    refreshed[i] = current[i];
                }
                else
                {
                    refreshed[i] = resolved;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is SocketException or IOException or CliOperationException or ArgumentException)
            {
                _log($"tun failover: endpoint {_specs[i]} DNS refresh failed ({ex.GetType().Name}: {ex.Message}); keeping {current[i]}");
                refreshed[i] = current[i];
            }
        }
        return refreshed;
    }

    /// <summary>
    /// Rebuilds the single active session after the host's health monitor, data-plane failure or relay
    /// DNS change. Later endpoints are tried first, then earlier endpoints, then the failed endpoint
    /// with refreshed addresses. Old and new sessions never overlap their datagram subscriptions:
    /// the facade's handlers stay attached to the facade and the forwarding event moves under _gate.
    /// </summary>
    public async Task<RawIpTransportReconnectResult> ReconnectAsync(CancellationToken cancellationToken)
    {
        await _recoveryGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(nameof(TunCarrierFailover));
            IPEndPoint[] current;
            int failed;
            lock (_gate)
            {
                current = _endpoints;
                failed = _activeIndex;
            }
            IPEndPoint[] refreshed = await ResolveEndpointsAsync(current, cancellationToken).ConfigureAwait(false);
            var order = new List<int>(refreshed.Length);
            order.AddRange(OrderedEndpointFailover.FailoverOrder(refreshed.Length, failed));
            order.Add(failed);
            Exception? last = null;
            foreach (int index in order)
            {
                cancellationToken.ThrowIfCancellationRequested();
                TunCarrierSession? replacement = null;
                try
                {
                    TunPreparedOptions target = At(_prepared, refreshed[index]);
                    replacement = await TunCarrierSession.ConnectAsync(target, cancellationToken).ConfigureAwait(false);
                    if (_prepared.Paths > 1)
                        await replacement.AddAdditionalUdpPathsAsync(_prepared.Paths, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    if (replacement is not null)
                    {
                        try { await replacement.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    }
                    throw;
                }
                catch (Exception ex)
                {
                    last = ex;
                    _log($"tun failover: endpoint {refreshed[index]} failed ({ex.GetType().Name}: {ex.Message})");
                    if (replacement is not null)
                    {
                        try { await replacement.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    }
                    continue;
                }
                TunCarrierSession? next = replacement;
                if (next is null) throw new InvalidOperationException("TUN reconnect produced no transport session.");
                TunCarrierSession? previous;
                lock (_gate)
                {
                    previous = _active;
                    if (previous is not null) previous.Client.DatagramReceived -= ForwardDatagram;
                    next.Client.DatagramReceived += ForwardDatagram;
                    _active = next;
                    _endpoints = refreshed;
                    Volatile.Write(ref _activeIndex, index);
                }
                if (previous is not null)
                {
                    try { await previous.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                }
                _log($"tun failover: active endpoint is now {refreshed[index]}");
                return new RawIpTransportReconnectResult
                {
                    RelayAddresses = refreshed.Select(static endpoint => endpoint.Address).Distinct().ToArray(),
                };
            }
            throw new AggregateException("all configured TUN endpoints failed", last!);
        }
        finally
        {
            _recoveryGate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _recoveryGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            TunCarrierSession? active;
            lock (_gate)
            {
                active = _active;
                _active = null;
                _handlers = null;
            }
            if (active is not null)
            {
                active.Client.DatagramReceived -= ForwardDatagram;
                try { await active.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
        }
        finally
        {
            _recoveryGate.Release();
        }
    }
}
