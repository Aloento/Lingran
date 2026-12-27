using System.Net;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Carrier;
using TsubasaSharp.Transport;
using TsubasaSharp.TunnelHost;

namespace TsubasaSharp.Cli;

/// <summary>
/// Active raw-IP session over an ordered endpoint list. Only one latest transport session is active;
/// loss of that session opens a fresh session on the next server. Existing OS routes stay installed.
/// </summary>
internal sealed class TunCarrierFailover : IRawIpTransport, IAsyncDisposable
{
    private readonly TunPreparedOptions _prepared;
    private readonly CancellationTokenSource _life;
    private readonly Action<string> _log;
    private readonly object _gate = new();
    private TunCarrierSession? _active;
    private Action<RawIpDatagram>? _handlers;
    private Task? _monitor;
    private int _activeIndex;
    private int _disposed;

    private TunCarrierFailover(TunPreparedOptions prepared, CancellationTokenSource life, TunCarrierSession first, int index, Action<string> log)
    {
        _prepared = prepared;
        _life = life;
        _active = first;
        _activeIndex = index;
        _log = log;
        first.Client.DatagramReceived += ForwardDatagram;
    }

    public static async Task<TunCarrierFailover> ConnectAsync(TunPreparedOptions prepared, CancellationToken cancellationToken, Action<string>? log = null)
    {
        ArgumentNullException.ThrowIfNull(prepared);
        if (prepared.ServerEndPoints.Count is < 1 or > EndpointSpecs.MaxClientEndpoints)
            throw new ArgumentException($"expected 1..{EndpointSpecs.MaxClientEndpoints} server endpoints", nameof(prepared));
        log ??= _ => { };
        var life = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Exception? last = null;
        try
        {
            for (int index = 0; index < prepared.ServerEndPoints.Count; index++)
            {
                try
                {
                    TunCarrierSession first = await TunCarrierSession.ConnectAsync(At(prepared, index), life.Token).ConfigureAwait(false);
                    var facade = new TunCarrierFailover(prepared, life, first, index, log);
                    facade._monitor = Task.Run(facade.MonitorAsync, CancellationToken.None);
                    return facade;
                }
                catch (OperationCanceledException) when (life.IsCancellationRequested) { throw; }
                catch (Exception ex)
                {
                    last = ex;
                    log($"tun failover: endpoint {prepared.ServerEndPoints[index]} failed ({ex.GetType().Name}: {ex.Message})");
                }
            }
            throw new AggregateException("all configured TUN endpoints failed", last!);
        }
        catch
        {
            life.Dispose();
            throw;
        }
    }

    private static TunPreparedOptions At(TunPreparedOptions prepared, int index) =>
        prepared with { ServerEndPoint = prepared.ServerEndPoints[index] };

    private TunCarrierSession Active() => Volatile.Read(ref _active) ?? throw new ObjectDisposedException(nameof(TunCarrierFailover));
    public UdpTransportClient Client => Active().Client;
    public string Transport => Active().Transport;
    public string Front => Active().Front;
    public string Backend => Active().Backend;
    public int ActiveServerIndex => Volatile.Read(ref _activeIndex);
    public bool IsEstablished => Volatile.Read(ref _active) is { Client.IsEstablished: true };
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

    private async Task MonitorAsync()
    {
        try
        {
            while (!_life.IsCancellationRequested)
            {
                await Task.Delay(200, _life.Token).ConfigureAwait(false);
                TunCarrierSession? current = Volatile.Read(ref _active);
                // A resting session temporarily reports IsEstablished=false but has not ended. Only
                // a completed transport (failure, close, or idle expiry) triggers endpoint failover.
                if (current is null || !current.Client.Completion.IsCompleted) continue;
                int failed = ActiveServerIndex;
                _log($"tun failover: endpoint {_prepared.ServerEndPoints[failed]} lost its session; trying ordered fallback endpoints");
                foreach (int index in OrderedEndpointFailover.FailoverOrder(_prepared.ServerEndPoints.Count, failed))
                {
                    TunCarrierSession? replacement = null;
                    try
                    {
                        replacement = await TunCarrierSession.ConnectAsync(At(_prepared, index), _life.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (_life.IsCancellationRequested) { return; }
                    catch (Exception ex)
                    {
                        _log($"tun failover: endpoint {_prepared.ServerEndPoints[index]} failed ({ex.GetType().Name}: {ex.Message})");
                        continue;
                    }
                    TunCarrierSession? previous = null;
                    bool abandonReplacement = false;
                    lock (_gate)
                    {
                        if (Volatile.Read(ref _disposed) != 0)
                        {
                            abandonReplacement = true;
                        }
                        else
                        {
                            previous = _active;
                            if (previous is not null) previous.Client.DatagramReceived -= ForwardDatagram;
                            replacement.Client.DatagramReceived += ForwardDatagram;
                            _active = replacement;
                            Volatile.Write(ref _activeIndex, index);
                        }
                    }
                    if (abandonReplacement)
                    {
                        await replacement.DisposeAsync().ConfigureAwait(false);
                        return;
                    }
                    _log($"tun failover: active endpoint is now {_prepared.ServerEndPoints[index]}");
                    if (previous is not null)
                    {
                        try { await previous.DisposeAsync().ConfigureAwait(false); }
                        catch (Exception) { }
                    }
                    break;
                }
            }
        }
        catch (OperationCanceledException) when (_life.IsCancellationRequested)
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { _life.Cancel(); } catch (ObjectDisposedException) { }
        Task? monitor = _monitor;
        if (monitor is not null)
        {
            try { await monitor.ConfigureAwait(false); }
            catch (OperationCanceledException) { }
        }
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
            try { await active.DisposeAsync().ConfigureAwait(false); }
            catch (Exception) { }
        }
        _life.Dispose();
    }
}
