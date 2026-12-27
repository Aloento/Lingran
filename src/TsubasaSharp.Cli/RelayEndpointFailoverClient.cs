using System.Net;
using TsubasaSharp.Carrier;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Obfs;

namespace TsubasaSharp.Cli;

/// <summary>
/// Ordered active-egress facade over RelayStreamClient. Only one relay session is active; a fault
/// tries the next configured server sequentially and an earlier server is probed for reversion.
/// Existing streams on a failed or superseded session are never migrated or merged.
/// </summary>
internal sealed class RelayEndpointFailoverClient : IAsyncDisposable
{
    private static readonly TimeSpan RecoveryProbeInterval = TimeSpan.FromSeconds(2);
    private readonly IPEndPoint[] _servers;
    private readonly ReadOnlyMemory<byte> _psk;
    private readonly ReadOnlyMemory<byte> _viaPsk;
    private readonly ObfsCodec? _obfs;
    private readonly RelayStreamClientOptions _options;
    private readonly CancellationTokenSource _life;
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly object _gate = new();
    private RelayStreamClient? _active;
    private Task? _monitor;
    private int _generation;
    private int _disposed;

    private RelayEndpointFailoverClient(IPEndPoint[] servers, ReadOnlyMemory<byte> psk, ObfsCodec? obfs,
        RelayStreamClientOptions options, CancellationTokenSource life, RelayStreamClient first, ReadOnlyMemory<byte> viaPsk)
    {
        _servers = servers;
        _psk = psk;
        _viaPsk = viaPsk;
        _obfs = obfs;
        _options = options;
        _life = life;
        _active = first;
        _generation = 1;
    }

    public IPEndPoint RemoteEndPoint => Active().RemoteEndPoint;
    public uint SessionId => Active().SessionId;
    public ulong NegotiatedCapabilities => Active().NegotiatedCapabilities;
    public bool SupportsCapDatagram => Active().SupportsCapDatagram;
    public bool SupportsRelayDatagram => false;
    public bool IsAlive => Volatile.Read(ref _disposed) == 0 && Volatile.Read(ref _active) is { IsAlive: true };
    public CarrierKind SelectedCarrier => Active().SelectedCarrier;
    public bool UsesUpstreamStreams => true;
    public Task Completion => _completion.Task;
    public int ActiveServerIndex { get; private set; }

    public static async ValueTask<RelayEndpointFailoverClient> ConnectAsync(IReadOnlyList<IPEndPoint> servers,
        ReadOnlyMemory<byte> psk, ObfsCodec? obfs, RelayStreamClientOptions options, CancellationToken ct)
    {
        return await ConnectCoreAsync(servers, default, psk, obfs, options, ct).ConfigureAwait(false);
    }

    public static async ValueTask<RelayEndpointFailoverClient> ConnectCarriedAsync(IReadOnlyList<IPEndPoint> servers,
        ReadOnlyMemory<byte> viaPsk, ReadOnlyMemory<byte> psk, ObfsCodec? obfs, RelayStreamClientOptions options, CancellationToken ct)
    {
        if (viaPsk.Length != 32) throw new ArgumentException("via PSK must be exactly 32 bytes", nameof(viaPsk));
        return await ConnectCoreAsync(servers, viaPsk, psk, obfs, options, ct).ConfigureAwait(false);
    }

    private static async ValueTask<RelayEndpointFailoverClient> ConnectCoreAsync(IReadOnlyList<IPEndPoint> servers,
        ReadOnlyMemory<byte> viaPsk, ReadOnlyMemory<byte> psk, ObfsCodec? obfs, RelayStreamClientOptions options, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(servers);
        ArgumentNullException.ThrowIfNull(options);
        if (servers.Count is < 1 or > EndpointSpecs.MaxClientEndpoints)
            throw new ArgumentException($"servers must contain 1..{EndpointSpecs.MaxClientEndpoints} endpoints", nameof(servers));
        ct.ThrowIfCancellationRequested();
        var owned = servers.ToArray();
        var life = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Exception? last = null;
        try
        {
            for (int index = 0; index < owned.Length; index++)
            {
                try
                {
                    RelayStreamClient first = await ConnectOneAsync(owned[index], viaPsk, psk, obfs, options, life.Token).ConfigureAwait(false);
                    var facade = new RelayEndpointFailoverClient(owned, psk, obfs, options, life, first, viaPsk) { ActiveServerIndex = index };
                    facade._monitor = Task.Run(facade.MonitorLoopAsync, CancellationToken.None);
                    return facade;
                }
                catch (OperationCanceledException) when (life.IsCancellationRequested) { throw; }
                catch (Exception ex)
                {
                    last = ex;
                    CliLog.Info("failover", $"relay={owned[index]} failed; trying next ordered server ({ex.GetType().Name}: {ex.Message})");
                }
            }
            throw new AggregateException("all configured relay endpoints failed", last!);
        }
        catch
        {
            life.Dispose();
            throw;
        }
    }

    private RelayStreamClient Active() => Volatile.Read(ref _active) ?? throw new ObjectDisposedException(nameof(RelayEndpointFailoverClient));

    /// <summary>The currently selected relay session; observability samples one generation at a time.</summary>
    internal RelayStreamClient ActiveClient => Active();

    public ValueTask<Stream> OpenStreamAsync(string host, int port, CancellationToken ct = default) => Active().OpenStreamAsync(host, port, ct);
    public ValueTask<RelayUdpFlow> OpenUdpAsync(string host, int port, CancellationToken ct = default) => Active().OpenUdpAsync(host, port, ct);

    private async Task<RelayStreamClient?> TryConnectAsync(int index, CancellationToken ct)
    {
        try
        {
            return await ConnectOneAsync(_servers[index], _viaPsk, _psk, _obfs, _options, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            CliLog.Info("failover", $"relay={_servers[index]} probe failed ({ex.GetType().Name}: {ex.Message})");
            return null;
        }
    }

    private static ValueTask<RelayStreamClient> ConnectOneAsync(IPEndPoint server, ReadOnlyMemory<byte> viaPsk,
        ReadOnlyMemory<byte> psk, ObfsCodec? obfs, RelayStreamClientOptions options, CancellationToken ct) =>
        viaPsk.IsEmpty
            ? RelayStreamClient.ConnectAsync(server, psk, obfs, options, ct)
            : RelayStreamClient.ConnectCarriedAsync(server, viaPsk, psk, obfs, options, ct);

    private async Task MonitorLoopAsync()
    {
        CancellationToken ct = _life.Token;
        try
        {
            while (!ct.IsCancellationRequested && Volatile.Read(ref _disposed) == 0)
            {
                RelayStreamClient active = Active();
                int generation = Volatile.Read(ref _generation);
                int activeIndex = ActiveServerIndex;
                Task delay = activeIndex > 0 ? Task.Delay(RecoveryProbeInterval, ct) : Task.Delay(Timeout.InfiniteTimeSpan, ct);
                Task ended = await Task.WhenAny(active.Completion, delay).ConfigureAwait(false);
                if (ct.IsCancellationRequested || Volatile.Read(ref _disposed) != 0) return;
                if (generation != Volatile.Read(ref _generation)) continue;
                if (ended == active.Completion)
                    await RecoverAsync(generation, activeIndex, ct).ConfigureAwait(false);
                else
                    await ProbeEarlierAsync(generation, activeIndex, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    private async Task RecoverAsync(int generation, int failedIndex, CancellationToken ct)
    {
        int[] firstRound = OrderedEndpointFailover.FailoverOrder(_servers.Length, failedIndex);
        int round = 0;
        while (!ct.IsCancellationRequested)
        {
            IEnumerable<int> candidates = round == 0 ? firstRound : Enumerable.Range(0, _servers.Length);
            foreach (int index in candidates)
            {
                RelayStreamClient? replacement = await TryConnectAsync(index, ct).ConfigureAwait(false);
                if (replacement is null) continue;
                if (Volatile.Read(ref _generation) != generation || ct.IsCancellationRequested)
                {
                    await replacement.DisposeAsync().ConfigureAwait(false);
                    return;
                }
                RelayStreamClient old = Active();
                lock (_gate)
                {
                    _active = replacement;
                    ActiveServerIndex = index;
                    _generation++;
                }
                CliLog.Info("failover", $"active relay switched from index {failedIndex} to {index} ({_servers[index]}); new connections follow the active egress");
                try { await old.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                return;
            }
            round++;
            await Task.Delay(TimeSpan.FromSeconds(1), ct).ConfigureAwait(false);
        }
    }

    private async Task ProbeEarlierAsync(int generation, int activeIndex, CancellationToken ct)
    {
        foreach (int index in OrderedEndpointFailover.RecoveryOrder(activeIndex))
        {
            RelayStreamClient? replacement = await TryConnectAsync(index, ct).ConfigureAwait(false);
            if (replacement is null) continue;
            if (Volatile.Read(ref _generation) != generation || Volatile.Read(ref _disposed) != 0 || ct.IsCancellationRequested)
            {
                await replacement.DisposeAsync().ConfigureAwait(false);
                return;
            }
            RelayStreamClient old = Active();
            lock (_gate)
            {
                _active = replacement;
                ActiveServerIndex = index;
                _generation++;
            }
            CliLog.Info("failover", $"preferred relay {index} answered again; reverting active egress from {activeIndex} to {index}");
            try { await old.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            return;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await _life.CancelAsync().ConfigureAwait(false);
        Task? monitor = _monitor;
        if (monitor is not null && !monitor.IsCompleted)
            try { await monitor.ConfigureAwait(false); } catch (Exception) { }
        RelayStreamClient? active = Interlocked.Exchange(ref _active, null);
        if (active is not null)
            try { await active.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        _life.Dispose();
        _completion.TrySetResult();
    }
}
