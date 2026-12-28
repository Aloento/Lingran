using System.Diagnostics;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Relay.Tests;

/// <summary>
/// In-process packet carrier used only by these tests. It claims the production TS1 carrier security
/// shape because the public TS1 session gate accepts only that evidence. It is not TLS, authentication,
/// a real transport, or a production carrier, and this project exposes no host wiring.
/// </summary>
internal sealed class MemoryCarrierConnection : ITs1CarrierConnection
{
    private readonly object _gate = new();
    private readonly Queue<byte[]> _inbox = new();
    private readonly List<TaskCompletionSource<bool>> _allowanceWaiters = [];
    private ITs1CarrierObserver? _observer;
    private int _transportClosed;
    private int _aborted;
    private int _disposed;
    private int _sendCount;
    private int _deliveredCount;

    public Ts1CarrierKind Kind => Ts1CarrierKind.QuicHttp3;
    public int Mps => 256;
    public Ts1CarrierSecurityEvidence Security => Ts1CarrierSecurityEvidence.Tls13Authenticated;
    public MemoryCarrierConnection? Peer { get; set; }
    public int SendCount => Volatile.Read(ref _sendCount);
    public int DeliveredCount => Volatile.Read(ref _deliveredCount);
    private bool IsClosed => Volatile.Read(ref _transportClosed) != 0 || Volatile.Read(ref _aborted) != 0 ||
        Volatile.Read(ref _disposed) != 0;

    public void Attach(ITs1CarrierObserver observer)
    {
        ArgumentNullException.ThrowIfNull(observer);
        if (Interlocked.CompareExchange(ref _observer, observer, null) is not null)
        {
            throw new InvalidOperationException("A carrier connection accepts one observer.");
        }
    }

    public int GetTxAllowanceBytes() => int.MaxValue;

    public ValueTask<Ts1CarrierSendResult> SendPacketAsync(
        ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        MemoryCarrierConnection? peer = Peer;
        if (peer is null || IsClosed || peer.IsClosed)
        {
            return ValueTask.FromResult(Ts1CarrierSendResult.Closed);
        }

        peer.EnqueueInbound(packet.ToArray());
        Interlocked.Increment(ref _sendCount);
        return ValueTask.FromResult(Ts1CarrierSendResult.Accepted);
    }

    public async ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (IsClosed) return;
        var waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using (cancellationToken.Register(static state => ((TaskCompletionSource<bool>)state!).TrySetCanceled(), waiter))
        {
            lock (_gate)
            {
                if (IsClosed) return;
                _allowanceWaiters.Add(waiter);
            }
            try
            {
                await waiter.Task.ConfigureAwait(false);
            }
            finally
            {
                lock (_gate) _allowanceWaiters.Remove(waiter);
            }
        }
    }

    public void DeliverPendingToObserver()
    {
        if (IsClosed)
        {
            lock (_gate) _inbox.Clear();
            return;
        }
        ITs1CarrierObserver? observer = Volatile.Read(ref _observer);
        if (observer is null) return;
        while (true)
        {
            byte[]? packet = null;
            lock (_gate)
            {
                if (_inbox.Count != 0) packet = _inbox.Dequeue();
            }
            if (packet is null) break;
            Interlocked.Increment(ref _deliveredCount);
            observer.OnPacket(packet);
        }
    }

    public void SimulateCarrierClosure(Ts1CarrierCloseReason reason, string? detail = null)
    {
        if (Interlocked.Exchange(ref _transportClosed, 1) != 0) return;
        lock (_gate) _inbox.Clear();
        SignalAllowanceWaiters();
        Volatile.Read(ref _observer)?.OnClosed(new Ts1CarrierClosure(reason, detail));
    }

    public void Abort()
    {
        Interlocked.Exchange(ref _aborted, 1);
        lock (_gate) _inbox.Clear();
        SignalAllowanceWaiters();
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _disposed, 1);
        Interlocked.Exchange(ref _aborted, 1);
        lock (_gate) _inbox.Clear();
        SignalAllowanceWaiters();
        return ValueTask.CompletedTask;
    }

    private void EnqueueInbound(byte[] packet)
    {
        lock (_gate)
        {
            if (!IsClosed) _inbox.Enqueue(packet);
        }
    }

    private void SignalAllowanceWaiters()
    {
        TaskCompletionSource<bool>[] waiters;
        lock (_gate)
        {
            if (_allowanceWaiters.Count == 0) return;
            waiters = _allowanceWaiters.ToArray();
            _allowanceWaiters.Clear();
        }
        foreach (TaskCompletionSource<bool> waiter in waiters) waiter.TrySetResult(true);
    }
}

/// <summary>A pair of TS1 sessions with a shared in-memory carrier and deterministic explicit pumping.</summary>
internal sealed class LoopbackPair : IAsyncDisposable
{
    private LoopbackPair(
        MemoryCarrierConnection clientConnection,
        MemoryCarrierConnection serverConnection,
        Ts1Session client,
        Ts1Session server)
    {
        ClientConnection = clientConnection;
        ServerConnection = serverConnection;
        Client = client;
        Server = server;
    }

    public MemoryCarrierConnection ClientConnection { get; }
    public MemoryCarrierConnection ServerConnection { get; }
    public Ts1Session Client { get; }
    public Ts1Session Server { get; }

    public static LoopbackPair Create(Ts1SessionOptions? clientOptions = null, Ts1SessionOptions? serverOptions = null)
    {
        var clientConnection = new MemoryCarrierConnection();
        var serverConnection = new MemoryCarrierConnection();
        clientConnection.Peer = serverConnection;
        serverConnection.Peer = clientConnection;
        Ts1Session client = new(clientConnection, Fast(clientOptions), clock: null, tickIntervalMs: 0);
        Ts1Session server = Ts1ServerSession.Create(serverConnection, Fast(serverOptions), clock: null, tickIntervalMs: 0);
        return new LoopbackPair(clientConnection, serverConnection, client, server);
    }

    private static Ts1SessionOptions Fast(Ts1SessionOptions? options) => (options ?? new Ts1SessionOptions()) with
    {
        PingIdleMs = 600_000,
        PingTimeoutMs = 600_000,
        OpenTimeoutMs = 60_000,
        AcceptTimeoutMs = 60_000,
        FinishTimeoutMs = 60_000,
        DrainTimeoutMs = 60_000,
    };

    public async ValueTask DisposeAsync()
    {
        try { await Client.DisposeAsync().ConfigureAwait(false); } catch { }
        try { await Server.DisposeAsync().ConfigureAwait(false); } catch { }
        await ClientConnection.DisposeAsync().ConfigureAwait(false);
        await ServerConnection.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>
/// Runs the manual TS1 pump loop for every endpoint in this test. Each pulse delivers already-copied
/// carrier packets and lets the session actor run. It is deterministic in-process wiring, not a real
/// network or a scheduling/latency/performance claim.
/// </summary>
internal sealed class PumpDriver : IAsyncDisposable
{
    private readonly (MemoryCarrierConnection Connection, Ts1Session Session)[] _endpoints;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Task _loop;

    public PumpDriver(params LoopbackPair[] pairs)
    {
        _endpoints = pairs.SelectMany(pair => new[]
        {
            (pair.ClientConnection, pair.Client),
            (pair.ServerConnection, pair.Server),
        }).ToArray();
        _loop = Task.Run(LoopAsync);
    }

    public Exception? Failure { get; private set; }

    private async Task LoopAsync()
    {
        try
        {
            while (!_lifetime.IsCancellationRequested)
            {
                foreach ((MemoryCarrierConnection connection, Ts1Session session) in _endpoints)
                {
                    connection.DeliverPendingToObserver();
                    await session.PulseAsync(_lifetime.Token).ConfigureAwait(false);
                }
                await Task.Delay(1, _lifetime.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (_lifetime.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            Failure = exception;
        }
    }

    public async ValueTask DisposeAsync()
    {
        _lifetime.Cancel();
        try
        {
            await _loop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
        }
        _lifetime.Dispose();
    }
}

/// <summary>Two loopback TS1 links: the client to node A, and node A's outbound session to node B.</summary>
internal sealed class RelayLoopbackBed : IAsyncDisposable
{
    private readonly CancellationTokenSource _serveLifetime = new();
    private readonly List<Task> _servers = [];
    private readonly PumpDriver _pump;

    public RelayLoopbackBed(Ts1SessionOptions? sessionOptions = null)
    {
        Upstream = LoopbackPair.Create(sessionOptions, sessionOptions);
        Downstream = LoopbackPair.Create(sessionOptions, sessionOptions);
        _pump = new PumpDriver(Upstream, Downstream);
    }

    public LoopbackPair Upstream { get; }
    public LoopbackPair Downstream { get; }
    public CancellationToken ServingToken => _serveLifetime.Token;

    public void Serve(RelayHopNode node, Ts1Session inbound)
    {
        _servers.Add(Task.Run(() => node.ServeAsync(inbound, _serveLifetime.Token)));
    }

    public void ThrowIfServerFaulted()
    {
        foreach (Task server in _servers)
        {
            if (server.IsFaulted)
            {
                throw new Xunit.Sdk.XunitException("Relay ServeAsync faulted: " + server.Exception!.GetBaseException());
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _serveLifetime.Cancel();
        if (_servers.Count > 0)
        {
            try
            {
                await Task.WhenAll(_servers).WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is TimeoutException or OperationCanceledException or AggregateException)
            {
            }
        }
        await _pump.DisposeAsync().ConfigureAwait(false);
        await Upstream.DisposeAsync().ConfigureAwait(false);
        await Downstream.DisposeAsync().ConfigureAwait(false);
        _serveLifetime.Dispose();
    }
}