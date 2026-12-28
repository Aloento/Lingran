using System.Collections.Concurrent;
using TsubasaSharp.TS1;
using Xunit;

namespace TsubasaSharp.Session.Tests;

internal sealed class TestClock : ITs1Clock
{
    public long NowMs { get; set; } = 1_000_000;
    public void Advance(long milliseconds) => NowMs += milliseconds;
}

internal sealed class TestAuthenticationGate : ITs1AuthenticationGate
{
    private readonly object _sync = new();
    private readonly List<Ts1AuthenticationContext> _calls = new();

    public Exception? ThrowOnAuthorize { get; set; }
    public Func<Ts1AuthenticationContext, CancellationToken, ValueTask>? Handler { get; set; }

    public IReadOnlyList<Ts1AuthenticationContext> Calls
    {
        get { lock (_sync) return _calls.ToArray(); }
    }

    public async ValueTask AuthorizeAsync(Ts1AuthenticationContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync) _calls.Add(context);
        if (Handler is not null)
        {
            await Handler(context, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (ThrowOnAuthorize is not null) throw ThrowOnAuthorize;
    }
}

internal sealed class MemoryCarrierConnection : ITs1CarrierConnection
{
    private readonly object _inboxLock = new();
    private readonly Queue<byte[]> _inbox = new();
    private readonly List<TaskCompletionSource<bool>> _allowanceWaiters = new();
    private ITs1CarrierObserver? _observer;
    private int _transportClosed;
    private int _aborted;
    private int _disposed;
    private int _sendCount;
    private int _dropCount;
    private int _abortCount;
    private int _disposeCount;
    private int _allowance = int.MaxValue;
    private int _allowanceWaitCalls;
    private int _sendGateWaits;
    private int _allowanceSignalGateWaits;

    public MemoryCarrierConnection(Ts1CarrierKind kind, int mps = 256)
    {
        Kind = kind;
        Mps = mps;
    }

    public Ts1CarrierKind Kind { get; }
    public int Mps { get; }
    public Ts1CarrierSecurityEvidence Security { get; set; } = Ts1CarrierSecurityEvidence.Tls13Authenticated;
    public MemoryCarrierConnection? Peer { get; set; }
    public int Allowance
    {
        get => Volatile.Read(ref _allowance);
        set
        {
            Volatile.Write(ref _allowance, value);
            SignalAllowanceWaiters();
        }
    }
    public int DropNextSends { get; set; }
    public bool DropAllOutbound { get; set; }
    public int SendCount => Volatile.Read(ref _sendCount);
    public int DropCount => Volatile.Read(ref _dropCount);
    public int AbortCount => Volatile.Read(ref _abortCount);
    public int DisposeCount => Volatile.Read(ref _disposeCount);
    public int AllowanceWaitCalls => Volatile.Read(ref _allowanceWaitCalls);
    public int AllowanceSignalGateWaits => Volatile.Read(ref _allowanceSignalGateWaits);
    public bool IsTransportClosed => Volatile.Read(ref _transportClosed) != 0;
    public int SendGateWaits => Volatile.Read(ref _sendGateWaits);
    public TaskCompletionSource<bool>? SendGate { get; set; }
    /// <summary>Test hook: holds the carrier's wait method after the allowance signal arrived.</summary>
    public TaskCompletionSource<bool>? AllowanceSignalGate { get; set; }

    public void Attach(ITs1CarrierObserver observer)
    {
        ArgumentNullException.ThrowIfNull(observer);
        if (Interlocked.CompareExchange(ref _observer, observer, null) is not null)
        {
            throw new InvalidOperationException("A carrier connection has one observer.");
        }
    }

    public int GetTxAllowanceBytes() => Math.Max(0, Allowance);

    public async ValueTask<Ts1CarrierSendResult> SendPacketAsync(
        ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (IsTransportClosed || Volatile.Read(ref _aborted) != 0)
        {
            return Ts1CarrierSendResult.Closed;
        }
        if (packet.Length > GetTxAllowanceBytes())
        {
            throw new InvalidOperationException("TS1 sent a packet larger than the carrier allowance.");
        }
        if (SendGate is { } gate)
        {
            Interlocked.Increment(ref _sendGateWaits);
            await gate.Task.ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (IsTransportClosed || Volatile.Read(ref _aborted) != 0)
            {
                return Ts1CarrierSendResult.Closed;
            }
        }
        if (DropAllOutbound)
        {
            Interlocked.Increment(ref _dropCount);
            return Ts1CarrierSendResult.Accepted;
        }
        if (DropNextSends > 0)
        {
            DropNextSends--;
            Interlocked.Increment(ref _dropCount);
            return Ts1CarrierSendResult.Accepted;
        }

        byte[] copy = packet.ToArray();
        MemoryCarrierConnection? peer = Peer;
        if (peer is null) return Ts1CarrierSendResult.Closed;
        if (peer.IsTransportClosed || Volatile.Read(ref peer._aborted) != 0)
        {
            return Ts1CarrierSendResult.Closed;
        }
        peer.EnqueueInbound(copy);
        Interlocked.Increment(ref _sendCount);
        return Ts1CarrierSendResult.Accepted;
    }

    public async ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _allowanceWaitCalls);
        cancellationToken.ThrowIfCancellationRequested();
        if (IsTransportClosed || Volatile.Read(ref _aborted) != 0) return;
        var waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using (cancellationToken.Register(static state => ((TaskCompletionSource<bool>)state!).TrySetCanceled(), waiter))
        {
            lock (_inboxLock)
            {
                if (IsTransportClosed || Volatile.Read(ref _aborted) != 0) return;
                _allowanceWaiters.Add(waiter);
            }
            try
            {
                await waiter.Task.ConfigureAwait(false);
                if (AllowanceSignalGate is { } signalGate)
                {
                    Interlocked.Increment(ref _allowanceSignalGateWaits);
                    await signalGate.Task.ConfigureAwait(false);
                }
            }
            finally
            {
                lock (_inboxLock) _allowanceWaiters.Remove(waiter);
            }
        }
    }

    private void SignalAllowanceWaiters()
    {
        TaskCompletionSource<bool>[] waiters;
        lock (_inboxLock)
        {
            if (_allowanceWaiters.Count == 0) return;
            waiters = _allowanceWaiters.ToArray();
            _allowanceWaiters.Clear();
        }
        foreach (TaskCompletionSource<bool> waiter in waiters)
        {
            waiter.TrySetResult(true);
        }
    }

    public void DeliverPendingToObserver()
    {
        if (IsTransportClosed || Volatile.Read(ref _aborted) != 0)
        {
            lock (_inboxLock) _inbox.Clear();
            return;
        }
        ITs1CarrierObserver? observer = Volatile.Read(ref _observer);
        if (observer is null) return;
        while (true)
        {
            byte[]? packet;
            lock (_inboxLock)
            {
                if (_inbox.Count == 0) break;
                packet = _inbox.Dequeue();
            }
            observer.OnPacket(packet);
        }
    }

    public void SimulateCarrierClosure(Ts1CarrierCloseReason reason, string? detail = null)
    {
        if (Interlocked.Exchange(ref _transportClosed, 1) != 0) return;
        lock (_inboxLock) _inbox.Clear();
        SignalAllowanceWaiters();
        Volatile.Read(ref _observer)?.OnClosed(new Ts1CarrierClosure(reason, detail));
    }

    public void Abort()
    {
        Interlocked.Exchange(ref _aborted, 1);
        Interlocked.Increment(ref _abortCount);
        SignalAllowanceWaiters();
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _disposed, 1);
        Interlocked.Exchange(ref _aborted, 1);
        Interlocked.Increment(ref _disposeCount);
        SignalAllowanceWaiters();
        return ValueTask.CompletedTask;
    }

    private void EnqueueInbound(byte[] packet)
    {
        lock (_inboxLock) _inbox.Enqueue(packet);
    }

    public void InjectRawInbound(byte[] packet) => EnqueueInbound(packet);
}

internal sealed class MemoryCarrierFactory : ITs1CarrierFactory
{
    private readonly ITs1Clock _clock;
    private readonly Ts1SessionOptions _serverOptions;
    private readonly int _mps;
    private int _healthCalls;
    private int _connectCalls;
    private readonly List<Ts1CarrierConnectContext> _connectContexts = new();

    public MemoryCarrierFactory(
        Ts1CarrierKind kind, ITs1Clock clock, int mps = 256, Ts1SessionOptions? serverOptions = null)
    {
        Kind = kind;
        _clock = clock;
        _mps = mps;
        _serverOptions = serverOptions ?? new Ts1SessionOptions();
    }

    public Ts1CarrierKind Kind { get; }
    public bool Healthy { get; set; } = true;
    public Exception? HealthException { get; set; }
    public Action<MemoryCarrierConnection>? ConfigureClientConnection { get; set; }
    public Func<Ts1CarrierConnectContext, CancellationToken, ValueTask<ITs1CarrierConnection>>? ConnectHandler { get; set; }
    public List<MemoryCarrierConnection> ClientConnections { get; } = new();
    public List<(MemoryCarrierConnection Connection, Ts1Session Session)> Servers { get; } = new();
    public int HealthCalls => Volatile.Read(ref _healthCalls);
    public int ConnectCalls => Volatile.Read(ref _connectCalls);
    public IReadOnlyList<Ts1CarrierConnectContext> ConnectContexts { get { lock (_connectContexts) return _connectContexts.ToArray(); } }

    public ValueTask<bool> IsHealthyAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _healthCalls);
        if (HealthException is not null) throw HealthException;
        return ValueTask.FromResult(Healthy);
    }

    public async ValueTask<ITs1CarrierConnection> ConnectAsync(
        Ts1CarrierConnectContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _connectCalls);
        lock (_connectContexts) _connectContexts.Add(context);
        if (ConnectHandler is not null) return await ConnectHandler(context, cancellationToken).ConfigureAwait(false);
        return CreatePair();
    }

    public MemoryCarrierConnection CreatePair()
    {
        var client = new MemoryCarrierConnection(Kind, _mps);
        var server = new MemoryCarrierConnection(Kind, _mps);
        client.Peer = server;
        server.Peer = client;
        ConfigureClientConnection?.Invoke(client);
        Ts1Session serverSession = Ts1ServerSession.Create(server, _serverOptions, _clock, tickIntervalMs: 0);
        ClientConnections.Add(client);
        Servers.Add((server, serverSession));
        return client;
    }

    public Ts1Session LatestServerSession => Servers[^1].Session;
    public MemoryCarrierConnection LatestServerConnection => Servers[^1].Connection;
    public MemoryCarrierConnection LatestClientConnection => ClientConnections[^1];
}

internal static class SessionTestOps
{
    public static async Task PumpAsync(Ts1SessionRuntime runtime, MemoryCarrierFactory factory, int rounds = 5)
    {
        for (int i = 0; i < rounds; i++)
        {
            Ts1Session? client = runtime.CurrentSession;
            if (client is null) return;
            factory.LatestServerConnection.DeliverPendingToObserver();
            await factory.LatestServerSession.PulseAsync();
            factory.LatestClientConnection.DeliverPendingToObserver();
            await client.PulseAsync();
        }
    }

    public static Ts1SessionRuntime CreateRuntime(
        TestClock clock,
        TestAuthenticationGate gate,
        Ts1SessionRuntimeOptions? options,
        params ITs1CarrierFactory[] factories) =>
        new(factories, gate, options, clock);

    public static Ts1SessionRuntimeOptions FastNoProgressOptions(long timeoutMs = 5_000, Ts1CarrierKind? preferred = null) =>
        new()
        {
            PreferredCarrier = preferred,
            TickIntervalMs = 0,
            NoProgressTimeoutMs = timeoutMs,
            ConnectTimeoutMs = 30_000,
            SessionOptions = new Ts1SessionOptions
            {
                PingIdleMs = 600_000,
                PingTimeoutMs = 600_000,
            },
        };

    public static async Task WaitForAsync(Func<bool> condition, int timeoutMs = 5_000)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        while (!condition())
        {
            if (clock.ElapsedMilliseconds >= timeoutMs)
            {
                throw new TimeoutException("Timed out waiting for the session test condition.");
            }
            await Task.Delay(5);
        }
    }
}
