using System.Buffers.Binary;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.HttpLane.Bond.Tests;

internal static class TestWait
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    public static async Task UntilAsync(Func<bool> condition, string description)
    {
        using var deadline = new CancellationTokenSource(Timeout);
        while (!condition())
        {
            try
            {
                await Task.Delay(5, deadline.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested)
            {
                throw new TimeoutException($"Timed out waiting for: {description}");
            }
        }
    }
}

/// <summary>Test-only clock that queues one-shot timers for explicit, deterministic firing.</summary>
internal sealed class ManualTimeProvider : TimeProvider
{
    private readonly object _gate = new();
    private readonly List<ManualTimer> _timers = new();
    private long _sequence;

    public int ArmedCount
    {
        get
        {
            lock (_gate) return _timers.Count(timer => !timer.Disposed && !timer.Fired);
        }
    }

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        if (dueTime == Timeout.InfiniteTimeSpan || dueTime < TimeSpan.Zero)
            throw new InvalidOperationException("The manual clock only supports finite due times.");
        var timer = new ManualTimer(this, callback, state, Interlocked.Increment(ref _sequence));
        lock (_gate) _timers.Add(timer);
        return timer;
    }

    public bool FireNext()
    {
        ManualTimer? next;
        lock (_gate)
        {
            next = _timers.Where(timer => !timer.Disposed && !timer.Fired)
                .OrderBy(timer => timer.Sequence).FirstOrDefault();
            if (next is null) return false;
            next.Fired = true;
        }

        next.Fire();
        return true;
    }

    private void Remove(ManualTimer timer)
    {
        lock (_gate) _timers.Remove(timer);
    }

    private sealed class ManualTimer : ITimer
    {
        private readonly ManualTimeProvider _owner;
        private readonly TimerCallback _callback;
        private readonly object? _state;

        public ManualTimer(ManualTimeProvider owner, TimerCallback callback, object? state, long sequence)
        {
            _owner = owner;
            _callback = callback;
            _state = state;
            Sequence = sequence;
        }

        public long Sequence { get; }
        public bool Fired;
        public bool Disposed;
        public void Fire() => _callback(_state);

        public bool Change(TimeSpan dueTime, TimeSpan period) => false;

        public void Dispose()
        {
            if (Disposed) return;
            Disposed = true;
            _owner.Remove(this);
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

internal sealed class TestChildCarrier : ITs1CarrierConnection
{
    private readonly object _gate = new();
    private readonly int _mps;
    private readonly List<byte[]> _sent = new();
    private readonly List<TaskCompletionSource<bool>> _waiters = new();
    private ITs1CarrierObserver? _observer;
    private int _allowance;
    private bool _busy;
    private bool _closed;
    private int _aborted;
    private int _disposed;
    private int _sendCount;
    private int _waitCalls;
    private int _getAllowanceCalls;
    private int _abortCalls;
    private int _disposeCalls;
    private int _attachCalls;
    private bool _holdNext;
    private Func<byte[], bool>? _holdPredicate;
    private byte[]? _heldDelivery;
    private TaskCompletionSource<bool> _heldReady = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public TestChildCarrier(int mps = 1024, bool autoRelease = false, int? allowance = null)
    {
        _mps = mps;
        _allowance = allowance ?? mps;
        AutoRelease = autoRelease;
    }

    public Ts1CarrierKind Kind => Ts1CarrierKind.T1TlsHttp2;
    public int Mps => _mps;
    public Ts1CarrierSecurityEvidence Security { get; set; } = Ts1CarrierSecurityEvidence.Tls13Authenticated;
    public TestChildCarrier? Peer { get; set; }
    public bool AutoRelease { get; set; }
    public bool ThrowOnGetAllowance { get; set; }
    public bool ThrowOnWait { get; set; }
    public bool ThrowOnSend { get; set; }
    public bool ThrowOnAttach { get; set; }
    public TaskCompletionSource<bool>? SendGate { get; set; }
    public TaskCompletionSource<bool> SendStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public int SendCount => Volatile.Read(ref _sendCount);
    public int WaitCalls => Volatile.Read(ref _waitCalls);
    public int GetAllowanceCalls => Volatile.Read(ref _getAllowanceCalls);
    public int AbortCalls => Volatile.Read(ref _abortCalls);
    public int DisposeCalls => Volatile.Read(ref _disposeCalls);
    public int AttachCalls => Volatile.Read(ref _attachCalls);
    public bool HasHeldDelivery { get { lock (_gate) return _heldDelivery is not null; } }
    public IReadOnlyList<byte[]> SentPackets { get { lock (_gate) return _sent.ToArray(); } }

    public void Attach(ITs1CarrierObserver observer)
    {
        ArgumentNullException.ThrowIfNull(observer);
        Interlocked.Increment(ref _attachCalls);
        if (ThrowOnAttach) throw new InvalidOperationException("Injected child attach failure.");
        lock (_gate)
        {
            if (_observer is not null) throw new InvalidOperationException("A test child accepts one observer.");
            _observer = observer;
        }
    }

    public int GetTxAllowanceBytes()
    {
        Interlocked.Increment(ref _getAllowanceCalls);
        if (ThrowOnGetAllowance) throw new InvalidOperationException("Injected child allowance read failure.");
        lock (_gate)
        {
            if (_closed || Volatile.Read(ref _aborted) != 0 || Volatile.Read(ref _disposed) != 0 || _busy) return 0;
            return Math.Max(0, _allowance);
        }
    }

    public void SetAvailable(int bytes)
    {
        TaskCompletionSource<bool>[] waiters;
        lock (_gate)
        {
            _allowance = bytes;
            _busy = false;
            waiters = TakeWaitersLocked();
        }
        Signal(waiters);
    }

    public void Release() => SetAvailable(_mps);

    public async ValueTask<Ts1CarrierSendResult> SendPacketAsync(
        ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (ThrowOnSend) throw new InvalidOperationException("Injected child send failure.");
        byte[] copy = packet.ToArray();
        TaskCompletionSource<bool>? gate;
        lock (_gate)
        {
            if (_closed || Volatile.Read(ref _aborted) != 0 || Volatile.Read(ref _disposed) != 0)
                return Ts1CarrierSendResult.Closed;
            if (copy.Length > _mps || copy.Length > _allowance)
                throw new InvalidOperationException("The test child was asked to send more than its allowance.");
            if (_busy) throw new InvalidOperationException("The test child was sent a second packet while reserved.");
            _busy = true;
            gate = SendGate;
        }

        SendStarted.TrySetResult(true);
        if (gate is not null)
        {
            try
            {
                await gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                TaskCompletionSource<bool>[] waiters;
                lock (_gate)
                {
                    if (!_closed && Volatile.Read(ref _aborted) == 0 && Volatile.Read(ref _disposed) == 0) _busy = false;
                    waiters = TakeWaitersLocked();
                }
                Signal(waiters);
                throw;
            }
        }

        TestChildCarrier? peer;
        bool held = false;
        lock (_gate)
        {
            if (_closed || Volatile.Read(ref _aborted) != 0 || Volatile.Read(ref _disposed) != 0)
                return Ts1CarrierSendResult.Closed;
            _sent.Add(copy);
            Interlocked.Increment(ref _sendCount);
            if (_holdNext && (_holdPredicate is null || _holdPredicate(copy)))
            {
                _holdNext = false;
                _holdPredicate = null;
                _heldDelivery = copy;
                _heldReady.TrySetResult(true);
                held = true;
            }
            peer = Peer;
        }

        if (!held && peer is not null) peer.DeliverToObserver(copy);
        if (AutoRelease) SetAvailable(_mps);
        return Ts1CarrierSendResult.Accepted;
    }

    public async ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _waitCalls);
        cancellationToken.ThrowIfCancellationRequested();
        if (ThrowOnWait) throw new InvalidOperationException("Injected child allowance wait failure.");
        TaskCompletionSource<bool>? waiter = null;
        lock (_gate)
        {
            if (_closed || Volatile.Read(ref _aborted) != 0 || Volatile.Read(ref _disposed) != 0) return;
            if (!_busy && _allowance > 0) return;
            waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _waiters.Add(waiter);
        }

        using CancellationTokenRegistration registration = cancellationToken.Register(
            static state =>
            {
                var pair = (Tuple<TaskCompletionSource<bool>, CancellationToken>)state!;
                pair.Item1.TrySetCanceled(pair.Item2);
            },
            Tuple.Create(waiter, cancellationToken));
        try
        {
            await waiter.Task.ConfigureAwait(false);
        }
        finally
        {
            lock (_gate) _waiters.Remove(waiter);
        }
    }

    public void HoldNextDelivery(Func<byte[], bool>? predicate = null)
    {
        lock (_gate)
        {
            _holdNext = true;
            _holdPredicate = predicate;
            _heldDelivery = null;
            _heldReady = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }

    public void HoldNextDataDelivery()
    {
        HoldNextDelivery(packet =>
        {
            DecodedPacket decoded = PacketCodec.Decode(packet, _mps);
            return decoded.IsOk && decoded.Records.Any(record => record is DataReliableRecord);
        });
    }

    public byte[]? HeldDelivery
    {
        get
        {
            lock (_gate) return _heldDelivery?.ToArray();
        }
    }

    public Task WaitForHeldDeliveryAsync()
    {
        lock (_gate) return _heldReady.Task;
    }

    public void ReleaseHeldDelivery()
    {
        byte[]? packet;
        TestChildCarrier? peer;
        lock (_gate)
        {
            packet = _heldDelivery;
            _heldDelivery = null;
            peer = Peer;
        }
        if (packet is not null && peer is not null) peer.DeliverToObserver(packet);
    }

    public bool DeliverToObserver(ReadOnlyMemory<byte> packet)
    {
        ITs1CarrierObserver observer;
        lock (_gate)
        {
            if (_closed || Volatile.Read(ref _aborted) != 0 || Volatile.Read(ref _disposed) != 0) return false;
            observer = _observer ?? throw new InvalidOperationException("The test child has no observer attached.");
        }
        observer.OnPacket(packet);
        return true;
    }

    /// <summary>Test seam for a transport stack that invokes a callback already in flight after reporting closure.</summary>
    internal void DeliverLateRawPacketToObserver(ReadOnlyMemory<byte> packet)
    {
        ITs1CarrierObserver observer;
        lock (_gate)
        {
            observer = _observer ?? throw new InvalidOperationException("The test child has no observer attached.");
        }

        observer.OnPacket(packet);
    }

    public void SimulateClose(Ts1CarrierCloseReason reason = Ts1CarrierCloseReason.TransportFailure, string? detail = null)
    {
        ITs1CarrierObserver? observer;
        TaskCompletionSource<bool>[] waiters;
        lock (_gate)
        {
            if (_closed) return;
            _closed = true;
            _busy = false;
            observer = _observer;
            waiters = TakeWaitersLocked();
        }
        Signal(waiters);
        observer?.OnClosed(new Ts1CarrierClosure(reason, detail));
    }

    public void Abort()
    {
        Interlocked.Increment(ref _abortCalls);
        TaskCompletionSource<bool>[] waiters;
        lock (_gate)
        {
            Volatile.Write(ref _aborted, 1);
            _busy = false;
            waiters = TakeWaitersLocked();
        }
        Signal(waiters);
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return ValueTask.CompletedTask;
        Interlocked.Increment(ref _disposeCalls);
        TaskCompletionSource<bool>[] waiters;
        lock (_gate)
        {
            Volatile.Write(ref _aborted, 1);
            _busy = false;
            waiters = TakeWaitersLocked();
        }
        Signal(waiters);
        return ValueTask.CompletedTask;
    }

    private TaskCompletionSource<bool>[] TakeWaitersLocked()
    {
        if (_waiters.Count == 0) return Array.Empty<TaskCompletionSource<bool>>();
        TaskCompletionSource<bool>[] waiters = _waiters.ToArray();
        _waiters.Clear();
        return waiters;
    }

    private static void Signal(TaskCompletionSource<bool>[] waiters)
    {
        foreach (TaskCompletionSource<bool> waiter in waiters) waiter.TrySetResult(true);
    }
}

internal sealed class TestCarrierFactory : ITs1CarrierFactory
{
    private readonly Func<Ts1CarrierConnectContext, CancellationToken, ValueTask<ITs1CarrierConnection>> _connect;
    private readonly object _gate = new();
    private readonly List<Ts1CarrierConnectContext> _contexts = new();
    private int _healthCalls;
    private int _connectCalls;

    public TestCarrierFactory(
        Func<Ts1CarrierConnectContext, CancellationToken, ValueTask<ITs1CarrierConnection>> connect,
        Ts1CarrierKind kind = Ts1CarrierKind.T1TlsHttp2)
    {
        _connect = connect;
        Kind = kind;
    }

    public Ts1CarrierKind Kind { get; }
    public bool Healthy { get; set; } = true;
    public bool ThrowOnHealth { get; set; }
    public int HealthCalls => Volatile.Read(ref _healthCalls);
    public int ConnectCalls => Volatile.Read(ref _connectCalls);
    public IReadOnlyList<Ts1CarrierConnectContext> Contexts { get { lock (_gate) return _contexts.ToArray(); } }

    public ValueTask<bool> IsHealthyAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _healthCalls);
        if (ThrowOnHealth) throw new InvalidOperationException("Injected health failure.");
        return ValueTask.FromResult(Healthy);
    }

    public async ValueTask<ITs1CarrierConnection> ConnectAsync(
        Ts1CarrierConnectContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _connectCalls);
        lock (_gate) _contexts.Add(context);
        return await _connect(context, cancellationToken).ConfigureAwait(false);
    }
}

internal sealed class RecordingObserver : ITs1CarrierObserver
{
    private readonly object _gate = new();
    private readonly List<byte[]> _packets = new();
    private readonly List<Ts1CarrierClosure> _closures = new();
    private bool _closed;
    private int _packetsAfterClose;

    public byte[][] Packets { get { lock (_gate) return _packets.ToArray(); } }
    public Ts1CarrierClosure[] Closures { get { lock (_gate) return _closures.ToArray(); } }
    public int PacketsAfterClose { get { lock (_gate) return _packetsAfterClose; } }

    public void OnPacket(ReadOnlyMemory<byte> packet)
    {
        lock (_gate)
        {
            if (_closed) _packetsAfterClose++;
            else _packets.Add(packet.ToArray());
        }
    }

    public void OnClosed(Ts1CarrierClosure closure)
    {
        lock (_gate)
        {
            if (_closed) return;
            _closed = true;
            _closures.Add(closure);
        }
    }
}

internal static class TestPackets
{
    public static byte[] Synthetic(uint sequence, byte fill = 0x5A, int length = 16)
    {
        byte[] packet = new byte[length];
        packet[0] = Ts1Limits.ProtocolVersion;
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(4, 4), sequence);
        if (length > Ts1Limits.PacketHeaderSize) packet.AsSpan(Ts1Limits.PacketHeaderSize).Fill(fill);
        return packet;
    }

    public static byte[] Pattern(int length, int salt)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < data.Length; i++) data[i] = (byte)((i * 31) + salt);
        return data;
    }
}
