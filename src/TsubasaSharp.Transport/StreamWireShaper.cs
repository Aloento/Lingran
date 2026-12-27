using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Transport;

/// <summary>
/// Server-wide paced queue for upstream STREAM datagrams sent on the primary UDP socket.
/// One shared bit budget is charged against the full wire size (sealed UDP payload plus UDP
/// and IP headers). Non-empty sessions take turns one datagram at a time, so one busy client
/// cannot starve another and idle clients leave their share to the rest. Queues are bounded
/// globally and per session; queued packets of a closed session are discarded.
/// </summary>
internal sealed class StreamWireShaper : IDisposable
{
    internal sealed record QueueItem(uint SessionId, byte[] Wire, IPEndPoint Remote, int WireBytes, Action<byte[]>? SendOverride = null);

    private sealed class SessionQueue
    {
        public required uint SessionId { get; init; }
        public Queue<QueueItem> Items { get; } = new();
        public LinkedListNode<SessionQueue>? Active { get; set; }
    }

    private const int DefaultMaxQueuedPackets = 512;
    private const int DefaultMaxQueuedPacketsPerSession = 64;
    private readonly object _gate = new();
    private readonly Dictionary<uint, SessionQueue> _sessions = new();
    private readonly LinkedList<SessionQueue> _active = new();
    private readonly Action<byte[], IPEndPoint> _send;
    private readonly Func<long> _clock;
    private readonly long _bitsPerSecond;
    private readonly int _maxQueuedPackets;
    private readonly int _maxQueuedPacketsPerSession;
    private readonly Thread? _worker;
    private long _freeAtNanoseconds;
    private int _queuedPackets;
    private long _enqueuedPackets;
    private long _enqueuedWireBytes;
    private long _sentPackets;
    private long _sentWireBytes;
    private long _droppedQueueFull;
    private long _droppedSessionClosed;
    private bool _disposed;

    public StreamWireShaper(long bitsPerSecond, Action<byte[], IPEndPoint> send,
        int maxQueuedPackets = DefaultMaxQueuedPackets, int maxQueuedPacketsPerSession = DefaultMaxQueuedPacketsPerSession,
        bool startWorker = true, Func<long>? nanosecondClock = null)
    {
        ValidateBitsPerSecond(bitsPerSecond);
        ArgumentNullException.ThrowIfNull(send);
        if (maxQueuedPackets < 1) throw new ArgumentOutOfRangeException(nameof(maxQueuedPackets));
        if (maxQueuedPacketsPerSession < 1 || maxQueuedPacketsPerSession > maxQueuedPackets)
            throw new ArgumentOutOfRangeException(nameof(maxQueuedPacketsPerSession));
        _bitsPerSecond = bitsPerSecond;
        _send = send;
        _maxQueuedPackets = maxQueuedPackets;
        _maxQueuedPacketsPerSession = maxQueuedPacketsPerSession;
        _clock = nanosecondClock ?? MonotonicNanoseconds;
        if (startWorker)
        {
            _worker = new Thread(Run) { IsBackground = true, Name = "stream-wire-shaper" };
            _worker.Start();
        }
    }

    internal static void ValidateBitsPerSecond(long bitsPerSecond)
    {
        if (bitsPerSecond is < 1 or > 1_000_000_000_000)
            throw new ArgumentOutOfRangeException(nameof(bitsPerSecond), bitsPerSecond, "stream wire rate must be in 1..1000000000000 bits per second");
    }

    /// <summary>Full outer datagram size charged against the cap: emitted wire plus UDP and IP headers.</summary>
    internal static int CountedWireBytes(int wireLength, IPEndPoint remote)
    {
        ArgumentNullException.ThrowIfNull(remote);
        if (wireLength < 0) throw new ArgumentOutOfRangeException(nameof(wireLength));
        int ipHeader = remote.AddressFamily == AddressFamily.InterNetworkV6 && !remote.Address.IsIPv4MappedToIPv6 ? 40 : 20;
        return checked(wireLength + ipHeader + 8);
    }

    /// <summary>Queues one already-sealed stream wire for the given session; returns false when a bound drops it.</summary>
    public bool Enqueue(uint sessionId, byte[] wire, IPEndPoint remote, int countedWireBytes, Action<byte[]>? sendOverride = null)
    {
        ArgumentNullException.ThrowIfNull(wire);
        ArgumentNullException.ThrowIfNull(remote);
        if (countedWireBytes < wire.Length + 28) throw new ArgumentOutOfRangeException(nameof(countedWireBytes));
        lock (_gate)
        {
            if (_disposed) return false;
            _sessions.TryGetValue(sessionId, out SessionQueue? session);
            if (_queuedPackets >= _maxQueuedPackets ||
                (session is not null && session.Items.Count >= _maxQueuedPacketsPerSession))
            {
                _droppedQueueFull++;
                return false;
            }
            if (session is null)
            {
                session = new SessionQueue { SessionId = sessionId };
                _sessions.Add(sessionId, session);
            }
            session.Items.Enqueue(new QueueItem(sessionId, wire, remote, countedWireBytes, sendOverride));
            _queuedPackets++;
            _enqueuedPackets++;
            _enqueuedWireBytes += countedWireBytes;
            if (session.Active is null) session.Active = _active.AddLast(session);
            Monitor.PulseAll(_gate);
            return true;
        }
    }

    /// <summary>Discards all queued wires for a closed session and excludes it from future turns.</summary>
    public void RemoveSession(uint sessionId)
    {
        lock (_gate)
        {
            if (!_sessions.Remove(sessionId, out SessionQueue? session)) return;
            if (session.Active is not null) _active.Remove(session.Active);
            session.Active = null;
            _droppedSessionClosed += session.Items.Count;
            _queuedPackets -= session.Items.Count;
            session.Items.Clear();
            Monitor.PulseAll(_gate);
        }
    }

    public StreamWireShaperStatistics Snapshot()
    {
        lock (_gate)
        {
            return new StreamWireShaperStatistics(true, _bitsPerSecond, _maxQueuedPackets, _maxQueuedPacketsPerSession,
                _queuedPackets, _active.Count, _enqueuedPackets, _enqueuedWireBytes, _sentPackets, _sentWireBytes,
                _droppedQueueFull, _droppedSessionClosed);
        }
    }

    /// <summary>Deterministic drain hook used by tests with the background worker disabled.</summary>
    internal int DrainDue(long nowNanoseconds, int limit = int.MaxValue)
    {
        List<QueueItem> items = new();
        lock (_gate)
        {
            if (_disposed) return 0;
            while (items.Count < limit && _active.First is not null)
            {
                long due = Math.Max(nowNanoseconds, _freeAtNanoseconds);
                if (due > nowNanoseconds) break;
                items.Add(TakeNextLocked(nowNanoseconds));
            }
        }
        foreach (QueueItem item in items)
        {
            SendItem(item);
        }
        if (items.Count != 0)
        {
            lock (_gate)
            {
                _sentPackets += items.Count;
                foreach (QueueItem item in items) _sentWireBytes += item.WireBytes;
            }
        }
        return items.Count;
    }

    internal long FreeAtNanoseconds
    {
        get { lock (_gate) return _freeAtNanoseconds; }
    }

    private void Run()
    {
        while (true)
        {
            QueueItem item;
            lock (_gate)
            {
                while (true)
                {
                    if (_disposed) return;
                    if (_active.First is null)
                    {
                        Monitor.Wait(_gate);
                        continue;
                    }
                    long now = _clock();
                    long due = Math.Max(now, _freeAtNanoseconds);
                    if (due > now)
                    {
                        Monitor.Wait(_gate, MillisecondsUntil(due - now));
                        continue;
                    }
                    item = TakeNextLocked(now);
                    break;
                }
            }
            SendItem(item);
            lock (_gate)
            {
                _sentPackets++;
                _sentWireBytes += item.WireBytes;
            }
        }
    }

    private QueueItem TakeNextLocked(long now)
    {
        SessionQueue session = _active.First!.Value;
        QueueItem item = session.Items.Dequeue();
        _queuedPackets--;
        _active.RemoveFirst();
        session.Active = null;
        if (session.Items.Count != 0) session.Active = _active.AddLast(session);
        long free = Math.Max(now, _freeAtNanoseconds);
        _freeAtNanoseconds = free > long.MaxValue - DurationNanoseconds(item.WireBytes)
            ? long.MaxValue : free + DurationNanoseconds(item.WireBytes);
        return item;
    }

    private void SendItem(QueueItem item)
    {
        try
        {
            if (item.SendOverride is { } send) send(item.Wire);
            else _send(item.Wire, item.Remote);
        }
        catch { }
    }

    private long DurationNanoseconds(int wireBytes)
    {
        Int128 duration = ((Int128)wireBytes * 8 * 1_000_000_000 + _bitsPerSecond - 1) / _bitsPerSecond;
        return duration < 1 ? 1 : (long)duration;
    }

    private static int MillisecondsUntil(long nanoseconds)
    {
        long milliseconds = (nanoseconds + 999_999) / 1_000_000;
        return (int)Math.Clamp(milliseconds, 1, int.MaxValue);
    }

    private static long MonotonicNanoseconds()
        => (long)((Int128)Stopwatch.GetTimestamp() * 1_000_000_000 / Stopwatch.Frequency);

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _sessions.Clear();
            _active.Clear();
            _queuedPackets = 0;
            Monitor.PulseAll(_gate);
        }
        _worker?.Join(TimeSpan.FromSeconds(5));
    }
}
