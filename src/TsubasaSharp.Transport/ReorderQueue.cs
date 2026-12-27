namespace TsubasaSharp.Transport;

/// <summary>
/// Per-session staging for inner DATA sequence numbers. Payloads that arrive in
/// order pass straight through; later ones wait inside the lookahead window and
/// are released when the hold interval expires by abandoning missing sequences.
/// An abandoned sequence may still be emitted once during the late window.
/// Each datagram keeps the path that supplied it, and the queue tracks how many
/// sequences were abandoned and how many late datagrams were delivered.
///
/// Pending entries are keyed by an unwrapped 64-bit sequence and ordered through
/// a min-priority queue. The session that owns this instance serializes access.
/// </summary>
internal sealed class ReorderQueue
{
    private const int MinimumWindow = 8;
    private const int MaximumWindow = 1 << 20;

    private readonly struct Parked
    {
        public Parked(byte[] payload, byte path, TimeSpan arrival)
        {
            Payload = payload;
            Path = path;
            Arrival = arrival;
        }

        public byte[] Payload { get; }
        public byte Path { get; }
        public TimeSpan Arrival { get; }
    }

    private readonly int _window;
    private readonly TimeSpan _hold;
    private readonly TimeSpan _lateSpan;
    private readonly Dictionary<long, Parked> _parked = new();
    private readonly PriorityQueue<long, long> _sequenceQueue = new();
    private readonly Dictionary<uint, TimeSpan> _abandonedAt = new();
    private readonly Queue<uint> _abandonLog = new();
    private long _expected;
    private TimeSpan _holdAnchor;

    public long Skipped { get; private set; }
    public long LateDelivered { get; private set; }
    public int Pending => _parked.Count;

    public ReorderQueue(int depth, TimeSpan hold, TimeSpan lateWindow)
    {
        if (depth > MaximumWindow)
            throw new ArgumentOutOfRangeException(nameof(depth), depth, $"Reorder depth must not exceed {MaximumWindow}.");

        int window = MinimumWindow;
        while (window < depth) window <<= 1;

        _window = window;
        _hold = hold < TimeSpan.FromMilliseconds(1) ? TimeSpan.FromMilliseconds(1) : hold;
        _lateSpan = lateWindow;
    }

    public TimeSpan Deadline => _parked.Count == 0 ? TimeSpan.Zero : _holdAnchor + _hold;

    public void Push(uint seq, byte[] payload, TimeSpan now, Action<byte[]> emit)
        => Push(seq, payload, 0, now, (data, _) => emit(data));

    /// <summary>Parks an out-of-order payload together with the path that delivered it.</summary>
    public void Push(uint seq, byte[] payload, byte path, TimeSpan now, Action<byte[], byte> emit)
    {
        uint offset = unchecked(seq - (uint)_expected);
        if (offset == 0)
        {
            emit(payload, path);
            _expected++;
            ReleaseContiguous(emit);
            return;
        }

        if (unchecked((int)offset) < 0)
        {
            if (_abandonedAt.Remove(seq, out TimeSpan abandoned)
                && now - abandoned <= _lateSpan)
            {
                LateDelivered++;
                emit(payload, path);
            }
            return;
        }

        long position = _expected + offset;
        if (offset >= (uint)_window)
            AdvanceTo(position - _window + 1, now, emit);

        if (_parked.ContainsKey(position)) return;

        bool wasEmpty = _parked.Count == 0;
        _parked.Add(position, new Parked(payload, path, now));
        _sequenceQueue.Enqueue(position, position);
        if (wasEmpty) _holdAnchor = now;
    }

    public void Release(TimeSpan now, Action<byte[]> emit)
        => Release(now, (data, _) => emit(data));

    public void Release(TimeSpan now, Action<byte[], byte> emit)
    {
        while (_parked.Count != 0 && now - _holdAnchor >= _hold)
        {
            if (!TryEarliest(out long first)) break;
            AdvanceTo(first, now, emit);
        }
    }

    private void AdvanceTo(long target, TimeSpan now, Action<byte[], byte> emit)
    {
        long cursor = _expected;
        while (TryEarliest(out long next) && next < target)
        {
            RecordAbandoned(cursor, next, now);
            _sequenceQueue.Dequeue();
            Parked item = _parked[next];
            _parked.Remove(next);
            emit(item.Payload, item.Path);
            cursor = next + 1;
        }

        RecordAbandoned(cursor, target, now);
        _expected = target;
        ReleaseContiguous(emit);
    }

    private void ReleaseContiguous(Action<byte[], byte> emit)
    {
        while (TryEarliest(out long next) && next == _expected)
        {
            _sequenceQueue.Dequeue();
            Parked item = _parked[next];
            _parked.Remove(next);
            emit(item.Payload, item.Path);
            _expected++;
        }

        if (_parked.Count == 0)
        {
            _holdAnchor = default;
            return;
        }

        TimeSpan earliest = TimeSpan.MaxValue;
        foreach (Parked item in _parked.Values)
            if (item.Arrival < earliest) earliest = item.Arrival;
        _holdAnchor = earliest;
    }

    private bool TryEarliest(out long sequence)
    {
        while (_sequenceQueue.TryPeek(out long candidate, out _))
        {
            if (_parked.ContainsKey(candidate))
            {
                sequence = candidate;
                return true;
            }
            _sequenceQueue.Dequeue();
        }
        sequence = 0;
        return false;
    }

    private void RecordAbandoned(long from, long to, TimeSpan now)
    {
        if (from == to) return;
        Skipped += to - from;
        if (_lateSpan <= TimeSpan.Zero) return;

        long limit = 4L * _window;
        if (to - from > limit) from = to - limit;
        for (long seq = from; seq < to; seq++)
        {
            uint id = unchecked((uint)seq);
            _abandonedAt[id] = now;
            _abandonLog.Enqueue(id);
        }

        while (_abandonLog.Count != 0)
        {
            uint oldest = _abandonLog.Peek();
            bool retain = _abandonedAt.TryGetValue(oldest, out TimeSpan at)
                && _abandonLog.Count <= limit
                && now - at <= _lateSpan;
            if (retain) break;
            _abandonLog.Dequeue();
            _abandonedAt.Remove(oldest);
        }
    }
}
