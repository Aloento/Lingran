namespace TsubasaSharp.Protocol;

/// <summary>
/// Sequence-ordered receive staging for inner datagrams. A datagram at the next
/// expected sequence is delivered at once; datagrams ahead of a gap are parked
/// while the configured lookahead window and hold interval permit, then released
/// by abandoning gaps that did not close. Recently abandoned sequences can be
/// accepted once if they arrive inside the optional late window.
///
/// Pending datagrams live in a map keyed by a 64-bit unwrapped sequence number
/// and a min-priority queue over those keys, so ordering remains monotonic when
/// the 32-bit wire sequence wraps. The type is not thread-safe and does not own
/// a clock: callers pass timestamps explicitly.
/// </summary>
public sealed class ReorderBuffer
{
    public const int MinimumCapacity = 8;
    public const int MaximumCapacity = 1 << 20;

    private readonly struct Parked
    {
        public Parked(byte[] payload, TimeSpan arrival)
        {
            Payload = payload;
            Arrival = arrival;
        }

        public byte[] Payload { get; }
        public TimeSpan Arrival { get; }
    }

    private readonly uint _origin;
    private readonly int _window;
    private readonly TimeSpan _hold;
    private readonly Dictionary<long, Parked> _parked = new();
    private readonly PriorityQueue<long, long> _sequenceQueue = new();
    private readonly Dictionary<uint, TimeSpan> _abandonedAt = new();
    private readonly Queue<uint> _abandonLog = new();
    private long _expected;
    private TimeSpan _holdAnchor;
    private TimeSpan _lateSpan;

    /// <summary>Initializes a staging buffer whose first expected sequence is <paramref name="start"/>.</summary>
    /// <remarks>The lookahead is at least eight entries and rounded up to a power of two;
    /// values above <see cref="MaximumCapacity"/> are rejected. Hold intervals shorter than
    /// one millisecond are raised to one millisecond. Late delivery starts disabled.</remarks>
    public ReorderBuffer(uint start, int depth, TimeSpan hold)
    {
        if (depth > MaximumCapacity)
            throw new ArgumentOutOfRangeException(nameof(depth), depth, $"Reorder depth must not exceed {MaximumCapacity}.");

        int window = MinimumCapacity;
        while (window < depth) window <<= 1;

        _origin = start;
        _expected = start;
        _window = window;
        _hold = hold < TimeSpan.FromMilliseconds(1) ? TimeSpan.FromMilliseconds(1) : hold;
        _lateSpan = TimeSpan.Zero;
    }

    /// <summary>Effective lookahead window (a power of two, at least eight).</summary>
    public int Capacity => _window;

    /// <summary>Count of parked datagrams.</summary>
    public int Pending => _parked.Count;

    /// <summary>Timestamp at which a held datagram becomes eligible for gap release, or zero when empty.</summary>
    public TimeSpan Deadline => _parked.Count == 0 ? TimeSpan.Zero : _holdAnchor + _hold;

    /// <summary>Accepts one datagram and forwards any payloads that become deliverable through <paramref name="emit"/>.</summary>
    public void Push(uint seq, byte[] payload, TimeSpan now, Action<byte[]> emit)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(emit);
        PushCore(seq, payload, now, null, emit);
    }

    /// <summary>Accepts one datagram and appends deliverable payloads to <paramref name="output"/>.</summary>
    public void Push(uint seq, byte[] payload, TimeSpan now, List<byte[]> output)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(output);
        PushCore(seq, payload, now, output, null);
    }

    /// <summary>Drops gaps whose hold interval has elapsed and forwards deliverable payloads.</summary>
    public void Release(TimeSpan now, Action<byte[]> emit)
    {
        ArgumentNullException.ThrowIfNull(emit);
        ReleaseCore(now, null, emit);
    }

    /// <summary>Drops gaps whose hold interval has elapsed and appends deliverable payloads.</summary>
    public void Release(TimeSpan now, List<byte[]> output)
    {
        ArgumentNullException.ThrowIfNull(output);
        ReleaseCore(now, output, null);
    }

    /// <summary>Configures the late-arrival window; a non-positive window also forgets abandoned sequences.</summary>
    public void AcceptLate(TimeSpan window)
    {
        _lateSpan = window;
        if (window > TimeSpan.Zero) return;
        _abandonedAt.Clear();
        _abandonLog.Clear();
    }

    /// <summary>Discards pending and abandoned state while keeping the configured origin, window, hold and late span.</summary>
    public void Reset()
    {
        _expected = _origin;
        _parked.Clear();
        _sequenceQueue.Clear();
        _abandonedAt.Clear();
        _abandonLog.Clear();
        _holdAnchor = default;
    }

    private static void Deliver(byte[] payload, List<byte[]>? output, Action<byte[]>? emit)
    {
        if (output != null) output.Add(payload);
        else emit!(payload);
    }

    private void PushCore(uint seq, byte[] payload, TimeSpan now, List<byte[]>? output, Action<byte[]>? emit)
    {
        uint offset = unchecked(seq - (uint)_expected);
        if (offset == 0)
        {
            Deliver(payload, output, emit);
            _expected++;
            ReleaseContiguous(output, emit);
            return;
        }

        if (unchecked((int)offset) < 0)
        {
            if (_abandonedAt.Remove(seq, out TimeSpan abandoned)
                && now - abandoned <= _lateSpan)
                Deliver(payload, output, emit);
            return;
        }

        long position = _expected + offset;
        if (offset >= (uint)_window)
            AdvanceTo(position - _window + 1, now, output, emit);

        if (_parked.ContainsKey(position)) return;

        bool wasEmpty = _parked.Count == 0;
        _parked.Add(position, new Parked(payload, now));
        _sequenceQueue.Enqueue(position, position);
        if (wasEmpty) _holdAnchor = now;
    }

    private void ReleaseCore(TimeSpan now, List<byte[]>? output, Action<byte[]>? emit)
    {
        while (_parked.Count != 0 && now - _holdAnchor >= _hold)
        {
            if (!TryEarliest(out long first)) break;
            AdvanceTo(first, now, output, emit);
        }
    }

    private void AdvanceTo(long target, TimeSpan now, List<byte[]>? output, Action<byte[]>? emit)
    {
        long cursor = _expected;
        while (TryEarliest(out long next) && next < target)
        {
            RecordAbandoned(cursor, next, now);
            _sequenceQueue.Dequeue();
            Parked item = _parked[next];
            _parked.Remove(next);
            Deliver(item.Payload, output, emit);
            cursor = next + 1;
        }

        RecordAbandoned(cursor, target, now);
        _expected = target;
        ReleaseContiguous(output, emit);
    }

    private void ReleaseContiguous(List<byte[]>? output, Action<byte[]>? emit)
    {
        while (TryEarliest(out long next) && next == _expected)
        {
            _sequenceQueue.Dequeue();
            Parked item = _parked[next];
            _parked.Remove(next);
            Deliver(item.Payload, output, emit);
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
        if (_lateSpan <= TimeSpan.Zero || from == to) return;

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
