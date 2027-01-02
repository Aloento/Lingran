using System.Buffers.Binary;

namespace Lingran.FastTcp.Appearance;

/// <summary>
/// Bounded in-memory replay cache for SYN admission tokens. A token tag may be accepted once within its validity
/// horizon (three token slots plus a two-second grace window, covering the +/- one slot verification tolerance).
/// SYN retransmissions for a flow that is still pending are handled by the appearance server before this guard is
/// consulted, so they continue to receive the identical SYN-ACK.
/// </summary>
public sealed class FastTcpSynReplayGuard
{
    private const int TagLength = FastTcpSynToken.TagBytes;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _lifetime;
    private readonly int _maxEntries;
    private readonly object _gate = new();
    private readonly Dictionary<ulong, long> _seenUntilUtcTicks = new();
    private long _accepted;
    private long _rejected;
    private long _evictedExpired;
    private long _evictedCapacity;

    public FastTcpSynReplayGuard(TimeProvider? timeProvider = null, int tokenSlotSeconds = FastTcpSynToken.DefaultSlotSeconds, int maxEntries = 8192)
    {
        if (tokenSlotSeconds is < 1 or > 3600) throw new ArgumentOutOfRangeException(nameof(tokenSlotSeconds));
        if (maxEntries < 1) throw new ArgumentOutOfRangeException(nameof(maxEntries));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _lifetime = TimeSpan.FromSeconds((tokenSlotSeconds * 3L) + 2L);
        _maxEntries = maxEntries;
    }

    public TimeSpan Lifetime => _lifetime;
    public int Count { get { lock (_gate) { PruneLocked(NowUtcTicks()); return _seenUntilUtcTicks.Count; } } }
    public long AcceptedCount => Interlocked.Read(ref _accepted);
    public long RejectedCount => Interlocked.Read(ref _rejected);
    public long EvictedExpiredCount => Interlocked.Read(ref _evictedExpired);
    public long EvictedCapacityCount => Interlocked.Read(ref _evictedCapacity);

    /// <summary>Accepts and records a token tag once; returns false for a replay or a malformed tag.</summary>
    public bool TryAccept(ReadOnlySpan<byte> tokenTag)
    {
        if (tokenTag.Length != TagLength) return false;
        ulong tag = BinaryPrimitives.ReadUInt64BigEndian(tokenTag);
        long now = NowUtcTicks();
        lock (_gate)
        {
            PruneLocked(now);
            if (_seenUntilUtcTicks.TryGetValue(tag, out long until) && until > now)
            {
                Interlocked.Increment(ref _rejected);
                return false;
            }
            if (_seenUntilUtcTicks.Count >= _maxEntries)
            {
                ulong oldestTag = 0;
                long oldestUntil = long.MaxValue;
                foreach (KeyValuePair<ulong, long> entry in _seenUntilUtcTicks)
                {
                    if (entry.Value < oldestUntil) { oldestUntil = entry.Value; oldestTag = entry.Key; }
                }
                if (_seenUntilUtcTicks.Remove(oldestTag)) Interlocked.Increment(ref _evictedCapacity);
            }
            _seenUntilUtcTicks[tag] = now + _lifetime.Ticks;
            Interlocked.Increment(ref _accepted);
            return true;
        }
    }

    private long NowUtcTicks() => _timeProvider.GetUtcNow().UtcTicks;

    private void PruneLocked(long now)
    {
        if (_seenUntilUtcTicks.Count == 0) return;
        List<ulong>? expired = null;
        foreach (KeyValuePair<ulong, long> entry in _seenUntilUtcTicks)
        {
            if (entry.Value <= now) (expired ??= []).Add(entry.Key);
        }
        if (expired is null) return;
        foreach (ulong key in expired)
        {
            if (_seenUntilUtcTicks.Remove(key)) Interlocked.Increment(ref _evictedExpired);
        }
    }
}
