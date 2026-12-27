using System;

namespace TsubasaSharp.Transport;

/// <summary>Bounded per-path send history that watches cumulative receiver reports for loss concentrated at the longest datagrams.</summary>
internal sealed class PathMtuLossObserver
{
    private const int RingSize = 512;

    private struct SentEntry
    {
        public bool Set;
        public ulong Counter;
        public int Bytes;
    }

    private sealed class PathState
    {
        public SentEntry[]? Ring;
        public readonly CongestionLengthTracker Lengths = new();
        public CongestionAck Last;
        public bool HaveLast;
        public ulong Late;
    }

    private readonly PathState?[] _paths = new PathState?[PacketLayer.MaxPaths];

    /// <summary>Records a sent phase-one datagram, including probes and filler frames.</summary>
    public void OnSend(int path, ulong counter, int wireBytes)
    {
        if ((uint)path >= PacketLayer.MaxPaths) return;
        PathState state = _paths[path] ??= new PathState();
        state.Ring ??= new SentEntry[RingSize];
        int index = (int)(counter & (RingSize - 1));
        state.Ring[index] = new SentEntry { Set = true, Counter = counter, Bytes = Math.Clamp(wireBytes, 0, ushort.MaxValue) };
    }

    /// <summary>Consumes one receiver report and returns a vanished length in bytes, or zero.</summary>
    public int OnAck(CongestionAck ack, int path, DateTime now)
    {
        _ = now;
        if ((uint)path >= PacketLayer.MaxPaths) return 0;
        PathState? state = _paths[path];
        if (state?.Ring == null) return 0;
        if (!state.HaveLast)
        {
            state.Last = ack;
            state.HaveLast = true;
            return 0;
        }
        if (ack.Bytes < state.Last.Bytes || ack.Packets < state.Last.Packets || ack.Number < state.Last.Number)
            return 0;
        ulong from = state.Last.Number;
        ulong to = ack.Number;
        ulong sent = to - from;
        if (sent == 0)
        {
            state.Last = ack;
            return 0;
        }
        ulong owed = state.Late;
        ulong delivered = ack.Packets - state.Last.Packets;
        ulong got = delivered + owed;
        if (got < delivered) got = ulong.MaxValue;
        ulong arrived = Math.Min(got, sent);
        state.Late = got - arrived;
        if (sent > RingSize) from = to - RingSize;
        ulong baseCounter = unchecked(ack.Counter - ack.Number);
        ulong known = 0;
        long bytes = 0;
        for (ulong n = from + 1; n <= to; n++)
        {
            ulong counter = unchecked(baseCounter + n);
            SentEntry item = state.Ring[(int)(counter & (RingSize - 1))];
            if (!item.Set || item.Counter != counter) continue;
            known++;
            bytes += item.Bytes;
            state.Lengths.Add(item.Bytes, early: false);
        }
        ulong byteDelta = Math.Min(ack.Bytes - state.Last.Bytes, (ulong)long.MaxValue);
        long lostBytes = bytes - (long)byteDelta;
        int lost = -1;
        if (known == sent && owed == 0)
        {
            if (got <= sent) lost = (int)Math.Min(sent - got, int.MaxValue);
            else if (got == sent + 1 && lostBytes < 0) state.Lengths.Came((int)Math.Min(int.MaxValue, -lostBytes));
        }
        int vanished = state.Lengths.Judge(lost, (int)Math.Clamp(lostBytes, int.MinValue, int.MaxValue));
        state.Last = ack;
        return vanished;
    }
}
