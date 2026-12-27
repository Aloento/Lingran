using System.Buffers.Binary;

namespace TsubasaSharp.Transport;

/// <summary>Per-path delivery, loss and round-trip measurements for one latest v2 session.</summary>
public sealed record TransportPathStatistics
{
    public byte Path { get; init; }
    public bool Enabled { get; init; }
    public bool Dead { get; init; }
    public bool HasReport { get; init; }
    public bool HasLoss { get; init; }
    public long SentPackets { get; init; }
    public long SentBytes { get; init; }
    public long ReceivedPackets { get; init; }
    public long ReceivedBytes { get; init; }
    public ulong HighestReceivedCounter { get; init; }
    public long PeerReceivedPackets { get; init; }
    public long PeerReceivedBytes { get; init; }
    public int UnansweredProbes { get; init; }
    public double? Loss { get; init; }
    public double? RttMilliseconds { get; init; }
    /// <summary>EWMA of deviations between raw RTT samples and the preceding smoothed RTT, in milliseconds.</summary>
    public double? RttVariationMilliseconds { get; init; }
    /// <summary>Current smoothed RTT above the lowest RTT seen on this path: this end's queue estimate, in milliseconds.</summary>
    public double? QueueMilliseconds { get; init; }
    /// <summary>Incoming phase-1 wire loss inferred from the highest authenticated counter and distinct packets received; before repair.</summary>
    public double? LossInbound { get; init; }
    public DateTime? LastSentAt { get; init; }
    public DateTime? LastReceivedAt { get; init; }
    public DateTime? LastReportAt { get; init; }
}

internal readonly record struct PathSendSample(ulong Number, DateTime SentAt);

internal sealed class SessionPathState
{
    public SessionPathState(int id) { Id = id; }

    public int Id;
    public bool Enabled;
    /// <summary>Disabled explicitly by the owner; incoming authenticated packets must not silently re-enable it.</summary>
    public bool OperatorDisabled;
    public bool Dead;
    public bool HasSent;
    public bool HasReceived;
    public bool HasReport;
    public bool HasLoss;
    public bool ProbeOutstanding;
    public long SentPackets, SentBytes, RecvPackets, RecvBytes, PeerPackets, PeerBytes;
    public ulong RecvHighCounter;
    /// <summary>Arrivals of the last 128 authenticated packet counters: bit 0 is RecvHighCounter, then older ones.</summary>
    public ulong RecvCame, RecvCameOlder;
    public bool HasRecvCounter;
    /// <summary>A SOURCE or REPAIR was authenticated on this path since the last report sent for it.</summary>
    public bool AlongCamePending;
    /// <summary>A PROBE was authenticated on this path since the last report sent for it (CapProbed).</summary>
    public bool ProbeCamePending;
    public int UnansweredProbes;
    public DateTime LastSendAt, LastReceiveAt, RecvHighAt, LastProbeAt, ProbeAt, LastReportAt;
    public DateTime RecvToldAt = DateTime.MinValue;
    public long RecvToldPackets, RecvToldBytes;
    public bool HasPreviousReport;
    public ulong PreviousReportNumber, PreviousReportPackets;
    public double Loss;
    public double RttMs;
    public double RttVarMs;
    public double QueueMs;
    public double MinRttMs = double.PositiveInfinity;
    public double InboundLoss;
    public ulong RecvHighNumber;
    public bool HasRttSample;
    public bool HasRttVariation;
    public bool HasQueue;
    public bool HasInboundLoss;
    public readonly Queue<PathSendSample> RecentSends = new();

    public void AddSent(ulong number, int wireLength, DateTime now)
    {
        HasSent = true;
        LastSendAt = now;
        SentPackets++;
        SentBytes += wireLength;
        RecentSends.Enqueue(new PathSendSample(number, now));
        while (RecentSends.Count > 512) RecentSends.Dequeue();
    }

    public void NoteArrival(ulong counter)
    {
        if (!HasRecvCounter)
        {
            HasRecvCounter = true;
            RecvHighCounter = counter;
            RecvCame = 1;
            RecvCameOlder = 0;
            return;
        }
        if (counter > RecvHighCounter)
        {
            ulong shift = counter - RecvHighCounter;
            if (shift >= 128) { RecvCame = 0; RecvCameOlder = 0; }
            else if (shift >= 64) { RecvCameOlder = RecvCame << (int)(shift - 64); RecvCame = 0; }
            else if (shift > 0)
            {
                RecvCameOlder = (RecvCameOlder << (int)shift) | (RecvCame >> (64 - (int)shift));
                RecvCame <<= (int)shift;
            }
            RecvCame |= 1;
            RecvHighCounter = counter;
        }
        else
        {
            ulong back = RecvHighCounter - counter;
            if (back < 64) RecvCame |= 1UL << (int)back;
            else if (back < 128) RecvCameOlder |= 1UL << (int)(back - 64);
        }
    }

    public DateTime? FindSentAt(ulong number)
    {
        foreach (PathSendSample sample in RecentSends)
            if (sample.Number == number) return sample.SentAt;
        return null;
    }

    public TransportPathStatistics Snapshot() => new()
    {
        Path = (byte)Id,
        Enabled = Enabled,
        Dead = Dead,
        HasReport = HasReport,
        HasLoss = HasLoss,
        SentPackets = SentPackets,
        SentBytes = SentBytes,
        ReceivedPackets = RecvPackets,
        ReceivedBytes = RecvBytes,
        HighestReceivedCounter = RecvHighCounter,
        PeerReceivedPackets = PeerPackets,
        PeerReceivedBytes = PeerBytes,
        UnansweredProbes = UnansweredProbes,
        Loss = HasLoss ? Loss : null,
        RttMilliseconds = HasReport ? RttMs : null,
        RttVariationMilliseconds = HasRttVariation ? RttVarMs : null,
        QueueMilliseconds = HasQueue ? QueueMs : null,
        LossInbound = HasInboundLoss ? InboundLoss : null,
        LastSentAt = HasSent ? LastSendAt : null,
        LastReceivedAt = HasReceived ? LastReceiveAt : null,
        LastReportAt = HasReport ? LastReportAt : null,
    };
}

/// <summary>
/// Latest-16-path receive accounting and send-side path choice. The peer's FieldReport values
/// drive loss/RTT estimates; unmeasured and idle paths are probed with FlagWant keepalives;
/// paths that miss their probe timeout are avoided until a report succeeds again.
/// </summary>
internal sealed class SessionPaths
{
    public const uint ReportEveryMicros = 250_000;
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan ProbeNew = TimeSpan.FromMilliseconds(100);
    private static readonly TimeSpan ProbeIdle = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan BusyFor = TimeSpan.FromMilliseconds(100);
    // A path that is being sent on is expected to keep answering with reports. Once its
    // authenticated answers have been absent for two nominal report intervals, ask it a
    // question even though data is still flowing; busy traffic must not suppress probes.
    private static readonly TimeSpan ReportStaleAfter = TimeSpan.FromMilliseconds(500);
    private const double LossMarginAbs = 0.02;
    private const double LossMarginRel = 0.25;
    private const double RttStayMilliseconds = 25;

    private readonly SessionPathState[] _states = Enumerable.Range(0, PacketLayer.MaxPaths).Select(i => new SessionPathState(i)).ToArray();
    private readonly List<byte> _wanted = new();
    private int _cursor;
    private int _apartPath = -1;
    private bool _alone;
    private int _preferredPath = -1;

    public SessionPaths() { _states[0].Enabled = true; }

    public SessionPathState this[int path] => _states[path];
    public bool IsEnabled(int path) => (uint)path < PacketLayer.MaxPaths && _states[path].Enabled;
    public bool AnyEnabled
    {
        get
        {
            for (int i = 0; i < _states.Length; i++) if (_states[i].Enabled) return true;
            return false;
        }
    }
    public byte? PreferredPath => _preferredPath >= 0 ? (byte)_preferredPath : null;

    public void SetPreferred(byte? path)
    {
        if (path is byte p && p >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path));
        _preferredPath = path.HasValue ? path.Value : -1;
    }

    /// <summary>Marks one path as apart (for example fake-TCP under TCP headers). Alone selects it exclusively; otherwise it is excluded from the other paths.</summary>
    public void SetApart(byte? path)
    {
        if (path is byte p && p >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path));
        _apartPath = path.HasValue ? path.Value : -1;
    }

    public void SetAlone(bool alone) => _alone = alone;

    public bool Enable(byte path)
    {
        if (path >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path));
        SessionPathState state = _states[path];
        bool changed = !state.Enabled || state.OperatorDisabled;
        if (!changed) return false;
        state.OperatorDisabled = false;
        state.Enabled = true;
        state.Dead = false;
        state.ProbeOutstanding = false;
        state.UnansweredProbes = 0;
        state.LastProbeAt = DateTime.MinValue;
        return true;
    }

    public bool Disable(byte path)
    {
        if (path >= PacketLayer.MaxPaths) return false;
        SessionPathState state = _states[path];
        if (!state.Enabled && state.OperatorDisabled) return false;
        state.Enabled = false;
        state.OperatorDisabled = true;
        state.ProbeOutstanding = false;
        _wanted.Remove(path);
        return true;
    }

    public void NoteSent(byte path, ulong number, int wireLength, DateTime now, bool rotate = true)
    {
        SessionPathState state = _states[path];
        state.AddSent(number, wireLength, now);
        if (rotate) _cursor = path;
    }

    public void NoteAuthenticated(byte path, DateTime now)
    {
        SessionPathState state = _states[path];
        if (!state.Enabled && !state.OperatorDisabled) Enable(path);
        state.Dead = false;
        state.ProbeOutstanding = false;
        state.LastReceiveAt = now;
        state.HasReceived = true;
    }

    public void NoteReceived(byte path, ulong counter, int wireLength, DateTime now)
    {
        SessionPathState state = _states[path];
        NoteAuthenticated(path, now);
        state.LastReceiveAt = now;
        state.RecvPackets++;
        bool newer = !state.HasRecvCounter || counter > state.RecvHighCounter;
        state.NoteArrival(counter);
        if (newer) state.RecvHighAt = now;
        ulong number = counter & PacketLayer.NumberMask;
        if (!state.HasInboundLoss || number > state.RecvHighNumber) state.RecvHighNumber = number;
        // Phase-1 numbers start at zero on every path and cover every authenticated datagram.
        // Reports can arrive out of order; the highest number still gives the prefix size.
        double expected = state.RecvHighNumber + 1.0;
        state.InboundLoss = Math.Clamp(1.0 - state.RecvPackets / expected, 0.0, 1.0);
        state.HasInboundLoss = true;
        state.RecvBytes += wireLength;
    }

    public void MarkWant(byte path)
    {
        if ((uint)path >= PacketLayer.MaxPaths || !_states[path].Enabled) return;
        if (!_wanted.Contains(path)) _wanted.Add(path);
    }

    public bool IsPeriodicReportDue(byte path, DateTime now, uint everyMicros)
    {
        if (everyMicros == 0) return false;
        SessionPathState state = _states[path];
        if (!state.HasReceived || state.RecvToldAt == DateTime.MinValue) return true;
        TimeSpan since = now - state.RecvToldAt;
        if (since < TimeSpan.FromTicks(everyMicros * 10)) return false;
        return since >= ProbeNew || state.RecvBytes - state.RecvToldBytes >= 3200;
    }

    public List<byte> TakeWanted()
    {
        var result = new List<byte>(_wanted.Count);
        foreach (byte path in _wanted)
            if (_states[path].Enabled) result.Add(path);
        _wanted.Clear();
        return result;
    }

    public void NoteReportSent(byte path, DateTime now)
    {
        SessionPathState state = _states[path];
        state.RecvToldAt = now;
        state.RecvToldPackets = state.RecvPackets;
        state.RecvToldBytes = state.RecvBytes;
        state.AlongCamePending = false;
        state.ProbeCamePending = false;
    }

    public void NoteReportReceived(FieldReport report, DateTime now)
    {
        SessionPathState state = _states[report.Path];
        NoteAuthenticated(report.Path, now);
        state.HasReport = true;
        state.LastReportAt = now;
        state.PeerPackets = (long)Math.Min(report.Packets, long.MaxValue);
        state.PeerBytes = (long)Math.Min(report.Bytes, long.MaxValue);

        if ((report.Counter >> 63) == 0) return;
        ulong number = report.Counter & PacketLayer.NumberMask;
        DateTime? sentAt = state.FindSentAt(number);
        if (sentAt.HasValue)
        {
            TimeSpan sample = now - sentAt.Value - TimeSpan.FromTicks((long)report.HoldMicros * 10);
            if (sample >= TimeSpan.Zero)
            {
                double milliseconds = Math.Min(sample.TotalMilliseconds, 60_000);
                if (state.HasRttSample)
                {
                    double deviation = milliseconds - state.RttMs;
                    state.RttVarMs = state.RttVarMs * 0.75 + deviation * deviation * 0.25;
                    state.HasRttVariation = true;
                    state.RttMs = state.RttMs * 0.75 + milliseconds * 0.25;
                }
                else
                {
                    state.RttMs = milliseconds;
                    state.HasRttSample = true;
                }
                if (milliseconds < state.MinRttMs) state.MinRttMs = milliseconds;
                state.QueueMs = Math.Max(0.0, state.RttMs - state.MinRttMs);
                state.HasQueue = true;
            }
        }

        if (state.HasPreviousReport && number > state.PreviousReportNumber && report.Packets >= state.PreviousReportPackets)
        {
            double expected = number - state.PreviousReportNumber;
            double delivered = report.Packets - state.PreviousReportPackets;
            double loss = Math.Clamp(1.0 - delivered / expected, 0.0, 1.0);
            state.Loss = state.HasLoss ? state.Loss * 0.5 + loss * 0.5 : loss;
            state.HasLoss = true;
        }
        else if (!state.HasPreviousReport)
        {
            // The first report already gives the peer's highest received number and delivered
            // packet count on this path. Estimate loss from them even for a fresh path whose
            // first probe is number zero; otherwise a new carrier could never become eligible.
            double expected = (double)number + 1;
            if (report.Packets <= (ulong)expected)
            {
                state.Loss = Math.Clamp(1.0 - report.Packets / expected, 0.0, 1.0);
                state.HasLoss = true;
            }
        }
        if (!state.HasPreviousReport || number >= state.PreviousReportNumber)
        {
            state.HasPreviousReport = true;
            state.PreviousReportNumber = number;
            state.PreviousReportPackets = report.Packets;
        }
    }

    /// <summary>Chooses the path for the next outgoing phase-1 datagram.</summary>
    public byte Pick(DateTime now)
    {
        if (_preferredPath >= 0)
        {
            SessionPathState preferred = _states[_preferredPath];
            if (preferred.Enabled && !preferred.Dead) return (byte)_preferredPath;
        }
        int apart = _apartPath;
        if (apart >= 0)
        {
            SessionPathState separate = _states[apart];
            bool separateUsable = separate.Enabled && !separate.Dead;
            if (separateUsable)
            {
                bool otherLive = false;
                for (int i = 0; i < _states.Length; i++)
                    if (i != apart && _states[i].Enabled && !_states[i].Dead) { otherLive = true; break; }
                if (_alone || !otherLive) return (byte)apart;
            }
        }
        int known = 0;
        double bestLoss = double.MaxValue;
        for (int i = 0; i < _states.Length; i++)
        {
            if (i == apart) continue;
            SessionPathState state = _states[i];
            if (!state.Enabled || state.Dead || !state.HasReport || !state.HasLoss) continue;
            known++;
            if (state.Loss < bestLoss) bestLoss = state.Loss;
        }
        if (known > 0)
        {
            double lossLimit = bestLoss + Math.Max(LossMarginAbs, bestLoss * LossMarginRel);
            double minRtt = double.MaxValue;
            for (int i = 0; i < _states.Length; i++)
            {
                if (i == apart) continue;
                SessionPathState state = _states[i];
                if (!state.Enabled || state.Dead || !state.HasReport || !state.HasLoss || state.Loss > lossLimit) continue;
                if (state.RttMs < minRtt) minRtt = state.RttMs;
            }
            double rttLimit = minRtt + RttStayMilliseconds;
            for (int i = 1; i <= PacketLayer.MaxPaths; i++)
            {
                int candidate = (_cursor + i) % PacketLayer.MaxPaths;
                SessionPathState state = _states[candidate];
                if (candidate == apart) continue;
                if (!state.Enabled || state.Dead || !state.HasReport || !state.HasLoss) continue;
                if (state.Loss > lossLimit || state.RttMs > rttLimit) continue;
                _cursor = candidate;
                return (byte)candidate;
            }
            for (int i = 1; i <= PacketLayer.MaxPaths; i++)
            {
                int candidate = (_cursor + i) % PacketLayer.MaxPaths;
                SessionPathState state = _states[candidate];
                if (candidate == apart) continue;
                if (!state.Enabled || state.Dead || !state.HasReport || !state.HasLoss) continue;
                _cursor = candidate;
                return (byte)candidate;
            }
        }
        if (apart != 0 && _states[0].Enabled && !_states[0].Dead) return 0;
        for (int i = 0; i < _states.Length; i++)
            if (i != apart && _states[i].Enabled && !_states[i].Dead) return (byte)i;
        if (_states[0].Enabled) return 0;
        for (int i = 0; i < _states.Length; i++) if (_states[i].Enabled) return (byte)i;
        return 0;
    }

    /// <summary>Marks probe timeouts and returns enabled paths that should get a FlagWant keepalive now.</summary>
    public List<byte> CollectProbes(DateTime now)
    {
        var due = new List<byte>();
        for (int i = 0; i < _states.Length; i++)
        {
            SessionPathState state = _states[i];
            if (!state.Enabled) continue;
            if (state.ProbeOutstanding)
            {
                if (now - state.ProbeAt >= ProbeTimeout)
                {
                    state.ProbeOutstanding = false;
                    state.Dead = true;
                    state.UnansweredProbes++;
                }
                else continue;
                if (now - state.LastProbeAt < ProbeTimeout) continue;
            }
            bool busy = state.HasReport && !state.Dead && state.HasSent && now - state.LastSendAt < BusyFor;
            bool staleWhileBusy = busy && now - state.LastReceiveAt >= ReportStaleAfter;
            if (busy && !staleWhileBusy) continue;
            TimeSpan interval;
            if (!state.HasReport) interval = ProbeNew;
            else if (state.Dead) interval = ProbeTimeout;
            else interval = ProbeIdle;
            // Traffic still going out is a question of its own: do not wait for the idle
            // probe cadence when a peer that used to report has gone quiet.
            if (!staleWhileBusy && state.LastProbeAt != DateTime.MinValue && now - state.LastProbeAt < interval) continue;
            state.ProbeOutstanding = true;
            state.ProbeAt = now;
            state.LastProbeAt = now;
            due.Add((byte)i);
        }
        return due;
    }

    public IReadOnlyList<TransportPathStatistics> Snapshot()
    {
        var result = new List<TransportPathStatistics>();
        for (int i = 0; i < _states.Length; i++)
            if (_states[i].Enabled || _states[i].SentPackets > 0 || _states[i].RecvPackets > 0)
                result.Add(_states[i].Snapshot());
        return result;
    }
}
