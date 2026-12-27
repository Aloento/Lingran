using System.Buffers.Binary;

namespace TsubasaSharp.Transport;

/// <summary>One CapAlong REPAIR ready for a REPAIR frame.</summary>
internal sealed class AlongRepairItem
{
    public ushort Last { get; init; }
    public ushort How { get; init; }
    public byte[] Coded { get; init; } = [];
}

/// <summary>The CapAlong linear-code geometry shared by sender and receiver.</summary>
internal static class AlongFecCodec
{
    public static int Reach(int v)
    {
        if (v < 0 || v > 63) throw new ArgumentOutOfRangeException(nameof(v));
        return v < 16 ? v : (8 + v % 8) << (v / 8 - 1);
    }

    public static int EncodeReach(int desired)
    {
        if (desired < 1) desired = 1;
        if (desired > 960) desired = 960;
        for (int v = 1; v < 64; v++) if (Reach(v) >= desired) return v;
        return 63;
    }

    public static ushort MakeHow(int reachV, int turns, int distinct)
        => (ushort)(((reachV & 0x3f) << 10) | ((turns & 7) << 7) | (distinct & 0x7f));

    /// <summary>Newest-first source offsets and their nonzero coefficients, exactly as the protocol's mixture stream selects them.</summary>
    public static (int[] Offsets, byte[] Coefficients) Select(ushort last, ushort how)
    {
        int v = how >> 10;
        int t = (how >> 7) & 7;
        int k = Reach(v);
        int newest = Math.Min(k, 32);
        int turnSize = 1 << t;
        int turns = k > 32 ? (k - 32) / turnSize : 0;
        int[] offsets = new int[newest + turns];
        for (int i = 0; i < newest; i++) offsets[i] = i;
        byte[] prng = Bytes(last, how, newest + turns);
        for (int turn = 0; turn < turns; turn++)
            offsets[newest + turn] = 32 + turn * turnSize + ((int)prng[newest + turn] >> (8 - t));
        byte[] coefficients = new byte[newest + turns];
        for (int i = 0; i < coefficients.Length; i++)
            coefficients[i] = prng[i] == 0 ? (byte)1 : prng[i];
        return (offsets, coefficients);
    }

    private static byte[] Bytes(ushort last, ushort how, int count)
    {
        var result = new byte[count];
        unchecked
        {
            ulong z = ((ulong)last << 32) | how;
            z = (z ^ (z >> 33)) * 0xff51afd7ed558ccdUL;
            z = (z ^ (z >> 33)) * 0xc4ceb9fe1a85ec53UL;
            z ^= z >> 33;
            ulong x = (ulong)(uint)z * 0x9e3779b97f4a7c15UL;
            for (int at = 0; at < count; at += 8)
            {
                x += 0x9e3779b97f4a7c15UL;
                ulong y = x;
                y = (y ^ (y >> 30)) * 0xbf58476d1ce4e5b9UL;
                y = (y ^ (y >> 27)) * 0x94d049bb133111ebUL;
                y ^= y >> 31;
                for (int b = 0; b < 8 && at + b < count; b++) result[at + b] = (byte)(y >> (8 * b));
            }
        }
        return result;
    }
}

/// <summary>
/// CapAlong sender: keeps numbered source frames for a short while, emits combinations
/// of the recent window and answers the receiver's bounded NACK requests. The old
/// generation/FEC options belong to the pre-CapAlong protocol and are deliberately unused.
/// </summary>
internal sealed class AlongFecSender
{
    private sealed class SourceRecord
    {
        public required uint Number;
        public required byte[] Frame;
        public required DateTime At;
    }

    private sealed class SentRecord
    {
        public required byte Path;
        public required ulong Counter;
        public bool Evaluated;
    }

    private readonly Dictionary<uint, SourceRecord> _sources = new();
    private readonly Queue<uint> _sourceOrder = new();
    private readonly List<SentRecord> _sent = new();
    private readonly Queue<bool> _observations = new();
    private readonly HashSet<ushort> _answered = new();
    private readonly Queue<ushort> _answeredOrder = new();
    private uint _nextSource;
    private uint _newest;
    private bool _hasSource;
    private int _distinct;
    private int _sourceCount;
    private double _repairCredit;
    private int _observed;
    private int _observedMissing;

    public int Observed => _observed;
    public double EstimatedLoss => _observed == 0 ? 0.0 : (double)_observedMissing / _observed;
    public int RetainedSources => _sources.Count;

    public List<AlongRepairItem> AddSource(byte[] innerFrame, DateTime now, out uint number)
    {
        Expire(now);
        number = _nextSource & 0xFFFFFFu;
        _nextSource = (_nextSource + 1) & 0xFFFFFFu;
        var record = new SourceRecord { Number = number, Frame = innerFrame, At = now };
        _sources[number] = record;
        _sourceOrder.Enqueue(number);
        _newest = number;
        _hasSource = true;
        _sourceCount++;
        _repairCredit += RepairRate();
        return GenerateCredit(now, 1);
    }

    /// <summary>
    /// Repairs per source from the observed FEC loss plus a one-sided margin. Small
    /// samples use a cautious prior; long clean runs spend almost no wire on repairs.
    /// The receiver's NACKs recover anything that this smooth budget misses.
    /// </summary>
    private double RepairRate()
    {
        if (_observed < 16)
            return Math.Min(1.0, 0.25 + 0.5 * EstimatedLoss);
        double loss = EstimatedLoss;
        if (loss == 0 && _observed >= 64) return 0.002;
        double margin = 1.25 * Math.Sqrt(loss * (1.0 - loss) / _observed);
        return Math.Clamp(loss + margin + 0.005, 0.005, 1.0);
    }

    /// <summary>Records the packet that carried a SOURCE or REPAIR so a came bitmap can score it.</summary>
    public void NoteFrameSent(byte path, ulong number)
    {
        if (_sent.Count >= 512) _sent.RemoveRange(0, 256);
        _sent.Add(new SentRecord { Path = path, Counter = (1UL << 63) | ((ulong)path << 56) | (number & PacketLayer.NumberMask) });
    }

    /// <summary>Uses the came bitmaps to estimate loss and immediately tops up recent windows when new losses are seen.</summary>
    public List<AlongRepairItem> ObserveReport(FieldReport report, DateTime now)
    {
        int newlyMissing = 0;
        int newlyEvaluated = 0;
        foreach (SentRecord record in _sent)
        {
            if (record.Evaluated || record.Path != report.Path || record.Counter > report.Counter) continue;
            ulong back = report.Counter - record.Counter;
            if (back >= 128) { record.Evaluated = true; continue; }
            bool arrived = report.HasCame && ((back < 64 ? report.Came : report.CameOlder) & (1UL << (int)(back & 63))) != 0;
            record.Evaluated = true;
            newlyEvaluated++;
            if (!arrived) newlyMissing++;
            _observations.Enqueue(arrived);
            _observed++;
            if (!arrived) _observedMissing++;
            if (_observations.Count > 512)
            {
                bool old = _observations.Dequeue();
                _observed--;
                if (!old) _observedMissing--;
            }
        }
        _sent.RemoveAll(static r => r.Evaluated);
        if (newlyEvaluated == 0) return new List<AlongRepairItem>();
        // A bad report gets a quick top-up, but bounded: do not answer queue loss
        // with an unbounded repair burst that would deepen the queue.
        _repairCredit += Math.Min(newlyMissing, 16);
        return newlyMissing > 0 ? GenerateCredit(now, 32) : new List<AlongRepairItem>();
    }

    private List<AlongRepairItem> GenerateCredit(DateTime now, int limit)
    {
        var result = new List<AlongRepairItem>();
        while (_repairCredit >= 1.0 && result.Count < limit && _hasSource)
        {
            _repairCredit -= 1.0;
            AlongRepairItem? item = Generate(_newest, DesiredReach(now), now);
            if (item == null) break;
            result.Add(item);
        }
        if (_repairCredit > 4.0) _repairCredit = 4.0;
        return result;
    }

    private int DesiredReach(DateTime now)
    {
        int count = 0;
        foreach (SourceRecord source in _sources.Values)
            if ((now - source.At).TotalMilliseconds <= 60.0) count++;
        return Math.Clamp(count, 1, 960);
    }

    private AlongRepairItem? Generate(uint last, int desiredReach, DateTime now)
    {
        int v = AlongFecCodec.EncodeReach(desiredReach);
        int distinct = _distinct;
        _distinct = (_distinct + 1) & 0x7f;
        ushort how = AlongFecCodec.MakeHow(v, 0, distinct);
        ushort lastLow = (ushort)last;
        (int[] offsets, byte[] coefficients) = AlongFecCodec.Select(lastLow, how);
        var included = new List<(byte[] Frame, byte Coefficient)>();
        int maxLength = 0;
        for (int i = 0; i < offsets.Length; i++)
        {
            long number = (long)last - offsets[i];
            if (number < 0 || !_sources.TryGetValue((uint)number, out SourceRecord? source)) continue;
            included.Add((source.Frame, coefficients[i]));
            if (source.Frame.Length > maxLength) maxLength = source.Frame.Length;
        }
        if (included.Count == 0 || maxLength > ushort.MaxValue - 2) return null;
        int e = 2 + maxLength;
        var coded = new byte[e];
        foreach (var (frame, coefficient) in included)
        {
            var symbol = new byte[e];
            BinaryPrimitives.WriteUInt16BigEndian(symbol, (ushort)frame.Length);
            frame.CopyTo(symbol.AsSpan(2));
            Gf256.XorScaled(coded, symbol, coefficient);
        }
        return new AlongRepairItem { Last = lastLow, How = how, Coded = coded };
    }

    /// <summary>Answers each request id once; a receiver retransmits its request, not its id.</summary>
    public List<AlongRepairItem> AnswerNack(IReadOnlyList<AlongNackEntry> entries, DateTime now)
    {
        var result = new List<AlongRepairItem>();
        foreach (AlongNackEntry entry in entries)
        {
            if (!_answered.Add(entry.Generation)) continue;
            _answeredOrder.Enqueue(entry.Generation);
            while (_answeredOrder.Count > 512) _answered.Remove(_answeredOrder.Dequeue());
            if (!_hasSource) continue;
            uint end = PacketLayer.ReconstructLowBits(_newest, entry.End, 16);
            if (end > _newest) continue;
            int desired = Math.Clamp((int)entry.Have, 1, 960);
            desired = Math.Min(desired, (int)Math.Min((ulong)end + 1UL, 960UL));
            int answers = Math.Clamp((int)entry.Try, 1, 32);
            for (int i = 0; i < answers; i++)
            {
                AlongRepairItem? item = Generate(end, desired, now);
                if (item != null) result.Add(item);
            }
        }
        return result;
    }

    public void Tick(DateTime now) => Expire(now);

    private void Expire(DateTime now)
    {
        while (_sourceOrder.Count > 0 && (_sourceOrder.Count > 1024 ||
            (_sourceOrder.Count > 1 && (now - _sources[_sourceOrder.Peek()].At).TotalSeconds > 5.0)))
        {
            uint number = _sourceOrder.Dequeue();
            _sources.Remove(number);
        }
    }
}

/// <summary>
/// CapAlong receiver: delivers numbered sources once, solves repair equations for missing
/// sources, and asks for bounded source ranges it still cannot solve. Every request is sent
/// twice and new request ids are generated for later attempts.
/// </summary>
internal sealed class AlongFecReceiver
{
    private sealed class SourceRecord
    {
        public required byte[] Frame;
        public required DateTime At;
    }

    private sealed class RepairRecord
    {
        public required ushort LastLow;
        public required ushort How;
        public required byte[] Coded;
        public required DateTime At;
    }

    private sealed class NackRound
    {
        public required List<AlongNackEntry> Entries;
        public int Sends;
        public DateTime LastSentAt;
        public DateTime NextRoundAt;
    }

    private readonly Dictionary<uint, SourceRecord> _sources = new();
    private readonly Queue<uint> _sourceOrder = new();
    private readonly List<RepairRecord> _repairs = new();
    private uint _highest;
    private bool _hasHighest;
    private ushort _nextRequestId = 1;
    private NackRound? _round;
    private DateTime _missingSince = DateTime.MinValue;

    public int PendingRepairs => _repairs.Count;
    public int MissingRequestCount => _round?.Entries.Count ?? 0;

    public uint ResolveSourceNumber(uint encoded)
    {
        uint number = _hasHighest ? PacketLayer.ReconstructLowBits(_highest, encoded, 24) : encoded & 0xFFFFFFu;
        if (!_hasHighest || number > _highest) _highest = number;
        _hasHighest = true;
        return number;
    }

    private uint ResolveRepairLast(ushort low) => _hasHighest ? PacketLayer.ReconstructLowBits(_highest, low, 16) : low;

    public void HandleSource(uint number, byte[] frame, DateTime now, Action<byte[]> deliver)
    {
        if (_sources.ContainsKey(number)) return;
        AddSource(number, frame, now);
        deliver(frame);
        TryRecover(now, deliver);
    }

    private void AddSource(uint number, byte[] frame, DateTime now)
    {
        _sources[number] = new SourceRecord { Frame = frame, At = now };
        _sourceOrder.Enqueue(number);
        if (!_hasHighest || number > _highest) _highest = number;
        _hasHighest = true;
        while (_sourceOrder.Count > 1200)
        {
            uint old = _sourceOrder.Dequeue();
            _sources.Remove(old);
        }
    }

    public void HandleRepair(ushort last, ushort how, byte[] coded, DateTime now, Action<byte[]> deliver)
    {
        _repairs.Add(new RepairRecord { LastLow = last, How = how, Coded = coded, At = now });
        if (_repairs.Count > 320) _repairs.RemoveRange(0, _repairs.Count - 320);
        TryRecover(now, deliver);
        if (_missingSince == DateTime.MinValue && CollectMissing().Count > 0) _missingSince = now;
    }

    private List<(uint Seq, byte Coefficient)> Selection(RepairRecord repair)
    {
        uint last = ResolveRepairLast(repair.LastLow);
        (int[] offsets, byte[] coefficients) = AlongFecCodec.Select(repair.LastLow, repair.How);
        var selected = new List<(uint, byte)>(offsets.Length);
        for (int i = 0; i < offsets.Length; i++)
        {
            long seq = (long)last - offsets[i];
            if (seq >= 0) selected.Add(((uint)seq, coefficients[i]));
        }
        return selected;
    }

    private void PruneSolvedRepairs()
    {
        for (int i = _repairs.Count - 1; i >= 0; i--)
        {
            bool allKnown = true;
            foreach (var (seq, _) in Selection(_repairs[i])) if (!_sources.ContainsKey(seq)) { allKnown = false; break; }
            if (allKnown) _repairs.RemoveAt(i);
        }
    }

    private void TryRecover(DateTime now, Action<byte[]> deliver)
    {
        PruneSolvedRepairs();
        bool progress = true;
        while (progress && _repairs.Count > 0)
        {
            progress = false;
            var unknown = new HashSet<uint>();
            var selections = new List<(RepairRecord Record, List<(uint Seq, byte Coefficient)> Selected)>();
            foreach (RepairRecord repair in _repairs)
            {
                var selected = Selection(repair);
                selections.Add((repair, selected));
                foreach (var (seq, _) in selected) if (!_sources.ContainsKey(seq)) unknown.Add(seq);
            }
            if (unknown.Count == 0 || unknown.Count > 256) break;
            var columns = new Dictionary<uint, int>();
            foreach (uint seq in unknown) columns[seq] = columns.Count;
            int n = unknown.Count;
            int e = 2;
            foreach (RepairRecord repair in _repairs) if (repair.Coded.Length > e) e = repair.Coded.Length;
            foreach (var (_, selected) in selections)
                foreach (var (seq, _) in selected)
                    if (_sources.TryGetValue(seq, out SourceRecord? source)) e = Math.Max(e, 2 + source.Frame.Length);
            var prepared = new List<(byte[] Row, byte[] Right)>();
            foreach (var (repair, selected) in selections)
            {
                var row = new byte[n];
                var right = new byte[e];
                if (repair.Coded.Length > 0) repair.Coded.CopyTo(right, 0);
                foreach (var (seq, coefficient) in selected)
                {
                    if (!_sources.TryGetValue(seq, out SourceRecord? source))
                    {
                        row[columns[seq]] ^= coefficient;
                        continue;
                    }
                    int symbolLength = 2 + source.Frame.Length;
                    var symbol = new byte[symbolLength];
                    BinaryPrimitives.WriteUInt16BigEndian(symbol, (ushort)source.Frame.Length);
                    source.Frame.CopyTo(symbol.AsSpan(2));
                    Gf256.XorScaled(right, symbol, coefficient);
                }
                prepared.Add((row, right));
            }
            if (!SolveRows(prepared, n, e, out byte[][]? solution) || solution == null) break;
            foreach (var (seq, column) in columns)
            {
                byte[] symbol = solution[column];
                if (symbol.Length < 2) continue;
                int length = BinaryPrimitives.ReadUInt16BigEndian(symbol);
                if (length <= 0 || length > symbol.Length - 2) continue;
                byte[] frame = symbol.AsSpan(2, length).ToArray();
                AddSource(seq, frame, now);
                deliver(frame);
                progress = true;
            }
            PruneSolvedRepairs();
        }
    }

    private static bool SolveRows(List<(byte[] Row, byte[] Right)> rows, int columns, int width, out byte[][]? solution)
    {
        solution = null;
        var pivots = new byte[columns][];
        var right = new byte[columns][];
        int rank = 0;
        foreach (var (sourceRow, sourceRight) in rows)
        {
            byte[] row = (byte[])sourceRow.Clone();
            byte[] value = (byte[])sourceRight.Clone();
            for (int col = 0; col < columns; col++)
            {
                byte factor = row[col];
                if (factor == 0) continue;
                if (pivots[col] == null)
                {
                    if (factor != 1)
                    {
                        byte inverse = Gf256.Inv(factor);
                        row[col] = 1;
                        for (int c = col + 1; c < columns; c++) row[c] = Gf256.Mul(row[c], inverse);
                        Scale(value, inverse);
                    }
                    pivots[col] = row;
                    right[col] = value;
                    rank++;
                    break;
                }
                row[col] = 0;
                byte[] pivot = pivots[col];
                for (int c = col + 1; c < columns; c++) row[c] ^= Gf256.Mul(factor, pivot[c]);
                Gf256.XorScaled(value, right[col], factor);
            }
        }
        if (rank != columns) return false;
        for (int col = columns - 1; col >= 0; col--)
        {
            byte[] pivot = pivots[col]!;
            byte[] value = right[col]!;
            for (int c = col - 1; c >= 0; c--)
            {
                byte factor = pivots[c][col];
                if (factor == 0) continue;
                pivots[c][col] = 0;
                Gf256.XorScaled(right[c], value, factor);
            }
        }
        solution = right;
        return true;
    }

    private static void Scale(byte[] data, byte factor)
    {
        if (factor == 1) return;
        for (int i = 0; i < data.Length; i++) data[i] = Gf256.Mul(data[i], factor);
    }

    private List<uint> CollectMissing()
    {
        var missing = new HashSet<uint>();
        foreach (RepairRecord repair in _repairs)
            foreach (var (seq, _) in Selection(repair)) if (!_sources.ContainsKey(seq)) missing.Add(seq);
        var result = new List<uint>(missing);
        result.Sort((a, b) => b.CompareTo(a));
        return result;
    }

    /// <summary>Returns NACK entries to send at this instant. The same entries twice, then a fresh request id after a pause.</summary>
    public List<AlongNackEntry> Tick(DateTime now, TimeSpan roundTrip)
    {
        PruneSolvedRepairs();
        List<uint> missing = CollectMissing();
        if (missing.Count == 0)
        {
            _round = null;
            _missingSince = DateTime.MinValue;
            return new List<AlongNackEntry>();
        }
        if (_missingSince == DateTime.MinValue) _missingSince = now;
        if (now - _missingSince < TimeSpan.FromMilliseconds(12)) return new List<AlongNackEntry>();
        if (_round == null)
        {
            _round = BuildRound(missing);
            _round.LastSentAt = now;
            _round.Sends = 1;
            _round.NextRoundAt = now + TimeSpan.FromMilliseconds(Math.Max(60, roundTrip.TotalMilliseconds * 2));
            return CopyRound(_round);
        }
        if (_round.Sends == 1)
        {
            if (now - _round.LastSentAt < TimeSpan.FromMilliseconds(20)) return new List<AlongNackEntry>();
            _round.Sends = 2;
            _round.LastSentAt = now;
            return CopyRound(_round);
        }
        if (now < _round.NextRoundAt) return new List<AlongNackEntry>();
        _round = BuildRound(missing);
        _round.LastSentAt = now;
        _round.Sends = 1;
        _round.NextRoundAt = now + TimeSpan.FromMilliseconds(Math.Max(60, roundTrip.TotalMilliseconds * 2));
        return CopyRound(_round);
    }

    private static List<AlongNackEntry> CopyRound(NackRound round) => new(round.Entries);

    private NackRound BuildRound(List<uint> missing)
    {
        var entries = new List<AlongNackEntry>();
        int at = 0;
        while (at < missing.Count)
        {
            uint end = missing[at];
            uint start = end >= 15 ? end - 15 : 0;
            int tries = 0;
            while (at < missing.Count && missing[at] >= start)
            {
                tries++;
                at++;
            }
            ushort id = _nextRequestId++;
            if (_nextRequestId == 0) _nextRequestId = 1;
            entries.Add(new AlongNackEntry(id, (ushort)end, (ushort)(end - start + 1), (byte)Math.Min(255, tries)));
            if (entries.Count >= 255) break;
        }
        return new NackRound { Entries = entries, LastSentAt = DateTime.MinValue, NextRoundAt = DateTime.MinValue };
    }
}
