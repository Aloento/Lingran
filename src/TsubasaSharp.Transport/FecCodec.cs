using System.Buffers.Binary;

namespace TsubasaSharp.Transport;

internal sealed class FecRepairItem
{
    public uint Generation { get; init; }
    public ushort K { get; init; }
    public ushort E { get; init; }
    public uint Seed { get; init; }
    /// <summary>Repair ordinal inside the generation; short FEC repair frames encode it and derive the seed from it.</summary>
    public int Ordinal { get; init; }
    public byte[] Coded { get; init; } = [];
}

/// <summary>
/// Forward-error-correction sender of latest upstream: every DATA/FRAG inner frame is a
/// source of an open generation (carried verbatim in a FECDATA frame), groups close at the
/// configured size or after the flush interval, and repairs are seeded linear combinations
/// over GF(256) with the generation's symbol size E = longest source + 2. Sealed
/// generations are kept for a while so that HARQ NACKs can be answered with fresh repairs.
/// </summary>
internal sealed class FecSender
{
    private sealed class KeptGeneration
    {
        public required uint Generation;
        public required int K;
        public required int E;
        public required byte[][] Symbols;
        public required int NextRepair;
        public DateTime LastTouched;
    }

    private readonly int _maxGeneration;
    private readonly int _initialRedundancy;
    private readonly TimeSpan _flushInterval;
    private readonly bool _harqEnabled;
    private readonly List<byte[]> _pending = new();
    private readonly Dictionary<uint, KeptGeneration> _kept = new();
    private readonly Dictionary<uint, int> _answered = new();
    private readonly List<uint> _keptOrder = new();
    private DateTime _firstAt;
    private uint _nextGeneration;
    private int _requestedRedundancy;
    private bool _peerAsked;
    private bool _peerResting;
    private bool _peerWide;
    private DateTime _tallyAt;
    private long _sinceFlush;
    private double _perFlush;
    private double _repairTokens = HarqBurst;
    private const int KeptGenerations = 64;
    private static readonly TimeSpan KeptLifetime = TimeSpan.FromSeconds(2);
    private const int WideGeneration = 128;
    private const int BusyAt = 16;
    private const int HarqBurst = 256;
    private const double HarqShare = 0.5;
    private readonly double _harqBurst;
    private readonly double _harqShare;

    public FecSender(int maxGeneration, int initialRedundancy, TimeSpan flushInterval, bool harqEnabled)
    {
        if (maxGeneration < 1 || maxGeneration > 256) throw new ArgumentOutOfRangeException(nameof(maxGeneration));
        _maxGeneration = maxGeneration;
        _initialRedundancy = Math.Clamp(initialRedundancy, 0, maxGeneration);
        _requestedRedundancy = _initialRedundancy;
        _flushInterval = flushInterval;
        _harqEnabled = harqEnabled;
        _harqBurst = HarqBurst;
        _harqShare = HarqShare;
    }

    /// <summary>Test seam: same sender with an explicit HARQ token burst and per-source share.</summary>
    public FecSender(int maxGeneration, int initialRedundancy, TimeSpan flushInterval, bool harqEnabled, double harqBurst, double harqShare)
        : this(maxGeneration, initialRedundancy, flushInterval, harqEnabled)
    {
        _harqBurst = harqBurst;
        _harqShare = harqShare;
        _repairTokens = harqBurst;
    }

    public int Pending => _pending.Count;
    public int RequestedRedundancy => _requestedRedundancy;
    public int NextGeneration => (int)_nextGeneration;

    public void SetPeerRedundancy(int redundancy, bool peerHarq)
    {
        _requestedRedundancy = Math.Clamp(redundancy, 0, _maxGeneration);
        _peerAsked = true;
        // A peer's HARQ bit is tracked by the session; answering is gated by our own HARQ switch.
    }

    /// <summary>Applies the peer's FEC declaration: the repairs it asks for, and whether its path earned Rest/Wide.</summary>
    public void ApplyPeerFecDeclaration(int redundancy, bool peerHarq, bool keep, bool rest, bool wide)
    {
        if (keep)
        {
            int clamped = Math.Clamp(redundancy, 0, _maxGeneration);
            if (clamped > _requestedRedundancy) _requestedRedundancy = clamped;
        }
        else
        {
            _requestedRedundancy = Math.Clamp(redundancy, 0, _maxGeneration);
            _peerAsked = true;
        }
        _peerResting = rest;
        _peerWide = rest || wide;
        _ = peerHarq;
    }

    public bool PeerAsked => _peerAsked;
    public bool PeerResting => _peerResting;
    public bool PeerWide => _peerWide;

    private void Tally(DateTime now)
    {
        if (_tallyAt == default) _tallyAt = now;
        long flushTicks = Math.Max(1, _flushInterval.Ticks);
        int steps = 0;
        while ((now - _tallyAt).Ticks >= flushTicks)
        {
            if (steps++ >= 32)
            {
                _perFlush = 0;
                _tallyAt = now;
                break;
            }
            _perFlush += (_sinceFlush - _perFlush) / 4;
            _sinceFlush = 0;
            _tallyAt += _flushInterval;
        }
        _sinceFlush++;
    }

    public List<FecRepairItem> AddSource(byte[] innerFrame, DateTime now, out uint generation, out int index)
    {
        return AddSource(innerFrame, now, out generation, out index, out _);
    }

    public List<FecRepairItem> AddSource(byte[] innerFrame, DateTime now, out uint generation, out int index, out bool plain)
    {
        plain = false;
        Tally(now);
        int limit = _maxGeneration;
        if (_peerWide)
        {
            if (_perFlush >= BusyAt)
            {
                limit = Math.Max(WideGeneration, _maxGeneration);
            }
            else if (_peerResting && _pending.Count == 0)
            {
                // A resting path sends its little datagrams as plain DATA, without FEC framing.
                generation = _nextGeneration;
                index = 0;
                plain = true;
                return new List<FecRepairItem>();
            }
        }
        if (innerFrame.Length > ushort.MaxValue - 2) throw new ArgumentException("inner frame too long for FEC", nameof(innerFrame));
        if (_pending.Count == 0) _firstAt = now;
        generation = _nextGeneration;
        index = _pending.Count;
        _pending.Add(innerFrame);
        if (_pending.Count >= limit) return Seal(0, now);
        return new List<FecRepairItem>();
    }

    public List<FecRepairItem> Tick(DateTime now)
    {
        Expire(now);
        if (_pending.Count > 0 && now - _firstAt >= _flushInterval) return Seal(0, now);
        return new List<FecRepairItem>();
    }

    private List<FecRepairItem> Seal(int extraRepairs, DateTime now)
    {
        if (_pending.Count == 0) return new List<FecRepairItem>();
        uint generation = _nextGeneration;
        int k = _pending.Count;
        int e = 2;
        foreach (byte[] source in _pending) e = Math.Max(e, source.Length + 2);
        if (e > ushort.MaxValue) throw new InvalidOperationException("FEC symbol too large");
        int repairs = Math.Clamp(_requestedRedundancy + Math.Max(0, extraRepairs), 0, 256);
        var items = new List<FecRepairItem>(repairs);
        var coefficients = new byte[k];
        for (int r = 0; r < repairs; r++)
        {
            uint seed = Gf256.RepairSeed(generation, r);
            Gf256.FillCoefficients(coefficients, seed);
            var coded = new byte[e];
            for (int i = 0; i < k; i++) XorSymbol(coded, _pending[i], coefficients[i]);
            items.Add(new FecRepairItem { Generation = generation, K = (ushort)k, E = (ushort)e, Seed = seed, Ordinal = r, Coded = coded });
        }
        if (_harqEnabled)
        {
            // Every source sent earns HARQ a share of a repair, up to a burst bound, so a storm of
            // requests cannot multiply the egress.
            _repairTokens = Math.Min(_harqBurst, _repairTokens + _harqShare * k);
            var kept = new KeptGeneration
            {
                Generation = generation,
                K = k,
                E = e,
                Symbols = _pending.ToArray(),
                NextRepair = repairs,
                LastTouched = now,
            };
            _kept[generation] = kept;
            _keptOrder.Add(generation);
            while (_keptOrder.Count > KeptGenerations)
            {
                uint old = _keptOrder[0];
                _keptOrder.RemoveAt(0);
                _kept.Remove(old);
                _answered.Remove(old);
            }
        }
        _pending.Clear();
        _nextGeneration++;
        return items;
    }

    public List<FecRepairItem> AnswerNack(IReadOnlyList<NackEntry> entries, DateTime now)
    {
        var result = new List<FecRepairItem>();
        if (!_harqEnabled) return result;
        foreach (NackEntry entry in entries)
        {
            if (_answered.TryGetValue(entry.Generation, out int answered) && entry.Try < answered) continue;
            if (!_kept.TryGetValue(entry.Generation, out KeptGeneration? kept)) continue;
            int missing = kept.K - entry.Have;
            if (entry.Try > 0) missing++;
            if (missing < 1) missing = 1;
            int budget = (int)_repairTokens;
            if (missing > budget) missing = budget;
            if (missing <= 0) break;
            List<FecRepairItem> fresh = MoreRepairs(kept, missing, now);
            _answered[entry.Generation] = entry.Try + 1;
            _repairTokens -= fresh.Count;
            result.AddRange(fresh);
        }
        return result;
    }

    private List<FecRepairItem> MoreRepairs(KeptGeneration kept, int count, DateTime now)
    {
        var items = new List<FecRepairItem>(count);
        var coefficients = new byte[kept.K];
        for (int i = 0; i < count; i++)
        {
            int ordinal = kept.NextRepair++;
            uint seed = Gf256.RepairSeed(kept.Generation, ordinal);
            Gf256.FillCoefficients(coefficients, seed);
            var coded = new byte[kept.E];
            for (int s = 0; s < kept.K; s++) XorSymbol(coded, kept.Symbols[s], coefficients[s]);
            items.Add(new FecRepairItem { Generation = kept.Generation, K = (ushort)kept.K, E = (ushort)kept.E, Seed = seed, Ordinal = ordinal, Coded = coded });
        }
        kept.LastTouched = now;
        return items;
    }

    // A source symbol is its two-byte length prefix followed by the inner frame. Combining the
    // prefix and payload in place avoids copying every pending source into an E-byte symbol
    // before each seal, which matters for the wide clean-path generations.
    private static void XorSymbol(Span<byte> coded, byte[] source, byte factor)
    {
        if (factor == 0) return;
        int length = source.Length;
        coded[0] ^= Gf256.Mul((byte)(length >> 8), factor);
        coded[1] ^= Gf256.Mul((byte)length, factor);
        Gf256.XorScaled(coded[2..], source, factor);
    }

    private void Expire(DateTime now)
    {
        while (_keptOrder.Count > 0)
        {
            uint oldest = _keptOrder[0];
            if (_kept.TryGetValue(oldest, out KeptGeneration? kept) && now - kept.LastTouched < KeptLifetime) break;
            _keptOrder.RemoveAt(0);
            _kept.Remove(oldest);
            _answered.Remove(oldest);
        }
    }
}

/// <summary>
/// Forward-error-correction receiver of latest upstream. FEC sources are delivered the
/// moment they arrive; a generation is solved once a repair established K and E and it
/// holds at least K independent equations. Missing sources come out of the Gaussian
/// solve. Unsolved generations are NACKed under the peer's HARQ declaration.
/// </summary>
internal sealed class FecReceiver
{
    private sealed class Generation
    {
        public required uint Id;
        public bool Known;
        public bool Solved;
        public int K;
        public int E;
        public readonly Dictionary<int, byte[]> Sources = new();
        public readonly List<(uint Seed, byte[] Coded)> Repairs = new();
        public readonly HashSet<uint> Seeds = new();
        public readonly HashSet<int> Delivered = new();
        public DateTime FirstAt;
        public DateTime LastAt;
        public int NackTry;
        public int NackSent;
        public DateTime NackLast;
        public GfBlockDecoder? Decoder;
        public int Arrived;
        public bool Counted;
        public DateTime SolvedAt;
        public List<int>? RecoveredIndices;
    }

    private const int MaxRepairsPerGeneration = 8;
    private const int SettleMilliseconds = 50;
    private const int MaxNackTries = 3;
    private const int LateGraceMilliseconds = 200;
    private readonly Dictionary<uint, Generation> _generations = new();
    private readonly List<uint> _order = new();
    private readonly List<Generation> _grace = new();
    private readonly bool _harqEnabled;
    private int _newest;
    private bool _hasNewest;
    private long _recovered;
    private long _rebuiltSymbols;
    private long _decodersCreated;
    private long _symbolsArrived;
    private long _lossExpired;
    private long _lossReceived;
    private long _totalExpected;
    private long _totalArrived;
    private double _avgK;
    private double _avgK2;

    public FecReceiver(bool harqEnabled) => _harqEnabled = harqEnabled;

    public int NewestGeneration => _hasNewest ? _newest : 0;
    public bool HasNewest => _hasNewest;
    public long Recovered => Interlocked.Read(ref _recovered);
    public bool HarqEnabled => _harqEnabled;
    internal long DecoderCreations => Interlocked.Read(ref _decodersCreated);

    public double SourceK => _avgK == 0 ? 0 : _avgK2 / _avgK;
    public double Loss => _lossExpired == 0 ? 0 : Math.Max(0, 1 - (double)_lossReceived / _lossExpired);
    public int LossSymbols => (int)Math.Min(int.MaxValue, _lossExpired);

    /// <summary>Rolling inbound loss sample plus the monotonic counters the adaptive policy reads.</summary>
    public InboundFecStats InboundStats => new(
        Loss, LossSymbols, (ulong)Math.Max(0, _totalExpected), (ulong)Math.Max(0, _totalArrived),
        (ulong)Interlocked.Read(ref _rebuiltSymbols), SourceK, (ulong)Interlocked.Read(ref _symbolsArrived));

    private void ObserveK(int k)
    {
        double kf = k;
        if (_avgK == 0)
        {
            _avgK = kf;
            _avgK2 = kf * kf;
        }
        else
        {
            _avgK += (kf - _avgK) / 64;
            _avgK2 += (kf * kf - _avgK2) / 64;
        }
    }

    private void FinalizeGeneration(Generation g)
    {
        if (g.Counted) return;
        g.Counted = true;
        g.RecoveredIndices = null;
        int arrived = g.Arrived;
        int expected;
        if (!g.Known)
        {
            // No repair ever showed this generation's dimensions: charge it at the recent size.
            expected = (int)Math.Round(_avgK);
            if (arrived > expected) expected = arrived;
            if (expected <= 0) return;
        }
        else
        {
            expected = g.K;
        }
        _lossExpired += expected;
        _lossReceived += Math.Min(arrived, expected);
        _totalExpected += expected;
        _totalArrived += Math.Min(arrived, expected);
        if (_lossExpired > 4096)
        {
            _lossExpired /= 2;
            _lossReceived /= 2;
        }
    }

    private void Sweep(DateTime now)
    {
        for (int i = 0; i < _grace.Count;)
        {
            Generation g = _grace[i];
            if (now - g.SolvedAt >= TimeSpan.FromMilliseconds(LateGraceMilliseconds))
            {
                FinalizeGeneration(g);
                _grace.RemoveAt(i);
            }
            else
            {
                i++;
            }
        }
    }

    private static bool Newer(uint a, uint b) => unchecked((int)(a - b)) > 0;

    private static bool NewerBy(uint a, uint b, int distance) => unchecked((int)(a - b)) >= distance;

    private Generation Get(uint id, DateTime now)
    {
        if (_generations.TryGetValue(id, out Generation? g)) return g;
        g = new Generation { Id = id, FirstAt = now, LastAt = now };
        _generations[id] = g;
        _order.Add(id);
        if (!_hasNewest || Newer(id, (uint)_newest)) { _newest = unchecked((int)id); _hasNewest = true; }
        return g;
    }

    private void NoteNewest(uint id)
    {
        if (!_hasNewest || Newer(id, (uint)_newest)) { _newest = unchecked((int)id); _hasNewest = true; }
    }

    /// <summary>Accepts a FECDATA source; <paramref name="deliver"/> gets the inner frame immediately, and later any recovered ones.</summary>
    public void HandleSource(uint id, int index, byte[] inner, DateTime now, Action<byte[]> deliver)
    {
        if (_grace.Count > 0) Sweep(now);
        NoteNewest(id);
        if (index < 0 || index > 255) return;
        Generation g = Get(id, now);
        g.LastAt = now;
        if (g.Solved)
        {
            if (g.RecoveredIndices != null && g.RecoveredIndices.Remove(index))
            {
                // The source arrived after all: it was late, behind a repair, not lost.
                g.Arrived++;
                Interlocked.Increment(ref _symbolsArrived);
                if (g.RecoveredIndices.Count == 0) FinalizeGeneration(g);
            }
            return;
        }
        if (g.Known && index >= g.K) return;
        if (g.Sources.ContainsKey(index) || g.Delivered.Contains(index)) return;
        g.Sources[index] = inner;
        g.Delivered.Add(index);
        g.Arrived++;
        Interlocked.Increment(ref _symbolsArrived);
        deliver(inner);
        if (g.Decoder != null && inner.Length + 2 <= g.E) AddDecoderSource(g, index, inner);
        TrySolve(g, now, deliver);
        Trim(now);
    }

    private static void AddDecoderSource(Generation g, int index, byte[] payload)
    {
        var symbol = new byte[g.E];
        BinaryPrimitives.WriteUInt16BigEndian(symbol, (ushort)payload.Length);
        payload.CopyTo(symbol, 2);
        g.Decoder!.AddSourceOwned(index, symbol);
    }

    public void HandleRepair(uint id, int k, int e, uint seed, byte[] coded, DateTime now, Action<byte[]> deliver)
    {
        if (k < 1 || k > 256 || e < 1 || coded.Length != e) return;
        if (_grace.Count > 0) Sweep(now);
        NoteNewest(id);
        Generation g = Get(id, now);
        g.LastAt = now;
        if (g.Solved) return;
        if (g.Known)
        {
            if (g.K != k || g.E != e) return;
        }
        else
        {
            ObserveK(k);
            g.Known = true;
            g.K = k;
            g.E = e;
        }
        if (!g.Seeds.Add(seed)) return;
        if (g.Repairs.Count >= k + MaxRepairsPerGeneration)
        {
            g.Seeds.Remove(seed);
            return;
        }
        g.Repairs.Add((seed, coded));
        Interlocked.Increment(ref _symbolsArrived);
        if (g.Decoder == null && AllSourcesDelivered(g))
        {
            // Every source is here already: there is nothing to solve and nothing to deliver.
            g.Solved = true;
            g.SolvedAt = now;
            g.Sources.Clear();
            g.Repairs.Clear();
            g.Seeds.Clear();
            FinalizeGeneration(g);
            return;
        }
        if (g.Decoder == null)
        {
            Interlocked.Increment(ref _decodersCreated);
            g.Decoder = new GfBlockDecoder(g.K, g.E);
            foreach (var pair in g.Sources)
                if (pair.Key < g.K && pair.Value.Length + 2 <= g.E) AddDecoderSource(g, pair.Key, pair.Value);
        }
        g.Decoder.AddRepairOwned(seed, coded);
        TrySolve(g, now, deliver);
        Trim(now);
    }

    private static bool AllSourcesDelivered(Generation g)
    {
        if (!g.Known || g.Delivered.Count < g.K) return false;
        for (int i = 0; i < g.K; i++) if (!g.Delivered.Contains(i)) return false;
        return true;
    }

    private void TrySolve(Generation g, DateTime now, Action<byte[]> deliver)
    {
        if (g.Solved || !g.Known || g.Decoder == null) return;
        if (AllSourcesDelivered(g))
        {
            g.Solved = true;
            g.SolvedAt = now;
            g.Decoder = null;
            g.Sources.Clear();
            g.Repairs.Clear();
            g.Seeds.Clear();
            FinalizeGeneration(g);
            return;
        }
        if (!g.Decoder.TrySolve(out byte[][]? solved) || solved == null) return;
        g.Solved = true;
        g.SolvedAt = now;
        g.Decoder = null;
        int rebuilt = 0;
        for (int i = 0; i < g.K; i++)
        {
            if (g.Delivered.Contains(i)) continue;
            byte[] symbol = solved[i];
            int length = BinaryPrimitives.ReadUInt16BigEndian(symbol);
            if (length <= 0 || length + 2 > g.E) continue;
            g.Delivered.Add(i);
            (g.RecoveredIndices ??= new List<int>()).Add(i);
            rebuilt++;
            Interlocked.Increment(ref _recovered);
            deliver(symbol.AsSpan(2, length).ToArray());
        }
        g.Sources.Clear();
        g.Repairs.Clear();
        g.Seeds.Clear();
        if (rebuilt > 0)
        {
            Interlocked.Add(ref _rebuiltSymbols, rebuilt);
            _grace.Add(g);
        }
        else
        {
            FinalizeGeneration(g);
        }
    }

    /// <summary>Returns HARQ requests for unsolved generations. The session gates this on the peer's HARQ flag.</summary>
    public List<NackEntry> Tick(DateTime now, TimeSpan roundTrip)
    {
        var entries = new List<NackEntry>();
        if (!_harqEnabled) return entries;
        if (_grace.Count > 0) Sweep(now);
        Expire(now);
        TimeSpan wait = TimeSpan.FromMilliseconds(Math.Max(60, roundTrip.TotalMilliseconds * 2));
        foreach (uint id in _order)
        {
            if (!_generations.TryGetValue(id, out Generation? g) || g.Solved) continue;
            if (g.NackTry >= MaxNackTries) continue;
            if (g.NackSent == 1)
            {
                if (now - g.NackLast < TimeSpan.FromMilliseconds(20)) continue;
                entries.Add(new NackEntry(id, HaveCount(g), (byte)g.NackTry));
                g.NackSent = 2;
                g.NackLast = now;
                continue;
            }
            if (g.NackSent >= 2)
            {
                if (now - g.NackLast < wait) continue;
                g.NackTry++;
                g.NackSent = 0;
                continue;
            }
            int sourceCount = 0;
            foreach (int index in g.Sources.Keys) if (!g.Known || index < g.K) sourceCount++;
            int have = sourceCount + g.Repairs.Count;
            bool eligible;
            if (g.Known)
            {
                if (have >= g.K) eligible = true;
                else eligible = (_hasNewest && NewerBy((uint)_newest, id, 2)) || now - g.LastAt >= TimeSpan.FromMilliseconds(SettleMilliseconds);
            }
            else
            {
                eligible = _hasNewest && NewerBy((uint)_newest, id, 2);
            }
            if (!eligible) continue;
            g.NackSent = 1;
            g.NackLast = now;
            entries.Add(new NackEntry(id, (ushort)Math.Min(have, 65535), (byte)g.NackTry));
        }
        return entries;
    }

    private static ushort HaveCount(Generation g)
    {
        int sources = 0;
        foreach (int index in g.Sources.Keys) if (!g.Known || index < g.K) sources++;
        return (ushort)Math.Min(sources + g.Repairs.Count, 65535);
    }

    private void Expire(DateTime now)
    {
        while (_order.Count > 0)
        {
            uint id = _order[0];
            if (!_generations.TryGetValue(id, out Generation? g)) { _order.RemoveAt(0); continue; }
            if (now - g.LastAt < TimeSpan.FromSeconds(1) && _order.Count <= 128) break;
            if (g.Solved && g.RecoveredIndices is { Count: > 0 } && now - g.SolvedAt < TimeSpan.FromMilliseconds(LateGraceMilliseconds))
                break; // a rebuilt generation keeps its grace before a late source can be counted as lost
            _order.RemoveAt(0);
            _generations.Remove(id);
            FinalizeGeneration(g);
        }
    }

    private void Trim(DateTime now)
    {
        if (_order.Count > 128) Expire(now);
    }
}
