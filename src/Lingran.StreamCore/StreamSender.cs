using System.Globalization;
using System.Numerics;

namespace Lingran.StreamCore;

internal struct OutgoingPacket
{
    public StreamCorePacketKind Kind;
    public byte DataCount;
    public ushort SymbolIndex;
    public uint BlockId;
    public uint Seq;
    public int Slot;
    public ushort PayloadLength;
    public uint ValidAppBytes;
}

/// <summary>
/// Single-owner product sender: explicit Data/NeedMoreData/EndOfStream source, partial-block tail-timer sealing,
/// exact valid app bytes per block, explicit retransmitted END descriptor, bounded OwnFecBlock reuse, bounded
/// data-priority repair queue and report validation / replay rejection / repair token buckets.
/// </summary>
internal sealed class StreamSender
{
    // Diagnostic override: LINGRAN_STREAMCORE_DIAG_PACING_MS selects the pacer quantum in milliseconds.
    private static readonly double DiagnosticPacingQuantumMs = ParseDiagnosticPacingQuantumMs();

    private static double ParseDiagnosticPacingQuantumMs()
    {
        string? raw = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_PACING_MS");
        return double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out double ms) && ms is >= 0.5 and <= 50.0 ? ms : 4.0;
    }

    // In-flight sealed blocks await a peer report; at multi-hundred-Mbps rates and a coarse Windows timer tick
    // that can exceed a handful of blocks, so the sender keeps a larger bounded pool than the receiver.
    private const int MaxPooledBlocks = 32;
    private const long AutomaticFlowWindowFloorBytes = 256L << 10;

    private sealed class SenderSlot
    {
        public bool Active;
        public uint BlockId;
        public byte DataCount;
        public uint ValidAppBytes;
        public byte BaseRows;
        public int DataSent;
        public int ParitySent;
        public int ExtraRowsEmitted;
        public long LastSeq;
        public long LastSendTimeUs;
        public long LastExtraRepairAtUs;
        public ulong HarqInFlightMask;
        public ulong HarqUnsentMask;
        public long LastHarqRepairAtUs;
        public uint LastExtraParitySeq;
        public uint LastHarqRepairSeq;
        public OwnFecBlock? Block;
    }

    private struct RepairItem
    {
        public int Slot;
        public uint BlockId;
        public int Row;
        public bool IsData;
    }

    private const int SeqRingSize = 1 << 18;
    private const int SeqRingMask = SeqRingSize - 1;
    private const int RttSampleCapacity = 16384;

    private readonly ProtocolConfig _cfg;
    private readonly IStreamCoreByteSource _source;
    private readonly IRateController _controller;
    private readonly StreamCoreSessionContext _context;
    private readonly LossAttribution _attribution = new();
    private readonly SenderSlot?[] _slots;
    private readonly Stack<OwnFecBlock> _freeBlocks = new();
    private long _blocksAllocated;
    private readonly Queue<RepairItem> _dataRepairs = new(16);
    private readonly Queue<RepairItem> _parityRepairs = new(16);
    private readonly byte[] _pending;
    private readonly uint[] _seqTags = new uint[SeqRingSize];
    private readonly long[] _seqTimesUs = new long[SeqRingSize];
    private readonly double[] _rttSamplesMs = new double[RttSampleCapacity];
    private int _rttSampleCount;
    private long _tokensBytes;
    private long _lastRefillUs;
    private uint _nextBlockId;
    private uint _nextSendBlockId;
    private uint _deliveredBlockId;
    private uint _releasedBlockId;
    private long _generatedAppBytes;
    private long _consumedAppBytes;
    private int _regularQueuedPackets;
    private uint _packetSeq;
    private bool _sourceEnded;
    private bool _endAnnounced;
    private uint _endBlockIdExclusive;
    private byte _finalDataCount;
    private uint _finalValidAppBytes;
    private ulong _endTotalAppBytes;
    private long _lastEndSentUs = -1;
    private long _endPacketsSent;
    private bool _peerEndAcknowledged;
    private int _pendingBytes;
    private long _pendingFirstByteUs;
    private byte _lastSealedDataCount;
    private uint _lastSealedValidAppBytes;
    private bool _havePrevReport;
    private long _prevReportTimeUs;
    private long _prevRecvPackets;
    private uint _lastRttSeq;
    private uint _lastReportSeq;
    private long _reportsReceived;
    private long _invalidReports;
    private long _replayReports;
    private long _dataPacketsSent;
    private long _parityPacketsSent;
    private long _extraRepairRowsQueued;
    private long _extraRepairRowsSent;
    private long _harqRepairPacketsSent;
    private uint _repairCursor;
    private long _sentPackets;
    private long _sentWireBytes;
    private long _flowWindowBlockedCount;
    private double _adaptiveLossEwma;
    private int _adaptiveBaseRows;
    private long _blocksSealedWithZeroParity;
    private long _blocksSealed;
    private long _blocksSealedPartial;
    private long _endControlBytesSent;
    private long _prevLossLargestSeq;
    private long _prevLossRecvPackets;
    private int _repairQueueCount;
    private long _repairQueueBytes;
    private long _repairQueueHighWatermarkBytes;
    private long _repairQueueDropped;
    private int _consecutiveDataServed;
    private long _repairBytesQueued;
    private long _repairBytesReportLimited;
    private long _repairBytesRateLimited;
    private long _repairRateTokens;
    private long _lastRepairRateRefillUs;
    private long _reportRepairTokens;
    private long _reportRepairTokensMax;
    private const uint MaxUntrustedReportSeqAdvance = 1u << 20;
    private readonly ReportAuthentication _reportAuth;
    // True for report-authentication-gated sessions until the first authenticated REPORT proves the peer also
    // entered the post-TLS report-auth phase. No REPORT/HARQ can repair a lost small block before that point, so
    // partial blocks must keep full base parity. This deliberately outlives EnableReportAuthentication: the peer's
    // nonce/TLS tail can still be buffered in the sender when the local key is installed, and sealing it after the
    // local enable with scaled parity (1 row) lets two lost packets deadlock the whole handshake.
    private bool _reportAuthenticationPending;
    private long _reportAuthenticationFailures;
    private long _reportAuthenticationPreKeyRejections;
    // Opt-in repair-scheduler trace (LINGRAN_STREAMCORE_DIAG_REPAIR=1); default off, diagnostics only.
    private static readonly bool DiagnosticRepairTrace = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_REPAIR"));
    private long _lastRepairTraceUs;

    public StreamSender(ProtocolConfig config, IStreamCoreByteSource source, IRateController controller, StreamCoreSessionContext context, ReportAuthentication? reportAuth = null,
        bool reportAuthenticationPending = false)
    {
        _cfg = config ?? throw new ArgumentNullException(nameof(config));
        _reportAuthenticationPending = reportAuthenticationPending;
        _source = source ?? throw new ArgumentNullException(nameof(source));
        _controller = controller ?? throw new ArgumentNullException(nameof(controller));
        context.Validate();
        _context = context;
        _cfg.Validate();
        _slots = new SenderSlot?[config.WindowBlocks];
        _pending = new byte[checked(config.K * config.SymbolBytes)];
        _tokensBytes = (long)config.BurstPackets * config.PacketWireBytes;
        _adaptiveLossEwma = config.AdaptiveInitialLossEstimate;
        _adaptiveBaseRows = config.InitialBaseParityRows;
        _repairRateTokens = config.RepairBytesPerSecond;
        _reportRepairTokensMax = config.RepairBytesPerReport;
        _reportRepairTokens = _reportRepairTokensMax;
        _reportAuth = reportAuth ?? new ReportAuthentication();
    }

    public IRateController Controller => _controller;
    public long SentPackets => _sentPackets;
    public long SentWireBytes => _sentWireBytes;
    public long DataPacketsSent => _dataPacketsSent;
    public long ParityPacketsSent => _parityPacketsSent;
    public long ExtraRepairRowsQueued => _extraRepairRowsQueued;
    public long ExtraRepairRowsSent => _extraRepairRowsSent;
    public long HarqRepairPacketsSent => _harqRepairPacketsSent;
    public long ReportsReceived => _reportsReceived;
    public long InvalidReports => _invalidReports;
    public long ReplayReports => _replayReports;
    public long ReportAuthenticationFailures => _reportAuthenticationFailures;
    /// <summary>Reports rejected only because they belonged to the pre-key phase on one side (untagged after local
    /// enable or authenticated-flagged before local enable), not because an HMAC failed.</summary>
    public long ReportAuthenticationPreKeyRejections => _reportAuthenticationPreKeyRejections;
    public uint SealedBlocks => _nextBlockId;
    public uint DeliveredBlockId => _deliveredBlockId;
    public long ConsumedAppBytes => _consumedAppBytes;
    public long GeneratedAppBytes => _generatedAppBytes;
    public long FlowWindowBlockedCount => _flowWindowBlockedCount;
    public int CurrentBaseParityRows => _adaptiveBaseRows;
    public double AdaptiveLossEwma => _adaptiveLossEwma;
    // On confirmed low-RTT high-loss paths keep the repair pacing to watermark updates and the 0.75*SRTT retry
    // interval; elsewhere use the fixed interval. Minimum RTT is stable across congestion bursts, and HasRtt
    // avoids classifying a path before its first RTT sample arrives.
    private bool UseLegacyLowRttHighLossRepairPacing => _controller is FateRateController fate
        && fate.HasRtt && fate.MinRttUs > 0 && fate.MinRttUs < 80_000 && _adaptiveLossEwma >= _cfg.AdaptiveMidLossBelow;

    // BBR's recovery path uses the shorter hybrid repair retry interval (high-RTT SRTT + one report interval + 5 ms,
    // low-RTT 0.75*SRTT) with fixed watermark behavior. Fate keeps the rules above. Require an observed loss
    // baseline >= 1% so zero-loss startup queue drops keep the full-RTT interval while random loss uses the
    // shorter interval.
    private const double BbrHybridRetryMinLossBaseline = 0.01;
    private bool BbrUsesShortHybridRepairRetry => _controller is BbrRateController bbr
        && bbr.HasLossBaseline && bbr.LossBaseline >= BbrHybridRetryMinLossBaseline;

    private long RepairRetryIntervalUs()
    {
        long minUs = _cfg.RepairMinIntervalMs * 1000L;
        if (BbrUsesShortHybridRepairRetry)
        {
            return _controller.SrttMs >= 80.0
                ? Math.Max(minUs, (long)(_controller.SrttMs * 1000.0) + _cfg.ReportIntervalMs * 1000L + 5_000L)
                : Math.Max(minUs, (long)(_controller.SrttMs * 750.0));
        }
        if (UseLegacyLowRttHighLossRepairPacing)
        {
            return Math.Max(minUs, (long)(_controller.SrttMs * 750.0));
        }
        return Math.Max(minUs, (long)(_controller.SrttMs * 1250.0) + 2L * _cfg.ReportIntervalMs * 1000L + 30_000L);
    }
    public long BlocksSealedWithZeroParity => _blocksSealedWithZeroParity;
    public long BlocksSealed => _blocksSealed;
    public long BlocksSealedPartial => _blocksSealedPartial;
    public int PendingBufferedBytes => _pendingBytes;
    public bool SourceEnded => _sourceEnded;
    public bool EndAnnounced => _endAnnounced;
    public bool PeerEndAcknowledged => _peerEndAcknowledged;
    public uint EndBlockIdExclusive => _endBlockIdExclusive;
    public long EndPacketsSent => _endPacketsSent;
    public bool IsFullyDelivered => _endAnnounced && _peerEndAcknowledged;
    public bool HasPendingWork => _pendingBytes > 0 || _nextSendBlockId < _nextBlockId || _repairQueueCount > 0 || (_endAnnounced && !_peerEndAcknowledged);
    public int RepairQueueCount => _repairQueueCount;
    public long RepairQueueBytes => _repairQueueBytes;
    public long RepairQueueHighWatermarkBytes => _repairQueueHighWatermarkBytes;
    public long RepairQueueDropped => _repairQueueDropped;
    public long RepairBytesQueued => _repairBytesQueued;
    public long RepairBytesReportLimited => _repairBytesReportLimited;
    public long RepairBytesRateLimited => _repairBytesRateLimited;
    public int ActiveSlots { get { int n = 0; foreach (SenderSlot? s in _slots) if (s is { Active: true }) n++; return n; } }
    public long AttributedSentPackets => _attribution.AttributedSent;
    public long AttributedLostPackets => _attribution.AttributedLost;
    public int RttSampleCount => _rttSampleCount;

    /// <summary>Collects at most maxPackets into output. Returns the number of data/parity/repair/END packets added.</summary>
    public int CollectSendBatch(long nowUs, int maxPackets, List<OutgoingPacket> output)
    {
        _controller.OnRound(nowUs);
        if (nowUs < _lastRefillUs) nowUs = _lastRefillUs;
        long dtUs = nowUs - _lastRefillUs;
        if (dtUs > 0)
        {
            double add = _controller.PacingRateBps / 8.0 * (dtUs / 1_000_000.0);
            long capacity = (long)_cfg.BurstPackets * _cfg.PacketWireBytes;
            _tokensBytes += (long)add;
            if (_tokensBytes > capacity) _tokensBytes = capacity;
            _lastRefillUs = nowUs;
        }
        FillPendingAndSeal(nowUs);
        int added = 0;
        long endRetransmitUs = Math.Max(1000L, (long)_cfg.ReportIntervalMs * 2000L);
        if (_endAnnounced && !_peerEndAcknowledged && (_lastEndSentUs < 0 || nowUs - _lastEndSentUs >= endRetransmitUs) && added < maxPackets && output.Count < maxPackets)
        {
            _lastEndSentUs = nowUs;
            _endPacketsSent++;
            _sentPackets++;
            _endControlBytesSent += StreamCoreWire.HeaderBytes;
            _sentWireBytes += StreamCoreWire.HeaderBytes;
            output.Add(new OutgoingPacket
            {
                Kind = StreamCorePacketKind.End,
                DataCount = _finalDataCount,
                SymbolIndex = 0,
                BlockId = _endBlockIdExclusive,
                Seq = _packetSeq,
                Slot = -1,
                PayloadLength = 0,
                ValidAppBytes = _finalValidAppBytes,
            });
            added++;
        }
        while (added < maxPackets)
        {
            if (_repairQueueCount > 0)
            {
                if (_tokensBytes < _cfg.PacketWireBytes) break;
                if (!TryDequeueRepair(out RepairItem item)) break;
                SenderSlot? repairSlot = _slots[item.Slot];
                if (repairSlot is null || !repairSlot.Active || repairSlot.BlockId != item.BlockId)
                {
                    continue;
                }
                _tokensBytes -= _cfg.PacketWireBytes;
                uint seq = ++_packetSeq;
                bool legacyRepairPacing = UseLegacyLowRttHighLossRepairPacing;
                RecordSent(repairSlot, seq, nowUs, updateBlockWatermark: legacyRepairPacing);
                if (item.IsData) _harqRepairPacketsSent++;
                else
                {
                    _extraRepairRowsSent++;
                    repairSlot.LastExtraParitySeq = seq;
                }
                if (item.IsData)
                {
                    // The repair is marked in flight when queued; record its sequence and clear the unsent bit once
                    // it is written, so a report watermark can prove a sent repair lost without mistaking queued work
                    // for an outstanding transmission.
                    repairSlot.HarqUnsentMask &= ~(1UL << item.Row);
                    repairSlot.LastHarqRepairSeq = seq;
                }
                output.Add(new OutgoingPacket
                {
                    Kind = item.IsData ? StreamCorePacketKind.RepairData : StreamCorePacketKind.Parity,
                    DataCount = repairSlot.DataCount,
                    SymbolIndex = (ushort)item.Row,
                    BlockId = repairSlot.BlockId,
                    Seq = seq,
                    Slot = item.Slot,
                    PayloadLength = (ushort)_cfg.SymbolBytes,
                    ValidAppBytes = repairSlot.ValidAppBytes,
                });
                added++;
                continue;
            }
            if (_nextSendBlockId >= _nextBlockId) break;
            int slotIndex = (int)(_nextSendBlockId % (uint)_cfg.WindowBlocks);
            SenderSlot? slot = _slots[slotIndex];
            if (slot is null || !slot.Active || slot.BlockId != _nextSendBlockId)
            {
                _nextSendBlockId++;
                continue;
            }
            bool isData;
            ushort index;
            if (slot.DataSent < slot.DataCount)
            {
                isData = true;
                index = (ushort)slot.DataSent;
            }
            else if (slot.ParitySent < slot.BaseRows)
            {
                isData = false;
                index = (ushort)slot.ParitySent;
            }
            else
            {
                _nextSendBlockId++;
                continue;
            }
            if (_tokensBytes < _cfg.PacketWireBytes) break;
            _tokensBytes -= _cfg.PacketWireBytes;
            uint regularSeq = ++_packetSeq;
            if (isData)
            {
                slot.DataSent++;
                _dataPacketsSent++;
            }
            else
            {
                slot.ParitySent++;
                _parityPacketsSent++;
            }
            _regularQueuedPackets--;
            RecordSent(slot, regularSeq, nowUs);
            output.Add(new OutgoingPacket
            {
                Kind = isData ? StreamCorePacketKind.Data : StreamCorePacketKind.Parity,
                DataCount = slot.DataCount,
                SymbolIndex = index,
                BlockId = slot.BlockId,
                Seq = regularSeq,
                Slot = slotIndex,
                PayloadLength = (ushort)_cfg.SymbolBytes,
                ValidAppBytes = slot.ValidAppBytes,
            });
            added++;
        }
        // Application-limited means the pacer had tokens left but no queued bulk/repair data to fill them
        // (stream writer idle, EOF/tail waiting for peer acknowledgement, or sparse HARQ repairs). Receivers'
        // cumulative packet counters then measure the application's trickle, not path capacity; controllers use
        // this hint to freeze bandwidth filtering and avoid turning a sparse tail into a rate collapse.
        bool applicationLimited = added < maxPackets && _tokensBytes >= _cfg.PacketWireBytes;
        // Positive app-limited evidence freezes bandwidth learning. A non-limited batch with sent packets is
        // positive evidence that the application is supplying data again, so clear the stale grace window immediately.
        // A zero-packet pacing wait is neutral and must leave the previous hint untouched.
        if (applicationLimited) _controller.OnApplicationLimited(nowUs, true);
        else if (added > 0) _controller.OnApplicationLimited(nowUs, false);
        return added;
    }

    /// <summary>Milliseconds until the pacer has accumulated a send quantum (about 4 ms of wire bytes, at least one packet, capped by burst capacity).</summary>
    internal double GetPacingWaitMs(long nowUs)
    {
        double rateBps = _controller.PacingRateBps;
        if (rateBps <= 0) return 0;
        long tokens = _tokensBytes;
        if (nowUs > _lastRefillUs)
        {
            long capacity = (long)_cfg.BurstPackets * _cfg.PacketWireBytes;
            long add = (long)(rateBps / 8.0 * ((nowUs - _lastRefillUs) / 1_000_000.0));
            tokens = Math.Min(capacity, tokens + add);
        }
        // Wake for ~4 ms of wire bytes instead of ~1 ms: Linux nanosleep and Windows timer wakeups overshoot by
        // tens of microseconds, which at a 1 ms cadence silently removed ~5% of the configured Brutal rate.
        // A 4 ms quantum stays a small, bounded burst (about 50 KiB at 100 Mbps) while amortizing wake jitter.
        long target = Math.Min((long)_cfg.BurstPackets * _cfg.PacketWireBytes,
            Math.Max(_cfg.PacketWireBytes, (long)(rateBps * (DiagnosticPacingQuantumMs / 1000.0) / 8.0)));
        if (tokens >= target) return 0;
        return (target - tokens) / (rateBps / 8.0) * 1000.0;
    }

    private void FillPendingAndSeal(long nowUs)
    {
        if (_sourceEnded)
        {
            if (_pendingBytes > 0) SealPending(nowUs);
            AnnounceEndIfNeeded();
            return;
        }
        while (!_sourceEnded && _regularQueuedPackets < _cfg.PrequeuePackets)
        {
            if (_pendingBytes == 0 && (long)_nextBlockId - _releasedBlockId >= _cfg.WindowBlocks) break;
            long outstanding = _generatedAppBytes + _pendingBytes - _consumedAppBytes;
            long room = CurrentFlowWindowBytes() - outstanding;
            if (room <= 0)
            {
                if (_pendingBytes == 0) _flowWindowBlockedCount++;
                break;
            }
            int destinationLength = _pending.Length - _pendingBytes;
            if (destinationLength <= 0) break;
            int request = (int)Math.Min((long)destinationLength, room);
            StreamCoreReadResult result = _source.Poll(_pending.AsSpan(_pendingBytes, request));
            if (result.Status == StreamCoreReadStatus.Data)
            {
                if (result.BytesRead < 1 || result.BytesRead > request) throw new IOException("Byte source returned an invalid Data byte count.");
                if (_pendingBytes == 0) _pendingFirstByteUs = nowUs;
                _pendingBytes += result.BytesRead;
                if (_pendingBytes == _pending.Length)
                {
                    SealPending(nowUs);
                    if (_sourceEnded) break;
                    continue;
                }
                continue;
            }
            if (result.Status == StreamCoreReadStatus.NeedMoreData) break;
            _sourceEnded = true;
            break;
        }
        if (_pendingBytes == _pending.Length)
        {
            SealPending(nowUs);
        }
        else if (_pendingBytes > 0 && (_sourceEnded || (_cfg.TailFlushMs > 0 && nowUs - _pendingFirstByteUs >= (long)_cfg.TailFlushMs * 1000L)))
        {
            SealPending(nowUs);
        }
        if (_sourceEnded && _pendingBytes == 0) AnnounceEndIfNeeded();
    }

    /// <summary>Effective sender-side application flow window: a small automatic floor (or explicit minimum)
    /// grown to cover roughly one BDP plus margin at the controller's current pacing rate and SRTT, bounded by
    /// <see cref="ProtocolConfig.FlowWindowBytes"/>. This keeps warmup/shared-link backlog bounded instead of
    /// absorbing many megabytes into sealed blocks before the peer has delivered them.</summary>
    internal long CurrentFlowWindowBytes()
    {
        long max = _cfg.FlowWindowBytes;
        long window = _cfg.FlowWindowMinBytes > 0
            ? _cfg.FlowWindowMinBytes
            : Math.Min(AutomaticFlowWindowFloorBytes, max);
        double srttMs = _controller.SrttMs;
        double rateBps = _controller.PacingRateBps;
        if (srttMs > 0 && rateBps > 0 && double.IsFinite(srttMs) && double.IsFinite(rateBps))
        {
            // Receiver credit arrives through periodic reports, so size the window for the RTT plus two report
            // intervals; otherwise a fast loopback path with a 5 ms report cadence stalls on credit updates.
            double controlRttMs = srttMs + 2.0 * _cfg.ReportIntervalMs;
            double bdpBytes = rateBps * (controlRttMs / 1000.0) / 8.0;
            long dynamic = (long)Math.Ceiling(bdpBytes * _cfg.FlowWindowRttFactor);
            if (dynamic > window) window = dynamic;
        }
        return Math.Min(window, max);
    }

    private void SealPending(long nowUs)
    {
        if (_pendingBytes <= 0) return;
        if ((long)_nextBlockId - _releasedBlockId >= _cfg.WindowBlocks) return;
        int dataCount = (_pendingBytes + _cfg.SymbolBytes - 1) / _cfg.SymbolBytes;
        if (dataCount < 1 || dataCount > _cfg.K) throw new InvalidOperationException("Pending block exceeds K symbols.");
        int slotIndex = (int)(_nextBlockId % (uint)_cfg.WindowBlocks);
        SenderSlot? slot = _slots[slotIndex];
        if (slot is null)
        {
            slot = new SenderSlot();
            _slots[slotIndex] = slot;
        }
        if (slot.Active) throw new InvalidOperationException("Sender slot still active at seal time.");
        slot.Block ??= RentBlock();
        OwnFecBlock block = slot.Block;
        // Copy only the bytes that changed: symbol tail padding and unused source symbols are zeroed per seal,
        // instead of clearing the whole K-symbol data area on every block (was K*Stride bytes, ~90 KiB).
        block.LoadPending(_pending.AsSpan(0, _pendingBytes), dataCount);
        int baseRows = _adaptiveBaseRows;
        // Controllers in Startup/Probe deliberately overdrive the path. Hedge that bounded overshoot with a small
        // parity floor so an isolated queue drop does not leave a zero-parity block waiting on slow HARQ repair;
        // steady-state zero-loss blocks keep zero parity and pay no permanent overhead (Brutal is Fixed).
        if (_cfg.AdaptiveParity && _cfg.RateControlMode == RateControlMode.Bbr && baseRows == 0 && _cfg.AdaptiveProbeBaseParityRows > 0 && _controller.IsHighRateRegime)
            baseRows = Math.Min(_cfg.AdaptiveProbeBaseParityRows, _cfg.AdaptiveMaxBaseParityRows);
        if (_cfg.AdaptiveParity && _cfg.AdaptivePartialBlockParityScaling && baseRows > 0 && dataCount < _cfg.K
            && !_reportAuthenticationPending)
        {
            // A short block has proportionally fewer data symbols to protect. Keep at least one parity row when
            // the full-block policy asked for protection so a single missing symbol still decodes without HARQ.
            // Until the first authenticated REPORT is accepted, no HARQ repair can be requested, so short blocks
            // (including TLS/StreamCore admission/nonce handshake tails sealed just after local key installation) keep full base-row
            // protection instead of scaling parity down toward one row that two losses can erase.
            baseRows = Math.Max(1, (baseRows * dataCount + _cfg.K - 1) / _cfg.K);
        }
        if (baseRows > 0)
        {
            Array.Clear(block.Parity, 0, baseRows * block.Stride);
            G0Gf256.AddMulBatch(block.Data, _cfg.K, block.Stride, block.Parity, block.Stride, baseRows, block.Coefficients);
        }
        if (baseRows == 0) _blocksSealedWithZeroParity++;
        slot.Active = true;
        slot.BlockId = _nextBlockId;
        slot.DataCount = (byte)dataCount;
        slot.ValidAppBytes = (uint)_pendingBytes;
        slot.BaseRows = (byte)baseRows;
        slot.DataSent = 0;
        slot.ParitySent = 0;
        slot.ExtraRowsEmitted = 0;
        slot.LastSeq = 0;
        slot.LastSendTimeUs = nowUs;
        slot.LastExtraRepairAtUs = 0;
        slot.HarqInFlightMask = 0;
        slot.HarqUnsentMask = 0;
        slot.LastHarqRepairAtUs = 0;
        slot.LastExtraParitySeq = 0;
        slot.LastHarqRepairSeq = 0;
        _lastSealedDataCount = (byte)dataCount;
        _lastSealedValidAppBytes = (uint)_pendingBytes;
        _nextBlockId++;
        _blocksSealed++;
        if (dataCount < _cfg.K) _blocksSealedPartial++;
        _generatedAppBytes += _pendingBytes;
        _regularQueuedPackets += dataCount + baseRows;
        _pendingBytes = 0;
        _pendingFirstByteUs = 0;
    }

    private void AnnounceEndIfNeeded()
    {
        if (_endAnnounced || _pendingBytes != 0) return;
        _endAnnounced = true;
        _endBlockIdExclusive = _nextBlockId;
        if (_nextBlockId == 0)
        {
            _finalDataCount = 0;
            _finalValidAppBytes = 0;
        }
        else
        {
            _finalDataCount = _lastSealedDataCount;
            _finalValidAppBytes = _lastSealedValidAppBytes;
        }
        _endTotalAppBytes = (ulong)_generatedAppBytes;
        _lastEndSentUs = -1;
    }

    private void RecordSent(SenderSlot slot, uint seq, long nowUs, bool updateBlockWatermark = true)
    {
        _sentPackets++;
        _sentWireBytes += _cfg.PacketWireBytes;
        // Repair packets are not part of the block's original data/parity watermark: keeping LastSeq/LastSendTimeUs
        // on the base transmission lets the settle guard prove that the original block is fully covered without
        // making each RepairData/extra-parity send restart the guard and serialize subsequent repairs one RTT apart.
        if (updateBlockWatermark)
        {
            slot.LastSeq = seq;
            slot.LastSendTimeUs = nowUs;
        }
        _attribution.OnPacketSent(seq, _controller.IsHighRateRegime);
        int idx = (int)(seq & SeqRingMask);
        _seqTags[idx] = seq;
        _seqTimesUs[idx] = nowUs;
    }

    private bool EnqueueRepair(RepairItem item, bool isData)
    {
        long cost = _cfg.PacketWireBytes;
        if (_repairQueueCount >= _cfg.MaxRepairQueueItems || _repairQueueBytes + cost > _cfg.MaxRepairQueueBytes)
        {
            if (isData && _parityRepairs.Count > 0)
            {
                _parityRepairs.Dequeue();
                _repairQueueCount--;
                _repairQueueBytes -= cost;
                _repairQueueDropped++;
            }
            else
            {
                _repairQueueDropped++;
                return false;
            }
        }
        if (isData) _dataRepairs.Enqueue(item);
        else _parityRepairs.Enqueue(item);
        _repairQueueCount++;
        _repairQueueBytes += cost;
        if (_repairQueueBytes > _repairQueueHighWatermarkBytes) _repairQueueHighWatermarkBytes = _repairQueueBytes;
        return true;
    }

    private bool TryDequeueRepair(out RepairItem item)
    {
        if (_dataRepairs.Count == 0 && _parityRepairs.Count == 0)
        {
            item = default;
            return false;
        }
        bool takeData;
        if (_dataRepairs.Count == 0) takeData = false;
        else if (_parityRepairs.Count == 0) takeData = true;
        else takeData = _consecutiveDataServed < _cfg.MaxDataRepairsBeforeParity;
        item = takeData ? _dataRepairs.Dequeue() : _parityRepairs.Dequeue();
        _repairQueueCount--;
        _repairQueueBytes -= _cfg.PacketWireBytes;
        if (takeData) _consecutiveDataServed++;
        else _consecutiveDataServed = 0;
        return true;
    }

    private bool TryConsumeRepairTokens()
    {
        long cost = _cfg.PacketWireBytes;
        if (_reportRepairTokens < cost)
        {
            _repairBytesReportLimited++;
            return false;
        }
        if (_repairRateTokens < cost)
        {
            _repairBytesRateLimited++;
            return false;
        }
        _reportRepairTokens -= cost;
        _repairRateTokens -= cost;
        _repairBytesQueued += cost;
        return true;
    }

    private void RefundRepairTokens()
    {
        long cost = _cfg.PacketWireBytes;
        _reportRepairTokens += cost;
        _repairRateTokens += cost;
        _repairBytesQueued -= cost;
    }

    public void ProcessReport(long nowUs, ReadOnlySpan<byte> packet)
    {
        bool authenticationEnabled = _reportAuth.IsEnabled;
        if (authenticationEnabled)
        {
            if (!WireFormat.IsReportAuthenticatedFlagged(packet))
            {
                // Untagged bootstrap/transition report: rejected fail-closed, but not an authentication failure.
                _reportAuthenticationPreKeyRejections++;
                return;
            }
            byte[]? authKey = _reportAuth.KeySnapshot;
            if (authKey is null || !ReportAuthentication.TryVerifyReport(packet, authKey))
            {
                _reportAuthenticationFailures++;
                return;
            }
        }
        else if (WireFormat.IsReportAuthenticatedFlagged(packet))
        {
            // The peer enabled its post-handshake key before ours was installed: this is a transition rejection,
            // not evidence of a bad HMAC (no local key exists yet to verify it).
            _reportAuthenticationPreKeyRejections++;
            return;
        }
        if (!WireFormat.TryParseReport(packet, out ReportData report))
        {
            _invalidReports++;
            return;
        }
        if (report.EntryCount > (uint)_cfg.MaxReportEntries)
        {
            _invalidReports++;
            return;
        }
        if (report.ReportSeq <= _lastReportSeq)
        {
            _replayReports++;
            return;
        }
        if (!authenticationEnabled && (ulong)report.ReportSeq - _lastReportSeq > MaxUntrustedReportSeqAdvance)
        {
            // A single unauthenticated bootstrap packet with an absurd future sequence (e.g. uint.MaxValue) must not
            // poison replay tracking and block later legitimate bootstrap reports needed for weak-network TLS recovery.
            _invalidReports++;
            return;
        }
        if (report.LargestPacketSeq > _packetSeq || report.ReceivedPackets > report.LargestPacketSeq
            || report.DeliveredBlockId > _nextBlockId || report.DeliveredAppBytes > (ulong)_generatedAppBytes)
        {
            _invalidReports++;
            return;
        }
        bool endAck = (report.Flags & WireFormat.FlagEndAcknowledged) != 0;
        if (endAck && (!_endAnnounced || report.DeliveredBlockId != _endBlockIdExclusive || report.DeliveredAppBytes != (ulong)_endTotalAppBytes))
        {
            _invalidReports++;
            return;
        }
        int entries = (int)report.EntryCount;
        Span<ReportEntry> parsed = stackalloc ReportEntry[WireFormat.MaxReportEntries];
        for (int i = 0; i < entries; i++)
        {
            ReportEntry entry = WireFormat.ReadReportEntry(packet, i);
            parsed[i] = entry;
            if (entry.BlockId >= _nextBlockId)
            {
                _invalidReports++;
                return;
            }
            SenderSlot? validationSlot = _slots[(int)(entry.BlockId % (uint)_cfg.WindowBlocks)];
            if (validationSlot is null || !validationSlot.Active || validationSlot.BlockId != entry.BlockId) continue;
            bool gap = (entry.Flags & WireFormat.EntryFlagGap) != 0;
            if (gap) continue;
            if (entry.DataCount != validationSlot.DataCount || entry.ValidAppBytes != validationSlot.ValidAppBytes)
            {
                _invalidReports++;
                return;
            }
            uint totalParity = (uint)_cfg.TotalParityRows;
            uint parityMaskLimit = totalParity >= 32 ? uint.MaxValue : (1u << (int)totalParity) - 1u;
            if ((entry.ParityMask & ~parityMaskLimit) != 0 || entry.ReceivedParity > _cfg.TotalParityRows)
            {
                _invalidReports++;
                return;
            }
        }
        _lastReportSeq = report.ReportSeq;
        _reportsReceived++;
        if (authenticationEnabled)
        {
            // A verified report with an authenticated tag is proof the peer installed the shared post-TLS key.
            // Only now are request-driven HARQ repairs possible, so partial-block parity scaling may resume.
            _reportAuthenticationPending = false;
        }
        if (endAck)
        {
            _peerEndAcknowledged = true;
        }
        if (report.DeliveredBlockId > _deliveredBlockId) _deliveredBlockId = Math.Min(report.DeliveredBlockId, _nextBlockId);
        if (report.DeliveredAppBytes > (ulong)_consumedAppBytes) _consumedAppBytes = (long)report.DeliveredAppBytes;
        ReleaseDelivered();
        long recvPackets = report.ReceivedPackets;
        if (_havePrevReport)
        {
            long dtUs = nowUs - _prevReportTimeUs;
            long deltaPackets = recvPackets - _prevRecvPackets;
            if (dtUs >= 500 && dtUs <= 500_000 && deltaPackets >= 0)
            {
                double bps = (double)deltaPackets * _cfg.PacketWireBytes * 8.0 * 1_000_000.0 / dtUs;
                _controller.OnBandwidthSample(nowUs, bps);
            }
            _controller.OnSentCounters(nowUs, _sentPackets);
            _controller.OnDeliveryCounters(nowUs, report.ReceivedPackets);
            if (_cfg.AdaptiveParity && recvPackets >= _prevLossRecvPackets && (long)report.LargestPacketSeq > _prevLossLargestSeq)
            {
                long deltaL = (long)report.LargestPacketSeq - _prevLossLargestSeq;
                if (deltaL >= _cfg.AdaptiveMinDeltaPackets)
                {
                    // Keep the adaptive loss window anchored at its previous evaluated boundary until enough sequence
                    // progress accumulates; resetting every report can leave parity at its initial rows even with no loss.
                    long lost = deltaL - (recvPackets - _prevLossRecvPackets);
                    if (lost < 0) lost = 0;
                    if (lost > deltaL) lost = deltaL;
                    _prevLossLargestSeq = (long)report.LargestPacketSeq;
                    _prevLossRecvPackets = recvPackets;
                    double sample = (double)lost / deltaL;
                    double nextLossEwma = ((1.0 - _cfg.AdaptiveLossEwmaAlpha) * _adaptiveLossEwma) + (_cfg.AdaptiveLossEwmaAlpha * sample);
                    int nextBaseRows = _cfg.NextBaseRowsForLoss(nextLossEwma, _controller.SrttMs, _adaptiveBaseRows);
                    if (_cfg.AdaptiveParitySuppressCongestionExpansion && nextBaseRows > _adaptiveBaseRows && _controller.CongestionSignaled)
                    {
                        // Queue-overflow loss observed while draining/RTT-inflated is congestion, not random path loss.
                        // Keep both the current loss estimate and parity rows so the congestion epoch cannot ratchet FEC overhead up.
                    }
                    else
                    {
                        _adaptiveLossEwma = nextLossEwma;
                        _adaptiveBaseRows = nextBaseRows;
                    }
                }
            }
        }
        if (!_havePrevReport || recvPackets >= _prevRecvPackets)
        {
            _havePrevReport = true;
            _prevReportTimeUs = nowUs;
            _prevRecvPackets = recvPackets;
        }
        if (report.LargestPacketSeq > _lastRttSeq)
        {
            uint largest = report.LargestPacketSeq;
            int idx = (int)(largest & SeqRingMask);
            if (_seqTags[idx] == largest)
            {
                long rttUs = nowUs - _seqTimesUs[idx];
                if (rttUs >= 0)
                {
                    _controller.OnRttSample(nowUs, rttUs);
                    if (_rttSampleCount < _rttSamplesMs.Length) _rttSamplesMs[_rttSampleCount++] = rttUs / 1000.0;
                }
            }
            _lastRttSeq = largest;
        }
        _attribution.OnReport(nowUs, report.LargestPacketSeq, report.ReceivedPackets, _controller);
        _reportRepairTokens = _reportRepairTokensMax;
        if (nowUs > _lastRepairRateRefillUs)
        {
            long dt = nowUs - _lastRepairRateRefillUs;
            _repairRateTokens += (long)((double)dt * _cfg.RepairBytesPerSecond / 1_000_000.0);
            if (_repairRateTokens > _cfg.RepairBytesPerSecond) _repairRateTokens = _cfg.RepairBytesPerSecond;
            _lastRepairRateRefillUs = nowUs;
        }
        int repairs = 0;
        // A RepairData symbol needs one full RTT plus report-timer slack to be reflected in a receiver report.
        // Fate keeps the cond2 rules; BBR uses its shorter hybrid retry interval (see RepairRetryIntervalUs).
        long repairIntervalUs = RepairRetryIntervalUs();
        if (entries > 0)
        {
            if (DiagnosticRepairTrace && nowUs - _lastRepairTraceUs >= 100_000)
            {
                _lastRepairTraceUs = nowUs;
                ReportEntry de = parsed[0];
                SenderSlot? ds = _slots[(int)(de.BlockId % (uint)_cfg.WindowBlocks)];
                int dmiss = -1;
                if (ds is not null && ds.Active && ds.BlockId == de.BlockId)
                {
                    ulong dv = ds.DataCount >= 64 ? ulong.MaxValue : (1UL << ds.DataCount) - 1UL;
                    dmiss = BitOperations.PopCount(((de.Flags & WireFormat.EntryFlagGap) != 0 ? dv : (~de.DataMask) & dv));
                }
                Console.Error.WriteLine($"REPAIRDIAG tMs={nowUs / 1000.0:F1} entries={entries} b0={de.BlockId} d0={de.DataCount} miss0={dmiss} par0={BitOperations.PopCount(de.ParityMask)} extra0={ds?.ExtraRowsEmitted ?? -1} inFlightH0={(ds is not null ? BitOperations.PopCount(ds.HarqInFlightMask) : 0)} dataSent0={ds?.DataSent ?? -1} paritySent0={ds?.ParitySent ?? -1} baseRows0={ds?.BaseRows ?? -1} age0Ms={(ds is not null ? (nowUs - ds.LastSendTimeUs) / 1000.0 : -1):F0} harqAge0Ms={(ds is not null ? (nowUs - ds.LastHarqRepairAtUs) / 1000.0 : -1):F0} ewma={_adaptiveLossEwma:F3} srtt={_controller.SrttMs:F0} high={(_adaptiveLossEwma >= _cfg.AdaptiveMidLossBelow)} delivered={_deliveredBlockId}");
            }
            int start = (int)(_repairCursor % (uint)entries);
            _repairCursor = (uint)((start + 1) % entries);
            // A receiver report can overtake reordered/lost packets and expose a transient mask that still has
            // symbols in flight. The settle guard waits max(RepairMinIntervalMs, 2*ReportIntervalMs,
            // RepairSettleRttFraction*SRTT); report.LargestPacketSeq >= slot.LastSeq proves every symbol of the
            // block was sent before a packet that already arrived, so watermark-covered losses need only the short
            // reorder guard (the old 1.25*SRTT wait delayed repairs by hundreds of ms at high RTT). Without the
            // watermark a bounded second age (2*guard) keeps a lost final sequence from stalling the tail forever.
            // The settle guard doubles as a reorder guard: keep its 25 ms floor independent of the repair pacing
            // interval so a loaded loopback or the public Internet cannot turn queued-but-not-yet-processed symbols into
            // premature repairs (which showed up as duplicate data/parity packets in zero-loss loopback tests).
            long settleGuardUs = Math.Max(Math.Max(_cfg.RepairMinIntervalMs * 1000L, 2L * _cfg.ReportIntervalMs * 1000L), (long)(_controller.SrttMs * 1000.0 * _cfg.RepairSettleRttFraction));
            // When the watermark does not yet cover the block, the report may have been built before the block's
            // packets finished arriving (an early report can arrive one full RTT after the sender burst). Keep the
            // original one-RTT-plus-margin scale there; only the watermark-covered case may use the short guard.
            long noWatermarkAgeUs = Math.Max(settleGuardUs * 2, (long)(_controller.SrttMs * 1000.0 * 1.25) + 2L * _cfg.ReportIntervalMs * 1000L + 20_000L);
            // Emitted extra parity rows are tracked until the receiver acknowledges them (or one RTT plus report
            // timer margin passes and they are presumed lost). Without this, every report received before the first
            // repair arrives looks like the same deficit and re-emits the whole batch, flooding useless parity rows.
            long extraRowAckTimeoutUs = Math.Max(_cfg.RepairMinIntervalMs * 1000L, (long)(_controller.SrttMs * 2000.0) + 2L * _cfg.ReportIntervalMs * 1000L + 30_000L);
            bool tokenLimited = false;
            int skipUnsent = 0, skipUnsettled = 0, skipDeferred = 0, skipInFlight = 0, skipEnqFail = 0;
            // Phase 1: selective data retransmits (gaps, or blocks whose extra-parity budget is exhausted) first.
            // Two phases keep data priority across entries even when phase 2 batches several parity rows for one block.
            // Reports list entries in ascending block id from the receiver's next in-order block, and delivery is
            // strictly in-order. Fill the repair budget for the earliest reported block before moving on instead of
            // spreading one symbol per block across a rotating cursor: at 20% loss a first block sealed with two
            // base rows needs ~10 HARQ symbols, and sharing the 8-repair-per-report budget with newer blocks that
            // already have 15-20 base rows held that first block (and therefore all later blocks) for hundreds of ms.
            for (int k = 0; k < entries && repairs < _cfg.RepairMaxPerReport && !tokenLimited; k++)
            {
                ReportEntry entry = parsed[k];
                int slotIndex = (int)(entry.BlockId % (uint)_cfg.WindowBlocks);
                SenderSlot? slot = _slots[slotIndex];
                if (slot is null || !slot.Active || slot.BlockId != entry.BlockId) continue;
                bool gap = (entry.Flags & WireFormat.EntryFlagGap) != 0;
                if (!gap && entry.DataCount != slot.DataCount) continue;
                if (slot.DataSent < slot.DataCount || slot.LastSeq == 0) { skipUnsent++; continue; } // block not fully dispatched to the wire yet
                if (slot.ParitySent < slot.BaseRows) { skipUnsent++; continue; }
                long blockAgeUs = nowUs - slot.LastSendTimeUs;
                bool settled = blockAgeUs >= settleGuardUs && (report.LargestPacketSeq >= slot.LastSeq || blockAgeUs >= noWatermarkAgeUs);
                if (!settled) { skipUnsettled++; continue; }
                ulong validData = slot.DataCount >= 64 ? ulong.MaxValue : (1UL << slot.DataCount) - 1UL;
                ulong missing = gap ? validData : ((~entry.DataMask) & validData);
                if (missing == 0) continue;
                slot.HarqInFlightMask &= missing;
                if (!UseLegacyLowRttHighLossRepairPacing && _adaptiveLossEwma >= _cfg.AdaptiveMidLossBelow
                    && slot.LastHarqRepairSeq != 0 && report.LargestPacketSeq >= slot.LastHarqRepairSeq)
                {
                    // The cumulative watermark now covers every RepairData packet the sender has written for this
                    // block. Keep only repairs still waiting in the sender queue: a missing symbol covered by the
                    // watermark was sent and lost, so retry it in this report instead of waiting a full
                    // 1.25*SRTT+margin timeout. This mirrors the extra-parity watermark rule on high-RTT paths.
                    slot.HarqInFlightMask &= slot.HarqUnsentMask;
                }
                int missingCount = BitOperations.PopCount(missing);
                int receivedParityCount = gap ? 0 : BitOperations.PopCount(entry.ParityMask);
                bool highLossHarq = _adaptiveLossEwma >= _cfg.AdaptiveMidLossBelow;
                // Defer to extra parity only when the remaining extra parity budget can actually close the deficit.
                // At high loss (for example a block sealed with 2 base rows on a 20% path) the missing symbols exceed
                // base parity + MaxExtraRepairRows indefinitely; emitting parity anyway spends a full report round on
                // rows that cannot decode the block and delays the targeted RepairData that can. In that regime send
                // RepairData directly so one report per RTT repairs missing symbols instead of waiting for parity to
                // be exhausted and then starting HARQ.
                int extraRowsRemaining = Math.Max(0, _cfg.MaxExtraRepairRows - slot.ExtraRowsEmitted);
                if (!gap && extraRowsRemaining > 0 && receivedParityCount < missingCount
                    && (!highLossHarq || missingCount - receivedParityCount <= extraRowsRemaining))
                { skipDeferred++; continue; } // remaining extra parity can close this block, or low-loss paths keep the parity-first policy
                ulong harqCandidates = missing & ~slot.HarqInFlightMask;
                if (harqCandidates == 0 && slot.HarqInFlightMask != 0 && nowUs - slot.LastHarqRepairAtUs >= repairIntervalUs)
                {
                    // Retain bits for repair packets queued but not yet written; clearing those would enqueue the
                    // same symbol twice under pacing or repair-queue pressure.
                    slot.HarqInFlightMask = slot.HarqUnsentMask;
                    harqCandidates = missing & ~slot.HarqInFlightMask;
                }
                if (harqCandidates == 0)
                {
                    // A forged or premature report can only ask for symbols already in flight; account the suppressed
                    // repair-wire amount under the report-side limiter instead of emitting duplicate RepairData.
                    _repairBytesReportLimited += _cfg.PacketWireBytes;
                    skipInFlight++;
                    continue;
                }
                // Outside the high-loss regime keep the one-symbol-per-entry-per-report fairness policy so gaps and
                // parity work share the budget (and remain compatible with MaxDataRepairsBeforeParity ordering).
                // At high loss the earliest block needs many data symbols before it can decode, so fill the report
                // budget for that block now rather than spending a full RTT on a single symbol.
                int symbolsForBlock = highLossHarq ? _cfg.RepairMaxPerReport : 1;
                for (int n = 0; n < symbolsForBlock && harqCandidates != 0 && repairs < _cfg.RepairMaxPerReport; n++)
                {
                    int row = BitOperations.TrailingZeroCount(harqCandidates);
                    if (!TryConsumeRepairTokens()) { tokenLimited = true; break; }
                    if (!EnqueueRepair(new RepairItem { Slot = slotIndex, BlockId = slot.BlockId, Row = row, IsData = true }, true))
                    {
                        RefundRepairTokens();
                        skipEnqFail++;
                        break;
                    }
                    slot.HarqInFlightMask |= 1UL << row;
                    slot.HarqUnsentMask |= 1UL << row;
                    slot.LastHarqRepairAtUs = nowUs;
                    repairs++;
                    harqCandidates &= harqCandidates - 1;
                }
            }
            // Phase 2: emit the whole reported extra-parity deficit up to the per-report/per-block budgets in one
            // report instead of one row per report round. Each row repairs one lost symbol; batching cuts the
            // serialized report-round latency when a block is short by more than one parity row.
            for (int k = 0; k < entries && repairs < _cfg.RepairMaxPerReport && !tokenLimited; k++)
            {
                ReportEntry entry = parsed[(start + k) % entries];
                int slotIndex = (int)(entry.BlockId % (uint)_cfg.WindowBlocks);
                SenderSlot? slot = _slots[slotIndex];
                if (slot is null || !slot.Active || slot.BlockId != entry.BlockId) continue;
                bool gap = (entry.Flags & WireFormat.EntryFlagGap) != 0;
                if (gap || entry.DataCount != slot.DataCount) continue;
                if (slot.DataSent < slot.DataCount || slot.LastSeq == 0) continue; // block not fully dispatched to the wire yet
                if (slot.ParitySent < slot.BaseRows) continue;
                long blockAgeUs = nowUs - slot.LastSendTimeUs;
                bool settled = blockAgeUs >= settleGuardUs && (report.LargestPacketSeq >= slot.LastSeq || blockAgeUs >= noWatermarkAgeUs);
                if (!settled) continue;
                ulong validData = slot.DataCount >= 64 ? ulong.MaxValue : (1UL << slot.DataCount) - 1UL;
                ulong missing = (~entry.DataMask) & validData;
                if (missing == 0) continue;
                int missingCount = BitOperations.PopCount(missing);
                int receivedParityCount = BitOperations.PopCount(entry.ParityMask);
                if (slot.ExtraRowsEmitted >= _cfg.MaxExtraRepairRows || receivedParityCount >= missingCount) continue;
                // If even all remaining extra parity rows cannot cover the missing data, extra parity cannot decode
                // this block on its own; phase 1 has already requested targeted RepairData symbols for the deficit.
                if (_adaptiveLossEwma >= _cfg.AdaptiveMidLossBelow && missingCount - receivedParityCount > _cfg.MaxExtraRepairRows - slot.ExtraRowsEmitted) continue;
                int receivedExtraRows = slot.BaseRows >= 32 ? 0 : BitOperations.PopCount(entry.ParityMask >> slot.BaseRows);
                int inFlightExtraRows = Math.Max(0, slot.ExtraRowsEmitted - receivedExtraRows);
                // A report whose largest sequence already covers this slot was built after every packet the sender
                // emitted for it (including extra parity rows) either arrived or was lost. Treat unreceived extra rows
                // as lost at that watermark instead of waiting the full conservative ack timeout; otherwise a single
                // dropped extra row stalled in-order delivery for 80 ms at 20 ms RTT and ~280 ms at 120 ms RTT.
                if (inFlightExtraRows > 0 && ((slot.LastExtraParitySeq != 0 && report.LargestPacketSeq >= slot.LastExtraParitySeq) || nowUs - slot.LastExtraRepairAtUs >= extraRowAckTimeoutUs)) inFlightExtraRows = 0;
                int deficit = missingCount - receivedParityCount - inFlightExtraRows;
                if (deficit <= 0) continue;
                // A repair parity packet can itself be lost; in that case a later report asks again and the block
                // waits another full RTT before it can be delivered in order. Once loss is measured above the
                // configured threshold, add a bounded number of parity rows to the first repair wave so one lost
                // repair does not add a whole recovery round trip while keeping low-loss paths byte-exact.
                int repairBudget = deficit + (_adaptiveLossEwma >= _cfg.RepairRedundancyMinLoss ? _cfg.RepairRedundancyRows : 0);
                int candidate = slot.BaseRows + slot.ExtraRowsEmitted;
                for (int n = 0; n < repairBudget && repairs < _cfg.RepairMaxPerReport && slot.ExtraRowsEmitted < _cfg.MaxExtraRepairRows; n++)
                {
                    while (candidate < _cfg.TotalParityRows && (entry.ParityMask & (1u << candidate)) != 0) candidate++;
                    if (candidate >= _cfg.TotalParityRows) break;
                    if (!TryConsumeRepairTokens()) { tokenLimited = true; break; }
                    if (!EnqueueRepair(new RepairItem { Slot = slotIndex, BlockId = slot.BlockId, Row = candidate, IsData = false }, false))
                    {
                        RefundRepairTokens();
                        break;
                    }
                    slot.ExtraRowsEmitted = candidate - slot.BaseRows + 1;
                    slot.LastExtraRepairAtUs = nowUs;
                    OwnFecBlock parityBlock = slot.Block!;
                    Array.Clear(parityBlock.Parity, candidate * parityBlock.Stride, parityBlock.Stride);
                    G0Gf256.AddMulRow(parityBlock.Data, _cfg.K, parityBlock.Stride, parityBlock.Parity, candidate * parityBlock.Stride, parityBlock.Stride, parityBlock.Coefficients, candidate * _cfg.K);
                    _extraRepairRowsQueued++;
                    repairs++;
                    candidate++;
                }
            }
            if (DiagnosticRepairTrace)
                Console.Error.WriteLine($"REPAIRDIAG_END tMs={nowUs / 1000.0:F1} entries={entries} repairs={repairs} tokenLimited={tokenLimited} hSent={_harqRepairPacketsSent} eSent={_extraRepairRowsSent} skipUnsent={skipUnsent} skipUnsettled={skipUnsettled} skipDeferred={skipDeferred} skipInFlight={skipInFlight} skipEnqFail={skipEnqFail} guardMs={settleGuardUs / 1000.0:F0} intervalMs={repairIntervalUs / 1000.0:F0}");
        }
    }

    internal long BlocksAllocated => _blocksAllocated;
    internal int PooledBlocks => _freeBlocks.Count;

    private void ReleaseDelivered()
    {
        while (_releasedBlockId < _nextBlockId)
        {
            SenderSlot? slot = _slots[(int)(_releasedBlockId % (uint)_cfg.WindowBlocks)];
            if (slot is null || !slot.Active || slot.BlockId != _releasedBlockId)
            {
                _releasedBlockId++;
                continue;
            }
            if (_releasedBlockId >= _deliveredBlockId) break;
            if (slot.DataSent < slot.DataCount || slot.ParitySent < slot.BaseRows) break;
            slot.Active = false;
            OwnFecBlock? releasedBlock = slot.Block;
            slot.Block = null;
            ReturnBlock(releasedBlock);
            _releasedBlockId++;
        }
    }

    private OwnFecBlock RentBlock()
    {
        if (_freeBlocks.Count > 0) return _freeBlocks.Pop();
        _blocksAllocated++;
        return new OwnFecBlock(_cfg.K, _cfg.TotalParityRows, _cfg.SymbolBytes);
    }

    private void ReturnBlock(OwnFecBlock? block)
    {
        // Keep only a small bounded free list per session: steady-state transfers recycle the large Data/Parity
        // arrays instead of allocating and collecting ~130 KiB per block (the Data array is LOH-sized at the
        // default geometry), while idle sessions retain at most MaxPooledBlocks blocks. A rented sender block is
        // reinitialized by LoadPending on its next seal, including tail padding and unused source symbols.
        if (block is not null && _freeBlocks.Count < MaxPooledBlocks) _freeBlocks.Push(block);
    }

    /// <summary>Called when REPORT authentication is first enabled after TLS/admission establishment. Untrusted bootstrap
    /// reports may have poisoned replay/ack/progress/estimator state; reset all control-plane-derived state while
    /// retaining actual sealed/sent data, slot lifetimes and packet sequence space. Already-released slots cannot be
    /// un-released, so future recovery relies on receiver reports and FEC/HARQ for still-active slots.</summary>
    public void ResetBootstrapControlState()
    {
        _lastReportSeq = 0;
        _peerEndAcknowledged = false;
        _deliveredBlockId = 0;
        _consumedAppBytes = 0;
        _havePrevReport = false;
        _prevReportTimeUs = 0;
        _prevRecvPackets = 0;
        _prevLossLargestSeq = 0;
        _prevLossRecvPackets = 0;
        _lastRttSeq = 0;
        _repairCursor = 0;
        _adaptiveLossEwma = _cfg.AdaptiveInitialLossEstimate;
        _adaptiveBaseRows = _cfg.InitialBaseParityRows;
    }

    /// <summary>Enables REPORT HMAC verification/signing for direct sender tests or callers holding the shared
    /// ReportAuthentication state, and resets report-derived bootstrap state.</summary>
    internal void EnableReportAuthentication(ReadOnlySpan<byte> key)
    {
        _reportAuth.Enable(key);
        // Keep _reportAuthenticationPending true until the first authenticated REPORT is accepted: any partial
        // block sealed before that (including a nonce/TLS tail already queued when the key was installed) still
        // has no authenticated HARQ fallback and keeps full base parity.
        ResetBootstrapControlState();
    }

    public void WritePacket(in OutgoingPacket packet, Span<byte> destination)
        => WritePacket(packet, destination, WireFormat.Version, 0);

    /// <summary>Writes a packet with the negotiated wire header (v2 40-byte or v3 27-byte compact); v3 carries the
    /// derived 8-byte session tag instead of the full session id and has an implicit payload length.</summary>
    public void WritePacket(in OutgoingPacket packet, Span<byte> destination, byte wireVersion, ulong sessionTag)
    {
        int headerLength = wireVersion == WireFormat.Version3 ? StreamCoreWire.CompactHeaderBytes : StreamCoreWire.HeaderBytes;
        if (packet.Kind == StreamCorePacketKind.End)
        {
            if (destination.Length < headerLength) throw new ArgumentException("Destination buffer too small.", nameof(destination));
            WireFormat.WriteHeaderForVersion(destination, wireVersion, StreamCorePacketKind.End, _context, sessionTag, 0, 0, packet.Seq, packet.BlockId, packet.ValidAppBytes, 0, packet.DataCount, 0);
            return;
        }
        if (destination.Length < headerLength + _cfg.SymbolBytes) throw new ArgumentException("Destination buffer too small.", nameof(destination));
        SenderSlot? slot = packet.Slot >= 0 ? _slots[packet.Slot] : null;
        if (slot is null || slot.Block is null) throw new InvalidOperationException("Sender slot is not active.");
        WireFormat.WriteHeaderForVersion(destination, wireVersion, packet.Kind, _context, sessionTag, 0, packet.PayloadLength, packet.Seq, packet.BlockId,
            packet.ValidAppBytes, packet.SymbolIndex, packet.DataCount, slot.BaseRows);
        OwnFecBlock block = slot.Block;
        ReadOnlySpan<byte> payload = packet.Kind == StreamCorePacketKind.Parity
            ? block.Parity.AsSpan(packet.SymbolIndex * block.Stride, _cfg.SymbolBytes)
            : block.Data.AsSpan(packet.SymbolIndex * block.Stride, _cfg.SymbolBytes);
        payload.CopyTo(destination.Slice(headerLength));
    }

    public double RttPercentileMs(double percentile)
    {
        if (_rttSampleCount == 0) return 0;
        double[] copy = new double[_rttSampleCount];
        Array.Copy(_rttSamplesMs, copy, _rttSampleCount);
        Array.Sort(copy);
        int idx = (int)Math.Ceiling(percentile * copy.Length) - 1;
        if (idx < 0) idx = 0;
        if (idx >= copy.Length) idx = copy.Length - 1;
        return copy[idx];
    }
}
