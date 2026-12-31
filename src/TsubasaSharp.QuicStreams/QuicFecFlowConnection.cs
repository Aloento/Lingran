using System.Buffers;
using System.Threading.Channels;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>
/// One QUIC-FEC/1 TCP flow direction pair over real MsQuic I/O: a reliable bidirectional
/// control stream (after the TcpExit open/status exchange) carries length-prefixed FEC control
/// frames, and RFC 9221 DATAGRAM frames carry CDRL symbols. The kernel is synchronous; this
/// adapter supplies bounded async send/receive queues, a 5 ms caller clock and fail-closed
/// teardown. DATAGRAM sends block on a bounded permit pool (backpressure) rather than dropping.
/// </summary>
internal sealed class QuicFecFlowConnection
{
    private const int MaxDatagramQueue = 512;
    private const int MaxControlQueue = 2048;
    private const int MaxBufferedDatagrams = 2048;
    private const int MaxBufferedControls = 2048;
    private const int MaxBufferedReports = 256;
    private const int SendWaitHighWater = 256;
    private const int ReceivedChunkOverheadBytes = 32;
    private const int TickIntervalMs = 5;

    private readonly MsQuicConnection _connection;
    private readonly MsQuicStream _controlStream;
    private readonly uint _flowId;
    private readonly QuicFecOptions _options;
    private readonly FecCapabilities _negotiated;
    private readonly int _symbolBytes;
    private int _srtMs;
    private readonly CancellationTokenSource _cts;
    private readonly CodedDatagramSender _sender;
    private readonly CodedDatagramReceiver _receiver;
    private readonly QuicFecSendCredit _connectionCredit;
    private readonly FecReceiveCredit _receiveCredit;
    private readonly Queue<ValueTask> _startedDatagrams = new();
    private readonly object _datagramQueueGate = new();
    private readonly SemaphoreSlim _datagramSignal = new(0, int.MaxValue);
    private readonly SemaphoreSlim _datagramSlots = new(MaxDatagramQueue, MaxDatagramQueue);
    private readonly Channel<byte[]> _received = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
    {
        SingleReader = true,
        SingleWriter = false,
        AllowSynchronousContinuations = false,
    });
    private readonly long _receivedBufferLimit;
    private readonly object _sendGate = new();
    private readonly object _receiveGate = new();
    private readonly object _receiveBufferGate = new();
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private readonly SemaphoreSlim _readGate = new(1, 1);
    private readonly QuicFecControlQueue _controlQueue = new();
    private readonly SemaphoreSlim _controlSignal = new(0, int.MaxValue);
    private readonly SemaphoreSlim _controlSlots = new(MaxControlQueue, MaxControlQueue);
    private readonly object _outGate = new();
    private readonly Queue<DatagramItem> _datagramOutQueue = new();
    private readonly Queue<ControlItem> _controlOutQueue = new();
    private readonly Queue<byte[]> _urgentControls = new();
    private readonly SemaphoreSlim _datagramOutSignal = new(0, int.MaxValue);
    private readonly SemaphoreSlim _controlOutSignal = new(0, int.MaxValue);
    private readonly SemaphoreSlim _urgentSignal = new(0, int.MaxValue);
    private TaskCompletionSource _outChanged = NewCompletion();
    private long _outEnqueuedSeq;
    private readonly SortedSet<long> _outstandingOutputs = new();
    private long _urgentEnqueuedSeq;
    private long _urgentStartedSeq;
    private int _outWaiters;
    private readonly object _pumpStartGate = new();
    private Task[] _pumps = [];
    private bool _pumpsStarted;
    private bool _disposed;
    private TaskCompletionSource? _datagramPumpHoldForTesting;
    private TaskCompletionSource? _datagramPumpHoldAfterStartedForTesting;
    private int _datagramPumpPauseAfterStartedForTesting = -1;
    private int _datagramPumpStartedSincePauseForTesting;
    private Func<FecDatagramHeader, bool>? _dropDatagramOutputForTesting;
    private byte[]? _pendingSyncControl;
    private long _pendingSyncSequence;
    private long _pendingSyncBarrierSequence;
    private long _lastEnqueuedDatagramSequence;
    private long _lastStartedDatagramSequence;
    private byte[]? _readLeftover;
    private int _readLeftoverOffset;
    private int _datagramOutstanding;
    private int _datagramProducers;
    private long _accountedInFlight;
    private long _bufferedReceiveBytes;
    private bool _receiveBufferClosed;
    private long _consumedBytes;
    private long _creditedBytes;
    private long _lastCreditReportMs;
    private long _lastRttSampleMs = long.MinValue / 4;
    private int _finished;
    private int _controlEof;
    private int _failureCode;
    private Exception? _failure;

    internal QuicFecFlowConnection(
        MsQuicConnection connection,
        MsQuicStream controlStream,
        uint flowId,
        QuicFecOptions options,
        FecCapabilities negotiated,
        int symbolBytes,
        int srtMs,
        CancellationToken connectionToken,
        QuicFecSendCredit? connectionCredit = null,
        FecReceiveCredit? receiveCredit = null,
        bool startPumps = true)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(controlStream);
        ArgumentNullException.ThrowIfNull(options);
        if (!options.Enabled) throw new InvalidOperationException("QUIC-FEC/1 is not enabled.");
        options.Validate();
        if (negotiated.Validate() != FecProtocolError.None || !negotiated.SupportsTcp) throw new ArgumentException("TCP FEC capability was not negotiated.", nameof(negotiated));
        if (symbolBytes < 1 || symbolBytes > Math.Min(options.MaxSymbolBytes, negotiated.MaxSymbolBytes)) throw new ArgumentOutOfRangeException(nameof(symbolBytes));
        _connection = connection;
        _controlStream = controlStream;
        _flowId = flowId;
        _options = options;
        _negotiated = negotiated;
        _symbolBytes = symbolBytes;
        _srtMs = Math.Max(0, srtMs);
        _connectionCredit = connectionCredit ?? new QuicFecSendCredit(options.ConnectionWindowBytes);
        _receiveCredit = receiveCredit ?? new FecReceiveCredit(options.ConnectionWindowBytes);
        _receivedBufferLimit = (long)options.FlowWindowBytes + _symbolBytes + 64 * 1024;
        _cts = CancellationTokenSource.CreateLinkedTokenSource(connectionToken);
        _sender = new CodedDatagramSender(flowId, options, negotiated, symbolBytes, _srtMs, SendDatagramCallback, SendControlCallback, deferRepairEncoding: true);
        _receiver = new CodedDatagramReceiver(flowId, options, negotiated, _srtMs, ReceiveDataCallback, ReceiveEndCallback, SendControlCallback, _receiveCredit);
        // Start the causal feedback clock before any data block can close, so early
        // receiver reports already carry a nonzero echo and report metadata is ordered.
        _sender.SendInitialSync(Environment.TickCount64);
        if (startPumps) StartPumps();
    }

    // Pump startup can be deferred so a caller can register this flow before the peer is
    // allowed to send: all early output/feedback stays queued in memory until StartPumps().
    internal void StartPumps()
    {
        lock (_pumpStartGate)
        {
            if (_pumpsStarted || _disposed) return;
            _pumpsStarted = true;
            _pumps =
            [
                Task.Run(DatagramOutputPumpAsync),
                Task.Run(ControlQueuePumpAsync),
                Task.Run(UrgentOutputPumpAsync),
                Task.Run(DatagramSendPumpAsync),
                Task.Run(ControlOutPumpAsync),
                Task.Run(ControlInPumpAsync),
                Task.Run(TickLoopAsync),
            ];
        }
    }

    internal uint FlowId => _flowId;
    internal int SymbolBytes => _symbolBytes;
    internal int SrtMs => _srtMs;
    internal bool IsSendingCompleted => _sender.IsCompleted;
    internal bool IsReceiveCompleted => _receiver.EndOfStreamDelivered;
    internal bool IsFinished => Volatile.Read(ref _finished) != 0;
    internal long DataSymbolsSent => _sender.DataSymbolsSent;
    internal long RepairSymbolsSent => _sender.RepairSymbolsSent;
    internal long DirectRetransmits => _sender.DirectRetransmits;
    internal long DirectRetransmitRounds => _sender.DirectRetransmitRounds;
    internal long BlocksCompleted => _receiver.BlocksCompleted;
    internal long BlocksDecoded => _receiver.BlocksDecoded;
    internal long DataSymbolsReceived => _receiver.DataSymbolsReceived;
    internal long ParitySymbolsReceived => _receiver.ParitySymbolsReceived;
    internal long RetainedReceiveBytes => _receiver.RetainedBlockBytes;
    internal long ReceiveCreditUsed => _receiveCredit.UsedBytes;
    internal long QueuedReceiveReservedBytes => Interlocked.Read(ref _bufferedReceiveBytes);
    internal double LossEstimate => _sender.LossEstimate;
    internal int UnackedBlocks => _sender.UnackedBlockCount;
    internal int CurrentRttMs => _sender.CurrentRttMs;
    internal long FreshReportsAccepted => _sender.FreshReportsAccepted;
    internal long StaleReportsRejected => _sender.StaleReportsRejected;
    internal long LastReportAgeMs => _sender.LastReportAgeMs;
    internal long LossSamplesObserved => _sender.LossSamplesObserved;
    internal double LastObservedLoss => _sender.LastObservedLoss;
    internal long InitialRepairSymbolsSent => _sender.InitialRepairSymbolsSent;
    internal long HarqRepairSymbolsSent => _sender.HarqRepairSymbolsSent;
    internal long TargetMisses => _sender.TargetMisses;
    internal long ReportsReceived => _sender.ReportsReceived;
    internal long ReportCount => _receiver.ReportCount;
    internal long CompletedRawSamplesRecorded => _receiver.CompletedRawSamplesRecorded;
    internal long SyncFramesReceived => _receiver.SyncFramesReceived;

    internal string GetDiagnosticState()
    {
        string outState;
        lock (_outGate)
        {
            outState = $"outDQ={_datagramOutQueue.Count} outCQ={_controlOutQueue.Count} outUQ={_urgentControls.Count} outstanding={_outstandingOutputs.Count} minOutstanding={(_outstandingOutputs.Count > 0 ? _outstandingOutputs.Min : 0)} enqSeq={_outEnqueuedSeq} lastDatSeq={_lastEnqueuedDatagramSequence} lastStartedDatSeq={_lastStartedDatagramSequence} pendingSync={_pendingSyncControl is not null} syncSeq={_pendingSyncSequence} syncBarrier={_pendingSyncBarrierSequence} urgent={_urgentStartedSeq}/{_urgentEnqueuedSeq}";
        }
        string sendState;
        lock (_sendGate)
        {
            sendState = $"senderSendCredit={_sender.AvailableSendCredit} senderInFlight={_sender.InFlightBytes} unacked={_sender.UnackedBlockCount} nextBlock={_sender.NextBlockId} completed={_sender.IsCompleted} aborted={_sender.IsAborted} accountedInFlight={_accountedInFlight} connCredit={_connectionCredit.UsedBytes}/{_connectionCredit.LimitBytes}";
        }
        string recvState;
        lock (_receiveGate)
        {
            recvState = $"rxDelivered={_receiver.DeliveredBytes} rxNext={_receiver.NextDeliverBlockId} rxBlocks={_receiver.RetainedBlockCount} rxRetained={_receiver.RetainedBlockBytes} rxQueuedReserved={Interlocked.Read(ref _bufferedReceiveBytes)} rxCredit={_receiveCredit.UsedBytes}/{_receiveCredit.LimitBytes} rxBlocked={_receiver.DeliveryBlocked} rxCompleted={_receiver.BlocksCompleted} rxDataRx={_receiver.DataSymbolsReceived} rxParityRx={_receiver.ParitySymbolsReceived} rxReports={_receiver.ReportCount} rxMemoryDrops={_receiver.MemoryDrops} rxOowDrops={_receiver.OutOfWindowDrops} rxEof={_receiver.EndOfStreamDelivered} rxFin={_receiver.FinReceived} consume={Interlocked.Read(ref _consumedBytes)} credited={Interlocked.Read(ref _creditedBytes)}";
        }
        return $"[flow={_flowId} finished={Volatile.Read(ref _finished)} controlEof={Volatile.Read(ref _controlEof)} failureCode={Volatile.Read(ref _failureCode)} datagramOutstanding={Volatile.Read(ref _datagramOutstanding)} datagramProducers={Volatile.Read(ref _datagramProducers)} datagramSlots={_datagramSlots.CurrentCount} controlSlots={_controlSlots.CurrentCount} {outState} {sendState} {recvState}]";
    }

    internal int ReserveReceiveCreditForTesting(int bytes) => _receiveCredit.TryAcquire(bytes);

    internal void ReleaseReceiveCreditForTesting(int bytes) => _receiveCredit.Release(bytes);

    internal QuicFecFlowStatistics GetStatistics()
    {
        long dataSent, repairSent, initialRepair, harqRepair, harqRounds, directRetransmits, directRounds;
        int maxParity, lastPlannedParity, unacked;
        bool lastTargetMet;
        long targetMisses, reportsReceived, reportEntries, fresh, stale, echoLess, lastAge, samples;
        int lastLost, lastTotal;
        double lastLoss, lossEstimate, burstGuard;
        long liveSamples, completedSamples, absenceSamples, completedRawProcessed;
        int rtt;
        long windowLost, windowTotal;
        lock (_sendGate)
        {
            rtt = _sender.CurrentRttMs;
            lossEstimate = _sender.LossEstimate;
            unacked = _sender.UnackedBlockCount;
            dataSent = _sender.DataSymbolsSent;
            repairSent = _sender.RepairSymbolsSent;
            initialRepair = _sender.InitialRepairSymbolsSent;
            harqRepair = _sender.HarqRepairSymbolsSent;
            harqRounds = _sender.HarqRounds;
            directRetransmits = _sender.DirectRetransmits;
            directRounds = _sender.DirectRetransmitRounds;
            maxParity = _sender.MaxParitySentPerBlock;
            lastPlannedParity = _sender.LastPlannedParity;
            lastTargetMet = _sender.LastPlannedTargetMet;
            targetMisses = _sender.TargetMisses;
            reportsReceived = _sender.ReportsReceived;
            reportEntries = _sender.ReportEntriesReceived;
            fresh = _sender.FreshReportsAccepted;
            stale = _sender.StaleReportsRejected;
            echoLess = _sender.EchoLessReportsRejected;
            lastAge = _sender.LastReportAgeMs;
            samples = _sender.LossSamplesObserved;
            lastLost = _sender.LastObservedLost;
            lastTotal = _sender.LastObservedTotal;
            lastLoss = _sender.LastObservedLoss;
            liveSamples = _sender.LiveEntrySamples;
            completedSamples = _sender.CompletedEntrySamples;
            absenceSamples = _sender.AbsenceSamples;
            completedRawProcessed = _sender.CompletedRawSamplesProcessed;
            windowLost = _sender.LossWindowLost;
            windowTotal = _sender.LossWindowTotal;
            burstGuard = _sender.LossBurstGuard;
        }
        long blocksCompleted, blocksDecoded, dataReceived, parityReceived, reportCount, rawRecorded, syncs;
        long retainedBytes, creditUsed, memoryDrops, outOfWindowDrops, duplicateDrops, decodeFailures;
        uint nextDeliverBlockId; int retainedBlockCount;
        lock (_receiveGate)
        {
            blocksCompleted = _receiver.BlocksCompleted;
            blocksDecoded = _receiver.BlocksDecoded;
            dataReceived = _receiver.DataSymbolsReceived;
            parityReceived = _receiver.ParitySymbolsReceived;
            reportCount = _receiver.ReportCount;
            rawRecorded = _receiver.CompletedRawSamplesRecorded;
            syncs = _receiver.SyncFramesReceived;
            retainedBytes = _receiver.RetainedBlockBytes;
            creditUsed = _receiveCredit.UsedBytes;
            memoryDrops = _receiver.MemoryDrops;
            outOfWindowDrops = _receiver.OutOfWindowDrops;
            duplicateDrops = _receiver.DuplicateDrops;
            decodeFailures = _receiver.DecodeFailures;
            nextDeliverBlockId = _receiver.NextDeliverBlockId;
            retainedBlockCount = _receiver.RetainedBlockCount;
        }
        return new QuicFecFlowStatistics
        {
            FlowId = _flowId,
            CurrentRttMs = rtt,
            LossEstimate = lossEstimate,
            UnackedBlocks = unacked,
            DataSymbolsSent = dataSent,
            RepairSymbolsSent = repairSent,
            InitialRepairSymbolsSent = initialRepair,
            HarqRepairSymbolsSent = harqRepair,
            HarqRounds = harqRounds,
            DirectRetransmits = directRetransmits,
            DirectRetransmitRounds = directRounds,
            MaxParitySentPerBlock = maxParity,
            LastPlannedParity = lastPlannedParity,
            LastPlannedTargetMet = lastTargetMet,
            TargetMisses = targetMisses,
            ReportsReceived = reportsReceived,
            ReportEntriesReceived = reportEntries,
            FreshReportsAccepted = fresh,
            StaleReportsRejected = stale,
            EchoLessReportsRejected = echoLess,
            LastReportAgeMs = lastAge,
            LossSamplesObserved = samples,
            LastObservedLost = lastLost,
            LastObservedTotal = lastTotal,
            LastObservedLoss = lastLoss,
            LossWindowLost = windowLost,
            LossWindowTotal = windowTotal,
            LossBurstGuard = burstGuard,
            LiveEntrySamples = liveSamples,
            CompletedEntrySamples = completedSamples,
            AbsenceSamples = absenceSamples,
            CompletedRawSamplesProcessed = completedRawProcessed,
            CompletedRawSamplesRecorded = rawRecorded,
            SyncFramesReceived = syncs,
            BlocksCompleted = blocksCompleted,
            BlocksDecoded = blocksDecoded,
            DataSymbolsReceived = dataReceived,
            ParitySymbolsReceived = parityReceived,
            ReportCount = reportCount,
            RetainedReceiveBytes = retainedBytes,
            ReceiveCreditUsed = creditUsed,
            MemoryDrops = memoryDrops,
            OutOfWindowDrops = outOfWindowDrops,
            DuplicateDrops = duplicateDrops,
            DecodeFailures = decodeFailures,
            QueuedReceiveReservedBytes = Interlocked.Read(ref _bufferedReceiveBytes),
            NextDeliverBlockId = nextDeliverBlockId,
            RetainedBlockCount = retainedBlockCount,
            NextBlockId = _sender.NextBlockId,
        };
    }

    private static TaskCompletionSource NewCompletion() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private void SendDatagramCallback(ReadOnlySpan<byte> datagram)
    {
        Interlocked.Increment(ref _datagramProducers);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(datagram.Length);
        try
        {
            // Never wait for a send slot while the kernel gate is held. The bounded output
            // pump waits for permits and starts MsQuic sends outside kernel locks; the rented
            // buffer is returned as soon as MsQuic copies the span synchronously.
            datagram.CopyTo(buffer);
            EnqueueDatagram(buffer, datagram.Length);
        }
        catch
        {
            ArrayPool<byte>.Shared.Return(buffer);
            throw;
        }
        finally
        {
            Interlocked.Decrement(ref _datagramProducers);
        }
    }

    private void SendControlCallback(FecControlFrame frame)
    {
        bool isReport = frame is FecReportFrame or FecReportV2Frame;
        if (frame is FecReportFrame report)
        {
            // Application credit is released only as bytes are consumed by ReadAsync, not when
            // they merely enter the receive queue. Keep the peer's flow window tied to consumption.
            long consumed = Interlocked.Read(ref _consumedBytes);
            ulong credit = consumed > 0 ? (ulong)consumed : 0UL;
            if (credit < report.DeliveredBytes)
                report = report with { DeliveredBytes = credit };
            frame = report;
            UpdateMax(ref _creditedBytes, (long)Math.Min(report.DeliveredBytes, (ulong)long.MaxValue));
        }
        else if (frame is FecReportV2Frame reportV2)
        {
            long consumed = Interlocked.Read(ref _consumedBytes);
            ulong credit = consumed > 0 ? (ulong)consumed : 0UL;
            if (credit < reportV2.DeliveredBytes)
                reportV2 = reportV2 with { DeliveredBytes = credit };
            frame = reportV2;
            UpdateMax(ref _creditedBytes, (long)Math.Min(reportV2.DeliveredBytes, (ulong)long.MaxValue));
        }
        byte[] encoded = FecControlFrameCodec.Encode(frame);
        if (isReport) EnqueueUrgentControl(encoded);
        else if (frame is FecSyncFrame) EnqueueSyncOutput(encoded);
        else EnqueueControlOutput(encoded);
    }

    private readonly record struct DatagramItem(byte[] Buffer, int Length, long Sequence);

    private readonly record struct ControlItem(byte[] Data, long Sequence);

    private long EnqueueDatagram(byte[] buffer, int length)
    {
        long sequence;
        lock (_outGate)
        {
            if (_datagramOutQueue.Count >= MaxBufferedDatagrams)
                throw new QuicFecOutputQueueFullException("QUIC-FEC outbound datagram queue is full; failing the flow rather than growing without bound.");
            sequence = ++_outEnqueuedSeq;
            _lastEnqueuedDatagramSequence = sequence;
            _outstandingOutputs.Add(sequence);
            _datagramOutQueue.Enqueue(new DatagramItem(buffer, length, sequence));
        }
        _datagramOutSignal.Release();
        return sequence;
    }

    private void EnqueueControlOutput(byte[] encoded)
    {
        lock (_outGate)
        {
            if (_controlOutQueue.Count >= MaxBufferedControls)
                throw new QuicFecOutputQueueFullException("QUIC-FEC outbound control queue is full; failing the flow rather than growing without bound.");
            long sequence = ++_outEnqueuedSeq;
            _outstandingOutputs.Add(sequence);
            _controlOutQueue.Enqueue(new ControlItem(encoded, sequence));
        }
        _controlOutSignal.Release();
    }

    // Bounded local output failure, distinct from a malformed peer datagram/control frame.
    private sealed class QuicFecOutputQueueFullException : InvalidOperationException
    {
        internal QuicFecOutputQueueFullException(string message) : base(message) { }
    }

    private void EnqueueSyncOutput(byte[] encoded)
    {
        bool released = false;
        lock (_outGate)
        {
            if (_pendingSyncControl is null)
            {
                _pendingSyncSequence = ++_outEnqueuedSeq;
                _outstandingOutputs.Add(_pendingSyncSequence);
            }
            _pendingSyncControl = encoded;
            // Every datagram enqueued before this SYNC must reach the output pump's started
            // watermark before the SYNC is allowed onto the reliable control stream.
            _pendingSyncBarrierSequence = _lastEnqueuedDatagramSequence;
            released = ReleasePendingSyncLocked();
        }
        if (released) _controlOutSignal.Release();
    }

    private bool ReleasePendingSyncLocked()
    {
        if (_pendingSyncControl is null || _pendingSyncBarrierSequence > _lastStartedDatagramSequence) return false;
        if (_controlOutQueue.Count >= MaxBufferedControls)
            throw new QuicFecOutputQueueFullException("QUIC-FEC outbound control queue is full; failing the flow rather than growing without bound.");
        _controlOutQueue.Enqueue(new ControlItem(_pendingSyncControl, _pendingSyncSequence));
        _pendingSyncControl = null;
        return true;
    }

    private void EnqueueUrgentControl(byte[] encoded)
    {
        lock (_outGate)
        {
            if (_urgentControls.Count >= MaxBufferedReports)
                throw new QuicFecOutputQueueFullException("QUIC-FEC report queue is full; failing the flow rather than growing without bound.");
            _urgentControls.Enqueue(encoded);
            _urgentEnqueuedSeq++;
        }
        _urgentSignal.Release();
    }

    private long CurrentOutputSequence()
    {
        lock (_outGate) return _outEnqueuedSeq;
    }

    private int PendingDatagramOutputCount()
    {
        lock (_outGate) return _datagramOutQueue.Count;
    }

    // Exposed internally so backpressure tests can assert the hard queue bounds.
    internal int BufferedDatagramOutputCount => PendingDatagramOutputCount();
    internal int BufferedControlOutputCount { get { lock (_outGate) return _controlOutQueue.Count; } }
    internal int BufferedReportOutputCount { get { lock (_outGate) return _urgentControls.Count; } }

    internal void PauseDatagramOutputPumpForTesting()
    {
        Interlocked.Exchange(ref _datagramPumpHoldForTesting, NewCompletion());
    }

    internal void ResumeDatagramOutputPumpForTesting()
    {
        Interlocked.Exchange(ref _datagramPumpPauseAfterStartedForTesting, -1);
        TaskCompletionSource? afterStarted = Interlocked.Exchange(ref _datagramPumpHoldAfterStartedForTesting, null);
        afterStarted?.TrySetResult();
        TaskCompletionSource? hold = Interlocked.Exchange(ref _datagramPumpHoldForTesting, null);
        hold?.TrySetResult();
    }

    // Deterministic pause point for output-start gating tests: allow exactly the requested
    // number of DATAGRAM sends to start, then hold the pump before dequeuing the next item.
    internal void PauseDatagramOutputPumpAfterStartedForTesting(int startedCount)
    {
        if (startedCount < 0) throw new ArgumentOutOfRangeException(nameof(startedCount));
        Interlocked.Exchange(ref _datagramPumpHoldAfterStartedForTesting, NewCompletion());
        Interlocked.Exchange(ref _datagramPumpStartedSincePauseForTesting, 0);
        Interlocked.Exchange(ref _datagramPumpPauseAfterStartedForTesting, startedCount);
    }

    // Test-only network-loss injection after local output is admitted: the matching datagram
    // is not handed to MsQuic, but still advances the local output-start watermark exactly as a
    // packet lost on the wire would after leaving the sender.
    internal void DropMatchingDatagramOutputForTesting(Func<FecDatagramHeader, bool> predicate)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        Volatile.Write(ref _dropDatagramOutputForTesting, predicate);
    }

    private bool IsOutputIdle
    {
        get
        {
            lock (_outGate)
            {
                return _datagramOutQueue.Count == 0 && _controlOutQueue.Count == 0
                    && _pendingSyncControl is null && _urgentControls.Count == 0
                    && _outstandingOutputs.Count == 0 && _urgentStartedSeq == _urgentEnqueuedSeq;
            }
        }
    }

    private async ValueTask WaitOutputStartedAsync(long targetSequence, CancellationToken cancellationToken)
    {
        while (true)
        {
            Task signal;
            lock (_outGate)
            {
                if (_outstandingOutputs.Count == 0 || _outstandingOutputs.Min > targetSequence) return;
                signal = _outChanged.Task;
                _outWaiters++;
            }
            try
            {
                await signal.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                lock (_outGate) _outWaiters--;
            }
        }
    }

    private void MarkOutputStarted(long sequence)
    {
        TaskCompletionSource? signal = null;
        lock (_outGate)
        {
            _outstandingOutputs.Remove(sequence);
            if (_outWaiters > 0)
            {
                signal = _outChanged;
                _outChanged = NewCompletion();
            }
        }
        signal?.TrySetResult();
    }

    private void MarkDatagramOutputStarted(long sequence)
    {
        bool releasedSync = false;
        TaskCompletionSource? signal = null;
        lock (_outGate)
        {
            if (sequence > _lastStartedDatagramSequence) _lastStartedDatagramSequence = sequence;
            _outstandingOutputs.Remove(sequence);
            releasedSync = ReleasePendingSyncLocked();
            if (_outWaiters > 0)
            {
                signal = _outChanged;
                _outChanged = NewCompletion();
            }
        }
        if (releasedSync) _controlOutSignal.Release();
        signal?.TrySetResult();
    }

    private void MarkUrgentOutputStarted()
    {
        lock (_outGate) _urgentStartedSeq++;
    }

    private async Task UrgentOutputPumpAsync()
    {
        try
        {
            while (true)
            {
                await _urgentSignal.WaitAsync(_cts.Token).ConfigureAwait(false);
                byte[] encoded;
                lock (_outGate)
                {
                    if (_urgentControls.Count == 0) continue;
                    encoded = _urgentControls.Dequeue();
                }
                await _controlSlots.WaitAsync(_cts.Token).ConfigureAwait(false);
                if (_controlQueue.TryBeginProduce())
                {
                    try
                    {
                        _controlQueue.Enqueue(encoded);
                        _controlSignal.Release();
                    }
                    finally
                    {
                        _controlQueue.EndProduce();
                    }
                }
                else
                {
                    _controlSlots.Release();
                }
                MarkUrgentOutputStarted();
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
        }
    }

    private async Task DatagramOutputPumpAsync()
    {
        try
        {
            while (true)
            {
                TaskCompletionSource? hold = Volatile.Read(ref _datagramPumpHoldForTesting);
                if (hold is not null) await hold.Task.WaitAsync(_cts.Token).ConfigureAwait(false);
                int pauseAfter = Volatile.Read(ref _datagramPumpPauseAfterStartedForTesting);
                if (pauseAfter >= 0 && Volatile.Read(ref _datagramPumpStartedSincePauseForTesting) >= pauseAfter)
                {
                    TaskCompletionSource? startedHold = Volatile.Read(ref _datagramPumpHoldAfterStartedForTesting);
                    if (startedHold is not null) await startedHold.Task.WaitAsync(_cts.Token).ConfigureAwait(false);
                }
                await _datagramOutSignal.WaitAsync(_cts.Token).ConfigureAwait(false);
                DatagramItem item;
                TaskCompletionSource? deferredHold = null;
                lock (_outGate)
                {
                    // Recheck the deterministic test hold at the dequeue point. A pump already
                    // waiting on the signal when PauseDatagramOutputPumpForTesting() runs must
                    // not slip one extra item through before observing the hold.
                    deferredHold = Volatile.Read(ref _datagramPumpHoldForTesting);
                    if (deferredHold is not null) { item = default; }
                    else
                    {
                        if (_datagramOutQueue.Count == 0) continue;
                        item = _datagramOutQueue.Dequeue();
                    }
                }
                if (deferredHold is not null)
                {
                    await deferredHold.Task.WaitAsync(_cts.Token).ConfigureAwait(false);
                    // Restore the signal consumed above so the queued item is still dequeued
                    // after the hold is released.
                    _datagramOutSignal.Release();
                    continue;
                }
                bool started = false;
                bool decoded = FecDatagramCodec.TryDecode(item.Buffer.AsSpan(0, item.Length), out FecDatagramHeader header, out _);
                try
                {
                    bool droppedForTesting = decoded && header.Mode == FecDatagramMode.Tcp
                        && Volatile.Read(ref _dropDatagramOutputForTesting)?.Invoke(header) == true;
                    if (droppedForTesting)
                    {
                        started = true;
                        if (header.Mode == FecDatagramMode.Tcp)
                        {
                            long now = Environment.TickCount64;
                            lock (_sendGate)
                            {
                                if (header.Type == FecDatagramType.Data)
                                    _sender.MarkDataOutputStarted(header.BlockId, header.SymbolIndex, now);
                                else if (header.Type == FecDatagramType.Repair)
                                    _sender.MarkRepairOutputStarted(header.BlockId, header.BlockK, header.SymbolIndex - header.BlockK, now);
                            }
                        }
                    }
                    else
                    {
                        await _datagramSlots.WaitAsync(_cts.Token).ConfigureAwait(false);
                        Interlocked.Increment(ref _datagramProducers);
                        try
                        {
                            ValueTask pending;
                            try
                            {
                                pending = _connection.SendDatagramPooledSpanAsync(item.Buffer.AsSpan(0, item.Length));
                            }
                            catch
                            {
                                _datagramSlots.Release();
                                throw;
                            }
                            started = true;
                            lock (_datagramQueueGate)
                            {
                                Interlocked.Increment(ref _datagramOutstanding);
                                _startedDatagrams.Enqueue(pending);
                            }
                            try
                            {
                                if (decoded && header.Mode == FecDatagramMode.Tcp)
                                {
                                    long now = Environment.TickCount64;
                                    lock (_sendGate)
                                    {
                                        if (header.Type == FecDatagramType.Data)
                                            _sender.MarkDataOutputStarted(header.BlockId, header.SymbolIndex, now);
                                        else if (header.Type == FecDatagramType.Repair)
                                            _sender.MarkRepairOutputStarted(header.BlockId, header.BlockK, header.SymbolIndex - header.BlockK, now);
                                    }
                                }
                            }
                            finally
                            {
                                _datagramSignal.Release();
                            }
                        }
                        finally
                        {
                            Interlocked.Decrement(ref _datagramProducers);
                        }
                    }
                }
                finally
                {
                    // SendDatagramPooledSpanAsync copies synchronously before returning.
                    ArrayPool<byte>.Shared.Return(item.Buffer);
                    if (started) MarkDatagramOutputStarted(item.Sequence);
                    if (started && Volatile.Read(ref _datagramPumpPauseAfterStartedForTesting) >= 0)
                        Interlocked.Increment(ref _datagramPumpStartedSincePauseForTesting);
                }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
        }
    }

    private async Task ControlQueuePumpAsync()
    {
        try
        {
            while (true)
            {
                await _controlOutSignal.WaitAsync(_cts.Token).ConfigureAwait(false);
                ControlItem item;
                lock (_outGate)
                {
                    if (_controlOutQueue.Count == 0) continue;
                    item = _controlOutQueue.Dequeue();
                }
                try
                {
                    await _controlSlots.WaitAsync(_cts.Token).ConfigureAwait(false);
                    if (_controlQueue.TryBeginProduce())
                    {
                        try
                        {
                            _controlQueue.Enqueue(item.Data);
                            _controlSignal.Release();
                        }
                        finally
                        {
                            _controlQueue.EndProduce();
                        }
                    }
                    else
                    {
                        _controlSlots.Release();
                    }
                    MarkOutputStarted(item.Sequence);
                }
                catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                {
                    throw;
                }
                catch
                {
                    MarkOutputStarted(item.Sequence);
                    throw;
                }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
        }
    }

    private bool ReceiveDataCallback(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return true;
        int add = data.Length + ReceivedChunkOverheadBytes;
        bool reserved = false;
        lock (_receiveBufferGate)
        {
            if (Volatile.Read(ref _finished) == 0 && !_receiveBufferClosed
                && _bufferedReceiveBytes + add <= _receivedBufferLimit)
            {
                int granted = _receiveCredit.TryAcquire(add);
                if (granted == add)
                {
                    _bufferedReceiveBytes += add;
                    reserved = true;
                }
                else if (granted > 0)
                {
                    _receiveCredit.Release(granted);
                }
            }
        }
        // The block stays retained (and charged to the same ledger) when the shared queued-chunk
        // budget cannot currently accept another chunk. Tick retries once ReadAsync frees credit.
        if (!reserved) return false;
        bool written;
        try
        {
            byte[] copy = new byte[data.Length];
            data.CopyTo(copy);
            written = _received.Writer.TryWrite(copy);
        }
        catch
        {
            ReleaseReceivedBuffer(data.Length, chunkCompleted: true);
            throw;
        }
        if (!written) ReleaseReceivedBuffer(data.Length, chunkCompleted: true);
        return written;
    }

    private void ReceiveEndCallback() => _received.Writer.TryComplete();

    private void ReleaseReceivedBuffer(int payloadBytes, bool chunkCompleted)
    {
        long release = payloadBytes + (chunkCompleted ? ReceivedChunkOverheadBytes : 0);
        if (release <= 0) return;
        lock (_receiveBufferGate)
        {
            if (_receiveBufferClosed) return;
            if (release > _bufferedReceiveBytes) release = _bufferedReceiveBytes;
            _bufferedReceiveBytes -= release;
            _receiveCredit.Release((int)release);
        }
    }

    private void CloseReceiveBuffer()
    {
        lock (_receiveBufferGate)
        {
            if (_receiveBufferClosed) return;
            _receiveBufferClosed = true;
            long release = _bufferedReceiveBytes;
            _bufferedReceiveBytes = 0;
            if (release > 0) _receiveCredit.Release((int)release);
        }
    }

    private static void UpdateMax(ref long target, long value)
    {
        long current = Interlocked.Read(ref target);
        while (value > current)
        {
            long observed = Interlocked.CompareExchange(ref target, value, current);
            if (observed == current) return;
            current = observed;
        }
    }

    private async Task DatagramSendPumpAsync()
    {
        try
        {
            while (true)
            {
                await _datagramSignal.WaitAsync(_cts.Token).ConfigureAwait(false);
                if (!TryDequeueDatagram(out ValueTask pending)) continue;
                try
                {
                    await pending.ConfigureAwait(false);
                }
                finally
                {
                    Interlocked.Decrement(ref _datagramOutstanding);
                    _datagramSlots.Release();
                }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
            await DrainStartedDatagramsAsync().ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            await DrainStartedDatagramsAsync().ConfigureAwait(false);
            await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
        }
    }

    private bool TryDequeueDatagram(out ValueTask pending)
    {
        lock (_datagramQueueGate)
        {
            if (_startedDatagrams.Count == 0)
            {
                pending = default;
                return false;
            }
            pending = _startedDatagrams.Dequeue();
            return true;
        }
    }

    private async Task DrainStartedDatagramsAsync()
    {
        while (true)
        {
            if (TryDequeueDatagram(out ValueTask pending))
            {
                try { await pending.ConfigureAwait(false); }
                catch (Exception) { }
                finally
                {
                    Interlocked.Decrement(ref _datagramOutstanding);
                    _datagramSlots.Release();
                }
                continue;
            }
            if (Volatile.Read(ref _datagramProducers) == 0) return;
            await Task.Yield();
        }
    }

    private async Task ControlOutPumpAsync()
    {
        try
        {
            while (true)
            {
                await _controlSignal.WaitAsync(_cts.Token).ConfigureAwait(false);
                byte[] frame = _controlQueue.Dequeue();
                try
                {
                    await _controlStream.WriteAsync(frame, completeWrites: false, _cts.Token).ConfigureAwait(false);
                }
                finally
                {
                    _controlSlots.Release();
                    _controlQueue.CompleteWrite();
                }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
        }
    }

    private async Task ControlInPumpAsync()
    {
        byte[] buffer = new byte[QuicFecProtocol.MaxControlFramePayload + 8];
        int count = 0;
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                int read = await _controlStream.ReadAsync(buffer.AsMemory(count, buffer.Length - count), _cts.Token).ConfigureAwait(false);
                if (read == 0)
                {
                    if (_receiver.EndOfStreamDelivered)
                    {
                        Volatile.Write(ref _controlEof, 1);
                        return;
                    }
                    if (_receiver.FinReceived)
                    {
                        // The peer half-closed the control stream after queuing its FIN frame, but
                        // datagrams can be reordered relative to the reliable stream. Mark EOF now and
                        // let the receiver/timer deliver the remaining symbols; graceful completion
                        // still waits for EndOfStreamDelivered before closing.
                        Volatile.Write(ref _controlEof, 1);
                        return;
                    }
                    await FailAsync(QuicStreamProtocol.ExitIoErrorCode, new EndOfStreamException("The peer ended the FEC control stream before FIN.")).ConfigureAwait(false);
                    return;
                }
                count += read;
                int consumedTotal = 0;
                while (true)
                {
                    if (!FecControlFrameCodec.TryRead(buffer.AsSpan(consumedTotal, count - consumedTotal), out FecControlFrame? frame, out int consumed, out FecProtocolError error))
                    {
                        if (error == FecProtocolError.NeedMoreData) break;
                        await FailAsync(QuicStreamProtocol.FlowOpenMalformedCode, new IOException("Malformed QUIC-FEC control frame: " + error + ".")).ConfigureAwait(false);
                        return;
                    }
                    consumedTotal += consumed;
                    if (!await DispatchControlAsync(frame!, Environment.TickCount64).ConfigureAwait(false)) return;
                }
                if (consumedTotal > 0)
                {
                    Buffer.BlockCopy(buffer, consumedTotal, buffer, 0, count - consumedTotal);
                    count -= consumedTotal;
                }
                if (count == buffer.Length)
                {
                    await FailAsync(QuicStreamProtocol.FlowOpenMalformedCode, new IOException("Oversized QUIC-FEC control frame prefix.")).ConfigureAwait(false);
                    return;
                }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
        }
    }

    private async ValueTask<bool> DispatchControlAsync(FecControlFrame frame, long nowMs)
    {
        switch (frame)
        {
            case FecReportFrame or FecReportV2Frame:
                FecRepairJob[] repairs;
                lock (_sendGate)
                {
                    _sender.OnControlFrame(frame, nowMs);
                    repairs = _sender.TakeDeferredRepairs();
                    SyncConnectionCreditLocked();
                }
                await EncodeAndEnqueueDeferredRepairsAsync(repairs, nowMs).ConfigureAwait(false);
                if (_sender.IsAborted)
                {
                    await FailAfterAbortNoticeAsync().ConfigureAwait(false);
                    return false;
                }
                return true;
            case FecBlockFrame or FecFinFrame or FecSyncFrame:
                bool violation;
                lock (_receiveGate)
                {
                    _receiver.OnControlFrame(frame, nowMs);
                    violation = _receiver.ProtocolViolation || _receiver.PeerAborted;
                }
                if (violation)
                {
                    await FailAsync(QuicStreamProtocol.FlowOpenMalformedCode, new IOException("The QUIC-FEC receiver rejected peer control metadata.")).ConfigureAwait(false);
                    return false;
                }
                return true;
            case FecAbortFrame abort:
                lock (_sendGate)
                {
                    _sender.OnControlFrame(abort, nowMs);
                    SyncConnectionCreditLocked();
                }
                lock (_receiveGate) { _receiver.OnControlFrame(abort, nowMs); }
                await FailAsync((int)abort.ErrorCode, new IOException("The peer aborted the QUIC-FEC flow.")).ConfigureAwait(false);
                return false;
            default:
                await FailAsync(QuicStreamProtocol.FlowOpenMalformedCode, new IOException("Unexpected QUIC-FEC control frame type for the TCP profile.")).ConfigureAwait(false);
                return false;
        }
    }

    private async Task TickLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                await Task.Delay(TickIntervalMs, _cts.Token).ConfigureAwait(false);
                long now = Environment.TickCount64;
                if (now - _lastRttSampleMs >= 250)
                {
                    _lastRttSampleMs = now;
                    try
                    {
                        int measuredRtt = (int)Math.Clamp(Math.Round(_connection.GetStatistics().SmoothedRoundTripTime.TotalMilliseconds), 0d, 65535d);
                        _srtMs = measuredRtt;
                        lock (_sendGate) { _sender.UpdateRttMs(measuredRtt); }
                        _receiver.UpdateRttMs(measuredRtt);
                    }
                    catch (Exception) { }
                }
                // Timers always honor BlockFlushMs; SYNC is emitted after same-tick closes
                // inside the kernel, and deferred parity is encoded outside _sendGate.
                FecRepairJob[] tickRepairs;
                lock (_sendGate)
                {
                    _sender.Tick(now);
                    tickRepairs = _sender.TakeDeferredRepairs();
                    SyncConnectionCreditLocked();
                }
                await EncodeAndEnqueueDeferredRepairsAsync(tickRepairs, now).ConfigureAwait(false);
                if (_sender.IsAborted)
                {
                    await FailAfterAbortNoticeAsync().ConfigureAwait(false);
                    return;
                }
                bool peerStopped;
                lock (_receiveGate)
                {
                    _receiver.Tick(now);
                    peerStopped = _receiver.PeerAborted || _receiver.ProtocolViolation || _receiver.EndOfStreamDelivered;
                }
                long consumed = Interlocked.Read(ref _consumedBytes);
                long credited = Interlocked.Read(ref _creditedBytes);
                if (!peerStopped && consumed > credited && now - _lastCreditReportMs >= _options.ReportIntervalMs)
                {
                    // Once every block has been handed to the local application queue there may be
                    // no pending block left for the kernel to report. Emit a REPORT_V2 carrying the
                    // consumed-byte credit and any newly settled raw samples so the window reopens.
                    _lastCreditReportMs = now;
                    lock (_receiveGate)
                    {
                        _receiver.SendCreditReport(now, (ulong)consumed);
                    }
                }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
        }
    }

    internal void OnDatagram(byte[] datagram, long nowMs)
    {
        bool violation;
        Exception? receiverException = null;
        lock (_receiveGate)
        {
            if (Volatile.Read(ref _finished) != 0) return;
            try
            {
                _receiver.OnDatagram(datagram, nowMs);
            }
            catch (Exception exception)
            {
                receiverException = exception;
            }
            violation = _receiver.ProtocolViolation || _receiver.PeerAborted;
        }
        if (receiverException is not null)
        {
            bool localOutputFailure = receiverException is QuicFecOutputQueueFullException;
            _ = FailAsync(
                localOutputFailure ? QuicStreamProtocol.ExitIoErrorCode : QuicStreamProtocol.FlowOpenMalformedCode,
                new IOException(localOutputFailure
                    ? "The QUIC-FEC flow failed because a local output queue overflowed."
                    : "The QUIC-FEC receiver rejected a malformed datagram.", receiverException));
        }
        else if (violation)
        {
            _ = FailAsync(QuicStreamProtocol.FlowOpenMalformedCode, new IOException("The QUIC-FEC receiver detected a protocol violation or peer abort."));
        }
    }

    internal void OnPeerAborted(uint errorCode)
    {
        _ = FailAsync(errorCode, new IOException("The peer aborted the QUIC-FEC flow."));
    }

    private async ValueTask EncodeAndEnqueueDeferredRepairsAsync(FecRepairJob[] jobs, long nowMs)
    {
        if (jobs.Length == 0) return;
        int completed = 0;
        try
        {
            foreach (FecRepairJob job in jobs)
            {
                byte[] buffer = ArrayPool<byte>.Shared.Rent(job.EncodedLength);
                try
                {
                    int length = job.Encode(buffer);
                    EnqueueDatagram(buffer, length);
                }
                catch
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                    throw;
                }
                completed++;
            }
        }
        finally
        {
            lock (_sendGate)
            {
                _sender.CompleteDeferredRepairs(nowMs, completed);
            }
        }
    }

    internal async ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        if (data.IsEmpty) return;
        ThrowIfFailed();
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfFailed();
            int chunkBytes = Math.Max(_symbolBytes, _symbolBytes * 8);
            int offset = 0;
            long lastOutputSeq = 0;
            while (offset < data.Length)
            {
                cancellationToken.ThrowIfCancellationRequested();
                ThrowIfFailed();
                int take = Math.Min(chunkBytes, data.Length - offset);
                int writtenNow = 0;
                FecRepairJob[] repairs = Array.Empty<FecRepairJob>();
                try
                {
                    lock (_sendGate)
                    {
                        ThrowIfFailed();
                        long flowCredit = _sender.AvailableSendCredit;
                        if (flowCredit >= take)
                        {
                            int granted = _connectionCredit.TryAcquire(take);
                            if (granted == take)
                            {
                                try
                                {
                                    int written = _sender.WriteUpTo(data.Span.Slice(offset, take), Environment.TickCount64);
                                    if (written < take) _connectionCredit.Release(take - written);
                                    if (written > 0)
                                    {
                                        _accountedInFlight += written;
                                        writtenNow = written;
                                    }
                                    repairs = _sender.TakeDeferredRepairs();
                                    SyncConnectionCreditLocked();
                                }
                                catch
                                {
                                    _connectionCredit.Release(granted);
                                    throw;
                                }
                            }
                            else if (granted > 0)
                            {
                                // Do not hand a tiny credit fragment to the kernel: doing so would
                                // create a small-W block and multiply receiver delivery chunks.
                                _connectionCredit.Release(granted);
                            }
                        }
                    }
                }
                catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                {
                    throw FailedException();
                }
                catch (Exception exception) when (exception is not IOException)
                {
                    await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
                    throw FailedException();
                }
                try
                {
                    await EncodeAndEnqueueDeferredRepairsAsync(repairs, Environment.TickCount64).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is not IOException)
                {
                    await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
                    throw FailedException();
                }
                if (writtenNow == 0)
                {
                    await Task.Delay(5, cancellationToken).ConfigureAwait(false);
                    continue;
                }
                offset += writtenNow;
                lastOutputSeq = CurrentOutputSequence();
                if (PendingDatagramOutputCount() >= SendWaitHighWater)
                {
                    try
                    {
                        await WaitOutputStartedAsync(lastOutputSeq, _cts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                    {
                        throw FailedException();
                    }
                    lastOutputSeq = 0;
                }
            }
            if (lastOutputSeq > 0)
            {
                try
                {
                    await WaitOutputStartedAsync(lastOutputSeq, _cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                {
                    throw FailedException();
                }
            }
            ThrowIfFailed();
        }
        finally
        {
            _writeGate.Release();
        }
    }

    internal async ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _finished) != 0) throw FailedException();
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfFailed();
            try
            {
                long now = Environment.TickCount64;
                FecRepairJob[] repairs;
                lock (_sendGate)
                {
                    if (!_sender.IsCompleted) _sender.CompleteWrite(now);
                    repairs = _sender.TakeDeferredRepairs();
                }
                await EncodeAndEnqueueDeferredRepairsAsync(repairs, now).ConfigureAwait(false);
                long outputSeq = CurrentOutputSequence();
                await WaitOutputStartedAsync(outputSeq, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                throw FailedException();
            }
            catch (Exception exception)
            {
                await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
                throw FailedException();
            }
        }
        finally
        {
            _writeGate.Release();
        }
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _cts.Token);
        try
        {
            await WaitControlDrainedAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
            throw FailedException();
        }
        ThrowIfFailed();
    }

    internal async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        if (destination.IsEmpty) return 0;
        ThrowIfFailed();
        await _readGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (true)
            {
                ThrowIfFailed();
                if (_readLeftover is not null)
                {
                    int available = _readLeftover.Length - _readLeftoverOffset;
                    int take = Math.Min(available, destination.Length);
                    _readLeftover.AsSpan(_readLeftoverOffset, take).CopyTo(destination.Span);
                    _readLeftoverOffset += take;
                    bool completed = _readLeftoverOffset >= _readLeftover.Length;
                    if (completed)
                    {
                        _readLeftover = null;
                        _readLeftoverOffset = 0;
                    }
                    Interlocked.Add(ref _consumedBytes, take);
                    ReleaseReceivedBuffer(take, completed);
                    return take;
                }
                bool hasData = await _received.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false);
                ThrowIfFailed();
                if (!hasData) return 0;
                if (!_received.Reader.TryRead(out byte[]? chunk)) continue;
                ThrowIfFailed();
                int copy = Math.Min(chunk.Length, destination.Length);
                chunk.AsSpan(0, copy).CopyTo(destination.Span);
                if (copy < chunk.Length)
                {
                    _readLeftover = chunk;
                    _readLeftoverOffset = copy;
                }
                Interlocked.Add(ref _consumedBytes, copy);
                ReleaseReceivedBuffer(copy, copy == chunk.Length);
                return copy;
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
            throw FailedException();
        }
        catch (Exception exception) when (exception is not IOException && Volatile.Read(ref _finished) != 0)
        {
            throw FailedException();
        }
        finally
        {
            _readGate.Release();
        }
    }

    private ValueTask WaitControlDrainedAsync(CancellationToken cancellationToken)
        => _controlQueue.WaitDrainedAsync(cancellationToken);

    /// <summary>
    /// Waits boundedly for the peer's final REPORT to release all unacked blocks, the datagram
    /// outbox to drain and the control queue to empty, then half-closes this side of the control
    /// stream and waits for the peer's half-close so no late REPORT is written into a disposed stream.
    /// Returns false when the flow did not complete in time or has already failed.
    /// </summary>
    internal async ValueTask<bool> TryCompleteGracefullyAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _finished) != 0) return false;
        if (!_sender.IsCompleted) return false;
        // Keep enough grace for CPU-starved hosts to exchange the final REPORT and control EOF;
        // a loopback SRTT near zero must not turn a healthy close into an ExitIoErrors abort.
        long timeoutMs = Math.Clamp(_srtMs * 8L, 1500L, 3000L);
        long deadline = Environment.TickCount64 + timeoutMs;
        bool sentControlFin = false;
        try
        {
            while (true)
            {
                bool receiverReady;
                lock (_receiveGate)
                {
                    receiverReady = _receiver.EndOfStreamDelivered && !_receiver.FinalReportPending;
                }
                bool ownReady = _sender.UnackedBlockCount == 0
                    && Volatile.Read(ref _datagramOutstanding) == 0
                    && IsOutputIdle
                    && receiverReady;
                if (ownReady && !sentControlFin && _controlQueue.TrySealDrained())
                {
                    try { _controlStream.CompleteWrites(); } catch (Exception) { return false; }
                    sentControlFin = true;
                }
                if (sentControlFin && ownReady && Volatile.Read(ref _controlEof) != 0)
                {
                    break;
                }
                if (_sender.IsAborted || _receiver.ProtocolViolation || _receiver.PeerAborted) return false;
                if (Environment.TickCount64 >= deadline) return false;
                await Task.Delay(5, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        if (Interlocked.Exchange(ref _finished, 1) != 0) return false;
        lock (_sendGate) { ReleaseAllConnectionCreditLocked(); }
        CloseReceiveBuffer();
        CancelCore();
        return true;
    }

    internal ValueTask AbortAsync(uint errorCode, Exception? exception = null)
    {
        int code = (int)(errorCode == 0 ? QuicStreamProtocol.ExitIoErrorCode : errorCode);
        return FailCoreAsync(code, exception ?? new IOException("The QUIC-FEC flow was aborted (0x" + code.ToString("X") + ")."));
    }

    internal ValueTask AbortAsync(long errorCode, Exception? exception = null) => AbortAsync((uint)errorCode, exception);

    /// <summary>Give the peer a brief chance to receive the kernel's ABORT frame before RESET_STREAM tears the flow down.</summary>
    private async ValueTask FailAfterAbortNoticeAsync()
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            timeout.CancelAfter(50);
            await WaitControlDrainedAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
        await FailAsync(QuicStreamProtocol.ExitIoErrorCode, new IOException("The QUIC-FEC sender aborted after exhausting direct retransmissions.")).ConfigureAwait(false);
    }

    private ValueTask FailAsync(int code, Exception? exception = null)
        => FailCoreAsync(code == 0 ? (int)QuicStreamProtocol.ExitIoErrorCode : code, exception ?? new IOException("The QUIC-FEC flow failed."));

    private ValueTask FailAsync(long code, Exception? exception = null) => FailAsync((int)code, exception);

    private async ValueTask FailCoreAsync(int code, Exception failure)
    {
        if (Interlocked.Exchange(ref _finished, 1) != 0) return;
        _failureCode = code;
        _failure = failure;
        lock (_sendGate) { ReleaseAllConnectionCreditLocked(); }
        try { _controlStream.Abort(MsQuicAbortDirection.Both, code == 0 ? QuicStreamProtocol.ExitIoErrorCode : code); } catch (Exception) { }
        // Release every queued-chunk reservation before completing the channel so a failure or
        // abort cannot strand shared receive credit while unread chunks remain queued.
        CloseReceiveBuffer();
        // Complete the receive channel with the failure before cancelling pumps so a pending or
        // subsequent ReadAsync observes IOException rather than a clean EOF.
        _received.Writer.TryComplete(failure);
        CancelCore();
        await Task.CompletedTask.ConfigureAwait(false);
    }

    private void CancelCore()
    {
        try { _cts.Cancel(); } catch (Exception) { }
        _controlQueue.WakeWaiters();
    }

    private void SyncConnectionCreditLocked()
    {
        long inFlight = _sender.InFlightBytes;
        if (_accountedInFlight > inFlight)
        {
            _connectionCredit.Release((int)(_accountedInFlight - inFlight));
            _accountedInFlight = inFlight;
        }
    }

    private void ReleaseAllConnectionCreditLocked()
    {
        if (_accountedInFlight <= 0) return;
        _connectionCredit.Release((int)_accountedInFlight);
        _accountedInFlight = 0;
    }

    private void ThrowIfFailed()
    {
        if (Volatile.Read(ref _finished) != 0)
            throw FailedException();
    }

    private IOException FailedException()
    {
        Exception? failure = _failure;
        if (failure is IOException io) return io;
        int code = Volatile.Read(ref _failureCode);
        return failure is null
            ? new IOException("The QUIC-FEC flow is closed" + (code == 0 ? "." : " (0x" + code.ToString("X") + ")."), failure)
            : new IOException("The QUIC-FEC flow failed: " + failure.Message, failure);
    }

    public async ValueTask DisposeAsync()
    {
        Task[] pumps;
        lock (_pumpStartGate)
        {
            _disposed = true;
            pumps = _pumps;
        }
        if (Volatile.Read(ref _finished) == 0)
        {
            await AbortAsync(QuicStreamProtocol.ExitIoErrorCode).ConfigureAwait(false);
        }
        try { await Task.WhenAll(pumps).WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); }
        catch (Exception)
        {
        }
        // OnDatagram and receiver disposal must be mutually exclusive even after the pump wait
        // times out or a pump has already resolved this flow reference.
        lock (_receiveGate)
        {
            CloseReceiveBuffer();
            _receiver.Dispose();
        }
        try { _writeGate.Dispose(); } catch (Exception) { }
        try { _readGate.Dispose(); } catch (Exception) { }
        try { _cts.Dispose(); } catch (Exception) { }
    }
}
