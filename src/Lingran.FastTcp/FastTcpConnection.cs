using System.Net;

namespace Lingran.FastTcp;

/// <summary>One server-side FastTCP connection. All mutable state is guarded by the owning stack gate.</summary>
internal sealed class FastTcpConnection
{
    private sealed class SendSegment
    {
        public SendSegment(uint sequence, byte[] data, bool fin)
        {
            Seq = sequence;
            Data = data;
            Fin = fin;
        }

        public uint Seq { get; set; }
        public byte[] Data { get; set; }
        public bool Fin { get; set; }
        public bool Sacked { get; set; }
        public bool Retransmitted { get; set; }
        public bool RecoveryTransmitted { get; set; }
        public int Transmissions { get; set; }
        public long LastSentMs { get; set; }
    }

    private sealed class ReadWaiter
    {
        public ReadWaiter(FastTcpConnection connection, Memory<byte> buffer, CancellationToken token)
        {
            Connection = connection;
            Buffer = buffer;
            Token = token;
        }

        public FastTcpConnection Connection { get; }
        public Memory<byte> Buffer { get; }
        public CancellationToken Token { get; }
        public TaskCompletionSource<int> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public CancellationTokenRegistration Registration { get; set; }
    }

    private sealed class WriteWaiter
    {
        public WriteWaiter(CancellationToken token)
        {
            Token = token;
        }

        public CancellationToken Token { get; }
        public TaskCompletionSource Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public CancellationTokenRegistration Registration { get; set; }
    }

    private readonly FastTcpStack _stack;
    private readonly FastTcpListener _listener;
    private readonly FastTcpOptions _options;
    private readonly FastTcpFlowKey _key;
    private readonly long _connectionId;
    private readonly int _mss;
    private readonly byte _receiveWindowScale;
    private readonly byte _peerWindowScale;
    private readonly bool _sackNegotiated;
    private readonly bool _windowScalingNegotiated;
    private readonly uint _iss;
    private readonly ByteQueue _sendPending = new();
    private readonly List<SendSegment> _inFlight = [];
    private readonly ByteQueue _receiveQueue = new();
    private readonly SortedDictionary<uint, byte[]> _outOfOrder = [];
    private readonly Queue<WriteWaiter> _writeWaiters = new();
    private readonly IFastTcpCongestionControl _congestionControl;

    private FastTcpState _state = FastTcpState.SynReceived;
    private uint _sndUna;
    private uint _sndNxt;
    private uint _rcvNxt;
    private uint _sndWnd;
    private int _lastAdvertisedWindowField;
    private bool _peerFinReceived;
    private bool _peerFinDelivered;
    private uint _peerFinSeq;
    private bool _sendClosed;
    private bool _finSent;
    private bool _localFinAcked;
    private bool _appClosed;
    private bool _zeroWindowCounted;
    private bool _synAckSent;
    private long _sendBufferedBytes;
    private long _recvQueuedBytes;
    private long _outOfOrderBytes;
    private long _synDeadlineMs;
    private long _synRetransmits;
    private long _rtoDeadlineMs = -1;
    private double _rtoMs;
    private double _srttMs;
    private double _rttVarMs;
    private bool _hasRttSample;
    private bool _inRecovery;
    private uint _recoverSeq;
    private int _dupAckCount;
    private int _rtoCount;
    private string? _error;
    private ReadWaiter? _readWaiter;
    private long _retransmissions;
    private long _fastRetransmits;
    private long _timeoutRetransmissions;
    private long _bytesSent;
    private long _bytesReceived;
    private int _outOfOrderSegments;
    private int _duplicateAcks;

    internal FastTcpConnection(
        FastTcpStack stack,
        FastTcpListener listener,
        FastTcpFlowKey key,
        long connectionId,
        FastTcpPacket syn,
        uint initialSequenceNumber,
        long nowMs)
    {
        _stack = stack;
        _listener = listener;
        _options = stack.Options;
        _key = key;
        _connectionId = connectionId;
        _iss = initialSequenceNumber;
        _mss = syn.Mss >= 256 ? Math.Min(_options.MssBytes, syn.Mss) : Math.Min(_options.MssBytes, 536);
        _peerWindowScale = (byte)(syn.WindowScale >= 0 ? Math.Min(syn.WindowScale, 14) : 0);
        _windowScalingNegotiated = syn.WindowScale >= 0;
        _sackNegotiated = syn.SackPermitted;
        _receiveWindowScale = _windowScalingNegotiated ? ComputeReceiveWindowScale(_options) : (byte)0;
        _rcvNxt = unchecked(syn.SequenceNumber + 1);
        _sndUna = initialSequenceNumber;
        _sndNxt = unchecked(initialSequenceNumber + 1);
        _sndWnd = syn.Window;
        _rtoMs = _options.InitialRtoMs;
        _synDeadlineMs = nowMs + (long)Math.Ceiling(_rtoMs);
        long maxCwnd = Math.Min(_options.SendBufferBytes + 1_048_576L, 64L * 1024 * 1024);
        _congestionControl = FastTcpCongestionControlFactory.Create(_options, maxCwnd);
    }

    internal FastTcpFlowKey Key => _key;
    internal FastTcpState State => _state;

    private static byte ComputeReceiveWindowScale(FastTcpOptions options)
    {
        byte scale = 0;
        while (scale < options.MaxReceiveWindowShift && (65535L << scale) < options.ReceiveBufferBytes)
        {
            scale++;
        }

        return scale;
    }

    private static int SeqDiff(uint a, uint b) => unchecked((int)(a - b));

    private static uint SeqAdd(uint sequence, long delta) => unchecked((uint)(sequence + (uint)delta));

    internal void HandleSegmentLocked(FastTcpPacket packet, long now)
    {
        if (_state == FastTcpState.Closed)
        {
            return;
        }

        if (_state == FastTcpState.SynReceived)
        {
            HandleSynReceivedLocked(packet, now);
            return;
        }

        if (packet.HasFlag(FastTcpFlags.Rst))
        {
            int resetDelta = SeqDiff(packet.SequenceNumber, _rcvNxt);
            if (resetDelta >= 0 && resetDelta <= ReceiveAvailableLocked())
            {
                AbortLocked("peer reset", false);
            }

            return;
        }

        if (packet.HasFlag(FastTcpFlags.Syn))
        {
            SendAckLocked(now);
            return;
        }

        bool ackAdvanced = false;
        bool windowChanged = false;
        if (packet.HasFlag(FastTcpFlags.Ack))
        {
            uint acknowledgment = packet.AcknowledgmentNumber;
            int ackDelta = SeqDiff(acknowledgment, _sndUna);
            int ackRange = SeqDiff(acknowledgment, _sndNxt);
            if (ackDelta > 0 && ackRange <= 0)
            {
                ProcessAckLocked(acknowledgment, packet, now);
                ackAdvanced = true;
            }

            if (_state == FastTcpState.Closed)
            {
                return;
            }

            if (ackRange <= 0 && ackDelta >= 0)
            {
                uint newWindow = ((uint)packet.Window) << _peerWindowScale;
                if (newWindow != _sndWnd)
                {
                    _sndWnd = newWindow;
                    windowChanged = true;
                }
            }
        }

        ProcessReceiveLocked(packet, now);
        if (_state == FastTcpState.Closed)
        {
            return;
        }

        if (packet.HasFlag(FastTcpFlags.Ack) && packet.Payload.IsEmpty && !packet.HasFlag(FastTcpFlags.Fin)
            && SeqDiff(_sndUna, _sndNxt) < 0 && !ackAdvanced && !windowChanged)
        {
            _dupAckCount++;
            _duplicateAcks++;
            _stack.Counters.DuplicateAcks++;
            if (_dupAckCount == 3 && !_inRecovery)
            {
                TriggerFastRetransmitLocked(now);
            }
            else if (_inRecovery && _dupAckCount > 3)
            {
                // Simplified SACK loss recovery: each further duplicate ACK releases one new hole.
                RetransmitNextRecoverySegmentLocked(now);
            }
        }
        else if (ackAdvanced)
        {
            _dupAckCount = 0;
        }

        if (_state != FastTcpState.Closed)
        {
            FlushSendLocked(now);
        }
    }

    private void HandleSynReceivedLocked(FastTcpPacket packet, long now)
    {
        if (packet.HasFlag(FastTcpFlags.Rst))
        {
            AbortLocked("peer reset during handshake", false);
            return;
        }

        if (packet.HasFlag(FastTcpFlags.Syn) && !packet.HasFlag(FastTcpFlags.Ack))
        {
            if (packet.SequenceNumber == unchecked(_rcvNxt - 1))
            {
                if (_synAckSent)
                {
                    _stack.Counters.SynRetransmits++;
                }

                SendSynAckLocked(now);
            }

            return;
        }

        if (packet.HasFlag(FastTcpFlags.Ack) && packet.AcknowledgmentNumber == unchecked(_iss + 1))
        {
            _state = FastTcpState.Established;
            _sndUna = unchecked(_iss + 1);
            _sndNxt = unchecked(_iss + 1);
            _synDeadlineMs = -1;
            _sndWnd = ((uint)packet.Window) << _peerWindowScale;
            _lastAdvertisedWindowField = AdvertisedWindowLocked();
            _stack.Counters.AcceptedConnections++;
            _listener.Enqueue(new FastTcpClient(this));
            if (!packet.Payload.IsEmpty || packet.HasFlag(FastTcpFlags.Fin))
            {
                ProcessReceiveLocked(packet, now);
            }
        }
    }

    private void SendSynAckLocked(long now)
    {
        byte[] options = FastTcpPacketWriter.BuildSynOptions(_mss, _windowScalingNegotiated ? _receiveWindowScale : -1, _sackNegotiated);
        long available = Math.Max(0, (long)_options.ReceiveBufferBytes - _recvQueuedBytes - _outOfOrderBytes);
        ushort window = (ushort)Math.Min(available, 65535);
        _stack.Counters.SegmentsSent++;
        _synAckSent = true;
        _stack.EmitPacketLocked(_key, _iss, _rcvNxt, FastTcpFlags.Syn | FastTcpFlags.Ack, window, default, options);
        _synDeadlineMs = now + (long)Math.Ceiling(_rtoMs);
    }

    private void ProcessAckLocked(uint acknowledgment, FastTcpPacket packet, long now)
    {
        long bytesAcked = 0;
        double rttSample = -1;
        bool rttSampleValid = false;
        while (_inFlight.Count > 0)
        {
            SendSegment segment = _inFlight[0];
            uint segmentEnd = unchecked(segment.Seq + (uint)segment.Data.Length + (segment.Fin ? 1u : 0u));
            if (SeqDiff(acknowledgment, segmentEnd) >= 0)
            {
                _inFlight.RemoveAt(0);
                bytesAcked += segment.Data.Length;
                if (segment.Data.Length > 0 && segment.Transmissions == 1 && !segment.Sacked)
                {
                    rttSample = now - segment.LastSentMs;
                    rttSampleValid = true;
                }

                if (segment.Fin)
                {
                    _localFinAcked = true;
                }
            }
            else if (SeqDiff(acknowledgment, segment.Seq) > 0)
            {
                int trim = SeqDiff(acknowledgment, segment.Seq);
                int dataLength = segment.Data.Length;
                int consumed = Math.Min(trim, dataLength);
                if (consumed > 0)
                {
                    segment.Seq = unchecked(segment.Seq + (uint)consumed);
                    segment.Data = segment.Data[consumed..];
                    bytesAcked += consumed;
                }

                break;
            }
            else
            {
                break;
            }
        }

        if (SeqDiff(acknowledgment, _sndUna) > 0)
        {
            _sndUna = acknowledgment;
            _rtoCount = 0;
            if (bytesAcked > 0)
            {
                _sendBufferedBytes = Math.Max(0, _sendBufferedBytes - bytesAcked);
                if (rttSampleValid && rttSample >= 0)
                {
                    UpdateRtt(rttSample);
                }

                WakeWriteWaitersLocked();
                if (_inRecovery)
                {
                    if (SeqDiff(acknowledgment, _recoverSeq) >= 0)
                    {
                        _inRecovery = false;
                        _congestionControl.OnRecoveryExit(now);
                    }
                    else
                    {
                        RetransmitNextRecoverySegmentLocked(now);
                    }
                }
                else
                {
                    _congestionControl.OnAck(bytesAcked, _hasRttSample ? _srttMs : 100.0, now, false);
                }
            }

            if (_inFlight.Count == 0)
            {
                _rtoDeadlineMs = -1;
                _rtoCount = 0;
                if (_inRecovery)
                {
                    _inRecovery = false;
                    _congestionControl.OnRecoveryExit(now);
                }
            }
            else
            {
                _rtoDeadlineMs = now + (long)Math.Ceiling(_rtoMs);
            }
        }

        if (packet.SackBlocks.Length > 0)
        {
            MarkSackedLocked(packet.SackBlocks);
        }

        if (_localFinAcked && _peerFinDelivered)
        {
            CompleteCloseLocked();
        }
    }

    private void MarkSackedLocked(FastTcpSackBlock[] blocks)
    {
        foreach (SendSegment segment in _inFlight)
        {
            if (segment.Sacked || segment.Fin || segment.Data.Length == 0)
            {
                continue;
            }

            uint segmentEnd = unchecked(segment.Seq + (uint)segment.Data.Length);
            foreach (FastTcpSackBlock block in blocks)
            {
                if (SeqDiff(block.Left, segment.Seq) <= 0 && SeqDiff(block.Right, segmentEnd) >= 0)
                {
                    segment.Sacked = true;
                    break;
                }
            }
        }
    }

    private void UpdateRtt(double sampleMs)
    {
        double sample = Math.Max(sampleMs, 1.0);
        if (!_hasRttSample)
        {
            _srttMs = sample;
            _rttVarMs = sample / 2.0;
            _hasRttSample = true;
        }
        else
        {
            _rttVarMs = (0.75 * _rttVarMs) + (0.25 * Math.Abs(_srttMs - sample));
            _srttMs = (0.875 * _srttMs) + (0.125 * sample);
        }

        _rtoMs = Math.Clamp(_srttMs + Math.Max(1.0, 4.0 * _rttVarMs), _options.MinRtoMs, _options.MaxRtoMs);
    }

    private void ProcessReceiveLocked(FastTcpPacket packet, long now)
    {
        if (packet.Payload.IsEmpty && !packet.HasFlag(FastTcpFlags.Fin))
        {
            return;
        }

        bool wasClosed = _state == FastTcpState.Closed;
        ReadOnlySpan<byte> payload = packet.Payload.Span;
        uint originalEnd = unchecked(packet.SequenceNumber + (uint)payload.Length);
        uint sequence = packet.SequenceNumber;
        if (SeqDiff(sequence, _rcvNxt) < 0)
        {
            int skip = -SeqDiff(sequence, _rcvNxt);
            if (skip >= payload.Length)
            {
                payload = default;
            }
            else
            {
                payload = payload[skip..];
                sequence = _rcvNxt;
            }
        }

        int available = ReceiveAvailableLocked();
        uint windowRight = SeqAdd(_rcvNxt, available);
        bool finAccepted = packet.HasFlag(FastTcpFlags.Fin)
            && SeqDiff(originalEnd, _rcvNxt) >= 0
            && SeqDiff(originalEnd, windowRight) <= 0;
        if (!payload.IsEmpty)
        {
            if (SeqDiff(sequence, windowRight) >= 0)
            {
                _stack.Counters.DuplicateSegments++;
            }
            else
            {
                int maxLength = SeqDiff(windowRight, sequence);
                if (payload.Length > maxLength)
                {
                    payload = payload[..maxLength];
                }

                if (!payload.IsEmpty)
                {
                    if (sequence == _rcvNxt)
                    {
                        DeliverContiguousLocked(payload);
                    }
                    else
                    {
                        InsertOutOfOrderLocked(sequence, payload);
                    }
                }
            }
        }

        bool finDeliveredNow = false;
        if (finAccepted)
        {
            _peerFinReceived = true;
            _peerFinSeq = originalEnd;
            bool wasDelivered = _peerFinDelivered;
            TryDeliverFinLocked();
            finDeliveredNow = !wasDelivered && _peerFinDelivered;
        }

        // The ACK for a FIN that completes the close must still be emitted: deferring it would leave the peer
        // retransmitting its FIN forever because the connection has already been removed from the stack.
        if (!wasClosed && (_state != FastTcpState.Closed || finDeliveredNow))
        {
            SendAckLocked(now);
        }
    }

    private void DeliverContiguousLocked(ReadOnlySpan<byte> data)
    {
        if (!data.IsEmpty)
        {
            _receiveQueue.Append(data);
            _recvQueuedBytes += data.Length;
            _bytesReceived += data.Length;
            _rcvNxt = unchecked(_rcvNxt + (uint)data.Length);
            _stack.Counters.BytesToApplication += data.Length;
        }

        while (_outOfOrder.Count > 0)
        {
            KeyValuePair<uint, byte[]> first = _outOfOrder.First();
            if (SeqDiff(first.Key, _rcvNxt) > 0)
            {
                break;
            }

            _outOfOrder.Remove(first.Key);
            _outOfOrderBytes -= first.Value.Length;
            int skip = -SeqDiff(first.Key, _rcvNxt);
            if (skip >= first.Value.Length)
            {
                _stack.Counters.DuplicateSegments++;
                continue;
            }

            ReadOnlySpan<byte> piece = first.Value.AsSpan(skip);
            _receiveQueue.Append(piece);
            _recvQueuedBytes += piece.Length;
            _bytesReceived += piece.Length;
            _rcvNxt = unchecked(_rcvNxt + (uint)piece.Length);
            _stack.Counters.BytesToApplication += piece.Length;
        }

        CompleteReadWaiterLocked();
        if (_peerFinReceived && !_peerFinDelivered && _peerFinSeq == _rcvNxt)
        {
            TryDeliverFinLocked();
        }
    }

    private void InsertOutOfOrderLocked(uint sequence, ReadOnlySpan<byte> payload)
    {
        if (_outOfOrder.Count >= _options.MaxOutOfOrderSegments || _outOfOrder.ContainsKey(sequence)
            || _outOfOrderBytes + payload.Length > ReceiveAvailableLocked())
        {
            _stack.Counters.DuplicateSegments++;
            return;
        }

        _outOfOrder.Add(sequence, payload.ToArray());
        _outOfOrderBytes += payload.Length;
        _outOfOrderSegments++;
        _stack.Counters.OutOfOrderSegments++;
    }

    private void TryDeliverFinLocked()
    {
        if (!_peerFinReceived || _peerFinDelivered || _peerFinSeq != _rcvNxt)
        {
            return;
        }

        _peerFinDelivered = true;
        _rcvNxt = unchecked(_rcvNxt + 1);
        if (_state == FastTcpState.Established)
        {
            _state = FastTcpState.CloseWait;
        }
        else if (_state == FastTcpState.FinWait1)
        {
            _state = FastTcpState.Closing;
        }

        CompleteReadWaiterLocked();
        if (_localFinAcked && _peerFinDelivered)
        {
            CompleteCloseLocked();
        }
    }

    private int ReceiveAvailableLocked()
    {
        long available = (long)_options.ReceiveBufferBytes - _recvQueuedBytes - _outOfOrderBytes;
        return (int)Math.Clamp(available, 0, _options.ReceiveBufferBytes);
    }

    private ushort AdvertisedWindowLocked()
    {
        long available = Math.Max(0, (long)_options.ReceiveBufferBytes - _recvQueuedBytes - _outOfOrderBytes);
        if (!_windowScalingNegotiated)
        {
            available = Math.Min(available, 65535);
        }

        long field = available >> _receiveWindowScale;
        return (ushort)Math.Min(field, 65535);
    }

    private FastTcpSackBlock[] BuildSackBlocksLocked()
    {
        if (_outOfOrder.Count == 0)
        {
            return [];
        }

        List<FastTcpSackBlock> blocks = [];
        uint? start = null;
        uint end = 0;
        foreach (KeyValuePair<uint, byte[]> pair in _outOfOrder)
        {
            uint segmentStart = pair.Key;
            uint segmentEnd = unchecked(pair.Key + (uint)pair.Value.Length);
            if (start is null)
            {
                start = segmentStart;
                end = segmentEnd;
            }
            else if (SeqDiff(segmentStart, end) <= 0)
            {
                if (SeqDiff(segmentEnd, end) > 0)
                {
                    end = segmentEnd;
                }
            }
            else
            {
                blocks.Add(new FastTcpSackBlock(start.Value, end));
                if (blocks.Count == 4)
                {
                    return [.. blocks];
                }

                start = segmentStart;
                end = segmentEnd;
            }
        }

        if (start is not null && blocks.Count < 4)
        {
            blocks.Add(new FastTcpSackBlock(start.Value, end));
        }

        return [.. blocks];
    }

    private void SendAckLocked(long now)
    {
        byte[] options = _outOfOrder.Count > 0 ? FastTcpPacketWriter.BuildSackOptions(BuildSackBlocksLocked()) : [];
        ushort window = AdvertisedWindowLocked();
        _lastAdvertisedWindowField = window;
        _stack.Counters.SegmentsSent++;
        _stack.EmitPacketLocked(_key, _sndNxt, _rcvNxt, FastTcpFlags.Ack, window, default, options);
        _ = now;
    }

    private void SendDataLocked(SendSegment segment, long now)
    {
        FastTcpFlags flags = FastTcpFlags.Ack;
        if (segment.Data.Length > 0)
        {
            flags |= FastTcpFlags.Psh;
        }

        if (segment.Fin)
        {
            flags |= FastTcpFlags.Fin;
        }

        ushort window = AdvertisedWindowLocked();
        _lastAdvertisedWindowField = window;
        segment.LastSentMs = now;
        segment.Transmissions++;
        _stack.Counters.SegmentsSent++;
        _stack.EmitPacketLocked(_key, segment.Seq, _rcvNxt, flags, window, segment.Data, default);
    }

    private bool RetransmitFirstUnackedLocked(long now, bool fast, bool timeout)
    {
        SendSegment? candidate = null;
        foreach (SendSegment segment in _inFlight)
        {
            if (!segment.Sacked)
            {
                candidate = segment;
                break;
            }
        }

        candidate ??= _inFlight.Count > 0 ? _inFlight[0] : null;
        if (candidate is null)
        {
            return false;
        }

        candidate.Retransmitted = true;
        SendDataLocked(candidate, now);
        _retransmissions++;
        _stack.Counters.Retransmissions++;
        if (fast)
        {
            _fastRetransmits++;
            _stack.Counters.FastRetransmits++;
        }

        if (timeout)
        {
            _timeoutRetransmissions++;
            _stack.Counters.TimeoutRetransmissions++;
        }

        return true;
    }

    private bool RetransmitNextRecoverySegmentLocked(long now)
    {
        foreach (SendSegment segment in _inFlight)
        {
            if (segment.Sacked || segment.RecoveryTransmitted)
            {
                continue;
            }

            segment.RecoveryTransmitted = true;
            segment.Retransmitted = true;
            SendDataLocked(segment, now);
            _retransmissions++;
            _stack.Counters.Retransmissions++;
            return true;
        }

        return false;
    }

    private void TriggerFastRetransmitLocked(long now)
    {
        long flight = Math.Max(0, SeqDiff(_sndNxt, _sndUna));
        _congestionControl.OnLoss(now, flight, false);
        _inRecovery = true;
        _recoverSeq = _sndNxt;
        foreach (SendSegment segment in _inFlight)
        {
            segment.RecoveryTransmitted = false;
        }

        if (!RetransmitNextRecoverySegmentLocked(now))
        {
            RetransmitFirstUnackedLocked(now, fast: false, timeout: false);
        }

        _fastRetransmits++;
        _stack.Counters.FastRetransmits++;
        _rtoDeadlineMs = now + (long)Math.Ceiling(_rtoMs);
    }

    private void FlushSendLocked(long now)
    {
        if (_state is FastTcpState.Closed or FastTcpState.SynReceived)
        {
            return;
        }

        while (_sendPending.Count > 0)
        {
            long flight = SeqDiff(_sndNxt, _sndUna);
            long budget = Math.Min((long)_sndWnd, _congestionControl.CwndBytes) - flight;
            if (budget <= 0)
            {
                if (_sndWnd == 0 && !_zeroWindowCounted)
                {
                    _zeroWindowCounted = true;
                    _stack.Counters.ZeroWindowEvents++;
                }

                break;
            }

            _zeroWindowCounted = false;
            int amount = (int)Math.Min(Math.Min(budget, _mss), _sendPending.Count);
            if (amount <= 0)
            {
                break;
            }

            byte[] data = new byte[amount];
            int copied = _sendPending.CopyTo(data, amount);
            _sendPending.Consume(copied);
            SendSegment segment = new(_sndNxt, data, false);
            _sndNxt = unchecked(_sndNxt + (uint)copied);
            _inFlight.Add(segment);
            SendDataLocked(segment, now);
            if (_rtoDeadlineMs < 0)
            {
                _rtoDeadlineMs = now + (long)Math.Ceiling(_rtoMs);
            }
        }

        if (_sendPending.Count == 0 && _sendClosed && !_finSent)
        {
            SendSegment fin = new(_sndNxt, [], true);
            _sndNxt = unchecked(_sndNxt + 1);
            _finSent = true;
            _inFlight.Add(fin);
            SendDataLocked(fin, now);
            if (_state == FastTcpState.Established)
            {
                _state = FastTcpState.FinWait1;
            }
            else if (_state == FastTcpState.CloseWait)
            {
                _state = FastTcpState.LastAck;
            }

            if (_rtoDeadlineMs < 0)
            {
                _rtoDeadlineMs = now + (long)Math.Ceiling(_rtoMs);
            }
        }

        if (_localFinAcked && _peerFinDelivered)
        {
            CompleteCloseLocked();
        }
    }

    private void MaybeSendWindowUpdateLocked(long now)
    {
        if (_state is FastTcpState.SynReceived or FastTcpState.Closed)
        {
            return;
        }

        ushort newField = AdvertisedWindowLocked();
        long oldEffective = (long)_lastAdvertisedWindowField << _receiveWindowScale;
        long newEffective = (long)newField << _receiveWindowScale;
        if ((_lastAdvertisedWindowField == 0 && newField > 0)
            || (newField > _lastAdvertisedWindowField && newEffective - oldEffective >= _mss))
        {
            _stack.Counters.WindowUpdates++;
            SendAckLocked(now);
        }
    }

    internal void PollLocked(long now)
    {
        if (_state == FastTcpState.Closed)
        {
            return;
        }

        if (_state == FastTcpState.SynReceived)
        {
            if (now < _synDeadlineMs)
            {
                return;
            }

            if (_synRetransmits >= _options.MaxRetransmissions)
            {
                AbortLocked("handshake retransmission limit reached", false);
                return;
            }

            _synRetransmits++;
            _stack.Counters.SynRetransmits++;
            _rtoMs = Math.Min(_rtoMs * 2.0, _options.MaxRtoMs);
            SendSynAckLocked(now);
            return;
        }

        if (_inFlight.Count == 0)
        {
            _rtoDeadlineMs = -1;
            return;
        }

        if (_rtoDeadlineMs < 0 || now < _rtoDeadlineMs)
        {
            return;
        }

        if (_rtoCount >= _options.MaxRetransmissions)
        {
            AbortLocked("retransmission limit reached", true);
            return;
        }

        _rtoCount++;
        long flight = Math.Max(0, SeqDiff(_sndNxt, _sndUna));
        _congestionControl.OnTimeout(now, flight);
        _inRecovery = false;
        _dupAckCount = 0;
        foreach (SendSegment inFlight in _inFlight)
        {
            inFlight.RecoveryTransmitted = false;
        }

        RetransmitFirstUnackedLocked(now, fast: false, timeout: true);
        _rtoMs = Math.Min(_rtoMs * 2.0, _options.MaxRtoMs);
        _rtoDeadlineMs = now + (long)Math.Ceiling(_rtoMs);
    }

    private void WakeWriteWaitersLocked()
    {
        while (_writeWaiters.Count > 0)
        {
            WriteWaiter waiter = _writeWaiters.Dequeue();
            waiter.Completion.TrySetResult();
        }
    }

    internal ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        if (buffer.IsEmpty)
        {
            return ValueTask.FromResult(0);
        }

        lock (_stack.Gate)
        {
            if (_receiveQueue.Count > 0)
            {
                int copied = _receiveQueue.CopyTo(buffer.Span, buffer.Length);
                _receiveQueue.Consume(copied);
                _recvQueuedBytes -= copied;
                MaybeSendWindowUpdateLocked(_stack.NowMs());
                return ValueTask.FromResult(copied);
            }

            if (_peerFinDelivered)
            {
                return ValueTask.FromResult(0);
            }

            if (_error is not null)
            {
                return ValueTask.FromException<int>(new IOException(_error));
            }

            if (cancellationToken.IsCancellationRequested)
            {
                return ValueTask.FromCanceled<int>(cancellationToken);
            }

            if (_readWaiter is not null)
            {
                throw new InvalidOperationException("Concurrent reads on a FastTcpStream are not supported.");
            }

            ReadWaiter waiter = new(this, buffer, cancellationToken);
            waiter.Registration = cancellationToken.Register(
                static state => ((ReadWaiter)state!).Connection.CancelRead((ReadWaiter)state!),
                waiter,
                useSynchronizationContext: false);
            _readWaiter = waiter;
            return new ValueTask<int>(waiter.Completion.Task);
        }
    }

    private void CancelRead(ReadWaiter waiter)
    {
        lock (_stack.Gate)
        {
            if (ReferenceEquals(_readWaiter, waiter))
            {
                _readWaiter = null;
                waiter.Completion.TrySetCanceled(waiter.Token);
            }
        }
    }

    private void CompleteReadWaiterLocked()
    {
        ReadWaiter? waiter = _readWaiter;
        if (waiter is null)
        {
            return;
        }

        if (_receiveQueue.Count > 0)
        {
            int copied = _receiveQueue.CopyTo(waiter.Buffer.Span, waiter.Buffer.Length);
            if (copied > 0)
            {
                _receiveQueue.Consume(copied);
                _recvQueuedBytes -= copied;
                _readWaiter = null;
                waiter.Registration.Dispose();
                waiter.Completion.TrySetResult(copied);
                MaybeSendWindowUpdateLocked(_stack.NowMs());
                return;
            }
        }

        if (_peerFinDelivered)
        {
            _readWaiter = null;
            waiter.Registration.Dispose();
            waiter.Completion.TrySetResult(0);
        }
        else if (_error is not null)
        {
            _readWaiter = null;
            waiter.Registration.Dispose();
            waiter.Completion.TrySetException(new IOException(_error));
        }
    }

    internal async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            WriteWaiter? waiter = null;
            Task? waitTask = null;
            lock (_stack.Gate)
            {
                ThrowIfWriteClosedLocked();
                long space = _options.SendBufferBytes - _sendBufferedBytes;
                if (space > 0)
                {
                    int amount = (int)Math.Min(space, buffer.Length - offset);
                    _sendPending.Append(buffer.Span.Slice(offset, amount));
                    _sendBufferedBytes += amount;
                    _bytesSent += amount;
                    _stack.Counters.BytesFromApplication += amount;
                    offset += amount;
                    FlushSendLocked(_stack.NowMs());
                    continue;
                }

                if (cancellationToken.IsCancellationRequested)
                {
                    throw new OperationCanceledException(cancellationToken);
                }

                waiter = new WriteWaiter(cancellationToken);
                waiter.Registration = cancellationToken.Register(
                    static state =>
                    {
                        WriteWaiter pending = (WriteWaiter)state!;
                        pending.Completion.TrySetCanceled(pending.Token);
                    },
                    waiter,
                    useSynchronizationContext: false);
                _writeWaiters.Enqueue(waiter);
                waitTask = waiter.Completion.Task;
            }

            try
            {
                await waitTask.ConfigureAwait(false);
            }
            finally
            {
                waiter.Registration.Dispose();
            }
        }
    }

    internal bool TryWrite(ReadOnlySpan<byte> buffer, out int bytesWritten)
    {
        bytesWritten = 0;
        lock (_stack.Gate)
        {
            if (buffer.IsEmpty)
            {
                return true;
            }

            if (_sendClosed || _error is not null)
            {
                return false;
            }

            long space = _options.SendBufferBytes - _sendBufferedBytes;
            if (space <= 0)
            {
                return false;
            }

            int amount = (int)Math.Min(space, buffer.Length);
            _sendPending.Append(buffer[..amount]);
            _sendBufferedBytes += amount;
            _bytesSent += amount;
            bytesWritten = amount;
            _stack.Counters.BytesFromApplication += amount;
            FlushSendLocked(_stack.NowMs());
            return true;
        }
    }

    internal ValueTask CompleteWritingAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_stack.Gate)
        {
            if (_error is not null)
            {
                throw new IOException(_error);
            }

            if (!_sendClosed)
            {
                _sendClosed = true;
                FlushSendLocked(_stack.NowMs());
            }
        }

        return ValueTask.CompletedTask;
    }

    private void ThrowIfWriteClosedLocked()
    {
        if (_error is not null)
        {
            throw new IOException(_error);
        }

        if (_sendClosed)
        {
            throw new InvalidOperationException("The write side of this FastTcpStream is closed.");
        }
    }

    internal void CloseFromApplication()
    {
        lock (_stack.Gate)
        {
            if (_appClosed)
            {
                return;
            }

            _appClosed = true;
            _sendClosed = true;
            if (_state == FastTcpState.SynReceived)
            {
                AbortLocked("closed before establishment", false);
                return;
            }

            _error ??= "the stream was disposed";
            CompleteReadWaiterLocked();
            while (_writeWaiters.Count > 0)
            {
                WriteWaiter waiter = _writeWaiters.Dequeue();
                waiter.Completion.TrySetException(new ObjectDisposedException(nameof(FastTcpStream)));
            }

            FlushSendLocked(_stack.NowMs());
        }
    }

    private void CompleteCloseLocked()
    {
        if (_state == FastTcpState.Closed)
        {
            return;
        }

        _state = FastTcpState.Closed;
        CompleteReadWaiterLocked();
        while (_writeWaiters.Count > 0)
        {
            WriteWaiter waiter = _writeWaiters.Dequeue();
            waiter.Completion.TrySetException(new IOException("connection closed"));
        }

        _stack.RemoveConnectionLocked(this, aborted: false);
    }

    private void AbortLocked(string reason, bool sendReset)
    {
        if (_state == FastTcpState.Closed)
        {
            return;
        }

        if (sendReset)
        {
            _stack.EmitPacketLocked(_key, _sndNxt, _rcvNxt, FastTcpFlags.Rst | FastTcpFlags.Ack, 0, default, default);
        }

        _state = FastTcpState.Closed;
        _error ??= reason;
        ReadWaiter? waiter = _readWaiter;
        _readWaiter = null;
        if (waiter is not null)
        {
            waiter.Registration.Dispose();
            waiter.Completion.TrySetException(new IOException(reason));
        }

        while (_writeWaiters.Count > 0)
        {
            WriteWaiter pending = _writeWaiters.Dequeue();
            pending.Completion.TrySetException(new IOException(reason));
        }

        _sendPending.Clear();
        _receiveQueue.Clear();
        _inFlight.Clear();
        _outOfOrder.Clear();
        _sendBufferedBytes = 0;
        _recvQueuedBytes = 0;
        _outOfOrderBytes = 0;
        _stack.RemoveConnectionLocked(this, aborted: true);
    }

    internal void DisposeFromStackLocked()
    {
        if (_state == FastTcpState.Closed)
        {
            return;
        }

        _state = FastTcpState.Closed;
        _error ??= "stack disposed";
        ReadWaiter? waiter = _readWaiter;
        _readWaiter = null;
        if (waiter is not null)
        {
            waiter.Registration.Dispose();
            waiter.Completion.TrySetException(new ObjectDisposedException(nameof(FastTcpStack)));
        }

        while (_writeWaiters.Count > 0)
        {
            WriteWaiter pending = _writeWaiters.Dequeue();
            pending.Completion.TrySetException(new ObjectDisposedException(nameof(FastTcpStack)));
        }
    }

    internal FastTcpConnectionSnapshot GetSnapshot()
    {
        lock (_stack.Gate)
        {
            return GetSnapshotLocked();
        }
    }

    internal FastTcpConnectionSnapshot GetSnapshotLocked() => new()
    {
        ConnectionId = _connectionId,
        State = _state.ToString(),
        CongestionControl = _congestionControl.Name,
        CwndBytes = _congestionControl.CwndBytes,
        SsthreshBytes = _congestionControl.SsthreshBytes,
        SrttMs = _srttMs,
        RtoMs = _rtoMs,
        SendUnacked = _sndUna,
        SendNext = _sndNxt,
        ReceiveNext = _rcvNxt,
        PeerWindowBytes = (int)Math.Min(_sndWnd, int.MaxValue),
        ReceiveWindowBytes = (int)(((long)AdvertisedWindowLocked()) << _receiveWindowScale),
        InFlightBytes = Math.Max(0, SeqDiff(_sndNxt, _sndUna)),
        SendBufferedBytes = (int)Math.Min(_sendBufferedBytes, int.MaxValue),
        Retransmissions = _retransmissions,
        FastRetransmits = _fastRetransmits,
        TimeoutRetransmissions = _timeoutRetransmissions,
        BytesSent = _bytesSent,
        BytesReceived = _bytesReceived,
        InRecovery = _inRecovery,
        DuplicateAcks = _duplicateAcks,
        OutOfOrderSegments = _outOfOrderSegments,
    };
}