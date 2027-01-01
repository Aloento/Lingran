using System.Buffers;
using System.Numerics;
using System.Security.Cryptography;

namespace Lingran.UdpCarrier;

public sealed partial class LucSession
{
    private bool _handshakeNotified;

    private void NotifyHandshakeCompleted()
    {
        if (_handshakeNotified) return;
        _handshakeNotified = true;
        HandshakeCompleted?.Invoke();
    }

    /// <summary>Feeds one received UDP datagram into the session core.</summary>
    public void OnPacket(ReadOnlySpan<byte> packet, long nowUs)
    {
        Stats.PacketsReceived++;
        Stats.BytesReceivedWire += packet.Length;
        if (_dead) return;
        if (!_isClient && !_established) _bytesReceivedBeforeConfirm += packet.Length;
        if (!LucFrameHeader.TryRead(packet, out LucFrameHeader header))
        {
            Stats.PacketsMalformed++;
            return;
        }
        if (header.Type is LucFrameType.Hello or LucFrameType.Accept or LucFrameType.Confirm)
        {
            if (packet.Length != LucProtocol.HeaderLength + header.BodyLength) { Stats.PacketsMalformed++; return; }
            ReadOnlySpan<byte> handshakeBody = packet.Slice(LucProtocol.HeaderLength, header.BodyLength);
            switch (header.Type)
            {
                case LucFrameType.Hello: HandleHello(header, handshakeBody, nowUs); break;
                case LucFrameType.Accept: HandleAccept(header, handshakeBody, nowUs); break;
                case LucFrameType.Confirm: HandleConfirm(header, handshakeBody, nowUs); break;
            }
            return;
        }
        if (!_established || _rxProtector == null) { Stats.PacketsDroppedSession++; return; }
        if (header.SessionId != _sessionId) { Stats.PacketsDroppedSession++; return; }
        if (packet.Length != LucProtocol.HeaderLength + header.BodyLength + _rxTagBytes) { Stats.PacketsMalformed++; return; }
        ReadOnlySpan<byte> body;
        if (_rxTagBytes > 0)
        {
            // Authenticate first. Only a packet with a valid tag may touch the replay window, so a
            // forged high wireSeq can never advance the window or block a later legitimate sequence.
            bool opened = false;
            bool usedPreviousEpoch = false;
            packet.CopyTo(_rxScratch);
            if (_rxProtector.TryOpen(_sessionId, _rxEpoch, header.WireSeq, _rxScratch.AsSpan(0, packet.Length), LucProtocol.HeaderLength, header.BodyLength))
            {
                opened = true;
            }
            else if (_useAead && _prevRxProtector != null && nowUs <= _prevRxValidUntilUs && _rxEpoch > 0)
            {
                // Late frames (and retransmitted Rekey frames) from the previous epoch are accepted only
                // during a bounded grace window and are tracked by that epoch's own replay window.
                packet.CopyTo(_rxScratch);
                if (_prevRxProtector.TryOpen(_sessionId, _rxEpoch - 1, header.WireSeq, _rxScratch.AsSpan(0, packet.Length), LucProtocol.HeaderLength, header.BodyLength))
                {
                    opened = true;
                    usedPreviousEpoch = true;
                }
            }
            if (!opened)
            {
                Stats.PacketsDroppedAuth++;
                return;
            }
            if (_useAead)
            {
                ReplayWindow256 window = usedPreviousEpoch ? _prevReplay : _replay;
                if (!window.TryAccept(header.WireSeq))
                {
                    Stats.PacketsDroppedReplay++;
                    return;
                }
            }
            body = _rxScratch.AsSpan(LucProtocol.HeaderLength, header.BodyLength);
        }
        else
        {
            body = packet.Slice(LucProtocol.HeaderLength, header.BodyLength);
        }
        // Only an authenticated, non-replayed frame belonging to this session may refresh the idle timer.
        _lastHeardUs = nowUs;
        if (_isClient && !_peerProven)
        {
            _peerProven = true;
            if (_state == SessionState.ClientConfirmSent) _state = SessionState.Established;
            NotifyHandshakeCompleted();
        }
        DispatchProtected(header, body, packet.Length, nowUs);
    }

    private void HandleHello(in LucFrameHeader header, ReadOnlySpan<byte> body, long nowUs)
    {
        if (_isClient || body.Length != 28) { Stats.PacketsMalformed++; return; }
        if (_state is SessionState.Established or SessionState.Failed or SessionState.Closed) return;
        ulong clientNonce = LucWire.ReadU64(body, 0);
        ushort symbolBytes = LucWire.ReadU16(body, 8);
        byte blockK = body[10];
        byte flags = body[11];
        if (blockK is < 1 or > LucProtocol.MaxBlockK || symbolBytes is < LucProtocol.MinSymbolBytes or > LucProtocol.MaxSymbolBytes || flags != 0) { Stats.PacketsMalformed++; return; }
        if (_state == SessionState.ServerAcceptSent && header.SessionId == _sessionId && clientNonce == _clientNonce)
        {
            // Duplicate Hello: resend the identical Accept (same server nonce).
            SendAccept(nowUs, _lastAcceptStatus, _clientNonce, _serverNonce);
            return;
        }
        byte[] expected = LucHandshakeCrypto.HelloTag(_options.Psk, header.SessionId, clientNonce, symbolBytes, blockK);
        if (!LucHandshakeCrypto.TagEquals(expected, body.Slice(12, 16)))
        {
            Stats.AuthFailures++;
            Stats.PacketsDroppedAuth++;
            return;
        }
        _sessionId = header.SessionId;
        _clientNonce = clientNonce;
        _serverNonce = _options.FixedServerNonce ?? NextNonZeroRandomU64();
        byte status = (byte)((blockK == _blockK && symbolBytes == _symbolBytes) ? 0 : 2);
        _lastAcceptStatus = status;
        _state = SessionState.ServerAcceptSent;
        _stateStartUs = nowUs;
        SendAccept(nowUs, status, clientNonce, _serverNonce);
    }

    private byte _lastAcceptStatus;

    private void HandleAccept(in LucFrameHeader header, ReadOnlySpan<byte> body, long nowUs)
    {
        if (!_isClient || body.Length != 36) { Stats.PacketsMalformed++; return; }
        if (_state is not (SessionState.ClientHelloSent or SessionState.ClientConfirmSent)) return;
        byte status = body[0];
        byte blockK = body[1];
        ushort symbolBytes = LucWire.ReadU16(body, 2);
        ulong clientNonce = LucWire.ReadU64(body, 4);
        ulong serverNonce = LucWire.ReadU64(body, 12);
        byte[] expected = LucHandshakeCrypto.AcceptTag(_options.Psk, _sessionId, status, blockK, symbolBytes, clientNonce, serverNonce);
        if (clientNonce != _clientNonce || !LucHandshakeCrypto.TagEquals(expected, body.Slice(20, 16)))
        {
            Stats.AuthFailures++;
            Stats.PacketsDroppedAuth++;
            return;
        }
        if (_state == SessionState.ClientConfirmSent)
        {
            if (!_peerProven) SendConfirm(nowUs);
            return;
        }
        if (status != 0) { Fail("accept status " + status); return; }
        if (blockK != _blockK || symbolBytes != _symbolBytes) { Fail("accept geometry mismatch"); return; }
        _serverNonce = serverNonce;
        long rttUs = nowUs - _helloLastSentUs;
        if (rttUs >= 0 && rttUs < 10_000_000) { _controller.OnRttSample(rttUs, nowUs); Stats.AddRtt(rttUs); }
        Establish(nowUs, isServer: false, _clientNonce, _serverNonce);
        SendConfirm(nowUs);
        _state = SessionState.ClientConfirmSent;
        _peerProven = false;
        _stateStartUs = nowUs;
    }

    private void HandleConfirm(in LucFrameHeader header, ReadOnlySpan<byte> body, long nowUs)
    {
        if (_isClient || body.Length != 32) { Stats.PacketsMalformed++; return; }
        if (_state is not (SessionState.ServerAcceptSent or SessionState.Established)) return;
        ulong clientNonce = LucWire.ReadU64(body, 0);
        ulong serverNonce = LucWire.ReadU64(body, 8);
        if (clientNonce != _clientNonce || serverNonce != _serverNonce) { Stats.AuthFailures++; Stats.PacketsDroppedAuth++; return; }
        byte[] expected = LucHandshakeCrypto.ConfirmTag(_options.Psk, _sessionId, clientNonce, serverNonce);
        if (!LucHandshakeCrypto.TagEquals(expected, body.Slice(16, 16))) { Stats.AuthFailures++; Stats.PacketsDroppedAuth++; return; }
        if (_state == SessionState.ServerAcceptSent)
        {
            long rttUs = nowUs - _acceptLastSentUs;
            if (rttUs >= 0 && rttUs < 10_000_000) { _controller.OnRttSample(rttUs, nowUs); Stats.AddRtt(rttUs); }
            Establish(nowUs, isServer: true, clientNonce, serverNonce);
            _lastPingSentUs = 0;
            SendPing(nowUs);
            NotifyHandshakeCompleted();
        }
        else
        {
            // Duplicate Confirm after establishment: answer with a protected Ping so a client that missed our first frame can prove liveness.
            SendPing(nowUs);
        }
    }

    private void DispatchProtected(in LucFrameHeader header, ReadOnlySpan<byte> body, int frameLen, long nowUs)
    {
        switch (header.Type)
        {
            case LucFrameType.Ping:
                if (body.Length != 8) { Stats.PacketsMalformed++; return; }
                SendPong(LucWire.ReadU64(body, 0), nowUs);
                break;
            case LucFrameType.Pong:
                if (body.Length != 8) { Stats.PacketsMalformed++; return; }
                HandlePong(LucWire.ReadU64(body, 0), nowUs);
                break;
            case LucFrameType.Open: HandleOpen(header, body, nowUs); break;
            case LucFrameType.OpenAck: HandleOpenAck(header, body, nowUs); break;
            case LucFrameType.Data: HandleData(header, body, frameLen, nowUs); break;
            case LucFrameType.Parity: HandleParity(header, body, frameLen, nowUs); break;
            case LucFrameType.Feedback: HandleFeedback(header, body, nowUs); break;
            case LucFrameType.Nack: HandleNack(header, body, nowUs); break;
            case LucFrameType.Fin: HandleFin(header, nowUs); break;
            case LucFrameType.Reset: HandleReset(header, body, nowUs); break;
            case LucFrameType.Close: HandlePeerClose(header.FlowId, nowUs); break;
            case LucFrameType.Rekey:
                if (header.Flags == LucFrameFlags.RekeyAck) HandleRekeyAck(body);
                else if (header.Flags == 0) HandleRekey(body, nowUs);
                else Stats.PacketsMalformed++;
                break;
            default: Stats.PacketsMalformed++; break;
        }
    }

    private void HandlePong(ulong echo, long nowUs)
    {
        if (echo == 0) return;
        long sentUs = (long)echo;
        long rttUs = nowUs - sentUs;
        if (rttUs < 0 || rttUs > 10_000_000) return;
        _controller.OnRttSample(rttUs, nowUs);
        Stats.AddRtt(rttUs);
    }

    private void HandleOpen(in LucFrameHeader header, ReadOnlySpan<byte> body, long nowUs)
    {
        if (_isClient) return;
        if (body.Length != 8) { Stats.PacketsMalformed++; return; }
        int maxUnit = LucWire.ReadU16(body, 0);
        int reserved = LucWire.ReadU16(body, 2);
        uint receiveWindow = LucWire.ReadU32(body, 4);
        uint flowId = header.FlowId;
        if (flowId == 0) return;
        LucFlowKind kind = (header.Flags & LucFrameFlags.OpenStream) != 0 ? LucFlowKind.Stream : LucFlowKind.Datagram;
        if (_flows.TryGetValue(flowId, out FlowState? existing))
        {
            if (existing.Kind == kind && existing.RequestId == header.Seq) SendOpenAck(existing, flowId, header.Seq, LucFlowOpenStatus.Ok, nowUs);
            return;
        }
        LucFlowOpenStatus status;
        if (maxUnit != _options.MaxDatagramPayloadBytes || reserved != 0 || receiveWindow == 0)
        {
            status = LucFlowOpenStatus.InvalidRequest;
        }
        else if (_flows.Count >= LucProtocol.MaxFlowsPerSession)
        {
            status = LucFlowOpenStatus.LimitExceeded;
        }
        else
        {
            var request = new LucFlowOpenRequest(flowId, kind, (uint)maxUnit, receiveWindow, true);
            status = _options.Authorizer?.Invoke(request) ?? LucFlowOpenStatus.Denied;
        }
        if (status != LucFlowOpenStatus.Ok)
        {
            SendOpenAck(null, flowId, header.Seq, status, nowUs);
            Stats.FlowsRejected++;
            return;
        }
        var flow = new FlowState
        {
            FlowId = flowId,
            Kind = kind,
            State = FlowLifecycle.Open,
            LocalInitiated = false,
            CreatedUs = nowUs,
            RequestId = header.Seq,
            CreditWindowBytes = Math.Min(receiveWindow, _options.ReceiveCreditWindowBytes),
        };
        _flows[flowId] = flow;
        SendOpenAck(flow, flowId, header.Seq, LucFlowOpenStatus.Ok, nowUs);
        Stats.FlowsOpened++;
        FlowOpened?.Invoke(flowId, kind);
    }

    private void HandleOpenAck(in LucFrameHeader header, ReadOnlySpan<byte> body, long nowUs)
    {
        if (!_isClient) return;
        if (body.Length != 8) { Stats.PacketsMalformed++; return; }
        if (!_flows.TryGetValue(header.FlowId, out FlowState? flow) || flow.State != FlowLifecycle.Opening || flow.RequestId != header.Seq) return;
        LucFlowOpenStatus status = (LucFlowOpenStatus)body[0];
        byte blockK = body[1];
        ushort symbolBytes = LucWire.ReadU16(body, 2);
        uint creditWindow = LucWire.ReadU32(body, 4);
        if (status != LucFlowOpenStatus.Ok)
        {
            Stats.FlowsRejected++;
            _flows.Remove(flow.FlowId);
            flow.State = FlowLifecycle.Closed;
            FlowOpenFailed?.Invoke(flow.FlowId, status);
            return;
        }
        if (blockK != _blockK || symbolBytes != _symbolBytes) return;
        flow.State = FlowLifecycle.Open;
        flow.CreditWindowBytes = creditWindow;
        Stats.FlowsOpened++;
        FlowOpened?.Invoke(flow.FlowId, flow.Kind);
    }

    private void HandleRekey(ReadOnlySpan<byte> body, long nowUs)
    {
        if (!_useAead || body.Length != 4) { Stats.PacketsMalformed++; return; }
        uint newEpoch = LucWire.ReadU32(body, 0);
        if (newEpoch == _rxEpoch)
        {
            // Idempotent retransmission of an applied Rekey: refresh the previous-key grace so an
            // unacknowledged sender can keep retrying, and repeat the acknowledgement (acks may be lost).
            if (_prevRxProtector != null) _prevRxValidUntilUs = Math.Max(_prevRxValidUntilUs, nowUs + _options.RekeyRxGraceUs);
            SendRekeyAck(newEpoch, nowUs);
            return;
        }
        if (_rxEpoch == uint.MaxValue || newEpoch != _rxEpoch + 1)
        {
            Stats.PacketsMalformed++;
            return;
        }
        DisposeProtector(_prevRxProtector);
        _prevRxProtector = _rxProtector;
        _prevReplay = _replay;
        _replay = new ReplayWindow256();
        _prevRxValidUntilUs = nowUs + _options.RekeyRxGraceUs;
        _rxEpoch = newEpoch;
        _rxProtector = CreateDirectionProtector(serverToClient: _isClient, newEpoch);
        Stats.RekeysReceived++;
        SendRekeyAck(newEpoch, nowUs);
    }

    private void HandleRekeyAck(ReadOnlySpan<byte> body)
    {
        if (!_useAead || body.Length != 4) { Stats.PacketsMalformed++; return; }
        uint ackEpoch = LucWire.ReadU32(body, 0);
        if (ackEpoch == _txEpoch)
        {
            Stats.RekeyAcksReceived++;
            if (_prevTxProtector != null)
            {
                DisposeProtector(_prevTxProtector);
                _prevTxProtector = null;
            }
            return;
        }
        if (ackEpoch < _txEpoch) return; // late acknowledgement for an older epoch
        Stats.PacketsMalformed++;
    }

    private void HandleReset(in LucFrameHeader header, ReadOnlySpan<byte> body, long nowUs)
    {
        uint code = body.Length >= 4 ? LucWire.ReadU32(body, 0) : 0;
        if (_flows.TryGetValue(header.FlowId, out FlowState? flow)) RemoveFlow(flow, code);
    }

    private void HandlePeerClose(uint flowId, long nowUs)
    {
        if (flowId != 0)
        {
            if (_flows.TryGetValue(flowId, out FlowState? flow)) RemoveFlow(flow, 0);
            return;
        }
        CloseAllFlows(0);
        _dead = true;
        _state = SessionState.Closed;
        ReleaseProtectors();
        _ = nowUs;
    }

    private void HandleFin(in LucFrameHeader header, long nowUs)
    {
        if (!_flows.TryGetValue(header.FlowId, out FlowState? flow) || flow.Kind != LucFlowKind.Stream || flow.State != FlowLifecycle.Open) return;
        if ((header.Flags & LucFrameFlags.FinAck) != 0)
        {
            if (flow.FinSent && header.Seq == flow.LocalFinBlockCount)
            {
                flow.FinAcked = true;
                TryCompleteStreamFlow(flow);
            }
            return;
        }
        if (!flow.StreamFinReceived)
        {
            flow.StreamFinReceived = true;
            flow.StreamFinBlockCount = header.Seq;
            // Fin can overtake data already in flight. Wait one block deadline before scanning for holes
            // (a later block has already arrived), and two for tail blocks that may simply still be queued.
            flow.NextGapNackUs = nowUs + ReceiveBlockDeadlineUs();
            flow.GapTailThresholdUs = nowUs + 2 * ReceiveBlockDeadlineUs();
        }
        else if (flow.RecvComplete && nowUs - flow.FinAckLastSentUs >= _options.ControlRetransmitUs)
        {
            // Duplicate Fin means our FinAck was lost: answer again idempotently.
            SendFin(flow, true, nowUs);
            flow.FinAckLastSentUs = nowUs;
            Stats.FinAckRetransmits++;
        }
        DrainStreamOrder(flow, nowUs);
    }

    private void SendMissingBlockNacks(FlowState flow, long nowUs)
    {
        uint firstBlock = flow.StreamNextDeliverSeq / (uint)_blockK;
        uint limit = flow.StreamFinBlockCount;
        if (limit < firstBlock) return;
        uint span = Math.Min(limit - firstBlock, 128U);
        bool tailDue = nowUs >= flow.GapTailThresholdUs;
        for (uint i = 0; i < span; i++)
        {
            uint b = firstBlock + i;
            if (flow.KnownBlocks != null && flow.KnownBlocks.ContainsKey(b)) continue;
            // A block is a real gap only if a later block already arrived (frames are sent in block order),
            // or if the Fin grace period has elapsed for the tail.
            if (b + 1 <= flow.HighestRecvBlockId || tailDue) SendNack(flow, b, ulong.MaxValue, nowUs);
        }
    }

    private void TryCompleteStreamFlow(FlowState flow)
    {
        if (flow.State != FlowLifecycle.Open) return;
        if (flow.FinSent && flow.FinAcked && flow.StreamFinReceived && flow.RecvComplete) RemoveFlow(flow, 0);
    }

    private void CleanupKnownBlocks(FlowState flow, uint nextBlockId)
    {
        if (flow.KnownBlocks == null || flow.KnownBlocks.Count == 0) return;
        List<uint>? old = null;
        foreach (uint b in flow.KnownBlocks.Keys)
        {
            if (b < nextBlockId) { old ??= new List<uint>(); old.Add(b); }
        }
        if (old != null) foreach (uint b in old) flow.KnownBlocks.Remove(b);
    }

    private void DrainStreamOrder(FlowState flow, long nowUs)
    {
        uint blockK = (uint)_blockK;
        int guard = 0;
        while (guard++ < 200_000 && flow.State == FlowLifecycle.Open)
        {
            if (flow.StreamFinReceived && flow.StreamNextDeliverSeq >= flow.StreamFinBlockCount * blockK)
            {
                if (!flow.RecvComplete)
                {
                    flow.RecvComplete = true;
                    if (!flow.RecvFinAckSent)
                    {
                        SendFin(flow, true, nowUs);
                        flow.RecvFinAckSent = true;
                        flow.FinAckLastSentUs = nowUs;
                    }
                    StreamFinished?.Invoke(flow.FlowId);
                    TryCompleteStreamFlow(flow);
                }
                break;
            }
            uint seq = flow.StreamNextDeliverSeq;
            uint blockId = seq / blockK;
            int index = (int)(seq % blockK);
            if (flow.KnownBlocks != null && flow.KnownBlocks.TryGetValue(blockId, out int kActual) && index >= kActual)
            {
                uint next = (blockId + 1) * blockK;
                flow.StreamNextDeliverSeq = next;
                CleanupKnownBlocks(flow, next / blockK);
                continue;
            }
            if (flow.StreamPending != null && flow.StreamPending.Remove(seq, out byte[]? payload))
            {
                flow.StreamNextDeliverSeq = seq + 1;
                DeliverToSink(flow, payload);
                continue;
            }
            break;
        }
    }

    private void DeliverToSink(FlowState flow, ReadOnlySpan<byte> payload)
    {
        flow.RecvDeliveredUnits++;
        flow.RecvDeliveredBytes += payload.Length;
        Stats.AppBytesDelivered += payload.Length;
        if (flow.Kind == LucFlowKind.Datagram) Stats.AppDatagramsDelivered++;
        else Stats.StreamBytesDelivered += payload.Length;
        UnitReceived?.Invoke(flow.FlowId, payload);
    }

    private long ReceiveBlockDeadlineUs()
    {
        long rtt = _controller.SrttUs > 0 ? _controller.SrttUs : 100_000;
        long value = 2 * rtt + 10_000;
        return Math.Clamp(value, _options.BlockDeadlineMinUs, _options.BlockDeadlineMaxUs);
    }

    private RecvBlock CreateRecvBlock(FlowState flow, uint blockId, int kActual, int rPlanned, long nowUs)
    {
        var block = new RecvBlock
        {
            Flow = flow,
            BlockId = blockId,
            KActual = kActual,
            RPlanned = rPlanned,
            MetaKnown = true,
            DeadlineUs = nowUs + ReceiveBlockDeadlineUs(),
        };
        block.DataBuf = ArrayPool<byte>.Shared.Rent(_blockK * _symbolBytes);
        Array.Clear(block.DataBuf, 0, _blockK * _symbolBytes);
        flow.RecvBlocks ??= new Dictionary<uint, RecvBlock>();
        flow.RecvBlocks[blockId] = block;
        flow.KnownBlocks ??= new Dictionary<uint, int>();
        flow.KnownBlocks[blockId] = kActual;
        flow.RecvDeadlines ??= new PriorityQueue<RecvBlock, long>();
        flow.RecvDeadlines.Enqueue(block, block.DeadlineUs);
        return block;
    }

    private void AddSettledTombstone(FlowState flow, uint blockId)
    {
        flow.SettledBlockSet ??= new HashSet<uint>();
        flow.SettledBlockOrder ??= new Queue<uint>();
        if (flow.SettledBlockSet.Add(blockId)) flow.SettledBlockOrder.Enqueue(blockId);
        while (flow.SettledBlockOrder.Count > 4096)
        {
            uint old = flow.SettledBlockOrder.Dequeue();
            flow.SettledBlockSet.Remove(old);
        }
    }

    private static bool IsBlockSettled(FlowState flow, uint blockId)
    {
        if (flow.SettledBlockSet != null && flow.SettledBlockSet.Contains(blockId)) return true;
        return flow.HighestRecvBlockId >= 0 && flow.HighestRecvBlockId - blockId > 4096;
    }

    private static void FreeRecvBlockBuffers(RecvBlock block)
    {
        if (block.DataBuf != null) { ArrayPool<byte>.Shared.Return(block.DataBuf); block.DataBuf = null; }
        if (block.ParityBuf != null) { ArrayPool<byte>.Shared.Return(block.ParityBuf); block.ParityBuf = null; }
        block.ParityRows = null;
    }

    private void HandleData(in LucFrameHeader header, ReadOnlySpan<byte> body, int frameLen, long nowUs)
    {
        if (!_flows.TryGetValue(header.FlowId, out FlowState? flow) || flow.State != FlowLifecycle.Open) { Stats.PacketsDroppedUnknownFlow++; return; }
        if (body.Length != _symbolBytes) { Stats.PacketsMalformed++; return; }
        flow.RecvRxWireBytes += frameLen;
        Stats.DataFramesReceived++;
        bool isRetransmit = (header.Flags & LucFrameFlags.DataRetransmit) != 0;
        if (isRetransmit) Stats.RetransmitFramesReceived++;
        uint aux = header.Aux;
        int kActual = (int)(aux & 0xFF);
        int rPlanned = (int)((aux >> 8) & 0xFF);
        if (kActual < 1 || kActual > _blockK || rPlanned > LucProtocol.MaxParityR) { Stats.PacketsMalformed++; return; }
        uint seq = header.Seq;
        uint blockId = seq / (uint)_blockK;
        int index = (int)(seq % (uint)_blockK);
        if (index >= kActual) { Stats.PacketsMalformed++; return; }
        if (LucWire.ReadU16(body, 0) > _symbolBytes - 2) { Stats.PacketsMalformed++; return; }
        flow.HighestRecvBlockId = Math.Max(flow.HighestRecvBlockId, blockId);
        flow.RecvBlocks ??= new Dictionary<uint, RecvBlock>();
        RecvBlock? block;
        if (flow.RecvBlocks.TryGetValue(blockId, out block))
        {
            if (block.KActual != kActual) { Stats.PacketsMalformed++; return; }
        }
        else
        {
            bool settledKnown = IsBlockSettled(flow, blockId);
            if (flow.Kind == LucFlowKind.Datagram)
            {
                if (settledKnown) { Stats.LatePackets++; return; }
            }
            else
            {
                if (settledKnown || (flow.KnownBlocks != null && flow.KnownBlocks.ContainsKey(blockId)))
                {
                    if (!isRetransmit) Stats.LatePackets++;
                    if (index < kActual) AddStreamLateUnit(flow, seq, body, nowUs);
                    return;
                }
            }
            if (flow.KnownBlocks != null && flow.KnownBlocks.TryGetValue(blockId, out int knownK) && index >= knownK) return;
            if (ActiveReceiveBlocks >= _options.MaxActiveRecvBlocks) { Stats.PacketsDroppedOverflow++; return; }
            block = CreateRecvBlock(flow, blockId, kActual, rPlanned, nowUs);
        }
        if (block.Settled || block.DataBuf == null) return;
        ulong bit = 1UL << index;
        if ((block.DataMask & bit) != 0) { Stats.DuplicateSymbols++; return; }
        byte[] buf = block.DataBuf;
        body.CopyTo(buf.AsSpan(index * _symbolBytes, _symbolBytes));
        block.DataMask |= bit;
        block.DataRxCount++;
        if (!isRetransmit)
        {
            flow.HasPendingEcho = true;
            flow.PendingEchoSeq = seq;
        }
        if (flow.Kind == LucFlowKind.Datagram) DeliverDatagramFromSlot(flow, block, index);
        else AddStreamPendingFromSlot(flow, block, seq, index);
        if (flow.State != FlowLifecycle.Open || block.Settled || block.DataBuf == null) return;
        if (block.DataRxCount == block.KActual)
        {
            CompleteRecvBlock(block, decoded: true, allData: true, nowUs);
            if (flow.Kind == LucFlowKind.Stream && flow.State == FlowLifecycle.Open) DrainStreamOrder(flow, nowUs);
            return;
        }
        TryDecodeRecvBlock(block, nowUs);
        if (flow.Kind == LucFlowKind.Stream && flow.State == FlowLifecycle.Open) DrainStreamOrder(flow, nowUs);
    }

    private void HandleParity(in LucFrameHeader header, ReadOnlySpan<byte> body, int frameLen, long nowUs)
    {
        if (!_flows.TryGetValue(header.FlowId, out FlowState? flow) || flow.State != FlowLifecycle.Open) { Stats.PacketsDroppedUnknownFlow++; return; }
        if (body.Length != _symbolBytes) { Stats.PacketsMalformed++; return; }
        flow.RecvRxWireBytes += frameLen;
        Stats.ParityFramesReceived++;
        uint aux = header.Aux;
        int parityIndex = (int)(aux & 0xFF);
        int kActual = (int)((aux >> 8) & 0xFF);
        int rPlanned = (int)((aux >> 16) & 0xFF);
        if (kActual < 1 || kActual > _blockK || parityIndex < 0 || parityIndex >= rPlanned || parityIndex >= LucProtocol.MaxParityR || rPlanned > LucProtocol.MaxParityR)
        {
            Stats.PacketsMalformed++;
            return;
        }
        uint blockId = header.Seq;
        flow.HighestRecvBlockId = Math.Max(flow.HighestRecvBlockId, blockId);
        flow.RecvBlocks ??= new Dictionary<uint, RecvBlock>();
        RecvBlock? block;
        if (flow.RecvBlocks.TryGetValue(blockId, out block))
        {
            if (block.KActual != kActual) { Stats.PacketsMalformed++; return; }
        }
        else
        {
            if (IsBlockSettled(flow, blockId)) { Stats.LatePackets++; return; }
            if (flow.Kind == LucFlowKind.Stream && flow.KnownBlocks != null && flow.KnownBlocks.ContainsKey(blockId)) { Stats.LatePackets++; return; }
            if (ActiveReceiveBlocks >= _options.MaxActiveRecvBlocks) { Stats.PacketsDroppedOverflow++; return; }
            block = CreateRecvBlock(flow, blockId, kActual, rPlanned, nowUs);
        }
        if (block.Settled || block.DataBuf == null) return;
        ulong pbit = 1UL << parityIndex;
        if ((block.ParityMask & pbit) != 0) { Stats.DuplicateSymbols++; return; }
        block.ParityBuf ??= ArrayPool<byte>.Shared.Rent(LucProtocol.MaxParityR * _symbolBytes);
        block.ParityRows ??= new int[LucProtocol.MaxParityR];
        int slot = block.ParityRxCount;
        body.CopyTo(block.ParityBuf.AsSpan(slot * _symbolBytes, _symbolBytes));
        block.ParityRows[slot] = parityIndex;
        block.ParityRxCount++;
        block.ParityMask |= pbit;
        TryDecodeRecvBlock(block, nowUs);
        if (flow.Kind == LucFlowKind.Stream && flow.State == FlowLifecycle.Open) DrainStreamOrder(flow, nowUs);
    }

    private void DeliverDatagramFromSlot(FlowState flow, RecvBlock block, int index)
    {
        if (block.DataBuf == null) return;
        ulong bit = 1UL << index;
        if ((block.DeliveredMask & bit) != 0) return;
        int off = index * _symbolBytes;
        int len = LucWire.ReadU16(block.DataBuf, off);
        if (len > _symbolBytes - 2) return;
        block.DeliveredMask |= bit;
        DeliverToSink(flow, block.DataBuf.AsSpan(off + 2, len));
    }

    private void AddStreamPendingFromSlot(FlowState flow, RecvBlock block, uint seq, int index)
    {
        if (block.DataBuf == null) return;
        int off = index * _symbolBytes;
        int len = LucWire.ReadU16(block.DataBuf, off);
        if (len > _symbolBytes - 2) return;
        AddStreamPending(flow, seq, block.DataBuf.AsSpan(off + 2, len));
    }

    private void AddStreamPending(FlowState flow, uint seq, ReadOnlySpan<byte> payload)
    {
        if (seq < flow.StreamNextDeliverSeq) return;
        flow.StreamPending ??= new Dictionary<uint, byte[]>();
        if (flow.StreamPending.ContainsKey(seq)) return;
        if (ActiveReassemblyUnits >= _options.MaxReassemblyUnits) { Stats.PacketsDroppedOverflow++; return; }
        flow.StreamPending[seq] = payload.ToArray();
    }

    private void AddStreamLateUnit(FlowState flow, uint seq, ReadOnlySpan<byte> body, long nowUs)
    {
        int len = LucWire.ReadU16(body, 0);
        if (len > _symbolBytes - 2) return;
        AddStreamPending(flow, seq, body.Slice(2, len));
        uint blockId = seq / (uint)_blockK;
        if (flow.Repairs != null && flow.Repairs.TryGetValue(blockId, out RepairState? repair))
        {
            repair.MissingMask &= ~(1UL << (int)(seq % (uint)_blockK));
            if (repair.MissingMask == 0) flow.Repairs.Remove(blockId);
        }
        DrainStreamOrder(flow, nowUs);
    }

    private void TryDecodeRecvBlock(RecvBlock block, long nowUs)
    {
        if (block.Settled || block.DataBuf == null) return;
        int missing = block.KActual - block.DataRxCount;
        if (missing <= 0) return;
        if (block.ParityRxCount < missing || block.ParityBuf == null || block.ParityRows == null) return;
        ulong tailMask = 0;
        for (int i = block.KActual; i < _blockK; i++) tailMask |= 1UL << i;
        ulong mask = block.DataMask | tailMask;
        bool ok;
        int recovered = 0;
        try
        {
            ok = LucFec.TryDecode(
                _blockK, _symbolBytes,
                block.DataBuf.AsSpan(0, _blockK * _symbolBytes),
                mask,
                block.ParityBuf.AsSpan(0, block.ParityRxCount * _symbolBytes),
                block.ParityRows.AsSpan(0, block.ParityRxCount),
                block.ParityRxCount,
                _decodeWorkspace,
                out recovered);
        }
        catch (Exception)
        {
            ok = false;
        }
        if (!ok) return;
        FlowState flow = block.Flow;
        ulong fullMask = block.KActual >= 64 ? ulong.MaxValue : ((1UL << block.KActual) - 1);
        ulong recoveredMask = fullMask & ~block.DataMask;
        for (int i = 0; i < block.KActual; i++)
        {
            if (((recoveredMask >> i) & 1UL) == 0) continue;
            if (flow.Kind == LucFlowKind.Datagram) DeliverDatagramFromSlot(flow, block, i);
            else AddStreamPendingFromSlot(flow, block, block.BlockId * (uint)_blockK + (uint)i, i);
            if (flow.State != FlowLifecycle.Open || block.Settled || block.DataBuf == null) break;
        }
        flow.RecvRecoveredUnits += recovered;
        Stats.FecRecoveredUnits += recovered;
        CompleteRecvBlock(block, decoded: true, allData: false, nowUs);
        if (flow.Kind == LucFlowKind.Stream && flow.State == FlowLifecycle.Open) DrainStreamOrder(flow, nowUs);
    }

    private void CompleteRecvBlock(RecvBlock block, bool decoded, bool allData, long nowUs)
    {
        if (block.Settled) return;
        block.Settled = true;
        block.Decoded = decoded;
        FlowState flow = block.Flow;
        flow.RecvBlocks?.Remove(block.BlockId);
        AddSettledTombstone(flow, block.BlockId);
        if (allData) Stats.BlocksAllData++;
        else if (decoded) Stats.BlocksDecoded++;
        Stats.BlocksSettled++;
        EnqueueFeedback(flow, new FeedbackEntry(block.BlockId, (byte)block.KActual, (byte)block.DataRxCount, decoded ? (byte)1 : (byte)0), nowUs);
        FreeRecvBlockBuffers(block);
    }

    private void SettleFailedBlock(RecvBlock block, long nowUs)
    {
        if (block.Settled) return;
        FlowState flow = block.Flow;
        block.Settled = true;
        block.Decoded = false;
        flow.RecvBlocks?.Remove(block.BlockId);
        if (flow.State == FlowLifecycle.Open)
        {
            AddSettledTombstone(flow, block.BlockId);
            ulong fullMask = block.KActual >= 64 ? ulong.MaxValue : ((1UL << block.KActual) - 1);
            ulong missingMask = fullMask & ~block.DataMask;
            if (flow.Kind == LucFlowKind.Datagram)
            {
                int failed = BitOperations.PopCount(missingMask);
                flow.RecvFailedUnits += failed;
                Stats.FecFailedUnits += failed;
            }
            else if (missingMask != 0)
            {
                flow.Repairs ??= new Dictionary<uint, RepairState>();
                if (flow.Repairs.TryGetValue(block.BlockId, out RepairState? repair))
                {
                    repair.MissingMask |= missingMask;
                    repair.NextRetryUs = nowUs + _options.NackRetryIntervalUs;
                }
                else
                {
                    flow.Repairs[block.BlockId] = new RepairState { MissingMask = missingMask, NextRetryUs = nowUs + _options.NackRetryIntervalUs };
                }
                SendNack(flow, block.BlockId, missingMask, nowUs);
            }
            Stats.BlocksFailed++;
            Stats.BlocksSettled++;
            EnqueueFeedback(flow, new FeedbackEntry(block.BlockId, (byte)block.KActual, (byte)block.DataRxCount, 0), nowUs);
        }
        FreeRecvBlockBuffers(block);
    }

    private void HandleNack(in LucFrameHeader header, ReadOnlySpan<byte> body, long nowUs)
    {
        if (!_flows.TryGetValue(header.FlowId, out FlowState? flow) || flow.Kind != LucFlowKind.Stream || flow.State != FlowLifecycle.Open) return;
        if (body.Length != 12) { Stats.PacketsMalformed++; return; }
        uint blockId = LucWire.ReadU32(body, 0);
        ulong mask = LucWire.ReadU64(body, 4);
        Stats.NacksReceived++;
        if (flow.History == null) return;
        for (int i = 0; i < _blockK; i++)
        {
            if (((mask >> i) & 1UL) == 0) continue;
            uint seq = blockId * (uint)_blockK + (uint)i;
            if (!flow.History.ContainsKey(seq)) continue;
            if (_retransmits.Count >= _options.MaxPendingRetransmits) { Stats.BackpressureRejections++; break; }
            _retransmits.Enqueue(new RetransmitItem(flow.FlowId, seq));
        }
        DrainOutbound(nowUs);
    }

    private void HandleFeedback(in LucFrameHeader header, ReadOnlySpan<byte> body, long nowUs)
    {
        if (!_flows.TryGetValue(header.FlowId, out FlowState? flow) || flow.State != FlowLifecycle.Open) { Stats.PacketsDroppedUnknownFlow++; return; }
        if (body.Length < 40) { Stats.PacketsMalformed++; return; }
        ulong deliveredBytes = LucWire.ReadU64(body, 0);
        ulong rxWireBytes = LucWire.ReadU64(body, 8);
        int entryCount = LucWire.ReadU16(body, 28);
        ulong peerRxTimeUs = LucWire.ReadU64(body, 32);
        if (entryCount > 64 || body.Length != 40 + entryCount * 8) { Stats.PacketsMalformed++; return; }
        Stats.FeedbackReceived++;
        if ((long)rxWireBytes > flow.PeerObservedRxWireBytes) flow.PeerObservedRxWireBytes = (long)rxWireBytes;
        if ((long)deliveredBytes > flow.PeerDeliveredBytes) flow.PeerDeliveredBytes = (long)deliveredBytes;
        flow.FeedbackDeliveredUnits = LucWire.ReadU32(body, 16);
        if (flow.Kind == LucFlowKind.Stream && (long)deliveredBytes > flow.AckedDeliveredBytes)
        {
            flow.AckedDeliveredBytes = (long)deliveredBytes;
            PurgeStreamHistory(flow);
        }
        // Echo 0 is the wire sentinel for "no pending echo" (heartbeat/block feedback sent between
        // data arrivals). Sequence 0 is also the first DATA frame of every flow, so accepting it as
        // an echo would age the first frame forever and inject huge bogus RTT samples / false
        // queue alarms. Skip it; handshake, Ping/Pong and all later data echoes still sample RTT.
        if (header.Seq != 0 && TryGetSendTime(flow, header.Seq, out long sentUs))
        {
            long rttUs = nowUs - sentUs;
            if (rttUs >= 0 && rttUs <= 10_000_000)
            {
                _controller.OnRttSample(rttUs, nowUs);
                SyncLossNormalizationState(nowUs);
                Stats.AddRtt(rttUs);
            }
        }
        for (int i = 0; i < entryCount; i++)
        {
            int o = 40 + i * 8;
            uint blockId = LucWire.ReadU32(body, o);
            int kActual = body[o + 4];
            int dataRx = body[o + 5];
            if (kActual < 1 || kActual > _blockK || dataRx > kActual) { Stats.PacketsMalformed++; continue; }
            // FEC sees every loss (it must recover congestion and random loss alike).
            _lossEstimator.ObserveBlock(kActual - dataRx, kActual);
            // The (1-loss) rate-normalization estimator only learns from blocks settled while the
            // path shows no queue inflation; congestion loss must not inflate pacing (positive feedback).
            if (!_controller.IsQueueInflated() && nowUs >= _lossNormalizationHoldoffUntilUs) _randomLossEstimator.ObserveBlock(kActual - dataRx, kActual);
            if (flow.SentBlocks != null && flow.SentBlocks.Remove(blockId, out SentBlockRec? rec))
            {
                _inflightBlockBytes -= rec.BytesCommitted;
                Stats.SenderBlockReports++;
            }
        }
        if (_inflightBlockBytes < 0) _inflightBlockBytes = 0;

        long aggregate = ComputeAggregatePeerRxWireBytes();
        long peerTime = (long)peerRxTimeUs;
        if (_lastAggSampleUs == 0)
        {
            _lastAggRxWireBytes = aggregate;
            _lastAggSampleUs = peerTime;
        }
        else if (peerTime > _lastAggSampleUs && aggregate >= _lastAggRxWireBytes)
        {
            // Rate is measured over the receiver's own clock interval between feedback frames, which
            // is immune to ACK compression / reverse-path queuing and to host clock offset.
            long dt = peerTime - _lastAggSampleUs;
            if (dt > 2_000_000)
            {
                _lastAggRxWireBytes = aggregate;
                _lastAggSampleUs = peerTime;
            }
            else if (aggregate > _lastAggRxWireBytes && dt >= _options.MinRateSampleIntervalUs)
            {
                double randomLoss = _randomLossEstimator.WindowTotal >= 1024 ? (double)_randomLossEstimator.WindowLost / _randomLossEstimator.WindowTotal : 0.0;
                double normalize = !_controller.IsQueueInflated() && _controller.MinRttUs > 0 && nowUs >= _lossNormalizationHoldoffUntilUs
                    ? Math.Min(_options.MaxLossNormalization, 1.0 / Math.Max(0.5, 1.0 - randomLoss))
                    : 1.0;
                long deltaBytes = aggregate - _lastAggRxWireBytes;
                double rateBps = deltaBytes * 8e6 / dt * normalize;
                _controller.OnRateSample(rateBps, nowUs, deltaBytes * 8e6 / dt);
                // Advance the baseline only when a sample was actually taken, otherwise a short feedback
                // interval would continually reset the window and starve the estimator of samples.
                _lastAggRxWireBytes = aggregate;
                _lastAggSampleUs = peerTime;
            }
        }

    }

    private long ComputeAggregatePeerRxWireBytes()
    {
        long sum = 0;
        foreach (FlowState flow in _flows.Values) sum += flow.PeerObservedRxWireBytes;
        return sum;
    }

    private void PurgeStreamHistory(FlowState flow)
    {
        if (flow.HistoryOrder == null || flow.History == null) return;
        while (flow.HistoryOrder.Count > 0 && flow.HistoryOrder.Peek().CumulativeEnd <= flow.AckedDeliveredBytes)
        {
            HistoryEntry entry = flow.HistoryOrder.Dequeue();
            if (!flow.History.Remove(entry.Seq)) continue;
            uint blockId = entry.Seq / (uint)_blockK;
            if (flow.BlockRemainingUnits != null && flow.BlockRemainingUnits.TryGetValue(blockId, out int remaining))
            {
                remaining--;
                if (remaining <= 0)
                {
                    flow.BlockRemainingUnits.Remove(blockId);
                    flow.SentBlockMeta?.Remove(blockId);
                }
                else
                {
                    flow.BlockRemainingUnits[blockId] = remaining;
                }
            }
        }
    }

    private void EnqueueFeedback(FlowState flow, FeedbackEntry entry, long nowUs)
    {
        flow.PendingFeedback ??= new Queue<FeedbackEntry>();
        if (flow.PendingFeedback.Count >= _options.MaxPendingFeedbackEntries) flow.PendingFeedback.Dequeue();
        flow.PendingFeedback.Enqueue(entry);
        if (flow.PendingFeedback.Count >= _options.MaxFeedbackEntriesPerFrame) FlushFeedback(flow, nowUs, force: true);
    }

    private void FlushFeedback(FlowState flow, long nowUs, bool force)
    {
        bool hasEntries = flow.PendingFeedback != null && flow.PendingFeedback.Count > 0;
        if (!hasEntries && !flow.HasPendingEcho) return;
        if (flow.State != FlowLifecycle.Open) return;
        if (!force && nowUs - flow.LastFeedbackSentUs < _options.FeedbackMinIntervalUs) return;
        Span<byte> body = stackalloc byte[40 + LucProtocol.MaxFeedbackEntriesPerFrame * 8];
        if (!hasEntries)
        {
            // Heartbeat feedback: carries cumulative wire-byte rate sample, receiver timestamp and RTT echo
            // even while blocks are still open or waiting for their FEC deadline.
            LucWire.WriteU64(body, 0, (ulong)flow.RecvDeliveredBytes);
            LucWire.WriteU64(body, 8, (ulong)flow.RecvRxWireBytes);
            LucWire.WriteU32(body, 16, (uint)Math.Min(flow.RecvDeliveredUnits, uint.MaxValue));
            LucWire.WriteU32(body, 20, (uint)Math.Min(flow.RecvRecoveredUnits, uint.MaxValue));
            LucWire.WriteU32(body, 24, (uint)Math.Min(flow.RecvFailedUnits, uint.MaxValue));
            LucWire.WriteU16(body, 28, 0);
            LucWire.WriteU16(body, 30, 0);
            LucWire.WriteU64(body, 32, (ulong)nowUs);
            uint hbEcho = flow.HasPendingEcho ? flow.PendingEchoSeq : 0U;
            flow.HasPendingEcho = false;
            SendProtectedFrame(LucFrameType.Feedback, 0, body.Slice(0, 40), flow.FlowId, hbEcho, 0, nowUs);
            Stats.FeedbackSent++;
            flow.LastFeedbackSentUs = nowUs;
            return;
        }
        while (flow.PendingFeedback!.Count > 0)
        {
            int count = Math.Min(flow.PendingFeedback.Count, _options.MaxFeedbackEntriesPerFrame);
            LucWire.WriteU64(body, 0, (ulong)flow.RecvDeliveredBytes);
            LucWire.WriteU64(body, 8, (ulong)flow.RecvRxWireBytes);
            LucWire.WriteU32(body, 16, (uint)Math.Min(flow.RecvDeliveredUnits, uint.MaxValue));
            LucWire.WriteU32(body, 20, (uint)Math.Min(flow.RecvRecoveredUnits, uint.MaxValue));
            LucWire.WriteU32(body, 24, (uint)Math.Min(flow.RecvFailedUnits, uint.MaxValue));
            LucWire.WriteU16(body, 28, (ushort)count);
            LucWire.WriteU16(body, 30, 0);
            LucWire.WriteU64(body, 32, (ulong)nowUs);
            for (int i = 0; i < count; i++)
            {
                FeedbackEntry entry = flow.PendingFeedback.Dequeue();
                int o = 40 + i * 8;
                LucWire.WriteU32(body, o, entry.BlockId);
                body[o + 4] = entry.KActual;
                body[o + 5] = entry.DataRx;
                body[o + 6] = entry.Decoded;
                body[o + 7] = 0;
            }
            uint echo = flow.HasPendingEcho ? flow.PendingEchoSeq : 0U;
            flow.HasPendingEcho = false;
            SendProtectedFrame(LucFrameType.Feedback, 0, body.Slice(0, 40 + count * 8), flow.FlowId, echo, 0, nowUs);
            Stats.FeedbackSent++;
            flow.LastFeedbackSentUs = nowUs;
        }
    }
}
