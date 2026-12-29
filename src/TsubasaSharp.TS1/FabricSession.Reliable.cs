using TsubasaSharp.TS1.Coding;
using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.TS1;

public sealed partial class FabricSession
{
    // ---------------------------------------------------------------------
    // Outbound reliable unit stream
    // ---------------------------------------------------------------------

    private void EnsureOwned(Flow flow)
    {
        ArgumentNullException.ThrowIfNull(flow);
        if (!ReferenceEquals(flow._session, this))
        {
            throw new ArgumentException("The flow belongs to another session.", nameof(flow));
        }
    }

    internal int WriteBytes(ReliableBytesFlow flow, ReadOnlySpan<byte> data)
    {
        EnsureOwned(flow);
        if (data.Length == 0 || !flow.CanSendNew || !flow._hasPeerRx)
        {
            return 0;
        }

        int written = 0;
        while (written < data.Length && flow.CanSendNew)
        {
            int c = flow._peerRx.SymbolSize;
            long flowRoom = _options.FlowSendBufferBytes - flow._txBufferedBytes;
            long sessionRoom = _options.SessionSendBufferBytes - _sessionTxBufferedBytes;
            long unitRoom = _options.FlowSendBufferUnits - flow._txUnits.Count;
            long byteRoom = Math.Min(flowRoom, sessionRoom);
            if (byteRoom <= 0 || unitRoom <= 0)
            {
                break;
            }

            ulong rightByteRoom = flow._txRightBytes > flow._txAllocatedBytes ? flow._txRightBytes - flow._txAllocatedBytes : 0;
            ulong rightUnitRoom = flow._txRightUnits > flow._nextUnitSeq ? flow._txRightUnits - flow._nextUnitSeq : 0;
            if (rightByteRoom == 0 || rightUnitRoom == 0)
            {
                break;
            }

            long len = Math.Min(c, data.Length - written);
            len = Math.Min(len, byteRoom);
            len = Math.Min(len, (long)Math.Min(rightByteRoom, (ulong)long.MaxValue));
            if (len <= 0)
            {
                break;
            }

            byte[] unitData = data.Slice(written, (int)len).ToArray();
            AllocateUnit(flow, unitData);
            written += (int)len;
        }

        if (written > 0)
        {
            flow._lastActivityMs = _clock.NowMs;
            Count("bytes_accepted", written);
        }

        if (written < data.Length && flow.CanSendNew)
        {
            if (flow._txRightBytes <= flow._txAllocatedBytes || flow._txRightUnits <= flow._nextUnitSeq)
            {
                Count("peer_credit_blocked");
            }
            else if (_sessionTxBufferedBytes >= _options.SessionSendBufferBytes)
            {
                Count("session_send_buffer_blocked");
            }
            else if (flow._txBufferedBytes >= _options.FlowSendBufferBytes
                     || flow._txUnits.Count >= _options.FlowSendBufferUnits)
            {
                Count("flow_send_buffer_blocked");
            }
        }

        return written;
    }

    internal bool TrySendIpPacket(Flow flow, ReadOnlySpan<byte> ipPacket)
    {
        EnsureOwned(flow);
        if (!flow.CanSendNew || !flow._hasPeerRx)
        {
            Count("l3_admission_drops");
            return false;
        }

        if (!IpPacketRules.IsValidPacket(ipPacket))
        {
            Count("l3_admission_drops");
            Count("l3_invalid_drops");
            return false;
        }

        int c = flow._peerRx.SymbolSize;
        if (ipPacket.Length > c)
        {
            Count("l3_admission_drops");
            Count("l3_oversize_drops");
            return false;
        }

        long byteRoom = Math.Min(
            _options.FlowSendBufferBytes - flow._txBufferedBytes,
            _options.SessionSendBufferBytes - _sessionTxBufferedBytes);
        int unitRoom = _options.FlowSendBufferUnits - flow._txUnits.Count;
        ulong rightByteRoom = flow._txRightBytes > flow._txAllocatedBytes ? flow._txRightBytes - flow._txAllocatedBytes : 0;
        ulong rightUnitRoom = flow._txRightUnits > flow._nextUnitSeq ? flow._txRightUnits - flow._nextUnitSeq : 0;
        if (byteRoom < ipPacket.Length || unitRoom <= 0 || rightByteRoom < (ulong)ipPacket.Length || rightUnitRoom == 0)
        {
            Count("l3_admission_drops");
            return false;
        }

        AllocateUnit(flow, ipPacket.ToArray());
        flow._lastActivityMs = _clock.NowMs;
        return true;
    }

    private void AllocateUnit(Flow flow, byte[] data)
    {
        ulong seq = flow._nextUnitSeq;
        var unit = new SendUnit { Length = data.Length, Data = data };
        flow._txUnits.Add(seq, unit);
        flow._nextUnitSeq = unchecked(seq + 1);
        flow._txAllocatedBytes += (ulong)data.Length;
        flow._txBufferedBytes += data.Length;
        _sessionTxBufferedBytes += data.Length;
        flow._dataQueue.Enqueue(new DataReliableRecord(flow.FlowId, seq, data));
        Count("units_allocated");

        if (_options.ProactiveRepairSymbolsPerBlock > 0 && flow._hasPeerRx)
        {
            int k = flow._peerRx.BlockSymbols;
            if (k > 0 && flow._nextUnitSeq % (ulong)k == 0)
            {
                GenerateBlockRepairs(flow, flow._nextUnitSeq - (ulong)k, k);
            }
        }
    }

    private void GenerateTailRepairs(Flow flow)
    {
        if (!flow._hasPeerRx)
        {
            return;
        }

        int k = flow._peerRx.BlockSymbols;
        if (k <= 0)
        {
            return;
        }

        int tail = (int)(flow._nextUnitSeq % (ulong)k);
        if (tail == 0)
        {
            return;
        }

        GenerateBlockRepairs(flow, flow._nextUnitSeq - (ulong)tail, tail);
    }

    private void GenerateBlockRepairs(Flow flow, ulong blockStart, int k)
    {
        if (_options.ProactiveRepairSymbolsPerBlock <= 0 || k <= 0 || !flow._hasPeerRx)
        {
            return;
        }

        // Proactive repairs are optional redundancy, not reliable source data. Bound how
        // much optional work can sit behind a stalled carrier so a large configured
        // redundancy factor cannot turn into an unbounded per-flow queue.
        const int maxQueuedProactiveRepairs = 8;
        int queuedRepairs = 0;
        foreach (Ts1Record queued in flow._dataQueue)
        {
            if (queued is RepairReliableRecord)
            {
                queuedRepairs++;
            }
        }

        int availableRepairSlots = maxQueuedProactiveRepairs - queuedRepairs;
        if (availableRepairSlots <= 0)
        {
            Count("repairs_deferred");
            return;
        }

        int repairCount = Math.Min(_options.ProactiveRepairSymbolsPerBlock, availableRepairSlots);

        if (!flow._repairGeneratedBlocks.Add(blockStart))
        {
            return;
        }

        var sources = new byte[k][];
        var lens = new ushort[k];
        int padLen = 0;
        for (int i = 0; i < k; i++)
        {
            ulong seq = blockStart + (ulong)i;
            if (!flow._txUnits.TryGetValue(seq, out SendUnit? unit) || unit.Data is null)
            {
                return;
            }

            sources[i] = unit.Data;
            lens[i] = (ushort)unit.Data.Length;
            padLen = Math.Max(padLen, unit.Data.Length);
        }

        if (padLen < 1 || padLen > flow._peerRx.SymbolSize)
        {
            return;
        }

        for (int j = 0; j < repairCount; j++)
        {
            byte[] coefficients = GfRepairEncoder.VandermondeRow(k, j);
            byte[] payload = GfRepairEncoder.Encode(sources, coefficients, padLen);
            var repair = new RepairReliableRecord(
                flow.FlowId,
                blockStart,
                (byte)k,
                Ts1Limits.RepairCodecGf256Explicit,
                (ushort)padLen,
                lens,
                coefficients,
                payload);
            flow._dataQueue.Enqueue(repair);
            Count("repairs_generated");
        }
    }

    // ---------------------------------------------------------------------
    // Inbound DATA_RELIABLE / REPAIR_RELIABLE
    // ---------------------------------------------------------------------

    private bool TryFindReceivedUnit(Flow flow, ulong seq, out byte[]? data)
    {
        if (flow._rxReorder.TryGetValue(seq, out data))
        {
            return true;
        }

        ulong kAdv = flow._localRx.BlockSymbols;
        if (kAdv > 0)
        {
            ulong blockStart = seq - (seq % kAdv);
            if (flow._rxDecoders.TryGetValue(blockStart, out RepairBlockDecoder? decoder)
                && seq >= blockStart
                && seq - blockStart < (ulong)decoder.BlockLength
                && decoder.Sources.TryGetValue((int)(seq - blockStart), out byte[]? source))
            {
                data = source;
                return true;
            }
        }

        data = null;
        return false;
    }

    private static void ThrowFlowError(Flow flow, Ts1ErrorCode code, string message)
        => throw new Ts1ProtocolException(Ts1ErrorScope.Flow, code, flow.FlowId, message);

    // SessionReceiveBufferBytes bounds payload plus these conservative metadata weights.
    // The weights cover key/value dictionary slots, object headers and decoder arrays, with
    // slack for table growth; they are accounting units, not an exact CLR heap measurement.
    internal const long KnownLengthMetadataCharge = 64;
    internal const long ReorderUnitMetadataCharge = 96;

    private static long RepairDecoderMetadataCharge(int blockSymbols)
        => 512L + 24L * blockSymbols;

    private bool SessionReceiveBudgetExceeded(long extra)
    {
        long remaining = _options.SessionReceiveBufferBytes;
        if (_sessionRxBufferedBytes > remaining)
        {
            return true;
        }

        remaining -= _sessionRxBufferedBytes;
        if (_sessionRxRepairBytes > remaining)
        {
            return true;
        }

        remaining -= _sessionRxRepairBytes;
        if (_sessionRxChargeBytes > remaining)
        {
            return true;
        }

        return extra > remaining - _sessionRxChargeBytes;
    }

    private bool FlowRepairBudgetExceeded(Flow flow, long extra)
    {
        long remaining = _options.FlowRepairBufferBytes;
        if (flow._rxRepairBytes > remaining)
        {
            return true;
        }

        remaining -= flow._rxRepairBytes;
        if (flow._rxRepairChargeBytes > remaining)
        {
            return true;
        }

        return extra > remaining - flow._rxRepairChargeBytes;
    }

    private void ChargeDataMetadata(Flow flow, long amount)
    {
        flow._rxChargeBytes += amount;
        _sessionRxChargeBytes += amount;
    }

    private void ReleaseDataMetadata(Flow flow, long amount)
    {
        flow._rxChargeBytes -= amount;
        if (flow._rxChargeBytes < 0)
        {
            flow._rxChargeBytes = 0;
        }

        _sessionRxChargeBytes -= amount;
        if (_sessionRxChargeBytes < 0)
        {
            _sessionRxChargeBytes = 0;
        }
    }

    private void ChargeRepairMetadata(Flow flow, ulong blockStart, long amount)
    {
        flow._rxChargeBytes += amount;
        flow._rxRepairChargeBytes += amount;
        _sessionRxChargeBytes += amount;
        flow._rxRepairChargeByBlock.TryGetValue(blockStart, out long current);
        flow._rxRepairChargeByBlock[blockStart] = current + amount;
    }

    internal long SessionReceiveChargeBytes => _sessionRxBufferedBytes + _sessionRxRepairBytes + _sessionRxChargeBytes;

    private void ValidateDataUnitForFlow(Flow flow, ReadOnlySpan<byte> data)
    {
        if (flow.Kind == FlowKind.ReliableIpPackets && !IpPacketRules.IsValidPacket(data))
        {
            ThrowFlowError(flow, Ts1ErrorCode.PacketEntryError, "ReliableIpPackets unit is not a valid IPv4/IPv6 packet.");
        }
    }

    private void ValidateByteWindow(Flow flow, ulong seq)
    {
        // Cost at sequence s is the sum of known lengths and one byte for
        // every unknown predecessor in [rx_credit_unit, s].  Every position
        // adds at least one byte, so the cost is strictly increasing and only
        // the end of the inspected range needs checking.  Keep the sum of
        // (known_length - 1) plus the span length instead of rescanning all
        // window entries for every unit.
        ulong highExclusive = flow._rxWindowHighExclusive;
        if (seq >= highExclusive)
        {
            highExclusive = seq + 1;
            flow._rxWindowHighExclusive = highExclusive;
        }

        ulong span = highExclusive > flow._rxCreditUnit ? highExclusive - flow._rxCreditUnit : 0;
        ulong windowBytes = flow._localRx.WindowBytes;
        if (flow._rxWindowExtraBytes > windowBytes || span > windowBytes - flow._rxWindowExtraBytes)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FlowControlError, "Received units exceed the advertised byte window.");
        }
    }

    private void RecordKnownLength(Flow flow, ulong seq, int length)
    {
        if (flow._rxKnownLens.ContainsKey(seq))
        {
            return;
        }

        if (SessionReceiveBudgetExceeded(KnownLengthMetadataCharge))
        {
            ThrowFlowError(flow, Ts1ErrorCode.Limit, "Session receive buffer limit reached.");
        }

        flow._rxKnownLens.Add(seq, length);
        ChargeDataMetadata(flow, KnownLengthMetadataCharge);
        if (seq >= flow._rxCreditUnit)
        {
            flow._rxWindowExtraBytes += (ulong)(length - 1);
        }
    }

    private void InsertReceivedUnit(Flow flow, ulong seq, byte[] data, long now, bool fromRepair)
    {
        int c = flow._localRx.SymbolSize;
        if (data.Length < 1 || data.Length > c)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FrameError, "Received unit length exceeds rx_symbol_size.");
        }

        if (seq < flow._rxCreditUnit)
        {
            Count("late_duplicates_after_credit");
            return;
        }

        if (flow._rxReorder.TryGetValue(seq, out byte[]? existing))
        {
            if (existing.AsSpan().SequenceEqual(data))
            {
                Count("duplicate_data_units");
                return;
            }

            ThrowFlowError(flow, Ts1ErrorCode.DataConflict, "Duplicate unit_seq carries different bytes.");
        }

        if (flow._peerFinReceived && seq >= flow._peerFinalUnits)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FinalSizeError, "Received unit lies beyond final_units.");
        }

        if (seq >= flow._rxCreditUnit + flow._localRx.WindowUnits)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FlowControlError, "Received unit lies beyond rx_window_units.");
        }

        if (flow._rxKnownLens.TryGetValue(seq, out int known) && known != data.Length)
        {
            ThrowFlowError(flow, Ts1ErrorCode.DataConflict, "Unit length disagrees with a previously declared repair length.");
        }

        if ((ulong)flow._rxBufferedBytes + (ulong)data.Length > flow._localRx.WindowBytes)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FlowControlError, "Retained receive units exceed rx_window_bytes.");
        }

        RecordKnownLength(flow, seq, data.Length);
        if (SessionReceiveBudgetExceeded(data.Length + ReorderUnitMetadataCharge))
        {
            ThrowFlowError(flow, Ts1ErrorCode.Limit, "Session receive buffer limit reached.");
        }

        ValidateByteWindow(flow, seq);
        ValidateDataUnitForFlow(flow, data);

        flow._rxReorder.Add(seq, data);
        flow._rxBufferedBytes += data.Length;
        _sessionRxBufferedBytes += data.Length;
        ChargeDataMetadata(flow, ReorderUnitMetadataCharge);
        if (seq + 1 > flow._rxHighestReceivedPlusOne)
        {
            flow._rxHighestReceivedPlusOne = seq + 1;
        }

        flow._rxReceivedCount++;
        flow._rxReceivedBytesSum += data.Length;
        Count("units_received");
        Count("bytes_received", data.Length);
        if (fromRepair)
        {
            Count("repaired_units_recovered");
            Count("repairs_decoded_units");
        }
    }

    private void HandleDataReliableRecord(DataReliableRecord record, long now)
    {
        if (!_flows.TryGetValue(record.FlowId, out Flow? flow))
        {
            Count("unknown_flow_records_ignored");
            return;
        }

        if (flow._state is FlowPhase.OpenSent or FlowPhase.AcceptPending)
        {
            ResetFlow(flow, (ushort)Ts1ErrorCode.StreamStateError, byPeer: false, sendReset: true);
            return;
        }

        if (flow._state != FlowPhase.Established)
        {
            return;
        }

        if (flow.Kind == FlowKind.UnreliableMessages)
        {
            Count("flow_record_type_mismatch");
            ResetFlow(flow, (ushort)Ts1ErrorCode.FrameError, byPeer: false, sendReset: true);
            return;
        }

        byte[] data = record.Data;
        int c = flow._localRx.SymbolSize;
        if (data.Length < 1 || data.Length > c)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FrameError, "DATA_RELIABLE data length exceeds rx_symbol_size.");
        }

        ulong seq = record.UnitSeq;
        if (flow._peerFinReceived && seq >= flow._peerFinalUnits)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FinalSizeError, "DATA_RELIABLE unit_seq lies beyond final_units.");
        }

        if (seq < flow._rxCreditUnit)
        {
            Count("late_duplicates_after_credit");
            return;
        }

        if (seq >= flow._rxCreditUnit + flow._localRx.WindowUnits)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FlowControlError, "DATA_RELIABLE unit_seq lies beyond rx_window_units.");
        }

        if (TryFindReceivedUnit(flow, seq, out byte[]? prior))
        {
            if (prior!.AsSpan().SequenceEqual(data))
            {
                Count("duplicate_data_units");
                return;
            }

            ThrowFlowError(flow, Ts1ErrorCode.DataConflict, "Duplicate unit_seq carries different bytes.");
        }

        if (flow._rxKnownLens.TryGetValue(seq, out int knownLen) && knownLen != data.Length)
        {
            ThrowFlowError(flow, Ts1ErrorCode.DataConflict, "DATA_RELIABLE length disagrees with REPAIR lens.");
        }

        int kAdv = flow._localRx.BlockSymbols;
        ulong kAdvU = (ulong)kAdv;
        ulong blockStart = seq - (seq % kAdvU);
        if (!flow._rxDecoders.TryGetValue(blockStart, out RepairBlockDecoder? decoder))
        {
            // The direct DATA path needs no coding state while a block has no
            // repair equations.  The units stay in _rxReorder, which the lazy
            // decoder construction in HandleRepairRecord already seeds from.
            // Creating and solving a k-source matrix for every intact block
            // used to copy every unit again and run Gaussian elimination per
            // block despite there being nothing to recover.
            RecordKnownLength(flow, seq, data.Length);
            ValidateByteWindow(flow, seq);
            ValidateDataUnitForFlow(flow, data);
            InsertReceivedUnit(flow, seq, data, now, fromRepair: false);
        }
        else
        {
            int index = (int)(seq - blockStart);
            long knownCharge = flow._rxKnownLens.ContainsKey(seq) ? 0 : KnownLengthMetadataCharge;
            (long accounting, long decodedInsertion) = decoder.ProjectAddSourceAccounting(
                index, data.Length, ReorderUnitMetadataCharge);
            long total = knownCharge + accounting + decodedInsertion
                + data.Length + ReorderUnitMetadataCharge;
            if (FlowRepairBudgetExceeded(flow, accounting) || SessionReceiveBudgetExceeded(total))
            {
                ThrowFlowError(flow, Ts1ErrorCode.Limit, "Session receive buffer limit reached.");
            }

            long before = decoder.AccountingCharge;
            RecordKnownLength(flow, seq, data.Length);
            ValidateByteWindow(flow, seq);
            ValidateDataUnitForFlow(flow, data);
            decoder.AddSource(index, data);
            ChargeRepairMetadata(flow, blockStart, Math.Max(0, decoder.AccountingCharge - before));
            InsertReceivedUnit(flow, seq, data, now, fromRepair: false);
            foreach (DecodedSourceUnit decoded in decoder.DrainDecoded())
            {
                InsertReceivedUnit(flow, blockStart + (ulong)decoded.Index, decoded.Data, now, fromRepair: true);
            }
        }

        if (!flow._isOpener)
        {
            flow._peerReady = true;
        }

        AfterReliableRxChange(flow, now);
    }

    private void HandleRepairRecord(RepairReliableRecord repair, long now)
    {
        if (!_flows.TryGetValue(repair.FlowId, out Flow? flow))
        {
            Count("unknown_flow_records_ignored");
            return;
        }

        if (flow._state is FlowPhase.OpenSent or FlowPhase.AcceptPending)
        {
            ResetFlow(flow, (ushort)Ts1ErrorCode.StreamStateError, byPeer: false, sendReset: true);
            return;
        }

        if (flow._state != FlowPhase.Established)
        {
            return;
        }

        if (flow.Kind == FlowKind.UnreliableMessages)
        {
            Count("flow_record_type_mismatch");
            ResetFlow(flow, (ushort)Ts1ErrorCode.FrameError, byPeer: false, sendReset: true);
            return;
        }

        int kAdv = flow._localRx.BlockSymbols;
        int c = flow._localRx.SymbolSize;
        if (repair.PadLen < 1 || repair.PadLen > c)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FrameError, "REPAIR pad_len exceeds rx_symbol_size.");
        }

        int k = repair.K;
        if (k < 1 || k > kAdv)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FrameError, "REPAIR k exceeds rx_block_symbols.");
        }

        ulong blockStart = repair.BlockStartSeq;
        if (blockStart % (ulong)kAdv != 0)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FrameError, "REPAIR block_start_seq is not aligned to rx_block_symbols.");
        }

        if (blockStart > ulong.MaxValue - (ulong)k)
        {
            Count("repairs_out_of_window");
            return;
        }

        ulong blockEnd = blockStart + (ulong)k;
        ulong unitRight = flow._rxCreditUnit + flow._localRx.WindowUnits;
        if (blockEnd <= flow._rxCreditUnit || blockEnd > unitRight)
        {
            // §7.3/§7.6: no block state is allocated for a repair outside the receive window.
            Count("repairs_out_of_window");
            return;
        }

        if (!flow._isOpener)
        {
            // A geometry-valid, in-window opener equation proves receipt of ACCEPT even if later
            // validation or the repair memory budget causes the equation to be discarded.
            flow._peerReady = true;
        }

        if (flow._peerFinReceived)
        {
            if (blockStart >= flow._peerFinalUnits || blockEnd > flow._peerFinalUnits)
            {
                ThrowFlowError(flow, Ts1ErrorCode.FinalSizeError, "REPAIR block lies beyond final_units.");
            }

            int expectedK = (int)Math.Min((ulong)kAdv, flow._peerFinalUnits - blockStart);
            if (k != expectedK)
            {
                Count("repairs_bad_tail_k");
                if (!flow._isOpener)
                {
                    flow._peerReady = true;
                }

                return;
            }
        }

        int newKnownLens = 0;
        for (int i = 0; i < k; i++)
        {
            ulong seq = blockStart + (ulong)i;
            if (flow._rxKnownLens.TryGetValue(seq, out int known) && known != repair.Lens[i])
            {
                ThrowFlowError(flow, Ts1ErrorCode.DataConflict, "REPAIR lens disagree with a known unit length.");
            }
            if (known == 0)
            {
                // TryGetValue leaves known at zero only when the key is absent (valid lengths are >= 1).
                newKnownLens++;
            }
        }

        flow._rxDecoders.TryGetValue(blockStart, out RepairBlockDecoder? decoder);
        long decoderCharge = decoder is null ? RepairDecoderMetadataCharge(kAdv) : 0;
        long newKnownCharge = newKnownLens * KnownLengthMetadataCharge;
        long decoderBefore;
        if (decoder is null)
        {
            int prospectiveLength = kAdv;
            if (flow._peerFinReceived)
            {
                prospectiveLength = (int)Math.Min((ulong)kAdv, flow._peerFinalUnits - blockStart);
            }
            Span<int> seedLens = stackalloc int[kAdv];
            seedLens.Clear();
            for (int i = 0; i < prospectiveLength; i++)
            {
                if (flow._rxReorder.TryGetValue(blockStart + (ulong)i, out byte[]? seeded))
                {
                    seedLens[i] = seeded.Length;
                }
            }
            long seedCharge = RepairBlockDecoder.ProjectNewDecoderSeedingAccounting(kAdv, prospectiveLength, seedLens);
            long setup = decoderCharge + seedCharge + newKnownCharge + repair.PadLen;
            if (FlowRepairBudgetExceeded(flow, setup) || SessionReceiveBudgetExceeded(setup))
            {
                Count("repairs_dropped_limit");
                return;
            }

            decoder = new RepairBlockDecoder(kAdv, blockStart, c);
            if (flow._peerFinReceived && decoder.ConfirmFinal(flow._peerFinalUnits))
            {
                Count("repairs_bad_tail_k");
            }
            int limit = decoder.BlockLength;
            for (int i = 0; i < limit; i++)
            {
                if (flow._rxReorder.TryGetValue(blockStart + (ulong)i, out byte[]? source))
                {
                    decoder.AddSource(i, source);
                }
            }
            long seedDelta = decoder.AccountingCharge;
            (long accounting, long decodedInsertion) = decoder.ProjectRepairAccounting(
                k, repair.Lens, repair.PadLen, ReorderUnitMetadataCharge);
            long projected = decoderCharge + seedDelta + repair.PadLen + accounting
                + newKnownCharge + decodedInsertion;
            if (FlowRepairBudgetExceeded(flow, decoderCharge + seedDelta + repair.PadLen + accounting)
                || SessionReceiveBudgetExceeded(projected))
            {
                Count("repairs_dropped_limit");
                return;
            }
            flow._rxDecoders.Add(blockStart, decoder);
            ChargeRepairMetadata(flow, blockStart, decoderCharge + seedDelta);
            decoderBefore = decoder.AccountingCharge;
        }
        else
        {
            long beforeConfirm = decoder.AccountingCharge;
            if (flow._peerFinReceived && !decoder.FinalKnown)
            {
                long confirmCharge = decoder.ProjectConfirmFinalAccounting(flow._peerFinalUnits);
                long confirmInsertion = decoder.ProjectConfirmFinalInsertion(
                    flow._peerFinalUnits, ReorderUnitMetadataCharge);
                if (confirmCharge + confirmInsertion > 0
                    && (FlowRepairBudgetExceeded(flow, confirmCharge)
                        || SessionReceiveBudgetExceeded(confirmCharge + confirmInsertion
                            + newKnownCharge + repair.PadLen)))
                {
                    Count("repairs_dropped_limit");
                    return;
                }
                if (decoder.ConfirmFinal(flow._peerFinalUnits))
                {
                    Count("repairs_bad_tail_k");
                }
                long confirmDelta = Math.Max(0, decoder.AccountingCharge - beforeConfirm);
                if (confirmDelta > 0)
                {
                    ChargeRepairMetadata(flow, blockStart, confirmDelta);
                }
            }
            (long accounting, long decodedInsertion) = decoder.ProjectRepairAccounting(
                k, repair.Lens, repair.PadLen, ReorderUnitMetadataCharge);
            long projected = repair.PadLen + accounting + newKnownCharge + decodedInsertion;
            if (FlowRepairBudgetExceeded(flow, repair.PadLen + accounting)
                || SessionReceiveBudgetExceeded(projected))
            {
                Count("repairs_dropped_limit");
                return;
            }
            decoderBefore = decoder.AccountingCharge;
        }

        RepairIngestStatus status = decoder.AddRepair(repair.Coefficients, repair.Lens, repair.PadLen, repair.Payload);
        if (status != RepairIngestStatus.DroppedMismatchedK)
        {
            long actualDelta = Math.Max(0, decoder.AccountingCharge - decoderBefore);
            if (actualDelta > 0)
            {
                ChargeRepairMetadata(flow, blockStart, actualDelta);
            }
            for (int i = 0; i < k; i++)
            {
                RecordKnownLength(flow, blockStart + (ulong)i, repair.Lens[i]);
            }

            ValidateByteWindow(flow, blockEnd - 1);
            flow._rxRepairBytes += repair.PadLen;
            _sessionRxRepairBytes += repair.PadLen;
            flow._rxRepairBytesByBlock.TryGetValue(blockStart, out long blockBytes);
            flow._rxRepairBytesByBlock[blockStart] = blockBytes + repair.PadLen;
        }

        switch (status)
        {
            case RepairIngestStatus.Added:
                Count("repairs_applied");
                Count("repair_equations_stored");
                break;
            case RepairIngestStatus.Duplicate:
                Count("repairs_dropped_dependent");
                Count("redundant_repairs");
                break;
            case RepairIngestStatus.DroppedExcess:
                Count("repairs_dropped_excess");
                break;
            case RepairIngestStatus.DroppedMismatchedK:
                Count("repairs_bad_tail_k");
                break;
        }

        foreach (DecodedSourceUnit decoded in decoder.DrainDecoded())
        {
            InsertReceivedUnit(flow, blockStart + (ulong)decoded.Index, decoded.Data, now, fromRepair: true);
        }

        if (!flow._isOpener)
        {
            flow._peerReady = true;
        }

        flow._lastActivityMs = now;
        AfterReliableRxChange(flow, now);
    }

    private void AdvanceAck(Flow flow)
    {
        if (flow._rxAckUnit < flow._rxCreditUnit)
        {
            flow._rxAckUnit = flow._rxCreditUnit;
        }

        while (flow._rxReorder.ContainsKey(flow._rxAckUnit))
        {
            flow._rxAckUnit++;
        }
    }

    private void AfterReliableRxChange(Flow flow, long now)
    {
        AdvanceAck(flow);
        flow._lastActivityMs = now;
        RequestReport(flow);
        ValidateReceivedTotals(flow);
        CheckReliableClose(flow, now);
    }

    private static void ValidateReceivedTotals(Flow flow)
    {
        if (flow.Kind == FlowKind.UnreliableMessages || !flow._peerFinReceived)
        {
            return;
        }

        if ((ulong)flow._rxReceivedBytesSum > flow._peerFinalBytes
            || ((ulong)flow._rxReceivedCount == flow._peerFinalUnits
                && (ulong)flow._rxReceivedBytesSum != flow._peerFinalBytes))
        {
            ThrowFlowError(flow, Ts1ErrorCode.FinalSizeError, "All units are present but their total length disagrees with FLOW_FINISH final_bytes.");
        }
    }

    // ---------------------------------------------------------------------
    // Inbound FLOW_REPORT
    // ---------------------------------------------------------------------

    private void HandleReportRecord(FlowReportRecord report, long now)
    {
        if (!_flows.TryGetValue(report.FlowId, out Flow? flow))
        {
            Count("unknown_flow_records_ignored");
            return;
        }

        if (flow._state == FlowPhase.OpenSent)
        {
            Count("reports_ignored_open_sent");
            return;
        }

        if (flow._state == FlowPhase.AcceptPending)
        {
            ResetFlow(flow, (ushort)Ts1ErrorCode.StreamStateError, byPeer: false, sendReset: true);
            return;
        }

        if (flow._state != FlowPhase.Established)
        {
            return;
        }

        if (flow.Kind == FlowKind.UnreliableMessages)
        {
            // §5.6 exception: type 3 accepts only the exact body of the ACCEPT_RECEIVED handshake report.
            var expected = new FlowReportRecord(
                report.FlowId,
                0,
                FlowReportRecord.AcceptReceivedFlag,
                0,
                0,
                0,
                0,
                0,
                0,
                Array.Empty<UnitRange>());
            bool exact = PacketCodec.GetBodyBytes(report).AsSpan().SequenceEqual(PacketCodec.GetBodyBytes(expected));
            if (!exact)
            {
                Count("flow_record_type_mismatch");
                ResetFlow(flow, (ushort)Ts1ErrorCode.FrameError, byPeer: false, sendReset: true);
                return;
            }

            if (!flow._isOpener)
            {
                flow._peerReady = true;
                flow._peersAcceptAcked = true;
                flow._acceptTimerActive = false;
            }

            Count("handshake_reports_received");
            return;
        }

        if (flow._hasAppliedReport)
        {
            uint delta = unchecked(report.ReportSeq - flow._lastReportSeq);
            if (delta == 0 || delta >= 0x80000000u)
            {
                Count("stale_reports");
                return;
            }
        }

        ulong oldAck = flow._lastAckUnit;
        ulong oldCredit = flow._lastCreditUnit;
        ulong oldCreditBytes = flow._lastCreditBytes;
        ValidateReceivedReport(flow, report);
        ApplyReceivedReport(flow, report, now);
        if (flow._state != FlowPhase.Established)
        {
            return;
        }

        if (report.AckUnit > oldAck || report.CreditUnit > oldCredit || report.CreditBytes > oldCreditBytes)
        {
            flow._lastActivityMs = now;
        }

        Count("reports_applied");
        // Cumulative ACKs cannot leave an unacknowledged hole below acknowledged
        // higher units. Until a SACK range has supplied such evidence, the
        // whole-window gap scan and its candidate allocation have nothing to find.
        if (flow._txHasSackEvidence)
        {
            InferLossFromReport(flow, now);
        }

        CheckReliableClose(flow, now);
    }

    private void ValidateReceivedReport(Flow flow, FlowReportRecord report)
    {
        if (report.AckUnit > flow._txHighestCoveredPlusOne)
        {
            ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT ack_unit exceeds the highest covered prefix + 1.");
        }

        if (report.Ranges.Length > MaxReportRangesForMps)
        {
            ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT range_count exceeds n_max for this MPS.");
        }

        if (report.CreditUnit > report.AckUnit)
        {
            ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT credit_unit exceeds ack_unit.");
        }

        if (!FlowParameters.AreReportWindowFieldsInRange(report.WindowBytes, report.WindowUnits))
        {
            ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT window fields exceed hard limits.");
        }

        if (flow._hasAppliedReport)
        {
            if (report.AckUnit < flow._lastAckUnit)
            {
                ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT ack_unit moved backwards.");
            }

            if (report.CreditUnit < flow._lastCreditUnit || report.CreditBytes < flow._lastCreditBytes)
            {
                ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT credit moved backwards.");
            }

            byte knownFlags = (byte)(report.ReportFlags & 0x03);
            if ((knownFlags & flow._appliedReportFlags) != flow._appliedReportFlags)
            {
                ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT cleared a previously set sticky flag.");
            }
        }

        ulong byteEdge = report.CreditBytes + report.WindowBytes;
        ulong unitEdge = report.CreditUnit + report.WindowUnits;
        if (byteEdge < flow._txRightBytes || unitEdge < flow._txRightUnits)
        {
            ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT window right edges moved backwards.");
        }

        if (report.CreditUnit > flow._nextUnitSeq)
        {
            ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT credit_unit exceeds allocated units.");
        }

        ulong expectedCreditBytes = flow._txCreditBaseBytes;
        for (ulong s = flow._txCreditUnit; s < report.CreditUnit; s++)
        {
            if (!flow._txUnits.TryGetValue(s, out SendUnit? unit))
            {
                ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT credit_bytes cannot be reconstructed.");
            }

            expectedCreditBytes += (ulong)unit!.Length;
        }

        if (expectedCreditBytes != report.CreditBytes)
        {
            ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT credit_bytes does not equal the lengths of units [0, credit_unit).");
        }

        for (int i = 0; i < report.Ranges.Length; i++)
        {
            UnitRange range = report.Ranges[i];
            if (range.StartUnit >= range.EndUnit || range.StartUnit <= report.AckUnit)
            {
                ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT SACK range lies outside confirmable units.");
            }

            // A gap in receipt does not make later, actually covered units unconfirmable. Units
            // below the contiguous high-water are covered; beyond it only the sent-unit set is.
            for (ulong unitSeq = range.StartUnit; unitSeq < range.EndUnit; unitSeq++)
            {
                if (unitSeq < flow._txHighestCoveredPlusOne)
                {
                    continue;
                }

                if (!flow._txCovered.Contains(unitSeq))
                {
                    ThrowFlowError(flow, Ts1ErrorCode.ReportError, "REPORT SACK range contains a unit not covered by a sent DATA or REPAIR record.");
                }
            }
        }
    }

    private void ApplyReceivedReport(Flow flow, FlowReportRecord report, long now)
    {
        // A fresh report_seq is not fresh ACK evidence. Give each applied report
        // an internal identity, then stamp a unit only when it first becomes
        // acknowledged. Credit-only or interval reports leave old stamps alone.
        flow._ackEvidenceVersion = unchecked(flow._ackEvidenceVersion + 1);
        for (ulong s = flow._txCreditUnit; s < report.CreditUnit; s++)
        {
            if (flow._txUnits.Remove(s, out SendUnit? freed))
            {
                // A unit may become credited and acknowledged in the same REPORT. It is
                // removed here before the ack sweep, but credit_unit <= ack_unit proves it
                // is acknowledged; count it once so units_acked is cumulative.
                if (!freed.Acked)
                {
                    freed.Acked = true;
                    freed.AckEvidenceVersion = flow._ackEvidenceVersion;
                    Count("units_acked");
                }

                flow._txCreditBaseBytes += (ulong)freed.Length;
                flow._txBufferedBytes -= freed.Length;
                _sessionTxBufferedBytes -= freed.Length;
                Count("units_credited");
                Count("bytes_credited", freed.Length);
            }
        }

        // Send units are allocated consecutively and only removed from the credited
        // prefix, so an ACK can sweep the range directly instead of hashing every
        // outstanding unit on each report. Credit was removed first above, exactly
        // matching the old dictionary sweep for units below credit_unit.
        flow._txCreditUnit = report.CreditUnit;
        for (ulong s = flow._txCreditUnit; s < report.AckUnit; s++)
        {
            if (flow._txUnits.TryGetValue(s, out SendUnit? acked))
            {
                MarkUnitAcked(flow, acked);
            }
        }

        foreach (UnitRange range in report.Ranges)
        {
            for (ulong s = range.StartUnit; s < range.EndUnit; s++)
            {
                if (flow._txUnits.TryGetValue(s, out SendUnit? acked))
                {
                    flow._txHasSackEvidence = true;
                    MarkUnitAcked(flow, acked);
                }
            }
        }

        flow._txRightBytes = report.CreditBytes + report.WindowBytes;
        flow._txRightUnits = report.CreditUnit + report.WindowUnits;
        flow._lastAckUnit = report.AckUnit;
        flow._lastCreditUnit = report.CreditUnit;
        flow._lastCreditBytes = report.CreditBytes;
        flow._appliedReportFlags |= (byte)(report.ReportFlags & 0x03);
        flow._lastReportSeq = report.ReportSeq;
        flow._hasAppliedReport = true;

        if (!flow._isOpener)
        {
            flow._peerReady = true;
        }

        if ((report.ReportFlags & FlowReportRecord.FinReceivedFlag) != 0)
        {
            flow._finReceivedFlag = true;
        }

        if (flow._finReceivedFlag)
        {
            flow._finishTimerActive = false;
            flow._localFinAcked = flow._localFinSent && flow._lastAckUnit >= flow._finalUnits;
        }

        if (!flow._isOpener && (report.ReportFlags & FlowReportRecord.AcceptReceivedFlag) != 0)
        {
            flow._peersAcceptAcked = true;
            flow._acceptTimerActive = false;
        }

        _ = now;
    }

    private void MarkUnitAcked(Flow flow, SendUnit unit)
    {
        if (unit.Acked)
        {
            return;
        }

        unit.Acked = true;
        unit.AckEvidenceVersion = flow._ackEvidenceVersion;
        unit.RetransmitQueued = false;
        Count("units_acked");
    }

    private void InferLossFromReport(Flow flow, long now)
    {
        Interlocked.Increment(ref _gapInferenceScans);
        if (_options.GapThreshold <= 0 || flow._state != FlowPhase.Established)
        {
            return;
        }

        int threshold = _options.GapThreshold;
        var candidates = new List<ulong>();
        // Walk send units newest to oldest, remembering only the largest
        // threshold ACK-evidence versions above the current unit. That is all
        // the old all-pairs count needed to decide whether a unit qualifies.
        long[] highestAcked = new long[threshold];
        int highestCount = 0;
        ulong seq = flow._nextUnitSeq;
        while (seq > flow._txCreditUnit)
        {
            seq--;
            if (!flow._txUnits.TryGetValue(seq, out SendUnit? unit))
            {
                continue;
            }

            if (!unit.Acked)
            {
                if (!unit.Sent || unit.RetransmitQueued || unit.GapRetransmitUsed)
                {
                    continue;
                }

                int higherAcked = 0;
                for (int i = 0; i < highestCount; i++)
                {
                    if (highestAcked[i] > unit.LastGapEvidenceVersion)
                    {
                        higherAcked++;
                    }
                }

                if (higherAcked >= threshold)
                {
                    candidates.Add(seq);
                }

                continue;
            }

            // Historical cumulative SACKs already observed when a later
            // transmission was sent must not count again. Keep the top values
            // for subsequent older units.
            long version = unit.AckEvidenceVersion;
            int insertAt = 0;
            while (insertAt < highestCount && highestAcked[insertAt] >= version)
            {
                insertAt++;
            }

            if (insertAt < threshold)
            {
                if (highestCount < threshold)
                {
                    highestCount++;
                }

                for (int i = highestCount - 1; i > insertAt; i--)
                {
                    highestAcked[i] = highestAcked[i - 1];
                }

                highestAcked[insertAt] = version;
            }
        }

        candidates.Sort();
        foreach (ulong candidate in candidates)
        {
            if (flow._state != FlowPhase.Established)
            {
                break;
            }

            TryQueueRetransmit(flow, candidate, now, gapInferred: true);
        }
    }

    private void TryQueueRetransmit(Flow flow, ulong seq, long now, bool gapInferred = false)
    {
        if (flow._state != FlowPhase.Established)
        {
            return;
        }

        if (!flow._txUnits.TryGetValue(seq, out SendUnit? unit) || unit.Acked || unit.RetransmitQueued || !unit.Sent || unit.Data is null)
        {
            return;
        }

        if (unit.Transmissions > _options.MaxUnitRetransmits || now - unit.FirstSentAtMs >= _options.RetryWindowMs)
        {
            Count("unit_retransmit_limit");
            ResetFlow(flow, (ushort)Ts1ErrorCode.Timeout, byPeer: false, sendReset: true);
            return;
        }

        var record = new DataReliableRecord(flow.FlowId, seq, unit.Data) { HeaderFlags = 1 };
        flow._dataQueue.Enqueue(record);
        unit.RetransmitQueued = true;
        if (gapInferred)
        {
            // Hold this signal until an RTO starts a new recovery cycle. A
            // retransmission that is itself lost must use backoff instead of
            // being promoted by every subsequent (including duplicate) SACK.
            unit.GapRetransmitUsed = true;
        }
        else
        {
            // An RTO-triggered retransmission is a new send attempt. Once it
            // is actually handed to the carrier, one further gap report may
            // expedite its recovery without waiting for another full RTO.
            unit.GapRetransmitUsed = false;
        }
        Count("retransmits_queued");
    }

    // ---------------------------------------------------------------------
    // Delivery to the application
    // ---------------------------------------------------------------------

    private void RetireConsumedDecoders(Flow flow)
    {
        List<ulong>? done = null;
        foreach (KeyValuePair<ulong, RepairBlockDecoder> pair in flow._rxDecoders)
        {
            RepairBlockDecoder decoder = pair.Value;
            int blockLen = decoder.FinalKnown ? decoder.BlockLength : flow._localRx.BlockSymbols;
            if (blockLen > 0 && pair.Key + (ulong)blockLen <= flow._rxCreditUnit)
            {
                (done ??= new List<ulong>()).Add(pair.Key);
            }
        }

        if (done is null)
        {
            return;
        }

        foreach (ulong blockStart in done)
        {
            flow._rxDecoders.Remove(blockStart);
            if (flow._rxRepairBytesByBlock.Remove(blockStart, out long bytes))
            {
                flow._rxRepairBytes -= bytes;
                if (flow._rxRepairBytes < 0)
                {
                    flow._rxRepairBytes = 0;
                }

                _sessionRxRepairBytes -= bytes;
                if (_sessionRxRepairBytes < 0)
                {
                    _sessionRxRepairBytes = 0;
                }
            }

            if (flow._rxRepairChargeByBlock.Remove(blockStart, out long charge))
            {
                flow._rxRepairChargeBytes -= charge;
                if (flow._rxRepairChargeBytes < 0)
                {
                    flow._rxRepairChargeBytes = 0;
                }

                ReleaseDataMetadata(flow, charge);
            }
        }
    }

    private void CompleteDelivery(Flow flow, int length)
    {
        if (flow._rxReorder.Remove(flow._rxCreditUnit))
        {
            ReleaseDataMetadata(flow, ReorderUnitMetadataCharge);
        }

        flow._rxCreditUnit++;
        flow._rxCreditBytes += (ulong)length;
        flow._rxBufferedBytes -= length;
        _sessionRxBufferedBytes -= length;
        flow._rxReadOffset = 0;
        if (flow._rxKnownLens.Remove(flow._rxCreditUnit - 1, out int deliveredLen))
        {
            flow._rxWindowExtraBytes -= (ulong)(deliveredLen - 1);
            ReleaseDataMetadata(flow, KnownLengthMetadataCharge);
        }
        if (flow._rxWindowHighExclusive <= flow._rxCreditUnit)
        {
            flow._rxWindowHighExclusive = flow._rxCreditUnit;
        }
        if (flow._peerFinReceived && flow._rxCreditUnit >= flow._peerFinalUnits)
        {
            flow._drainStartedAtMs = -1;
        }

        if (flow._rxAckUnit < flow._rxCreditUnit)
        {
            flow._rxAckUnit = flow._rxCreditUnit;
        }

        RetireConsumedDecoders(flow);
        Count("units_delivered");
    }

    internal int GetReadableBytes(Flow flow)
    {
        EnsureOwned(flow);
        if (flow is not ReliableBytesFlow)
        {
            throw new ArgumentException("ReadableBytes is only defined for ReliableBytes flows.", nameof(flow));
        }

        if (flow._state != FlowPhase.Established)
        {
            return 0;
        }

        long total = 0;
        ulong seq = flow._rxCreditUnit;
        while (flow._rxReorder.TryGetValue(seq, out byte[]? unit))
        {
            total += unit.Length;
            if (total >= int.MaxValue)
            {
                return int.MaxValue;
            }

            seq++;
        }

        return (int)total - (flow._rxReorder.ContainsKey(flow._rxCreditUnit) ? flow._rxReadOffset : 0);
    }

    internal int ReadBytes(Flow flow, Span<byte> destination)
    {
        EnsureOwned(flow);
        if (flow is not ReliableBytesFlow)
        {
            throw new ArgumentException("Read is only defined for ReliableBytes flows.", nameof(flow));
        }

        if (flow._state != FlowPhase.Established || destination.Length == 0)
        {
            return 0;
        }

        int copied = 0;
        while (copied < destination.Length)
        {
            if (!flow._rxReorder.TryGetValue(flow._rxCreditUnit, out byte[]? unit))
            {
                break;
            }

            int offset = flow._rxReadOffset;
            int available = unit.Length - offset;
            int take = Math.Min(available, destination.Length - copied);
            unit.AsSpan(offset, take).CopyTo(destination.Slice(copied, take));
            copied += take;
            offset += take;
            flow._rxReadOffset = offset;
            if (offset >= unit.Length)
            {
                CompleteDelivery(flow, unit.Length);
            }
        }

        if (copied > 0)
        {
            long now = _clock.NowMs;
            flow._lastActivityMs = now;
            RequestReport(flow);
            Count("bytes_delivered", copied);
            CheckReliableClose(flow, now);
        }

        return copied;
    }

    internal bool TryReceiveIpPacket(Flow flow, out byte[]? ipPacket)
    {
        EnsureOwned(flow);
        if (flow is not ReliableIpPacketsFlow)
        {
            throw new ArgumentException("TryReceivePacket is only defined for ReliableIpPackets flows.", nameof(flow));
        }

        if (flow._state == FlowPhase.Established && flow._rxReorder.TryGetValue(flow._rxCreditUnit, out byte[]? unit))
        {
            ipPacket = unit.ToArray();
            CompleteDelivery(flow, unit.Length);
            long now = _clock.NowMs;
            flow._lastActivityMs = now;
            RequestReport(flow);
            Count("ip_packets_delivered");
            CheckReliableClose(flow, now);
            return true;
        }

        ipPacket = null;
        return false;
    }
}
