using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.TS1;

public sealed partial class FabricSession
{
    // ---------------------------------------------------------------------
    // UnreliableMessages: atomic whole-message TX, bounded fragment assembly
    // ---------------------------------------------------------------------

    internal bool TrySendMessage(Flow flow, ReadOnlySpan<byte> message)
    {
        EnsureOwned(flow);
        if (flow.Kind != FlowKind.UnreliableMessages)
        {
            throw new ArgumentException("TrySendMessage is only defined for UnreliableMessages flows.", nameof(flow));
        }

        if (!flow.CanSendNew || !flow._hasPeerRx)
        {
            Count("unreliable_tx_dropped");
            return false;
        }

        if ((ulong)message.Length > flow._peerRx.MaxMessageSize)
        {
            Count("unreliable_tx_dropped");
            Count("unreliable_tx_oversize_rejected");
            return false;
        }

        if (flow._unreliableMessageIdExhausted)
        {
            Count("unreliable_tx_dropped");
            Count("unreliable_tx_message_id_exhausted");
            return false;
        }

        if (flow._unreliableTxQueuedMessages + 1 > _options.MaxUnreliableTxQueueMessages
            || (long)flow._unreliableTxQueuedBytes + message.Length > _options.MaxUnreliableTxQueueBytes)
        {
            Count("unreliable_tx_dropped");
            return false;
        }

        uint messageId = flow._nextMessageId;
        if (flow._nextMessageId == uint.MaxValue)
        {
            flow._unreliableMessageIdExhausted = true;
        }
        else
        {
            flow._nextMessageId++;
        }

        int maxFragment = Math.Min((int)flow._peerRx.MaxMessageSize, _mps - 28);
        if (maxFragment < 1)
        {
            Count("unreliable_tx_dropped");
            return false;
        }

        long now = _clock.NowMs;
        if (message.Length == 0)
        {
            flow._dataQueue.Enqueue(new DataMessageRecord(flow.FlowId, messageId, 0, 0, Array.Empty<byte>()));
            Count("data_message_fragments_queued");
        }
        else
        {
            int offset = 0;
            while (offset < message.Length)
            {
                int length = Math.Min(maxFragment, message.Length - offset);
                byte[] fragment = message.Slice(offset, length).ToArray();
                flow._dataQueue.Enqueue(new DataMessageRecord(
                    flow.FlowId,
                    messageId,
                    (uint)offset,
                    (uint)message.Length,
                    fragment));
                offset += length;
                Count("data_message_fragments_queued");
            }
        }

        flow._unreliableTxQueuedMessages++;
        flow._unreliableTxQueuedBytes += message.Length;
        flow._unreliableFinishMessages++;
        flow._unreliableFinishBytes += message.Length;
        flow._lastActivityMs = now;
        Count("unreliable_messages_queued");
        Count("unreliable_message_bytes_queued", message.Length);
        return true;
    }

    internal bool TryReceiveMessage(Flow flow, out byte[]? message)
    {
        EnsureOwned(flow);
        if (flow.Kind != FlowKind.UnreliableMessages)
        {
            throw new ArgumentException("TryReceiveMessage is only defined for UnreliableMessages flows.", nameof(flow));
        }

        if (flow._receivedMessages.Count > 0)
        {
            message = flow._receivedMessages.Dequeue();
            flow._receivedMessageBytes -= message.Length;
            Count("unreliable_messages_taken");
            return true;
        }

        message = null;
        return false;
    }

    private void HandleDataMessageRecord(DataMessageRecord record, long now)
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

        if (flow.Kind != FlowKind.UnreliableMessages)
        {
            Count("flow_record_type_mismatch");
            ResetFlow(flow, (ushort)Ts1ErrorCode.FrameError, byPeer: false, sendReset: true);
            return;
        }

        if (!flow._isOpener)
        {
            // Any well-formed opener fragment proves it received our ACCEPT, including
            // an otherwise valid message that is dropped as oversize below (T18).
            flow._peerReady = true;
        }

        uint totalLen = record.TotalLen;
        uint offset = record.Offset;
        byte[] data = record.Data;

        if ((ulong)totalLen > flow._localRx.MaxMessageSize)
        {
            Count("unreliable_oversize_drops");
            return;
        }

        if ((ulong)offset + (ulong)data.Length > totalLen)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FrameError, "DATA_MESSAGE fragment exceeds total_len.");
        }

        if (totalLen != 0 && data.Length == 0)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FrameError, "Non-empty message fragment must carry at least one byte.");
        }

        uint messageId = record.MessageId;
        if (PruneAndCheckMessageHistory(flow, messageId, now, out bool ignored))
        {
            if (ignored)
            {
                return;
            }
        }

        if (totalLen == 0)
        {
            if (flow._assemblies.ContainsKey(messageId))
            {
                ThrowFlowError(flow, Ts1ErrorCode.FrameError, "Zero-length DATA_MESSAGE conflicts with an existing assembly.");
            }

            Count("data_message_fragments_received");
            CompleteUnreliableMessage(flow, messageId, Array.Empty<byte>(), now);
            if (flow._state == FlowPhase.Established && flow._finishRecordSent)
            {
                TryCloseUnreliable(flow, now);
            }

            return;
        }

        if (!flow._assemblies.TryGetValue(messageId, out MessageAssembly? assembly))
        {
            if (flow._assemblies.Count >= _options.MaxUnreliableAssembliesPerFlow)
            {
                Count("unreliable_assembly_drops");
                return;
            }

            if (flow._assemblyBytes + totalLen > _options.MaxUnreliableAssemblyBytesPerFlow
                || _sessionAssemblyBytes + totalLen > _options.MaxUnreliableAssemblyBytesPerSession)
            {
                Count("unreliable_assembly_drops");
                return;
            }

            assembly = new MessageAssembly
            {
                TotalLen = totalLen,
                Buffer = new byte[totalLen],
                Present = new byte[totalLen],
                CreatedAtMs = now,
            };
            flow._assemblies.Add(messageId, assembly);
            flow._assemblyBytes += totalLen;
            _sessionAssemblyBytes += totalLen;
            Count("unreliable_assemblies_started");
        }
        else if (assembly.TotalLen != totalLen)
        {
            ThrowFlowError(flow, Ts1ErrorCode.FrameError, "DATA_MESSAGE total_len changed for an existing assembly.");
        }

        // Conflict check first so a conflicting overlap is never partially applied.
        for (int i = 0; i < data.Length; i++)
        {
            int position = (int)offset + i;
            if (assembly.Present[position] != 0 && assembly.Buffer[position] != data[i])
            {
                ThrowFlowError(flow, Ts1ErrorCode.FrameError, "Overlapping DATA_MESSAGE fragments disagree.");
            }
        }

        int newBytes = 0;
        for (int i = 0; i < data.Length; i++)
        {
            int position = (int)offset + i;
            if (assembly.Present[position] == 0)
            {
                assembly.Present[position] = 1;
                assembly.Buffer[position] = data[i];
                assembly.Covered++;
                newBytes++;
            }
        }

        if (newBytes == 0)
        {
            Count("unreliable_duplicate_fragments");
            Count("unreliable_duplicates");
            return;
        }

        Count("data_message_fragments_received");
        Count("data_message_bytes_received", newBytes);
        flow._lastActivityMs = now;

        if (assembly.Covered == assembly.Buffer.Length)
        {
            flow._assemblies.Remove(messageId);
            flow._assemblyBytes -= assembly.Buffer.Length;
            _sessionAssemblyBytes -= assembly.Buffer.Length;
            CompleteUnreliableMessage(flow, messageId, assembly.Buffer, now);
            if (flow._state == FlowPhase.Established && flow._finishRecordSent)
            {
                TryCloseUnreliable(flow, now);
            }
        }
    }

    /// <summary>
    /// Drops expired completed/dead ids and reports whether a fragment with this id must be ignored.
    /// Returns true when the id is already known (completed or dead) and was handled.
    /// </summary>
    private bool PruneAndCheckMessageHistory(Flow flow, uint messageId, long now, out bool ignored)
    {
        ignored = false;
        if (flow._completedMessageIds.TryGetValue(messageId, out long completedExpiry))
        {
            if (now < completedExpiry)
            {
                Count("unreliable_duplicate_after_completion");
                ignored = true;
                return true;
            }

            flow._completedMessageIds.Remove(messageId);
        }

        if (flow._deadMessageIds.TryGetValue(messageId, out long deadExpiry))
        {
            if (now < deadExpiry)
            {
                Count("unreliable_late_after_expiry");
                ignored = true;
                return true;
            }

            flow._deadMessageIds.Remove(messageId);
        }

        return false;
    }

    private void CompleteUnreliableMessage(Flow flow, uint messageId, byte[] message, long now)
    {
        long expiry = now + flow._localRx.MessageTtlMs;
        flow._completedMessageIds[messageId] = expiry;
        EnforceUnreliableHistoryLimit(flow);

        Count("unreliable_messages_completed");
        if (flow._receivedMessages.Count >= _options.MaxUnreliableRxQueueMessages
            || flow._receivedMessageBytes + message.Length > _options.MaxUnreliableRxQueueBytes)
        {
            Count("unreliable_rx_dropped");
            return;
        }

        flow._receivedMessages.Enqueue(message);
        flow._receivedMessageBytes += message.Length;
        Count("unreliable_messages_delivered");
    }

    /// <summary>TTU history is bounded jointly across completed and expired-id sets; evict oldest expiry.</summary>
    private void EnforceUnreliableHistoryLimit(Flow flow)
    {
        while (flow._completedMessageIds.Count + flow._deadMessageIds.Count > _options.MaxUnreliableMessageHistory)
        {
            uint oldestId = 0;
            long oldest = long.MaxValue;
            bool fromCompleted = false;
            foreach (KeyValuePair<uint, long> pair in flow._completedMessageIds)
            {
                if (pair.Value < oldest)
                {
                    oldest = pair.Value;
                    oldestId = pair.Key;
                    fromCompleted = true;
                }
            }

            foreach (KeyValuePair<uint, long> pair in flow._deadMessageIds)
            {
                if (pair.Value < oldest)
                {
                    oldest = pair.Value;
                    oldestId = pair.Key;
                    fromCompleted = false;
                }
            }

            if (fromCompleted)
            {
                flow._completedMessageIds.Remove(oldestId);
            }
            else
            {
                flow._deadMessageIds.Remove(oldestId);
            }

            Count("unreliable_dedup_evictions");
            Count("unreliable_history_evictions");
        }
    }

    private void TickUnreliableTimers(Flow flow, long now)
    {
        if (flow._assemblies.Count > 0)
        {
            List<uint>? expired = null;
            uint ttl = flow._localRx.MessageTtlMs;
            foreach (KeyValuePair<uint, MessageAssembly> pair in flow._assemblies)
            {
                if (now - pair.Value.CreatedAtMs >= ttl)
                {
                    (expired ??= new List<uint>()).Add(pair.Key);
                }
            }

            if (expired is not null)
            {
                foreach (uint id in expired)
                {
                    if (flow._assemblies.Remove(id, out MessageAssembly? assembly))
                    {
                        flow._assemblyBytes -= assembly.Buffer.Length;
                        _sessionAssemblyBytes -= assembly.Buffer.Length;
                        flow._deadMessageIds[id] = now + flow._localRx.MessageTtlMs;
                        Count("unreliable_ttl_expired");
                    }
                }

                EnforceUnreliableHistoryLimit(flow);
            }
        }

        List<uint>? prune = null;
        foreach (KeyValuePair<uint, long> pair in flow._completedMessageIds)
        {
            if (pair.Value <= now)
            {
                (prune ??= new List<uint>()).Add(pair.Key);
            }
        }

        if (prune is not null)
        {
            foreach (uint id in prune)
            {
                flow._completedMessageIds.Remove(id);
            }
        }

        List<uint>? deadPrune = null;
        foreach (KeyValuePair<uint, long> pair in flow._deadMessageIds)
        {
            if (pair.Value <= now)
            {
                (deadPrune ??= new List<uint>()).Add(pair.Key);
            }
        }

        if (deadPrune is not null)
        {
            foreach (uint id in deadPrune)
            {
                flow._deadMessageIds.Remove(id);
            }
        }

        if (flow._finishRecordSent)
        {
            TryCloseUnreliable(flow, now);
        }
    }

    private void TryCloseUnreliable(Flow flow, long now)
    {
        if (flow.Kind != FlowKind.UnreliableMessages || flow._state != FlowPhase.Established)
        {
            return;
        }

        if (flow._localFinSent && flow._peerFinReceived && flow._assemblies.Count == 0
            && flow._completedMessageIds.Count == 0 && flow._deadMessageIds.Count == 0
            && !flow._finishDeferred && flow._finishRecordSent)
        {
            Count("flows_closed_normal");
            CloseFlowCore(flow, (ushort)Ts1ErrorCode.NoError, byPeer: false, normal: true, tombstone: true, now);
        }
    }
}
