using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.TS1;

public sealed partial class FabricSession
{
    /// <summary>Advances all session, flow, control and recovery timers to the current clock value.</summary>
    public void Tick()
    {
        long now = _clock.NowMs;
        if (_closed)
        {
            return;
        }

        PurgeTombstones(now);
        foreach (uint id in SortedFlowIds())
        {
            if (!_flows.TryGetValue(id, out Flow? flow))
            {
                continue;
            }

            PromoteFinish(flow, now);
            if (flow._state == FlowPhase.Closed)
            {
                continue;
            }

            TickFlowControlTimers(flow, now);
            if (flow._state == FlowPhase.Closed)
            {
                continue;
            }

            if (flow.Kind == FlowKind.UnreliableMessages)
            {
                TickUnreliableTimers(flow, now);
            }
            else
            {
                TickReliableUnitTimers(flow, now);
            }

            if (flow._state == FlowPhase.Closed)
            {
                continue;
            }

            TickIdleTimers(flow, now);
        }

        if (!_closed)
        {
            TickSessionTimers(now);
        }
    }

    private void PurgeTombstones(long now)
    {
        if (_tombstones.Count == 0)
        {
            return;
        }

        List<uint>? expired = null;
        foreach (KeyValuePair<uint, Tombstone> pair in _tombstones)
        {
            if (pair.Value.ExpiresAtMs <= now)
            {
                (expired ??= new List<uint>()).Add(pair.Key);
            }
        }

        if (expired is not null)
        {
            foreach (uint id in expired)
            {
                _tombstones.Remove(id);
                Count("tombstones_expired");
            }
        }
    }

    private static long Backoff(long now, int initialMs, int retries, int capMs)
    {
        int shift = Math.Min(Math.Max(0, retries), 20);
        long interval = Math.Min(capMs, (long)initialMs << shift);
        return now + interval;
    }

    private void TickFlowControlTimers(Flow flow, long now)
    {
        if (flow._openTimerActive && flow._state == FlowPhase.OpenSent)
        {
            if (now >= flow._openDeadlineMs)
            {
                flow._openTimerActive = false;
                flow._refuseRecord = new FlowRefuseRecord(flow.FlowId, Ts1ErrorCodes.ToRefuseReason(Ts1ErrorCode.Timeout));
                Count("flow_open_timeouts");
                CloseFlowCore(flow, (ushort)Ts1ErrorCode.Timeout, byPeer: false, normal: false, tombstone: true, now);
                return;
            }

            if (now >= flow._openNextMs && flow._openRetries < _options.OpenMaxRetransmits)
            {
                flow._openRetries++;
                if (flow._openRecord is { } open && !flow._controlQueue.Any(r => r is FlowOpenRecord))
                {
                    QueueFlowControl(flow, open);
                }

                flow._openNextMs = Backoff(now, _options.OpenInitialRtoMs, flow._openRetries, _options.MaxSrtoMs);
                Count("open_retransmits_queued");
            }
        }

        if (flow._state == FlowPhase.AcceptPending)
        {
            if (now >= flow._acceptDeadlineMs)
            {
                flow._acceptTimerActive = false;
                var refuse = new FlowRefuseRecord(flow.FlowId, Ts1ErrorCodes.ToRefuseReason(Ts1ErrorCode.Busy));
                flow._refuseRecord = refuse;
                if (QueueSessionControl(refuse))
                {
                    Count("flows_refused");
                    Count("accept_timeouts");
                }
                CloseFlowCore(flow, (ushort)Ts1ErrorCode.Busy, byPeer: false, normal: false, tombstone: true, now);
                return;
            }
        }
        else if (flow._acceptTimerActive && flow._state == FlowPhase.Established)
        {
            if (flow._peerReady || flow._peersAcceptAcked)
            {
                flow._acceptTimerActive = false;
            }
            else if (now >= flow._acceptDeadlineMs)
            {
                flow._acceptTimerActive = false;
                Count("accept_ack_timeouts");
                ResetFlow(flow, (ushort)Ts1ErrorCode.Timeout, byPeer: false, sendReset: true);
                return;
            }
            else if (now >= flow._acceptNextMs && flow._acceptRetries < _options.AcceptMaxRetransmits && flow._acceptRecord is { } accept && !flow._controlQueue.Any(r => r is FlowAcceptRecord))
            {
                flow._acceptRetries++;
                QueueFlowControl(flow, accept);
                flow._acceptNextMs = Backoff(now, _options.AcceptInitialRtoMs, flow._acceptRetries, _options.MaxSrtoMs);
                Count("accept_retransmits_queued");
            }
        }

        if (flow._finishTimerActive && flow._state == FlowPhase.Established && flow._finishRecordSent && !flow._finReceivedFlag)
        {
            if (now >= flow._finishDeadlineMs)
            {
                flow._finishTimerActive = false;
                Count("finish_timeouts");
                ResetFlow(flow, (ushort)Ts1ErrorCode.Timeout, byPeer: false, sendReset: true);
                return;
            }

            if (now >= flow._finishNextMs && flow._finishRetries < _options.FinishMaxRetransmits && !flow._controlQueue.Any(r => r is FlowFinishRecord))
            {
                flow._finishRetries++;
                QueueFlowControl(flow, new FlowFinishRecord(flow.FlowId, flow._finalUnits, flow._finalBytes));
                flow._finishNextMs = Backoff(now, _options.FinishInitialRtoMs, flow._finishRetries, _options.MaxSrtoMs);
                Count("finish_retransmits_queued");
                Count("finish_retransmits");
            }
        }
    }

    private void TickReliableUnitTimers(Flow flow, long now)
    {
        if (flow._state != FlowPhase.Established || flow._txUnits.Count == 0)
        {
            return;
        }

        // Send units occupy a contiguous sequence range starting at credit_unit.
        // Walking that range is the same ascending order as copying and sorting
        // all dictionary keys, without allocating a list on every Tick.
        for (ulong seq = flow._txCreditUnit; seq < flow._nextUnitSeq; seq++)
        {
            if (flow._state != FlowPhase.Established)
            {
                break;
            }

            if (!flow._txUnits.TryGetValue(seq, out SendUnit? unit) || unit.Acked || !unit.Sent || unit.RetransmitQueued)
            {
                continue;
            }

            if (now - unit.FirstSentAtMs >= _options.RetryWindowMs)
            {
                Count("unit_retry_window_timeout");
                ResetFlow(flow, (ushort)Ts1ErrorCode.Timeout, byPeer: false, sendReset: true);
                break;
            }

            int exponent = Math.Min(Math.Max(0, unit.Transmissions - 1), 20);
            double rto = Math.Min(_options.MaxSrtoMs, EffectiveSrtoMs() * (1 << exponent));
            if (now - unit.LastSentAtMs >= (long)Math.Ceiling(rto))
            {
                TryQueueRetransmit(flow, seq, now);
            }
        }
    }

    private void TickIdleTimers(Flow flow, long now)
    {
        if (flow._state != FlowPhase.Established)
        {
            return;
        }

        if (flow.Kind != FlowKind.UnreliableMessages && flow._peerFinReceived
            && flow._rxAckUnit >= flow._peerFinalUnits
            && (flow._rxCreditUnit < flow._peerFinalUnits || flow._rxCreditBytes < flow._peerFinalBytes))
        {
            if (flow._drainStartedAtMs < 0)
            {
                flow._drainStartedAtMs = now;
            }
            else if (now - flow._drainStartedAtMs >= _options.DrainTimeoutMs)
            {
                Count("flow_drain_timeouts");
                ResetFlow(flow, (ushort)Ts1ErrorCode.Timeout, byPeer: false, sendReset: true);
                return;
            }
        }
        else
        {
            flow._drainStartedAtMs = -1;
        }

        if (_options.FlowIdleTimeoutMs > 0 && now - flow._lastActivityMs >= _options.FlowIdleTimeoutMs)
        {
            Count("flow_idle_timeouts");
            ResetFlow(flow, (ushort)Ts1ErrorCode.Timeout, byPeer: false, sendReset: true);
        }
    }

    private void QueuePing()
    {
        uint id = _nextPingId++;
        _outstandingPingId = id;
        _pingQueued = true;
        QueueSessionControl(new PingRecord(id));
    }

    private void TickSessionTimers(long now)
    {
        if (_options.SessionIdleTimeoutMs > 0 && now - _lastValidRxMs >= _options.SessionIdleTimeoutMs)
        {
            Count("session_idle_timeouts");
            Close(Ts1ErrorCode.SessionTimeout);
            return;
        }

        if (_pingOutstanding)
        {
            if (now - _pingSentAtMs >= _options.PingTimeoutMs)
            {
                _pingOutstanding = false;
                _pingQueued = false;
                _pingRetries++;
                if (_pingRetries >= _options.PingMaxRetries)
                {
                    Count("ping_timeouts");
                    Close(Ts1ErrorCode.SessionTimeout);
                }
                else
                {
                    QueuePing();
                }
            }
        }
        else if (!_pingQueued && now - _lastValidRxMs >= _options.PingIdleMs)
        {
            QueuePing();
        }
    }
}
