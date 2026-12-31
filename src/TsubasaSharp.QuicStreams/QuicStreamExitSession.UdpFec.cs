using System.Collections.Concurrent;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>Client-side QUIC-UDP-FEC/1 admission, loss sampling and flow-tag quarantine.</summary>
public sealed partial class QuicStreamExitSession
{
    private bool _udpFecProfile;
    private FecCapabilities? _udpFecNegotiated;
    private FecReceiveCredit? _udpFecReceiveCredit;
    private readonly object _udpFecTagGate = new();
    private readonly HashSet<uint> _udpFecPendingTags = new();
    private readonly Dictionary<uint, long> _udpFecQuarantine = new();
    private long _udpFecQuarantineClockOverrideMs = long.MinValue;

    internal bool IsUdpFecProfile => _udpFecProfile;

    internal long FecUdpReceiveCreditUsed => _udpFecReceiveCredit?.UsedBytes ?? 0;

    internal bool TryGetUdpFecFlowForTesting(uint flowTag, out QuicStreamUdpFlow? flow)
        => _udpFlows.TryGetValue(flowTag, out flow);

    internal int UdpFecQuarantineCountForTesting
    {
        get { lock (_udpFecTagGate) return _udpFecQuarantine.Count; }
    }

    internal void SetUdpFecQuarantineForTesting(uint flowTag, long expiry)
    {
        lock (_udpFecTagGate) _udpFecQuarantine[flowTag] = expiry;
    }

    internal void SweepUdpFecQuarantineForTesting(long nowMs)
    {
        lock (_udpFecTagGate) QuicUdpFecSupport.PruneUdpFecQuarantine(_udpFecQuarantine, nowMs);
    }

    internal void SetUdpFecQuarantineClockForTesting(long? nowMs)
    {
        Volatile.Write(ref _udpFecQuarantineClockOverrideMs, nowMs ?? long.MinValue);
    }

    private long GetUdpFecQuarantineNowMs()
    {
        long value = Volatile.Read(ref _udpFecQuarantineClockOverrideMs);
        return value == long.MinValue ? Environment.TickCount64 : value;
    }

    internal bool TryReserveUdpFecTagForTesting(uint flowTag) => TryReserveUdpFecTag(flowTag);

    internal void CancelUdpFecTagReservationForTesting(uint flowTag)
    {
        lock (_udpFecTagGate) _udpFecPendingTags.Remove(flowTag);
    }

    private async ValueTask<FecCapabilities> AdmitUdpFecAsync(MsQuicStream admission, string token, CancellationToken cancellationToken)
    {
        FecCapabilities client = _options.UdpFec.ToCapabilities();
        byte[] hello = new byte[QuicFecProtocol.HelloLength];
        if (!client.TryEncode(hello, out FecProtocolError encodeError))
            throw new SessionConnectException(ConnectFailureKind.Security, "The local UDP FEC capabilities are invalid: " + encodeError + ".");
        await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, token, cancellationToken).ConfigureAwait(false);
        await admission.WriteAsync(hello, completeWrites: true, cancellationToken).ConfigureAwait(false);
        byte[] response = new byte[1];
        await ReadExactlyFecAsync(admission, response, cancellationToken).ConfigureAwait(false);
        if (response[0] == MsQuicHostProtocol.Rejected)
            throw new SessionConnectException(ConnectFailureKind.AuthenticationRejected, "The peer rejected the bearer credential; no session was admitted.");
        if (response[0] == QuicFecProtocol.AdmissionCapabilityMismatch)
            throw new SessionConnectException(ConnectFailureKind.Unavailable, "The peer admitted the bearer but has no common QUIC-UDP-FEC/1 capability.");
        if (response[0] != MsQuicHostProtocol.Accepted)
            throw new SessionConnectException(ConnectFailureKind.Security, "The peer returned an invalid QUIC-UDP-FEC/1 admission response.");
        byte[] serverHello = new byte[QuicFecProtocol.HelloLength];
        await ReadExactlyFecAsync(admission, serverHello, cancellationToken).ConfigureAwait(false);
        if (!FecCapabilities.TryDecode(serverHello, out FecCapabilities server, out FecProtocolError decodeError))
            throw new SessionConnectException(ConnectFailureKind.Security, "The peer returned an invalid QUIC-UDP-FEC/1 capability record: " + decodeError + ".");
        if (server.Flags != FecCapabilityFlags.UdpFec)
            throw new SessionConnectException(ConnectFailureKind.Security, "The peer returned a QUIC-UDP-FEC/1 capability with unexpected protection flags.");
        if (!FecCapabilities.TryNegotiate(client, server, out FecCapabilities negotiated, out FecProtocolError negotiateError)
            || negotiated != server || !negotiated.SupportsUdp || negotiated.SupportsTcp)
            throw new SessionConnectException(ConnectFailureKind.Security, "The peer returned a QUIC-UDP-FEC/1 capability that is not the negotiated UDP profile: " + negotiateError + ".");
        return negotiated;
    }

    private bool TryReserveUdpFecTag(uint flowTag)
    {
        long now = GetUdpFecQuarantineNowMs();
        lock (_udpFecTagGate)
        {
            QuicUdpFecSupport.PruneUdpFecQuarantine(_udpFecQuarantine, now);
            if (_udpFecPendingTags.Contains(flowTag) || _udpFlows.ContainsKey(flowTag)) return false;
            if (_udpFecQuarantine.ContainsKey(flowTag)) return false;
            if (_udpFecQuarantine.Count >= QuicUdpFecSupport.MaxUdpFecQuarantineEntries) return false;
            _udpFecPendingTags.Add(flowTag);
            return true;
        }
    }

    private void ReleaseUdpFecTagReservation(uint flowTag, bool quarantine)
    {
        lock (_udpFecTagGate)
        {
            _udpFecPendingTags.Remove(flowTag);
            if (quarantine)
            {
                long now = GetUdpFecQuarantineNowMs();
                QuicUdpFecSupport.PruneUdpFecQuarantine(_udpFecQuarantine, now);
                int srt = _connection is null ? 0 : QuicUdpFecSupport.GetSrtMs(_connection);
                _udpFecQuarantine[flowTag] = now + UdpFecProtocol.GetFlowTagQuarantineMs(srt);
            }
        }
    }

    private void RegisterUdpFecFlow(QuicStreamUdpFlow flow)
    {
        lock (_udpFecTagGate)
        {
            _udpFecPendingTags.Remove(flow.FlowId);
            _udpFlows[flow.FlowId] = flow;
        }
    }

    private void CloseUdpFecFlow(QuicStreamUdpFlow flow)
    {
        lock (_udpFecTagGate)
        {
            flow.MarkClosed(removeFromRegistry: true);
            long now = GetUdpFecQuarantineNowMs();
            QuicUdpFecSupport.PruneUdpFecQuarantine(_udpFecQuarantine, now);
            int srt = _connection is null ? 0 : QuicUdpFecSupport.GetSrtMs(_connection);
            _udpFecQuarantine[flow.FlowId] = now + UdpFecProtocol.GetFlowTagQuarantineMs(srt);
        }
    }

    private void HandleUdpFecDatagram(ReadOnlySpan<byte> datagram)
    {
        if (!UdpFecDatagramCodec.TryDecode(datagram, out UdpFecDatagramHeader header, out _, out _))
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            return;
        }
        if (_udpFlows.TryGetValue(header.FlowTag, out QuicStreamUdpFlow? flow))
        {
            flow.OnUdpFecDatagram(datagram, Environment.TickCount64);
        }
        else
        {
            Interlocked.Increment(ref _datagramIngressDropped);
        }
    }

    private async Task PumpUdpFecStatsAsync(MsQuicConnection connection, CancellationToken cancellationToken)
    {
        long lastSent = 0;
        long lastLost = 0;
        try
        {
            MsQuicConnectionStatistics initial = connection.GetStatistics();
            lastSent = initial.PacketsSent;
            lastLost = initial.PacketsLost;
        }
        catch (Exception)
        {
            return;
        }
        long lastSampleMs = Environment.TickCount64;
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(5, cancellationToken).ConfigureAwait(false);
                long nowMs = Environment.TickCount64;
                long quarantineNowMs = GetUdpFecQuarantineNowMs();
                lock (_udpFecTagGate) QuicUdpFecSupport.PruneUdpFecQuarantine(_udpFecQuarantine, quarantineNowMs);
                foreach (QuicStreamUdpFlow flow in _udpFlows.Values)
                {
                    try { flow.TickUdpFec(nowMs); }
                    catch (Exception) { }
                }
                if (nowMs - lastSampleMs < 250) continue;
                lastSampleMs = nowMs;
                long sent;
                long lost;
                int srt;
                try
                {
                    MsQuicConnectionStatistics statistics = connection.GetStatistics();
                    sent = statistics.PacketsSent;
                    lost = statistics.PacketsLost;
                    srt = (int)Math.Clamp(Math.Round(statistics.SmoothedRoundTripTime.TotalMilliseconds), 0, 65535);
                }
                catch (Exception)
                {
                    return;
                }
                long deltaSent = sent - lastSent;
                long deltaLost = lost - lastLost;
                lastSent = sent;
                lastLost = lost;
                if (deltaSent <= 0) continue;
                int total = deltaSent > int.MaxValue ? int.MaxValue : (int)deltaSent;
                int lostSample = deltaLost <= 0 ? 0 : deltaLost >= deltaSent ? total : (int)deltaLost;
                foreach (QuicStreamUdpFlow flow in _udpFlows.Values)
                    flow.ObserveUdpFecStats(lostSample, total, srt);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }
}
