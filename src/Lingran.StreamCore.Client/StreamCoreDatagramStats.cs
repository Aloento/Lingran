namespace Lingran.StreamCore.Client;

/// <summary>Point-in-time native datagram and ICMP echo counters for one StreamCore exit session.</summary>
/// <param name="AssociationsOpened">Native UDP/ICMP associations opened by this session.</param>
/// <param name="AssociationsClosed">Native associations closed or disposed.</param>
/// <param name="DatagramsSent">Authenticated native datagrams successfully handed to the data socket.</param>
/// <param name="SentPayloadBytes">Plaintext payload bytes of those sent datagrams.</param>
/// <param name="SendFailures">Data-socket send failures.</param>
/// <param name="SendCanceled">Sends canceled while waiting for bounded queue space.</param>
/// <param name="DroppedSendQueueFull">Sends dropped because the bounded queue was full.</param>
/// <param name="DatagramsReceived">Authenticated native datagrams accepted from the data socket.</param>
/// <param name="ReceivedPayloadBytes">Plaintext payload bytes of accepted datagrams.</param>
/// <param name="DroppedMalformed">Malformed wire packets discarded.</param>
/// <param name="DroppedAuthenticationFailed">Packets rejected by AEAD authentication.</param>
/// <param name="DroppedReplay">Authenticated packets rejected by the replay window.</param>
/// <param name="DroppedOversized">Packets or payloads discarded as oversized.</param>
/// <param name="DroppedWrongAssociation">Authenticated packets for a different association identifier.</param>
/// <param name="DroppedReceiveQueueFull">Authenticated UDP datagrams dropped because the receive queue was full.</param>
/// <param name="DroppedUnmatchedReply">ICMP replies without a matching pending request tag.</param>
/// <param name="EchoRequests">ICMP echo requests started.</param>
/// <param name="EchoReplies">ICMP echo replies matched to a pending request.</param>
/// <param name="EchoTimeouts">ICMP echo requests that returned no matching reply before their deadline.</param>
/// <param name="DroppedEchoQueueFull">ICMP echo requests rejected because too many were pending.</param>
/// <param name="PeakSendQueueDepth">Highest bounded send queue occupancy observed.</param>
/// <param name="PeakReceiveQueueDepth">Highest bounded receive queue occupancy observed.</param>
public sealed record StreamCoreDatagramStats(
    long AssociationsOpened,
    long AssociationsClosed,
    long DatagramsSent,
    long SentPayloadBytes,
    long SendFailures,
    long SendCanceled,
    long DroppedSendQueueFull,
    long DatagramsReceived,
    long ReceivedPayloadBytes,
    long DroppedMalformed,
    long DroppedAuthenticationFailed,
    long DroppedReplay,
    long DroppedOversized,
    long DroppedWrongAssociation,
    long DroppedReceiveQueueFull,
    long DroppedUnmatchedReply,
    long EchoRequests,
    long EchoReplies,
    long EchoTimeouts,
    long DroppedEchoQueueFull,
    long PeakSendQueueDepth,
    long PeakReceiveQueueDepth);

internal sealed class StreamCoreDatagramTelemetry
{
    private long _associationsOpened, _associationsClosed;
    private long _datagramsSent, _sentPayloadBytes, _sendFailures, _sendCanceled, _droppedSendQueueFull;
    private long _datagramsReceived, _receivedPayloadBytes, _droppedMalformed, _droppedAuth, _droppedReplay, _droppedOversized, _droppedWrongAssociation, _droppedReceiveQueueFull;
    private long _droppedUnmatchedReply, _echoRequests, _echoReplies, _echoTimeouts, _droppedEchoQueueFull;
    private int _peakSendQueueDepth, _peakReceiveQueueDepth;

    internal void AssociationOpened() => Interlocked.Increment(ref _associationsOpened);
    internal void AssociationClosed() => Interlocked.Increment(ref _associationsClosed);
    internal void DatagramSent(int payloadLength)
    {
        Interlocked.Increment(ref _datagramsSent);
        Interlocked.Add(ref _sentPayloadBytes, payloadLength);
    }
    internal void SendFailed() => Interlocked.Increment(ref _sendFailures);
    internal void SendCanceled() => Interlocked.Increment(ref _sendCanceled);
    internal void DroppedSendQueueFull() => Interlocked.Increment(ref _droppedSendQueueFull);
    internal void DatagramReceived(int payloadLength)
    {
        Interlocked.Increment(ref _datagramsReceived);
        Interlocked.Add(ref _receivedPayloadBytes, payloadLength);
    }
    internal void DroppedMalformed() => Interlocked.Increment(ref _droppedMalformed);
    internal void DroppedAuthenticationFailed() => Interlocked.Increment(ref _droppedAuth);
    internal void DroppedReplay() => Interlocked.Increment(ref _droppedReplay);
    internal void DroppedOversized() => Interlocked.Increment(ref _droppedOversized);
    internal void DroppedWrongAssociation() => Interlocked.Increment(ref _droppedWrongAssociation);
    internal void DroppedReceiveQueueFull() => Interlocked.Increment(ref _droppedReceiveQueueFull);
    internal void DroppedUnmatchedReply() => Interlocked.Increment(ref _droppedUnmatchedReply);
    internal void EchoRequested() => Interlocked.Increment(ref _echoRequests);
    internal void EchoReplied() => Interlocked.Increment(ref _echoReplies);
    internal void EchoTimedOut() => Interlocked.Increment(ref _echoTimeouts);
    internal void DroppedEchoQueueFull() => Interlocked.Increment(ref _droppedEchoQueueFull);

    internal void UpdatePeakSendQueue(int depth) => UpdatePeak(ref _peakSendQueueDepth, depth);
    internal void UpdatePeakReceiveQueue(int depth) => UpdatePeak(ref _peakReceiveQueueDepth, depth);

    private static void UpdatePeak(ref int peak, int depth)
    {
        int current = Volatile.Read(ref peak);
        while (depth > current)
        {
            int observed = Interlocked.CompareExchange(ref peak, depth, current);
            if (observed == current) return;
            current = observed;
        }
    }

    internal StreamCoreDatagramStats Snapshot() => new(
        Interlocked.Read(ref _associationsOpened),
        Interlocked.Read(ref _associationsClosed),
        Interlocked.Read(ref _datagramsSent),
        Interlocked.Read(ref _sentPayloadBytes),
        Interlocked.Read(ref _sendFailures),
        Interlocked.Read(ref _sendCanceled),
        Interlocked.Read(ref _droppedSendQueueFull),
        Interlocked.Read(ref _datagramsReceived),
        Interlocked.Read(ref _receivedPayloadBytes),
        Interlocked.Read(ref _droppedMalformed),
        Interlocked.Read(ref _droppedAuth),
        Interlocked.Read(ref _droppedReplay),
        Interlocked.Read(ref _droppedOversized),
        Interlocked.Read(ref _droppedWrongAssociation),
        Interlocked.Read(ref _droppedReceiveQueueFull),
        Interlocked.Read(ref _droppedUnmatchedReply),
        Interlocked.Read(ref _echoRequests),
        Interlocked.Read(ref _echoReplies),
        Interlocked.Read(ref _echoTimeouts),
        Interlocked.Read(ref _droppedEchoQueueFull),
        Volatile.Read(ref _peakSendQueueDepth),
        Volatile.Read(ref _peakReceiveQueueDepth));
}