namespace Lingran.StreamCore.Carrier;

/// <summary>Lock-free counters shared by the UDP server, its demultiplexer and transports.</summary>
internal sealed class StreamCoreUdpCounters
{
    public long RxDatagrams;
    public long RxBytes;
    public long TxDatagrams;
    public long TxBytes;
    public long TxFailures;
    public long ReceiveSocketErrors;
    public long DroppedTooShort;
    public long DroppedBadMagic;
    public long DroppedBadVersion;
    public long DroppedBadKind;
    public long DroppedBadDirection;
    public long DroppedBadLength;
    public long DroppedMalformed;
    public long DroppedForeignSession;
    public long DroppedWrongDirection;
    public long DroppedDuplicateSession;
    public long DroppedActiveLimit;
    public long DroppedPendingLimit;
    public long DroppedPendingExpired;
    public long DroppedHandshake;
    public long DroppedHandshakeRejected;
    public long DroppedQueueFullPackets;
    public long DroppedQueueFullBytes;
    public long DroppedClosed;
    public long OutboundBackpressureEvents;
    public long OutboundDiscardedClosedDatagrams;
    public long OutboundDiscardedClosedBytes;
    public long OutboundRejectedCanceledDatagrams;
    public long HandshakeRetryResponses;
    public long HandshakeAcceptResponses;
    public long HandshakeAcceptRetransmits;
    public long HandshakeResponseFailures;
    public long HandshakeProtocolViolations;
    public long HandshakeProcessorErrors;
    public long PendingExpirations;
    public long SessionsAccepted;
    public long SessionsCompleted;
    public long SessionsFaulted;
    public long SessionsCancelled;
    public long SessionsForcedClosed;
    public long UdpRecvmmsgCalls;
    public long UdpSendmmsgCalls;
    public long UdpGsoSendmsgCalls;
    public long UdpGroDatagrams;
    public long UdpTruncatedDatagrams;
    public long UdpOffloadFallbacks;
}
