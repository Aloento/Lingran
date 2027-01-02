using System.Net;
using System.Net.Sockets;

namespace Lingran.StreamCore.Carrier;

/// <summary>
/// Delegate invoked once per accepted StreamCore session. The callback owns the upper-layer protocol (TLS, admission,
/// TCP exit and pumps) and must observe <paramref name="cancellationToken"/>. When the returned task completes, faults
/// or is cancelled, the server removes the session, closes the transport and releases all table and queue resources.
/// </summary>
public delegate Task StreamCoreSessionHandler(
    IStreamCoreDatagramTransport transport,
    StreamCoreSessionContext context,
    IPEndPoint remoteEndPoint,
    CancellationToken cancellationToken);

/// <summary>Immutable snapshot of shared-UDP-server counters and gauges.</summary>
public sealed record StreamCoreUdpServerStats
{
    public long RxDatagrams { get; init; }
    public long RxBytes { get; init; }
    public long TxDatagrams { get; init; }
    public long TxBytes { get; init; }
    public long TxFailures { get; init; }
    public long ReceiveSocketErrors { get; init; }

    public int ActiveSessions { get; init; }
    public int PendingSessions { get; init; }
    public int PeakActiveSessions { get; init; }
    public int PeakPendingSessions { get; init; }
    public int QueuedDatagrams { get; init; }
    public long QueuedBytes { get; init; }
    public int OutboundQueuedDatagrams { get; init; }
    public long OutboundQueuedBytes { get; init; }
    public long OutboundBackpressureEvents { get; init; }
    public long OutboundDiscardedClosedDatagrams { get; init; }
    public long OutboundDiscardedClosedBytes { get; init; }
    public long OutboundRejectedCanceledDatagrams { get; init; }

    public long SessionsAccepted { get; init; }
    public long SessionsCompleted { get; init; }
    public long SessionsFaulted { get; init; }
    public long SessionsCancelled { get; init; }
    public long SessionsForcedClosed { get; init; }
    public long PendingExpirations { get; init; }

    public long HandshakeRetryResponses { get; init; }
    public long HandshakeAcceptResponses { get; init; }
    /// <summary>Identical Accept datagrams resent for a valid-cookie Hello+cookie after the first Accept was taken; no second session is created.</summary>
    public long HandshakeAcceptRetransmits { get; init; }
    public long HandshakeResponseFailures { get; init; }
    public long HandshakeProtocolViolations { get; init; }
    public long HandshakeProcessorErrors { get; init; }

    public long DroppedTooShort { get; init; }
    public long DroppedBadMagic { get; init; }
    public long DroppedBadVersion { get; init; }
    public long DroppedBadKind { get; init; }
    public long DroppedBadDirection { get; init; }
    public long DroppedBadLength { get; init; }
    public long DroppedMalformed { get; init; }
    public long DroppedForeignSession { get; init; }
    public long DroppedWrongDirection { get; init; }
    public long DroppedDuplicateSession { get; init; }
    public long DroppedActiveLimit { get; init; }
    public long DroppedPendingLimit { get; init; }
    public long DroppedPendingExpired { get; init; }
    public long DroppedHandshake { get; init; }
    public long DroppedHandshakeRejected { get; init; }
    public long DroppedQueueFullPackets { get; init; }
    public long DroppedQueueFullBytes { get; init; }
    public long DroppedClosed { get; init; }

    /// <summary>Effective listener I/O mode: "managed" or "linux-recvmmsg-sendmmsg".</summary>
    public string UdpIoMode { get; init; } = "managed";
    public bool UdpGsoEnabled { get; init; }
    public bool UdpGroEnabled { get; init; }
    public long UdpRecvmmsgCalls { get; init; }
    public long UdpSendmmsgCalls { get; init; }
    public long UdpGsoSendmsgCalls { get; init; }
    public long UdpGroDatagrams { get; init; }
    public long UdpTruncatedDatagrams { get; init; }
    public long UdpOffloadFallbacks { get; init; }
}
