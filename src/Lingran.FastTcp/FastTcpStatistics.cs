namespace Lingran.FastTcp;

/// <summary>Thread-safe snapshot of stack-wide counters.</summary>
public sealed record FastTcpStatistics
{
    public long PacketsReceived { get; init; }
    public long PacketsSent { get; init; }
    public long InvalidPackets { get; init; }
    public long ChecksumErrors { get; init; }
    public long NonTcpPackets { get; init; }
    public long SynReceived { get; init; }
    public long SynRetransmits { get; init; }
    public long SynDropped { get; init; }
    public long AcceptedConnections { get; init; }
    public long ClosedConnections { get; init; }
    public long AbortedConnections { get; init; }
    public long RejectedConnections { get; init; }
    public long ActiveConnections { get; init; }
    public long BytesToApplication { get; init; }
    public long BytesFromApplication { get; init; }
    public long SegmentsSent { get; init; }
    public long Retransmissions { get; init; }
    public long FastRetransmits { get; init; }
    public long TimeoutRetransmissions { get; init; }
    public long OutOfOrderSegments { get; init; }
    public long DuplicateAcks { get; init; }
    public long DuplicateSegments { get; init; }
    public long WindowUpdates { get; init; }
    public long ZeroWindowEvents { get; init; }
    public long SendCallbackErrors { get; init; }
    public long ConnectRefusals { get; init; }
}

/// <summary>Point-in-time state of one connection, for tests and experiment output.</summary>
public sealed record FastTcpConnectionSnapshot
{
    public long ConnectionId { get; init; }
    public string State { get; init; } = "";
    public string CongestionControl { get; init; } = "";
    public long CwndBytes { get; init; }
    public long SsthreshBytes { get; init; }
    public double SrttMs { get; init; }
    public double RtoMs { get; init; }
    public uint SendUnacked { get; init; }
    public uint SendNext { get; init; }
    public uint ReceiveNext { get; init; }
    public int PeerWindowBytes { get; init; }
    public int ReceiveWindowBytes { get; init; }
    public int InFlightBytes { get; init; }
    public int SendBufferedBytes { get; init; }
    public long Retransmissions { get; init; }
    public long FastRetransmits { get; init; }
    public long TimeoutRetransmissions { get; init; }
    public long BytesSent { get; init; }
    public long BytesReceived { get; init; }
    public bool InRecovery { get; init; }
    public int DuplicateAcks { get; init; }
    public int OutOfOrderSegments { get; init; }
}
