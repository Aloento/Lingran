namespace TsubasaSharp.Transport;

/// <summary>Monotonic counters for one client session or a whole server.</summary>
public sealed record TransportCounters
{
    public long DatagramsSent { get; init; }
    public long DatagramsReceived { get; init; }
    public long BytesSent { get; init; }
    public long BytesReceived { get; init; }
    public long DataFramesSent { get; init; }
    public long DataFramesReceived { get; init; }
    public long FragFramesSent { get; init; }
    public long FragFramesReceived { get; init; }
    public long FragsReassembled { get; init; }
    /// <summary>Distinct application datagrams (DATA and completed FRAG messages) delivered in this session; outer STREAM frames are excluded.</summary>
    public long ApplicationDatagramsReceived { get; init; }
    /// <summary>Of <see cref="ApplicationDatagramsReceived"/>, datagrams whose delivery depended on at least one FEC-rebuilt frame.</summary>
    public long ApplicationDatagramsRebuilt { get; init; }
    /// <summary>Highest peer application sequence observed plus one: the peer's numbered application datagrams, including ones not yet delivered.</summary>
    public long PeerApplicationDatagramsSent { get; init; }
    public long FecSourcesSent { get; init; }
    public long FecRepairsSent { get; init; }
    public long FecSourcesReceived { get; init; }
    public long FecRepairsReceived { get; init; }
    public long FecRecovered { get; init; }
    public long FecFlushes { get; init; }
    public long NacksSent { get; init; }
    public long NacksReceived { get; init; }
    public long HarqRepairsSent { get; init; }
    public long HarqRequestsIgnored { get; init; }
    public long HandshakeInitiations { get; init; }
    public long HandshakeRetransmits { get; init; }
    public long SessionsAccepted { get; init; }
    public long SessionsRejected { get; init; }
    public long HandshakesCompleted { get; init; }
    public long AuthFailures { get; init; }
    public long ReplayRejected { get; init; }
    public long WrongPhaseRejected { get; init; }
    public long MalformedFrames { get; init; }
    public long ReorderSkipped { get; init; }
    public long ReorderLateDelivered { get; init; }
    public long FragmentsDropped { get; init; }
    public long PolicyDropped { get; init; }
    public long KeepalivesSent { get; init; }
    /// <summary>FlagWant keepalive probes sent on a path for measurement or liveness.</summary>
    public long PathProbesSent { get; init; }
    /// <summary>FieldReport datagrams sent with this session's receive counters.</summary>
    public long PathReportsSent { get; init; }
    /// <summary>Peer FieldReport datagrams accepted and applied to send-side path statistics.</summary>
    public long PathReportsReceived { get; init; }
    /// <summary>Server: authenticated new handshakes refused because MaxSessions sessions were live.</summary>
    public long CapacityRejected { get; init; }
    /// <summary>Server: handshakes ignored in silence because their peer key is refused, streams-only without an allowing hook, or refused by the host admission hook.</summary>
    public long RefusedHandshakes { get; init; }
    /// <summary>Outer latest STREAM frames sent (long 0x0F or Cap312 short 0x13), bypassing outer FEC and reorder.</summary>
    public long StreamFramesSent { get; init; }
    /// <summary>Authenticated outer latest STREAM frames received and resolved to a stream-layer packet.</summary>
    public long StreamFramesReceived { get; init; }
    /// <summary>Congestion control: app datagrams first held back by the pacer for a later tick.</summary>
    public long CongestionDelayed { get; init; }
    /// <summary>Congestion control: app datagrams shed because their pacing wait exceeded CongestionMaxPacingWait.</summary>
    public long CongestionShed { get; init; }
    /// <summary>Congestion control: app datagrams shed because the bounded send queue was full.</summary>
    public long CongestionQueueDropped { get; init; }
    /// <summary>Congestion control: queued app datagrams dropped because their forced path stopped being active.</summary>
    public long CongestionPathDropped { get; init; }
}

internal sealed class Counters
{
    public long DatagramsSent, DatagramsReceived, BytesSent, BytesReceived;
    public long DataFramesSent, DataFramesReceived, FragFramesSent, FragFramesReceived, FragsReassembled;
    public long ApplicationDatagramsReceived, ApplicationDatagramsRebuilt;
    public long PeerApplicationDatagramsSent;
    public long FecSourcesSent, FecRepairsSent, FecSourcesReceived, FecRepairsReceived, FecRecovered, FecFlushes;
    public long NacksSent, NacksReceived, HarqRepairsSent, HarqRequestsIgnored;
    public long HandshakeInitiations, HandshakeRetransmits, SessionsAccepted, SessionsRejected, HandshakesCompleted;
    public long AuthFailures, ReplayRejected, WrongPhaseRejected, MalformedFrames;
    public long ReorderSkipped, ReorderLateDelivered, FragmentsDropped, PolicyDropped, KeepalivesSent;
    public long PathProbesSent, PathReportsSent, PathReportsReceived;
    public long CapacityRejected, RefusedHandshakes;
    public long StreamFramesSent, StreamFramesReceived;
    public long CongestionDelayed, CongestionShed, CongestionQueueDropped, CongestionPathDropped;

    public static void Inc(ref long field) => Interlocked.Increment(ref field);
    public static void Add(ref long field, long amount) => Interlocked.Add(ref field, amount);

    private static long Read(ref long field) => Interlocked.Read(ref field);

    public void AddSnapshot(TransportCounters other)
    {
        Add(ref DatagramsSent, other.DatagramsSent);
        Add(ref DatagramsReceived, other.DatagramsReceived);
        Add(ref BytesSent, other.BytesSent);
        Add(ref BytesReceived, other.BytesReceived);
        Add(ref DataFramesSent, other.DataFramesSent);
        Add(ref DataFramesReceived, other.DataFramesReceived);
        Add(ref FragFramesSent, other.FragFramesSent);
        Add(ref FragFramesReceived, other.FragFramesReceived);
        Add(ref FragsReassembled, other.FragsReassembled);
        Add(ref ApplicationDatagramsReceived, other.ApplicationDatagramsReceived);
        Add(ref ApplicationDatagramsRebuilt, other.ApplicationDatagramsRebuilt);
        Add(ref PeerApplicationDatagramsSent, other.PeerApplicationDatagramsSent);
        Add(ref FecSourcesSent, other.FecSourcesSent);
        Add(ref FecRepairsSent, other.FecRepairsSent);
        Add(ref FecSourcesReceived, other.FecSourcesReceived);
        Add(ref FecRepairsReceived, other.FecRepairsReceived);
        Add(ref FecRecovered, other.FecRecovered);
        Add(ref FecFlushes, other.FecFlushes);
        Add(ref NacksSent, other.NacksSent);
        Add(ref NacksReceived, other.NacksReceived);
        Add(ref HarqRepairsSent, other.HarqRepairsSent);
        Add(ref HarqRequestsIgnored, other.HarqRequestsIgnored);
        Add(ref HandshakeInitiations, other.HandshakeInitiations);
        Add(ref HandshakeRetransmits, other.HandshakeRetransmits);
        Add(ref SessionsAccepted, other.SessionsAccepted);
        Add(ref SessionsRejected, other.SessionsRejected);
        Add(ref HandshakesCompleted, other.HandshakesCompleted);
        Add(ref AuthFailures, other.AuthFailures);
        Add(ref ReplayRejected, other.ReplayRejected);
        Add(ref WrongPhaseRejected, other.WrongPhaseRejected);
        Add(ref MalformedFrames, other.MalformedFrames);
        Add(ref ReorderSkipped, other.ReorderSkipped);
        Add(ref ReorderLateDelivered, other.ReorderLateDelivered);
        Add(ref FragmentsDropped, other.FragmentsDropped);
        Add(ref PolicyDropped, other.PolicyDropped);
        Add(ref KeepalivesSent, other.KeepalivesSent);
        Add(ref PathProbesSent, other.PathProbesSent);
        Add(ref PathReportsSent, other.PathReportsSent);
        Add(ref PathReportsReceived, other.PathReportsReceived);
        Add(ref CapacityRejected, other.CapacityRejected);
        Add(ref RefusedHandshakes, other.RefusedHandshakes);
        Add(ref StreamFramesSent, other.StreamFramesSent);
        Add(ref StreamFramesReceived, other.StreamFramesReceived);
        Add(ref CongestionDelayed, other.CongestionDelayed);
        Add(ref CongestionShed, other.CongestionShed);
        Add(ref CongestionQueueDropped, other.CongestionQueueDropped);
        Add(ref CongestionPathDropped, other.CongestionPathDropped);
    }

    public TransportCounters Snapshot() => new()
    {
        DatagramsSent = Read(ref DatagramsSent),
        DatagramsReceived = Read(ref DatagramsReceived),
        BytesSent = Read(ref BytesSent),
        BytesReceived = Read(ref BytesReceived),
        DataFramesSent = Read(ref DataFramesSent),
        DataFramesReceived = Read(ref DataFramesReceived),
        FragFramesSent = Read(ref FragFramesSent),
        FragFramesReceived = Read(ref FragFramesReceived),
        FragsReassembled = Read(ref FragsReassembled),
        ApplicationDatagramsReceived = Read(ref ApplicationDatagramsReceived),
        ApplicationDatagramsRebuilt = Read(ref ApplicationDatagramsRebuilt),
        PeerApplicationDatagramsSent = Read(ref PeerApplicationDatagramsSent),
        FecSourcesSent = Read(ref FecSourcesSent),
        FecRepairsSent = Read(ref FecRepairsSent),
        FecSourcesReceived = Read(ref FecSourcesReceived),
        FecRepairsReceived = Read(ref FecRepairsReceived),
        FecRecovered = Read(ref FecRecovered),
        FecFlushes = Read(ref FecFlushes),
        NacksSent = Read(ref NacksSent),
        NacksReceived = Read(ref NacksReceived),
        HarqRepairsSent = Read(ref HarqRepairsSent),
        HarqRequestsIgnored = Read(ref HarqRequestsIgnored),
        HandshakeInitiations = Read(ref HandshakeInitiations),
        HandshakeRetransmits = Read(ref HandshakeRetransmits),
        SessionsAccepted = Read(ref SessionsAccepted),
        SessionsRejected = Read(ref SessionsRejected),
        HandshakesCompleted = Read(ref HandshakesCompleted),
        AuthFailures = Read(ref AuthFailures),
        ReplayRejected = Read(ref ReplayRejected),
        WrongPhaseRejected = Read(ref WrongPhaseRejected),
        MalformedFrames = Read(ref MalformedFrames),
        ReorderSkipped = Read(ref ReorderSkipped),
        ReorderLateDelivered = Read(ref ReorderLateDelivered),
        FragmentsDropped = Read(ref FragmentsDropped),
        PolicyDropped = Read(ref PolicyDropped),
        KeepalivesSent = Read(ref KeepalivesSent),
        PathProbesSent = Read(ref PathProbesSent),
        PathReportsSent = Read(ref PathReportsSent),
        PathReportsReceived = Read(ref PathReportsReceived),
        CapacityRejected = Read(ref CapacityRejected),
        RefusedHandshakes = Read(ref RefusedHandshakes),
        StreamFramesSent = Read(ref StreamFramesSent),
        StreamFramesReceived = Read(ref StreamFramesReceived),
        CongestionDelayed = Read(ref CongestionDelayed),
        CongestionShed = Read(ref CongestionShed),
        CongestionQueueDropped = Read(ref CongestionQueueDropped),
        CongestionPathDropped = Read(ref CongestionPathDropped),
    };
}
