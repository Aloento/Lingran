using TsubasaSharp.TS1.Coding;
using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.TS1;

/// <summary>Lifecycle phase of a TS1 Flow (spec §6.2).</summary>
public enum FlowPhase
{
    OpenSent = 0,
    AcceptPending = 1,
    Established = 2,
    Closed = 3,
}

internal sealed class SendUnit
{
    public required int Length;
    public byte[]? Data;
    public bool Sent;
    public long FirstSentAtMs;
    public long LastSentAtMs;
    public int Transmissions;
    public bool Acked;
    public bool RetransmitQueued;
    // A gap report can expedite one retransmission per RTO cycle. Only the
    // RTO path re-arms it; repeating the same SACK must not consume the
    // retransmission budget once per report.
    public bool GapRetransmitUsed;
    // When this unit was first acknowledged and when this send attempt last
    // observed the flow's cumulative ACK evidence. Only ACKs newer than the
    // latter may infer another gap loss for this attempt.
    public long AckEvidenceVersion;
    public long LastGapEvidenceVersion;
}

internal sealed class MessageAssembly
{
    public required uint TotalLen;
    public required byte[] Buffer;
    public required byte[] Present;
    public int Covered;
    public long CreatedAtMs;
}

/// <summary>Common state and lifecycle surface of a TS1 Flow.</summary>
public abstract class Flow
{
    internal Flow(FabricSession session, uint flowId, FlowKind kind, bool isOpener, FlowReceiveParameters localRx, byte priority)
    {
        _session = session;
        FlowId = flowId;
        Kind = kind;
        _isOpener = isOpener;
        _localRx = localRx;
        _priority = priority;
    }

    public uint FlowId { get; }
    public FlowKind Kind { get; }
    public FlowPhase State => _state;
    public bool IsOpener => _isOpener;
    public byte Priority => _priority;
    public byte? PriorityGranted => _hasPriorityGranted ? _priorityGranted : null;
    public FlowReceiveParameters LocalReceiveParameters => _localRx;
    public FlowReceiveParameters? PeerReceiveParameters => _hasPeerRx ? _peerRx : null;
    public ushort? CloseReason => _closeReason;
    public bool ClosedByPeer => _closedByPeer;
    public bool ClosedNormally => _closedNormally;
    public bool LocalFinSent => _localFinSent;
    public bool PeerFinReceived => _peerFinReceived;
    public ulong FinalUnits => _finalUnits;
    public ulong FinalBytes => _finalBytes;
    public ulong PeerFinalUnits => _peerFinalUnits;
    public ulong PeerFinalBytes => _peerFinalBytes;

    /// <summary>Reliable transmit bytes still buffered for acknowledgement/credit (never payload contents).</summary>
    public long PendingSendBytes => _txBufferedBytes;

    /// <summary>Reliable units awaiting acknowledgement or credit.</summary>
    public int PendingSendUnits => _txUnits.Count;

    /// <summary>Whether new application data may be accepted for sending right now.</summary>
    public bool CanSendNew => _state == FlowPhase.Established && !_localFinSent && (_isOpener || _peerReady);

    /// <summary>Ends the sending direction (spec §6.3 T24 / §8.3).</summary>
    public abstract void Finish();

    /// <summary>Local application reset: sends one FLOW_RESET and closes the flow (T28).</summary>
    public void Reset(Ts1ErrorCode reason) => _session.LocalResetFlow(this, (ushort)reason);

    internal readonly FabricSession _session;
    internal FlowPhase _state;
    internal readonly bool _isOpener;
    internal FlowReceiveParameters _localRx;
    internal FlowReceiveParameters _peerRx;
    internal bool _hasPeerRx;
    internal byte _priority;
    internal byte _priorityGranted;
    internal long _ackEvidenceVersion;
    internal bool _hasPriorityGranted;
    internal byte[]? _openBody;
    internal byte[]? _acceptBody;
    internal FlowOpenRecord? _openRecord;
    internal FlowAcceptRecord? _acceptRecord;
    internal FlowRefuseRecord? _refuseRecord;
    internal readonly HashSet<ulong> _repairGeneratedBlocks = new();
    internal bool _everAccepted;
    internal bool _localFinSent;
    internal bool _localFinAcked;
    internal bool _peerFinReceived;
    internal bool _acceptReceived;
    internal bool _peerReady;
    internal bool _peersAcceptAcked;
    internal bool _finReceivedFlag;
    internal bool _closedByPeer;
    internal bool _closedNormally;
    internal ushort? _closeReason;
    internal uint _nextReportSeq;
    internal ulong _txRightBytes;
    internal ulong _txRightUnits;
    internal ulong _nextUnitSeq;
    internal ulong _txAllocatedBytes;
    internal ulong _txCreditUnit;
    internal ulong _txCreditBaseBytes;
    internal readonly Dictionary<ulong, SendUnit> _txUnits = new();
    internal long _txBufferedBytes;
    internal ulong _finalUnits;
    internal ulong _finalBytes;
    internal ulong _peerFinalUnits;
    internal ulong _peerFinalBytes;

    internal ulong _rxAckUnit;
    internal ulong _rxCreditUnit;
    internal ulong _rxCreditBytes;
    internal readonly Dictionary<ulong, byte[]> _rxReorder = new();
    internal readonly Dictionary<ulong, RepairBlockDecoder> _rxDecoders = new();
    internal readonly Dictionary<ulong, int> _rxKnownLens = new();
    internal ulong _rxWindowExtraBytes;
    internal ulong _rxWindowHighExclusive;
    internal long _rxBufferedBytes;
    internal long _rxRepairBytes;
    internal readonly Dictionary<ulong, long> _rxRepairBytesByBlock = new();
    // Metadata charged in addition to the payload counters above. These are
    // deterministic accounting weights, not estimates of exact CLR object size.
    internal long _rxChargeBytes;
    internal long _rxRepairChargeBytes;
    internal readonly Dictionary<ulong, long> _rxRepairChargeByBlock = new();
    internal ulong _rxHighestReceivedPlusOne;
    internal long _rxReceivedCount;
    internal long _rxReceivedBytesSum;

    internal readonly Queue<Ts1Record> _controlQueue = new();
    internal readonly Queue<Ts1Record> _dataQueue = new();
    internal FlowFinishRecord? _finishRecord;
    internal bool _finishDeferred;
    internal long _lastReportMs;
    internal long _lastActivityMs;
    internal ulong _lastReportedAck;
    internal ulong _lastReportedCredit;
    internal byte _lastReportedFlags;
    internal long _reportedCreditBytes;
    internal bool _reportPending;
    internal bool _hasAppliedReport;
    internal uint _lastReportSeq;
    // Cumulative ACKs cover every unit below ack_unit. Gap inference can only
    // become useful once a selective ACK range has acknowledged a higher unit.
    internal bool _txHasSackEvidence;
    internal ulong _lastAckUnit;
    internal ulong _lastCreditUnit;
    internal ulong _lastCreditBytes;
    internal byte _appliedReportFlags;
    internal ulong _txHighestSentPlusOne;
    internal int _rxReadOffset;

    internal long _openDeadlineMs;
    internal long _openNextMs;
    internal int _openRetries;
    internal bool _openTimerActive;
    internal long _acceptDeadlineMs;
    internal long _acceptNextMs;
    internal int _acceptRetries;
    internal bool _acceptTimerActive;
    internal long _finishDeadlineMs;
    internal long _finishNextMs;
    internal int _finishRetries;
    internal bool _finishTimerActive;
    internal long _bothFinAtMs = -1;

    internal readonly Dictionary<uint, MessageAssembly> _assemblies = new();
    internal long _assemblyBytes;
    internal readonly Queue<byte[]> _receivedMessages = new();
    internal long _receivedMessageBytes;
    internal readonly Dictionary<uint, long> _completedMessageIds = new();
    internal readonly Dictionary<uint, long> _deadMessageIds = new();
    internal int _unreliableTxQueuedMessages;
    internal long _unreliableTxQueuedBytes;
    internal uint _nextMessageId;
    internal long _unreliableFinishMessages;
    internal long _unreliableFinishBytes;
    internal bool _unreliableFinishCounted;
    internal bool _unreliableMessageIdExhausted;
    internal bool _finishRecordSent;
    internal bool _finReportPending;
    internal bool _finReportEmitted;
    internal FlowReportRecord? _finReportRecord;
    internal FlowResetRecord? _resetSentRecord;
    internal readonly HashSet<ulong> _txCovered = new();
    internal ulong _txHighestCoveredPlusOne;
    internal long _drainStartedAtMs = -1;
}

/// <summary>ReliableBytes: an ordered, backpressured byte stream carried in unit_seq units.</summary>
public sealed class ReliableBytesFlow : Flow
{
    internal ReliableBytesFlow(FabricSession session, uint flowId, bool isOpener, FlowReceiveParameters localRx, byte priority)
        : base(session, flowId, FlowKind.ReliableBytes, isOpener, localRx, priority)
    {
    }

    /// <summary>Accepts 0..data.Length bytes; only accepted bytes are assigned unit_seq (spec §9.2).</summary>
    public int Write(ReadOnlySpan<byte> data) => _session.WriteBytes(this, data);

    /// <summary>Copies readable ordered bytes; consuming units advances credit reported to the peer.</summary>
    public int Read(Span<byte> destination) => _session.ReadBytes(this, destination);

    /// <summary>Number of bytes currently readable without blocking.</summary>
    public int ReadableBytes => _session.GetReadableBytes(this);

    public override void Finish() => _session.LocalFinish(this);
}

/// <summary>ReliableIpPackets: each unit is exactly one complete IPv4 or IPv6 packet.</summary>
public sealed class ReliableIpPacketsFlow : Flow
{
    internal ReliableIpPacketsFlow(FabricSession session, uint flowId, bool isOpener, FlowReceiveParameters localRx, byte priority)
        : base(session, flowId, FlowKind.ReliableIpPackets, isOpener, localRx, priority)
    {
    }

    /// <summary>Admission-before-accept: returns false (no seq allocated) when the packet is invalid, oversize, or has no credit/buffer.</summary>
    public bool TrySendPacket(ReadOnlySpan<byte> ipPacket) => _session.TrySendIpPacket(this, ipPacket);

    /// <summary>Takes the next in-order IP packet; returns false when none is ready.</summary>
    public bool TryReceivePacket(out byte[]? ipPacket) => _session.TryReceiveIpPacket(this, out ipPacket);

    public override void Finish() => _session.LocalFinish(this);
}

/// <summary>UnreliableMessages: boundary-preserving messages split into DATA_MESSAGE fragments; no retransmission.</summary>
public sealed class UnreliableMessageFlow : Flow
{
    internal UnreliableMessageFlow(FabricSession session, uint flowId, bool isOpener, FlowReceiveParameters localRx, byte priority)
        : base(session, flowId, FlowKind.UnreliableMessages, isOpener, localRx, priority)
    {
    }

    /// <summary>Queues one whole message or drops it whole; returns false on oversize, no credit-window, or full queue.</summary>
    public bool TrySendMessage(ReadOnlySpan<byte> message) => _session.TrySendMessage(this, message);

    /// <summary>Takes the next complete assembled message; returns false when none is ready.</summary>
    public bool TryReceiveMessage(out byte[]? message) => _session.TryReceiveMessage(this, out message);

    public override void Finish() => _session.LocalFinish(this);
}

internal static class IpPacketRules
{
    /// <summary>Length and version checks from spec §7.2 (checksums are intentionally not checked).</summary>
    public static bool IsValidPacket(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 20)
        {
            return false;
        }

        int version = packet[0] >> 4;
        if (version == 4)
        {
            int ihl = packet[0] & 0x0F;
            if (ihl < 5 || ihl * 4 > packet.Length)
            {
                return false;
            }

            return (packet[2] << 8 | packet[3]) == packet.Length;
        }

        if (version == 6)
        {
            if (packet.Length < 40)
            {
                return false;
            }

            int payloadLength = packet[4] << 8 | packet[5];
            return payloadLength != 0 && payloadLength + 40 == packet.Length;
        }

        return false;
    }
}
