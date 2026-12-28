using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.V1.Session;

/// <summary>A flow handle bound to one serialized TS1 session actor.</summary>
public sealed class Ts1Flow
{
    private readonly Ts1Session _session;
    private readonly Flow _flow;
    private readonly TaskCompletionSource<bool> _established =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<bool> _closed =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _phase;
    private int _closeCode = -1;
    private int _closedByPeer;
    private int _closedNormally;
    private int _localFinSent;
    private int _peerFinReceived;
    private int _canSendNew;
    private int _pendingSendUnits;
    private long _pendingSendBytes;
    private int _readableBytes;
    private ulong _finalUnits;
    private ulong _finalBytes;
    private ulong _peerFinalUnits;
    private ulong _peerFinalBytes;
    private byte? _priorityGranted;
    private FlowReceiveParameters? _peerReceiveParameters;
    private int _closedNotified;

    internal Ts1Flow(Ts1Session session, Flow flow)
    {
        _session = session;
        _flow = flow;
        FlowId = flow.FlowId;
        Kind = flow.Kind;
        IsOpener = flow.IsOpener;
        Priority = flow.Priority;
        LocalReceiveParameters = flow.LocalReceiveParameters;
        Refresh();
    }

    public uint FlowId { get; }
    public FlowKind Kind { get; }
    public bool IsOpener { get; }
    public byte Priority { get; }
    public FlowReceiveParameters LocalReceiveParameters { get; }
    public FlowPhase State => (FlowPhase)Volatile.Read(ref _phase);
    public bool IsClosed => State == FlowPhase.Closed;
    public FlowReceiveParameters? PeerReceiveParameters => _peerReceiveParameters;
    public byte? PriorityGranted => _priorityGranted;
    public ushort? CloseReason
    {
        get
        {
            int code = Volatile.Read(ref _closeCode);
            return code < 0 ? null : (ushort)code;
        }
    }

    public bool ClosedByPeer => Volatile.Read(ref _closedByPeer) != 0;
    public bool ClosedNormally => Volatile.Read(ref _closedNormally) != 0;
    public bool LocalFinSent => Volatile.Read(ref _localFinSent) != 0;
    public bool PeerFinReceived => Volatile.Read(ref _peerFinReceived) != 0;
    public bool CanSendNew => Volatile.Read(ref _canSendNew) != 0;
    public long PendingSendBytes => Volatile.Read(ref _pendingSendBytes);
    public int PendingSendUnits => Volatile.Read(ref _pendingSendUnits);
    public int ReadableBytes => Volatile.Read(ref _readableBytes);
    public ulong FinalUnits => _finalUnits;
    public ulong FinalBytes => _finalBytes;
    public ulong PeerFinalUnits => _peerFinalUnits;
    public ulong PeerFinalBytes => _peerFinalBytes;

    internal Flow Core => _flow;

    public Task WaitUntilEstablishedAsync(CancellationToken cancellationToken = default) =>
        _established.Task.WaitAsync(cancellationToken);

    public Task WaitUntilClosedAsync(CancellationToken cancellationToken = default) =>
        _closed.Task.WaitAsync(cancellationToken);

    public Task<int> WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
        _session.WriteBytesAsync(this, data, cancellationToken);

    public Task<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        _session.ReadBytesAsync(this, buffer, cancellationToken);

    public Task<bool> TrySendPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) =>
        _session.TrySendPacketAsync(this, packet, cancellationToken);

    public Task<byte[]?> ReceivePacketAsync(CancellationToken cancellationToken = default) =>
        _session.ReceivePacketAsync(this, cancellationToken);

    public Task<bool> TrySendMessageAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default) =>
        _session.TrySendMessageAsync(this, message, cancellationToken);

    public Task<byte[]?> ReceiveMessageAsync(CancellationToken cancellationToken = default) =>
        _session.ReceiveMessageAsync(this, cancellationToken);

    public Task FinishAsync(CancellationToken cancellationToken = default) =>
        _session.FinishFlowAsync(this, cancellationToken);

    public Task ResetAsync(Ts1ErrorCode reason = Ts1ErrorCode.Cancelled, CancellationToken cancellationToken = default) =>
        _session.ResetFlowAsync(this, reason, cancellationToken);

    internal void Refresh()
    {
        if (Volatile.Read(ref _closedNotified) != 0)
        {
            return;
        }

        FlowPhase phase = _flow.State;
        _peerReceiveParameters = _flow.PeerReceiveParameters;
        _priorityGranted = _flow.PriorityGranted;
        Volatile.Write(ref _localFinSent, _flow.LocalFinSent ? 1 : 0);
        // A reader needs the FIN byte count before it observes PeerFinReceived=true.
        // Publish the final counters first so grace handshakes and EOF checks see a consistent pair.
        Volatile.Write(ref _peerFinalUnits, _flow.PeerFinalUnits);
        Volatile.Write(ref _peerFinalBytes, _flow.PeerFinalBytes);
        Volatile.Write(ref _peerFinReceived, _flow.PeerFinReceived ? 1 : 0);
        Volatile.Write(ref _canSendNew, _flow.CanSendNew ? 1 : 0);
        Volatile.Write(ref _pendingSendBytes, _flow.PendingSendBytes);
        Volatile.Write(ref _pendingSendUnits, _flow.PendingSendUnits);
        Volatile.Write(ref _readableBytes, _flow is ReliableBytesFlow reliable ? reliable.ReadableBytes : 0);

        if (phase == FlowPhase.Closed)
        {
            Volatile.Write(ref _closedByPeer, _flow.ClosedByPeer ? 1 : 0);
            Volatile.Write(ref _closedNormally, _flow.ClosedNormally ? 1 : 0);
            Volatile.Write(ref _closeCode, _flow.CloseReason is ushort code ? code : -1);
            _finalUnits = _flow.FinalUnits;
            _finalBytes = _flow.FinalBytes;
            _peerFinalUnits = _flow.PeerFinalUnits;
            _peerFinalBytes = _flow.PeerFinalBytes;
            Volatile.Write(ref _canSendNew, 0);
            Volatile.Write(ref _pendingSendBytes, 0L);
            Volatile.Write(ref _pendingSendUnits, 0);
            Volatile.Write(ref _phase, (int)FlowPhase.Closed);
            if (Interlocked.Exchange(ref _closedNotified, 1) == 0)
            {
                if (!_established.Task.IsCompleted)
                {
                    _established.TrySetException(CreateClosedException());
                }

                _closed.TrySetResult(true);
            }

            return;
        }

        Volatile.Write(ref _phase, (int)phase);
        if (phase == FlowPhase.Established)
        {
            _established.TrySetResult(true);
        }
    }

    internal Ts1SessionException CreateClosedException()
    {
        ushort code = _flow.CloseReason ?? (ushort)Ts1ErrorCode.NoError;
        return Ts1SessionException.ForFlowClose(FlowId, code, ClosedByPeer);
    }

    internal ReliableBytesFlow RequireReliableBytes() =>
        _flow as ReliableBytesFlow ?? throw WrongKind("reliable-bytes");

    internal ReliableIpPacketsFlow RequireReliableIpPackets() =>
        _flow as ReliableIpPacketsFlow ?? throw WrongKind("reliable-ip-packets");

    internal UnreliableMessageFlow RequireUnreliableMessages() =>
        _flow as UnreliableMessageFlow ?? throw WrongKind("unreliable-messages");

    private Ts1SessionException WrongKind(string expected) =>
        new(Ts1SessionErrorKind.InvalidArgument,
            $"Flow {FlowId} is {Kind}; it is not a {expected} flow.",
            flowId: FlowId);
}
