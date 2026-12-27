using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.TS1;

/// <summary>Payload-free outcome notice for a flow that left the live table.</summary>
public readonly record struct Ts1FlowClosedInfo(
    uint FlowId,
    FlowKind Kind,
    bool ClosedNormally,
    bool ClosedByPeer,
    ushort CloseReason,
    bool EverAccepted);
