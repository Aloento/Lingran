using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.V1.Session;

/// <summary>A pending inbound TS1 flow and its wire-level kind.</summary>
public readonly record struct Ts1PendingFlow(uint FlowId, FlowKind Kind);
