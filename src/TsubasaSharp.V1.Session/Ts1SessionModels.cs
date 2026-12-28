using System.Collections.ObjectModel;
using TsubasaSharp.TS1;

namespace TsubasaSharp.V1.Session;

/// <summary>An immutable, point-in-time view of a bound TS1 session.</summary>
public sealed record Ts1SessionStatus
{
    public required long SessionId { get; init; }
    public required Ts1CarrierKind CarrierKind { get; init; }
    public required int Mps { get; init; }
    public required bool IsClosed { get; init; }
    public required bool ClosedByPeer { get; init; }
    public required bool ClosedByCarrier { get; init; }
    public required bool ClosedLocally { get; init; }
    public required ushort? CloseCode { get; init; }
    public required Ts1CarrierClosure? CarrierClosure { get; init; }
    public required long PendingSendBytes { get; init; }
    public required int PendingSendUnits { get; init; }
    public required bool HasOutboundBacklog { get; init; }
    public required int PendingAcceptCount { get; init; }
    public required int TxAllowanceBytes { get; init; }
    public required long ProgressSequence { get; init; }
}
