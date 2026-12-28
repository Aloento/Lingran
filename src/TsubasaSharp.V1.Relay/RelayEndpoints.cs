using TsubasaSharp.V1.Identity;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Relay;

/// <summary>The fixed next-hop selection inputs. The node id comes only from configured topology.</summary>
public sealed record RelayNextHopRequest(
    RelayNodeId LocalNodeId,
    RelayNodeId NextHopId,
    RelayRouteId RouteId);

/// <summary>
/// Host-supplied mapping from a configured next-hop node id to an authenticated TS1 session.
/// Implementations must not select an address or session from envelope-controlled payload. The connector
/// owns session lifetime and may share a session; this relay opens a fresh flow per admitted request.
/// Returning null means the configured next hop is unavailable; exceptions are treated as failure.
/// </summary>
public interface IRelayNextHopConnector
{
    /// <summary>Returns an authenticated session for the configured next hop, or null when unavailable.</summary>
    ValueTask<Ts1Session?> GetSessionAsync(RelayNextHopRequest request, CancellationToken cancellationToken);
}

/// <summary>
/// Host-supplied final-destination handler. It receives only the inbound flow after its relay
/// envelope has been consumed, plus the local validation context. The handler owns reading the
/// remaining payload, writing responses and signalling FIN. It must fully drain the request before
/// completing; returning early does not make an undrained flow normal.
/// </summary>
public interface IRelayTerminalHandler
{
    /// <summary>Handles a fully authenticated and authorized terminal-hop flow.</summary>
    ValueTask HandleAsync(RelayTerminalContext context, CancellationToken cancellationToken);
}

/// <summary>Trusted context and payload stream presented to a terminal handler.</summary>
public sealed class RelayTerminalContext
{
    internal RelayTerminalContext(
        RelayNodeId localNodeId,
        RelayEnvelope envelope,
        RelayRoutePlan plan,
        RelayAuthenticatedPrincipal principal,
        Ts1Flow flow)
    {
        LocalNodeId = localNodeId;
        Envelope = envelope;
        Plan = plan;
        Principal = principal;
        Flow = flow;
    }

    /// <summary>The terminal node that accepted this request.</summary>
    public RelayNodeId LocalNodeId { get; }

    /// <summary>The validated envelope. It contains route metadata and is visible to every hop.</summary>
    public RelayEnvelope Envelope { get; }

    /// <summary>The local terminal plan.</summary>
    public RelayRoutePlan Plan { get; }

    /// <summary>The host-verified principal for this hop.</summary>
    public RelayAuthenticatedPrincipal Principal { get; }

    /// <summary>The TS1 ReliableBytes flow positioned immediately after the 176-byte envelope header.</summary>
    public Ts1Flow Flow { get; }

    /// <summary>The number of flow bytes already consumed as the relay envelope.</summary>
    public int HeaderBytesConsumed => RelayEnvelope.HeaderLength;
}
