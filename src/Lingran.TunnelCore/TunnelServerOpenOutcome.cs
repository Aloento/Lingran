using Lingran.Exit;

namespace Lingran.TunnelCore;

/// <summary>Server callback that opens a flow after the mux validated the OPEN frame payload.</summary>
public delegate ValueTask<TunnelServerOpenOutcome> TunnelServerOpenHandler(
    TunnelFlow flow, uint flowId, TcpExitRequest request);

/// <summary>Server callback that opens one envelope-tagged UDP association or ICMP echo flow.</summary>
public delegate ValueTask<TunnelServerOpenOutcome> TunnelServerEnvelopeOpenHandler(
    TunnelFlow flow, uint flowId, TunnelFlowOpenRequest request);

/// <summary>
/// Result of an exit admission attempt. Success carries the relay callback that owns the upstream connection;
/// every non-Success status is sent as an OpenResult and never starts a relay. <see cref="ReleaseAsync"/> is
/// idempotent and releases the upstream connection if the OpenResult or initial window update cannot be delivered
/// or if the relay could not start.
/// </summary>
public sealed class TunnelServerOpenOutcome
{
    public TunnelServerOpenOutcome(
        TcpExitStatus status,
        Func<TunnelFlow, CancellationToken, Task>? relayAsync = null,
        Func<ValueTask>? releaseAsync = null)
    {
        Status = status;
        RelayAsync = relayAsync;
        ReleaseAsync = releaseAsync;
    }

    public TcpExitStatus Status { get; }
    public Func<TunnelFlow, CancellationToken, Task>? RelayAsync { get; }
    public Func<ValueTask>? ReleaseAsync { get; }

    public static TunnelServerOpenOutcome Rejected(TcpExitStatus status) => new(status);
}
