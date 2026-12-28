using System.Net;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit;

/// <summary>Limits and deadlines for one <see cref="UdpExitService"/> instance.</summary>
public sealed class UdpExitServiceOptions
{
    /// <summary>Maximum number of admitted flows handled concurrently. Further pending flows are refused with TS1 Busy.</summary>
    public int MaxConcurrentFlows { get; init; } = 64;

    /// <summary>Maximum UDP payload in either direction. May not exceed the 65507-byte protocol bound.</summary>
    public int MaxDatagramPayloadBytes { get; init; } = UdpExitProtocol.MaxDatagramPayloadBytes;

    /// <summary>Maximum destination-to-client datagrams queued on one flow. A full queue drops the newly received datagram.</summary>
    public int MaxPendingDatagramsPerFlow { get; init; } = 16;

    /// <summary>Deadline from acceptance until the first valid OPEN message is decoded.</summary>
    public TimeSpan OpenTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Deadline for the injected authorizer to return a decision. A timeout is denial.</summary>
    public TimeSpan AuthorizationTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Deadline for the injected connector to create and connect the upstream UDP socket.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Maximum time with no valid traffic in either direction before the flow is terminated.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>Maximum total lifetime of an open association before it is terminated.</summary>
    public TimeSpan MaxFlowLifetime { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Bound for the final queued receive check at the open deadline, sending a terminal status, finishing the flow, resetting it and draining relay tasks.</summary>
    public TimeSpan CleanupTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Poll interval used when TS1 has no queued message and the clock watchdog is sleeping.</summary>
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromMilliseconds(5);

    internal void Validate()
    {
        if (MaxConcurrentFlows is < 1 or > 4096)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows), "MaxConcurrentFlows must be between 1 and 4096.");
        if (MaxDatagramPayloadBytes is < 1 or > UdpExitProtocol.MaxDatagramPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(MaxDatagramPayloadBytes), "MaxDatagramPayloadBytes must be between 1 and 65507.");
        if (MaxPendingDatagramsPerFlow is < 1 or > 1024)
            throw new ArgumentOutOfRangeException(nameof(MaxPendingDatagramsPerFlow), "MaxPendingDatagramsPerFlow must be between 1 and 1024.");
        if (OpenTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(OpenTimeout), "OpenTimeout must be positive.");
        if (AuthorizationTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(AuthorizationTimeout), "AuthorizationTimeout must be positive.");
        if (ConnectTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(ConnectTimeout), "ConnectTimeout must be positive.");
        if (IdleTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(IdleTimeout), "IdleTimeout must be positive.");
        if (MaxFlowLifetime <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(MaxFlowLifetime), "MaxFlowLifetime must be positive.");
        if (CleanupTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(CleanupTimeout), "CleanupTimeout must be positive.");
        if (PollInterval <= TimeSpan.Zero || PollInterval > TimeSpan.FromSeconds(1))
            throw new ArgumentOutOfRangeException(nameof(PollInterval), "PollInterval must be positive and at most one second.");
    }
}

/// <summary>Snapshot of a <see cref="UdpExitService"/> instance counters. Counters are best-effort observability, not delivery guarantees.</summary>
public sealed record UdpExitServiceStatistics
{
    internal UdpExitServiceStatistics(
        long acceptedFlows,
        long refusedFlows,
        long rejectedFlows,
        long completedFlows,
        int activeFlows,
        long datagramsToDestination,
        long datagramsFromDestination,
        long droppedDatagrams)
    {
        AcceptedFlows = acceptedFlows;
        RefusedFlows = refusedFlows;
        RejectedFlows = rejectedFlows;
        CompletedFlows = completedFlows;
        ActiveFlows = activeFlows;
        DatagramsToDestination = datagramsToDestination;
        DatagramsFromDestination = datagramsFromDestination;
        DroppedDatagrams = droppedDatagrams;
    }

    /// <summary>UnreliableMessages flows accepted from the session with usable receive parameters and handed to the service.</summary>
    public long AcceptedFlows { get; }

    /// <summary>Pending flows refused before acceptance because the concurrent-flow bound was reached.</summary>
    public long RefusedFlows { get; }

    /// <summary>Flows accepted from the session but reset before opening: wrong kind or receive limits too small for the wire.</summary>
    public long RejectedFlows { get; }

    /// <summary>Admitted flows whose handler has finished cleanup.</summary>
    public long CompletedFlows { get; }

    /// <summary>Admitted flows that are currently being handled.</summary>
    public int ActiveFlows { get; }

    /// <summary>DATA payloads for which the connector's SendAsync completed successfully. UDP delivery is not implied.</summary>
    public long DatagramsToDestination { get; }

    /// <summary>DATA payloads accepted by TS1 TrySendMessageAsync for delivery to the client. Client receipt is not implied.</summary>
    public long DatagramsFromDestination { get; }

    /// <summary>DATA datagrams dropped because a bounded queue was full or TS1 TrySendMessageAsync returned false.</summary>
    public long DroppedDatagrams { get; }
}

/// <summary>Details supplied to a UDP exit destination authorizer. Denial is the default.</summary>
public sealed record UdpExitAuthorizationContext
{
    /// <summary>Creates an authorization context for one decoded OPEN message.</summary>
    /// <param name="flowId">The TS1 inbound flow identifier.</param>
    /// <param name="request">The decoded numeric UDP destination.</param>
    /// <param name="session">The admitted session that owns the flow.</param>
    public UdpExitAuthorizationContext(uint flowId, UdpExitRequest request, Ts1Session session)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);
        FlowId = flowId;
        Request = request;
        Session = session;
    }

    /// <summary>The TS1 inbound flow identifier.</summary>
    public uint FlowId { get; }

    /// <summary>The decoded numeric UDP destination.</summary>
    public UdpExitRequest Request { get; }

    /// <summary>The admitted session that owns the flow.</summary>
    public Ts1Session Session { get; }
}

/// <summary>Policy hook that must explicitly allow each numeric UDP destination before any connector call.</summary>
public interface IUdpExitAuthorizer
{
    /// <summary>Returns true only when the exit may open a UDP association to the supplied destination.</summary>
    /// <param name="context">The flow, destination and session being authorized.</param>
    /// <param name="cancellationToken">Cancels the authorization wait when the service is stopping or its authorization deadline fires.</param>
    ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default);
}

/// <summary>An explicit deny-all authorizer for callers that want a fail-closed default instance.</summary>
public sealed class DenyAllUdpExitAuthorizer : IUdpExitAuthorizer
{
    private DenyAllUdpExitAuthorizer()
    {
    }

    /// <summary>The shared deny-all authorizer.</summary>
    public static DenyAllUdpExitAuthorizer Instance { get; } = new();

    /// <inheritdoc />
    public ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(false);
    }
}

/// <summary>Factory for the upstream UDP socket association used by an exit flow.</summary>
public interface IUdpExitConnector
{
    /// <summary>Creates and connects one UDP socket association for the authorized numeric destination, or throws to report failure.</summary>
    /// <param name="request">The authorized numeric UDP destination.</param>
    /// <param name="cancellationToken">Cancels the bounded connect attempt.</param>
    ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default);
}

/// <summary>The outcome of receiving one datagram from an <see cref="IUdpExitConnection"/>.</summary>
/// <param name="Length">The number of bytes placed in the caller's buffer; zero is also a valid empty datagram.</param>
/// <param name="Oversized">True when a datagram was discarded because the caller's buffer was too small; in that case Length is zero.</param>
public readonly record struct UdpExitReceiveResult(int Length, bool Oversized);

/// <summary>The connected upstream UDP association produced by an <see cref="IUdpExitConnector"/>.</summary>
public interface IUdpExitConnection : IAsyncDisposable
{
    /// <summary>The server-side socket endpoint after the OS chose the source address and port for this flow.</summary>
    EndPoint LocalEndPoint { get; }

    /// <summary>Sends one complete datagram; the implementation must not split, concatenate or retry it.</summary>
    /// <param name="datagram">The complete UDP payload to send.</param>
    /// <param name="cancellationToken">Cancels the pending send during teardown.</param>
    /// <returns>A task that completes when the datagram was handed to the operating system.</returns>
    ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default);

    /// <summary>Receives one datagram, preserving its boundary. An oversized datagram is reported via <see cref="UdpExitReceiveResult.Oversized"/> rather than as a crash.</summary>
    /// <param name="buffer">Destination for one UDP payload.</param>
    /// <param name="cancellationToken">Cancels the pending receive during teardown.</param>
    /// <returns>One datagram length, or the oversized marker.</returns>
    ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default);
}
