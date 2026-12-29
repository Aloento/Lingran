using TsubasaSharp.Session;

namespace TsubasaSharp.Exit;

/// <summary>Limits and deadlines for one <see cref="TcpExitService"/> instance.</summary>
public sealed class TcpExitServiceOptions
{
    /// <summary>Maximum number of admitted exit flows handled concurrently. Further pending flows are refused.</summary>
    public int MaxConcurrentFlows { get; init; } = 64;

    /// <summary>Deadline for reading the complete TcpExit request header from a newly accepted flow.</summary>
    public TimeSpan HeaderReadTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Deadline for the injected connector to establish the destination connection.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Bounded time allowed for graceful status delivery and flow/socket teardown.</summary>
    public TimeSpan CleanupTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Size of each per-flow relay buffer. Two buffers are rented per active relay.</summary>
    public int StreamBufferSize { get; init; } = 16 * 1024;

    /// <summary>Poll interval used when reliable-bytes windows or the session offer no immediate progress.</summary>
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromMilliseconds(5);

    internal void Validate()
    {
        if (MaxConcurrentFlows is < 1 or > 4096)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows), "MaxConcurrentFlows must be between 1 and 4096.");
        if (HeaderReadTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(HeaderReadTimeout), "HeaderReadTimeout must be positive.");
        if (ConnectTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(ConnectTimeout), "ConnectTimeout must be positive.");
        if (CleanupTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(CleanupTimeout), "CleanupTimeout must be positive.");
        if (StreamBufferSize is < 512 or > 1048576)
            throw new ArgumentOutOfRangeException(nameof(StreamBufferSize), "StreamBufferSize must be between 512 and 1048576 bytes.");
        if (PollInterval <= TimeSpan.Zero || PollInterval > TimeSpan.FromSeconds(1))
            throw new ArgumentOutOfRangeException(nameof(PollInterval), "PollInterval must be positive and at most one second.");
    }
}

/// <summary>Snapshot of a <see cref="TcpExitService"/> instance counters.</summary>
public sealed record TcpExitServiceStatistics
{
    internal TcpExitServiceStatistics(long acceptedFlows, long refusedFlows, long completedFlows, int activeFlows)
    {
        AcceptedFlows = acceptedFlows;
        RefusedFlows = refusedFlows;
        CompletedFlows = completedFlows;
        ActiveFlows = activeFlows;
    }

    /// <summary>Flows accepted from the session and handed to the service.</summary>
    public long AcceptedFlows { get; }

    /// <summary>Pending flows refused because the concurrent-flow bound was reached.</summary>
    public long RefusedFlows { get; }

    /// <summary>Admitted flows whose handler has finished cleanup.</summary>
    public long CompletedFlows { get; }

    /// <summary>Admitted flows that are currently being handled.</summary>
    public int ActiveFlows { get; }
}

/// <summary>Details supplied to an exit destination authorizer. Denial is the default.</summary>
public sealed record TcpExitAuthorizationContext
{
    /// <summary>Creates an authorization context for one accepted flow request.</summary>
    /// <param name="flowId">The TS1 inbound flow identifier.</param>
    /// <param name="request">The decoded numeric TCP destination.</param>
    /// <param name="session">The admitted session that owns the flow.</param>
    public TcpExitAuthorizationContext(uint flowId, TcpExitRequest request, Ts1Session session)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);
        FlowId = flowId;
        Request = request;
        Session = session;
    }

    /// <summary>
    /// Creates an authorization context for one accepted QUIC-STREAM/1 flow request that is not
    /// owned by a TS1 session. The destination, flow identifier and default-deny rules are the same.
    /// </summary>
    /// <param name="flowId">The QUIC bidirectionally initiated stream identifier.</param>
    /// <param name="request">The decoded numeric TCP destination.</param>
    public TcpExitAuthorizationContext(uint flowId, TcpExitRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        FlowId = flowId;
        Request = request;
    }

    /// <summary>The TS1 inbound flow identifier.</summary>
    public uint FlowId { get; }

    /// <summary>The decoded numeric TCP destination.</summary>
    public TcpExitRequest Request { get; }

    /// <summary>The admitted TS1 session that owns the flow, or null for a QUIC-STREAM/1 flow.</summary>
    public Ts1Session? Session { get; }
}

/// <summary>Policy hook that must explicitly allow each numeric destination before any connector call.</summary>
public interface ITcpExitAuthorizer
{
    /// <summary>Returns true only when the exit may connect to the supplied destination.</summary>
    /// <param name="context">The flow, destination and session being authorized.</param>
    /// <param name="cancellationToken">Cancels the authorization wait when the service is stopping.</param>
    ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default);
}

/// <summary>An explicit deny-all authorizer for callers that want a fail-closed default instance.</summary>
public sealed class DenyAllTcpExitAuthorizer : ITcpExitAuthorizer
{
    private DenyAllTcpExitAuthorizer()
    {
    }

    /// <summary>The shared deny-all authorizer.</summary>
    public static DenyAllTcpExitAuthorizer Instance { get; } = new();

    /// <inheritdoc />
    public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(false);
    }
}

/// <summary>Factory for the upstream TCP connection used by an exit flow.</summary>
public interface ITcpExitConnector
{
    /// <summary>Connects to the authorized numeric destination or throws to report a failure.</summary>
    /// <param name="request">The authorized numeric destination.</param>
    /// <param name="cancellationToken">Cancels the bounded connect attempt.</param>
    ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default);
}

/// <summary>The upstream byte-stream connection produced by an <see cref="ITcpExitConnector"/>.</summary>
public interface ITcpExitConnection : IAsyncDisposable
{
    /// <summary>Reads available upstream bytes, returning zero only at the upstream end of stream.</summary>
    /// <param name="buffer">Destination for read bytes.</param>
    /// <param name="cancellationToken">Cancels the pending read during teardown.</param>
    ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default);

    /// <summary>Writes as many bytes as the upstream connection accepts at once.</summary>
    /// <param name="buffer">Bytes to write.</param>
    /// <param name="cancellationToken">Cancels the pending write during teardown.</param>
    ValueTask<int> WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default);

    /// <summary>Half-closes the upstream write direction while leaving upstream-to-client reads available.</summary>
    /// <param name="cancellationToken">Cancels the half-close request.</param>
    ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default);
}
