using TsubasaSharp.TS1.Wire;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Relay;

/// <summary>Bounds and cadence for one relay node. All limits are configured by the operator.</summary>
public sealed record RelayHopNodeOptions
{
    /// <summary>Maximum simultaneously admitted inbound flows across this node. Range 1..4096; default 64.</summary>
    public int MaxConcurrentFlows { get; init; } = 64;

    /// <summary>Size of each directional pump's only buffer. Range 512..65536; default 16384.</summary>
    public int BufferSize { get; init; } = 16 * 1024;

    /// <summary>Polling delay used when TS1 reports no immediate progress. Range (0, 1s]; default 5ms.</summary>
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromMilliseconds(5);

    /// <summary>Maximum time to receive the 176-byte envelope after an accepted flow. Range (0, 5min]; default 10s.</summary>
    public TimeSpan HeaderTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Maximum time cleanup waits for each reset/join. Range (0, 1min]; default 5s.</summary>
    public TimeSpan CleanupTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Validates every configured bound.</summary>
    public void Validate()
    {
        if (MaxConcurrentFlows is < 1 or > 4096)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows), "MaxConcurrentFlows must be between 1 and 4096.");
        }

        if (BufferSize is < 512 or > 65536)
        {
            throw new ArgumentOutOfRangeException(nameof(BufferSize), "BufferSize must be between 512 and 65536.");
        }

        if (PollInterval <= TimeSpan.Zero || PollInterval > TimeSpan.FromSeconds(1))
        {
            throw new ArgumentOutOfRangeException(nameof(PollInterval), "PollInterval must be greater than zero and at most one second.");
        }

        if (HeaderTimeout <= TimeSpan.Zero || HeaderTimeout > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentOutOfRangeException(nameof(HeaderTimeout), "HeaderTimeout must be greater than zero and at most five minutes.");
        }

        if (CleanupTimeout <= TimeSpan.Zero || CleanupTimeout > TimeSpan.FromMinutes(1))
        {
            throw new ArgumentOutOfRangeException(nameof(CleanupTimeout), "CleanupTimeout must be greater than zero and at most one minute.");
        }
    }
}

/// <summary>Point-in-time relay node counters. ActiveFlows is the number of flow slots currently reserved.</summary>
public sealed record RelayNodeStatistics(
    long AcceptedFlows,
    long CompletedFlows,
    long RejectedFlows,
    long FailedFlows,
    long ActiveFlows);

/// <summary>Classifies one handled flow without exposing raw packet contents.</summary>
public enum RelayFlowOutcomeKind
{
    /// <summary>The relay path ended with both directions drained and FIN propagated (or terminal handler completed).</summary>
    Completed = 0,
    /// <summary>The inbound flow was not ReliableBytes and was refused with NotSupported.</summary>
    UnsupportedFlowKind = 1,
    /// <summary>The host injected no positive peer authentication result.</summary>
    Unauthenticated = 2,
    /// <summary>The peer authenticator threw or returned an invalid result.</summary>
    AuthenticationError = 3,
    /// <summary>The fixed envelope was malformed, prematurely ended, or contained invalid metadata.</summary>
    InvalidEnvelope = 4,
    /// <summary>The route identifier has no compiled local whitelist entry.</summary>
    UnknownRoute = 5,
    /// <summary>The hop, remaining suffix, or final route shape does not match the compiled local plan.</summary>
    RouteMismatch = 6,
    /// <summary>The local authorizer did not permit the authenticated request.</summary>
    AuthorizationDenied = 7,
    /// <summary>The local authorizer threw or returned no decision.</summary>
    AuthorizationError = 8,
    /// <summary>The configured next hop connector supplied no session.</summary>
    NextHopUnavailable = 9,
    /// <summary>The configured next-hop session could not open or establish a new ReliableBytes flow.</summary>
    NextHopOpenFailed = 10,
    /// <summary>Writing the forwarded envelope to the next hop failed.</summary>
    NextHopWriteFailed = 11,
    /// <summary>The downstream (next-hop) direction failed, reset, or closed abnormally.</summary>
    DownstreamFailed = 12,
    /// <summary>The upstream (inbound peer) direction failed, reset, or closed abnormally.</summary>
    UpstreamFailed = 13,
    /// <summary>The injected terminal handler failed or left an abnormal flow.</summary>
    TerminalFailed = 14,
    /// <summary>The envelope was not received within HeaderTimeout (or the flow did not establish promptly).</summary>
    TimedOut = 15,
    /// <summary>The caller cancelled service or flow handling; both legs were reset.</summary>
    Cancelled = 16,
    /// <summary>An unexpected local exception occurred; both legs were cleaned up.</summary>
    InternalError = 17,
}

/// <summary>The typed result of handling one accepted inbound flow.</summary>
public sealed record RelayFlowOutcome(RelayFlowOutcomeKind Kind, string? Detail = null)
{
    /// <summary>True only for a clean completion.</summary>
    public bool IsSuccess => Kind == RelayFlowOutcomeKind.Completed;
}

/// <summary>
/// A single-hop TS1 relay node. It accepts only TS1 ReliableBytes flows, authenticates each flow
/// through the injected transport authenticator, validates the fixed relay envelope against the
/// compiled local whitelist, authorizes through the injected per-hop policy, and then either hands
/// the payload to the injected terminal handler or forwards envelope plus payload on a fresh flow of
/// the configured next-hop session. No untrusted value selects an address, session, or fallback.
/// </summary>
public sealed class RelayHopNode
{
    private static readonly RelayFlowOutcome CompletedOutcome = new(RelayFlowOutcomeKind.Completed);

    private readonly RelayTopology _topology;
    private readonly IRelayPeerAuthenticator _peerAuthenticator;
    private readonly IRelayHopAuthorizer _authorizer;
    private readonly IRelayNextHopConnector _nextHopConnector;
    private readonly IRelayTerminalHandler _terminalHandler;
    private readonly RelayHopNodeOptions _options;
    private long _accepted;
    private long _completed;
    private long _rejected;
    private long _failed;
    private long _active;

    /// <summary>Creates a node from explicit, injected seams. No default policy or connector exists.</summary>
    public RelayHopNode(
        RelayNodeId nodeId,
        RelayTopology topology,
        IRelayPeerAuthenticator peerAuthenticator,
        IRelayHopAuthorizer authorizer,
        IRelayNextHopConnector nextHopConnector,
        IRelayTerminalHandler terminalHandler,
        RelayHopNodeOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(topology);
        ArgumentNullException.ThrowIfNull(peerAuthenticator);
        ArgumentNullException.ThrowIfNull(authorizer);
        ArgumentNullException.ThrowIfNull(nextHopConnector);
        ArgumentNullException.ThrowIfNull(terminalHandler);
        if (nodeId.IsEmpty)
        {
            throw new ArgumentException("The local relay node id must be non-empty.", nameof(nodeId));
        }

        if (topology.LocalNodeId != nodeId)
        {
            throw new ArgumentException("The topology was compiled for a different local node id.", nameof(topology));
        }

        _options = options ?? new RelayHopNodeOptions();
        _options.Validate();
        NodeId = nodeId;
        _topology = topology;
        _peerAuthenticator = peerAuthenticator;
        _authorizer = authorizer;
        _nextHopConnector = nextHopConnector;
        _terminalHandler = terminalHandler;
    }

    /// <summary>The local node identifier.</summary>
    public RelayNodeId NodeId { get; }

    /// <summary>The immutable local topology whitelist.</summary>
    public RelayTopology Topology => _topology;

    /// <summary>A consistent-enough snapshot of node counters for diagnostics and bounded admission tests.</summary>
    public RelayNodeStatistics Statistics => new(
        Interlocked.Read(ref _accepted),
        Interlocked.Read(ref _completed),
        Interlocked.Read(ref _rejected),
        Interlocked.Read(ref _failed),
        Interlocked.Read(ref _active));

    /// <summary>
    /// Serves pending inbound flows from one authenticated TS1 session. Accepted ReliableBytes flows
    /// run concurrently up to MaxConcurrentFlows; excess pending IDs are refused with Ts1ErrorCode.Busy.
    /// Cancellation stops accepting, cancels all handlers and waits up to CleanupTimeout for their
    /// reset cleanup. The caller owns the session lifetime and the carrier pump.
    /// </summary>
    public async Task ServeAsync(Ts1Session session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var handlers = new List<Task>();
        try
        {
            while (!lifetime.IsCancellationRequested && !session.IsClosed)
            {
                IReadOnlyList<uint> pending = session.PendingAcceptFlowIds;
                foreach (uint flowId in pending)
                {
                    if (lifetime.IsCancellationRequested || session.IsClosed)
                    {
                        break;
                    }

                    if (!TryReserveFlow())
                    {
                        Interlocked.Increment(ref _rejected);
                        await RefuseQuietAsync(session, flowId, Ts1ErrorCode.Busy, lifetime.Token).ConfigureAwait(false);
                        continue;
                    }

                    Ts1Flow flow;
                    try
                    {
                        flow = await session.AcceptFlowAsync(flowId, cancellationToken: lifetime.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        ReleaseFlow();
                        break;
                    }
                    catch (Exception)
                    {
                        ReleaseFlow();
                        continue;
                    }

                    Interlocked.Increment(ref _accepted);
                    handlers.Add(RunFlowGuardedAsync(session, flow, lifetime.Token));
                }

                handlers.RemoveAll(static task => task.IsCompleted);
                try
                {
                    await Task.Delay(_options.PollInterval, lifetime.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
        finally
        {
            lifetime.Cancel();
            if (handlers.Count > 0)
            {
                try
                {
                    await Task.WhenAll(handlers.ToArray()).WaitAsync(_options.CleanupTimeout).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }
    }

    /// <summary>
    /// Handles one flow already accepted by the caller from <paramref name="inboundSession"/>. This
    /// lower-level seam is public so a host or deterministic test can supply accepted flows directly.
    /// It performs the same authentication, envelope, topology, local authorization, forwarding and
    /// cleanup as ServeAsync, but does not count toward that method's admission statistics.
    /// </summary>
    public async Task<RelayFlowOutcome> HandleFlowAsync(
        Ts1Session inboundSession,
        Ts1Flow flow,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(inboundSession);
        ArgumentNullException.ThrowIfNull(flow);

        if (flow.Kind != FlowKind.ReliableBytes)
        {
            await ResetQuietAsync(flow, Ts1ErrorCode.NotSupported, _options.CleanupTimeout).ConfigureAwait(false);
            return new RelayFlowOutcome(RelayFlowOutcomeKind.UnsupportedFlowKind,
                $"Only TS1 ReliableBytes is supported; received {flow.Kind}.");
        }

        Ts1Flow? downstream = null;
        bool graceful = false;
        Ts1ErrorCode cleanupCode = Ts1ErrorCode.Cancelled;
        using CancellationTokenSource headerLifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        headerLifetime.CancelAfter(_options.HeaderTimeout);

        try
        {
            await flow.WaitUntilEstablishedAsync(headerLifetime.Token).ConfigureAwait(false);

            RelayPeerAuthenticationResult? authentication;
            try
            {
                authentication = await _peerAuthenticator.AuthenticateAsync(
                    new RelayAuthenticationContext(NodeId, inboundSession, flow), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                cleanupCode = Ts1ErrorCode.Policy;
                return new RelayFlowOutcome(RelayFlowOutcomeKind.AuthenticationError, exception.Message);
            }

            if (authentication is null || !authentication.IsAuthenticated ||
                authentication.Principal is not { } principal || principal.IsEmpty)
            {
                cleanupCode = Ts1ErrorCode.Policy;
                return new RelayFlowOutcome(RelayFlowOutcomeKind.Unauthenticated,
                    authentication?.FailureReason ?? "The injected peer authenticator supplied no positive identity.");
            }

            var header = new byte[RelayEnvelope.HeaderLength];
            if (!await ReadHeaderAsync(flow, header, headerLifetime.Token).ConfigureAwait(false))
            {
                cleanupCode = Ts1ErrorCode.ProtocolError;
                return new RelayFlowOutcome(RelayFlowOutcomeKind.InvalidEnvelope,
                    "The upstream flow ended before a complete 176-byte relay envelope arrived.");
            }

            if (!RelayEnvelope.TryDecode(header, out RelayEnvelope? envelope, out RelayEnvelopeError envelopeError) || envelope is null)
            {
                cleanupCode = Ts1ErrorCode.ProtocolError;
                return new RelayFlowOutcome(RelayFlowOutcomeKind.InvalidEnvelope,
                    $"The relay envelope is invalid: {envelopeError}.");
            }

            RelayTopologyResolution resolution = _topology.Resolve(envelope);
            if (resolution.Status == RelayTopologyResolutionStatus.UnknownRoute)
            {
                cleanupCode = Ts1ErrorCode.Policy;
                return new RelayFlowOutcome(RelayFlowOutcomeKind.UnknownRoute,
                    "The envelope route identifier is not in the local whitelist.");
            }

            if (resolution.Status != RelayTopologyResolutionStatus.Matched || resolution.Plan is null)
            {
                cleanupCode = Ts1ErrorCode.Policy;
                return new RelayFlowOutcome(RelayFlowOutcomeKind.RouteMismatch,
                    "The envelope hop or remaining suffix does not exactly match the local route plan.");
            }

            RelayRoutePlan plan = resolution.Plan;
            RelayAuthorizationDecision? decision;
            try
            {
                decision = await _authorizer.AuthorizeAsync(
                    new RelayAuthorizationContext(NodeId, plan, envelope, principal), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                cleanupCode = Ts1ErrorCode.Policy;
                return new RelayFlowOutcome(RelayFlowOutcomeKind.AuthorizationError, exception.Message);
            }

            if (decision is null || !decision.IsAllowed)
            {
                cleanupCode = Ts1ErrorCode.Policy;
                return new RelayFlowOutcome(RelayFlowOutcomeKind.AuthorizationDenied,
                    decision?.Reason ?? "The local hop authorizer supplied no permitting decision.");
            }

            if (plan.IsTerminal)
            {
                try
                {
                    await _terminalHandler.HandleAsync(
                        new RelayTerminalContext(NodeId, envelope, plan, principal, flow), cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception exception)
                {
                    cleanupCode = Ts1ErrorCode.Cancelled;
                    return new RelayFlowOutcome(RelayFlowOutcomeKind.TerminalFailed, exception.Message);
                }

                if (flow.IsClosed && !flow.ClosedNormally)
                {
                    cleanupCode = Ts1ErrorCode.Cancelled;
                    return new RelayFlowOutcome(RelayFlowOutcomeKind.TerminalFailed,
                        "The terminal handler returned after an abnormal close.");
                }

                if (!flow.IsClosed && !flow.LocalFinSent)
                {
                    await FinishAsync(flow, RelayFlowOutcomeKind.TerminalFailed, cancellationToken).ConfigureAwait(false);
                }

                if (flow.IsClosed && !flow.ClosedNormally)
                {
                    cleanupCode = Ts1ErrorCode.Cancelled;
                    return new RelayFlowOutcome(RelayFlowOutcomeKind.TerminalFailed,
                        "The terminal flow closed abnormally after the handler returned.");
                }

                graceful = true;
                return CompletedOutcome;
            }

            RelayNodeId nextHop = plan.NextHopId!.Value;
            Ts1Session? nextSession;
            try
            {
                nextSession = await _nextHopConnector.GetSessionAsync(
                    new RelayNextHopRequest(NodeId, nextHop, envelope.RouteId), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                cleanupCode = Ts1ErrorCode.Refused;
                return new RelayFlowOutcome(RelayFlowOutcomeKind.NextHopUnavailable, exception.Message);
            }

            if (nextSession is null)
            {
                cleanupCode = Ts1ErrorCode.Refused;
                return new RelayFlowOutcome(RelayFlowOutcomeKind.NextHopUnavailable,
                    "The configured next hop connector returned no session.");
            }

            RelayEnvelope nextEnvelope = RelayEnvelope.Create(
                envelope.RouteId,
                envelope.RequestId,
                envelope.Route.Skip(1).ToArray());

            byte[] nextHeader = nextEnvelope.Encode();
            try
            {
                downstream = await nextSession.OpenReliableBytesAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
                await downstream.WaitUntilEstablishedAsync(cancellationToken).ConfigureAwait(false);
                await WriteAllAsync(downstream, nextHeader, cancellationToken, RelayFlowOutcomeKind.NextHopWriteFailed)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (RelayAbortException exception)
            {
                cleanupCode = exception.CleanupCode;
                return new RelayFlowOutcome(exception.Kind, exception.Message);
            }
            catch (Exception exception)
            {
                cleanupCode = Ts1ErrorCode.Refused;
                return new RelayFlowOutcome(RelayFlowOutcomeKind.NextHopOpenFailed, exception.Message);
            }

            using CancellationTokenSource pumpLifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            Task inboundPump = PumpAsync(flow, downstream, RelayEnvelope.HeaderLength,
                RelayFlowOutcomeKind.UpstreamFailed, RelayFlowOutcomeKind.DownstreamFailed, pumpLifetime.Token);
            Task outboundPump = PumpAsync(downstream, flow, 0,
                RelayFlowOutcomeKind.DownstreamFailed, RelayFlowOutcomeKind.UpstreamFailed, pumpLifetime.Token);

            Task firstCompleted = await Task.WhenAny(inboundPump, outboundPump).ConfigureAwait(false);
            if (firstCompleted.IsFaulted || firstCompleted.IsCanceled)
            {
                pumpLifetime.Cancel();
            }

            try
            {
                await Task.WhenAll(inboundPump, outboundPump).ConfigureAwait(false);
            }
            catch (Exception whenException)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    cleanupCode = Ts1ErrorCode.Cancelled;
                    return new RelayFlowOutcome(RelayFlowOutcomeKind.Cancelled, whenException.Message);
                }

                Exception? primary = SelectPrimaryFailure(inboundPump, outboundPump);
                if (primary is RelayAbortException abort)
                {
                    cleanupCode = abort.CleanupCode;
                    return new RelayFlowOutcome(abort.Kind, abort.Message);
                }

                cleanupCode = Ts1ErrorCode.Cancelled;
                return new RelayFlowOutcome(
                    whenException is OperationCanceledException ? RelayFlowOutcomeKind.Cancelled : RelayFlowOutcomeKind.DownstreamFailed,
                    primary?.Message ?? whenException.Message);
            }

            graceful = true;
            return CompletedOutcome;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            cleanupCode = Ts1ErrorCode.Cancelled;
            return new RelayFlowOutcome(RelayFlowOutcomeKind.Cancelled, "The relay flow was cancelled.");
        }
        catch (OperationCanceledException)
        {
            cleanupCode = Ts1ErrorCode.Timeout;
            return new RelayFlowOutcome(RelayFlowOutcomeKind.TimedOut,
                $"The relay envelope was not received within {_options.HeaderTimeout}.");
        }
        catch (RelayAbortException exception)
        {
            cleanupCode = exception.CleanupCode;
            return new RelayFlowOutcome(exception.Kind, exception.Message);
        }
        catch (Exception exception)
        {
            cleanupCode = Ts1ErrorCode.Cancelled;
            return new RelayFlowOutcome(RelayFlowOutcomeKind.InternalError, exception.Message);
        }
        finally
        {
            if (!graceful)
            {
                await ResetQuietAsync(flow, cleanupCode, _options.CleanupTimeout).ConfigureAwait(false);
                if (downstream is not null)
                {
                    await ResetQuietAsync(downstream, cleanupCode, _options.CleanupTimeout).ConfigureAwait(false);
                }
            }
        }
    }

    private async Task RunFlowGuardedAsync(Ts1Session inboundSession, Ts1Flow flow, CancellationToken cancellationToken)
    {
        try
        {
            RelayFlowOutcome outcome = await HandleFlowAsync(inboundSession, flow, cancellationToken).ConfigureAwait(false);
            if (outcome.IsSuccess)
            {
                Interlocked.Increment(ref _completed);
            }
            else
            {
                Interlocked.Increment(ref _failed);
            }
        }
        catch
        {
            Interlocked.Increment(ref _failed);
        }
        finally
        {
            ReleaseFlow();
        }
    }

    private bool TryReserveFlow()
    {
        long current = Interlocked.Read(ref _active);
        while (true)
        {
            if (current >= _options.MaxConcurrentFlows)
            {
                return false;
            }

            long previous = Interlocked.CompareExchange(ref _active, current + 1, current);
            if (previous == current)
            {
                return true;
            }

            current = previous;
        }
    }

    private void ReleaseFlow() => Interlocked.Decrement(ref _active);

    private static async Task RefuseQuietAsync(
        Ts1Session session,
        uint flowId,
        Ts1ErrorCode reason,
        CancellationToken cancellationToken)
    {
        try
        {
            await session.RefuseFlowAsync(flowId, reason, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private async Task<bool> ReadHeaderAsync(Ts1Flow flow, byte[] header, CancellationToken cancellationToken)
    {
        int read = 0;
        while (read < header.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int count;
            try
            {
                count = await flow.ReadAsync(header.AsMemory(read, header.Length - read), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                throw new RelayAbortException(RelayFlowOutcomeKind.UpstreamFailed,
                    $"Reading the relay envelope failed: {exception.Message}", Ts1ErrorCode.Cancelled, exception);
            }

            if (count > 0)
            {
                read += count;
                continue;
            }

            if (flow.IsClosed && !flow.ClosedNormally)
            {
                throw new RelayAbortException(RelayFlowOutcomeKind.UpstreamFailed,
                    $"The upstream flow closed abnormally while reading the envelope (reason {flow.CloseReason?.ToString() ?? "none"}).",
                    Ts1ErrorCode.Cancelled);
            }

            if (flow.IsClosed || (flow.PeerFinReceived && (ulong)read >= flow.PeerFinalBytes))
            {
                return false;
            }

            await Task.Delay(_options.PollInterval, cancellationToken).ConfigureAwait(false);
        }

        return true;
    }

    private async Task PumpAsync(
        Ts1Flow source,
        Ts1Flow destination,
        long consumed,
        RelayFlowOutcomeKind sourceFailure,
        RelayFlowOutcomeKind destinationFailure,
        CancellationToken cancellationToken)
    {
        var buffer = new byte[_options.BufferSize];
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int read;
            try
            {
                read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                throw new RelayAbortException(sourceFailure,
                    $"Reading the {(sourceFailure == RelayFlowOutcomeKind.UpstreamFailed ? "upstream" : "downstream")} flow failed: {exception.Message}",
                    Ts1ErrorCode.Cancelled, exception);
            }

            if (read > 0)
            {
                consumed = checked(consumed + read);
                await WriteAllAsync(destination, buffer.AsMemory(0, read), cancellationToken, destinationFailure)
                    .ConfigureAwait(false);
                continue;
            }

            if (source.IsClosed && !source.ClosedNormally)
            {
                throw new RelayAbortException(sourceFailure,
                    $"The {(sourceFailure == RelayFlowOutcomeKind.UpstreamFailed ? "upstream" : "downstream")} flow closed abnormally (reason {source.CloseReason?.ToString() ?? "none"}).",
                    Ts1ErrorCode.Cancelled);
            }

            if (source.IsClosed || (source.PeerFinReceived && (ulong)consumed >= source.PeerFinalBytes))
            {
                await FinishAsync(destination, destinationFailure, cancellationToken).ConfigureAwait(false);
                return;
            }

            await Task.Delay(_options.PollInterval, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task WriteAllAsync(
        Ts1Flow destination,
        ReadOnlyMemory<byte> data,
        CancellationToken cancellationToken,
        RelayFlowOutcomeKind destinationFailure)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int written;
            try
            {
                written = await destination.WriteAsync(data[offset..], cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                throw new RelayAbortException(destinationFailure,
                    $"Writing to the {(destinationFailure == RelayFlowOutcomeKind.DownstreamFailed || destinationFailure == RelayFlowOutcomeKind.NextHopWriteFailed ? "downstream" : "upstream")} flow failed: {exception.Message}",
                    Ts1ErrorCode.Cancelled, exception);
            }

            if (written < 0 || written > data.Length - offset)
            {
                throw new RelayAbortException(destinationFailure,
                    "The destination flow reported an invalid write count.", Ts1ErrorCode.Cancelled);
            }

            if (written > 0)
            {
                offset += written;
                continue;
            }

            if (destination.IsClosed)
            {
                throw new RelayAbortException(destinationFailure,
                    $"The destination flow closed before the write completed (normal={destination.ClosedNormally}).",
                    Ts1ErrorCode.Cancelled);
            }

            await Task.Delay(_options.PollInterval, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task FinishAsync(Ts1Flow destination, RelayFlowOutcomeKind destinationFailure, CancellationToken cancellationToken)
    {
        try
        {
            await destination.FinishAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            throw new RelayAbortException(destinationFailure,
                $"Finishing the destination flow failed: {exception.Message}", Ts1ErrorCode.Cancelled, exception);
        }
    }

    private static Exception? SelectPrimaryFailure(Task first, Task second)
    {
        foreach (Task task in new[] { first, second })
        {
            if (!task.IsFaulted || task.Exception is null)
            {
                continue;
            }

            foreach (Exception exception in task.Exception.InnerExceptions)
            {
                if (exception is not OperationCanceledException)
                {
                    return exception;
                }
            }

            return task.Exception.InnerException;
        }

        return null;
    }

    private static async Task ResetQuietAsync(Ts1Flow flow, Ts1ErrorCode reason, TimeSpan timeout)
    {
        if (flow.IsClosed)
        {
            return;
        }

        try
        {
            await flow.ResetAsync(reason, CancellationToken.None).WaitAsync(timeout).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private sealed class RelayAbortException : Exception
    {
        internal RelayAbortException(
            RelayFlowOutcomeKind kind,
            string message,
            Ts1ErrorCode cleanupCode,
            Exception? innerException = null)
            : base(message, innerException)
        {
            Kind = kind;
            CleanupCode = cleanupCode;
        }

        internal RelayFlowOutcomeKind Kind { get; }

        internal Ts1ErrorCode CleanupCode { get; }
    }
}
