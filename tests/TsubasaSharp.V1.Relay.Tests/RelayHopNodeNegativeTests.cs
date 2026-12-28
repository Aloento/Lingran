using TsubasaSharp.TS1;
using TsubasaSharp.V1.Identity;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Relay.Tests;

public sealed class RelayHopNodeNegativeTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    private static RelayAuthenticatedPrincipal NewPrincipal() =>
        new(IdentityId.FromBytes(Enumerable.Repeat((byte)0x3C, IdentityId.ByteLength).ToArray()), MembershipId.New());

    private static RelayTopology Topology(RelayNodeId local, RelayRouteId routeId, params RelayNodeId[] hops) =>
        RelayTopology.Compile(local, new[] { new RelayRouteDefinition(routeId, hops) });

    private static RelayHopNodeOptions FastOptions(TimeSpan? headerTimeout = null) => new()
    {
        PollInterval = TimeSpan.FromMilliseconds(2),
        HeaderTimeout = headerTimeout ?? TimeSpan.FromSeconds(5),
        CleanupTimeout = TimeSpan.FromSeconds(2),
    };

    private static IRelayNextHopConnector NoConnector() =>
        new DelegateConnector((_, _) => throw new InvalidOperationException("This test must not request a next hop."));

    private static IRelayTerminalHandler NoTerminal() =>
        new DelegateTerminalHandler((_, _) => ValueTask.FromException(
            new InvalidOperationException("This test must not call a terminal handler.")));

    private static async Task<(RelayFlowOutcome Outcome, ushort? CloseReason)> RunAsync(
        RelayTopology topology,
        RelayNodeId local,
        IRelayPeerAuthenticator authenticator,
        IRelayHopAuthorizer authorizer,
        IRelayNextHopConnector connector,
        IRelayTerminalHandler terminal,
        byte[]? header,
        RelayHopNodeOptions? options = null,
        bool finishAfterHeader = false)
    {
        await using var link = new RelayTestLink();
        var node = new RelayHopNode(local, topology, authenticator, authorizer, connector, terminal, options ?? FastOptions());
        var pair = await link.OpenAcceptedAsync().WaitAsync(Timeout);
        Task<RelayFlowOutcome> handling = node.HandleFlowAsync(link.Server, pair.Server);
        if (header is not null)
        {
            await RelayTestOps.WriteAllAsync(pair.Client, header, CancellationToken.None).WaitAsync(Timeout);
        }

        if (finishAfterHeader)
        {
            await pair.Client.FinishAsync().WaitAsync(Timeout);
        }

        RelayFlowOutcome outcome = await handling.WaitAsync(Timeout);
        await pair.Client.WaitUntilClosedAsync().WaitAsync(Timeout);
        ushort? closeReason = pair.Client.CloseReason;
        Assert.False(pair.Client.ClosedNormally);
        Assert.Null(link.PumpFailure);
        return (outcome, closeReason);
    }

    [Fact]
    public async Task Authentication_rejection_and_errors_are_typed_and_never_authorize_or_forward()
    {
        RelayNodeId local = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayNodeId[] route = [local];
        RelayTopology topology = Topology(local, routeId, route);
        byte[] header = RelayEnvelope.Create(routeId, ShareRequestId.New(), route).Encode();

        var rejected = new DelegateAuthenticator((_, _) =>
            ValueTask.FromResult(RelayPeerAuthenticationResult.Rejected("synthetic rejection")));
        var authorizer = DelegateAuthorizer.Permit();
        var rejectedResult = await RunAsync(topology, local, rejected, authorizer, NoConnector(), NoTerminal(), header);
        Assert.Equal(RelayFlowOutcomeKind.Unauthenticated, rejectedResult.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, rejectedResult.CloseReason);
        Assert.Equal(1, rejected.Calls);
        Assert.Equal(0, authorizer.Calls);

        var nullResult = new DelegateAuthenticator((_, _) => ValueTask.FromResult<RelayPeerAuthenticationResult>(null!));
        var authorizer2 = DelegateAuthorizer.Permit();
        var nullResultValue = await RunAsync(topology, local, nullResult, authorizer2, NoConnector(), NoTerminal(), header);
        Assert.Equal(RelayFlowOutcomeKind.Unauthenticated, nullResultValue.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, nullResultValue.CloseReason);
        Assert.Equal(0, authorizer2.Calls);

        var throwing = new DelegateAuthenticator((_, _) => throw new InvalidOperationException("synthetic authentication error"));
        var authorizer3 = DelegateAuthorizer.Permit();
        var throwingResult = await RunAsync(topology, local, throwing, authorizer3, NoConnector(), NoTerminal(), header);
        Assert.Equal(RelayFlowOutcomeKind.AuthenticationError, throwingResult.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, throwingResult.CloseReason);
        Assert.Equal(0, authorizer3.Calls);
    }

    [Fact]
    public async Task Authorization_denial_and_errors_reset_with_policy_without_fallback()
    {
        RelayNodeId local = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayNodeId[] route = [local];
        RelayTopology topology = Topology(local, routeId, route);
        byte[] header = RelayEnvelope.Create(routeId, ShareRequestId.New(), route).Encode();
        var authenticator = DelegateAuthenticator.Allow(NewPrincipal());

        var deny = new DelegateAuthorizer((_, _) =>
            ValueTask.FromResult(RelayAuthorizationDecision.Deny("synthetic policy")));
        var denied = await RunAsync(topology, local, authenticator, deny, NoConnector(), NoTerminal(), header);
        Assert.Equal(RelayFlowOutcomeKind.AuthorizationDenied, denied.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, denied.CloseReason);
        Assert.Equal(1, deny.Calls);

        var throwing = new DelegateAuthorizer((_, _) => throw new InvalidOperationException("synthetic authorization error"));
        var errored = await RunAsync(topology, local, authenticator, throwing, NoConnector(), NoTerminal(), header);
        Assert.Equal(RelayFlowOutcomeKind.AuthorizationError, errored.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, errored.CloseReason);
        Assert.Equal(1, throwing.Calls);
    }

    [Fact]
    public async Task Unknown_route_and_suffix_or_hop_mismatch_are_rejected_before_authorization()
    {
        RelayNodeId local = RelayNodeId.New();
        RelayNodeId next = RelayNodeId.New();
        RelayNodeId other = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayTopology terminalTopology = Topology(local, routeId, local);
        var authenticator = DelegateAuthenticator.Allow(NewPrincipal());
        var unknownAuthorizer = DelegateAuthorizer.Permit();
        byte[] unknownHeader = RelayEnvelope.Create(RelayRouteId.New(), ShareRequestId.New(), new[] { local }).Encode();
        var unknown = await RunAsync(terminalTopology, local, authenticator, unknownAuthorizer, NoConnector(), NoTerminal(), unknownHeader);
        Assert.Equal(RelayFlowOutcomeKind.UnknownRoute, unknown.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, unknown.CloseReason);
        Assert.Equal(0, unknownAuthorizer.Calls);

        var errorAuthorizer = DelegateAuthorizer.Permit();
        byte[] wrongHopHeader = RelayEnvelope.Create(routeId, ShareRequestId.New(), new[] { other }).Encode();
        var wrongHop = await RunAsync(terminalTopology, local, authenticator, errorAuthorizer, NoConnector(), NoTerminal(), wrongHopHeader);
        Assert.Equal(RelayFlowOutcomeKind.RouteMismatch, wrongHop.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, wrongHop.CloseReason);
        Assert.Equal(0, errorAuthorizer.Calls);

        RelayTopology forwardTopology = Topology(local, routeId, local, next);
        var suffixAuthorizer = DelegateAuthorizer.Permit();
        byte[] shortenedSuffix = RelayEnvelope.Create(routeId, ShareRequestId.New(), new[] { local }).Encode();
        var suffix = await RunAsync(forwardTopology, local, authenticator, suffixAuthorizer, NoConnector(), NoTerminal(), shortenedSuffix);
        Assert.Equal(RelayFlowOutcomeKind.RouteMismatch, suffix.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, suffix.CloseReason);
        Assert.Equal(0, suffixAuthorizer.Calls);
    }

    [Fact]
    public async Task Malformed_and_truncated_envelopes_reset_with_protocol_error_before_authorization()
    {
        RelayNodeId local = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayTopology topology = Topology(local, routeId, local);
        var authenticator = DelegateAuthenticator.Allow(NewPrincipal());
        var malformedAuthorizer = DelegateAuthorizer.Permit();
        var malformed = await RunAsync(topology, local, authenticator, malformedAuthorizer, NoConnector(), NoTerminal(),
            new byte[RelayEnvelope.HeaderLength]);
        Assert.Equal(RelayFlowOutcomeKind.InvalidEnvelope, malformed.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.ProtocolError, malformed.CloseReason);
        Assert.Equal(0, malformedAuthorizer.Calls);

        var truncatedAuthorizer = DelegateAuthorizer.Permit();
        var truncated = await RunAsync(topology, local, authenticator, truncatedAuthorizer, NoConnector(), NoTerminal(),
            new byte[64], finishAfterHeader: true);
        Assert.Equal(RelayFlowOutcomeKind.InvalidEnvelope, truncated.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.ProtocolError, truncated.CloseReason);
        Assert.Equal(0, truncatedAuthorizer.Calls);
    }

    [Fact]
    public async Task Missing_next_hop_is_unavailable_with_refused_reset_and_no_terminal_fallback()
    {
        RelayNodeId a = RelayNodeId.New();
        RelayNodeId b = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayNodeId[] route = [a, b];
        RelayTopology topology = Topology(a, routeId, route);
        byte[] header = RelayEnvelope.Create(routeId, ShareRequestId.New(), route).Encode();
        var authenticator = DelegateAuthenticator.Allow(NewPrincipal());

        var nullConnector = new DelegateConnector((_, _) => ValueTask.FromResult<Ts1Session?>(null));
        var terminal = new DelegateTerminalHandler((_, _) => ValueTask.FromException(
            new InvalidOperationException("The next hop must not fall back to the terminal handler.")));
        var missing = await RunAsync(topology, a, authenticator, DelegateAuthorizer.Permit(), nullConnector, terminal, header);
        Assert.Equal(RelayFlowOutcomeKind.NextHopUnavailable, missing.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Refused, missing.CloseReason);
        Assert.Equal(1, nullConnector.Calls);
        Assert.Equal(0, terminal.Calls);

        var throwingConnector = new DelegateConnector((_, _) => throw new InvalidOperationException("synthetic connector failure"));
        var terminal2 = new DelegateTerminalHandler((_, _) => ValueTask.FromException(
            new InvalidOperationException("The next hop must not fall back to the terminal handler.")));
        var failed = await RunAsync(topology, a, authenticator, DelegateAuthorizer.Permit(), throwingConnector, terminal2, header);
        Assert.Equal(RelayFlowOutcomeKind.NextHopUnavailable, failed.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Refused, failed.CloseReason);
        Assert.Equal(1, throwingConnector.Calls);
        Assert.Equal(0, terminal2.Calls);
    }

    [Fact]
    public async Task Header_timeout_and_cancellation_are_typed_and_clean_up_the_inbound_flow()
    {
        RelayNodeId local = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayNodeId[] route = [local];
        RelayTopology topology = Topology(local, routeId, route);
        var authenticator = DelegateAuthenticator.Allow(NewPrincipal());
        var timedOut = await RunAsync(topology, local, authenticator, DelegateAuthorizer.Permit(), NoConnector(), NoTerminal(),
            header: null, options: FastOptions(TimeSpan.FromMilliseconds(100)));
        Assert.Equal(RelayFlowOutcomeKind.TimedOut, timedOut.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Timeout, timedOut.CloseReason);

        await using var link = new RelayTestLink();
        var cancelAuthenticator = DelegateAuthenticator.Allow(NewPrincipal());
        var node = new RelayHopNode(local, topology, cancelAuthenticator, DelegateAuthorizer.Permit(),
            NoConnector(), NoTerminal(), FastOptions());
        var pair = await link.OpenAcceptedAsync().WaitAsync(Timeout);
        using var cancellation = new CancellationTokenSource();
        Task<RelayFlowOutcome> handling = node.HandleFlowAsync(link.Server, pair.Server, cancellation.Token);
        await RelayTestOps.WaitForAsync(() => cancelAuthenticator.Calls == 1, "authenticator to receive the flow", CancellationToken.None)
            .WaitAsync(Timeout);
        cancellation.Cancel();
        RelayFlowOutcome outcome = await handling.WaitAsync(Timeout);
        Assert.Equal(RelayFlowOutcomeKind.Cancelled, outcome.Kind);
        await pair.Client.WaitUntilClosedAsync().WaitAsync(Timeout);
        Assert.False(pair.Client.ClosedNormally);
        Assert.Equal((ushort)Ts1ErrorCode.Cancelled, pair.Client.CloseReason);
        Assert.Null(link.PumpFailure);
    }

    [Fact]
    public async Task Non_ReliableBytes_flow_kinds_are_refused_without_authentication()
    {
        RelayNodeId local = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayTopology topology = Topology(local, routeId, local);
        var authenticator = DelegateAuthenticator.Allow(NewPrincipal());
        var authorizer = DelegateAuthorizer.Permit();
        var node = new RelayHopNode(local, topology, authenticator, authorizer, NoConnector(), NoTerminal(), FastOptions());
        await using var link = new RelayTestLink();
        Ts1Flow client = await link.Client.OpenReliableIpPacketsAsync().WaitAsync(Timeout);
        await RelayTestOps.WaitForAsync(() => link.Server.PendingAcceptFlowIds.Contains(client.FlowId),
            "pending ReliableIpPackets flow", CancellationToken.None).WaitAsync(Timeout);
        Ts1Flow server = await link.Server.AcceptFlowAsync(client.FlowId).WaitAsync(Timeout);
        await client.WaitUntilEstablishedAsync().WaitAsync(Timeout);
        await server.WaitUntilEstablishedAsync().WaitAsync(Timeout);
        RelayFlowOutcome outcome = await node.HandleFlowAsync(link.Server, server).WaitAsync(Timeout);
        Assert.Equal(RelayFlowOutcomeKind.UnsupportedFlowKind, outcome.Kind);
        await client.WaitUntilClosedAsync().WaitAsync(Timeout);
        Assert.False(client.ClosedNormally);
        Assert.Equal((ushort)Ts1ErrorCode.NotSupported, client.CloseReason);
        Assert.Equal(0, authenticator.Calls);
        Assert.Equal(0, authorizer.Calls);
        Assert.Null(link.PumpFailure);
    }

    [Fact]
    public async Task Revoked_share_grant_is_denied_at_the_node_without_reaching_the_terminal()
    {
        using var fixture = new RelayShareGrantFixture();
        RelayNodeId local = RelayNodeId.New();
        RelayNodeId[] route = [local];
        RelayTopology topology = Topology(local, fixture.RouteId, route);
        ShareGrantRevocation revocation = ShareGrantRevocation.Create(
            fixture.Membership.Founder, fixture.Membership.Id, fixture.Grant.Id, fixture.Clock.GetUtcNow());
        Assert.Equal(ShareGrantRevocationStatus.Revoked, fixture.Ledger.Revoke(revocation, fixture.Membership.State));
        var terminal = new DelegateTerminalHandler((_, _) => ValueTask.FromException(
            new InvalidOperationException("A revoked grant must not reach the terminal handler.")));
        var authenticator = DelegateAuthenticator.Allow(fixture.Principal);
        byte[] header = RelayEnvelope.Create(fixture.RouteId, ShareRequestId.New(), route).Encode();
        var result = await RunAsync(topology, local, authenticator, fixture.CreateAuthorizer(), NoConnector(), terminal, header);
        Assert.Equal(RelayFlowOutcomeKind.AuthorizationDenied, result.Outcome.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, result.CloseReason);
        Assert.Equal(1, authenticator.Calls);
        Assert.Equal(0, terminal.Calls);
    }
}
