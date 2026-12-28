using System.Buffers.Binary;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Identity;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Relay.Tests;

public sealed class RelayHopNodeTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    private static RelayAuthenticatedPrincipal NewPrincipal() =>
        new(IdentityId.FromBytes(Enumerable.Repeat((byte)0x5A, IdentityId.ByteLength).ToArray()), MembershipId.New());

    private static RelayTopology Topology(RelayNodeId local, RelayRouteId routeId, params RelayNodeId[] hops) =>
        RelayTopology.Compile(local, new[] { new RelayRouteDefinition(routeId, hops) });

    private static IRelayNextHopConnector NoConnector() =>
        new DelegateConnector((_, _) => throw new InvalidOperationException("This test must not request a next hop."));

    private static DelegateTerminalHandler NoTerminal() =>
        new DelegateTerminalHandler((_, _) => ValueTask.FromException(
            new InvalidOperationException("This test must not call a terminal handler.")));

    private static Ts1SessionOptions SmallBuffers() => new()
    {
        FlowSendBufferBytes = 4096,
        SessionSendBufferBytes = 32768,
        SessionReceiveBufferBytes = 32768,
    };

    [Fact]
    public async Task Two_hop_loopback_forwards_bytes_both_directions_and_propagates_half_close()
    {
        RelayNodeId a = RelayNodeId.New();
        RelayNodeId b = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayNodeId[] fullRoute = [a, b];
        RelayAuthenticatedPrincipal principal = NewPrincipal();
        await using var bed = new RelayLoopbackBed(SmallBuffers());
        var connector = new DelegateConnector((_, _) => ValueTask.FromResult<Ts1Session?>(bed.Downstream.Client));
        var authenticatorA = DelegateAuthenticator.Allow(principal);
        var authenticatorB = DelegateAuthenticator.Allow(principal);
        var authorizerA = DelegateAuthorizer.Permit();
        var authorizerB = DelegateAuthorizer.Permit();
        var unusedTerminal = NoTerminal();
        var echo = new EchoTerminalHandler();
        var options = new RelayHopNodeOptions { BufferSize = 512, PollInterval = TimeSpan.FromMilliseconds(2) };
        var nodeA = new RelayHopNode(a, Topology(a, routeId, fullRoute), authenticatorA, authorizerA, connector, unusedTerminal, options);
        var nodeB = new RelayHopNode(b, Topology(b, routeId, fullRoute), authenticatorB, authorizerB, NoConnector(), echo, options);
        bed.Serve(nodeA, bed.Upstream.Server);
        bed.Serve(nodeB, bed.Downstream.Server);

        Ts1Flow client = await bed.Upstream.Client.OpenReliableBytesAsync().WaitAsync(Timeout);
        await client.WaitUntilEstablishedAsync().WaitAsync(Timeout);
        var envelope = RelayEnvelope.Create(routeId, ShareRequestId.New(), fullRoute);
        byte[] payload = new byte[64 * 1024];
        new Random(1729).NextBytes(payload);

        Task upload = Task.Run(async () =>
        {
            await RelayTestOps.WriteAllAsync(client, envelope.Encode(), CancellationToken.None);
            await RelayTestOps.WriteAllAsync(client, payload, CancellationToken.None);
            await client.FinishAsync();
        });
        byte[] reply = await RelayTestOps.ReadToEndAsync(client, CancellationToken.None).WaitAsync(Timeout);
        await upload.WaitAsync(Timeout);
        Assert.Equal(payload, reply);
        await client.WaitUntilClosedAsync().WaitAsync(Timeout);
        Assert.True(client.ClosedNormally);
        await RelayTestOps.WaitForAsync(
            () => nodeA.Statistics.CompletedFlows == 1 && nodeB.Statistics.CompletedFlows == 1 &&
                nodeA.Statistics.ActiveFlows == 0 && nodeB.Statistics.ActiveFlows == 0,
            "both relay nodes to complete the flow", CancellationToken.None);
        bed.ThrowIfServerFaulted();

        Assert.Equal(1, nodeA.Statistics.AcceptedFlows);
        Assert.Equal(1, nodeB.Statistics.AcceptedFlows);
        Assert.Equal(0, nodeA.Statistics.FailedFlows);
        Assert.Equal(0, nodeB.Statistics.FailedFlows);
        Assert.Equal(0, unusedTerminal.Calls);
        Assert.Equal(1, echo.Calls);
        Assert.Equal(1, connector.Calls);
        RelayNextHopRequest request = connector.LastRequest!;
        Assert.Equal(a, request.LocalNodeId);
        Assert.Equal(b, request.NextHopId);
        Assert.Equal(routeId, request.RouteId);

        RelayAuthorizationContext contextA = authorizerA.LastContext!;
        Assert.Equal(a, contextA.LocalNodeId);
        Assert.Equal(principal, contextA.Principal);
        Assert.Equal(new[] { a, b }, contextA.Plan.Hops);
        Assert.Equal(b, contextA.Plan.NextHopId);
        Assert.False(contextA.Plan.IsTerminal);
        Assert.Equal(TsubasaSharp.TS1.Wire.FlowKind.ReliableBytes, authenticatorA.LastContext!.Flow.Kind);

        RelayAuthorizationContext contextB = authorizerB.LastContext!;
        Assert.Equal(b, contextB.LocalNodeId);
        Assert.Equal(principal, contextB.Principal);
        Assert.Equal(new[] { b }, contextB.Plan.Hops);
        Assert.Null(contextB.Plan.NextHopId);
        Assert.True(contextB.Plan.IsTerminal);
        Assert.Equal(routeId, contextB.Envelope.RouteId);
        Assert.Equal(envelope.RequestId, contextB.Envelope.RequestId);
        Assert.Single(contextB.Envelope.Route);
        Assert.Equal(1, authorizerA.Calls);
        Assert.Equal(1, authorizerB.Calls);
        Assert.Equal(1, authenticatorA.Calls);
        Assert.Equal(1, authenticatorB.Calls);
        Assert.Equal(principal, echo.LastContext!.Principal);
    }

    [Fact]
    public async Task Serve_admits_up_to_bound_then_refuses_with_busy_and_releases_the_slot()
    {
        RelayNodeId local = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayAuthenticatedPrincipal principal = NewPrincipal();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var terminal = new DelegateTerminalHandler(async (_, cancellationToken) =>
        {
            entered.TrySetResult();
            await gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        });
        var options = new RelayHopNodeOptions
        {
            MaxConcurrentFlows = 1,
            BufferSize = 512,
            PollInterval = TimeSpan.FromMilliseconds(2),
            HeaderTimeout = TimeSpan.FromSeconds(5),
            CleanupTimeout = TimeSpan.FromSeconds(2),
        };
        var node = new RelayHopNode(local, Topology(local, routeId, local), DelegateAuthenticator.Allow(principal),
            DelegateAuthorizer.Permit(), NoConnector(), terminal, options);
        await using var bed = new RelayLoopbackBed();
        bed.Serve(node, bed.Upstream.Server);
        byte[] header = RelayEnvelope.Create(routeId, ShareRequestId.New(), new[] { local }).Encode();

        Ts1Flow first = await bed.Upstream.Client.OpenReliableBytesAsync().WaitAsync(Timeout);
        await first.WaitUntilEstablishedAsync().WaitAsync(Timeout);
        try
        {
            await RelayTestOps.WriteAllAsync(first, header, CancellationToken.None);
            await entered.Task.WaitAsync(Timeout);
            Ts1Flow second = await bed.Upstream.Client.OpenReliableBytesAsync().WaitAsync(Timeout);
            Ts1SessionException refused = await Assert.ThrowsAsync<Ts1SessionException>(
                async () => await second.WaitUntilEstablishedAsync().WaitAsync(Timeout));
            Assert.Equal((ushort)Ts1ErrorCode.Busy, refused.Ts1Code);
            Assert.True(second.IsClosed);
            await RelayTestOps.WaitForAsync(() => node.Statistics.RejectedFlows == 1, "refused flow counter", CancellationToken.None);
            Assert.Equal(1, node.Statistics.ActiveFlows);
            Assert.Equal(1, node.Statistics.AcceptedFlows);
            Assert.Equal(0, node.Statistics.CompletedFlows);
            Assert.Equal(1, terminal.Calls);
        }
        finally
        {
            gate.TrySetResult();
        }

        await first.FinishAsync().WaitAsync(Timeout);
        await first.WaitUntilClosedAsync().WaitAsync(Timeout);
        Assert.True(first.ClosedNormally);
        await RelayTestOps.WaitForAsync(
            () => node.Statistics.CompletedFlows == 1 && node.Statistics.ActiveFlows == 0,
            "the first flow to finish and release its slot", CancellationToken.None);
        Assert.Equal(1, node.Statistics.RejectedFlows);
        Assert.Equal(0, node.Statistics.FailedFlows);
        bed.ThrowIfServerFaulted();
    }

    [Fact]
    public async Task Real_share_grant_ledger_authorizes_one_flow_then_quota_denies_the_next()
    {
        using var fixture = new RelayShareGrantFixture(maxAuthorizations: 1, maxBytes: 4096);
        RelayNodeId local = RelayNodeId.New();
        RelayNodeId[] route = [local];
        RelayTopology topology = Topology(local, fixture.RouteId, route);
        var echo = new EchoTerminalHandler();
        var node = new RelayHopNode(local, topology, DelegateAuthenticator.Allow(fixture.Principal),
            fixture.CreateAuthorizer(SharePermissions.Read | SharePermissions.Write), NoConnector(), echo,
            new RelayHopNodeOptions { BufferSize = 512, PollInterval = TimeSpan.FromMilliseconds(2) });
        await using var bed = new RelayLoopbackBed();
        bed.Serve(node, bed.Upstream.Server);

        Ts1Flow first = await bed.Upstream.Client.OpenReliableBytesAsync().WaitAsync(Timeout);
        await first.WaitUntilEstablishedAsync().WaitAsync(Timeout);
        byte[] payload = "synthetic quota request"u8.ToArray();
        await RelayTestOps.WriteAllAsync(first, RelayEnvelope.Create(fixture.RouteId, ShareRequestId.New(), route).Encode(), CancellationToken.None);
        await RelayTestOps.WriteAllAsync(first, payload, CancellationToken.None);
        await first.FinishAsync();
        Assert.Equal(payload, await RelayTestOps.ReadToEndAsync(first, CancellationToken.None).WaitAsync(Timeout));
        await first.WaitUntilClosedAsync().WaitAsync(Timeout);
        Assert.True(first.ClosedNormally);
        await RelayTestOps.WaitForAsync(() => node.Statistics.CompletedFlows == 1, "first ledger-authorized flow", CancellationToken.None);

        Ts1Flow second = await bed.Upstream.Client.OpenReliableBytesAsync().WaitAsync(Timeout);
        await second.WaitUntilEstablishedAsync().WaitAsync(Timeout);
        await RelayTestOps.WriteAllAsync(second, RelayEnvelope.Create(fixture.RouteId, ShareRequestId.New(), route).Encode(), CancellationToken.None);
        await second.WaitUntilClosedAsync().WaitAsync(Timeout);
        Assert.False(second.ClosedNormally);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, second.CloseReason);
        await RelayTestOps.WaitForAsync(
            () => node.Statistics.FailedFlows == 1 && node.Statistics.ActiveFlows == 0,
            "quota-denied flow cleanup", CancellationToken.None);
        Assert.Equal(1, echo.Calls);
        bed.ThrowIfServerFaulted();
    }

    [Fact]
    public async Task Upstream_reset_during_forwarding_is_typed_and_resets_the_next_hop_flow()
    {
        RelayNodeId a = RelayNodeId.New();
        RelayNodeId b = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayNodeId[] route = [a, b];
        RelayAuthenticatedPrincipal principal = NewPrincipal();
        await using var bed = new RelayLoopbackBed();
        var echo = new EchoTerminalHandler();
        var nodeB = new RelayHopNode(b, Topology(b, routeId, route), DelegateAuthenticator.Allow(principal),
            DelegateAuthorizer.Permit(), NoConnector(), echo, new RelayHopNodeOptions { PollInterval = TimeSpan.FromMilliseconds(2) });
        var connector = new DelegateConnector((_, _) => ValueTask.FromResult<Ts1Session?>(bed.Downstream.Client));
        var nodeA = new RelayHopNode(a, Topology(a, routeId, route), DelegateAuthenticator.Allow(principal),
            DelegateAuthorizer.Permit(), connector, NoTerminal(), new RelayHopNodeOptions { PollInterval = TimeSpan.FromMilliseconds(2) });
        bed.Serve(nodeB, bed.Downstream.Server);

        Ts1Flow client = await bed.Upstream.Client.OpenReliableBytesAsync().WaitAsync(Timeout);
        await RelayTestOps.WaitForAsync(() => bed.Upstream.Server.PendingAcceptFlowIds.Contains(client.FlowId),
            "upstream pending accept", CancellationToken.None);
        Ts1Flow inbound = await bed.Upstream.Server.AcceptFlowAsync(client.FlowId).WaitAsync(Timeout);
        await client.WaitUntilEstablishedAsync().WaitAsync(Timeout);
        await inbound.WaitUntilEstablishedAsync().WaitAsync(Timeout);
        Task<RelayFlowOutcome> handling = nodeA.HandleFlowAsync(bed.Upstream.Server, inbound);
        await RelayTestOps.WriteAllAsync(client, RelayEnvelope.Create(routeId, ShareRequestId.New(), route).Encode(), CancellationToken.None);
        byte[] chunk = "payload before upstream reset"u8.ToArray();
        await RelayTestOps.WriteAllAsync(client, chunk, CancellationToken.None);
        Assert.Equal(chunk, await RelayTestOps.ReadExactlyAsync(client, chunk.Length, CancellationToken.None).WaitAsync(Timeout));
        await client.ResetAsync(Ts1ErrorCode.Limit).WaitAsync(Timeout);

        RelayFlowOutcome outcome = await handling.WaitAsync(Timeout);
        Assert.Equal(RelayFlowOutcomeKind.UpstreamFailed, outcome.Kind);
        await RelayTestOps.WaitForAsync(
            () => nodeB.Statistics.FailedFlows == 1 && nodeB.Statistics.ActiveFlows == 0,
            "the next hop to observe its reset flow and release its slot", CancellationToken.None);
        Assert.False(client.ClosedNormally);
        await RelayTestOps.WaitForAsync(() => bed.Downstream.Server.PendingAcceptFlowIds.Count == 0,
            "no pending downstream flow after upstream reset", CancellationToken.None);
        bed.ThrowIfServerFaulted();
    }

    [Fact]
    public async Task Downstream_reset_during_forwarding_is_typed_and_resets_the_upstream_flow()
    {
        RelayNodeId a = RelayNodeId.New();
        RelayNodeId b = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayNodeId[] route = [a, b];
        RelayAuthenticatedPrincipal principal = NewPrincipal();
        await using var bed = new RelayLoopbackBed();
        var connector = new DelegateConnector((_, _) => ValueTask.FromResult<Ts1Session?>(bed.Downstream.Client));
        var nodeA = new RelayHopNode(a, Topology(a, routeId, route), DelegateAuthenticator.Allow(principal),
            DelegateAuthorizer.Permit(), connector, NoTerminal(), new RelayHopNodeOptions { PollInterval = TimeSpan.FromMilliseconds(2) });
        Ts1Flow client = await bed.Upstream.Client.OpenReliableBytesAsync().WaitAsync(Timeout);
        await RelayTestOps.WaitForAsync(() => bed.Upstream.Server.PendingAcceptFlowIds.Contains(client.FlowId),
            "upstream pending accept", CancellationToken.None);
        Ts1Flow inbound = await bed.Upstream.Server.AcceptFlowAsync(client.FlowId).WaitAsync(Timeout);
        await client.WaitUntilEstablishedAsync().WaitAsync(Timeout);
        await inbound.WaitUntilEstablishedAsync().WaitAsync(Timeout);
        Task<RelayFlowOutcome> handling = nodeA.HandleFlowAsync(bed.Upstream.Server, inbound);
        await RelayTestOps.WriteAllAsync(client, RelayEnvelope.Create(routeId, ShareRequestId.New(), route).Encode(), CancellationToken.None);
        await RelayTestOps.WaitForAsync(() => bed.Downstream.Server.PendingAcceptFlowIds.Count == 1,
            "downstream pending accept", CancellationToken.None);
        uint downstreamId = Assert.Single(bed.Downstream.Server.PendingAcceptFlowIds);
        Ts1Flow downstream = await bed.Downstream.Server.AcceptFlowAsync(downstreamId).WaitAsync(Timeout);
        await downstream.WaitUntilEstablishedAsync().WaitAsync(Timeout);
        byte[] forwarded = await RelayTestOps.ReadExactlyAsync(
            downstream, RelayEnvelope.HeaderLength, CancellationToken.None).WaitAsync(Timeout);
        Assert.True(RelayEnvelope.TryDecode(forwarded, out RelayEnvelope? forwardedEnvelope, out _));
        Assert.Equal(b, forwardedEnvelope!.HopId);
        Assert.Single(forwardedEnvelope.Route);
        await downstream.ResetAsync(Ts1ErrorCode.Limit).WaitAsync(Timeout);

        RelayFlowOutcome outcome = await handling.WaitAsync(Timeout);
        Assert.Equal(RelayFlowOutcomeKind.DownstreamFailed, outcome.Kind);
        await client.WaitUntilClosedAsync().WaitAsync(Timeout);
        Assert.False(client.ClosedNormally);
        await RelayTestOps.WaitForAsync(() => bed.Downstream.Server.PendingAcceptFlowIds.Count == 0,
            "no pending downstream flow after reset", CancellationToken.None);
    }

    [Fact]
    public async Task Cancelling_all_servers_resets_active_two_hop_flows_and_releases_slots()
    {
        RelayNodeId a = RelayNodeId.New();
        RelayNodeId b = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayNodeId[] route = [a, b];
        RelayAuthenticatedPrincipal principal = NewPrincipal();
        await using var bed = new RelayLoopbackBed();
        var connector = new DelegateConnector((_, _) => ValueTask.FromResult<Ts1Session?>(bed.Downstream.Client));
        var echo = new EchoTerminalHandler();
        var nodeA = new RelayHopNode(a, Topology(a, routeId, route), DelegateAuthenticator.Allow(principal),
            DelegateAuthorizer.Permit(), connector, NoTerminal(), new RelayHopNodeOptions { PollInterval = TimeSpan.FromMilliseconds(2) });
        var nodeB = new RelayHopNode(b, Topology(b, routeId, route), DelegateAuthenticator.Allow(principal),
            DelegateAuthorizer.Permit(), NoConnector(), echo, new RelayHopNodeOptions { PollInterval = TimeSpan.FromMilliseconds(2) });
        using var servingLifetime = new CancellationTokenSource();
        Task servingA = nodeA.ServeAsync(bed.Upstream.Server, servingLifetime.Token);
        Task servingB = nodeB.ServeAsync(bed.Downstream.Server, servingLifetime.Token);
        Ts1Flow client = await bed.Upstream.Client.OpenReliableBytesAsync().WaitAsync(Timeout);
        await client.WaitUntilEstablishedAsync().WaitAsync(Timeout);
        await RelayTestOps.WriteAllAsync(client, RelayEnvelope.Create(routeId, ShareRequestId.New(), route).Encode(), CancellationToken.None);
        byte[] chunk = "payload before cooperative server cancellation"u8.ToArray();
        await RelayTestOps.WriteAllAsync(client, chunk, CancellationToken.None);
        Assert.Equal(chunk, await RelayTestOps.ReadExactlyAsync(client, chunk.Length, CancellationToken.None).WaitAsync(Timeout));

        servingLifetime.Cancel();
        await Task.WhenAll(servingA, servingB).WaitAsync(Timeout);
        await client.WaitUntilClosedAsync().WaitAsync(Timeout);
        Assert.False(client.ClosedNormally);
        Assert.Equal(0, nodeA.Statistics.ActiveFlows);
        Assert.Equal(0, nodeB.Statistics.ActiveFlows);
        Assert.Equal(1, nodeA.Statistics.FailedFlows);
        Assert.Equal(1, nodeB.Statistics.FailedFlows);
    }
}