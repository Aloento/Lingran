using TsubasaSharp.V1.Identity;

namespace TsubasaSharp.V1.Relay.Tests;

public sealed class RelayTopologyTests
{
    private static RelayTopologyValidationError ValidationError(Action action) =>
        Assert.Throws<RelayTopologyValidationException>(action).Error;

    [Fact]
    public void Compile_creates_only_suffix_plans_for_the_local_node()
    {
        RelayNodeId a = RelayNodeId.New();
        RelayNodeId b = RelayNodeId.New();
        RelayNodeId c = RelayNodeId.New();
        RelayRouteId forward = RelayRouteId.New();
        RelayRouteId partial = RelayRouteId.New();
        var definitions = new[]
        {
            new RelayRouteDefinition(forward, new[] { a, b, c }),
            new RelayRouteDefinition(partial, new[] { b, c }),
        };

        RelayTopology topologyA = RelayTopology.Compile(a, definitions);
        RelayTopology topologyB = RelayTopology.Compile(b, definitions);
        RelayTopology topologyC = RelayTopology.Compile(c, definitions);
        Assert.Single(topologyA.Plans);
        Assert.Equal(2, topologyB.Plans.Count);
        Assert.Equal(2, topologyC.Plans.Count);

        RelayRoutePlan planA = topologyA.Plans[0];
        Assert.Equal(forward, planA.RouteId);
        Assert.True(planA.Hops.SequenceEqual(new[] { a, b, c }));
        Assert.Equal(a, planA.LocalHopId);
        Assert.Equal(b, planA.NextHopId);
        Assert.Equal(c, planA.FinalHopId);
        Assert.False(planA.IsTerminal);

        RelayRoutePlan planB = topologyB.Plans.Single(p => p.RouteId == forward);
        Assert.True(planB.Hops.SequenceEqual(new[] { b, c }));
        Assert.Equal(c, planB.NextHopId);
        RelayRoutePlan terminal = topologyC.Plans.Single(p => p.RouteId == forward);
        Assert.True(terminal.Hops.SequenceEqual(new[] { c }));
        Assert.Null(terminal.NextHopId);
        Assert.True(terminal.IsTerminal);
    }

    [Fact]
    public void Resolve_requires_the_exact_remaining_route_and_never_falls_back()
    {
        RelayNodeId a = RelayNodeId.New();
        RelayNodeId b = RelayNodeId.New();
        RelayNodeId c = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        var definitions = new[] { new RelayRouteDefinition(routeId, new[] { a, b, c }) };
        RelayTopology topologyA = RelayTopology.Compile(a, definitions);
        RelayTopology topologyB = RelayTopology.Compile(b, definitions);

        RelayEnvelope forA = RelayEnvelope.Create(routeId, ShareRequestId.New(), new[] { a, b, c });
        RelayTopologyResolution matchA = topologyA.Resolve(forA);
        Assert.Equal(RelayTopologyResolutionStatus.Matched, matchA.Status);
        Assert.NotNull(matchA.Plan);
        Assert.Equal(b, matchA.Plan.NextHopId);
        Assert.False(topologyA.TryResolve(EnvelopeWith(RelayRouteId.New(), new[] { a, b, c }), out _));

        // The next hop accepts the rewritten suffix only, not the earlier hop's full route.
        RelayEnvelope forB = RelayEnvelope.Create(routeId, ShareRequestId.New(), new[] { b, c });
        RelayTopologyResolution matchB = topologyB.Resolve(forB);
        Assert.Equal(RelayTopologyResolutionStatus.Matched, matchB.Status);
        Assert.Equal(RelayTopologyResolutionStatus.RouteMismatch, topologyB.Resolve(forA).Status);

        Assert.Equal(RelayTopologyResolutionStatus.RouteMismatch,
            topologyA.Resolve(EnvelopeWith(routeId, new[] { a, c })).Status);
        Assert.Equal(RelayTopologyResolutionStatus.RouteMismatch,
            topologyA.Resolve(EnvelopeWith(routeId, new[] { b, c })).Status);
        Assert.Equal(RelayTopologyResolutionStatus.UnknownRoute,
            topologyA.Resolve(EnvelopeWith(RelayRouteId.New(), new[] { a, b, c })).Status);
    }

    [Fact]
    public void Compile_rejects_duplicates_empty_cycles_missing_hops_and_oversized_configuration()
    {
        RelayNodeId a = RelayNodeId.New();
        RelayNodeId b = RelayNodeId.New();
        RelayRouteId routeId = RelayRouteId.New();
        RelayNodeId[] seven = Enumerable.Range(0, 7).Select(_ => RelayNodeId.New()).ToArray();

        Assert.Equal(RelayTopologyValidationError.InvalidLocalNodeId,
            ValidationError(() => RelayTopology.Compile(default, new[] { new RelayRouteDefinition(routeId, new[] { a }) })));
        Assert.Equal(RelayTopologyValidationError.NullDefinition,
            ValidationError(() => RelayTopology.Compile(a, new RelayRouteDefinition[] { null! })));
        Assert.Equal(RelayTopologyValidationError.InvalidRouteId,
            ValidationError(() => RelayTopology.Compile(a, new[] { new RelayRouteDefinition(default, new[] { a }) })));
        Assert.Equal(RelayTopologyValidationError.DuplicateRouteId,
            ValidationError(() => RelayTopology.Compile(a, new[]
            {
                new RelayRouteDefinition(routeId, new[] { a }),
                new RelayRouteDefinition(routeId, new[] { a, b }),
            })));
        Assert.Equal(RelayTopologyValidationError.EmptyRoute,
            ValidationError(() => RelayTopology.Compile(a, new[] { new RelayRouteDefinition(routeId, Array.Empty<RelayNodeId>()) })));
        Assert.Equal(RelayTopologyValidationError.TooManyHops,
            ValidationError(() => RelayTopology.Compile(a, new[] { new RelayRouteDefinition(routeId, seven) })));
        Assert.Equal(RelayTopologyValidationError.EmptyHop,
            ValidationError(() => RelayTopology.Compile(a, new[] { new RelayRouteDefinition(routeId, new[] { a, default(RelayNodeId) }) })));
        Assert.Equal(RelayTopologyValidationError.DuplicateHop,
            ValidationError(() => RelayTopology.Compile(a, new[] { new RelayRouteDefinition(routeId, new[] { a, a }) })));
        Assert.Equal(RelayTopologyValidationError.DuplicateHop,
            ValidationError(() => RelayTopology.Compile(a, new[] { new RelayRouteDefinition(routeId, new[] { a, b, a }) })));
        Assert.Equal(RelayTopologyValidationError.TooManyRoutes,
            ValidationError(() => RelayTopology.Compile(a, new[]
            {
                new RelayRouteDefinition(RelayRouteId.New(), new[] { a }),
                new RelayRouteDefinition(RelayRouteId.New(), new[] { a, b }),
            }, new RelayTopologyOptions { MaxRoutes = 1 })));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RelayTopologyOptions { MaxRoutes = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RelayTopologyOptions { MaxHopsPerRoute = 7 }.Validate());
    }

    [Fact]
    public void Six_hop_route_is_accepted_and_local_not_in_any_route_has_no_plan()
    {
        RelayNodeId[] hops = Enumerable.Range(0, 6).Select(_ => RelayNodeId.New()).ToArray();
        RelayRouteId routeId = RelayRouteId.New();
        RelayTopology topology = RelayTopology.Compile(hops[0], new[] { new RelayRouteDefinition(routeId, hops) });
        Assert.Single(topology.Plans);
        Assert.Equal(hops[1], topology.Plans[0].NextHopId);
        RelayTopology absent = RelayTopology.Compile(RelayNodeId.New(), new[] { new RelayRouteDefinition(RelayRouteId.New(), new[] { RelayNodeId.New() }) });
        Assert.Equal(0, absent.RouteCount);
        Assert.Equal(RelayTopologyResolutionStatus.UnknownRoute, absent.Resolve(EnvelopeWith(routeId, hops)).Status);
    }

    private static RelayEnvelope EnvelopeWith(RelayRouteId routeId, RelayNodeId[] hops) =>
        RelayEnvelope.Create(routeId, ShareRequestId.New(), hops);
}