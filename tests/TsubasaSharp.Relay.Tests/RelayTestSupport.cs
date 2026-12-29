using TsubasaSharp.Identity;

namespace TsubasaSharp.Relay.Tests;

internal static class RelayTestOps
{
    public static RelayAuthorizationContext CreateAuthorizationContext(
        RelayRouteId routeId, RelayAuthenticatedPrincipal principal)
    {
        RelayNodeId local = RelayNodeId.New();
        var definitions = new[] { new RelayRouteDefinition(routeId, new[] { local }) };
        RelayTopology topology = RelayTopology.Compile(local, definitions);
        RelayRoutePlan plan = topology.Plans[0];
        RelayEnvelope envelope = RelayEnvelope.Create(routeId, ShareRequestId.New(), plan.Hops);
        return new RelayAuthorizationContext(local, plan, envelope, principal);
    }
}
