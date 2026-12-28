namespace TsubasaSharp.V1.Relay;

/// <summary>Outcome of checking an envelope route against the local compiled whitelist.</summary>
public enum RelayTopologyResolutionStatus
{
    Matched = 0,
    UnknownRoute = 1,
    RouteMismatch = 2,
}

/// <summary>A fail-closed reason a relay topology could not be compiled.</summary>
public enum RelayTopologyValidationError
{
    None = 0,
    InvalidLocalNodeId = 1,
    InvalidOptions = 2,
    NullDefinition = 3,
    InvalidRouteId = 4,
    DuplicateRouteId = 5,
    EmptyRoute = 6,
    TooManyRoutes = 7,
    TooManyHops = 8,
    EmptyHop = 9,
    DuplicateHop = 10,
}

/// <summary>Thrown when a configured relay topology fails validation.</summary>
public sealed class RelayTopologyValidationException : Exception
{
    /// <summary>Creates a validation exception with a stable machine-readable reason.</summary>
    public RelayTopologyValidationException(RelayTopologyValidationError error, string message)
        : base(message)
    {
        Error = error;
    }

    /// <summary>The validation failure classification.</summary>
    public RelayTopologyValidationError Error { get; }
}

/// <summary>Admin-configured upper bounds for one compiled topology whitelist.</summary>
public sealed record RelayTopologyOptions
{
    /// <summary>Maximum number of route definitions examined. Defaults to 1024; allowed range 1..65536.</summary>
    public int MaxRoutes { get; init; } = 1024;

    /// <summary>Maximum hops in one route. Defaults to 6; allowed range 1..6 (the wire format ceiling).</summary>
    public int MaxHopsPerRoute { get; init; } = RelayEnvelope.MaxRouteHops;

    /// <summary>Validates this options instance.</summary>
    public void Validate()
    {
        if (MaxRoutes is < 1 or > 65536)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxRoutes), "MaxRoutes must be between 1 and 65536.");
        }

        if (MaxHopsPerRoute is < 1 or > RelayEnvelope.MaxRouteHops)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxHopsPerRoute), "MaxHopsPerRoute must be between 1 and 6.");
        }
    }
}

/// <summary>
/// One configured whitelist entry. Hops is the full remaining route from the first receiving hop
/// through the final destination; the originating client is not listed.
/// </summary>
public sealed class RelayRouteDefinition
{
    /// <summary>Stores an unvalidated definition for compilation; the hops are defensively copied.</summary>
    public RelayRouteDefinition(RelayRouteId routeId, IReadOnlyList<RelayNodeId> hops)
    {
        RouteId = routeId;
        ArgumentNullException.ThrowIfNull(hops);
        Hops = Array.AsReadOnly(hops.ToArray());
    }

    /// <summary>The configured route identifier.</summary>
    public RelayRouteId RouteId { get; }

    /// <summary>The full configured hop sequence copied at construction.</summary>
    public IReadOnlyList<RelayNodeId> Hops { get; }
}

/// <summary>The local node's whitelist plan for one route suffix.</summary>
public sealed class RelayRoutePlan
{
    private readonly RelayNodeId[] _hops;
    private readonly IReadOnlyList<RelayNodeId> _view;

    internal RelayRoutePlan(RelayRouteId routeId, RelayNodeId[] suffix)
    {
        RouteId = routeId;
        _hops = suffix;
        _view = Array.AsReadOnly(suffix);
    }

    /// <summary>The route identifier.</summary>
    public RelayRouteId RouteId { get; }

    /// <summary>The remaining hop suffix beginning with this local node and ending at the destination.</summary>
    public IReadOnlyList<RelayNodeId> Hops => _view;

    /// <summary>This local hop (the first route element).</summary>
    public RelayNodeId LocalHopId => _hops[0];

    /// <summary>The final destination hop (the last route element).</summary>
    public RelayNodeId FinalHopId => _hops[^1];

    /// <summary>The configured next hop, or null when this local node is the terminal destination.</summary>
    public RelayNodeId? NextHopId => _hops.Length > 1 ? _hops[1] : null;

    /// <summary>True when this local node is the final hop of the configured route.</summary>
    public bool IsTerminal => _hops.Length == 1;
}

/// <summary>The result of matching a decoded envelope to a configured route suffix.</summary>
public readonly record struct RelayTopologyResolution(RelayTopologyResolutionStatus Status, RelayRoutePlan? Plan);

/// <summary>
/// Immutable compiled relay whitelist. Only exact configured route identifiers, node suffixes,
/// and hop sequences are admitted; there are no default routes, wildcards, ACLs, or domain or IP lookups.
/// </summary>
public sealed class RelayTopology
{
    private readonly Dictionary<RelayRouteId, RelayRoutePlan> _plans;
    private readonly IReadOnlyList<RelayRoutePlan> _planView;

    private RelayTopology(RelayNodeId localNodeId, Dictionary<RelayRouteId, RelayRoutePlan> plans, RelayRoutePlan[] ordered)
    {
        LocalNodeId = localNodeId;
        _plans = plans;
        _planView = Array.AsReadOnly(ordered);
    }

    /// <summary>The node identifier this compiled whitelist belongs to.</summary>
    public RelayNodeId LocalNodeId { get; }

    /// <summary>The number of configured routes that contain this local node.</summary>
    public int RouteCount => _plans.Count;

    /// <summary>The plans applicable to this node, in configuration order.</summary>
    public IReadOnlyList<RelayRoutePlan> Plans => _planView;

    /// <summary>
    /// Validates every definition first, then compiles the suffixes that start at the local node.
    /// Definitions for other nodes participate in duplicate/cycle validation but produce no local plan.
    /// </summary>
    /// <exception cref="RelayTopologyValidationException">The configuration violates a topology invariant.</exception>
    public static RelayTopology Compile(
        RelayNodeId localNodeId,
        IEnumerable<RelayRouteDefinition> definitions,
        RelayTopologyOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(definitions);
        if (localNodeId.IsEmpty)
        {
            throw new RelayTopologyValidationException(RelayTopologyValidationError.InvalidLocalNodeId, "The local node identifier must be non-empty.");
        }

        options ??= new RelayTopologyOptions();
        options.Validate();

        var accepted = new List<RelayRouteDefinition>();
        var routeIds = new HashSet<RelayRouteId>();
        foreach (RelayRouteDefinition? definition in definitions)
        {
            if (accepted.Count == options.MaxRoutes)
            {
                throw new RelayTopologyValidationException(RelayTopologyValidationError.TooManyRoutes, "The topology contains more route definitions than allowed.");
            }

            if (definition is null)
            {
                throw new RelayTopologyValidationException(RelayTopologyValidationError.NullDefinition, "A route definition is null.");
            }

            if (definition.RouteId.IsEmpty)
            {
                throw new RelayTopologyValidationException(RelayTopologyValidationError.InvalidRouteId, "A route identifier is empty.");
            }

            if (!routeIds.Add(definition.RouteId))
            {
                throw new RelayTopologyValidationException(RelayTopologyValidationError.DuplicateRouteId, "Two route definitions use the same route identifier.");
            }

            IReadOnlyList<RelayNodeId> hops = definition.Hops;
            if (hops.Count == 0)
            {
                throw new RelayTopologyValidationException(RelayTopologyValidationError.EmptyRoute, "A route must contain at least one hop.");
            }

            if (hops.Count > options.MaxHopsPerRoute)
            {
                throw new RelayTopologyValidationException(RelayTopologyValidationError.TooManyHops, "A route contains more hops than allowed.");
            }

            var seen = new HashSet<RelayNodeId>();
            foreach (RelayNodeId hop in hops)
            {
                if (hop.IsEmpty)
                {
                    throw new RelayTopologyValidationException(RelayTopologyValidationError.EmptyHop, "A route contains an empty hop.");
                }

                if (!seen.Add(hop))
                {
                    throw new RelayTopologyValidationException(RelayTopologyValidationError.DuplicateHop, "A route repeats a hop (a cycle or self-loop).");
                }
            }

            accepted.Add(definition);
        }

        var plans = new Dictionary<RelayRouteId, RelayRoutePlan>();
        var ordered = new List<RelayRoutePlan>();
        foreach (RelayRouteDefinition definition in accepted)
        {
            int index = -1;
            for (int i = 0; i < definition.Hops.Count; i++)
            {
                if (definition.Hops[i] == localNodeId)
                {
                    index = i;
                    break;
                }
            }

            if (index < 0)
            {
                continue;
            }

            var suffix = new RelayNodeId[definition.Hops.Count - index];
            for (int i = 0; i < suffix.Length; i++)
            {
                suffix[i] = definition.Hops[index + i];
            }

            var plan = new RelayRoutePlan(definition.RouteId, suffix);
            plans.Add(definition.RouteId, plan);
            ordered.Add(plan);
        }

        return new RelayTopology(localNodeId, plans, ordered.ToArray());
    }

    /// <summary>
    /// Resolves an envelope only when its route identifier names a compiled local plan and its
    /// current hop plus complete remaining suffix exactly equal that plan. Failures never fall back.
    /// </summary>
    public RelayTopologyResolution Resolve(RelayEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!_plans.TryGetValue(envelope.RouteId, out RelayRoutePlan? plan))
        {
            return new RelayTopologyResolution(RelayTopologyResolutionStatus.UnknownRoute, null);
        }

        if (envelope.HopId != LocalNodeId || !envelope.Route.SequenceEqual(plan.Hops))
        {
            return new RelayTopologyResolution(RelayTopologyResolutionStatus.RouteMismatch, null);
        }

        return new RelayTopologyResolution(RelayTopologyResolutionStatus.Matched, plan);
    }

    /// <summary>Non-throwing convenience wrapper over <see cref="Resolve"/>.</summary>
    public bool TryResolve(RelayEnvelope envelope, out RelayRoutePlan? plan)
    {
        RelayTopologyResolution resolution = Resolve(envelope);
        plan = resolution.Plan;
        return resolution.Status == RelayTopologyResolutionStatus.Matched;
    }
}
