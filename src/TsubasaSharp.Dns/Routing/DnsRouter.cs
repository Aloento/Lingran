using System.Text.RegularExpressions;

namespace TsubasaSharp.Dns;

/// <summary>
/// Selects exactly one named pool before any upstream I/O, using an atomically replaceable rule snapshot.
/// Policy validation is completed before a new snapshot becomes visible; a rejected update leaves the old snapshot active.
/// </summary>
public sealed class DnsRouter : IDnsResolver
{
    private sealed record CompiledRoute(DnsDomainPattern Pattern, string PoolId);

    private sealed record CompiledBlock(DnsDomainPattern Pattern, DnsRcode Rcode);

    private sealed class Snapshot
    {
        public Snapshot(
            DnsRoutingConfiguration source,
            CompiledRoute[] routes,
            CompiledBlock[] blocks,
            DnsDomainPattern[] privateSuffixes)
        {
            Source = source;
            Routes = routes;
            Blocks = blocks;
            PrivateSuffixes = privateSuffixes;
        }

        public DnsRoutingConfiguration Source { get; }
        public CompiledRoute[] Routes { get; }
        public CompiledBlock[] Blocks { get; }
        public DnsDomainPattern[] PrivateSuffixes { get; }
    }

    private readonly Dictionary<string, DnsPool> _pools;
    private readonly DnsRouterOptions _options;
    private readonly Func<DnsDomainMatchKind, string, DnsDomainPattern> _patternFactory;
    private readonly object _reloadGate = new();
    private Snapshot _snapshot;

    public DnsRouter(
        IEnumerable<DnsPool> pools,
        DnsRouterOptions options,
        DnsRoutingConfiguration? configuration = null)
        : this(pools, options, configuration, patternFactory: null)
    {
    }

    // Internal seam for deterministic policy-match timeout tests.
    internal DnsRouter(
        IEnumerable<DnsPool> pools,
        DnsRouterOptions options,
        DnsRoutingConfiguration? configuration,
        Func<DnsDomainMatchKind, string, DnsDomainPattern>? patternFactory)
    {
        ArgumentNullException.ThrowIfNull(pools);
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _patternFactory = patternFactory ?? (static (kind, pattern) => new DnsDomainPattern(kind, pattern));
        _pools = new Dictionary<string, DnsPool>(StringComparer.Ordinal);
        foreach (DnsPool pool in pools)
        {
            ArgumentNullException.ThrowIfNull(pool);
            if (!_pools.TryAdd(pool.Id, pool))
            {
                throw new ArgumentException($"Duplicate DNS pool id '{pool.Id}'.", nameof(pools));
            }
        }

        if (_pools.Count == 0)
        {
            throw new ArgumentException("At least one DNS pool is required.", nameof(pools));
        }

        if (!_pools.ContainsKey(options.DefaultPoolId))
        {
            throw new ArgumentException($"Default pool '{options.DefaultPoolId}' does not exist.", nameof(options));
        }

        DnsDomainPattern[] privateSuffixes = options.PrivateDomainSuffixes
            .Select(suffix => _patternFactory(DnsDomainMatchKind.DomainSuffix, suffix))
            .ToArray();
        _snapshot = Compile(configuration ?? DnsRoutingConfiguration.Empty, privateSuffixes);
    }

    public IReadOnlyDictionary<string, DnsPool> Pools => _pools;

    public DnsRouterOptions Options => _options;

    public DnsRoutingConfiguration Configuration => Volatile.Read(ref _snapshot).Source;

    /// <summary>Validate and atomically publish a new routing policy. On failure the previous policy remains active.</summary>
    public void UpdateRouting(DnsRoutingConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        lock (_reloadGate)
        {
            Snapshot next = Compile(configuration, _snapshot.PrivateSuffixes);
            Volatile.Write(ref _snapshot, next);
        }
    }

    /// <summary>
    /// Evaluate only the block rules of the active snapshot without performing any upstream I/O.
    /// A regular expression that exceeds its bounded match timeout throws
    /// <see cref="RegexMatchTimeoutException"/>; callers must treat that as denial (for example SERVFAIL),
    /// never as a non-match.
    /// </summary>
    public bool TryGetBlockRcode(DnsName name, out DnsRcode rcode)
    {
        ArgumentNullException.ThrowIfNull(name);
        Snapshot snapshot = Volatile.Read(ref _snapshot);
        foreach (CompiledBlock block in snapshot.Blocks)
        {
            if (block.Pattern.Matches(name))
            {
                rcode = block.Rcode;
                return true;
            }
        }

        rcode = default;
        return false;
    }

    public DnsPoolHealthSnapshot GetPoolHealth(string poolId)
    {
        return GetPool(poolId).GetHealth();
    }

    public DnsPool GetPool(string poolId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(poolId);
        return _pools.TryGetValue(poolId, out DnsPool? pool)
            ? pool
            : throw new KeyNotFoundException($"DNS pool '{poolId}' does not exist.");
    }

    /// <summary>
    /// Resolve one recursive query. Returns null only for a packet that already claims to be a response;
    /// all other rejected or failed transactions receive an explicit error response.
    /// </summary>
    public async ValueTask<DnsMessage?> ResolveAsync(DnsMessage query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        cancellationToken.ThrowIfCancellationRequested();
        DnsMessage? validationError = DnsResponses.ValidateQuery(query);
        if (validationError is not null)
        {
            return validationError;
        }

        if (query.IsResponse)
        {
            return null;
        }

        if (_options.RequireRecursionDesired && !query.RecursionDesired)
        {
            return DnsResponses.Error(query, DnsRcode.Refused);
        }

        DnsQuestion question = query.Questions[0];
        if (question.Type == DnsRecordType.ANY)
        {
            return DnsResponses.Error(query, DnsRcode.Refused);
        }

        try
        {
            Snapshot snapshot = Volatile.Read(ref _snapshot);
            foreach (CompiledBlock block in snapshot.Blocks)
            {
                if (block.Pattern.Matches(question.Name))
                {
                    return DnsResponses.Error(query, block.Rcode);
                }
            }

            if (!_options.Ipv6Enabled && question.Type == DnsRecordType.AAAA)
            {
                return DnsResponses.Create(query, DnsRcode.NoError);
            }

            string poolId = _options.DefaultPoolId;
            foreach (CompiledRoute route in snapshot.Routes)
            {
                if (route.Pattern.Matches(question.Name))
                {
                    poolId = route.PoolId;
                    break;
                }
            }

            DnsPool pool = _pools[poolId];
            if (!pool.IsLocal && !_options.AllowPrivateDomainsThroughRemotePools && IsPrivateName(question.Name, snapshot.PrivateSuffixes))
            {
                return DnsResponses.Error(query, _options.PrivateDomainRcode);
            }

            DnsMessage response = await pool.ResolveAsync(query, cancellationToken).ConfigureAwait(false);
            if (response.IsResponse == false || response.Id != query.Id || response.Truncated)
            {
                return DnsResponses.Error(query, DnsRcode.ServerFailure);
            }

            return response;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            // Policy-match timeouts, validation, and transport failures are denied with SERVFAIL
            // and never trigger another rule, pool, retry, or plaintext path.
            return DnsResponses.Error(query, DnsRcode.ServerFailure);
        }
    }

    private Snapshot Compile(DnsRoutingConfiguration configuration, DnsDomainPattern[] privateSuffixes)
    {
        CompiledRoute[] routes = new CompiledRoute[configuration.Routes.Count];
        for (int i = 0; i < routes.Length; i++)
        {
            DnsPoolRouteRule rule = configuration.Routes[i];
            ArgumentNullException.ThrowIfNull(rule);
            ArgumentException.ThrowIfNullOrWhiteSpace(rule.PoolId);
            if (!_pools.ContainsKey(rule.PoolId))
            {
                throw new ArgumentException($"Route for '{rule.Pattern}' references missing pool '{rule.PoolId}'.", nameof(configuration));
            }
            routes[i] = new CompiledRoute(_patternFactory(rule.Kind, rule.Pattern), rule.PoolId);
        }

        CompiledBlock[] blocks = new CompiledBlock[configuration.Blocks.Count];
        for (int i = 0; i < blocks.Length; i++)
        {
            DnsBlockRule rule = configuration.Blocks[i];
            ArgumentNullException.ThrowIfNull(rule);
            blocks[i] = new CompiledBlock(_patternFactory(rule.Kind, rule.Pattern), rule.Rcode);
        }

        return new Snapshot(configuration, routes, blocks, privateSuffixes);
    }

    private static bool IsPrivateName(DnsName name, DnsDomainPattern[] privateSuffixes)
    {
        if (name.LabelCount == 1)
        {
            return true;
        }

        foreach (DnsDomainPattern suffix in privateSuffixes)
        {
            if (suffix.Matches(name))
            {
                return true;
            }
        }

        return false;
    }
}
