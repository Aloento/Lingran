using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Config;

namespace TsubasaSharp.Dns.Host;

public sealed partial class DnsHost
{
    /// <summary>
    /// Validates and composes a DNS host from a parsed client configuration plus explicit host options.
    /// This method never binds a socket, performs DNS resolution, contacts an upstream, or modifies system
    /// networking. StartAsync performs the bind. Errors are returned as stable codes; malformed structures
    /// that cannot be inspected safely are reported as invalid DNS configuration rather than thrown.
    /// </summary>
    public static DnsHostCreateResult Create(DnsConfig config, DnsHostOptions? options = null)
        => CreateCore(config, options, patternFactory: null);

    // Internal seam for deterministic policy-match timeout tests; it is not a public configuration knob.
    internal static DnsHostCreateResult Create(
        DnsConfig config,
        DnsHostOptions? options,
        Func<DnsDomainMatchKind, string, DnsDomainPattern>? patternFactory)
        => CreateCore(config, options, patternFactory);

    private static DnsHostCreateResult CreateCore(
        DnsConfig config,
        DnsHostOptions? options,
        Func<DnsDomainMatchKind, string, DnsDomainPattern>? patternFactory)
    {
        ArgumentNullException.ThrowIfNull(config);
        options ??= new DnsHostOptions();
        var trustRootClones = new List<X509Certificate2>();

        DnsHostCreateResult Fail(string code, string message) => FailWith(new DnsHostError(code, message));

        DnsHostCreateResult FailWith(DnsHostError error)
        {
            foreach (X509Certificate2 certificate in trustRootClones)
            {
                certificate.Dispose();
            }

            trustRootClones.Clear();
            return new DnsHostCreateResult(null, error);
        }

        DnsHostError? error = ValidateBaseOptions(options);
        if (error is not null)
        {
            return FailWith(error);
        }

        if (config.Mode == DnsMode.System)
        {
            if (!config.Pools.IsDefaultOrEmpty)
            {
                return Fail(DnsHostErrorCodes.InvalidDnsConfig, "A system-mode DnsConfig cannot also declare custom pools.");
            }

            if (config.DefaultPool is not null)
            {
                return Fail(DnsHostErrorCodes.InvalidDnsConfig, "A system-mode DnsConfig cannot declare a custom default pool.");
            }

            if (config.FakeIp is not null && (config.FakeIp.Enabled || !config.FakeIp.Prefixes.IsDefaultOrEmpty))
            {
                return Fail(DnsHostErrorCodes.InvalidDnsConfig, "Fake-IP requires custom DNS pools and is not valid in system DNS mode.");
            }

            return Fail(
                DnsHostErrorCodes.SystemModeUnsupported,
                "DNS mode 'system' is unsupported by DnsHost because it would require an implicit operating-system resolver. Provide explicit custom DNS upstreams; this host never performs an OS DNS lookup or automatic fallback.");
        }

        if (config.Mode != DnsMode.Custom)
        {
            return Fail(DnsHostErrorCodes.InvalidDnsConfig, "The DnsConfig mode is not supported.");
        }

        error = ValidateCustomConfig(config);
        if (error is not null)
        {
            return FailWith(error);
        }

        var poolIds = new HashSet<string>(config.Pools.Select(static pool => pool.Id), StringComparer.Ordinal);
        foreach (KeyValuePair<string, DnsHostPoolOptions> entry in options.PoolOptions)
        {
            if (!poolIds.Contains(entry.Key))
            {
                return Fail(DnsHostErrorCodes.InvalidOptions, "DnsHostOptions.PoolOptions contains an entry that does not match any config pool id: '" + entry.Key + "'.");
            }
        }

        bool fakeIpEnabled = config.FakeIp.Enabled;
        if (fakeIpEnabled)
        {
            if (options.FakeIp is null)
            {
                return Fail(
                    DnsHostErrorCodes.FakeIpOptionsRequired,
                    "The DNS config enables Fake-IP, so DnsHostOptions.FakeIp must provide an explicit session id and at least one explicit domain rule.");
            }

            error = ValidateFakeIpHostOptions(options.FakeIp);
            if (error is not null)
            {
                return FailWith(error);
            }
        }
        else if (options.FakeIp is not null)
        {
            return Fail(DnsHostErrorCodes.FakeIpOptionsNotAllowed, "DnsHostOptions.FakeIp is only valid when the DNS config enables Fake-IP.");
        }

        var hostBootstrap = new Dictionary<string, IPAddress[]>(StringComparer.Ordinal);
        error = MergeBootstrapEntries(hostBootstrap, options.BootstrapAddresses, "host");
        if (error is not null)
        {
            return FailWith(error);
        }

        X509Certificate2Collection? trustStore = null;
        if (options.TrustRoots is not null)
        {
            try
            {
                var clones = new X509Certificate2Collection();
                foreach (X509Certificate2 certificate in options.TrustRoots)
                {
                    X509Certificate2 clone = X509CertificateLoader.LoadCertificate(certificate.RawData);
                    trustRootClones.Add(clone);
                    clones.Add(clone);
                }

                trustStore = clones;
            }
            catch (Exception ex) when (ex is CryptographicException or InvalidOperationException or ArgumentException)
            {
                return Fail(DnsHostErrorCodes.InvalidOptions, "An explicit TLS trust root could not be read: " + ex.Message);
            }
        }

        var poolBuilds = new List<(DnsPool Pool, PoolStatusSource Status, DnsBootstrapResolver Bootstrap)>();
        foreach (DnsPoolConfig poolConfig in config.Pools)
        {
            DnsHostPoolOptions poolOptions =
                options.PoolOptions.TryGetValue(poolConfig.Id, out DnsHostPoolOptions? configured) && configured is not null
                    ? configured
                    : new DnsHostPoolOptions();

            var poolBootstrap = new Dictionary<string, IPAddress[]>(hostBootstrap, StringComparer.Ordinal);
            if (poolOptions.BootstrapAddresses is not null)
            {
                error = MergeBootstrapEntries(poolBootstrap, poolOptions.BootstrapAddresses, "pool '" + poolConfig.Id + "'");
                if (error is not null)
                {
                    return FailWith(error);
                }
            }

            foreach (DnsUpstreamConfig upstreamConfig in poolConfig.Upstreams)
            {
                string? encryptedHost = GetEncryptedHostName(upstreamConfig);
                if (encryptedHost is not null && !IsIpLiteralHost(encryptedHost))
                {
                    string? hostKey = NormalizeBootstrapHost(encryptedHost);
                    if (hostKey is null || !poolBootstrap.ContainsKey(hostKey))
                    {
                        return Fail(
                            DnsHostErrorCodes.BootstrapRequired,
                            "Encrypted upstream host '" + encryptedHost + "' in pool '" + poolConfig.Id + "' has no explicit bootstrap address. " +
                            "Configure DnsHostOptions.BootstrapAddresses or that pool's BootstrapAddresses. The host never uses the OS resolver as a bootstrap fallback.");
                    }
                }
            }

            DnsBootstrapResolver bootstrap;
            try
            {
                bootstrap = new DnsBootstrapResolver(timeProvider: options.TimeProvider);
                foreach (KeyValuePair<string, IPAddress[]> entry in poolBootstrap)
                {
                    bootstrap.AddConfiguredAddresses(entry.Key, entry.Value);
                }
            }
            catch (ArgumentException ex)
            {
                return Fail(DnsHostErrorCodes.InvalidOptions, "Bootstrap addresses for pool '" + poolConfig.Id + "' are invalid: " + ex.Message);
            }

            var upstreamSettings = new DnsUpstreamOptions
            {
                Timeout = poolOptions.Timeout,
                MaxResponseBytes = options.MaxUpstreamResponseBytes,
                MaxHttpHeaderBytes = options.MaxUpstreamHttpHeaderBytes,
                TrustRoots = trustStore,
            };

            IDnsUpstream[] upstreams;
            try
            {
                upstreams = new IDnsUpstream[poolConfig.Upstreams.Length];
                for (int index = 0; index < poolConfig.Upstreams.Length; index++)
                {
                    upstreams[index] = BuildUpstream(poolConfig.Upstreams[index], bootstrap, upstreamSettings);
                }
            }
            catch (ArgumentException ex)
            {
                return Fail(DnsHostErrorCodes.InvalidDnsConfig, "An upstream for pool '" + poolConfig.Id + "' is invalid: " + ex.Message);
            }

            IDnsUpstream selected = upstreams.Length == 1 || options.UpstreamStrategy == DnsHostUpstreamStrategy.PrimaryOnly
                ? upstreams[0]
                : new RoundRobinDnsUpstream(upstreams);

            DnsPool pool;
            try
            {
                pool = new DnsPool(
                    poolConfig.Id,
                    selected,
                    poolOptions.IsLocal,
                    new DnsPoolOptions
                    {
                        Timeout = poolOptions.Timeout,
                        MaxConcurrentQueries = poolOptions.MaxConcurrentQueries,
                        FailureThreshold = poolOptions.FailureThreshold,
                        CircuitBreakDuration = poolOptions.CircuitBreakDuration,
                        CacheOptions = poolOptions.CacheOptions,
                        TimeProvider = options.TimeProvider,
                    });
            }
            catch (ArgumentException ex)
            {
                return Fail(DnsHostErrorCodes.InvalidOptions, "Pool options for '" + poolConfig.Id + "' are invalid: " + ex.Message);
            }

            var kinds = new DnsUpstreamKind[poolConfig.Upstreams.Length];
            for (int index = 0; index < poolConfig.Upstreams.Length; index++)
            {
                kinds[index] = poolConfig.Upstreams[index].Type;
            }

            int activeUpstreams = options.UpstreamStrategy == DnsHostUpstreamStrategy.RoundRobin ? kinds.Length : 1;
            poolBuilds.Add((pool, new PoolStatusSource(poolConfig.Id, Array.AsReadOnly(kinds), poolOptions.IsLocal, activeUpstreams, bootstrap), bootstrap));
        }

        DnsRouter router;
        try
        {
            var routerOptions = new DnsRouterOptions(config.DefaultPool!)
            {
                Ipv6Enabled = options.Routing.Ipv6Enabled,
                AllowPrivateDomainsThroughRemotePools = options.Routing.AllowPrivateDomainsThroughRemotePools,
                PrivateDomainRcode = options.Routing.PrivateDomainRcode,
                RequireRecursionDesired = options.Routing.RequireRecursionDesired,
                PrivateDomainSuffixes = options.Routing.PrivateDomainSuffixes is null
                    ? new DnsRouterOptions(config.DefaultPool!).PrivateDomainSuffixes.ToArray()
                    : options.Routing.PrivateDomainSuffixes.ToArray(),
            };

            router = new DnsRouter(
                poolBuilds.Select(static build => build.Pool).ToArray(),
                routerOptions,
                new DnsRoutingConfiguration(options.Routing.Routes, options.Routing.Blocks),
                patternFactory);
        }
        catch (ArgumentException ex)
        {
            return Fail(DnsHostErrorCodes.InvalidRouting, "The DNS routing configuration is invalid: " + ex.Message);
        }

        IDnsResolver resolver = router;
        FakeIpManager? fakeIpManager = null;
        int fakeIpRuleCount = 0;
        if (fakeIpEnabled)
        {
            DnsHostFakeIpOptions fakeOptions = options.FakeIp!;
            var parsedPrefixes = new List<IpPrefix>();
            foreach (string prefixText in config.FakeIp.Prefixes)
            {
                if (IpPrefix.TryParse(prefixText, out IpPrefix? prefix) && prefix is not null)
                {
                    parsedPrefixes.Add(prefix);
                }
            }

            IpPrefix ipv4Prefix = parsedPrefixes.Single(static prefix => prefix.AddressFamily == AddressFamily.InterNetwork);
            IpPrefix? ipv6Prefix = parsedPrefixes.FirstOrDefault(static prefix => prefix.AddressFamily == AddressFamily.InterNetworkV6);
            try
            {
                fakeIpManager = new FakeIpManager(new FakeIpOptions
                {
                    IPv4Prefix = ipv4Prefix,
                    IPv6Prefix = ipv6Prefix,
                    LeaseTtl = fakeOptions.LeaseTtl,
                    MaxLeases = fakeOptions.MaxLeases,
                    MaxLeasesPerSession = fakeOptions.MaxLeasesPerSession,
                    MaxAllocationAttempts = fakeOptions.MaxAllocationAttempts,
                    TimeProvider = options.TimeProvider,
                });
            }
            catch (ArgumentException ex)
            {
                return Fail(DnsHostErrorCodes.InvalidDnsConfig, "The Fake-IP prefix configuration is invalid: " + ex.Message);
            }

            try
            {
                resolver = new FakeIpDnsResolver(router, fakeIpManager, fakeOptions.SessionId, fakeOptions.Rules, patternFactory);
            }
            catch (ArgumentException ex)
            {
                return Fail(DnsHostErrorCodes.InvalidFakeIpRules, "The Fake-IP rules or session are invalid: " + ex.Message);
            }

            fakeIpRuleCount = fakeOptions.Rules.Count;
        }

        DnsHostResolverGate gate = new(resolver);
        DnsServer server;
        try
        {
            server = new DnsServer(gate, new DnsServerOptions
            {
                ListenAddress = options.ListenAddress,
                Port = options.Port,
                EnableUdp = options.EnableUdp,
                EnableTcp = options.EnableTcp,
                AllowedClients = options.AllowedClients?.ToArray(),
                MaxUdpResponseBytes = options.MaxUdpResponseBytes,
                MaxTcpRequestBytes = options.MaxTcpRequestBytes,
                MaxConcurrentUdpQueries = options.MaxConcurrentUdpQueries,
                MaxConcurrentTcpConnections = options.MaxConcurrentTcpConnections,
                QueryTimeout = options.QueryTimeout,
            });
        }
        catch (ArgumentException ex)
        {
            return Fail(DnsHostErrorCodes.InvalidOptions, "The DNS listener options are invalid: " + ex.Message);
        }

        var host = new DnsHost(
            server,
            router,
            gate,
            fakeIpManager,
            fakeIpRuleCount,
            options,
            poolBuilds.Select(static build => build.Status).ToArray(),
            trustRootClones.ToArray());
        return new DnsHostCreateResult(host, null);
    }

    private static IDnsUpstream BuildUpstream(DnsUpstreamConfig upstream, DnsBootstrapResolver bootstrap, DnsUpstreamOptions options)
    {
        switch (upstream.Type)
        {
            case DnsUpstreamKind.Doh:
                return new DohDnsUpstream(new Uri(upstream.Url!, UriKind.Absolute), bootstrap, options);
            case DnsUpstreamKind.Dot:
                return upstream.Port is int dotPort
                    ? new DotDnsUpstream(upstream.Host!, dotPort, bootstrap, options)
                    : new DotDnsUpstream(upstream.Host!, bootstrap, options);
            case DnsUpstreamKind.Udp:
                return new UdpDnsUpstream(IPAddress.Parse(upstream.Address!), upstream.Port ?? UdpDnsUpstream.DefaultPort, options);
            case DnsUpstreamKind.Tcp:
                return new TcpDnsUpstream(IPAddress.Parse(upstream.Address!), upstream.Port ?? TcpDnsUpstream.DefaultPort, options);
            default:
                throw new ArgumentException("The upstream type is not supported.", nameof(upstream));
        }
    }

    private static DnsHostError? ValidateBaseOptions(DnsHostOptions options)
    {
        const string Code = DnsHostErrorCodes.InvalidOptions;

        if (options.ListenAddress is null)
        {
            return new DnsHostError(Code, "ListenAddress must be an IPv4 or IPv6 address.");
        }

        if (options.ListenAddress.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            return new DnsHostError(Code, "ListenAddress must be an IPv4 or IPv6 address.");
        }

        if (options.Port is < 0 or > 65535)
        {
            return new DnsHostError(Code, "Port must be between 0 and 65535. Zero requests an ephemeral port.");
        }

        if (!options.EnableUdp && !options.EnableTcp)
        {
            return new DnsHostError(Code, "At least one of UDP or TCP must be explicitly enabled.");
        }

        if (!IsLoopbackAddress(options.ListenAddress) && options.AllowedClients is null)
        {
            return new DnsHostError(
                Code,
                "A non-loopback ListenAddress requires an explicit AllowedClients list. The host never exposes a non-loopback listener with an implicit ACL.");
        }

        if (options.AllowedClients is not null)
        {
            foreach (IpPrefix? prefix in options.AllowedClients)
            {
                if (prefix is null)
                {
                    return new DnsHostError(Code, "AllowedClients cannot contain null entries.");
                }
            }
        }

        if (options.MaxUdpResponseBytes is < 512 or > 65535)
        {
            return new DnsHostError(Code, "MaxUdpResponseBytes must be between 512 and 65535.");
        }

        if (options.MaxTcpRequestBytes is < 12 or > 65535)
        {
            return new DnsHostError(Code, "MaxTcpRequestBytes must be between 12 and 65535.");
        }

        if (options.MaxConcurrentUdpQueries < 1 || options.MaxConcurrentTcpConnections < 1)
        {
            return new DnsHostError(Code, "Concurrent listener limits must be at least one.");
        }

        if (!IsValidDuration(options.QueryTimeout))
        {
            return new DnsHostError(Code, "QueryTimeout must be positive and within the timer range.");
        }

        if (!Enum.IsDefined(options.UpstreamStrategy))
        {
            return new DnsHostError(Code, "UpstreamStrategy is not a defined strategy.");
        }

        if (options.MaxUpstreamResponseBytes is < 12 or > 65535)
        {
            return new DnsHostError(Code, "MaxUpstreamResponseBytes must be between 12 and 65535.");
        }

        if (options.MaxUpstreamHttpHeaderBytes is < 1024 or > 65535)
        {
            return new DnsHostError(Code, "MaxUpstreamHttpHeaderBytes must be between 1024 and 65535.");
        }

        if (options.TimeProvider is null)
        {
            return new DnsHostError(Code, "TimeProvider must not be null.");
        }

        if (options.Routing is null || options.PoolOptions is null || options.BootstrapAddresses is null)
        {
            return new DnsHostError(Code, "Routing, PoolOptions, and BootstrapAddresses must not be null.");
        }

        foreach (KeyValuePair<string, DnsHostPoolOptions> entry in options.PoolOptions)
        {
            if (string.IsNullOrWhiteSpace(entry.Key) || entry.Value is null)
            {
                return new DnsHostError(Code, "PoolOptions contains an empty, null, or invalid entry.");
            }
        }

        if (options.TrustRoots is not null)
        {
            if (options.TrustRoots.Count == 0)
            {
                return new DnsHostError(Code, "TrustRoots cannot be empty. Use null to use the platform trust store instead.");
            }

            foreach (X509Certificate2? certificate in options.TrustRoots)
            {
                if (certificate is null)
                {
                    return new DnsHostError(Code, "TrustRoots cannot contain null entries.");
                }
            }
        }

        return null;
    }

    private static DnsHostError? ValidateCustomConfig(DnsConfig config)
    {
        const string Code = DnsHostErrorCodes.InvalidDnsConfig;
        if (config.Pools.IsDefaultOrEmpty)
        {
            return new DnsHostError(Code, "A custom DNS config requires at least one pool.");
        }

        if (config.Pools.Length > ConfigLimits.MaxDnsPools)
        {
            return new DnsHostError(Code, "The custom DNS config exceeds the maximum number of pools.");
        }

        var poolIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (DnsPoolConfig? pool in config.Pools)
        {
            if (pool is null)
            {
                return new DnsHostError(Code, "The custom DNS config contains a null pool.");
            }

            if (string.IsNullOrWhiteSpace(pool.Id) || pool.Id.Length > ConfigLimits.MaxIdLength)
            {
                return new DnsHostError(Code, "A DNS pool id is empty or too long.");
            }

            if (!poolIds.Add(pool.Id))
            {
                return new DnsHostError(Code, "The custom DNS config contains duplicate pool ids.");
            }

            if (pool.Upstreams.IsDefaultOrEmpty || pool.Upstreams.Length > ConfigLimits.MaxDnsUpstreams)
            {
                return new DnsHostError(Code, "Each DNS pool requires at least one upstream and must not exceed the upstream limit.");
            }

            foreach (DnsUpstreamConfig? upstream in pool.Upstreams)
            {
                if (upstream is null)
                {
                    return new DnsHostError(Code, "A DNS pool contains a null upstream.");
                }

                if (!ValidateUpstreamConfig(upstream, out string? problem))
                {
                    return new DnsHostError(Code, "An upstream in pool '" + pool.Id + "' is invalid: " + problem);
                }
            }
        }

        if (string.IsNullOrEmpty(config.DefaultPool) || !poolIds.Contains(config.DefaultPool))
        {
            return new DnsHostError(Code, "The custom DNS config default pool must name one of its pools.");
        }

        FakeIpConfig? fakeIp = config.FakeIp;
        if (fakeIp is null)
        {
            return new DnsHostError(Code, "The DNS config must contain a Fake-IP section.");
        }

        if (!fakeIp.Enabled)
        {
            if (!fakeIp.Prefixes.IsDefaultOrEmpty)
            {
                return new DnsHostError(Code, "Fake-IP prefixes are only valid when Fake-IP is enabled.");
            }

            return null;
        }

        if (fakeIp.Prefixes.IsDefaultOrEmpty || fakeIp.Prefixes.Length > ConfigLimits.MaxFakeIpPrefixes)
        {
            return new DnsHostError(Code, "Fake-IP is enabled but the prefix count is missing or exceeds the limit.");
        }

        var parsedPrefixes = new List<IpPrefix>();
        foreach (string? prefixText in fakeIp.Prefixes)
        {
            if (string.IsNullOrWhiteSpace(prefixText) || !IpPrefix.TryParse(prefixText, out IpPrefix? prefix) || prefix is null)
            {
                return new DnsHostError(Code, "A Fake-IP prefix is not a valid CIDR prefix.");
            }

            foreach (IpPrefix existing in parsedPrefixes)
            {
                if (existing.Overlaps(prefix))
                {
                    return new DnsHostError(Code, "Two Fake-IP prefixes overlap.");
                }
            }

            parsedPrefixes.Add(prefix);
        }

        int ipv4Count = parsedPrefixes.Count(static prefix => prefix.AddressFamily == AddressFamily.InterNetwork);
        int ipv6Count = parsedPrefixes.Count(static prefix => prefix.AddressFamily == AddressFamily.InterNetworkV6);
        if (ipv4Count != 1 || ipv6Count > 1)
        {
            return new DnsHostError(
                DnsHostErrorCodes.UnsupportedFakeIpPrefixes,
                "This host supports exactly one IPv4 Fake-IP prefix and at most one IPv6 Fake-IP prefix, because FakeIpOptions has one prefix per address family and has no documented selection rule among multiple prefixes.");
        }

        return null;
    }

    private static bool ValidateUpstreamConfig(DnsUpstreamConfig upstream, out string? problem)
    {
        problem = null;
        switch (upstream.Type)
        {
            case DnsUpstreamKind.Doh:
                if (upstream.Host is not null || upstream.Address is not null || upstream.Port is not null)
                {
                    problem = "DoH accepts only a url; host, address, and port must be absent.";
                    return false;
                }

                if (string.IsNullOrEmpty(upstream.Url) || upstream.Url.Length > ConfigLimits.MaxUrlLength || upstream.Url.Any(char.IsControl))
                {
                    problem = "DoH requires an absolute HTTPS url within the configured length limit.";
                    return false;
                }

                if (!Uri.TryCreate(upstream.Url, UriKind.Absolute, out Uri? endpoint)
                    || !string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                    || string.IsNullOrEmpty(endpoint.Host)
                    || endpoint.UserInfo.Length != 0
                    || endpoint.Fragment.Length != 0)
                {
                    problem = "DoH requires an absolute HTTPS url without user info or a fragment.";
                    return false;
                }

                if (NormalizeBootstrapHost(endpoint.Host) is null)
                {
                    problem = "The DoH endpoint host is not a valid DNS hostname or IP literal.";
                    return false;
                }

                return true;

            case DnsUpstreamKind.Dot:
                if (upstream.Url is not null || upstream.Address is not null)
                {
                    problem = "DoT accepts only a host and an optional port.";
                    return false;
                }

                if (string.IsNullOrWhiteSpace(upstream.Host) || upstream.Host.Length > ConfigLimits.MaxHostnameLength || NormalizeBootstrapHost(upstream.Host) is null)
                {
                    problem = "DoT requires a valid DNS hostname or IP literal.";
                    return false;
                }

                if (upstream.Port is int dotPort && (dotPort < 1 || dotPort > 65535))
                {
                    problem = "The DoT port must be between 1 and 65535.";
                    return false;
                }

                return true;

            case DnsUpstreamKind.Udp:
            case DnsUpstreamKind.Tcp:
                if (upstream.Url is not null || upstream.Host is not null)
                {
                    problem = "Plain DNS accepts only an IP literal address and an optional port.";
                    return false;
                }

                if (string.IsNullOrWhiteSpace(upstream.Address) || !IPAddress.TryParse(upstream.Address, out IPAddress? address))
                {
                    problem = "Plain DNS requires an IP literal address.";
                    return false;
                }

                if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                {
                    problem = "The DNS upstream address must be IPv4 or IPv6.";
                    return false;
                }

                if (IsUnusableDestination(address))
                {
                    problem = "The DNS upstream address cannot be unspecified, broadcast, or multicast.";
                    return false;
                }

                if (upstream.Port is int plainPort && (plainPort < 1 || plainPort > 65535))
                {
                    problem = "The DNS upstream port must be between 1 and 65535.";
                    return false;
                }

                return true;

            default:
                problem = "The upstream type is not supported.";
                return false;
        }
    }

    private static DnsHostError? ValidateFakeIpHostOptions(DnsHostFakeIpOptions fakeIp)
    {
        if (string.IsNullOrWhiteSpace(fakeIp.SessionId) || fakeIp.SessionId.Length > FakeIpManager.MaxSessionIdLength)
        {
            return new DnsHostError(DnsHostErrorCodes.InvalidFakeIpOptions, "DnsHostOptions.FakeIp.SessionId is required, must not be whitespace, and must fit the Fake-IP session limit.");
        }

        if (fakeIp.Rules is null || fakeIp.Rules.Count == 0)
        {
            return new DnsHostError(DnsHostErrorCodes.FakeIpRulesRequired, "DnsHostOptions.FakeIp.Rules must contain at least one explicit domain rule. Fake-IP never guesses domains.");
        }

        foreach (FakeIpDomainRule? rule in fakeIp.Rules)
        {
            if (rule is null)
            {
                return new DnsHostError(DnsHostErrorCodes.InvalidFakeIpRules, "DnsHostOptions.FakeIp.Rules cannot contain null entries.");
            }
        }

        if (fakeIp.LeaseTtl <= TimeSpan.Zero || fakeIp.LeaseTtl > TimeSpan.FromDays(3650))
        {
            return new DnsHostError(DnsHostErrorCodes.InvalidFakeIpOptions, "DnsHostOptions.FakeIp.LeaseTtl must be positive and no more than 3650 days.");
        }

        if (fakeIp.MaxLeases < 1 || fakeIp.MaxLeasesPerSession < 1 || fakeIp.MaxAllocationAttempts < 1)
        {
            return new DnsHostError(DnsHostErrorCodes.InvalidFakeIpOptions, "DnsHostOptions.FakeIp lease limits and allocation attempts must be at least one.");
        }

        return null;
    }

    private static DnsHostError? MergeBootstrapEntries(
        Dictionary<string, IPAddress[]> target,
        IReadOnlyDictionary<string, IReadOnlyList<IPAddress>>? entries,
        string scope)
    {
        const string Code = DnsHostErrorCodes.InvalidOptions;
        if (entries is null)
        {
            return new DnsHostError(Code, "The " + scope + " bootstrap address map must not be null.");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, IReadOnlyList<IPAddress>> entry in entries)
        {
            string? host = NormalizeBootstrapHost(entry.Key);
            if (host is null)
            {
                return new DnsHostError(Code, "A bootstrap address map contains an invalid DNS hostname key.");
            }

            if (!seen.Add(host))
            {
                return new DnsHostError(Code, "The " + scope + " bootstrap address map contains duplicate hostnames after normalization: '" + host + "'.");
            }

            if (entry.Value is null || entry.Value.Count == 0)
            {
                return new DnsHostError(Code, "The bootstrap address list for '" + host + "' must contain at least one address.");
            }

            var addresses = new IPAddress[entry.Value.Count];
            for (int index = 0; index < addresses.Length; index++)
            {
                IPAddress? address = entry.Value[index];
                if (address is null
                    || address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    || IsUnusableDestination(address))
                {
                    return new DnsHostError(Code, "The bootstrap address list for '" + host + "' contains an invalid, unspecified, broadcast, or multicast address.");
                }

                addresses[index] = address;
            }

            target[host] = addresses;
        }

        return null;
    }

    private static string? GetEncryptedHostName(DnsUpstreamConfig upstream)
    {
        return upstream.Type switch
        {
            DnsUpstreamKind.Doh => new Uri(upstream.Url!, UriKind.Absolute).Host,
            DnsUpstreamKind.Dot => upstream.Host,
            _ => null,
        };
    }

    private static bool IsIpLiteralHost(string host)
    {
        string normalized = host.Trim();
        if (normalized.Length > 2 && normalized[0] == '[' && normalized[^1] == ']')
        {
            normalized = normalized[1..^1];
        }

        return IPAddress.TryParse(normalized, out _);
    }

    private static string? NormalizeBootstrapHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return null;
        }

        string normalized = host.Trim();
        if (normalized.Length > 2 && normalized[0] == '[' && normalized[^1] == ']')
        {
            normalized = normalized[1..^1];
        }

        if (IPAddress.TryParse(normalized, out _))
        {
            return normalized;
        }

        normalized = normalized.TrimEnd('.').ToLowerInvariant();
        if (normalized.Length == 0 || normalized.Length > 253)
        {
            return null;
        }

        foreach (char character in normalized)
        {
            if (char.IsWhiteSpace(character) || char.IsControl(character) || character is '/' or '\\' or ':' or '@')
            {
                return null;
            }
        }

        return normalized;
    }

    private static bool IsLoopbackAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return IPAddress.IsLoopback(address);
    }

    private static bool IsUnusableDestination(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.Broadcast))
            {
                return true;
            }

            return (address.GetAddressBytes()[0] & 0xF0) == 0xE0;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return address.Equals(IPAddress.IPv6Any) || address.IsIPv6Multicast;
        }

        return true;
    }

    private static bool IsValidDuration(TimeSpan duration)
    {
        return duration > TimeSpan.Zero && duration.TotalMilliseconds <= int.MaxValue;
    }
}
