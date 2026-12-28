using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace TsubasaSharp.Dns;

/// <summary>An explicitly opted-in domain whose A/AAAA queries are answered with Fake-IP leases.</summary>
public sealed record FakeIpDomainRule(DnsDomainMatchKind Kind, string Pattern);

/// <summary>
/// DNS-level Fake-IP policy layered in front of a router. Only names matching an explicit fake rule
/// synthesize addresses; other names are delegated unchanged. PTR names for configured virtual prefixes
/// are answered solely from session-bound leases and never forwarded upstream, even when unmapped.
/// This is address synthesis in DNS, not a kernel or UI firewall.
/// </summary>
public sealed class FakeIpDnsResolver : IDnsResolver
{
    private readonly DnsRouter _router;
    private readonly FakeIpManager _manager;
    private readonly string _sessionId;
    private readonly DnsDomainPattern[] _rules;

    public FakeIpDnsResolver(
        DnsRouter router,
        FakeIpManager manager,
        string sessionId,
        IEnumerable<FakeIpDomainRule>? rules = null)
        : this(router, manager, sessionId, rules, patternFactory: null)
    {
    }

    // Internal seam for deterministic policy-match timeout tests.
    internal FakeIpDnsResolver(
        DnsRouter router,
        FakeIpManager manager,
        string sessionId,
        IEnumerable<FakeIpDomainRule>? rules,
        Func<DnsDomainMatchKind, string, DnsDomainPattern>? patternFactory)
    {
        ArgumentNullException.ThrowIfNull(router);
        ArgumentNullException.ThrowIfNull(manager);
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        if (sessionId.Length > FakeIpManager.MaxSessionIdLength)
        {
            throw new ArgumentException($"Session id cannot exceed {FakeIpManager.MaxSessionIdLength} characters.", nameof(sessionId));
        }
        _router = router;
        _manager = manager;
        _sessionId = sessionId;
        _rules = (rules ?? []).Select(rule => rule is null
            ? throw new ArgumentException("Fake-IP rules cannot contain null entries.", nameof(rules))
            : patternFactory is null
                ? new DnsDomainPattern(rule.Kind, rule.Pattern)
                : patternFactory(rule.Kind, rule.Pattern)).ToArray();
    }

    public DnsRouter Router => _router;

    public FakeIpManager Manager => _manager;

    public string SessionId => _sessionId;

    public bool IsEnabled => _rules.Length > 0;

    /// <summary>
    /// Resolve one DNS query. Block rules win first; matching Fake-IP names never reach an upstream.
    /// PTR queries inside configured virtual prefixes never reach an upstream, mapped or not.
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

        if (_router.Options.RequireRecursionDesired && !query.RecursionDesired)
        {
            return DnsResponses.Error(query, DnsRcode.Refused);
        }

        DnsQuestion question = query.Questions[0];
        DnsMessage? localResponse;
        try
        {
            localResponse = ResolveLocally(query, question);
        }
        catch (RegexMatchTimeoutException)
        {
            // A timed-out block or Fake-IP policy rule must not allocate a lease, bypass a block,
            // or fall through to the router/upstream. Deny this transaction only.
            return DnsResponses.Error(query, DnsRcode.ServerFailure);
        }

        if (localResponse is not null)
        {
            return localResponse;
        }

        return await _router.ResolveAsync(query, cancellationToken).ConfigureAwait(false);
    }

    private DnsMessage? ResolveLocally(DnsMessage query, DnsQuestion question)
    {
        if (_router.TryGetBlockRcode(question.Name, out DnsRcode blockRcode))
        {
            return DnsResponses.Error(query, blockRcode);
        }

        if (question.Type == DnsRecordType.PTR
            && TryParseReverseAddress(question.Name, out IPAddress? reverseAddress)
            && reverseAddress is not null
            && _manager.IsVirtualAddress(reverseAddress))
        {
            if (question.Class != DnsClass.IN)
            {
                return CreateAuthoritativeNoData(query);
            }

            FakeIpLookupResult lookup = _manager.Lookup(reverseAddress, _sessionId);
            if (!lookup.IsFound || lookup.Lease is null)
            {
                // Unmapped, expired, disabled, and other-session virtual addresses all fail closed.
                // NXDOMAIN deliberately does not distinguish which case occurred to a DNS client.
                return DnsResponses.Error(query, DnsRcode.NameError);
            }

            DnsMessage ptrResponse = DnsResponses.Create(query, DnsRcode.NoError);
            ptrResponse.AuthoritativeAnswer = true;
            ptrResponse.Answers.Add(DnsRecord.CreatePtr(question.Name, lookup.Lease.Domain, RemainingTtlSeconds(lookup.Lease)));
            return ptrResponse;
        }

        if (question.Class == DnsClass.IN && MatchesFakeRule(question.Name))
        {
            if (question.Type == DnsRecordType.ANY)
            {
                return DnsResponses.Error(query, DnsRcode.Refused);
            }

            if (question.Type == DnsRecordType.A)
            {
                return CreateAddressResponse(query, DnsRecordType.A);
            }

            if (question.Type == DnsRecordType.AAAA)
            {
                if (!_manager.IsIpv6Enabled || !_router.Options.Ipv6Enabled)
                {
                    return CreateAuthoritativeNoData(query);
                }
                return CreateAddressResponse(query, DnsRecordType.AAAA);
            }

            // Matching fake-policy names do not disclose upstream CNAME/HTTPS/SVCB data that could
            // contain real addresses. This is a deliberate NODATA response, not a fallback.
            return CreateAuthoritativeNoData(query);
        }

        return null;
    }

    /// <summary>Parse a canonical IPv4 in-addr.arpa or IPv6 ip6.arpa name into an address.</summary>
    public static bool TryParseReverseAddress(DnsName name, out IPAddress? address)
    {
        ArgumentNullException.ThrowIfNull(name);
        address = null;
        string canonical = name.ToCanonicalString();
        const string v4Suffix = ".in-addr.arpa";
        if (canonical.EndsWith(v4Suffix, StringComparison.OrdinalIgnoreCase))
        {
            string[] labels = canonical[..^v4Suffix.Length].Split('.');
            if (labels.Length != 4)
            {
                return false;
            }
            byte[] bytes = new byte[4];
            for (int i = 0; i < labels.Length; i++)
            {
                if (!TryParseByteLabel(labels[i], out byte value))
                {
                    return false;
                }
                bytes[3 - i] = value;
            }
            address = new IPAddress(bytes);
            return true;
        }

        const string v6Suffix = ".ip6.arpa";
        if (canonical.EndsWith(v6Suffix, StringComparison.OrdinalIgnoreCase))
        {
            string[] labels = canonical[..^v6Suffix.Length].Split('.');
            if (labels.Length != 32)
            {
                return false;
            }
            byte[] bytes = new byte[16];
            for (int i = 0; i < 16; i++)
            {
                int high = ParseNibble(labels[31 - (2 * i)]);
                int low = ParseNibble(labels[30 - (2 * i)]);
                if (high < 0 || low < 0)
                {
                    return false;
                }
                bytes[i] = (byte)((high << 4) | low);
            }
            address = new IPAddress(bytes);
            return true;
        }

        return false;
    }

    private bool MatchesFakeRule(DnsName name)
    {
        foreach (DnsDomainPattern rule in _rules)
        {
            if (rule.Matches(name))
            {
                return true;
            }
        }
        return false;
    }

    private DnsMessage CreateAddressResponse(DnsMessage query, DnsRecordType recordType)
    {
        DnsQuestion question = query.Questions[0];
        FakeIpLease lease;
        try
        {
            lease = _manager.GetOrCreate(_sessionId, question.Name, recordType);
        }
        catch (FakeIpAllocationException)
        {
            return DnsResponses.Error(query, DnsRcode.ServerFailure);
        }

        DnsMessage response = DnsResponses.Create(query, DnsRcode.NoError);
        response.AuthoritativeAnswer = true;
        uint ttl = RemainingTtlSeconds(lease);
        DnsRecord answer = recordType == DnsRecordType.A
            ? DnsRecord.CreateA(question.Name, lease.Address, ttl)
            : DnsRecord.CreateAaaa(question.Name, lease.Address, ttl);
        response.Answers.Add(answer);
        return response;
    }

    private static DnsMessage CreateAuthoritativeNoData(DnsMessage query)
    {
        DnsMessage response = DnsResponses.Create(query, DnsRcode.NoError);
        response.AuthoritativeAnswer = true;
        return response;
    }

    private uint RemainingTtlSeconds(FakeIpLease lease)
    {
        TimeSpan remaining = _manager.GetRemainingTtl(lease);
        if (remaining <= TimeSpan.Zero)
        {
            return 1;
        }
        double seconds = Math.Ceiling(remaining.TotalSeconds);
        return seconds >= uint.MaxValue ? uint.MaxValue : (uint)Math.Max(1, seconds);
    }

    private static bool TryParseByteLabel(string label, out byte value)
    {
        value = 0;
        if (label.Length is < 1 or > 3 || (label.Length > 1 && label[0] == '0'))
        {
            return false;
        }
        int accumulator = 0;
        foreach (char c in label)
        {
            if (c is < '0' or > '9')
            {
                return false;
            }
            accumulator = (accumulator * 10) + (c - '0');
        }
        if (accumulator > 255)
        {
            return false;
        }
        value = (byte)accumulator;
        return true;
    }

    private static int ParseNibble(string label)
    {
        if (label.Length != 1)
        {
            return -1;
        }
        char c = label[0];
        return c switch
        {
            >= '0' and <= '9' => c - '0',
            >= 'a' and <= 'f' => c - 'a' + 10,
            >= 'A' and <= 'F' => c - 'A' + 10,
            _ => -1,
        };
    }
}
