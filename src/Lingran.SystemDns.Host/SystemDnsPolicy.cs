using System.Net;
using System.Net.Sockets;
using Lingran.Config;

namespace Lingran.SystemDns.Host;

/// <summary>
/// Fail-closed validation for system DNS takeover. The local DNS listener only forwards to
/// explicit custom pools; remote plaintext upstreams and hostname upstreams without bootstrap
/// data are rejected so a takeover can never fall back to the local network resolver.
/// </summary>
public static class SystemDnsPolicy
{
    /// <summary>Issue code: the DNS configuration is not an explicit custom configuration.</summary>
    public const string CustomDnsRequiredCode = "system_dns.custom_dns_required";

    /// <summary>Issue code: Fake-IP cannot back a system resolver listener.</summary>
    public const string FakeIpUnsupportedCode = "system_dns.fakeip_unsupported";

    /// <summary>Issue code: a remote plaintext upstream or a hostname upstream was configured.</summary>
    public const string EncryptedLoopbackUpstreamRequiredCode = "system_dns.encrypted_or_loopback_upstream_required";

    /// <summary>Issue code: encrypted upstreams need an explicit trust-root bundle.</summary>
    public const string TrustRootRequiredCode = "system_dns.trust_root_required";

    /// <summary>Validates a DNS configuration for use with the system DNS takeover listener.</summary>
    public static IReadOnlyList<SystemDnsPolicyIssue> Validate(DnsConfig dns, bool dnsTrustRootSupplied)
    {
        ArgumentNullException.ThrowIfNull(dns);
        var issues = new List<SystemDnsPolicyIssue>();
        if (dns.Mode != DnsMode.Custom)
        {
            issues.Add(new SystemDnsPolicyIssue(CustomDnsRequiredCode, "$.dns.mode",
                "System DNS takeover requires an explicit custom DNS configuration (dns.mode=custom with pools). The operating-system resolver is never used as an upstream."));
            return issues;
        }

        if (dns.FakeIp.Enabled || dns.FakeIp.Prefixes.Length != 0)
        {
            issues.Add(new SystemDnsPolicyIssue(FakeIpUnsupportedCode, "$.dns.fakeIp",
                "Fake-IP cannot be used with system DNS takeover. Remove fakeIp and use explicit domain names with custom DNS pools."));
        }

        if (dns.Pools.IsDefaultOrEmpty || string.IsNullOrEmpty(dns.DefaultPool))
        {
            issues.Add(new SystemDnsPolicyIssue(CustomDnsRequiredCode, "$.dns.pools",
                "System DNS takeover requires at least one explicit DNS pool and a default pool."));
            return issues;
        }

        bool hasEncryptedUpstream = false;
        for (int poolIndex = 0; poolIndex < dns.Pools.Length; poolIndex++)
        {
            DnsPoolConfig pool = dns.Pools[poolIndex];
            for (int upstreamIndex = 0; upstreamIndex < pool.Upstreams.Length; upstreamIndex++)
            {
                DnsUpstreamConfig upstream = pool.Upstreams[upstreamIndex];
                string path = "$.dns.pools[" + poolIndex + "].upstreams[" + upstreamIndex + "]";
                switch (upstream.Type)
                {
                    case DnsUpstreamKind.Doh:
                        hasEncryptedUpstream = true;
                        if (!TryGetIpLiteralHost(upstream.Url, out bool isDoh, out _))
                        {
                            issues.Add(new SystemDnsPolicyIssue(EncryptedLoopbackUpstreamRequiredCode, path,
                                "Encrypted DNS upstreams used for system DNS takeover must use an IP-literal endpoint, because the DNS schema carries no bootstrap address for hostnames."));
                        }
                        break;
                    case DnsUpstreamKind.Dot:
                        hasEncryptedUpstream = true;
                        if (!TryGetIpLiteralHost(upstream.Host, out bool isUrl, out _))
                        {
                            issues.Add(new SystemDnsPolicyIssue(EncryptedLoopbackUpstreamRequiredCode, path,
                                "Encrypted DNS upstreams used for system DNS takeover must use an IP-literal endpoint, because the DNS schema carries no bootstrap address for hostnames."));
                        }
                        break;
                    case DnsUpstreamKind.Udp:
                    case DnsUpstreamKind.Tcp:
                        if (!IsLoopbackIpLiteral(upstream.Address))
                        {
                            issues.Add(new SystemDnsPolicyIssue(EncryptedLoopbackUpstreamRequiredCode, path,
                                "Remote plaintext DNS upstreams are not allowed for system DNS takeover because they would expose queries to the local network or ISP resolver. Use encrypted DoH/DoT with an IP-literal endpoint and a DNS trust root, or a loopback-only upstream."));
                        }
                        break;
                    default:
                        issues.Add(new SystemDnsPolicyIssue(EncryptedLoopbackUpstreamRequiredCode, path,
                            "The configured DNS upstream type is not supported for system DNS takeover."));
                        break;
                }
            }
        }

        if (hasEncryptedUpstream && !dnsTrustRootSupplied)
        {
            issues.Add(new SystemDnsPolicyIssue(TrustRootRequiredCode, "$",
                "Encrypted DNS upstreams require an explicit DNS trust-root PEM bundle (--dns-trust-root or the desktop DNS trust-root option)."));
        }

        return issues;
    }

    private static bool TryGetIpLiteralHost(string? value, out bool isUrl, out IPAddress? address)
    {
        isUrl = false;
        address = null;
        if (string.IsNullOrWhiteSpace(value))
            return false;
        string candidate = value.Trim();
        if (candidate.Contains("://", StringComparison.Ordinal))
        {
            isUrl = true;
            if (!Uri.TryCreate(candidate, UriKind.Absolute, out Uri? endpoint)
                || !string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                return false;
            candidate = endpoint.Host;
        }
        if (candidate.Length > 2 && candidate[0] == '[' && candidate[^1] == ']')
            candidate = candidate[1..^1];
        return IPAddress.TryParse(candidate, out address)
            && address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6;
    }

    private static bool IsLoopbackIpLiteral(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return false;
        string candidate = value.Trim();
        if (candidate.Length > 2 && candidate[0] == '[' && candidate[^1] == ']')
            candidate = candidate[1..^1];
        return IPAddress.TryParse(candidate, out IPAddress? address) && address is not null && IPAddress.IsLoopback(address);
    }
}
