using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Config;
using TsubasaSharp.Dns.Host;

namespace TsubasaSharp.Desktop.Runtime;

/// <summary>Owns the explicit in-process DNS host and its ClientHost domain resolver. Creation binds no listener.</summary>
internal sealed class DesktopDnsRuntime : IAsyncDisposable
{
    private DnsHost? _host;

    private DesktopDnsRuntime(DnsHost host)
    {
        _host = host;
        Resolver = new DnsHostDomainResolver(host);
    }

    internal DnsHostDomainResolver Resolver { get; }

    internal static (DesktopDnsRuntime? Runtime, DesktopRuntimeDiagnostic? Diagnostic) Create(
        DnsConfig dns, IReadOnlyList<X509Certificate2>? trustRoots)
    {
        DnsHostOptions options = new();
        if (trustRoots is { Count: > 0 })
        {
            var collection = new X509Certificate2Collection();
            foreach (X509Certificate2 certificate in trustRoots)
                collection.Add(certificate);
            options = new DnsHostOptions { TrustRoots = collection };
        }

        DnsHostCreateResult created = DnsHost.Create(dns, options);
        if (!created.Succeeded || created.Host is null)
        {
            string code = created.Error?.Code ?? DnsHostErrorCodes.InvalidDnsConfig;
            return (null, new DesktopRuntimeDiagnostic(
                DesktopDnsConfiguration.HostRejectedCode,
                "$.dns",
                "The explicit DNS configuration was rejected by the in-process DNS host (" + code + "). No fallback was attempted."));
        }

        return (new DesktopDnsRuntime(created.Host), null);
    }

    public async ValueTask DisposeAsync()
    {
        DnsHost? host = Interlocked.Exchange(ref _host, null);
        if (host is not null)
            await host.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>The fail-closed DNS gates. They mirror the real CLI composition without accepting ambiguous input.</summary>
internal static class DesktopDnsConfiguration
{
    internal const string FakeIpCode = "desktop_runtime.dns_fakeip_unsupported";
    internal const string TrustRootRequiredCode = "desktop_runtime.dns_trust_root_required";
    internal const string TrustRootUnexpectedCode = "desktop_runtime.dns_trust_root_unexpected";
    internal const string HostRejectedCode = "desktop_runtime.dns_host_rejected";

    internal static IReadOnlyList<DesktopRuntimeDiagnostic> Validate(DnsConfig dns, bool dnsTrustRootSupplied)
    {
        var diagnostics = new List<DesktopRuntimeDiagnostic>();
        if (dns.FakeIp.Enabled || dns.FakeIp.Prefixes.Length != 0)
        {
            diagnostics.Add(new DesktopRuntimeDiagnostic(
                FakeIpCode,
                "$.dns.fakeIp",
                "Fake-IP is not supported by the desktop runtime. Remove fakeIp and use explicit domain names with custom DNS pools."));
            return diagnostics;
        }

        if (dns.Mode != DnsMode.Custom)
        {
            if (dnsTrustRootSupplied)
            {
                diagnostics.Add(new DesktopRuntimeDiagnostic(
                    TrustRootUnexpectedCode,
                    "$",
                    "A DNS trust root requires an explicit custom DNS configuration (dns.mode custom with pools)."));
            }
            return diagnostics;
        }

        if (!dnsTrustRootSupplied)
        {
            for (int poolIndex = 0; poolIndex < dns.Pools.Length; poolIndex++)
            {
                DnsPoolConfig pool = dns.Pools[poolIndex];
                for (int upstreamIndex = 0; upstreamIndex < pool.Upstreams.Length; upstreamIndex++)
                {
                    DnsUpstreamKind kind = pool.Upstreams[upstreamIndex].Type;
                    if (kind is not (DnsUpstreamKind.Doh or DnsUpstreamKind.Dot))
                        continue;
                    diagnostics.Add(new DesktopRuntimeDiagnostic(
                        TrustRootRequiredCode,
                        $"$.dns.pools[{poolIndex}].upstreams[{upstreamIndex}]",
                        "Encrypted DNS upstreams require an explicit DNS trust-root PEM bundle. The DNS host never uses the platform trust store implicitly."));
                    return diagnostics;
                }
            }
        }

        return diagnostics;
    }
}
