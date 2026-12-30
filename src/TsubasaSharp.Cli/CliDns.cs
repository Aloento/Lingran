using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Config;
using TsubasaSharp.Dns.Host;

namespace TsubasaSharp.Cli;

/// <summary>A validated client document: the host plan plus the original DNS section.</summary>
internal sealed record CliLoadedConfig(
    ClientHostPlan Plan, DnsConfig Dns, bool SystemProxyEnabled = false, ClientQuicStreamConfig? QuicStream = null, TunConfig? Tun = null,
    ClientL3Config? L3 = null)
{
    internal bool HasCustomDns => Dns.Mode == DnsMode.Custom;
}

internal sealed record CliConfigLoadResult(CliLoadedConfig? Config, IReadOnlyList<CliDiagnostic> Diagnostics)
{
    internal bool IsValid => Config is not null;
}

/// <summary>
/// CLI-side configuration loader. DNS custom pools are a CLI-supported capability now, so the
/// DNS sections are validated here and then removed before the ClientHost plan mapper (whose
/// slice still rejects DNS) runs its non-DNS capability gates. Every other gate stays intact.
/// </summary>
internal static class CliConfigLoader
{
    internal const string DocumentTooLargeCode = "client_host.config_file_too_large";
    internal const string DocumentUnreadableCode = "client_host.config_file_unreadable";

    internal static CliConfigLoadResult LoadFile(string path, bool allowTun = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                4096, FileOptions.SequentialScan);
            if (stream.Length > ConfigLimits.MaxDocumentBytes)
                return Failure(DocumentTooLargeCode, "The client configuration exceeds the maximum document size.");
            byte[] buffer = new byte[ConfigLimits.MaxDocumentBytes + 1];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = stream.Read(buffer, total, buffer.Length - total);
                if (read == 0)
                    break;
                total += read;
            }
            if (total > ConfigLimits.MaxDocumentBytes)
                return Failure(DocumentTooLargeCode, "The client configuration exceeds the maximum document size.");
            return Parse(buffer.AsSpan(0, total), allowTun);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or NotSupportedException or ArgumentException or System.Security.SecurityException)
        {
            return Failure(DocumentUnreadableCode, "The client configuration file could not be read.");
        }
    }

    internal static CliConfigLoadResult Parse(ReadOnlySpan<byte> utf8, bool allowTun = false)
    {
        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(utf8);
        if (!parsed.IsValid)
            return FromConfigDiagnostics(parsed.Diagnostics);
        ClientConfig config = parsed.GetDocumentOrThrow();
        IReadOnlyList<ConfigDiagnostic> validation = ConfigValidator.Validate(config);
        if (validation.Count != 0)
            return FromConfigDiagnostics(validation);

        bool hasCustomDns = config.Dns.Mode == DnsMode.Custom;
        ClientConfig hostConfig = hasCustomDns ? config with { Dns = new DnsConfig() } : config;
        hostConfig = hostConfig with { SystemProxy = new SystemProxyConfig { Enabled = false } };
        if (allowTun)
            hostConfig = hostConfig with { Tun = new TunConfig() };
        ClientHostConfigResult mapped = ClientHostConfigLoader.FromClientConfig(hostConfig);
        if (!mapped.IsValid)
        {
            return new CliConfigLoadResult(null, mapped.Diagnostics
                .Select(static diagnostic => new CliDiagnostic(diagnostic.Code, diagnostic.Path, diagnostic.Message))
                .ToArray());
        }

        return new CliConfigLoadResult(new CliLoadedConfig(
            mapped.GetPlanOrThrow(), config.Dns, config.SystemProxy.Enabled, config.QuicStream, allowTun ? config.Tun : null, config.L3), []);
    }

    private static CliConfigLoadResult FromConfigDiagnostics(IReadOnlyList<ConfigDiagnostic> diagnostics) =>
        new(null, diagnostics
            .Select(static diagnostic => new CliDiagnostic(diagnostic.Code, diagnostic.Path, diagnostic.Message))
            .ToArray());

    private static CliConfigLoadResult Failure(string code, string message) =>
        new(null, [new CliDiagnostic(code, "$", message)]);
}

/// <summary>
/// The CLI-owned, in-process DNS host and its ClientHost domain resolver. The host is created
/// without StartAsync: no listener is bound and no query is sent during composition. Its own
/// pools, router, cache, DoH/DoT/UDP/TCP transports and leases stay owned by this object.
/// </summary>
internal sealed class CliDnsRuntime : IAsyncDisposable
{
    private DnsHost? _host;

    private CliDnsRuntime(DnsHost host)
    {
        _host = host;
        Resolver = new DnsHostDomainResolver(host);
    }

    internal DnsHostDomainResolver Resolver { get; }

    internal static (CliDnsRuntime? Runtime, CliDiagnostic? Diagnostic) Create(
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
            return (null, new CliDiagnostic(
                CliDnsConfiguration.HostRejectedCode,
                "$.dns",
                "The explicit DNS configuration was rejected by the in-process DNS host (" + code + "). No fallback was attempted."));
        }
        return (new CliDnsRuntime(created.Host), null);
    }

    public async ValueTask DisposeAsync()
    {
        DnsHost? host = Interlocked.Exchange(ref _host, null);
        if (host is not null)
            await host.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>The CLI's DNS-only fail-closed gates, evaluated before any host, helper or socket starts.</summary>
internal static class CliDnsConfiguration
{
    internal const string FakeIpCode = "cli.dns_fakeip_unsupported";
    internal const string TrustRootRequiredCode = "cli.dns_trust_root_required";
    internal const string TrustRootUnexpectedCode = "cli.dns_trust_root_unexpected";
    internal const string HostRejectedCode = "cli.dns_host_rejected";

    internal static IReadOnlyList<CliDiagnostic> Validate(DnsConfig dns, bool dnsTrustRootSupplied)
    {
        var diagnostics = new List<CliDiagnostic>();
        if (dns.Mode != DnsMode.Custom)
        {
            if (dnsTrustRootSupplied)
            {
                diagnostics.Add(new CliDiagnostic(
                    TrustRootUnexpectedCode,
                    "$",
                    "--dns-trust-root requires an explicit custom DNS configuration (dns.mode custom with pools)."));
            }
            return diagnostics;
        }

        if (dns.FakeIp.Enabled || dns.FakeIp.Prefixes.Length != 0)
        {
            diagnostics.Add(new CliDiagnostic(
                FakeIpCode,
                "$.dns.fakeIp",
                "Fake-IP is not supported by the v1 client CLI. Remove fakeIp and use explicit domain names with custom DNS pools."));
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
                    diagnostics.Add(new CliDiagnostic(
                        TrustRootRequiredCode,
                        $"$.dns.pools[{poolIndex}].upstreams[{upstreamIndex}]",
                        "Encrypted DNS upstreams require an explicit --dns-trust-root PEM bundle. The DNS host never uses the platform trust store implicitly."));
                    return diagnostics;
                }
            }
        }

        return diagnostics;
    }
}
