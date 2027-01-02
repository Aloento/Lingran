using System.Security.Authentication;
using Microsoft.Extensions.Logging;
using Lingran.Config;
using Lingran.Cover;
using Lingran.Cover.Certificates;

namespace Lingran.ServerHost;

/// <summary>Read-only preflight outcome: no sockets are bound and no certificate watcher is started.</summary>
public sealed class ServerHostCheckResult
{
    public IReadOnlyList<HostDiagnostic> Diagnostics { get; init; } = [];
    public ServerHostOptions? Options { get; init; }
    public CertificateStatus? Certificate { get; init; }
    public IReadOnlyList<string> Warnings { get; init; } = [];
    public IReadOnlyList<string> TlsProtocols { get; init; } = [];
    public CoverSiteMode? Mode { get; init; }
    /// <summary>Effective planned listeners; port 0 means an OS-assigned ephemeral port.</summary>
    public IReadOnlyList<CoverListenerStatus> Listeners { get; init; } = [];
    public bool HighRiskSelfSignedInUse { get; init; }
    public bool AntiDetectionEligible { get; init; }
    public bool Succeeded => Diagnostics.Count == 0 && Certificate?.HasActiveCertificate == true;
}

/// <summary>
/// Config and certificate preflight for <c>check-config</c>. It runs the same host plan and
/// CertificateManager preflight as a real start but binds no listener. A successful result is
/// only an acceptance of this configuration; warnings (including HIGH RISK self-signed use) stay visible.
/// </summary>
public static class ServerHostCheck
{
    public static async Task<ServerHostCheckResult> CheckAsync(
        ServerConfig configuration, ServerHostOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        options ??= new ServerHostOptions();
        var plan = await ServerHostPlanBuilder.BuildAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        if (!plan.Succeeded) return new ServerHostCheckResult { Diagnostics = plan.Diagnostics };
        using IDisposable? testingPortLease = plan.TestingPortLease;

        var coverOptions = plan.CoverOptions!;
        var tlsProtocols = DescribeTlsProtocols(coverOptions.TlsProtocols);
        var tls12 = (coverOptions.TlsProtocols & SslProtocols.Tls12) != 0;
        var listeners = (coverOptions.Listeners ?? []).Select(listener => new CoverListenerStatus
        {
            Id = listener.Id,
            ListenAddress = listener.ListenAddress.ToString(),
            ListenPort = listener.ListenPort,
            HttpProtocols = DescribeHttpProtocols(listener),
            PublicHostNames = listener.PublicHostNames.ToArray(),
        }).ToArray();

        try
        {
            await using var manager = new CertificateManager(
                coverOptions.Certificates, options.LoggerFactory?.CreateLogger<CertificateManager>());
            var status = await manager.InitializeAsync(cancellationToken).ConfigureAwait(false);
            var diagnostics = new List<HostDiagnostic>();
            if (!status.HasActiveCertificate)
            {
                diagnostics.Add(new HostDiagnostic(
                    HostErrorCodes.CertificatePreflightFailed,
                    "$.certificate",
                    status.LastReloadError ?? "No valid certificate is available."));
            }

            var warnings = status.Warnings.Select(warning => warning.Message).ToList();
            warnings.AddRange(plan.Warnings);
            if (tls12) warnings.Add(HostWarnings.Tls12Compatibility);
            return new ServerHostCheckResult
            {
                Diagnostics = diagnostics,
                Options = plan.Options,
                Certificate = status,
                Warnings = warnings,
                TlsProtocols = tlsProtocols,
                Mode = coverOptions.Mode,
                Listeners = listeners,
                HighRiskSelfSignedInUse = status.HighRiskSelfSignedInUse,
                AntiDetectionEligible = status.HasActiveCertificate && status.AntiDetectionEligible && !tls12,
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        { throw; }
        catch (Exception exception)
        {
            return new ServerHostCheckResult
            {
                Diagnostics = [new HostDiagnostic(HostErrorCodes.CertificatePreflightFailed, "$.certificate",
                    "The certificate preflight failed (" + exception.GetType().Name + ").")],
                Options = plan.Options,
                Warnings = plan.Warnings,
                TlsProtocols = tlsProtocols,
                Mode = coverOptions.Mode,
                Listeners = listeners,
            };
        }
    }

    private static IReadOnlyList<string> DescribeTlsProtocols(SslProtocols protocols)
    {
        var names = new List<string>(2);
        if ((protocols & SslProtocols.Tls13) != 0) names.Add("TLS 1.3");
        if ((protocols & SslProtocols.Tls12) != 0) names.Add("TLS 1.2");
        return names;
    }

    private static IReadOnlyList<string> DescribeHttpProtocols(CoverListenerOptions listener)
    {
        var names = new List<string>(3);
        if (listener.EnableHttp1) names.Add("HTTP/1.1");
        if (listener.EnableHttp2) names.Add("HTTP/2");
        if (listener.EnableHttp3) names.Add("HTTP/3");
        return names;
    }
}