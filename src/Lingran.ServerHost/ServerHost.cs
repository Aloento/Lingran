using System.Runtime.ExceptionServices;
using Microsoft.AspNetCore.Http;
using Lingran.Acme;
using Lingran.Config;
using Lingran.Cover;
using Lingran.Cover.Certificates;

namespace Lingran.ServerHost;

/// <summary>Result of building a validated host around CoverServer. No listener is started here.</summary>
public sealed class ServerHostCreateResult
{
    public ServerHost? Host { get; init; }
    public IReadOnlyList<HostDiagnostic> Diagnostics { get; init; } = [];
    public bool Succeeded => Host is not null;

    internal static ServerHostCreateResult Success(ServerHost host) => new() { Host = host };

    internal static ServerHostCreateResult Failure(IReadOnlyList<HostDiagnostic> diagnostics)
        => new() { Diagnostics = diagnostics };

    internal static ServerHostCreateResult Failure(HostDiagnostic diagnostic)
        => new() { Diagnostics = [diagnostic] };
}

/// <summary>A sanitized host-level failure thrown by <see cref="ServerHost.StartAsync"/>.</summary>
public sealed class ServerHostStartException : Exception
{
    public ServerHostStartException(HostDiagnostic diagnostic, Exception? innerException = null)
        : base(diagnostic.Message, innerException)
    {
        Diagnostic = diagnostic;
    }

    public HostDiagnostic Diagnostic { get; }
}

/// <summary>
/// Config-driven composition around the real <see cref="CoverServer"/>: validation, certificate
/// material, secret seams and lifecycle. It owns exactly one CoverServer and never falls back to
/// plaintext, an implicit certificate, or a different site implementation.
/// </summary>
public sealed class ServerHost : IAsyncDisposable
{
    private readonly AcmeHostCertificateCoordinator? _acme;
    private readonly List<string> _warnings;
    private IDisposable? _testingPortLease;

    private ServerHost(
        ServerConfig configuration, ServerHostOptions options, CoverServer coverServer, CoverServerOptions coverOptions,
        AcmeHostCertificateCoordinator? acme, IDisposable? testingPortLease, IReadOnlyList<string> warnings)
    {
        Configuration = configuration;
        Options = options;
        CoverServer = coverServer;
        _warnings = [.. warnings];
        _acme = acme;
        _testingPortLease = testingPortLease;
    }

    public ServerConfig Configuration { get; }
    public ServerHostOptions Options { get; }
    public CoverServer CoverServer { get; }
    public int BoundPort => CoverServer.BoundPort;
    public int? BoundManagementPort => CoverServer.BoundManagementPort;
    public IReadOnlyList<CoverListenerStatus> BoundListeners => CoverServer.BoundListeners;
    public CertificateStatus CertificateStatus => CoverServer.CertificateStatus;

    /// <summary>Non-fatal host warnings, for example an automatically enabled FastTCP raw listener that was skipped.</summary>
    public IReadOnlyList<string> Warnings => _warnings;

    internal void AddStartupWarning(string message)
    {
        if (!string.IsNullOrWhiteSpace(message)) _warnings.Add(message);
    }

    /// <summary>True when this host owns the configured ACME certificate lifecycle.</summary>
    public bool AcmeEnabled => _acme is not null;

    /// <summary>Value-free snapshot of the last ACME lifecycle state, or null for non-ACME hosts.</summary>
    public ServerHostAcmeStatus? AcmeStatus => _acme?.Snapshot();

    /// <summary>Runs one explicit renewal check/attempt (honours the durable retry and manual-DNS gates).</summary>
    public Task<AcmePersistentRenewalOutcome> RunAcmeRenewalAsync(CancellationToken cancellationToken = default)
        => (_acme ?? throw AcmeNotConfigured()).RunRenewalAsync(cancellationToken);

    /// <summary>Starts an immediate new ACME order (returns AwaitingManualDns for a manual DNS-01 order).</summary>
    public Task<AcmeOrderWorkflowResult> RenewAcmeNowAsync(CancellationToken cancellationToken = default)
        => (_acme ?? throw AcmeNotConfigured()).BeginNowAsync(cancellationToken);

    /// <summary>Explicitly confirms that the operator added the requested manual DNS TXT records.</summary>
    public Task<AcmeOrderWorkflowResult> ResumeAcmeManualDnsAsync(CancellationToken cancellationToken = default)
        => (_acme ?? throw AcmeNotConfigured()).ResumeManualAsync(cancellationToken);

    /// <summary>Discards the persisted pending ACME order and exposes any manual TXT cleanup notices in AcmeStatus.</summary>
    public Task<bool> DiscardAcmePendingOrderAsync(CancellationToken cancellationToken = default)
        => (_acme ?? throw AcmeNotConfigured()).DiscardPendingAsync(cancellationToken);

    private static InvalidOperationException AcmeNotConfigured()
        => new("This ServerHost does not use an ACME certificate.");

    /// <summary>Validates and composes, but does not start, a host. Diagnostics are value-free.</summary>
    public static async Task<ServerHostCreateResult> CreateAsync(
        ServerConfig configuration, ServerHostOptions? options = null, CancellationToken cancellationToken = default)
        => await CreateCoreAsync(configuration, options, http3TunnelHandler: null, cancellationToken).ConfigureAwait(false);

    internal static async Task<ServerHostCreateResult> CreateWithHttp3TunnelAsync(
        ServerConfig configuration, ServerHostOptions? options,
        Func<HttpContext, CancellationToken, ValueTask<bool>> http3TunnelHandler,
        CancellationToken cancellationToken = default)
        => await CreateCoreAsync(configuration, options, http3TunnelHandler, cancellationToken).ConfigureAwait(false);

    private static async Task<ServerHostCreateResult> CreateCoreAsync(
        ServerConfig configuration, ServerHostOptions? options,
        Func<HttpContext, CancellationToken, ValueTask<bool>>? http3TunnelHandler,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        options ??= new ServerHostOptions();
        var plan = await ServerHostPlanBuilder.BuildAsync(configuration, options, http3TunnelHandler, cancellationToken).ConfigureAwait(false);
        if (!plan.Succeeded) return ServerHostCreateResult.Failure(plan.Diagnostics);

        try
        {
            var coverServer = new CoverServer(plan.CoverOptions!, options.LoggerFactory);
            return ServerHostCreateResult.Success(
                new ServerHost(plan.Configuration!, plan.Options!, coverServer, plan.CoverOptions!, plan.Acme, plan.TestingPortLease, plan.Warnings));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            plan.TestingPortLease?.Dispose();
            var source = plan.CoverOptions?.Certificates.Source;
            if (source is not null) await ServerHostPlanBuilder.DisposeQuietlyAsync(source).ConfigureAwait(false);
            throw;
        }
        catch (Exception exception)
        {
            plan.TestingPortLease?.Dispose();
            var source = plan.CoverOptions?.Certificates.Source;
            if (source is not null) await ServerHostPlanBuilder.DisposeQuietlyAsync(source).ConfigureAwait(false);
            return ServerHostCreateResult.Failure(new HostDiagnostic(HostErrorCodes.CoverOptionsRejected, "$",
                "The configuration was rejected by the cover server (" + exception.GetType().Name + ")."));
        }
    }

    /// <summary>Loads an explicit configuration file via <see cref="ServerHostConfigurationLoader"/> and composes a host.</summary>
    public static async Task<ServerHostCreateResult> CreateFromFileAsync(
        string? configurationPath, ServerHostOptions? options = null, CancellationToken cancellationToken = default)
    {
        var loaded = await ServerHostConfigurationLoader.LoadAsync(configurationPath, cancellationToken).ConfigureAwait(false);
        if (!loaded.IsValid) return ServerHostCreateResult.Failure(loaded.Diagnostics);
        return await CreateAsync(loaded.Configuration!, options, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Starts certificate preflight, the certificate watcher and every configured Kestrel listener.</summary>
    /// <exception cref="ServerHostStartException">Startup failed for a TLS or listener reason; the diagnostic is sanitized.</exception>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        if (_acme is not null)
        {
            try
            {
                await _acme.PrepareAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (AcmeHostDiagnosticException exception)
            {
                throw new ServerHostStartException(exception.Diagnostic, exception);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                throw new ServerHostStartException(
                    new HostDiagnostic(HostErrorCodes.AcmeInitializationFailed, "$.certificate",
                        "The ACME certificate source could not be prepared (" + exception.GetType().Name + ")."), exception);
            }
        }

        try
        {
            await CoverServer.StartAsync(cancellationToken).ConfigureAwait(false);
            _acme?.BeginServing(ReloadCertificateAsync);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await CleanupAfterFailedStartAsync().ConfigureAwait(false);
            throw;
        }
        catch (CoverServerStartupException exception)
        {
            await CleanupAfterFailedStartAsync().ConfigureAwait(false);
            throw new ServerHostStartException(
                new HostDiagnostic(HostErrorCodes.HttpsStartupFailed, "$.certificate", exception.Message), exception);
        }
        catch (Exception exception)
        {
            await CleanupAfterFailedStartAsync().ConfigureAwait(false);
            throw new ServerHostStartException(
                new HostDiagnostic(HostErrorCodes.ListenerBindFailed, "$.listeners",
                    "The HTTPS listener could not be started (" + exception.GetType().Name + ")."), exception);
        }
        finally
        {
            ReleaseTestingPortLease();
        }
    }

    private async ValueTask CleanupAfterFailedStartAsync()
    {
        if (_acme is not null) await _acme.StopAsync().ConfigureAwait(false);
    }

    /// <summary>Requests an immediate certificate reload from the configured source.</summary>
    public Task<CertificateStatus> ReloadCertificateAsync(CancellationToken cancellationToken = default)
        => CoverServer.ReloadCertificateAsync(cancellationToken);

    /// <summary>Stops Kestrel and the certificate material. Safe to call more than once.</summary>
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        if (_acme is not null) await _acme.StopAsync().ConfigureAwait(false);
        Exception? coverFailure = null;
        try { await CoverServer.StopAsync(cancellationToken).ConfigureAwait(false); }
        catch (Exception exception) { coverFailure = exception; }
        ThrowIfStopFailed(coverFailure);
    }

    public CoverServerStatus GetStatus() => CoverServer.GetStatus();

    public async ValueTask DisposeAsync()
    {
        if (_acme is not null) await _acme.StopAsync().ConfigureAwait(false);
        Exception? coverFailure = null;
        try { await CoverServer.DisposeAsync().ConfigureAwait(false); }
        catch (Exception exception) { coverFailure = exception; }
        finally
        {
            ReleaseTestingPortLease();
        }
        ThrowIfStopFailed(coverFailure);
    }

    private void ReleaseTestingPortLease()
    {
        Interlocked.Exchange(ref _testingPortLease, null)?.Dispose();
    }

    private static void ThrowIfStopFailed(Exception? coverFailure)
    {
        if (coverFailure is not null) ExceptionDispatchInfo.Capture(coverFailure).Throw();
    }
}