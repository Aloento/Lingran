using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.ServerHost;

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
    private ServerHost(ServerConfig configuration, ServerHostOptions options, CoverServer coverServer)
    {
        Configuration = configuration;
        Options = options;
        CoverServer = coverServer;
    }

    public ServerConfig Configuration { get; }
    public ServerHostOptions Options { get; }
    public CoverServer CoverServer { get; }
    public int BoundPort => CoverServer.BoundPort;
    public int? BoundManagementPort => CoverServer.BoundManagementPort;
    public IReadOnlyList<CoverListenerStatus> BoundListeners => CoverServer.BoundListeners;
    public CertificateStatus CertificateStatus => CoverServer.CertificateStatus;

    /// <summary>Validates and composes, but does not start, a host. Diagnostics are value-free.</summary>
    public static async Task<ServerHostCreateResult> CreateAsync(
        ServerConfig configuration, ServerHostOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        options ??= new ServerHostOptions();
        var plan = await ServerHostPlanBuilder.BuildAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        if (!plan.Succeeded) return ServerHostCreateResult.Failure(plan.Diagnostics);

        try
        {
            var coverServer = new CoverServer(plan.CoverOptions!, options.LoggerFactory);
            return ServerHostCreateResult.Success(new ServerHost(plan.Configuration!, options, coverServer));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            var source = plan.CoverOptions?.Certificates.Source;
            if (source is not null) await ServerHostPlanBuilder.DisposeQuietlyAsync(source).ConfigureAwait(false);
            throw;
        }
        catch (Exception exception)
        {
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
        try
        {
            await CoverServer.StartAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        { throw; }
        catch (CoverServerStartupException exception)
        {
            throw new ServerHostStartException(
                new HostDiagnostic(HostErrorCodes.HttpsStartupFailed, "$.certificate", exception.Message), exception);
        }
        catch (Exception exception)
        {
            throw new ServerHostStartException(
                new HostDiagnostic(HostErrorCodes.ListenerBindFailed, "$.listeners",
                    "The HTTPS listener could not be started (" + exception.GetType().Name + ")."), exception);
        }
    }

    /// <summary>Requests an immediate certificate reload from the configured source.</summary>
    public Task<CertificateStatus> ReloadCertificateAsync(CancellationToken cancellationToken = default)
        => CoverServer.ReloadCertificateAsync(cancellationToken);

    public Task StopAsync(CancellationToken cancellationToken = default) => CoverServer.StopAsync(cancellationToken);

    public CoverServerStatus GetStatus() => CoverServer.GetStatus();

    public ValueTask DisposeAsync() => CoverServer.DisposeAsync();
}

