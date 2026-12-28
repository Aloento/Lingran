using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Acme;
using TsubasaSharp.Acme.Hosting;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.ServerHost;

/// <summary>Test seams and process-local collaborators for a host-managed ACME certificate.</summary>
public sealed class ServerHostAcmeOptions
{
    public IAcmeTransport? Transport { get; init; }
    public HttpMessageHandler? AcmeHttpMessageHandler { get; init; }
    public HttpMessageHandler? CloudflareHttpMessageHandler { get; init; }
    public IAcmeWaiter? Waiter { get; init; }
    public TimeProvider? TimeProvider { get; init; }
    public IAcmeLogger? Logger { get; init; }
    public AcmeRetryOptions? Retry { get; init; }
    public AcmePollingOptions? Polling { get; init; }
    public X509Certificate2Collection? TrustedRoots { get; init; }
    public AcmeDomainOwnershipRegistry? OwnershipRegistry { get; init; }
    public string? OwnershipOwnerId { get; init; }
    public Func<double>? JitterSource { get; init; }
    public Dns01PropagationOptions? Dns01Propagation { get; init; }
    public CloudflareDns01ProviderOptions? Cloudflare { get; init; }
}

public enum ServerHostAcmeState { Configured, Prepared, Serving, Stopped, Failed }

/// <summary>Value-free snapshot of the last ACME lifecycle observations. DNS TXT values are public challenge data, not credentials.</summary>
public sealed record ServerHostAcmeStatus
{
    public ServerHostAcmeState State { get; init; }
    public string? LastAction { get; init; }
    public string? LastMessage { get; init; }
    public string? LastFailure { get; init; }
    public DateTimeOffset? LastAttemptAt { get; init; }
    public DateTimeOffset? LastSuccessAt { get; init; }
    public DateTimeOffset? NextAttemptAt { get; init; }
    public int ConsecutiveFailures { get; init; }
    public IReadOnlyList<ManualDnsTxtRequest> ManualDnsRequests { get; init; } = [];
    public IReadOnlyList<ManualDnsTxtCleanup> ManualDnsCleanups { get; init; } = [];
    public bool RenewalLoopRunning { get; init; }
    public bool ChallengeServersRunning { get; init; }
}

internal sealed class AcmeHostDiagnosticException : Exception
{
    public AcmeHostDiagnosticException(HostDiagnostic diagnostic) : base(diagnostic.Message) => Diagnostic = diagnostic;
    public HostDiagnostic Diagnostic { get; }
}

internal sealed class AcmeHostCertificateCoordinator : ICertificateSource, ITlsCertificateInstaller, IAsyncDisposable
{
    private readonly object _gate = new();
    private readonly SemaphoreSlim _installGate = new(1, 1);
    private readonly AcmeCertificateConfig _config;
    private readonly string[] _domains;
    private readonly X509Certificate2Collection? _trustedRoots;
    private readonly TimeProvider _timeProvider;
    private readonly AcmePersistentOrderRunner _orderRunner;
    private readonly AcmePersistentRenewalRunner _renewalRunner;
    private readonly FilePendingOrderStore _pendingStore;
    private readonly FileCertificateStore _certificateStore;
    private readonly AcmeDomainOwnershipRegistry _ownershipRegistry;
    private readonly string _ownerId;
    private readonly IDisposable _ownership;
    private readonly AcmeAccountKey _accountKey;
    private readonly TlsCertificateHolder _holder = new();
    private readonly AcmeChallengeRegistry _challengeRegistry;
    private readonly HostManualDnsPrompt _manualPrompt = new();
    private readonly List<HttpClient> _ownedHttpClients;
    private readonly TimeSpan _checkInterval;
    private AcmeHttp01Server? _httpServer;
    private AcmeTlsAlpn01Server? _tlsServer;
    private bool _prepared;
    private bool _preparedForStart;
    private bool _disposed;
    private bool _stopped;
    private bool _serving;
    private ServerHostAcmeState _state = ServerHostAcmeState.Configured;
    private string? _lastAction;
    private string? _lastMessage;
    private string? _lastFailure;
    private DateTimeOffset? _lastAttemptAt;
    private DateTimeOffset? _lastSuccessAt;
    private DateTimeOffset? _nextAttemptAt;
    private int _consecutiveFailures;
    private IReadOnlyList<ManualDnsTxtRequest> _manualRequests = [];
    private Func<CancellationToken, Task<CertificateStatus>>? _reload;
    private CancellationTokenSource? _loopCts;
    private Task? _loopTask;

    private AcmeHostCertificateCoordinator(
        AcmeCertificateConfig config, string[] domains, ServerHostAcmeOptions? acme,
        AcmeAccountKey accountKey, AcmeDomainOwnershipRegistry ownershipRegistry, string ownerId, IDisposable ownership,
        AcmePersistentOrderRunner orderRunner, AcmePersistentRenewalRunner renewalRunner, FilePendingOrderStore pendingStore,
        FileCertificateStore certificateStore, AcmeChallengeRegistry challengeRegistry, HostManualDnsPrompt manualPrompt,
        List<HttpClient> ownedHttpClients, X509Certificate2Collection? trustedRoots, TimeProvider timeProvider)
    {
        _config = config; _domains = domains; _accountKey = accountKey;
        _ownershipRegistry = ownershipRegistry; _ownerId = ownerId; _ownership = ownership;
        _orderRunner = orderRunner; _renewalRunner = renewalRunner; _pendingStore = pendingStore;
        _certificateStore = certificateStore; _challengeRegistry = challengeRegistry; _manualPrompt = manualPrompt;
        _ownedHttpClients = ownedHttpClients; _trustedRoots = trustedRoots; _timeProvider = timeProvider;
        _checkInterval = TimeSpan.FromSeconds(config.Renewal.CheckIntervalSeconds);
    }

    public string Name => "ACME (configured directory)";
    public CertificateSourceKind Kind => CertificateSourceKind.Acme;

    public static async ValueTask<AcmeHostCertificateCoordinator> CreateAsync(
        AcmeCertificateConfig config, IReadOnlyList<string> domains, ServerHostAcmeOptions? acme,
        Func<SecretReference, CancellationToken, ValueTask<SecretResolution>> resolveSecret, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!config.TermsOfServiceAgreed) throw Diag(HostErrorCodes.AcmeTermsNotAgreed, "$.certificate.termsOfServiceAgreed", "ACME certificate issuance requires explicit terms-of-service agreement.");
        if (!config.AllowIssuance) throw Diag(HostErrorCodes.AcmeIssuanceNotEnabled, "$.certificate.allowIssuance", "ACME certificate issuance requires allowIssuance=true; the host never contacts a CA implicitly.");
        if (!Uri.TryCreate(config.DirectoryUrl, UriKind.Absolute, out Uri? directory) || directory.Scheme != Uri.UriSchemeHttps) throw Diag(HostErrorCodes.AcmeDirectoryInvalid, "$.certificate.directoryUrl", "The ACME directory URL must be an absolute HTTPS URL.");
        if (acme is not null && acme.Transport is not null && acme.AcmeHttpMessageHandler is not null) throw Diag(HostErrorCodes.AcmeOptionsInvalid, "$.acme", "Configure either Transport or AcmeHttpMessageHandler, not both.");
        if (domains.Count == 0) throw Diag(HostErrorCodes.AcmeCertificateUnavailable, "$.domains", "ACME requires at least one configured domain.");

        SecretResolution resolved = await resolveSecret(config.Account, ct).ConfigureAwait(false);
        if (!resolved.IsResolved) throw Diag(HostErrorCodes.AcmeAccountSecretUnavailable, "$.certificate.account", "The ACME account private key could not be resolved (" + resolved.Failure + ").");
        AcmeAccountKey? accountKey = null;
        IDisposable? ownership = null;
        List<HttpClient>? ownedClients = null;
        try
        {
            try { accountKey = ParseAccountKey(resolved.Value.Reveal()); }
            catch (Exception) { throw Diag(HostErrorCodes.AcmeAccountKeyInvalid, "$.certificate.account", "The ACME account secret is not a valid ES256 (P-256) PKCS#8 private key."); }
            var registry = acme?.OwnershipRegistry ?? new AcmeDomainOwnershipRegistry();
            string ownerId = string.IsNullOrWhiteSpace(acme?.OwnershipOwnerId) ? "acme-host" : acme.OwnershipOwnerId!;
            try { ownership = registry.Register(ownerId, domains); }
            catch (AcmeDomainOwnershipConflictException conflict) { throw Diag(HostErrorCodes.AcmeDomainOwnershipConflict, "$.domains", "The ACME domain is already owned by another host certificate source (" + conflict.Domain + ")."); }

            TimeProvider time = acme?.TimeProvider ?? TimeProvider.System;
            IAcmeLogger logger = acme?.Logger ?? NullAcmeLogger.Instance;
            IAcmeWaiter waiter = acme?.Waiter ?? SystemAcmeWaiter.Instance;
            ownedClients = new List<HttpClient>();
            IAcmeTransport transport = acme?.Transport ?? MakeTransport(acme?.AcmeHttpMessageHandler, ownedClients);
            var clientOptions = new AcmeClientOptions
            {
                DirectoryUrl = directory, AccountKey = accountKey, Transport = transport, Waiter = waiter,
                TimeProvider = time, Logger = logger, JitterSource = acme?.JitterSource ?? (() => Random.Shared.NextDouble()),
                Retry = acme?.Retry ?? new AcmeRetryOptions(), Polling = acme?.Polling ?? new AcmePollingOptions(),
            };
            var client = new AcmeClient(clientOptions);

            var pendingStore = new FilePendingOrderStore(config.StateDirectory);
            var certificateStore = new FileCertificateStore(config.StateDirectory);
            var renewalStateStore = new FileRenewalStateStore(config.StateDirectory);
            var leaseProvider = new FileRenewalLeaseProvider(config.StateDirectory);
            var challengeRegistry = new AcmeChallengeRegistry(time);
            var manualPrompt = new HostManualDnsPrompt();
            var solvers = new List<IAcmeChallengeSolver>();
            var allowed = new List<AcmeChallengeType>();
            if (config.Challenges.Http01 is { } http)
            {
                allowed.Add(AcmeChallengeType.Http01);
                solvers.Add(new Http01RegistryChallengeSolver(challengeRegistry));
            }
            if (config.Challenges.TlsAlpn01 is { } tls)
            {
                allowed.Add(AcmeChallengeType.TlsAlpn01);
                solvers.Add(new TlsAlpn01RegistryChallengeSolver(challengeRegistry));
            }
            if (config.Challenges.Dns01 is { } dns)
            {
                allowed.Add(AcmeChallengeType.Dns01);
                if (dns.Provider == AcmeDnsProviderKind.Manual) solvers.Add(new ManualDns01ChallengeSolver(manualPrompt));
                else if (dns.Provider == AcmeDnsProviderKind.Cloudflare)
                {
                    if (dns.Credential is null) throw Diag(HostErrorCodes.AcmeDnsCredentialUnavailable, "$.certificate.challenges.dns01.credential", "Cloudflare DNS-01 requires a credential secret reference.");
                    HttpClient cfHttp = acme?.CloudflareHttpMessageHandler is null ? new HttpClient() : new HttpClient(acme.CloudflareHttpMessageHandler, disposeHandler: true);
                    ownedClients.Add(cfHttp);
                    var credentials = new HostCloudflareCredentialProvider(dns.Credential, resolveSecret);
                    var provider = new CloudflareDns01Provider(cfHttp, credentials, acme?.Cloudflare, waiter, logger, acme?.JitterSource, time);
                    solvers.Add(new Dns01ProviderChallengeSolver(provider, acme?.Dns01Propagation, logger, waiter));
                }
                else throw Diag(HostErrorCodes.AcmeOptionsInvalid, "$.certificate.challenges.dns01.provider", "The configured DNS provider is not supported.");
            }
            if (allowed.Count == 0) throw Diag(HostErrorCodes.AcmeChallengeRequired, "$.certificate.challenges", "At least one ACME challenge method must be configured.");

            // The runner needs this coordinator as its installer; a late-bound adapter breaks the construction cycle.
            var install = new LateInstaller();
            var orderRunner = new AcmePersistentOrderRunner(client,
                new AcmeAccountRegistration { ContactEmail = config.ContactEmail, TermsOfServiceAgreed = true },
                solvers, pendingStore, certificateStore, install, acme?.TrustedRoots, logger, time, registry, ownerId);
            var renewalRunner = new AcmePersistentRenewalRunner(orderRunner, pendingStore, certificateStore, domains, allowed,
                acme?.Retry, time, logger, acme?.JitterSource, config.Renewal.RenewBeforeFraction, renewalStateStore, leaseProvider);
            var coordinator = new AcmeHostCertificateCoordinator(config, domains.ToArray(), acme, accountKey,
                registry, ownerId, ownership!, orderRunner, renewalRunner, pendingStore, certificateStore, challengeRegistry,
                manualPrompt, ownedClients, acme?.TrustedRoots, time);
            install.Target = coordinator;
            accountKey = null; ownership = null; ownedClients = null;
            return coordinator;
        }
        finally
        {
            if (accountKey is not null) accountKey.Dispose();
            if (ownership is not null) ownership.Dispose();
            if (ownedClients is not null) foreach (HttpClient http in ownedClients) http.Dispose();
        }
    }

    private static AcmeHostDiagnosticException Diag(string code, string path, string message)
        => new(new HostDiagnostic(code, path, message));

    private static IAcmeTransport MakeTransport(HttpMessageHandler? handler, List<HttpClient> owned)
    {
        HttpClient http = handler is null ? new HttpClient() : new HttpClient(handler, disposeHandler: true);
        owned.Add(http);
        return new HttpClientAcmeTransport(http);
    }

    private static AcmeAccountKey ParseAccountKey(string text)
    {
        byte[]? der = null;
        try
        {
            string trimmed = text.Trim();
            if (trimmed.StartsWith("-----BEGIN", StringComparison.Ordinal))
            {
                using ECDsa pem = ECDsa.Create();
                pem.ImportFromPem(trimmed);
                der = pem.ExportPkcs8PrivateKey();
            }
            else der = Convert.FromBase64String(trimmed.Replace(" ", string.Empty).Replace("\r", string.Empty).Replace("\n", string.Empty));
            using ECDsa probe = ECDsa.Create();
            probe.ImportPkcs8PrivateKey(der, out int read);
            if (read != der.Length || probe.KeySize != 256) throw new CryptographicException();
            return AcmeAccountKey.ImportPkcs8(der);
        }
        finally { if (der is not null) CryptographicOperations.ZeroMemory(der); }
    }

    private async Task<AcmePersistentRenewalOutcome> RunRenewalCoreAsync(CancellationToken ct)
    {
        AcmePersistentRenewalOutcome outcome = await _renewalRunner.RunOnceAsync(ct).ConfigureAwait(false);
        await ApplyOutcomeAsync(outcome, ct).ConfigureAwait(false);
        if (outcome.Action == AcmePersistentRenewalAction.NotDue) await AdoptStoredAsync(ct).ConfigureAwait(false);
        return outcome;
    }

    private async Task ApplyOutcomeAsync(AcmePersistentRenewalOutcome outcome, CancellationToken ct)
    {
        if (outcome.Action == AcmePersistentRenewalAction.AlreadyRunning)
        {
            // No pass ran in this coordinator: another pass or process held the lease.
            // Surface the contention without erasing the last attempt, failure count or retry time.
            lock (_gate)
            {
                _lastAction = outcome.Action.ToString();
                _lastMessage = outcome.Message;
            }
            return;
        }
        DateTimeOffset now = _timeProvider.GetUtcNow();
        AcmeOrderWorkflowResult? flow = outcome.Workflow;
        List<ManualDnsTxtRequest> requests = [];
        if (flow?.Status == AcmeOrderWorkflowStatus.AwaitingManualDns) requests.AddRange(flow.ManualDnsRequests);
        else if (outcome.Action is AcmePersistentRenewalAction.AwaitingManualDns or AcmePersistentRenewalAction.PendingOrderExists)
        {
            try
            {
                AcmePendingOrder? pending = await _pendingStore.LoadAsync(ct).ConfigureAwait(false);
                if (pending is not null)
                    foreach (AcmeStoredChallengePlan p in pending.Plans.Where(static p => p.Type == AcmeChallengeType.Dns01))
                        requests.Add(new ManualDnsTxtRequest(pending.OrderUrl, p.AuthorizationUrl, p.ChallengeUrl, p.BaseDomain, p.IsWildcard, p.RecordName, p.RecordValue, p.Expires));
            }
            catch (Exception) { }
        }
        lock (_gate)
        {
            _lastAction = outcome.Action.ToString();
            _lastMessage = outcome.Message ?? flow?.Message;
            _lastFailure = flow?.Failure is { } failure ? failure.Stage + ": " + failure.Code + " - " + failure.Message : outcome.Message;
            _lastAttemptAt = now;
            _nextAttemptAt = outcome.NextAttemptAt;
            _consecutiveFailures = outcome.ConsecutiveFailures;
            if (outcome.Action == AcmePersistentRenewalAction.Installed)
            {
                _lastSuccessAt = now; _manualRequests = [];
                if (_state is ServerHostAcmeState.Prepared or ServerHostAcmeState.Failed) _state = ServerHostAcmeState.Prepared;
            }
            else if (requests.Count > 0 || outcome.Action == AcmePersistentRenewalAction.PendingOrderExists)
                _manualRequests = requests.ToArray();
        }
    }

    private async Task EnsureStartedServersAsync(CancellationToken ct)
    {
        try
        {
            if (_config.Challenges.Http01 is { } http && _httpServer is null)
            {
                var server = new AcmeHttp01Server(_challengeRegistry, IPAddress.Parse(http.Bind), http.Port);
                await server.StartAsync(ct).ConfigureAwait(false);
                _httpServer = server;
            }
            if (_config.Challenges.TlsAlpn01 is { } tls && _tlsServer is null)
            {
                var server = new AcmeTlsAlpn01Server(_challengeRegistry, IPAddress.Parse(tls.Bind), null, tls.Port);
                await server.StartAsync(ct).ConfigureAwait(false);
                _tlsServer = server;
            }
        }
        catch
        {
            await StopServersAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async Task PrepareAsync(CancellationToken ct)
    {
        lock (_gate) { ObjectDisposedException.ThrowIf(_disposed, this); if (_stopped && _prepared) throw new InvalidOperationException("The ACME host certificate source has already stopped."); }
        if (_preparedForStart)
        {
            await AdoptStoredAsync(ct).ConfigureAwait(false);
            if (_holder.Current is null)
            {
                lock (_gate) _state = ServerHostAcmeState.Failed;
                throw Diag(HostErrorCodes.AcmeCertificateUnavailable, "$.certificate", "No valid ACME certificate is available after the pending order was resumed.");
            }
            return;
        }

        // _prepared also remains true after a failed preparation so manual-DNS operations can
        // still resume or discard the pending order. Only a completed preparation may be
        // followed by BeginServing; every other exit must release the listeners it bound.
        bool preparedForServing = false;
        try
        {
            try { await EnsureStartedServersAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) { RecordFailure("ChallengeServerFailed", "The ACME challenge listener could not be started (" + ex.GetType().Name + ")."); throw Diag(HostErrorCodes.AcmeChallengeServerFailed, "$.certificate.challenges", "The ACME challenge listener could not be started (" + ex.GetType().Name + ")."); }
            lock (_gate) { _prepared = true; _state = ServerHostAcmeState.Prepared; }
            AcmePersistentRenewalOutcome outcome;
            try { outcome = await RunRenewalCoreAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                RecordFailure("RenewalFailed", "The ACME renewal attempt failed (" + ex.GetType().Name + ").");
                throw Diag(HostErrorCodes.AcmeCertificateUnavailable, "$.certificate", "No valid ACME certificate is available and the renewal attempt failed (" + ex.GetType().Name + ").");
            }
            if (_holder.Current is null) await AdoptStoredAsync(ct).ConfigureAwait(false);
            if (_holder.Current is null)
            {
                string message = _lastMessage ?? "No valid ACME certificate is available.";
                lock (_gate) _state = ServerHostAcmeState.Failed;
                throw Diag(HostErrorCodes.AcmeCertificateUnavailable, "$.certificate", message + (outcome.Workflow?.ManualDnsRequests.Count > 0 ? " Add the TXT record(s), then call ResumeAcmeManualDnsAsync and retry StartAsync." : ""));
            }
            lock (_gate) { _state = ServerHostAcmeState.Prepared; _preparedForStart = true; }
            preparedForServing = true;
        }
        finally
        {
            if (!preparedForServing)
            {
                // A later StartAsync on the same host may retry: it will bind the listeners
                // again before renewing or adopting the certificate.
                await StopServersAsync().ConfigureAwait(false);
                lock (_gate)
                {
                    _preparedForStart = false;
                    if (!_stopped) _state = ServerHostAcmeState.Failed;
                }
            }
        }
    }

    private void RecordFailure(string action, string message)
    {
        lock (_gate) { _lastAction = action; _lastFailure = message; _lastMessage = message; _lastAttemptAt = _timeProvider.GetUtcNow(); _state = ServerHostAcmeState.Failed; }
    }

    private async Task AdoptStoredAsync(CancellationToken ct)
    {
        if (_holder.Current is not null) return;
        AcmeStoredCertificate? stored;
        try { stored = await _certificateStore.LoadAsync(ct).ConfigureAwait(false); } catch (AcmeStateException) { return; } catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; } catch (Exception) { return; }
        if (stored is null) return;
        TlsCertificateBundle? bundle = null;
        try
        {
            bundle = stored.CreateBundle(_timeProvider.GetUtcNow(), _trustedRoots);
            CertificateInstallResult result = await _holder.InstallAsync(bundle, ct).ConfigureAwait(false);
            if (!result.Installed) bundle.Dispose();
        }
        catch (Exception) { bundle?.Dispose(); }
    }

    public async ValueTask<CertificateLoadResult> LoadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await AdoptStoredAsync(cancellationToken).ConfigureAwait(false);
        TlsCertificateBundle? current = _holder.Current;
        if (current is null) return CertificateLoadResult.Failure("No valid ACME certificate is stored. Run an explicit ACME issuance attempt before starting.");
        try { return ToLoadResult(current); }
        catch (Exception ex) { return CertificateLoadResult.Failure("The stored ACME certificate could not be prepared for TLS (" + ex.GetType().Name + ")."); }
    }

    private static CertificateLoadResult ToLoadResult(TlsCertificateBundle bundle)
    {
        byte[] pkcs8 = bundle.PrivateKey.ExportPkcs8PrivateKey();
        X509Certificate2? leaf = null;
        X509Certificate2Collection chain = [];
        try
        {
            using ECDsa key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(pkcs8, out _);
            using X509Certificate2 publicLeaf = X509CertificateLoader.LoadCertificate(bundle.LeafCertificate.RawData);
            X509Certificate2 withKey = publicLeaf.CopyWithPrivateKey(key);
            if (OperatingSystem.IsWindows())
            {
                byte[] pfx = withKey.Export(X509ContentType.Pkcs12);
                try { leaf = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable); }
                finally { CryptographicOperations.ZeroMemory(pfx); }
                withKey.Dispose();
            }
            else leaf = withKey;
            foreach (X509Certificate2 item in bundle.IntermediateCertificates) chain.Add(X509CertificateLoader.LoadCertificate(item.RawData));
            return CertificateLoadResult.Success(leaf, chain);
        }
        catch
        {
            leaf?.Dispose();
            foreach (X509Certificate2 item in chain) item.Dispose();
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(pkcs8); }
    }

    private async ValueTask<CertificateInstallResult> InstallCoreAsync(TlsCertificateBundle candidate, CancellationToken ct)
    {
        await _installGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            TlsCertificateBundle? previous = _holder.Current;
            CertificateInstallResult first = await _holder.InstallAsync(candidate, ct).ConfigureAwait(false);
            if (!first.Installed) return first;
            Func<CancellationToken, Task<CertificateStatus>>? reload;
            lock (_gate) reload = _reload;
            if (reload is null) return CertificateInstallResult.Success();
            try
            {
                CertificateStatus status = await reload(ct).ConfigureAwait(false);
                if (status.HasActiveCertificate && string.Equals(status.Sha256Fingerprint, candidate.Sha256Fingerprint, StringComparison.OrdinalIgnoreCase)) return CertificateInstallResult.Success();
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                await RollBackAsync(previous, CancellationToken.None).ConfigureAwait(false);
                throw;
            }
            catch (Exception) { }
            await RollBackAsync(previous, CancellationToken.None).ConfigureAwait(false);
            return CertificateInstallResult.Rejected("The running HTTPS listener did not accept the renewed ACME certificate; the previous certificate was retained.");
        }
        finally { _installGate.Release(); }
    }

    private async Task RollBackAsync(TlsCertificateBundle? previous, CancellationToken ct)
    {
        if (previous is null) return;
        try { await _holder.InstallAsync(previous, ct).ConfigureAwait(false); } catch (Exception) { }
    }

    public async ValueTask<CertificateInstallResult> InstallAsync(TlsCertificateBundle certificate, CancellationToken cancellationToken = default)
    {
        CertificateInstallResult result = await InstallCoreAsync(certificate, cancellationToken).ConfigureAwait(false);
        if (result.Installed)
        {
            lock (_gate) { _lastSuccessAt = _timeProvider.GetUtcNow(); _consecutiveFailures = 0; }
        }
        return result;
    }

    public async IAsyncEnumerable<CertificateReloadSignal> WatchAsync([EnumeratorCancellation] CancellationToken cancellationToken)
    {
        try { await Task.Delay(Timeout.InfiniteTimeSpan, _timeProvider, cancellationToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        yield break;
    }

    public void BeginServing(Func<CancellationToken, Task<CertificateStatus>> reload)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _reload = reload; _serving = true; _state = ServerHostAcmeState.Serving; _stopped = false;
            _loopCts = new CancellationTokenSource();
            _loopTask = Task.Run(() => RenewalLoopAsync(_loopCts.Token));
        }
    }

    private async Task RenewalLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(_checkInterval, _timeProvider, ct).ConfigureAwait(false);
                await RunRenewalCoreAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) { RecordFailure("RenewalLoopError", "An ACME renewal check failed (" + ex.GetType().Name + ")."); }
        }
    }

    public async Task<AcmePersistentRenewalOutcome> RunRenewalAsync(CancellationToken ct)
    {
        EnsurePrepared();
        try
        {
            AcmePersistentRenewalOutcome outcome = await RunRenewalCoreAsync(ct).ConfigureAwait(false);
            return outcome;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            RecordFailure("RenewalFailed", "The ACME renewal attempt failed (" + ex.GetType().Name + ").");
            throw;
        }
    }

    public async Task<AcmeOrderWorkflowResult> BeginNowAsync(CancellationToken ct)
    {
        EnsurePrepared();
        AcmeOrderWorkflowResult result = await _orderRunner.BeginAsync(_domains, _allowedChallengeTypes(), ct).ConfigureAwait(false);
        ApplyWorkflow(result); return result;
    }

    private AcmeChallengeType[] _allowedChallengeTypes()
    {
        var allowed = new List<AcmeChallengeType>();
        if (_config.Challenges.Http01 is not null) allowed.Add(AcmeChallengeType.Http01);
        if (_config.Challenges.TlsAlpn01 is not null) allowed.Add(AcmeChallengeType.TlsAlpn01);
        if (_config.Challenges.Dns01 is not null) allowed.Add(AcmeChallengeType.Dns01);
        return allowed.ToArray();
    }

    public async Task<AcmeOrderWorkflowResult> ResumeManualAsync(CancellationToken ct)
    {
        EnsurePrepared();
        AcmeOrderWorkflowResult result = await _orderRunner.ResumeAsync(ct).ConfigureAwait(false);
        ApplyWorkflow(result); return result;
    }

    public async Task<bool> DiscardPendingAsync(CancellationToken ct)
    {
        EnsurePrepared();
        bool removed = await _orderRunner.DiscardPendingOrderAsync(ct).ConfigureAwait(false);
        if (removed) lock (_gate) { _manualRequests = []; _lastAction = "DiscardedPendingOrder"; _lastMessage = "The pending ACME order was discarded. Remove any listed manual TXT record(s)."; }
        return removed;
    }

    private void ApplyWorkflow(AcmeOrderWorkflowResult result)
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            _lastAction = result.Status.ToString();
            _lastMessage = result.Message;
            _lastFailure = result.Failure is { } failure ? failure.Stage + ": " + failure.Code + " - " + failure.Message : null;
            _lastAttemptAt = now; _nextAttemptAt = null;
            if (result.Status == AcmeOrderWorkflowStatus.Installed) { _lastSuccessAt = now; _manualRequests = []; _state = _serving ? ServerHostAcmeState.Serving : ServerHostAcmeState.Prepared; }
            else if (result.Status == AcmeOrderWorkflowStatus.AwaitingManualDns) { _manualRequests = result.ManualDnsRequests.ToArray(); if (_state == ServerHostAcmeState.Failed && _holder.Current is not null) _state = ServerHostAcmeState.Prepared; }
            else if (result.Status == AcmeOrderWorkflowStatus.PendingOrderExists) { _manualRequests = []; if (_state == ServerHostAcmeState.Failed && _holder.Current is not null) _state = ServerHostAcmeState.Prepared; }
        }
    }

    private void EnsurePrepared()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_prepared || _stopped) throw new InvalidOperationException("The ACME lifecycle is not prepared. Create a host and start it, or call StartAsync first.");
        }
    }

    public ServerHostAcmeStatus Snapshot()
    {
        lock (_gate)
        {
            return new ServerHostAcmeStatus
            {
                State = _state, LastAction = _lastAction, LastMessage = _lastMessage, LastFailure = _lastFailure,
                LastAttemptAt = _lastAttemptAt, LastSuccessAt = _lastSuccessAt, NextAttemptAt = _nextAttemptAt,
                ConsecutiveFailures = _consecutiveFailures, ManualDnsRequests = _manualRequests.ToArray(),
                ManualDnsCleanups = _manualPrompt.Snapshot(), RenewalLoopRunning = _loopTask is { IsCompleted: false },
                ChallengeServersRunning = (_httpServer?.IsRunning ?? false) || _tlsServer?.IsRunning == true,
            };
        }
    }

    public async Task StopAsync()
    {
        CancellationTokenSource? cts; Task? loop;
        lock (_gate)
        {
            _stopped = true; _serving = false; _reload = null;
            _preparedForStart = false;
            if (_state != ServerHostAcmeState.Stopped) _state = ServerHostAcmeState.Stopped;
            cts = _loopCts; _loopCts = null; loop = _loopTask; _loopTask = null;
        }
        cts?.Cancel();
        if (loop is not null)
        {
            try { await loop.ConfigureAwait(false); } catch (OperationCanceledException) { }
        }
        cts?.Dispose();
        await StopServersAsync().ConfigureAwait(false);
    }

    private async Task StopServersAsync()
    {
        AcmeHttp01Server? http = _httpServer; _httpServer = null;
        AcmeTlsAlpn01Server? tls = _tlsServer; _tlsServer = null;
        if (http is not null)
        {
            try { if (http.IsRunning) await http.StopAsync().ConfigureAwait(false); } catch (Exception) { }
            try { await http.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (tls is not null)
        {
            try { if (tls.IsRunning) await tls.StopAsync().ConfigureAwait(false); } catch (Exception) { }
            try { await tls.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        bool first;
        lock (_gate) { first = !_disposed; _disposed = true; _reload = null; _serving = false; _preparedForStart = false; }
        if (!first) return;
        CancellationTokenSource? cts;
        lock (_gate) { cts = _loopCts; _loopCts = null; _loopTask = null; }
        cts?.Cancel(); cts?.Dispose();
        await StopServersAsync().ConfigureAwait(false);
        _challengeRegistry.Dispose();
        _holder.Dispose();
        _accountKey.Dispose();
        _ownership.Dispose();
        foreach (HttpClient http in _ownedHttpClients) http.Dispose();
        _installGate.Dispose();
    }

    private sealed class LateInstaller : ITlsCertificateInstaller
    {
        public AcmeHostCertificateCoordinator? Target { get; set; }
        public ValueTask<CertificateInstallResult> InstallAsync(TlsCertificateBundle certificate, CancellationToken cancellationToken = default)
            => (Target ?? throw new InvalidOperationException("The ACME installer is not ready.")).InstallAsync(certificate, cancellationToken);
    }

    private sealed class HostManualDnsPrompt : IManualDnsPrompt
    {
        private readonly object _lock = new();
        private readonly List<ManualDnsTxtCleanup> _cleanups = [];
        public ValueTask<bool> WaitForTxtRecordAsync(ManualDnsTxtRequest request, CancellationToken cancellationToken)
            => ValueTask.FromResult(false);
        public ValueTask TxtRecordCanBeRemovedAsync(ManualDnsTxtCleanup request, CancellationToken cancellationToken)
        {
            lock (_lock) _cleanups.Add(request);
            LastCleanup?.Invoke(request);
            return ValueTask.CompletedTask;
        }
        public Action<ManualDnsTxtCleanup>? LastCleanup { get; set; }
        public IReadOnlyList<ManualDnsTxtCleanup> Snapshot() { lock (_lock) return _cleanups.ToArray(); }
    }

    private sealed class HostCloudflareCredentialProvider : ICloudflareCredentialProvider
    {
        private readonly SecretReference _reference;
        private readonly Func<SecretReference, CancellationToken, ValueTask<SecretResolution>> _resolve;
        public HostCloudflareCredentialProvider(SecretReference reference, Func<SecretReference, CancellationToken, ValueTask<SecretResolution>> resolve)
        { _reference = reference; _resolve = resolve; }
        public async ValueTask<string> GetApiTokenAsync(CancellationToken cancellationToken = default)
        {
            SecretResolution resolution = await _resolve(_reference, cancellationToken).ConfigureAwait(false);
            if (!resolution.IsResolved) throw new InvalidOperationException("The DNS credential could not be resolved (" + resolution.Failure + ").");
            return resolution.Value.Reveal();
        }
    }
}
