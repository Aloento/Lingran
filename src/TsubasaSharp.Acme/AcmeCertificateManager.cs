using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Acme;

public enum AcmeOperationStage
{
    Planning,
    Account,
    Order,
    Authorization,
    Challenge,
    Finalize,
    Download,
    Validation,
    Install,
}

public sealed record AcmeFailure(
    AcmeOperationStage Stage,
    string Code,
    string Message,
    bool Retryable,
    TimeSpan? RetryAfter = null,
    AcmeProblem? Problem = null);

public sealed record AcmeObtainResult
{
    public TlsCertificateBundle? Certificate { get; init; }
    public AcmeOrder? Order { get; init; }
    public string? OrderUrl { get; init; }
    public string? CertificateUrl { get; init; }
    public string? AccountUrl { get; init; }
    public AcmeFailure? Failure { get; init; }

    public bool Succeeded => Failure is null && Certificate is not null;

    public static AcmeObtainResult Success(TlsCertificateBundle certificate, AcmeOrder order, string orderUrl, string? certificateUrl, string? accountUrl) => new()
    {
        Certificate = certificate,
        Order = order,
        OrderUrl = orderUrl,
        CertificateUrl = certificateUrl,
        AccountUrl = accountUrl,
    };

    public static AcmeObtainResult Failed(AcmeFailure failure) => new() { Failure = failure };
}

/// <summary>
/// High-level ACME certificate operator: account, order, domain authorization, challenge
/// provisioning/validation polling, CSR finalize, chain download, validation and atomic installation.
/// A failed attempt never calls the installer, so the previous certificate remains active.
/// </summary>
public sealed class AcmeCertificateManager
{
    private readonly AcmeClient _client;
    private readonly AcmeAccountRegistration _registration;
    private readonly IAcmeChallengeSolver[] _solvers;
    private readonly ITlsCertificateInstaller _installer;
    private readonly X509Certificate2Collection? _trustedRoots;
    private readonly IAcmeLogger _logger;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _accountGate = new(1, 1);
    private readonly AcmeDomainOwnershipRegistry? _ownershipRegistry;
    private readonly string? _ownershipOwnerId;
    private AcmeAccount? _account;

    public AcmeCertificateManager(
        AcmeClient client,
        AcmeAccountRegistration registration,
        IEnumerable<IAcmeChallengeSolver> challengeSolvers,
        ITlsCertificateInstaller installer,
        X509Certificate2Collection? trustedRoots = null,
        IAcmeLogger? logger = null,
        TimeProvider? timeProvider = null,
        AcmeDomainOwnershipRegistry? ownershipRegistry = null,
        string? ownershipOwnerId = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(registration);
        ArgumentNullException.ThrowIfNull(challengeSolvers);
        ArgumentNullException.ThrowIfNull(installer);
        if ((ownershipRegistry is null) != (ownershipOwnerId is null))
        {
            throw new ArgumentException("ownershipRegistry and ownershipOwnerId must be supplied together.", nameof(ownershipRegistry));
        }

        _client = client;
        _registration = registration;
        _solvers = challengeSolvers.ToArray();
        _installer = installer;
        _trustedRoots = trustedRoots;
        _logger = logger ?? client.Logger;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _ownershipRegistry = ownershipRegistry;
        _ownershipOwnerId = ownershipOwnerId;
    }

    public async Task<AcmeAccount> EnsureAccountAsync(CancellationToken cancellationToken = default)
    {
        AcmeAccount? existing = _account;
        if (existing is not null)
        {
            return existing;
        }

        await _accountGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_account is null)
            {
                _account = await _client.CreateAccountAsync(_registration, cancellationToken).ConfigureAwait(false);
            }

            return _account;
        }
        finally
        {
            _accountGate.Release();
        }
    }

    /// <summary>
    /// Obtains and installs a certificate. Operational failures are returned as AcmeObtainResult.Failure
    /// and leave the active certificate untouched. Cancellation is propagated as OperationCanceledException.
    /// </summary>
    public async Task<AcmeObtainResult> ObtainAsync(
        IReadOnlyList<string> domains,
        IReadOnlyList<AcmeChallengeType> allowedChallengeTypes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domains);
        ArgumentNullException.ThrowIfNull(allowedChallengeTypes);

        IReadOnlyList<string> normalized;
        try
        {
            normalized = AcmeDnsNames.NormalizeDistinct(domains);
        }
        catch (ArgumentException ex)
        {
            return Fail(AcmeOperationStage.Planning, "invalid_domain", ex.Message, retryable: false);
        }

        if (_ownershipRegistry is not null)
        {
            try
            {
                _ownershipRegistry.AssertOwnedBy(_ownershipOwnerId!, normalized);
            }
            catch (InvalidOperationException ex)
            {
                return Fail(AcmeOperationStage.Planning, "domain_ownership_conflict", ex.Message, retryable: false);
            }
        }

        if (allowedChallengeTypes.Count == 0)
        {
            return Fail(AcmeOperationStage.Planning, "no_challenge_type", "At least one ACME challenge type must be allowed.", retryable: false);
        }

        foreach (string domain in normalized)
        {
            if (AcmeDnsNames.IsWildcard(domain))
            {
                if (!allowedChallengeTypes.Contains(AcmeChallengeType.Dns01) || !_solvers.Any(static solver => solver.CanSolve(AcmeChallengeType.Dns01, wildcard: true)))
                {
                    return Fail(AcmeOperationStage.Planning, "wildcard_requires_dns01", $"Wildcard identifier {domain} requires an allowed DNS-01 solver.", retryable: false);
                }
            }
        }

        AcmeAccount account;
        try
        {
            account = await EnsureAccountAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (AcmeProtocolException ex)
        {
            return FailFromProtocol(AcmeOperationStage.Account, ex);
        }
        catch (AcmeTransportException ex)
        {
            return Fail(AcmeOperationStage.Account, "transport_error", ex.Message, retryable: true);
        }

        AcmeCertificateKeyPair keyPair = AcmeCertificateKeyPair.Create(normalized);
        bool bundleOwnsKey = false;
        string? orderUrl = null;
        AcmeOrder? order = null;
        try
        {
            try
            {
                order = await _client.NewOrderAsync(normalized, cancellationToken).ConfigureAwait(false);
            }
            catch (AcmeProtocolException ex)
            {
                return FailFromProtocol(AcmeOperationStage.Order, ex);
            }
            catch (AcmeTransportException ex)
            {
                return Fail(AcmeOperationStage.Order, "transport_error", ex.Message, retryable: true);
            }

            orderUrl = order.Url;
            foreach (string authorizationUrl in order.AuthorizationUrls)
            {
                AcmeAuthorization authorization;
                try
                {
                    authorization = await _client.GetAuthorizationAsync(authorizationUrl, cancellationToken).ConfigureAwait(false);
                }
                catch (AcmeProtocolException ex)
                {
                    return FailFromProtocol(AcmeOperationStage.Authorization, ex);
                }
                catch (AcmeTransportException ex)
                {
                    return Fail(AcmeOperationStage.Authorization, "transport_error", ex.Message, retryable: true);
                }

                if (authorization.Status == AcmeAuthorizationStatus.Valid)
                {
                    continue;
                }

                if (authorization.Status != AcmeAuthorizationStatus.Pending)
                {
                    AcmeProblem? problem = authorization.Error ?? FindChallengeProblem(authorization, null);
                    return Fail(
                        AcmeOperationStage.Authorization,
                        "authorization_" + authorization.Status.ToString().ToLowerInvariant(),
                        $"ACME authorization for {authorization.Identifier.Value} is {authorization.Status}: {problem?.Detail ?? "no detail"}",
                        retryable: authorization.Status is AcmeAuthorizationStatus.Invalid or AcmeAuthorizationStatus.Expired,
                        problem: problem);
                }

                string baseDomain = AcmeDnsNames.BaseDomain(AcmeDnsNames.Normalize(authorization.Identifier.Value));
                bool isWildcard = authorization.Wildcard || AcmeDnsNames.IsWildcard(authorization.Identifier.Value);
                AcmeChallenge? challenge = SelectChallenge(authorization, allowedChallengeTypes, isWildcard);
                if (challenge is null)
                {
                    return Fail(
                        AcmeOperationStage.Challenge,
                        "no_supported_challenge",
                        $"No allowed challenge type ({string.Join(", ", allowedChallengeTypes.Select(static t => t.ToWire()))}) was offered for {baseDomain}{(isWildcard ? " (wildcard)" : string.Empty)}.",
                        retryable: false);
                }

                IAcmeChallengeSolver? solver = _solvers.FirstOrDefault(candidate => candidate.CanSolve(challenge.Type, isWildcard));
                if (solver is null)
                {
                    return Fail(
                        AcmeOperationStage.Challenge,
                        "no_challenge_solver",
                        $"No challenge solver is registered for {challenge.Type.ToWire()} on {baseDomain}{(isWildcard ? " (wildcard)" : string.Empty)}.",
                        retryable: false);
                }

                AcmeChallengeProvisioningContext context = new(orderUrl, authorization, challenge, _client.AccountKey, baseDomain, isWildcard);
                _logger.Information("acme.challenge.selected", $"Selected {challenge.Type.ToWire()} for {baseDomain}{(isWildcard ? " (wildcard)" : string.Empty)} in order {orderUrl}.");
                IAcmeChallengeProvisioning? provisioning = null;
                try
                {
                    try
                    {
                        provisioning = await solver.ProvisionAsync(context, cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                    catch (AcmeManualChallengeDeclinedException ex)
                    {
                        return Fail(AcmeOperationStage.Challenge, "manual_challenge_declined", ex.Message, retryable: false);
                    }
                    catch (DnsProviderConfigurationException ex)
                    {
                        return Fail(AcmeOperationStage.Challenge, "challenge_provisioning_not_configured", $"{challenge.Type.ToWire()} provisioning for {baseDomain} is not configured: {ex.Message}", retryable: false);
                    }
                    catch (DnsProviderException ex)
                    {
                        return Fail(AcmeOperationStage.Challenge, "challenge_provisioning_failed", $"{challenge.Type.ToWire()} provisioning for {baseDomain} failed: {ex.Message}", retryable: ex.Retryable, retryAfter: ex.RetryAfter);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        return Fail(AcmeOperationStage.Challenge, "challenge_provisioning_failed", $"{challenge.Type.ToWire()} provisioning for {baseDomain} failed: {ex.Message}", retryable: true);
                    }

                    _logger.Information("acme.challenge.provisioned", $"Provisioned {challenge.Type.ToWire()} for {baseDomain}; requesting validation.");

                    try
                    {
                        await _client.TriggerChallengeAsync(challenge.Url, cancellationToken).ConfigureAwait(false);
                        authorization = await _client.PollAuthorizationAsync(authorization.Url, cancellationToken).ConfigureAwait(false);
                    }
                    catch (AcmeProtocolException ex)
                    {
                        return FailFromProtocol(AcmeOperationStage.Challenge, ex);
                    }
                    catch (AcmeTransportException ex)
                    {
                        return Fail(AcmeOperationStage.Challenge, "transport_error", ex.Message, retryable: true);
                    }
                    catch (AcmePollingTimeoutException ex)
                    {
                        return Fail(AcmeOperationStage.Challenge, "poll_timeout", ex.Message, retryable: true);
                    }

                    if (authorization.Status != AcmeAuthorizationStatus.Valid)
                    {
                        AcmeProblem? problem = FindChallengeProblem(authorization, challenge.Url) ?? authorization.Error;
                        string detail = problem?.Detail ?? $"ACME authorization for {baseDomain} is {authorization.Status}.";
                        _logger.Warning("acme.challenge.failed", $"ACME {challenge.Type.ToWire()} validation failed for {baseDomain}: {detail}");
                        return Fail(
                            AcmeOperationStage.Challenge,
                            "challenge_failed",
                            detail,
                            retryable: true,
                            problem: problem);
                    }

                    _logger.Information("acme.challenge.validated", $"ACME {challenge.Type.ToWire()} validation succeeded for {baseDomain}.");
                }
                finally
                {
                    if (provisioning is not null)
                    {
                        try
                        {
                            await provisioning.DisposeAsync().ConfigureAwait(false);
                        }
                        catch (Exception ex) when (ex is not OutOfMemoryException)
                        {
                            _logger.Warning("acme.challenge.cleanup_failed", $"Challenge cleanup for {baseDomain} failed: {ex.Message}");
                        }
                    }
                }
            }

            try
            {
                order = await _client.GetOrderAsync(orderUrl, cancellationToken).ConfigureAwait(false);
                if (order.Status == AcmeOrderStatus.Pending)
                {
                    order = await _client.PollOrderAsync(orderUrl, order, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (AcmeProtocolException ex)
            {
                return FailFromProtocol(AcmeOperationStage.Authorization, ex);
            }
            catch (AcmeTransportException ex)
            {
                return Fail(AcmeOperationStage.Authorization, "transport_error", ex.Message, retryable: true);
            }
            catch (AcmePollingTimeoutException ex)
            {
                return Fail(AcmeOperationStage.Authorization, "poll_timeout", ex.Message, retryable: true);
            }

            if (order.Status == AcmeOrderStatus.Invalid)
            {
                return Fail(AcmeOperationStage.Authorization, "order_invalid", order.Error?.Detail ?? "The ACME order became invalid.", retryable: true, problem: order.Error);
            }

            if (order.Status != AcmeOrderStatus.Ready)
            {
                return Fail(AcmeOperationStage.Order, "order_not_ready", $"ACME order {orderUrl} is {order.Status} when finalize was expected.", retryable: true);
            }

            try
            {
                order = await _client.FinalizeOrderAsync(order, keyPair.CsrDer, cancellationToken).ConfigureAwait(false);
                if (order.Status is AcmeOrderStatus.Processing or AcmeOrderStatus.Pending)
                {
                    order = await _client.PollOrderAsync(order.Url, order, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (AcmeProtocolException ex)
            {
                return FailFromProtocol(AcmeOperationStage.Finalize, ex);
            }
            catch (AcmeTransportException ex)
            {
                return Fail(AcmeOperationStage.Finalize, "transport_error", ex.Message, retryable: true);
            }
            catch (AcmePollingTimeoutException ex)
            {
                return Fail(AcmeOperationStage.Finalize, "poll_timeout", ex.Message, retryable: true);
            }

            if (order.Status == AcmeOrderStatus.Invalid)
            {
                return Fail(AcmeOperationStage.Finalize, "order_invalid", order.Error?.Detail ?? "The ACME order became invalid during finalize.", retryable: true, problem: order.Error);
            }

            if (order.Status != AcmeOrderStatus.Valid || string.IsNullOrWhiteSpace(order.CertificateUrl))
            {
                return Fail(AcmeOperationStage.Finalize, "order_not_valid", $"ACME order {orderUrl} is {order.Status} without a certificate URL.", retryable: true);
            }

            string certificateUrl = order.CertificateUrl!;
            string certificatePem;
            try
            {
                certificatePem = await _client.DownloadCertificateAsync(certificateUrl, cancellationToken).ConfigureAwait(false);
            }
            catch (AcmeProtocolException ex)
            {
                return FailFromProtocol(AcmeOperationStage.Download, ex);
            }
            catch (AcmeTransportException ex)
            {
                return Fail(AcmeOperationStage.Download, "transport_error", ex.Message, retryable: true);
            }

            TlsCertificateBundle bundle;
            try
            {
                bundle = CertificateBundleValidator.CreateAndValidate(certificatePem, normalized, keyPair.PrivateKey, _timeProvider.GetUtcNow(), _trustedRoots);
                bundleOwnsKey = true;
            }
            catch (CertificateValidationException ex)
            {
                _logger.Error("acme.certificate.invalid", $"Downloaded certificate for {string.Join(", ", normalized)} failed validation: {ex.Message}");
                return Fail(AcmeOperationStage.Validation, "certificate_invalid", ex.Message, retryable: true);
            }

            _logger.Information("acme.certificate.validated", $"Certificate for {string.Join(", ", normalized)} validated (notAfter {bundle.NotAfter:O}, sha256 {bundle.Sha256Fingerprint}).");

            CertificateInstallResult installResult;
            try
            {
                installResult = await _installer.InstallAsync(bundle, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                bundle.Dispose();
                throw;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                bundle.Dispose();
                _logger.Error("acme.certificate.install_failed", $"Certificate installer callback failed: {ex.Message}");
                return Fail(AcmeOperationStage.Install, "install_error", $"Certificate installer callback failed: {ex.Message}", retryable: true);
            }

            if (!installResult.Installed)
            {
                string reason = installResult.Error ?? "The installer rejected the certificate.";
                bundle.Dispose();
                _logger.Error("acme.certificate.install_rejected", $"Certificate installer rejected the new certificate: {reason}");
                return Fail(AcmeOperationStage.Install, "install_rejected", reason, retryable: true);
            }

            _logger.Information("acme.certificate.installed", $"Certificate for {string.Join(", ", normalized)} installed atomically (notAfter {bundle.NotAfter:O}, sha256 {bundle.Sha256Fingerprint}).");
            return AcmeObtainResult.Success(bundle, order, orderUrl, certificateUrl, account.AccountUrl);
        }
        finally
        {
            if (!bundleOwnsKey)
            {
                keyPair.Dispose();
            }
        }
    }

    internal static AcmeChallenge? SelectChallenge(AcmeAuthorization authorization, IReadOnlyList<AcmeChallengeType> allowedChallengeTypes, bool isWildcard)
    {
        foreach (AcmeChallengeType allowed in allowedChallengeTypes)
        {
            if (isWildcard && allowed != AcmeChallengeType.Dns01)
            {
                continue;
            }

            AcmeChallenge? match = authorization.Challenges.FirstOrDefault(challenge =>
                challenge.Type == allowed && challenge.Status == AcmeChallengeStatus.Pending);
            if (match is not null)
            {
                return match;
            }
        }

        return null;
    }

    internal static AcmeProblem? FindChallengeProblem(AcmeAuthorization authorization, string? challengeUrl)
    {
        AcmeChallenge? challenge = challengeUrl is null
            ? authorization.Challenges.FirstOrDefault(static candidate => candidate.Error is not null)
            : authorization.Challenges.FirstOrDefault(candidate => string.Equals(candidate.Url, challengeUrl, StringComparison.Ordinal));
        return challenge?.Error ?? authorization.Error;
    }

    private AcmeObtainResult FailFromProtocol(AcmeOperationStage stage, AcmeProtocolException exception)
    {
        bool retryable = exception.RetryAfter is not null
            || exception.ErrorCode is "rateLimited" or "serverInternal" or "badNonce"
            || exception.HttpStatusCode == 429
            || exception.HttpStatusCode >= 500;
        return Fail(stage, exception.ErrorCode, exception.Problem.Detail ?? exception.Message, retryable, exception.RetryAfter, exception.Problem);
    }

    private AcmeObtainResult Fail(AcmeOperationStage stage, string code, string message, bool retryable, TimeSpan? retryAfter = null, AcmeProblem? problem = null)
    {
        _logger.Warning("acme.obtain.failed", $"ACME operation failed at {stage} ({code}): {message}");
        return AcmeObtainResult.Failed(new AcmeFailure(stage, code, message, retryable, retryAfter, problem));
    }
}
