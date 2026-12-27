using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Acme;

public enum AcmeOrderWorkflowStatus
{
    NoPendingOrder,
    PendingOrderExists,
    AwaitingManualDns,
    Installed,
    Failed,
}

/// <summary>Result of one persistent-order workflow step. A failed step leaves the previous certificate active.</summary>
public sealed record AcmeOrderWorkflowResult
{
    public AcmeOrderWorkflowStatus Status { get; init; }

    public TlsCertificateBundle? Certificate { get; init; }

    public AcmeOrder? Order { get; init; }

    public string? OrderUrl { get; init; }

    public string? OrderId { get; init; }

    public IReadOnlyList<ManualDnsTxtRequest> ManualDnsRequests { get; init; } = [];

    public AcmeFailure? Failure { get; init; }

    public string? Message { get; init; }

    public bool Succeeded => Status == AcmeOrderWorkflowStatus.Installed && Failure is null;

    internal static AcmeOrderWorkflowResult NoPendingOrder() => new() { Status = AcmeOrderWorkflowStatus.NoPendingOrder };

    internal static AcmeOrderWorkflowResult PendingOrderExists(AcmePendingOrder order) => new()
    {
        Status = AcmeOrderWorkflowStatus.PendingOrderExists,
        OrderUrl = order.OrderUrl,
        OrderId = order.OrderId,
        Message = "A pending ACME order already exists locally. Resume it, or discard it before starting a new order.",
    };

    internal static AcmeOrderWorkflowResult AwaitingManualDns(AcmePendingOrder order, IReadOnlyList<ManualDnsTxtRequest> requests) => new()
    {
        Status = AcmeOrderWorkflowStatus.AwaitingManualDns,
        OrderUrl = order.OrderUrl,
        OrderId = order.OrderId,
        ManualDnsRequests = requests,
        Message = "Add the listed TXT record(s), then call ResumeAsync. Validation will not be triggered before that confirmation.",
    };

    internal static AcmeOrderWorkflowResult Installed(TlsCertificateBundle certificate, AcmeOrder order, AcmePendingOrder state) => new()
    {
        Status = AcmeOrderWorkflowStatus.Installed,
        Certificate = certificate,
        Order = order,
        OrderUrl = state.OrderUrl,
        OrderId = state.OrderId,
    };

    internal static AcmeOrderWorkflowResult FailedResult(AcmeFailure failure, string? orderUrl, string? orderId) => new()
    {
        Status = AcmeOrderWorkflowStatus.Failed,
        Failure = failure,
        OrderUrl = orderUrl,
        OrderId = orderId,
    };
}

/// <summary>
/// Resumable ACME order workflow that keeps its state (order URL, pending private key, manual DNS
/// plans and the last good certificate) in <see cref="IOrderStore"/> and
/// <see cref="ICertificateStore"/>. It is designed for processes that may stop at any await and
/// for manual TXT confirmation spanning processes: BeginAsync runs automatic challenge types and
/// persists deferred manual TXT plans, then returns AwaitingManualDns; ResumeAsync validates the
/// persisted plans, finalizes, downloads, validates and atomically installs the certificate.
/// <para>
/// Guarantees: the active certificate/installer is only called with a fully validated new chain;
/// the certificate store is written before installation and restored to its previous value when
/// installation is rejected, throws or is cancelled; a corrupt or insecure state file raises
/// AcmeStateException and is never silently regenerated. Retryable transient ACME failures keep
/// the pending order for a later ResumeAsync; terminal challenge/authorization/order failures
/// notify manual cleanup and delete the pending order while leaving the certificate store alone.
/// </para>
/// </summary>
public sealed class AcmePersistentOrderRunner
{
    private readonly AcmeClient _client;
    private readonly AcmeAccountRegistration _registration;
    private readonly IAcmeChallengeSolver[] _solvers;
    private readonly IOrderStore _orderStore;
    private readonly ICertificateStore _certificateStore;
    private readonly ITlsCertificateInstaller _installer;
    private readonly X509Certificate2Collection? _trustedRoots;
    private readonly IAcmeLogger _logger;
    private readonly TimeProvider _timeProvider;
    private readonly AcmeDomainOwnershipRegistry? _ownershipRegistry;
    private readonly string? _ownershipOwnerId;

    public AcmePersistentOrderRunner(
        AcmeClient client,
        AcmeAccountRegistration registration,
        IEnumerable<IAcmeChallengeSolver> challengeSolvers,
        IOrderStore orderStore,
        ICertificateStore certificateStore,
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
        ArgumentNullException.ThrowIfNull(orderStore);
        ArgumentNullException.ThrowIfNull(certificateStore);
        ArgumentNullException.ThrowIfNull(installer);
        if ((ownershipRegistry is null) != (ownershipOwnerId is null))
        {
            throw new ArgumentException("ownershipRegistry and ownershipOwnerId must be supplied together.", nameof(ownershipRegistry));
        }

        _client = client;
        _registration = registration;
        _solvers = challengeSolvers.ToArray();
        _orderStore = orderStore;
        _certificateStore = certificateStore;
        _installer = installer;
        _trustedRoots = trustedRoots;
        _logger = logger ?? client.Logger;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _ownershipRegistry = ownershipRegistry;
        _ownershipOwnerId = ownershipOwnerId;
    }

    /// <summary>
    /// Starts a new order unless a pending order already exists. Allowed challenge types are stored
    /// with the order so ResumeAsync does not need the caller to repeat them.
    /// </summary>
    public async Task<AcmeOrderWorkflowResult> BeginAsync(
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
            return LogFailed(new AcmeFailure(AcmeOperationStage.Planning, "invalid_domain", ex.Message, Retryable: false), order: null);
        }

        if (_ownershipRegistry is not null)
        {
            try
            {
                _ownershipRegistry.AssertOwnedBy(_ownershipOwnerId!, normalized);
            }
            catch (InvalidOperationException ex)
            {
                return LogFailed(new AcmeFailure(AcmeOperationStage.Planning, "domain_ownership_conflict", ex.Message, Retryable: false), order: null);
            }
        }

        AcmeChallengeType[] allowed;
        try
        {
            allowed = NormalizeAllowedChallengeTypes(allowedChallengeTypes);
        }
        catch (ArgumentException ex)
        {
            return LogFailed(new AcmeFailure(AcmeOperationStage.Planning, "no_challenge_type", ex.Message, Retryable: false), order: null);
        }

        if (normalized.Any(AcmeDnsNames.IsWildcard)
            && (!allowed.Contains(AcmeChallengeType.Dns01) || !_solvers.Any(solver => solver.CanSolve(AcmeChallengeType.Dns01, true))))
        {
            return LogFailed(
                new AcmeFailure(AcmeOperationStage.Planning, "wildcard_requires_dns01", "Wildcard identifiers require an allowed DNS-01 challenge and a registered DNS-01 solver.", Retryable: false),
                order: null);
        }

        AcmePendingOrder? existing = await _orderStore.LoadAsync(cancellationToken).ConfigureAwait(false);
        if (existing is not null)
        {
            return AcmeOrderWorkflowResult.PendingOrderExists(existing);
        }

        try
        {
            await _client.CreateAccountAsync(_registration, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (AcmeProtocolException ex)
        {
            return LogFailed(ProtocolFailure(AcmeOperationStage.Account, ex), order: null);
        }
        catch (AcmeTransportException ex)
        {
            return LogFailed(new AcmeFailure(AcmeOperationStage.Account, "transport_error", ex.Message, Retryable: true), order: null);
        }

        AcmeOrder remote;
        AcmePendingOrder order;
        AcmeCertificateKeyPair keyPair = AcmeCertificateKeyPair.Create(normalized);
        byte[]? pkcs8 = null;
        try
        {
            try
            {
                remote = await _client.NewOrderAsync(normalized, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (AcmeProtocolException ex)
            {
                return LogFailed(ProtocolFailure(AcmeOperationStage.Order, ex), order: null);
            }
            catch (AcmeTransportException ex)
            {
                return LogFailed(new AcmeFailure(AcmeOperationStage.Order, "transport_error", ex.Message, Retryable: true), order: null);
            }

            pkcs8 = keyPair.PrivateKey.ExportPkcs8PrivateKey();
            DateTimeOffset now = _timeProvider.GetUtcNow();
            order = new AcmePendingOrder
            {
                OrderId = Guid.NewGuid().ToString("N"),
                AccountThumbprint = _client.AccountKey.Thumbprint,
                AllowedChallengeTypes = allowed,
                Domains = normalized.ToArray(),
                OrderUrl = remote.Url,
                PrivateKeyPkcs8Base64 = Convert.ToBase64String(pkcs8),
                OrderStatus = remote.Status.ToString().ToLowerInvariant(),
                CertificateUrl = remote.CertificateUrl,
                Plans = [],
                CreatedAt = now,
                UpdatedAt = now,
            };
            await _orderStore.SaveAsync(order, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (pkcs8 is not null)
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }

            keyPair.Dispose();
        }

        _logger.Information("acme.order.started", $"Started ACME order {order.OrderId} for {string.Join(", ", normalized)}.");
        return await RunAdvanceAsync(order, remote, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Continues the persisted pending order. Safe to call after adding manual TXT records or after
    /// a transient failure or process restart. Returns NoPendingOrder when nothing is persisted.
    /// </summary>
    public async Task<AcmeOrderWorkflowResult> ResumeAsync(CancellationToken cancellationToken = default)
    {
        AcmePendingOrder? order = await _orderStore.LoadAsync(cancellationToken).ConfigureAwait(false);
        if (order is null)
        {
            return AcmeOrderWorkflowResult.NoPendingOrder();
        }

        if (!string.Equals(order.AccountThumbprint, _client.AccountKey.Thumbprint, StringComparison.Ordinal))
        {
            return LogFailed(
                new AcmeFailure(AcmeOperationStage.Account, "pending_order_account_mismatch", "The pending ACME order belongs to a different ACME account key than the configured client. The state was left untouched.", Retryable: false),
                order);
        }

        try
        {
            await _client.CreateAccountAsync(_registration, cancellationToken).ConfigureAwait(false);
            AcmeOrder remote = await CallAsync(AcmeOperationStage.Order, () => _client.GetOrderAsync(order.OrderUrl, cancellationToken)).ConfigureAwait(false);
            return await RunAdvanceAsync(order, remote, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (WorkflowAbortException abort)
        {
            return await HandleAbortAsync(order, abort).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Discards a pending order (after telling deferred solvers that any manual TXT records can be
    /// removed). Returns false when no pending order exists. The installed certificate is untouched.
    /// </summary>
    public async Task<bool> DiscardPendingOrderAsync(CancellationToken cancellationToken = default)
    {
        AcmePendingOrder? order = await _orderStore.LoadAsync(cancellationToken).ConfigureAwait(false);
        if (order is null)
        {
            return false;
        }

        foreach (AcmeStoredChallengePlan plan in order.Plans)
        {
            await NotifyDeferredCleanupAsync(order, plan, cancellationToken).ConfigureAwait(false);
        }

        await _orderStore.DeleteAsync(cancellationToken).ConfigureAwait(false);
        _logger.Information("acme.order.discarded", $"Discarded pending ACME order {order.OrderId}.");
        return true;
    }

    private async Task<AcmeOrderWorkflowResult> RunAdvanceAsync(AcmePendingOrder initialOrder, AcmeOrder remote, CancellationToken cancellationToken)
    {
        try
        {
            return await AdvanceCoreAsync(initialOrder, remote, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (WorkflowAbortException abort)
        {
            return await HandleAbortAsync(initialOrder, abort).ConfigureAwait(false);
        }
    }

    private async Task<AcmeOrderWorkflowResult> AdvanceCoreAsync(AcmePendingOrder initialOrder, AcmeOrder initialRemote, CancellationToken cancellationToken)
    {
        AcmePendingOrder order = initialOrder;
        AcmeOrder remote = initialRemote;
        IReadOnlyList<AcmeChallengeType> allowed = order.AllowedChallengeTypes;
        List<AcmeStoredChallengePlan> plans = order.Plans.ToList();
        List<ManualDnsTxtRequest> newRequests = new();

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (remote.Status == AcmeOrderStatus.Pending)
            {
                HashSet<string> authorizationUrls = new(remote.AuthorizationUrls, StringComparer.Ordinal);
                if (order.Plans.Any(plan => !authorizationUrls.Contains(plan.AuthorizationUrl)))
                {
                    throw Abort(AcmeOperationStage.Authorization, "pending_order_plan_mismatch", "The persisted manual DNS plan does not belong to the current ACME order. The local pending state is inconsistent with the CA.", retryable: false, discard: true);
                }

                foreach (string authorizationUrl in remote.AuthorizationUrls)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    AcmeAuthorization authorization = await CallAsync(AcmeOperationStage.Authorization, () => _client.GetAuthorizationAsync(authorizationUrl, cancellationToken)).ConfigureAwait(false);
                    AcmeStoredChallengePlan? existingPlan = order.Plans.FirstOrDefault(plan =>
                        string.Equals(plan.AuthorizationUrl, authorizationUrl, StringComparison.Ordinal)
                        || string.Equals(plan.AuthorizationUrl, authorization.Url, StringComparison.Ordinal));

                    if (authorization.Status == AcmeAuthorizationStatus.Valid)
                    {
                        if (existingPlan is not null)
                        {
                            await NotifyDeferredCleanupAsync(order, existingPlan, cancellationToken).ConfigureAwait(false);
                            plans.Remove(existingPlan);
                            order = WithPlans(order, plans);
                            await _orderStore.SaveAsync(order, cancellationToken).ConfigureAwait(false);
                        }

                        continue;
                    }

                    if (authorization.Status != AcmeAuthorizationStatus.Pending)
                    {
                        AcmeProblem? problem = authorization.Error ?? AcmeCertificateManager.FindChallengeProblem(authorization, existingPlan?.ChallengeUrl);
                        throw Abort(
                            AcmeOperationStage.Authorization,
                            "authorization_" + authorization.Status.ToString().ToLowerInvariant(),
                            $"ACME authorization for {authorization.Identifier.Value} is {authorization.Status}: {problem?.Detail ?? "no detail"}",
                            retryable: authorization.Status is AcmeAuthorizationStatus.Invalid or AcmeAuthorizationStatus.Expired,
                            problem: problem,
                            discard: true);
                    }

                    string baseDomain = AcmeDnsNames.BaseDomain(AcmeDnsNames.Normalize(authorization.Identifier.Value));
                    bool isWildcard = authorization.Wildcard || AcmeDnsNames.IsWildcard(authorization.Identifier.Value);
                    if (isWildcard && (!allowed.Contains(AcmeChallengeType.Dns01) || !_solvers.Any(solver => solver.CanSolve(AcmeChallengeType.Dns01, true))))
                    {
                        throw Abort(AcmeOperationStage.Planning, "wildcard_requires_dns01", $"Wildcard authorization for {baseDomain} requires an allowed DNS-01 challenge and a registered DNS-01 solver.", retryable: false, discard: true);
                    }

                    if (existingPlan is not null)
                    {
                        if (!string.Equals(existingPlan.BaseDomain, baseDomain, StringComparison.Ordinal) || existingPlan.IsWildcard != isWildcard)
                        {
                            throw Abort(AcmeOperationStage.Authorization, "pending_order_plan_mismatch", $"The persisted DNS-01 plan does not match the authorization for {baseDomain}.", retryable: false, discard: true);
                        }

                        AcmeChallenge? plannedChallenge = authorization.Challenges.FirstOrDefault(challenge =>
                            string.Equals(challenge.Url, existingPlan.ChallengeUrl, StringComparison.Ordinal));
                        if (plannedChallenge is null
                            || plannedChallenge.Type != AcmeChallengeType.Dns01
                            || !string.Equals(plannedChallenge.Token, existingPlan.Token, StringComparison.Ordinal))
                        {
                            throw Abort(AcmeOperationStage.Authorization, "pending_order_plan_mismatch", $"The persisted DNS-01 challenge for {baseDomain} is no longer offered by the authorization.", retryable: false, discard: true);
                        }

                        if (plannedChallenge.Status == AcmeChallengeStatus.Pending)
                        {
                            _logger.Information("acme.challenge.retriggered", $"Requesting validation of the persisted DNS-01 challenge for {baseDomain}.");
                            await CallAsync(AcmeOperationStage.Challenge, () => _client.TriggerChallengeAsync(existingPlan.ChallengeUrl, cancellationToken)).ConfigureAwait(false);
                        }
                        else
                        {
                            // A previous process may already have triggered validation; poll instead of triggering twice.
                            _logger.Debug("acme.challenge.resumed", $"Persisted DNS-01 challenge for {baseDomain} is {plannedChallenge.Status}; polling authorization instead of triggering again.");
                        }

                        authorization = await CallAsync(AcmeOperationStage.Challenge, () => _client.PollAuthorizationAsync(existingPlan.AuthorizationUrl, cancellationToken)).ConfigureAwait(false);
                        if (authorization.Status != AcmeAuthorizationStatus.Valid)
                        {
                            AcmeProblem? problem = AcmeCertificateManager.FindChallengeProblem(authorization, existingPlan.ChallengeUrl) ?? authorization.Error;
                            string detail = problem?.Detail ?? $"ACME authorization for {baseDomain} is {authorization.Status}.";
                            _logger.Warning("acme.challenge.failed", $"ACME DNS-01 validation failed for {baseDomain}: {detail}");
                            throw Abort(AcmeOperationStage.Challenge, "challenge_failed", detail, retryable: true, problem: problem, discard: true);
                        }

                        await NotifyDeferredCleanupAsync(order, existingPlan, cancellationToken).ConfigureAwait(false);
                        plans.Remove(existingPlan);
                        order = WithPlans(order, plans);
                        await _orderStore.SaveAsync(order, cancellationToken).ConfigureAwait(false);
                        _logger.Information("acme.challenge.validated", $"ACME DNS-01 validation succeeded for {baseDomain}.");
                        continue;
                    }

                    AcmeChallenge? challenge = AcmeCertificateManager.SelectChallenge(authorization, allowed, isWildcard);
                    if (challenge is null)
                    {
                        throw Abort(
                            AcmeOperationStage.Challenge,
                            "no_supported_challenge",
                            $"No allowed challenge type ({string.Join(", ", allowed.Select(static type => type.ToWire()))}) was offered for {baseDomain}{(isWildcard ? " (wildcard)" : string.Empty)}.",
                            retryable: false,
                            discard: true);
                    }

                    IAcmeChallengeSolver? solver = _solvers.FirstOrDefault(candidate => candidate.CanSolve(challenge.Type, isWildcard));
                    if (solver is null)
                    {
                        throw Abort(
                            AcmeOperationStage.Challenge,
                            "no_challenge_solver",
                            $"No challenge solver is registered for {challenge.Type.ToWire()} on {baseDomain}{(isWildcard ? " (wildcard)" : string.Empty)}.",
                            retryable: false,
                            discard: true);
                    }

                    AcmeChallengeProvisioningContext context = new(remote.Url, authorization, challenge, _client.AccountKey, baseDomain, isWildcard);
                    _logger.Information("acme.challenge.selected", $"Selected {challenge.Type.ToWire()} for {baseDomain}{(isWildcard ? " (wildcard)" : string.Empty)} in order {order.OrderUrl}.");

                    if (solver is IAcmeDeferredChallengeSolver deferred)
                    {
                        AcmeDeferredChallenge prepared = deferred.Prepare(context);
                        ManualDnsTxtRequest request = prepared.Request;
                        AcmeStoredChallengePlan plan = new()
                        {
                            AuthorizationUrl = authorization.Url,
                            BaseDomain = baseDomain,
                            IsWildcard = isWildcard,
                            Type = AcmeChallengeType.Dns01,
                            ChallengeUrl = challenge.Url,
                            Token = challenge.Token,
                            Expires = request.AuthorizationExpires,
                            RecordName = request.RecordName,
                            RecordValue = request.RecordValue,
                        };
                        plans.Add(plan);
                        newRequests.Add(request);
                        continue;
                    }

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
                            throw Abort(AcmeOperationStage.Challenge, "manual_challenge_declined", ex.Message, retryable: false, discard: true);
                        }
                        catch (DnsProviderConfigurationException ex)
                        {
                            throw Abort(AcmeOperationStage.Challenge, "challenge_provisioning_not_configured", $"{challenge.Type.ToWire()} provisioning for {baseDomain} is not configured: {ex.Message}", retryable: false, discard: true);
                        }
                        catch (DnsProviderException ex)
                        {
                            throw Abort(AcmeOperationStage.Challenge, "challenge_provisioning_failed", $"{challenge.Type.ToWire()} provisioning for {baseDomain} failed: {ex.Message}", ex.Retryable, ex.RetryAfter, discard: !ex.Retryable);
                        }
                        catch (Exception ex) when (ex is not OutOfMemoryException)
                        {
                            throw Abort(AcmeOperationStage.Challenge, "challenge_provisioning_failed", $"{challenge.Type.ToWire()} provisioning for {baseDomain} failed: {ex.Message}", retryable: true, discard: false);
                        }

                        _logger.Information("acme.challenge.provisioned", $"Provisioned {challenge.Type.ToWire()} for {baseDomain}; requesting validation.");
                        await CallAsync(AcmeOperationStage.Challenge, () => _client.TriggerChallengeAsync(challenge.Url, cancellationToken)).ConfigureAwait(false);
                        AcmeAuthorization checkedAuthorization = await CallAsync(AcmeOperationStage.Challenge, () => _client.PollAuthorizationAsync(authorization.Url, cancellationToken)).ConfigureAwait(false);
                        if (checkedAuthorization.Status != AcmeAuthorizationStatus.Valid)
                        {
                            AcmeProblem? problem = AcmeCertificateManager.FindChallengeProblem(checkedAuthorization, challenge.Url) ?? checkedAuthorization.Error;
                            string detail = problem?.Detail ?? $"ACME authorization for {baseDomain} is {checkedAuthorization.Status}.";
                            _logger.Warning("acme.challenge.failed", $"ACME {challenge.Type.ToWire()} validation failed for {baseDomain}: {detail}");
                            throw Abort(AcmeOperationStage.Challenge, "challenge_failed", detail, retryable: true, problem: problem, discard: true);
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

                if (newRequests.Count > 0)
                {
                    order = WithPlans(order, plans);
                    await _orderStore.SaveAsync(order, cancellationToken).ConfigureAwait(false);
                    _logger.Information("acme.order.awaiting_manual_dns", $"Order {order.OrderId} is waiting for {newRequests.Count} manual TXT record(s); the plan is persisted for resume.");
                    return AcmeOrderWorkflowResult.AwaitingManualDns(order, newRequests);
                }

                remote = await CallAsync(AcmeOperationStage.Authorization, () => _client.GetOrderAsync(order.OrderUrl, cancellationToken)).ConfigureAwait(false);
                if (remote.Status == AcmeOrderStatus.Pending)
                {
                    remote = await CallAsync(AcmeOperationStage.Authorization, () => _client.PollOrderAsync(order.OrderUrl, remote, cancellationToken)).ConfigureAwait(false);
                }
            }

            if (remote.Status == AcmeOrderStatus.Ready)
            {
                byte[] csr = CreateStoredCsr(order);
                remote = await CallAsync(AcmeOperationStage.Finalize, () => _client.FinalizeOrderAsync(remote, csr, cancellationToken)).ConfigureAwait(false);
            }

            if (remote.Status is AcmeOrderStatus.Processing or AcmeOrderStatus.Pending)
            {
                remote = await CallAsync(AcmeOperationStage.Finalize, () => _client.PollOrderAsync(order.OrderUrl, remote, cancellationToken)).ConfigureAwait(false);
            }

            if (remote.Status == AcmeOrderStatus.Valid)
            {
                return await CompleteValidOrderAsync(order, remote, cancellationToken).ConfigureAwait(false);
            }

            if (remote.Status == AcmeOrderStatus.Invalid)
            {
                throw Abort(AcmeOperationStage.Authorization, "order_invalid", remote.Error?.Detail ?? "The ACME order became invalid.", retryable: true, problem: remote.Error, discard: true);
            }

            throw Abort(AcmeOperationStage.Finalize, "order_not_ready", $"ACME order {order.OrderUrl} is {remote.Status} when finalize was expected.", retryable: true, discard: false);
        }
    }

    private async Task<AcmeOrderWorkflowResult> CompleteValidOrderAsync(AcmePendingOrder order, AcmeOrder remote, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(remote.CertificateUrl))
        {
            throw Abort(AcmeOperationStage.Finalize, "order_not_valid", $"ACME order {order.OrderUrl} is valid without a certificate URL.", retryable: true, discard: true);
        }

        if (order.Plans.Length > 0)
        {
            // All authorizations are valid already (for example after a crash before plans were cleared).
            foreach (AcmeStoredChallengePlan plan in order.Plans)
            {
                await NotifyDeferredCleanupAsync(order, plan, cancellationToken).ConfigureAwait(false);
            }

            order = WithPlans(order, []);
            await _orderStore.SaveAsync(order, cancellationToken).ConfigureAwait(false);
        }

        string certificateUrl = remote.CertificateUrl!;
        string certificatePem = await CallAsync(AcmeOperationStage.Download, () => _client.DownloadCertificateAsync(certificateUrl, cancellationToken)).ConfigureAwait(false);

        byte[] pkcs8 = AcmeSecretStateValidation.DecodePkcs8(order.PrivateKeyPkcs8Base64, AcmeSecretStateValidation.OrderFileName, "order private key");
        ECDsa key = ECDsa.Create();
        TlsCertificateBundle? bundle = null;
        bool bundleOwnsKey = false;
        try
        {
            try
            {
                key.ImportPkcs8PrivateKey(pkcs8, out int bytesRead);
                if (bytesRead != pkcs8.Length)
                {
                    throw new AcmeStateException("The stored order private key is not a valid PKCS#8 EC private key.");
                }
            }
            catch (CryptographicException ex)
            {
                throw new AcmeStateException("The stored order private key could not be imported for finalization.", ex);
            }

            try
            {
                bundle = CertificateBundleValidator.CreateAndValidate(certificatePem, order.Domains, key, _timeProvider.GetUtcNow(), _trustedRoots);
                bundleOwnsKey = true;
            }
            catch (CertificateValidationException ex)
            {
                _logger.Error("acme.certificate.invalid", $"Downloaded certificate for {string.Join(", ", order.Domains)} failed validation: {ex.Message}");
                throw Abort(AcmeOperationStage.Validation, "certificate_invalid", ex.Message, retryable: true, discard: false);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
            if (!bundleOwnsKey)
            {
                key.Dispose();
            }
        }

        TlsCertificateBundle validated = bundle!;
        _logger.Information("acme.certificate.validated", $"Certificate for {string.Join(", ", order.Domains)} validated (notAfter {validated.NotAfter:O}, sha256 {validated.Sha256Fingerprint}).");

        AcmeStoredCertificate? previous = await _certificateStore.LoadAsync(cancellationToken).ConfigureAwait(false);
        bool installed = false;
        try
        {
            AcmeStoredCertificate stored = AcmeStoredCertificate.FromBundle(validated, order.OrderId, _timeProvider.GetUtcNow());
            await _certificateStore.SaveAsync(stored, cancellationToken).ConfigureAwait(false);

            CertificateInstallResult installResult;
            try
            {
                installResult = await _installer.InstallAsync(validated, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await TryRollbackCertificateStoreAsync(previous).ConfigureAwait(false);
                throw;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                await TryRollbackCertificateStoreAsync(previous).ConfigureAwait(false);
                _logger.Error("acme.certificate.install_failed", $"Certificate installer callback failed: {ex.Message}");
                throw Abort(AcmeOperationStage.Install, "install_error", $"Certificate installer callback failed: {ex.Message}", retryable: true, discard: false);
            }

            if (!installResult.Installed)
            {
                await TryRollbackCertificateStoreAsync(previous).ConfigureAwait(false);
                string reason = installResult.Error ?? "The installer rejected the certificate.";
                _logger.Error("acme.certificate.install_rejected", $"Certificate installer rejected the new certificate: {reason}");
                throw Abort(AcmeOperationStage.Install, "install_rejected", reason, retryable: true, discard: false);
            }

            installed = true;
            _logger.Information("acme.certificate.installed", $"Certificate for {string.Join(", ", order.Domains)} installed atomically (notAfter {validated.NotAfter:O}, sha256 {validated.Sha256Fingerprint}).");

            try
            {
                await _orderStore.DeleteAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _logger.Warning("acme.order.state_cleanup_failed", $"The certificate was installed but the completed pending order state could not be deleted: {ex.Message}");
            }

            return AcmeOrderWorkflowResult.Installed(validated, remote, order);
        }
        finally
        {
            if (!installed)
            {
                bundle?.Dispose();
            }
        }
    }

    private async Task<AcmeOrderWorkflowResult> HandleAbortAsync(AcmePendingOrder originalOrder, WorkflowAbortException abort)
    {
        AcmePendingOrder latest = originalOrder;
        try
        {
            AcmePendingOrder? stored = await _orderStore.LoadAsync(CancellationToken.None).ConfigureAwait(false);
            if (stored is not null && string.Equals(stored.OrderId, originalOrder.OrderId, StringComparison.Ordinal))
            {
                latest = stored;
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger.Warning("acme.order.state_cleanup_failed", $"Could not reload pending order state after a failure: {ex.Message}");
        }

        if (abort.DiscardPendingOrder)
        {
            foreach (AcmeStoredChallengePlan plan in latest.Plans)
            {
                await NotifyDeferredCleanupAsync(latest, plan, CancellationToken.None).ConfigureAwait(false);
            }

            try
            {
                await _orderStore.DeleteAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _logger.Warning("acme.order.state_cleanup_failed", $"Could not delete the failed pending order state: {ex.Message}");
            }
        }

        return LogFailed(abort.Failure, originalOrder);
    }

    private async ValueTask NotifyDeferredCleanupAsync(AcmePendingOrder order, AcmeStoredChallengePlan plan, CancellationToken cancellationToken)
    {
        IAcmeDeferredChallengeSolver? deferred = _solvers.OfType<IAcmeDeferredChallengeSolver>()
            .FirstOrDefault(solver => solver.CanSolve(plan.Type, plan.IsWildcard));
        if (deferred is null)
        {
            _logger.Debug("acme.challenge.cleanup_skipped", $"No deferred challenge solver is registered to receive the cleanup notification for {plan.RecordName}.");
            return;
        }

        ManualDnsTxtRequest request = new(
            order.OrderUrl,
            plan.AuthorizationUrl,
            plan.ChallengeUrl,
            plan.BaseDomain,
            plan.IsWildcard,
            plan.RecordName,
            plan.RecordValue,
            plan.Expires);
        ManualDnsTxtCleanup cleanup = new(plan.BaseDomain, plan.IsWildcard, plan.RecordName, plan.RecordValue);
        AcmeDeferredChallenge challenge = new(request, cleanup, $"Manual TXT {plan.RecordName}");
        try
        {
            await deferred.NotifyCleanupAsync(challenge, cancellationToken).ConfigureAwait(false);
            _logger.Information("acme.challenge.cleanup_notified", $"Notified that TXT {plan.RecordName} can be removed.");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger.Warning("acme.challenge.cleanup_failed", $"Manual DNS cleanup notification for {plan.RecordName} failed: {ex.Message}");
        }
    }

    private async ValueTask TryRollbackCertificateStoreAsync(AcmeStoredCertificate? previous)
    {
        try
        {
            if (previous is not null)
            {
                await _certificateStore.SaveAsync(previous, CancellationToken.None).ConfigureAwait(false);
            }
            else
            {
                await _certificateStore.DeleteAsync(CancellationToken.None).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger.Error("acme.certificate.rollback_failed", $"Failed to restore the previous certificate store state after an install failure: {ex.Message}");
        }
    }

    private static byte[] CreateStoredCsr(AcmePendingOrder order)
    {
        byte[] pkcs8 = AcmeSecretStateValidation.DecodePkcs8(order.PrivateKeyPkcs8Base64, AcmeSecretStateValidation.OrderFileName, "order private key");
        ECDsa? key = null;
        try
        {
            key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(pkcs8, out int bytesRead);
            if (bytesRead != pkcs8.Length)
            {
                throw new AcmeStateException("The stored order private key is not a valid PKCS#8 EC private key.");
            }

            return AcmeCertificateKeyPair.CreateCsr(key, order.Domains);
        }
        catch (CryptographicException ex)
        {
            throw new AcmeStateException("The stored order private key could not be used to create a CSR.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
            key?.Dispose();
        }
    }

    private AcmePendingOrder WithPlans(AcmePendingOrder order, List<AcmeStoredChallengePlan> plans) => new()
    {
        Version = order.Version,
        OrderId = order.OrderId,
        AccountThumbprint = order.AccountThumbprint,
        AllowedChallengeTypes = order.AllowedChallengeTypes,
        Domains = order.Domains,
        OrderUrl = order.OrderUrl,
        PrivateKeyPkcs8Base64 = order.PrivateKeyPkcs8Base64,
        OrderStatus = order.OrderStatus,
        CertificateUrl = order.CertificateUrl,
        Plans = plans.ToArray(),
        CreatedAt = order.CreatedAt,
        UpdatedAt = _timeProvider.GetUtcNow(),
    };

    private AcmeOrderWorkflowResult LogFailed(AcmeFailure failure, AcmePendingOrder? order)
    {
        _logger.Warning("acme.order.failed", $"ACME persistent order workflow failed at {failure.Stage} ({failure.Code}): {failure.Message}");
        return AcmeOrderWorkflowResult.FailedResult(failure, order?.OrderUrl, order?.OrderId);
    }

    private static AcmeChallengeType[] NormalizeAllowedChallengeTypes(IReadOnlyList<AcmeChallengeType> allowedChallengeTypes)
    {
        if (allowedChallengeTypes.Count == 0)
        {
            throw new ArgumentException("At least one allowed challenge type is required.", nameof(allowedChallengeTypes));
        }

        List<AcmeChallengeType> allowed = new();
        foreach (AcmeChallengeType type in allowedChallengeTypes)
        {
            if (type is not (AcmeChallengeType.Http01 or AcmeChallengeType.Dns01 or AcmeChallengeType.TlsAlpn01))
            {
                throw new ArgumentException($"Unsupported challenge type {type}.", nameof(allowedChallengeTypes));
            }

            if (!allowed.Contains(type))
            {
                allowed.Add(type);
            }
        }

        return allowed.ToArray();
    }

    private static bool IsRetryableProtocolError(AcmeProtocolException exception) =>
        exception.RetryAfter is not null
        || exception.ErrorCode is "rateLimited" or "serverInternal" or "badNonce"
        || exception.HttpStatusCode == 429
        || exception.HttpStatusCode >= 500;

    private static AcmeFailure ProtocolFailure(AcmeOperationStage stage, AcmeProtocolException exception) =>
        new(stage, exception.ErrorCode, exception.Problem.Detail ?? exception.Message, IsRetryableProtocolError(exception), exception.RetryAfter, exception.Problem);

    private static async ValueTask<T> CallAsync<T>(AcmeOperationStage stage, Func<Task<T>> operation)
    {
        try
        {
            return await operation().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (AcmeProtocolException ex)
        {
            bool retryable = IsRetryableProtocolError(ex);
            throw new WorkflowAbortException(ProtocolFailure(stage, ex), discardPendingOrder: !retryable);
        }
        catch (AcmeTransportException ex)
        {
            throw new WorkflowAbortException(new AcmeFailure(stage, "transport_error", ex.Message, Retryable: true), discardPendingOrder: false);
        }
        catch (AcmePollingTimeoutException ex)
        {
            throw new WorkflowAbortException(new AcmeFailure(stage, "poll_timeout", ex.Message, Retryable: true), discardPendingOrder: false);
        }
    }

    private static WorkflowAbortException Abort(
        AcmeOperationStage stage,
        string code,
        string message,
        bool retryable,
        TimeSpan? retryAfter = null,
        AcmeProblem? problem = null,
        bool discard = false) =>
        new(new AcmeFailure(stage, code, message, retryable, retryAfter, problem), discard);

    private sealed class WorkflowAbortException : Exception
    {
        public WorkflowAbortException(AcmeFailure failure, bool discardPendingOrder)
            : base(failure.Message)
        {
            Failure = failure;
            DiscardPendingOrder = discardPendingOrder;
        }

        public AcmeFailure Failure { get; }

        public bool DiscardPendingOrder { get; }
    }
}

public enum AcmePersistentRenewalAction
{
    NotDue,
    Installed,
    FailedRetained,
    FailedNonRetryable,
    AwaitingManualDns,
    PendingOrderExists,
    AlreadyRunning,
}

public sealed record AcmePersistentRenewalOutcome
{
    public AcmePersistentRenewalAction Action { get; init; }

    public bool Succeeded => Action == AcmePersistentRenewalAction.Installed;

    public DateTimeOffset? NextAttemptAt { get; init; }

    public TimeSpan? RetryDelay { get; init; }

    public AcmeOrderWorkflowResult? Workflow { get; init; }

    public string? Message { get; init; }

    public int ConsecutiveFailures { get; init; }
}

/// <summary>
/// Renewal scheduler for the persistent workflow. RunOnceAsync is cheap while the stored
/// certificate is outside its renewal window; when due it starts (or safely resumes) an order.
/// Retryable failures retain the old certificate and schedule an exponential, jittered retry
/// (Retry-After is honoured). AwaitingManualDns and PendingOrderExists with manual plans never
/// auto-validate: the operator must add the TXT record(s) and call ResumeAsync explicitly.
/// </summary>
public sealed class AcmePersistentRenewalRunner
{
    private readonly AcmePersistentOrderRunner _workflow;
    private readonly IOrderStore _orderStore;
    private readonly ICertificateStore _certificateStore;
    private readonly string[] _domains;
    private readonly AcmeChallengeType[] _allowedChallengeTypes;
    private readonly AcmeRetryPolicy _retryPolicy;
    private readonly TimeProvider _timeProvider;
    private readonly IAcmeLogger _logger;
    private readonly Func<double> _jitterSource;
    private readonly double _renewBeforeFraction;
    private readonly IAcmeRenewalStateStore? _stateStore;
    private readonly IAcmeRenewalLeaseProvider? _leaseProvider;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private int _consecutiveFailures;
    private DateTimeOffset? _nextAttemptAt;
    private DateTimeOffset? _lastSuccessAt;
    private DateTimeOffset? _lastFailureAt;

    public AcmePersistentRenewalRunner(
        AcmePersistentOrderRunner workflow,
        IOrderStore orderStore,
        ICertificateStore certificateStore,
        IReadOnlyList<string> domains,
        IReadOnlyList<AcmeChallengeType> allowedChallengeTypes,
        AcmeRetryOptions? retryOptions = null,
        TimeProvider? timeProvider = null,
        IAcmeLogger? logger = null,
        Func<double>? jitterSource = null,
        double renewBeforeFraction = RenewalSchedule.DefaultRenewBeforeFraction,
        IAcmeRenewalStateStore? stateStore = null,
        IAcmeRenewalLeaseProvider? leaseProvider = null)
    {
        ArgumentNullException.ThrowIfNull(workflow);
        ArgumentNullException.ThrowIfNull(orderStore);
        ArgumentNullException.ThrowIfNull(certificateStore);
        ArgumentNullException.ThrowIfNull(domains);
        ArgumentNullException.ThrowIfNull(allowedChallengeTypes);
        _workflow = workflow;
        _orderStore = orderStore;
        _certificateStore = certificateStore;
        _domains = AcmeDnsNames.NormalizeDistinct(domains).ToArray();
        if (allowedChallengeTypes.Count == 0)
        {
            throw new ArgumentException("At least one allowed challenge type is required.", nameof(allowedChallengeTypes));
        }

        List<AcmeChallengeType> allowed = new();
        foreach (AcmeChallengeType type in allowedChallengeTypes)
        {
            if (type is not (AcmeChallengeType.Http01 or AcmeChallengeType.Dns01 or AcmeChallengeType.TlsAlpn01))
            {
                throw new ArgumentException($"Unsupported challenge type {type}.", nameof(allowedChallengeTypes));
            }

            if (!allowed.Contains(type))
            {
                allowed.Add(type);
            }
        }

        _allowedChallengeTypes = allowed.ToArray();
        if (double.IsNaN(renewBeforeFraction) || renewBeforeFraction <= 0 || renewBeforeFraction > 1)
        {
            throw new ArgumentOutOfRangeException(nameof(renewBeforeFraction), "renewBeforeFraction must be greater than 0 and at most 1.");
        }

        _renewBeforeFraction = renewBeforeFraction;
        _retryPolicy = new AcmeRetryPolicy(retryOptions);
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullAcmeLogger.Instance;
        _jitterSource = jitterSource ?? Random.Shared.NextDouble;
        _stateStore = stateStore;
        _leaseProvider = leaseProvider;
    }

    public int ConsecutiveFailures => _consecutiveFailures;

    public async Task<AcmePersistentRenewalOutcome> RunOnceAsync(CancellationToken cancellationToken = default)
    {
        if (!await _gate.WaitAsync(0, cancellationToken).ConfigureAwait(false))
        {
            return AlreadyRunning("A renewal pass is already running in this process.");
        }

        IAcmeRenewalLease? lease = null;
        try
        {
            lease = _leaseProvider?.TryAcquire();
            if (_leaseProvider is not null && lease is null)
            {
                return AlreadyRunning("Another process or holder currently owns the renewal lease.");
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            AcmeRenewalState? durable = _stateStore is null
                ? null
                : await _stateStore.LoadAsync(cancellationToken).ConfigureAwait(false);
            if (_stateStore is not null)
            {
                // The durable store is authoritative for the retry schedule after a restart. A missing
                // or another-domain state file starts this domain set with a clean schedule.
                _consecutiveFailures = 0;
                _nextAttemptAt = null;
                _lastSuccessAt = null;
                _lastFailureAt = null;
                if (durable is not null && DomainsMatch(durable.Domains))
                {
                    _consecutiveFailures = durable.ConsecutiveFailures;
                    _nextAttemptAt = durable.NextAttemptAt;
                    _lastSuccessAt = durable.LastSuccessAt;
                    _lastFailureAt = durable.LastFailureAt;
                }
            }

            if (_consecutiveFailures > 0 && _nextAttemptAt is { } retryAt && now < retryAt)
            {
                // Honour the retry schedule produced by a previous retryable failure (Retry-After or
                // exponential backoff with jitter), including after a process restart. The old
                // certificate stays active meanwhile.
                return new AcmePersistentRenewalOutcome
                {
                    Action = AcmePersistentRenewalAction.NotDue,
                    NextAttemptAt = retryAt,
                    RetryDelay = retryAt - now,
                    Message = "A previous renewal attempt failed; waiting for the scheduled retry time.",
                    ConsecutiveFailures = _consecutiveFailures,
                };
            }

            AcmeStoredCertificate? stored = await _certificateStore.LoadAsync(cancellationToken).ConfigureAwait(false);
            if (stored is not null && DomainsMatch(stored.Domains))
            {
                RenewalPlan plan = RenewalSchedule.Evaluate(stored.NotBefore, stored.NotAfter, now, _renewBeforeFraction);
                if (!plan.IsDue)
                {
                    return new AcmePersistentRenewalOutcome
                    {
                        Action = AcmePersistentRenewalAction.NotDue,
                        NextAttemptAt = plan.RenewAt,
                        Message = plan.Reason,
                        ConsecutiveFailures = _consecutiveFailures,
                    };
                }
            }

            AcmeOrderWorkflowResult result = await _workflow.BeginAsync(_domains, _allowedChallengeTypes, cancellationToken).ConfigureAwait(false);
            if (result.Status == AcmeOrderWorkflowStatus.PendingOrderExists)
            {
                AcmePendingOrder? pending = await _orderStore.LoadAsync(cancellationToken).ConfigureAwait(false);
                if (pending is not null && pending.Plans.Length > 0)
                {
                    _consecutiveFailures = 0;
                    _nextAttemptAt = null;
                    await PersistStateAsync(now, AcmePersistentRenewalAction.PendingOrderExists, failure: null, success: false, cancellationToken).ConfigureAwait(false);
                    return new AcmePersistentRenewalOutcome
                    {
                        Action = AcmePersistentRenewalAction.PendingOrderExists,
                        Workflow = result,
                        Message = "A pending order is waiting for manual DNS confirmation. Add the TXT record and call ResumeAsync; this runner will not validate it automatically.",
                        ConsecutiveFailures = _consecutiveFailures,
                    };
                }

                // No manual plan is pending: a previous attempt stopped in an automatic phase (or before any challenge was prepared), so it is safe to continue.
                result = await _workflow.ResumeAsync(cancellationToken).ConfigureAwait(false);
            }

            return await MapResultAsync(result, now, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            lease?.Dispose();
            _gate.Release();
        }
    }

    private AcmePersistentRenewalOutcome AlreadyRunning(string message) => new()
    {
        Action = AcmePersistentRenewalAction.AlreadyRunning,
        Message = message,
        ConsecutiveFailures = _consecutiveFailures,
    };

    private async Task<AcmePersistentRenewalOutcome> MapResultAsync(AcmeOrderWorkflowResult result, DateTimeOffset now, CancellationToken cancellationToken)
    {
        switch (result.Status)
        {
            case AcmeOrderWorkflowStatus.Installed when result.Certificate is not null:
            {
                _consecutiveFailures = 0;
                _nextAttemptAt = null;
                DateTimeOffset next = RenewalSchedule.GetRenewalStart(result.Certificate.NotBefore, result.Certificate.NotAfter, _renewBeforeFraction);
                if (next <= now)
                {
                    next = now + _retryPolicy.Options.BaseDelay;
                }

                _nextAttemptAt = next;
                await PersistStateAsync(now, AcmePersistentRenewalAction.Installed, failure: null, success: true, cancellationToken).ConfigureAwait(false);
                _logger.Information("acme.renewal.installed", $"Certificate installed for {string.Join(", ", _domains)}; next renewal is due at {next:O}.");
                return new AcmePersistentRenewalOutcome
                {
                    Action = AcmePersistentRenewalAction.Installed,
                    NextAttemptAt = next,
                    Workflow = result,
                    ConsecutiveFailures = 0,
                };
            }
            case AcmeOrderWorkflowStatus.AwaitingManualDns:
            {
                _consecutiveFailures = 0;
                _nextAttemptAt = null;
                await PersistStateAsync(now, AcmePersistentRenewalAction.AwaitingManualDns, failure: null, success: false, cancellationToken).ConfigureAwait(false);
                return new AcmePersistentRenewalOutcome
                {
                    Action = AcmePersistentRenewalAction.AwaitingManualDns,
                    Workflow = result,
                    Message = "A manual DNS TXT record is required. The pending order is persisted; call ResumeAsync after adding the record.",
                    ConsecutiveFailures = 0,
                };
            }
            case AcmeOrderWorkflowStatus.PendingOrderExists:
            {
                _consecutiveFailures = 0;
                _nextAttemptAt = null;
                await PersistStateAsync(now, AcmePersistentRenewalAction.PendingOrderExists, failure: null, success: false, cancellationToken).ConfigureAwait(false);
                return new AcmePersistentRenewalOutcome
                {
                    Action = AcmePersistentRenewalAction.PendingOrderExists,
                    Workflow = result,
                    Message = result.Message,
                    ConsecutiveFailures = _consecutiveFailures,
                };
            }
            case AcmeOrderWorkflowStatus.Failed when result.Failure is not null:
            {
                AcmeFailure failure = result.Failure;
                if (!failure.Retryable)
                {
                    _nextAttemptAt = null;
                    await PersistStateAsync(now, AcmePersistentRenewalAction.FailedNonRetryable, failure, success: false, cancellationToken).ConfigureAwait(false);
                    return new AcmePersistentRenewalOutcome
                    {
                        Action = AcmePersistentRenewalAction.FailedNonRetryable,
                        Workflow = result,
                        Message = failure.Message,
                        ConsecutiveFailures = _consecutiveFailures,
                    };
                }

                _consecutiveFailures++;
                TimeSpan delay = _retryPolicy.ComputeDelay(_consecutiveFailures, failure.RetryAfter, _jitterSource());
                DateTimeOffset nextAttempt = now + delay;
                _nextAttemptAt = nextAttempt;
                await PersistStateAsync(now, AcmePersistentRenewalAction.FailedRetained, failure, success: false, cancellationToken).ConfigureAwait(false);
                _logger.Warning("acme.renewal.failed", $"Renewal attempt failed at {failure.Stage} ({failure.Code}); the old certificate remains active. Next attempt at {nextAttempt:O} (delay {delay.TotalSeconds:0.###}s).");
                return new AcmePersistentRenewalOutcome
                {
                    Action = AcmePersistentRenewalAction.FailedRetained,
                    NextAttemptAt = nextAttempt,
                    RetryDelay = delay,
                    Workflow = result,
                    Message = failure.Message,
                    ConsecutiveFailures = _consecutiveFailures,
                };
            }
            default:
            {
                _consecutiveFailures++;
                TimeSpan delay = _retryPolicy.ComputeDelay(_consecutiveFailures, retryAfter: null, _jitterSource());
                DateTimeOffset nextAttempt = now + delay;
                _nextAttemptAt = nextAttempt;
                string message = result.Message ?? $"The pending order could not be progressed (workflow status {result.Status}).";
                AcmeFailure failure = result.Failure ?? new AcmeFailure(AcmeOperationStage.Order, $"workflow_{result.Status}", message, Retryable: true);
                await PersistStateAsync(now, AcmePersistentRenewalAction.FailedRetained, failure, success: false, cancellationToken).ConfigureAwait(false);
                return new AcmePersistentRenewalOutcome
                {
                    Action = AcmePersistentRenewalAction.FailedRetained,
                    NextAttemptAt = nextAttempt,
                    RetryDelay = delay,
                    Workflow = result,
                    Message = message,
                    ConsecutiveFailures = _consecutiveFailures,
                };
            }
        }
    }

    private async ValueTask PersistStateAsync(DateTimeOffset now, AcmePersistentRenewalAction action, AcmeFailure? failure, bool success, CancellationToken cancellationToken)
    {
        if (_stateStore is null)
        {
            return;
        }

        string? code = failure?.Code;
        if (code is not null)
        {
            if (code.Length > 256)
            {
                code = code[..256];
            }

            if (code.Any(char.IsControl))
            {
                code = new string(code.Where(static c => !char.IsControl(c)).ToArray());
            }

            if (code.Length == 0)
            {
                code = null;
            }
        }

        DateTimeOffset? lastSuccessAt = success ? now : _lastSuccessAt;
        DateTimeOffset? lastFailureAt = failure is not null ? now : _lastFailureAt;
        AcmeRenewalState state = new()
        {
            Version = AcmeRenewalState.CurrentVersion,
            Domains = _domains.ToArray(),
            ConsecutiveFailures = _consecutiveFailures,
            NextAttemptAt = _nextAttemptAt,
            LastAttemptAt = now,
            LastSuccessAt = lastSuccessAt,
            LastFailureAt = lastFailureAt,
            LastOutcome = action,
            LastErrorStage = failure?.Stage,
            LastErrorCode = code,
        };
        await _stateStore.SaveAsync(state, cancellationToken).ConfigureAwait(false);
        _lastSuccessAt = lastSuccessAt;
        _lastFailureAt = lastFailureAt;
    }

    private bool DomainsMatch(string[] storedDomains) =>
        new HashSet<string>(storedDomains, StringComparer.Ordinal).SetEquals(_domains);
}
