namespace TsubasaSharp.Acme;

/// <summary>Input for a challenge solver. Contains the public key authorization needed for the artifact.</summary>
public sealed record AcmeChallengeProvisioningContext(
    string OrderUrl,
    AcmeAuthorization Authorization,
    AcmeChallenge Challenge,
    AcmeAccountKey AccountKey,
    string BaseDomain,
    bool IsWildcard)
{
    public string KeyAuthorization => AcmeKeyAuthorization.Create(AccountKey, Challenge.Token);
}

/// <summary>A provisioned challenge artifact. Disposal removes the artifact after validation.</summary>
public interface IAcmeChallengeProvisioning : IAsyncDisposable
{
    string Description { get; }
}

public interface IAcmeChallengeSolver
{
    bool CanSolve(AcmeChallengeType challengeType, bool wildcard);

    ValueTask<IAcmeChallengeProvisioning> ProvisionAsync(AcmeChallengeProvisioningContext context, CancellationToken cancellationToken);
}

/// <summary>A manual confirmation step that can be persisted and resumed later or in another process.</summary>
public sealed record AcmeDeferredChallenge(ManualDnsTxtRequest Request, ManualDnsTxtCleanup Cleanup, string Description);

/// <summary>
/// A solver that can pause without keeping a call stack alive (for example manual TXT entry).
/// Prepare describes the artifact an operator must create; NotifyCleanupAsync is called after the
/// authorization validates, or when a pending order is discarded, to tell the operator the artifact
/// can be removed. Neither Prepare nor NotifyCleanupAsync should block waiting for a human.
/// </summary>
public interface IAcmeDeferredChallengeSolver : IAcmeChallengeSolver
{
    AcmeDeferredChallenge Prepare(AcmeChallengeProvisioningContext context);

    ValueTask NotifyCleanupAsync(AcmeDeferredChallenge challenge, CancellationToken cancellationToken = default);
}

public sealed class AcmeManualChallengeDeclinedException : Exception
{
    public AcmeManualChallengeDeclinedException(string message)
        : base(message)
    {
    }
}

/// <summary>What an operator needs to add for a manual DNS-01 challenge. Safe to show in a UI/CLI.</summary>
public sealed record ManualDnsTxtRequest(
    string OrderUrl,
    string AuthorizationUrl,
    string ChallengeUrl,
    string BaseDomain,
    bool IsWildcard,
    string RecordName,
    string RecordValue,
    DateTimeOffset? AuthorizationExpires);

public sealed record ManualDnsTxtCleanup(
    string BaseDomain,
    bool IsWildcard,
    string RecordName,
    string RecordValue);

/// <summary>
/// UI/CLI adapter for manual TXT records. WaitForTxtRecordAsync should complete with true only after
/// the operator says the TXT record is visible (or false to abandon). The request record is a
/// display/checkpoint view; cross-process resume would additionally require an account key store.
/// </summary>
public interface IManualDnsPrompt
{
    ValueTask<bool> WaitForTxtRecordAsync(ManualDnsTxtRequest request, CancellationToken cancellationToken);

    ValueTask TxtRecordCanBeRemovedAsync(ManualDnsTxtCleanup request, CancellationToken cancellationToken);
}

/// <summary>
/// DNS-01 solver that pauses for the operator to add the TXT record, resumes validation after
/// confirmation, and asks the operator to remove the record after the authorization completes.
/// </summary>
public sealed class ManualDns01ChallengeSolver : IAcmeDeferredChallengeSolver
{
    private readonly IManualDnsPrompt _prompt;

    public ManualDns01ChallengeSolver(IManualDnsPrompt prompt)
    {
        ArgumentNullException.ThrowIfNull(prompt);
        _prompt = prompt;
    }

    public bool CanSolve(AcmeChallengeType challengeType, bool wildcard) => challengeType == AcmeChallengeType.Dns01;

    public AcmeDeferredChallenge Prepare(AcmeChallengeProvisioningContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        Dns01ChallengeRecord record = Dns01ChallengeRecord.Create(context.BaseDomain, context.KeyAuthorization);
        ManualDnsTxtRequest request = new(
            context.OrderUrl,
            context.Authorization.Url,
            context.Challenge.Url,
            context.BaseDomain,
            context.IsWildcard,
            record.RecordName,
            record.RecordValue,
            context.Authorization.Expires);
        ManualDnsTxtCleanup cleanup = new(context.BaseDomain, context.IsWildcard, record.RecordName, record.RecordValue);
        return new AcmeDeferredChallenge(request, cleanup, $"Manual TXT {record.RecordName}");
    }

    public async ValueTask<IAcmeChallengeProvisioning> ProvisionAsync(AcmeChallengeProvisioningContext context, CancellationToken cancellationToken)
    {
        AcmeDeferredChallenge deferred = Prepare(context);
        bool proceed = await _prompt.WaitForTxtRecordAsync(deferred.Request, cancellationToken).ConfigureAwait(false);
        if (!proceed)
        {
            throw new AcmeManualChallengeDeclinedException($"Manual DNS-01 challenge for {context.BaseDomain} was declined before validation.");
        }

        return new Provisioning(_prompt, deferred.Cleanup);
    }

    public ValueTask NotifyCleanupAsync(AcmeDeferredChallenge challenge, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(challenge);
        return _prompt.TxtRecordCanBeRemovedAsync(challenge.Cleanup, cancellationToken);
    }

    private sealed class Provisioning : IAcmeChallengeProvisioning
    {
        private readonly IManualDnsPrompt _prompt;
        private readonly ManualDnsTxtCleanup _cleanup;

        public Provisioning(IManualDnsPrompt prompt, ManualDnsTxtCleanup cleanup)
        {
            _prompt = prompt;
            _cleanup = cleanup;
        }

        public string Description => $"Manual TXT {_cleanup.RecordName}";

        public ValueTask DisposeAsync() => _prompt.TxtRecordCanBeRemovedAsync(_cleanup, CancellationToken.None);
    }
}
