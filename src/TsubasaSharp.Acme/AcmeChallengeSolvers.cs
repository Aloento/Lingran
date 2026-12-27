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
public sealed class ManualDns01ChallengeSolver : IAcmeChallengeSolver
{
    private readonly IManualDnsPrompt _prompt;

    public ManualDns01ChallengeSolver(IManualDnsPrompt prompt)
    {
        ArgumentNullException.ThrowIfNull(prompt);
        _prompt = prompt;
    }

    public bool CanSolve(AcmeChallengeType challengeType, bool wildcard) => challengeType == AcmeChallengeType.Dns01;

    public async ValueTask<IAcmeChallengeProvisioning> ProvisionAsync(AcmeChallengeProvisioningContext context, CancellationToken cancellationToken)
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
        bool proceed = await _prompt.WaitForTxtRecordAsync(request, cancellationToken).ConfigureAwait(false);
        if (!proceed)
        {
            throw new AcmeManualChallengeDeclinedException($"Manual DNS-01 challenge for {context.BaseDomain} was declined before validation.");
        }

        return new Provisioning(_prompt, new ManualDnsTxtCleanup(context.BaseDomain, context.IsWildcard, record.RecordName, record.RecordValue));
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
