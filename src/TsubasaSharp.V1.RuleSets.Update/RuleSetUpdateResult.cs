namespace TsubasaSharp.V1.RuleSets.Update;

public enum RuleSetUpdateStatus
{
    Updated,
    NoUpdate,
    Failed,
    Cancelled,
}

/// <summary>Stable reason codes for every non-throwing outcome and persisted attempt.</summary>
public enum RuleSetUpdateReason
{
    None,
    Updated,
    NotModified304,
    AlreadyCurrent,
    InvalidManifest,
    InvalidEnvelope,
    UnknownManifestSchema,
    UnsupportedSchemaVersion,
    SourceMismatch,
    ChannelMismatch,
    UnsupportedFormat,
    UnsupportedEncodingProfile,
    VersionDowngrade,
    SameVersionDifferentPayload,
    RolledBackVersionRejected,
    PublishedInFuture,
    ClientVersionTooOld,
    TotalBytesExceeded,
    SetTooLarge,
    SetCatalogMismatch,
    EmptySet,
    RuleCountMismatch,
    RuleCountAnomaly,
    SizeMismatch,
    HashMismatch,
    InvalidRuleSet,
    MissingSignature,
    InvalidSignature,
    UnknownSigningKey,
    HttpStatusError,
    RedirectRejected,
    TooManyRedirects,
    ResponseTooLarge,
    IncompleteDownload,
    Timeout,
    NetworkError,
    TlsValidationFailed,
    UnexpectedNotModified,
    Cancelled,
    StateReadError,
    StateWriteError,
    BundleInvalid,
    NoPreviousBundle,
    InternalError,
}

/// <summary>How the accepted manifest was authenticated. TLS-only is NOT publisher authentication.</summary>
public enum RuleSetPublisherAuthentication
{
    TlsOnly,
    PinnedEcdsaP256,
}

public sealed record RuleSetUpdateResult
{
    public required RuleSetUpdateStatus Status { get; init; }
    public required RuleSetUpdateReason Reason { get; init; }
    public required string Detail { get; init; }
    public RuleSetBundleDescriptor? ActiveBundle { get; init; }
    public long? CandidateVersion { get; init; }
    public string? CandidateManifestSha256 { get; init; }
    public int? HttpStatusCode { get; init; }
    public required RuleSetPublisherAuthentication PublisherAuthentication { get; init; }
    public required DateTimeOffset At { get; init; }
    public bool Succeeded => Status == RuleSetUpdateStatus.Updated;
    public bool IsNoUpdate => Status == RuleSetUpdateStatus.NoUpdate;
}

public sealed record RuleSetUpdateAttempt(
    DateTimeOffset At,
    RuleSetUpdateStatus Status,
    RuleSetUpdateReason Reason,
    string Detail,
    long? CandidateVersion = null);

public sealed record RuleSetUpdateLastSuccess(
    DateTimeOffset At,
    long BundleVersion,
    string ManifestSha256);

public sealed record RuleSetBundleSetSummary(
    string Id,
    long Bytes,
    string Sha256,
    int Rules);

public sealed record RuleSetBundleDescriptor
{
    public required string BundleId { get; init; }
    public required long BundleVersion { get; init; }
    public required string ManifestSha256 { get; init; }
    public required DateTimeOffset PublishedAt { get; init; }
    public required int SetCount { get; init; }
    public required long TotalBytes { get; init; }
    public required long TotalRules { get; init; }
    public required string Source { get; init; }
    public required string Channel { get; init; }
    public required IReadOnlyList<RuleSetBundleSetSummary> Sets { get; init; }

    public static string ComputeId(long bundleVersion, string manifestSha256) =>
        "v" + bundleVersion.ToString(System.Globalization.CultureInfo.InvariantCulture) + "-" + manifestSha256[..16];
}

public sealed record RuleSetBundleSetDiff(
    string Id,
    int OldRules,
    int NewRules,
    long BytesDelta,
    bool ContentChanged);

public sealed record RuleSetBundleDiff(
    RuleSetBundleDescriptor From,
    RuleSetBundleDescriptor To,
    IReadOnlyList<RuleSetBundleSetDiff> Sets);
