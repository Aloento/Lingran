using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.RuleSets.Feed;

public enum RuleSetFeedStatus
{
    Updated,
    NoUpdate,
    Failed,
    Cancelled,
}

/// <summary>Stable reason codes for feed checks and their persisted last attempt.</summary>
public enum RuleSetFeedReason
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
    InvalidRelease,
    UnsupportedTag,
    MissingAsset,
}

/// <summary>The outcome of one GitHub-feed check. A non-throwing failure always has a reason.</summary>
public sealed record RuleSetFeedResult
{
    public required RuleSetFeedStatus Status { get; init; }
    public required RuleSetFeedReason Reason { get; init; }
    public required string Detail { get; init; }
    public string? ReleaseTag { get; init; }
    public long? BundleVersion { get; init; }
    public string? SourceManifestSha256 { get; init; }
    public string? BundleManifestSha256 { get; init; }
    public required DateTimeOffset At { get; init; }
    public RuleSetUpdateResult? UpdateResult { get; init; }
    public RuleSetBundleDescriptor? ActiveBundle { get; init; }
    public bool Succeeded => Status is RuleSetFeedStatus.Updated or RuleSetFeedStatus.NoUpdate;
}

/// <summary>Raised for invalid feed policy, malformed persisted state, or a violating upstream response.</summary>
public sealed class RuleSetFeedException : Exception
{
    public RuleSetFeedReason Reason { get; }

    public RuleSetFeedException(RuleSetFeedReason reason, string message, Exception? inner = null)
        : base(message, inner)
    {
        Reason = reason;
    }
}
