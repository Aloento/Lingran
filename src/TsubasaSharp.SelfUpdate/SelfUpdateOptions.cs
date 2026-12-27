using TsubasaSharp.Rollout;
using TsubasaSharp.Update;

namespace TsubasaSharp.SelfUpdate;

/// <summary>
/// Configuration for <see cref="SelfUpdateService"/>. A trust store and feed URL are mandatory and there is no
/// built-in demo key: callers must supply the release trust anchor explicitly.
/// </summary>
public sealed record SelfUpdateOptions
{
    public const string DefaultChannel = "stable";
    public const string DefaultPayloadEntryPath = "tsubasa-sharp";
    public static readonly TimeSpan DefaultTrialDuration = TimeSpan.FromSeconds(60);

    /// <summary>Absolute URL of the signed release feed. Required.</summary>
    public string? FeedUrl { get; init; }

    /// <summary>Requested feed channel. The signed feed must use exactly this channel.</summary>
    public string Channel { get; init; } = DefaultChannel;

    /// <summary>Target platform. Android/APK payloads are not supported by this binary self-update core.</summary>
    public UpdatePlatform Platform { get; init; } = UpdatePlatforms.DetectCurrentPlatform() ?? UpdatePlatform.Linux;

    /// <summary>Runtime identifier of the asset to select (for example linux-x64). Required for non-Android targets.</summary>
    public string? RuntimeIdentifier { get; init; }

    /// <summary>Asset kind to install; Cli or Desktop.</summary>
    public UpdateAssetKind AssetKind { get; init; } = UpdateAssetKind.Cli;

    /// <summary>Release signing trust anchors. Required; there is no default trust anchor.</summary>
    public UpdateTrustStore? TrustStore { get; init; }

    /// <summary>Version of the initially installed binary, used only when no durable state exists yet. Required.</summary>
    public string? InstalledVersion { get; init; }

    /// <summary>Relative path (forward slashes) of the executable inside the release archive.</summary>
    public string PayloadEntryPath { get; init; } = DefaultPayloadEntryPath;

    /// <summary>How long the trial may run before the next Keep/Evaluate rolls it back. Default 60 seconds.</summary>
    public TimeSpan TrialDuration { get; init; } = DefaultTrialDuration;

    /// <summary>Optional clock seam for deterministic tests; defaults to <see cref="DateTimeOffset.UtcNow"/>.</summary>
    public Func<DateTimeOffset>? UtcNow { get; init; }

    /// <summary>Optional feed fetch seam (for example an in-memory transport); defaults to HTTPS through HttpClient.</summary>
    public Func<Uri, CancellationToken, Task<byte[]>>? FeedFetch { get; init; }

    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public TimeSpan DownloadTimeout { get; init; } = TimeSpan.FromMinutes(10);
    public int MaxRedirects { get; init; } = 5;
    public int MaxFeedBytes { get; init; } = UpdateLimits.MaxFeedBytes;
    public long AbsoluteMaximumBytes { get; init; } = UpdateLimits.MaxAssetBytes;

    /// <summary>Explicit test-only opt-in for plain HTTP loopback feeds/assets.</summary>
    public bool AllowInsecureLoopbackForTests { get; init; }

    /// <summary>Bounds enforced by <see cref="ReleaseArchiveExtractor"/> while unpacking the signed asset.</summary>
    public ReleaseArchiveLimits ArchiveLimits { get; init; } = new();

    /// <summary>True only for services created by <see cref="SelfUpdateService.CreateLocal"/>: local state operations without a feed or trust anchor.</summary>
    internal bool LocalStateOnly { get; init; }

    internal void Validate()
    {
        if (!LocalStateOnly)
        {
            if (string.IsNullOrWhiteSpace(FeedUrl)) throw new ArgumentException("FeedUrl is required.", nameof(FeedUrl));
            if (TrustStore is null) throw new ArgumentException("TrustStore is required; this core has no default trust anchor.", nameof(TrustStore));
        }
        if (string.IsNullOrWhiteSpace(InstalledVersion)) throw new ArgumentException("InstalledVersion is required.", nameof(InstalledVersion));
        if (!UpdateSemanticVersion.TryParse(InstalledVersion, out _))
            throw new ArgumentException("InstalledVersion must be a semantic version such as 1.2.3.", nameof(InstalledVersion));
        if (string.IsNullOrWhiteSpace(Channel)) throw new ArgumentException("Channel is required.", nameof(Channel));
        if (Platform == UpdatePlatform.Android) throw new ArgumentException("Android payloads are not supported by this binary self-update core.", nameof(Platform));
        if (AssetKind is not (UpdateAssetKind.Cli or UpdateAssetKind.Desktop))
            throw new ArgumentException("AssetKind must be Cli or Desktop.", nameof(AssetKind));
        if (!LocalStateOnly && string.IsNullOrWhiteSpace(RuntimeIdentifier))
            throw new ArgumentException("RuntimeIdentifier is required.", nameof(RuntimeIdentifier));
        if (RuntimeIdentifier is not null && (RuntimeIdentifier.Any(char.IsWhiteSpace) || RuntimeIdentifier.Contains('/') || RuntimeIdentifier.Contains('\\')))
            throw new ArgumentException("RuntimeIdentifier must be a simple runtime identifier such as linux-x64.", nameof(RuntimeIdentifier));
        if (!SelfUpdateLayout.IsSafeRelativePath(PayloadEntryPath))
            throw new ArgumentException("PayloadEntryPath must be a safe forward-slash relative path without dot segments.", nameof(PayloadEntryPath));
        if (TrialDuration <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(TrialDuration), "TrialDuration must be positive.");
        if (RequestTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(RequestTimeout), "RequestTimeout must be positive.");
        if (DownloadTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(DownloadTimeout), "DownloadTimeout must be positive.");
        if (MaxRedirects is < 0 or > 20) throw new ArgumentOutOfRangeException(nameof(MaxRedirects), "MaxRedirects must be between 0 and 20.");
        if (MaxFeedBytes is <= 0 or > UpdateLimits.MaxFeedBytes)
            throw new ArgumentOutOfRangeException(nameof(MaxFeedBytes), $"MaxFeedBytes must be between 1 and {UpdateLimits.MaxFeedBytes}.");
        if (AbsoluteMaximumBytes is <= 0 or > UpdateLimits.MaxAssetBytes)
            throw new ArgumentOutOfRangeException(nameof(AbsoluteMaximumBytes), $"AbsoluteMaximumBytes must be between 1 and {UpdateLimits.MaxAssetBytes}.");
        if (ArchiveLimits is null) throw new ArgumentException("ArchiveLimits is required.", nameof(ArchiveLimits));
    }
}
