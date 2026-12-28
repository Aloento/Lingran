using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.RuleSets.Feed;

/// <summary>Policy for a data-only sync from the public AirLane GitHub release feed.</summary>
public sealed record RuleSetFeedOptions
{
    public const string DefaultRepository = "MirrorGroup/airlane-rulesets";

    /// <summary>GitHub owner/repository serving the public latest release.</summary>
    public string Repository { get; init; } = DefaultRepository;

    public string ExpectedSource { get; init; } = RuleSetUpdateManifest.DefaultSource;
    public string ExpectedChannel { get; init; } = RuleSetUpdateManifest.DefaultChannel;
    public string ClientVersion { get; init; } = "0.7.0";
    public string MinClientVersion { get; init; } = "0.1.0";
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public int MaxRedirects { get; init; } = 4;
    public long MaxMetadataBytes { get; init; } = 2 * 1024 * 1024;
    public long MaxManifestBytes { get; init; } = 512 * 1024;
    public long MaxSourceSetBytes { get; init; } = 8 * 1024 * 1024;
    public long MaxTotalSourceBytes { get; init; } = 32 * 1024 * 1024;
    public long MaxConvertedSetBytes { get; init; } = 32 * 1024 * 1024;
    public long MaxTotalConvertedBytes { get; init; } = 64 * 1024 * 1024;
    public RuleSetLimits RuleSetLimits { get; init; } = RuleSetLimits.Default;

    /// <summary>Daily by default. The host supplies the timer; no daemon or OS service is installed.</summary>
    public RuleSetUpdateSchedulePolicy Schedule { get; init; } = new() { CheckInterval = TimeSpan.FromHours(24) };

    public RuleSetCountGuard RuleCountGuard { get; init; } = new();
    public TimeSpan MaxPublishedAtSkew { get; init; } = TimeSpan.FromHours(24);
    public string Generator { get; init; } = "TsubasaSharp.RuleSets.Feed/0.7.0";
    public string License { get; init; } = "MIT";

    internal void Validate()
    {
        if (!IsValidRepositorySlug(Repository)) throw new ArgumentException("Repository must be owner/name on GitHub.", nameof(Repository));
        if (!IsValidUpdateLabel(ExpectedSource, 100)) throw new ArgumentException("ExpectedSource is invalid.", nameof(ExpectedSource));
        if (!IsValidUpdateLabel(ExpectedChannel, 100)) throw new ArgumentException("ExpectedChannel is invalid.", nameof(ExpectedChannel));
        if (!RuleSetUpdateVersion.TryParse(ClientVersion, out _)) throw new ArgumentException("ClientVersion must be MAJOR.MINOR.PATCH.", nameof(ClientVersion));
        if (!RuleSetUpdateVersion.TryParse(MinClientVersion, out _)) throw new ArgumentException("MinClientVersion must be MAJOR.MINOR.PATCH.", nameof(MinClientVersion));
        if (RequestTimeout <= TimeSpan.Zero || RequestTimeout > TimeSpan.FromMinutes(5)) throw new ArgumentOutOfRangeException(nameof(RequestTimeout));
        if (MaxRedirects is < 0 or > 10) throw new ArgumentOutOfRangeException(nameof(MaxRedirects));
        if (MaxMetadataBytes is < 1 or > 16 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(MaxMetadataBytes));
        if (MaxManifestBytes is < 1 or > 16 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(MaxManifestBytes));
        if (MaxSourceSetBytes is < 1 or > 128 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(MaxSourceSetBytes));
        if (MaxTotalSourceBytes < MaxSourceSetBytes || MaxTotalSourceBytes > 256 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(MaxTotalSourceBytes));
        if (MaxConvertedSetBytes is < 1 or > 128 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(MaxConvertedSetBytes));
        if (MaxTotalConvertedBytes < MaxConvertedSetBytes || MaxTotalConvertedBytes > 256 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(MaxTotalConvertedBytes));
        if (MaxPublishedAtSkew < TimeSpan.Zero || MaxPublishedAtSkew > TimeSpan.FromDays(7)) throw new ArgumentOutOfRangeException(nameof(MaxPublishedAtSkew));
        if (!IsValidDisplayLabel(Generator, 256)) throw new ArgumentException("Generator is invalid.", nameof(Generator));
        if (!IsValidDisplayLabel(License, 256)) throw new ArgumentException("License is invalid.", nameof(License));
        ArgumentNullException.ThrowIfNull(RuleSetLimits);
        ArgumentNullException.ThrowIfNull(Schedule);
        ArgumentNullException.ThrowIfNull(RuleCountGuard);
        Schedule.Validate();
        RuleCountGuard.Validate();
    }

    // Source and channel labels are passed to RuleSetUpdateOptions. Keep this predicate identical
    // to its private IsValidLabel helper so invalid options fail at Feed construction, not after
    // all feed requests have already completed.
    private static bool IsValidUpdateLabel(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length > maxLength) return false;
        foreach (char c in value) if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '/')) return false;
        return true;
    }

    private static bool IsValidDisplayLabel(string value, int maxLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length > maxLength) return false;
        foreach (char c in value)
        {
            if (char.IsControl(c)) return false;
        }
        return true;
    }

    private static bool IsValidRepositorySlug(string? value)
    {
        if (string.IsNullOrEmpty(value)) return false;
        string[] parts = value.Split('/');
        if (parts.Length != 2) return false;
        foreach (string part in parts)
        {
            if (part.Length == 0 || part.Length > 100 || part[0] == '.' || part[^1] == '.') return false;
            foreach (char c in part)
            {
                if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')) return false;
            }
        }
        return true;
    }
}
