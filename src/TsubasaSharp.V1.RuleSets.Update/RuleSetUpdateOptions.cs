using System.Globalization;
using System.Security.Cryptography;

namespace TsubasaSharp.V1.RuleSets.Update;

/// <summary>A fixed ECDSA P-256 public key (SubjectPublicKeyInfo, Base64). Key id is matched against the envelope.</summary>
public sealed record RuleSetPublisherKey
{
    public required string KeyId { get; init; }
    public required string SubjectPublicKeyInfoBase64 { get; init; }
}

public sealed record RuleSetUpdateRetryPolicy
{
    public int MaxAttempts { get; init; } = 3;
    public TimeSpan BaseDelay { get; init; } = TimeSpan.FromSeconds(1);
    public TimeSpan MaxDelay { get; init; } = TimeSpan.FromSeconds(30);
    public double JitterFraction { get; init; } = 0.25;

    internal void Validate()
    {
        if (MaxAttempts is < 1 or > 10) throw new ArgumentOutOfRangeException(nameof(MaxAttempts));
        if (BaseDelay <= TimeSpan.Zero || BaseDelay > TimeSpan.FromMinutes(5)) throw new ArgumentOutOfRangeException(nameof(BaseDelay));
        if (MaxDelay < BaseDelay || MaxDelay > TimeSpan.FromHours(1)) throw new ArgumentOutOfRangeException(nameof(MaxDelay));
        if (double.IsNaN(JitterFraction) || JitterFraction < 0 || JitterFraction > 0.9) throw new ArgumentOutOfRangeException(nameof(JitterFraction));
    }

    /// <summary>Exponential delay for retry number retryIndex (0 is the first wait), then downward jitter.</summary>
    internal TimeSpan ComputeBackoffDelay(int retryIndex, Random random)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(retryIndex);
        double ticks = BaseDelay.Ticks * Math.Pow(2, Math.Min(retryIndex, 30));
        ticks = Math.Min(ticks, MaxDelay.Ticks);
        double jittered = ticks * (1d - (random.NextDouble() * JitterFraction));
        return TimeSpan.FromTicks(Math.Max(1, (long)Math.Round(jittered)));
    }
}

public sealed record RuleSetUpdateSchedulePolicy
{
    public TimeSpan CheckInterval { get; init; } = TimeSpan.FromHours(12);
    public TimeSpan FailureBackoffBase { get; init; } = TimeSpan.FromMinutes(15);
    public TimeSpan FailureBackoffMaximum { get; init; } = TimeSpan.FromHours(24);
    public double JitterFraction { get; init; } = 0.25;

    internal void Validate()
    {
        if (CheckInterval < TimeSpan.FromMinutes(1) || CheckInterval > TimeSpan.FromDays(30)) throw new ArgumentOutOfRangeException(nameof(CheckInterval));
        if (FailureBackoffBase < TimeSpan.FromSeconds(1) || FailureBackoffBase > TimeSpan.FromDays(1)) throw new ArgumentOutOfRangeException(nameof(FailureBackoffBase));
        if (FailureBackoffMaximum < FailureBackoffBase || FailureBackoffMaximum > TimeSpan.FromDays(30)) throw new ArgumentOutOfRangeException(nameof(FailureBackoffMaximum));
        if (double.IsNaN(JitterFraction) || JitterFraction < 0 || JitterFraction > 0.9) throw new ArgumentOutOfRangeException(nameof(JitterFraction));
    }

    internal TimeSpan ComputeDelay(int consecutiveFailures, Random random)
    {
        TimeSpan raw = consecutiveFailures <= 0
            ? CheckInterval
            : Exponential(FailureBackoffBase, FailureBackoffMaximum, consecutiveFailures - 1);
        double jittered = raw.Ticks * (1d - (random.NextDouble() * JitterFraction));
        return TimeSpan.FromTicks(Math.Max(1, (long)Math.Round(jittered)));
    }

    private static TimeSpan Exponential(TimeSpan baseDelay, TimeSpan maximum, int exponent)
    {
        double ticks = baseDelay.Ticks * Math.Pow(2, Math.Min(exponent, 30));
        return TimeSpan.FromTicks((long)Math.Min(ticks, maximum.Ticks));
    }
}

public sealed record RuleSetCountGuard
{
    public double MaxDropFraction { get; init; } = 0.5;
    public double MaxGrowthFactor { get; init; } = 4.0;
    public bool AllowAbnormalChange { get; init; }

    internal void Validate()
    {
        if (double.IsNaN(MaxDropFraction) || MaxDropFraction < 0 || MaxDropFraction > 0.99) throw new ArgumentOutOfRangeException(nameof(MaxDropFraction));
        if (double.IsNaN(MaxGrowthFactor) || MaxGrowthFactor < 1 || MaxGrowthFactor > 1000) throw new ArgumentOutOfRangeException(nameof(MaxGrowthFactor));
    }

    internal bool IsAbnormal(long oldRules, long newRules)
    {
        if (AllowAbnormalChange) return false;
        if (oldRules <= 0 || newRules <= 0) return oldRules > 0;
        return newRules < oldRules * (1d - MaxDropFraction) || newRules > oldRules * MaxGrowthFactor;
    }
}

public sealed record RuleSetUpdateOptions
{
    /// <summary>The HTTPS manifest URI. Rule set files are resolved relative to it. There is no built-in production URL.</summary>
    public required Uri FeedUri { get; init; }
    public string ExpectedSource { get; init; } = RuleSetUpdateManifest.DefaultSource;
    public string ExpectedChannel { get; init; } = RuleSetUpdateManifest.DefaultChannel;
    public string ClientVersion { get; init; } = "1.0.0";
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(20);
    public int MaxRedirects { get; init; } = 4;
    public long MaxManifestBytes { get; init; } = 512 * 1024;
    public long MaxTotalBytes { get; init; } = 64 * 1024 * 1024;
    public long MaxSetBytes { get; init; } = 32 * 1024 * 1024;
    public RuleSetLimits RuleSetLimits { get; init; } = RuleSetLimits.Default;
    public RuleSetUpdateRetryPolicy Retry { get; init; } = new();
    public RuleSetUpdateSchedulePolicy Schedule { get; init; } = new();
    public IReadOnlyList<RuleSetPublisherKey> PinnedPublisherKeys { get; init; } = Array.Empty<RuleSetPublisherKey>();
    public bool RequireSignedManifest { get; init; }
    public TimeSpan MaxPublishedAtSkew { get; init; } = TimeSpan.FromHours(24);
    public RuleSetCountGuard RuleCountGuard { get; init; } = new();

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(FeedUri);
        if (!FeedUri.IsAbsoluteUri || !string.Equals(FeedUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("FeedUri must be an absolute HTTPS URI.", nameof(FeedUri));
        if (FeedUri.UserInfo.Length != 0) throw new ArgumentException("FeedUri must not contain user information.", nameof(FeedUri));
        if (string.IsNullOrEmpty(FeedUri.Host)) throw new ArgumentException("FeedUri must have a host.", nameof(FeedUri));
        if (!IsValidLabel(ExpectedSource, 100)) throw new ArgumentException("ExpectedSource is invalid.", nameof(ExpectedSource));
        if (!IsValidLabel(ExpectedChannel, 100)) throw new ArgumentException("ExpectedChannel is invalid.", nameof(ExpectedChannel));
        if (!RuleSetUpdateVersion.TryParse(ClientVersion, out _)) throw new ArgumentException("ClientVersion must be MAJOR.MINOR.PATCH.", nameof(ClientVersion));
        if (RequestTimeout <= TimeSpan.Zero || RequestTimeout > TimeSpan.FromMinutes(5)) throw new ArgumentOutOfRangeException(nameof(RequestTimeout));
        if (MaxRedirects is < 0 or > 10) throw new ArgumentOutOfRangeException(nameof(MaxRedirects));
        if (MaxManifestBytes is < 1 or > 16 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(MaxManifestBytes));
        if (MaxSetBytes is < 1 or > 128 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(MaxSetBytes));
        if (MaxTotalBytes < MaxSetBytes || MaxTotalBytes > 256 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(MaxTotalBytes));
        ArgumentNullException.ThrowIfNull(RuleSetLimits);
        ArgumentNullException.ThrowIfNull(Retry);
        ArgumentNullException.ThrowIfNull(Schedule);
        ArgumentNullException.ThrowIfNull(RuleCountGuard);
        ArgumentNullException.ThrowIfNull(PinnedPublisherKeys);
        Retry.Validate();
        Schedule.Validate();
        RuleCountGuard.Validate();
        if (MaxPublishedAtSkew < TimeSpan.Zero || MaxPublishedAtSkew > TimeSpan.FromDays(7)) throw new ArgumentOutOfRangeException(nameof(MaxPublishedAtSkew));
        if (PinnedPublisherKeys.Count > 8) throw new ArgumentOutOfRangeException(nameof(PinnedPublisherKeys));
        var keyIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (RuleSetPublisherKey? key in PinnedPublisherKeys)
        {
            ArgumentNullException.ThrowIfNull(key);
            if (!keyIds.Add(key.KeyId)) throw new ArgumentException("Pinned publisher key ids must be unique.", nameof(PinnedPublisherKeys));
            using ECDsa? _ = ImportPinnedKey(key);
        }
        if (RequireSignedManifest && PinnedPublisherKeys.Count == 0) throw new ArgumentException("RequireSignedManifest requires at least one pinned publisher key.", nameof(RequireSignedManifest));
    }

    private static bool IsValidLabel(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length > maxLength) return false;
        foreach (char c in value) if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '/')) return false;
        return true;
    }

    internal static ECDsa ImportPinnedKey(RuleSetPublisherKey key)
    {
        if (string.IsNullOrWhiteSpace(key.KeyId) || key.KeyId.Length > 64) throw new ArgumentException("Publisher key id is invalid.");
        byte[] spki;
        try { spki = Convert.FromBase64String(key.SubjectPublicKeyInfoBase64); }
        catch (FormatException ex) { throw new ArgumentException("Publisher public key is not valid Base64.", ex); }
        ECDsa? ecdsa = null;
        try
        {
            ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spki, out int read);
            if (read != spki.Length || ecdsa.KeySize != 256) throw new ArgumentException("Publisher public key must be an ECDSA P-256 key.");
            ECParameters parameters = ecdsa.ExportParameters(false);
            string? oid = parameters.Curve.Oid.Value;
            if (oid is not null && oid != "1.2.840.10045.3.1.7") throw new ArgumentException("Publisher public key must be on the NIST P-256 curve.");
            ECDsa result = ecdsa;
            ecdsa = null;
            return result;
        }
        catch (CryptographicException ex) { throw new ArgumentException("Publisher public key is not a valid ECDSA SubjectPublicKeyInfo.", ex); }
        finally { ecdsa?.Dispose(); }
    }
}

internal static class RuleSetUpdateVersion
{
    public static bool TryParse(string? value, out Version version)
    {
        version = new Version();
        if (string.IsNullOrEmpty(value) || value.Length > 32) return false;
        string[] parts = value.Split('.');
        if (parts.Length != 3) return false;
        int[] numbers = new int[3];
        for (int i = 0; i < parts.Length; i++)
        {
            string part = parts[i];
            if (part.Length == 0 || (part.Length > 1 && part[0] == '0')) return false;
            foreach (char c in part) if (!char.IsAsciiDigit(c)) return false;
            if (!int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out numbers[i])) return false;
        }
        version = new Version(numbers[0], numbers[1], numbers[2]);
        return true;
    }
}
