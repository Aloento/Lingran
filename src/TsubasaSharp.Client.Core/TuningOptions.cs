using System.Text.Json.Serialization;

namespace TsubasaSharp.Client.Core;

/// <summary>
/// Optional, additive low-level tuning shared by profiles, raw-IP TUN and server configs.
/// Values mirror the published upstream tuning options but are independent of its implementation.
/// Omission of the tuning object keeps legacy defaults. Fields here apply only where the
/// corresponding engine supports them; they do not enable an experimental algorithm.
/// </summary>
public sealed record TuningOptions
{
    /// <summary>Minimum adaptive outer-FEC repairs per generation (0 permits the controller floor of one).</summary>
    public int FecMinRepairs { get; init; }
    /// <summary>Largest expected unrecovered source fraction when choosing adaptive repairs.</summary>
    public double FecResidualTarget { get; init; } = 0.001;
    public int FecFlushMs { get; init; } = 25;
    public int ReorderHoldMs { get; init; } = 40;
    public int ReorderDepth { get; init; } = 256;
    public int KeepaliveMs { get; init; } = 15000;
    public int ConnectTimeoutMs { get; init; } = 15000;
    public int SessionIdleTimeoutMs { get; init; } = 120000;
    /// <summary>Server rest retention for idle sessions, in seconds (1 second through 7 days).</summary>
    public int RestRetentionSeconds { get; init; } = 86400;
    public bool RestOnCarrierLoss { get; init; } = true;
    public int MaxRetainedSessions { get; init; } = 64;
    /// <summary>Run client drop-window/path-MTU calibration rounds.</summary>
    public bool PathMtuCalibrationEnabled { get; init; } = true;
    /// <summary>Include path-MTU discovery when calibration runs.</summary>
    public bool PathMtuDiscoveryEnabled { get; init; } = true;
    /// <summary>auto, padup or split.</summary>
    public string SizingPolicy { get; init; } = "auto";
    /// <summary>Largest UDP payload (wire bytes), including encapsulation, not the TUN inner MTU.</summary>
    public int MaxWireDatagram { get; init; } = 1452;
    /// <summary>Optional pinned forbidden drop window, inclusive wire sizes; both bounds must be set together.</summary>
    public int? PathMtuWindowLow { get; init; }
    public int? PathMtuWindowHigh { get; init; }
    /// <summary>Reliable stream connection receive window in bytes.</summary>
    public long ConnectionWindowBytes { get; init; } = 64L * 1024 * 1024;
    /// <summary>Reliable stream receive window per stream in bytes.</summary>
    public long StreamWindowBytes { get; init; } = 32L * 1024 * 1024;
    /// <summary>Optional server-wide aggregate cap for upstream stream traffic on the wire, in bits per second (IP and UDP headers counted). Null leaves streams uncapped.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? MaxRateBitsPerSecond { get; init; }
    /// <summary>Optional stream tail-repair policy; null uses the engine default (enabled). False sends repairs only for measured loss.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? TailRepairEnabled { get; init; }

    public const int MaxStreamWindowBytes = 1024 * 1024 * 1024;
    public const long MaxRateLimitBitsPerSecond = 1_000_000_000_000;

    /// <summary>Validates bounds only; cross-field engine constraints are validated when options are built.</summary>
    public void Validate()
    {
        if (FecMinRepairs is < 0 or > 64) throw Error(nameof(FecMinRepairs), "fecMin must be in 0..64.");
        if (!(FecResidualTarget > 0 && FecResidualTarget < 1)) throw Error(nameof(FecResidualTarget), "fecTarget must be greater than 0 and less than 1.");
        if (FecFlushMs < 1) throw Error(nameof(FecFlushMs), "fecFlushMs must be a positive integer.");
        if (ReorderHoldMs < 1) throw Error(nameof(ReorderHoldMs), "reorderHoldMs must be a positive integer.");
        if (ReorderDepth is < 8 or > (1 << 20)) throw Error(nameof(ReorderDepth), "reorderDepth must be in 8..1048576.");
        if (KeepaliveMs < 10) throw Error(nameof(KeepaliveMs), "keepaliveMs must be at least 10.");
        if (ConnectTimeoutMs < 1) throw Error(nameof(ConnectTimeoutMs), "connectTimeoutMs must be positive.");
        if (SessionIdleTimeoutMs < 1) throw Error(nameof(SessionIdleTimeoutMs), "sessionIdleTimeoutMs must be positive.");
        if (RestRetentionSeconds is < 1 or > 7 * 24 * 60 * 60) throw Error(nameof(RestRetentionSeconds), "restRetentionSeconds must be in 1..604800.");
        if (MaxRetainedSessions < 0) throw Error(nameof(MaxRetainedSessions), "maxRetainedSessions must not be negative.");
        if (SizingPolicy is not ("auto" or "padup" or "split")) throw Error(nameof(SizingPolicy), "sizingPolicy must be auto, padup or split.");
        if (MaxWireDatagram is < 128 or > 65507) throw Error(nameof(MaxWireDatagram), "maxWireDatagram must be in 128..65507.");
        if ((PathMtuWindowLow is null) != (PathMtuWindowHigh is null)) throw Error(nameof(PathMtuWindowLow), "pathMtuWindowLow and pathMtuWindowHigh must be set together.");
        if (PathMtuWindowLow is { } low && PathMtuWindowHigh is { } high)
        {
            if (low < 0 || high < low) throw Error(nameof(PathMtuWindowLow), "pathMtuWindowLow/High must be non-negative with low <= high.");
            if (high >= MaxWireDatagram) throw Error(nameof(PathMtuWindowHigh), "pathMtuWindowHigh must be below maxWireDatagram.");
        }
        if (ConnectionWindowBytes is < 1 or > MaxStreamWindowBytes) throw Error(nameof(ConnectionWindowBytes), $"connectionWindowBytes must be in 1..{MaxStreamWindowBytes}.");
        if (StreamWindowBytes is < 1 or > MaxStreamWindowBytes) throw Error(nameof(StreamWindowBytes), $"streamWindowBytes must be in 1..{MaxStreamWindowBytes}.");
        if (MaxRateBitsPerSecond is { } maxRate && (maxRate < 1 || maxRate > MaxRateLimitBitsPerSecond))
            throw Error(nameof(MaxRateBitsPerSecond), $"maxRateBitsPerSecond must be in 1..{MaxRateLimitBitsPerSecond}.");
    }

    private static ClientProfileValidationException Error(string field, string message) => new(field, message);
}
