namespace TsubasaSharp.Firewall;

/// <summary>
/// Counters for the Linux nftables anti-flood table. Per-source counters key IPv4 addresses
/// individually and IPv6 addresses by /64; established conntrack entries and explicitly trusted
/// authenticated remotes bypass them. Every value is expressed with whole seconds because nft
/// timeouts use second granularity.
/// </summary>
public sealed record FloodProtectionLimits
{
    /// <summary>Packets per second allowed from one unauthenticated source address or IPv6 /64.</summary>
    public int PerSourcePacketsPerSecond { get; init; } = 1000;

    /// <summary>Burst allowance per source before the per-source rate rule drops packets.</summary>
    public int PerSourceBurst { get; init; } = 2000;

    /// <summary>Packets per second allowed for unauthenticated traffic from all sources together.</summary>
    public int GlobalPacketsPerSecond { get; init; } = 10000;

    /// <summary>Global burst allowance before the shared rate rule drops packets.</summary>
    public int GlobalBurst { get; init; } = 10000;

    /// <summary>Lifetime of one per-source rate/drop set entry.</summary>
    public TimeSpan FloodEntryTimeout { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>Lifetime of one authenticated remote exemption; the worker refreshes it while the session exists.</summary>
    public TimeSpan TrustedEntryTimeout { get; init; } = TimeSpan.FromHours(1);

    /// <summary>Maximum number of per-source rate set entries.</summary>
    public int FloodSetSize { get; init; } = 65535;

    /// <summary>Maximum number of authenticated remote exemptions.</summary>
    public int TrustedSetSize { get; init; } = 16384;

    internal void Validate()
    {
        if (PerSourcePacketsPerSecond is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(PerSourcePacketsPerSecond), "must be in 1..1000000.");
        if (PerSourceBurst is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(PerSourceBurst), "must be in 1..1000000.");
        if (GlobalPacketsPerSecond is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(GlobalPacketsPerSecond), "must be in 1..1000000.");
        if (GlobalBurst is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(GlobalBurst), "must be in 1..1000000.");
        ValidateTimeout(FloodEntryTimeout, nameof(FloodEntryTimeout), TimeSpan.FromDays(1));
        ValidateTimeout(TrustedEntryTimeout, nameof(TrustedEntryTimeout), TimeSpan.FromDays(30));
        if (FloodSetSize is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(FloodSetSize), "must be in 1..1000000.");
        if (TrustedSetSize is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(TrustedSetSize), "must be in 1..1000000.");
    }

    private static void ValidateTimeout(TimeSpan value, string name, TimeSpan maximum)
    {
        if (value < TimeSpan.FromSeconds(1) || value > maximum || value.Ticks % TimeSpan.TicksPerSecond != 0)
            throw new ArgumentOutOfRangeException(name, $"must be a whole number of seconds in 1..{(long)maximum.TotalSeconds}.");
    }
}
