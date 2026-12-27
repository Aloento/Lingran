namespace TsubasaSharp.Firewall;

/// <summary>Options for the Linux nftables anti-flood table, including an optional operational log sink.</summary>
public sealed record FloodProtectionOptions
{
    /// <summary>Rate and set limits written into the table; defaults follow the documented server limits.</summary>
    public FloodProtectionLimits Limits { get; init; } = new();

    /// <summary>Receives non-secret operational messages such as table restoration and install failures.</summary>
    public Action<string>? Log { get; init; }

    /// <summary>How often an installed table is checked for host-firewall reload removal.</summary>
    internal TimeSpan VerificationInterval { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>How often live authenticated exemptions are refreshed before their timeout expires.</summary>
    internal TimeSpan TrustedRefreshInterval { get; init; } = TimeSpan.FromMinutes(10);

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(Limits);
        Limits.Validate();
        if (VerificationInterval <= TimeSpan.Zero || VerificationInterval > TimeSpan.FromDays(1))
            throw new ArgumentOutOfRangeException(nameof(VerificationInterval), "must be positive and at most one day.");
        if (TrustedRefreshInterval <= TimeSpan.Zero || TrustedRefreshInterval > TimeSpan.FromDays(30))
            throw new ArgumentOutOfRangeException(nameof(TrustedRefreshInterval), "must be positive and at most 30 days.");
        if (TrustedRefreshInterval >= Limits.TrustedEntryTimeout)
            throw new ArgumentOutOfRangeException(nameof(TrustedRefreshInterval), "must be shorter than the trusted entry timeout.");
    }
}
