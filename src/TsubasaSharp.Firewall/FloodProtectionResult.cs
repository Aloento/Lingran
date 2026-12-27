namespace TsubasaSharp.Firewall;

/// <summary>Outcome of attempting to install the Linux nftables anti-flood table.</summary>
public enum FloodProtectionOutcome
{
    /// <summary>The table was installed and the protection object is active.</summary>
    Active,
    /// <summary>The host is not Linux, so no nftables table was attempted.</summary>
    UnsupportedPlatform,
    /// <summary>The process does not hold CAP_NET_ADMIN, so no nftables table was attempted.</summary>
    MissingCapability,
    /// <summary>The nft command is missing or cannot report its version.</summary>
    NftUnavailable,
    /// <summary>A table with the server's name exists without our ownership marker; it was left untouched.</summary>
    ForeignTable,
    /// <summary>nft could not list or install the table; the server continues without protection.</summary>
    InstallFailed,
}

/// <summary>Result of <see cref="NftFloodProtection.Start"/>; an inactive outcome means the caller should continue without changing its host firewall.</summary>
public sealed record FloodProtectionResult(FloodProtectionOutcome Outcome, NftFloodProtection? Protection, string Detail)
{
    /// <summary>True only when a protection instance was installed and must be disposed with the server.</summary>
    public bool IsActive => Outcome == FloodProtectionOutcome.Active && Protection is not null;
}
