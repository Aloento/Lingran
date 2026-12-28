namespace TsubasaSharp.Config;

/// <summary>
/// Product defaults. These are ONLY defaults used when a field is omitted and
/// for constructing new objects; validation never requires a default port or
/// bind value. Any valid port or loopback address is accepted.
/// </summary>
public static class ConfigDefaults
{
    /// <summary>The only schema version accepted by this library (v1).</summary>
    public const int SchemaVersion = 1;

    /// <summary>Default local HTTP/SOCKS proxy loopback address.</summary>
    public const string LocalProxyBind = "127.0.0.1";

    /// <summary>Default local proxy port (product default only).</summary>
    public const int LocalProxyPort = 7890;

    /// <summary>Default LAN share loopback address.</summary>
    public const string LanShareBind = "127.0.0.1";

    /// <summary>Default LAN share port (product default only).</summary>
    public const int LanSharePort = 7891;

    /// <summary>Default maximum concurrent LAN share connections.</summary>
    public const int LanShareMaxConnections = 64;

    /// <summary>Effective port for a DoT upstream when its optional port is omitted.</summary>
    public const int DotPort = 853;

    /// <summary>Effective port for a UDP/TCP DNS upstream when its optional port is omitted.</summary>
    public const int DnsPort = 53;
}

/// <summary>
/// Explicit parser and schema limits. They bound resource use of this pure
/// configuration layer and are not networking or provider limits.
/// </summary>
public static class ConfigLimits
{
    public const int MaxDocumentBytes = 262_144;
    public const int MaxJsonDepth = 32;
    public const int MaxStringLength = 1024;
    public const int MaxUrlLength = 2048;
    public const int MaxPathLength = 1024;
    public const int MaxIdLength = 64;
    public const int MaxHostnameLength = 253;
    public const int MaxSecretNameLength = 256;
    public const int MaxDomains = 32;
    public const int MaxListeners = 8;
    public const int MaxNodes = 256;
    public const int MaxPools = 64;
    public const int MaxPoolMembers = 64;
    public const int MaxRuleSetReferences = 64;
    public const int MaxPolicyRules = 128;
    public const int MaxRuleMatchValues = 64;
    public const int MaxDnsPools = 16;
    public const int MaxDnsUpstreams = 8;
    public const int MaxFakeIpPrefixes = 8;
    public const int MaxTunRoutes = 128;
    public const int MaxAllowedSources = 32;
    public const int MaxHttpLaneAllowRules = 32;
    public const int MaxHttpLaneAllowPorts = 64;
    public const int MinLanShareConnections = 1;
    public const int MaxLanShareConnections = 4096;
    public const long MinLanShareBytesPerSecond = 1;
    public const long MaxLanShareBytesPerSecond = 1_000_000_000;
}
