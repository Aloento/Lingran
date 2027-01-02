namespace Lingran.Config;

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

    /// <summary>Default TLS-TCP per-flow receive window (4 MiB). Applies only when TLS-TCP is selected (tlsTcp or tcpFallback).</summary>
    public const int TlsTcpFlowWindowBytes = 4 * 1024 * 1024;

    /// <summary>Default QUIC receive-window budget across concurrent sessions (256 MiB).</summary>
    public const long QuicStreamReceiveWindowBudgetBytes = 256L * 1024 * 1024;

    /// <summary>Default maximum concurrently admitted sessions.</summary>
    public const int QuicStreamMaxConcurrentSessions = 4;

    /// <summary>Default maximum concurrent TCP flows per connection.</summary>
    public const int QuicStreamMaxConcurrentFlowsPerConnection = 64;

    /// <summary>Default maximum concurrent TCP flows across the listener.</summary>
    public const int QuicStreamMaxConcurrentFlows = 64;

    /// <summary>Environment variable that holds the shared FastTCP admission key when no explicit environment name is configured.</summary>
    public const string FastTcpRawAdmissionKeyEnvironment = "LINGRAN_FASTTCP_ADMISSION_KEY";

    /// <summary>Offset added to the StreamCore/TLS-TCP service port for the default dedicated FastTCP raw listener port.</summary>
    public const int FastTcpRawDefaultPortOffset = 1;

    /// <summary>Default TUN interface MTU (leaves headroom for native FastTCP datagram encapsulation).</summary>
    public const int TunMtu = 1400;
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
    public const int MinTunMtu = 1280;
    public const int MaxTunMtu = 1500;
    public const int MaxAllowedSources = 32;
    public const int MaxExitAllowRules = 32;
    public const int MaxExitAllowPorts = 64;
    public const int MinTlsTcpFlowWindowBytes = 4 * 1024;
    public const int MaxTlsTcpFlowWindowBytes = 16 * 1024 * 1024;
    public const long MinQuicStreamReceiveWindowBudgetBytes = 64L * 1024 * 1024;
    public const long MaxQuicStreamReceiveWindowBudgetBytes = long.MaxValue / 2;
    public const int MinQuicStreamConcurrentSessions = 1;
    public const int MaxQuicStreamConcurrentSessions = 32;
    public const int MinQuicStreamFlowsPerConnection = 1;
    public const int MaxQuicStreamFlowsPerConnection = 256;
    public const int MinQuicStreamFlows = 1;
    public const int MaxQuicStreamFlows = 4096;
}
