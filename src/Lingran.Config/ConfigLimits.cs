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

    /// <summary>Effective port for a DoT upstream when its optional port is omitted.</summary>
    public const int DotPort = 853;

    /// <summary>Effective port for a UDP/TCP DNS upstream when its optional port is omitted.</summary>
    public const int DnsPort = 53;

    /// <summary>Default per-stream QUIC receive window for QUIC-STREAM/1 (16 MiB).</summary>
    public const int QuicStreamStreamReceiveWindowBytes = 16 * 1024 * 1024;

    /// <summary>Default per-stream QUIC receive buffer for QUIC-STREAM/1 (64 KiB).</summary>
    public const int QuicStreamStreamReceiveBufferBytes = 64 * 1024;

    /// <summary>Default T1/TLS-TCP per-flow receive window (4 MiB). Applies only when T1 is selected (tlsTcpV1 or tcpFallback).</summary>
    public const int TlsTcpFlowWindowBytes = 4 * 1024 * 1024;

    /// <summary>Default QUIC connection flow-control window for QUIC-STREAM/1 (64 MiB).</summary>
    public const int QuicStreamConnectionFlowControlWindowBytes = 64 * 1024 * 1024;

    /// <summary>Default QUIC receive-window budget across concurrent sessions (256 MiB).</summary>
    public const long QuicStreamReceiveWindowBudgetBytes = 256L * 1024 * 1024;

    /// <summary>Default BBR sender inflight-guard gain for plain legacyV0 QUIC-STREAM/1 flows (1.5).</summary>
    public const double QuicStreamBbrInflightGain = 1.5;

    /// <summary>Smallest explicit BBR sender inflight-guard gain (1.0).</summary>
    public const double MinQuicStreamBbrInflightGain = 1.0;

    /// <summary>Largest explicit BBR sender inflight-guard gain (2.0).</summary>
    public const double MaxQuicStreamBbrInflightGain = 2.0;

    /// <summary>Default maximum concurrently admitted QUIC-STREAM/1 sessions.</summary>
    public const int QuicStreamMaxConcurrentSessions = 4;

    /// <summary>Default maximum concurrent QUIC-STREAM/1 TCP flows per connection.</summary>
    public const int QuicStreamMaxConcurrentFlowsPerConnection = 64;

    /// <summary>Default maximum concurrent QUIC-STREAM/1 TCP flows across the listener.</summary>
    public const int QuicStreamMaxConcurrentFlows = 64;

    /// <summary>Default requested receive buffer for each connected QUIC-STREAM/1 UDP exit socket (4 MiB).</summary>
    public const int UdpExitSocketReceiveBufferBytes = 4 * 1024 * 1024;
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
    public const int MaxExitAllowRules = 32;
    public const int MaxExitAllowPorts = 64;
    public const int MaxL3AllowRules = 256;
    public const int MaxL3AllowPorts = 64;
    public const int MaxL3Routes = 128;
    public const int MinQuicStreamReceiveWindowBytes = 1 * 1024 * 1024;
    public const int MaxQuicStreamReceiveWindowBytes = 64 * 1024 * 1024;
    public const int MinQuicStreamReceiveBufferBytes = 4 * 1024;
    public const int MaxQuicStreamReceiveBufferBytes = 1 * 1024 * 1024;
    public const int MinTlsTcpFlowWindowBytes = 4 * 1024;
    public const int MaxTlsTcpFlowWindowBytes = 16 * 1024 * 1024;
    public const int MinQuicStreamConnectionFlowControlWindowBytes = 4 * 1024;
    public const int MaxQuicStreamConnectionFlowControlWindowBytes = 256 * 1024 * 1024;
    public const long MinQuicStreamReceiveWindowBudgetBytes = 64L * 1024 * 1024;
    public const long MaxQuicStreamReceiveWindowBudgetBytes = long.MaxValue / 2;
    public const int MinQuicStreamConcurrentSessions = 1;
    public const int MaxQuicStreamConcurrentSessions = 32;
    public const int MinQuicStreamFlowsPerConnection = 1;
    public const int MaxQuicStreamFlowsPerConnection = 256;
    public const int MinQuicStreamFlows = 1;
    public const int MaxQuicStreamFlows = 4096;
    public const int MinUdpExitSocketReceiveBufferBytes = 64 * 1024;
    public const int MaxUdpExitSocketReceiveBufferBytes = 16 * 1024 * 1024;
    public const int MinLanShareConnections = 1;
    public const int MaxLanShareConnections = 4096;
    public const long MinLanShareBytesPerSecond = 1;
    public const long MaxLanShareBytesPerSecond = 1_000_000_000;
}
