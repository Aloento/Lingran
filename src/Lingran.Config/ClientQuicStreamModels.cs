namespace Lingran.Config;

/// <summary>Optional client-only wire-look profile layered on the HTTP/3 exit carrier.</summary>
public enum QuicStreamLookProfile
{
    /// <summary>No look emulation: the platform HTTP/3 client uses its normal TLS/QUIC stack.</summary>
    Default = 0,

    /// <summary>Managed client-only U2 look profile for the HTTP/3 exit carrier.</summary>
    U2Look = 1,
}

/// <summary>
/// Tuning for the client carrier policy. The default profile is StreamCore with raw FastTCP and
/// TLS-TCP fallback enabled; tlsTcp selects TLS-TCP only; http3Exit is the explicit HTTP/3 cover
/// profile with no speed/data-plane role. Trust anchors are supplied by the operator with the
/// CLI --trust-root file and are never stored in config.
/// </summary>
public sealed record ClientQuicStreamConfig
{
    /// <summary>Carrier profile used for every configured node. Omitted in JSON means <see cref="QuicStreamProfile.StreamCore"/>.</summary>
    public QuicStreamProfile Profile { get; init; } = QuicStreamProfile.StreamCore;

    /// <summary>
    /// TLS 1.3 backend for <see cref="QuicStreamProfile.StreamCore"/> only. Omitted means <see cref="QuicStreamTlsBackend.Auto"/>
    /// (native SslStream where TLS 1.3 is supported, portable pure C# TLS 1.3 on Windows 10). A non-Auto value is rejected
    /// for every other profile.
    /// </summary>
    public QuicStreamTlsBackend TlsBackend { get; init; } = QuicStreamTlsBackend.Auto;

    /// <summary>Optional client-only wire-look profile. Omitted in JSON means <see cref="QuicStreamLookProfile.Default"/>; <c>u2Look</c> requires <see cref="QuicStreamProfile.Http3Exit"/>.</summary>
    public QuicStreamLookProfile LookProfile { get; init; } = QuicStreamLookProfile.Default;

    /// <summary>TLS-TCP per-flow receive window in 4 KiB..16 MiB. Defaults to 4 MiB. Used by tlsTcp or streamCore with TCP fallback.</summary>
    public int TlsTcpFlowWindowBytes { get; init; } = ConfigDefaults.TlsTcpFlowWindowBytes;

    /// <summary>
    /// TCP fallback policy. Null (omitted) enables the TLS-TCP fallback by default for
    /// <see cref="QuicStreamProfile.StreamCore"/> and leaves it disabled for the other profiles.
    /// False disables the fallback explicitly (UDP-only StreamCore); true is only valid for
    /// StreamCore. Fallback is used only when UDP is unavailable or loses connectivity, with
    /// bounded recovery probes; established flows are never migrated and an Open failure is never
    /// replayed automatically.
    /// </summary>
    public bool? TcpFallback { get; init; }

    /// <summary>Whether TLS-TCP fallback is enabled for this configuration.</summary>
    public bool TcpFallbackEnabled => Profile == QuicStreamProfile.StreamCore && (TcpFallback ?? true);

    /// <summary>Raw-packet FastTCP settings. Null uses the automatic defaults; a configured block overrides individual fields. Legacy raw-only mode requires tcpFallback=false and no fastTcpFallback value.</summary>
    public ClientFastTcpRawConfig? FastTcpRaw { get; init; }

    /// <summary>
    /// FastTCP middle-tier switch. Null (omitted) enables the three-tier StreamCore → FastTCP(raw)
    /// → TLS-TCP chain by default when tcpFallback is enabled; a configured raw block with
    /// tcpFallback=false and no fastTcpFallback value keeps the legacy raw-only mode. True enables
    /// the three-tier chain for <see cref="QuicStreamProfile.StreamCore"/> with tcpFallback
    /// enabled. False is the kill switch that bypasses the raw FastTCP tier while retaining the validated
    /// raw block: the client then behaves as if only the ordinary StreamCore/TLS-TCP choices were
    /// configured (StreamCore → TLS-TCP when tcpFallback is enabled, otherwise StreamCore only).
    /// </summary>
    public bool? FastTcpFallback { get; init; }

    /// <summary>Three-tier StreamCore → FastTCP → TLS-TCP fallback is enabled (the default for StreamCore with TLS-TCP fallback).</summary>
    public bool FastTcpFallbackEnabled => Profile == QuicStreamProfile.StreamCore
        && FastTcpFallback != false && TcpFallbackEnabled;

    /// <summary>Legacy raw-only mode: raw FastTCP is the single carrier and no TLS-TCP fallback is configured.</summary>
    public bool FastTcpRawOnlyEnabled => Profile == QuicStreamProfile.StreamCore && FastTcpRaw is not null
        && FastTcpFallback is null && TcpFallback == false;

    /// <summary>
    /// Explicit opt-in quality-triggered fallback monitor. Null (omitted) keeps the previous behavior:
    /// carriers switch only when the active carrier leaves Connected. Setting this block enables measured
    /// loss/goodput hysteresis for StreamCore with TCP fallback enabled (the default StreamCore → TLS-TCP
    /// composition or the explicit three-tier StreamCore → FastTCP raw → TLS-TCP composition). It never
    /// enables raw FastTCP by itself and has no effect on other profiles.
    /// </summary>
    public ClientQualityFallbackConfig? QualityFallback { get; init; }

    /// <summary>Effective raw FastTCP settings: the configured block or automatic defaults.</summary>
    public ClientFastTcpRawConfig EffectiveFastTcpRaw => FastTcpRaw ?? new ClientFastTcpRawConfig();

    public bool Equals(ClientQuicStreamConfig? other) =>
        other is not null
        && Profile == other.Profile
        && TlsBackend == other.TlsBackend
        && LookProfile == other.LookProfile
        && TlsTcpFlowWindowBytes == other.TlsTcpFlowWindowBytes
        && TcpFallback == other.TcpFallback
        && FastTcpRaw == other.FastTcpRaw
        && FastTcpFallback == other.FastTcpFallback
        && QualityFallback == other.QualityFallback;

    public override int GetHashCode() => HashCode.Combine(Profile, TlsBackend, LookProfile, TlsTcpFlowWindowBytes, TcpFallback, FastTcpRaw, FastTcpFallback, QualityFallback);
}

/// <summary>
/// Explicit opt-in quality-triggered fallback thresholds. Presence of the <c>qualityFallback</c> block in
/// JSON is the opt-in: a window is degraded when the smoothed loss EWMA is at or above
/// <see cref="LossThreshold"/> AND either the smoothed delivery rate is at or below
/// <see cref="MinDeliveryMbps"/> or the smoothed goodput is at or below <see cref="MinGoodputMbps"/>.
/// Only new flows are affected; established flows are never migrated and every carrier still enforces
/// its own policy, authentication, allow-list and SSRF checks.
/// </summary>
public sealed record ClientQualityFallbackConfig
{
    /// <summary>Measurement window length in milliseconds (100..60000, default 1000).</summary>
    public int WindowMs { get; init; } = 1000;
    /// <summary>Smoothed packet-loss EWMA at or above which the loss condition is met (0..1, default 0.10).</summary>
    public double LossThreshold { get; init; } = 0.10;
    /// <summary>Smoothed application goodput floor in Mbps (default 2.0).</summary>
    public double MinGoodputMbps { get; init; } = 2.0;
    /// <summary>Smoothed wire delivery rate floor in Mbps (default 1.0).</summary>
    public double MinDeliveryMbps { get; init; } = 1.0;
    /// <summary>EWMA smoothing factor per active window in (0, 1] (default 0.35).</summary>
    public double EwmaAlpha { get; init; } = 0.35;
    /// <summary>Consecutive degraded active windows required to demote the active tier (1..100, default 3).</summary>
    public int DegradedWindows { get; init; } = 3;
    /// <summary>Consecutive healthy active windows required to finish a recovery trial (1..100, default 3).</summary>
    public int HealthyWindows { get; init; } = 3;
    /// <summary>Cooldown before the first recovery trial of a demoted tier in seconds (1..86400, default 30).</summary>
    public int InitialCooldownSeconds { get; init; } = 30;
    /// <summary>Multiplier applied to the cooldown after a trial still degrades (1..10, default 2.0).</summary>
    public double CooldownBackoffMultiplier { get; init; } = 2.0;
    /// <summary>Upper bound for the quality recovery cooldown in seconds (default 300).</summary>
    public int MaxCooldownSeconds { get; init; } = 300;
}

/// <summary>Raw FastTCP protocol tuning profiles. LossyWan is the default for both peers.</summary>
public enum FastTcpRawProtocolProfile
{
    /// <summary>Original raw FastTCP protocol defaults (Fate, initial rate 50 Mbps, mid-loss base parity cap 3).</summary>
    Default = 0,

    /// <summary>Lossy/high-RTT WAN profile: BBR rate control, initial pacing 100 Mbps, failure target 0.02, initial loss estimate 0.05, loss EWMA alpha 0.10 and mid-loss base-row cap 20 (clamped to AdaptiveMaxBaseParityRows).</summary>
    LossyWan = 1,
}

/// <summary>Raw-packet FastTCP client configuration (Linux TUN or WinDivert). Omitted values are derived at runtime; Windows uses the bundled WinDivert 2.2.2 x64 supply by default.</summary>
public sealed record ClientFastTcpRawConfig
{
    /// <summary>Default HTTPS bootstrap route on the cover front door.</summary>
    public const string DefaultBootstrapPath = "/api/fasttcp/bootstrap";

    /// <summary>HTTPS base URI of the real Kestrel cover front door used for Bearer bootstrap-token requests. Null derives https://&lt;node endpoint host[:port]&gt;/ from the node endpoint authority.</summary>
    public Uri? CoverBaseUri { get; init; }

    /// <summary>Client-side source IP address used by raw packets (same address family as ServerAddress). Empty selects the route source address.</summary>
    public string LocalAddress { get; init; } = string.Empty;

    /// <summary>Server-side raw FastTCP IP address. Empty resolves the node endpoint host.</summary>
    public string ServerAddress { get; init; } = string.Empty;

    /// <summary>
    /// Optional raw FastTCP destination port (1..65535). Omitted uses the node endpoint port plus one
    /// for the default three-tier chain (or the node endpoint port in legacy raw-only mode). The
    /// dedicated port keeps the raw FastTCP listener separate from the kernel TLS-TCP listener.
    /// </summary>
    public int? ServerPort { get; init; }

    /// <summary>Linux TUN interface name. Null auto-detects an existing TUN interface on Linux.</summary>
    public string? LinuxTunInterface { get; init; }

    /// <summary>Optional explicit WinDivert.dll path or directory containing it. When omitted on Windows, the bundled WinDivert 2.2.2 x64 supply is located beside the application.</summary>
    public string? WinDivertDllPath { get; init; }

    /// <summary>Optional explicit WinDivert network-layer filter. When omitted on Windows, a narrow filter is derived from localAddress, serverAddress and the raw server port.</summary>
    public string? WinDivertFilter { get; init; }

    /// <summary>Validate the bundled or configured WinDivert 2.2.2 hashes and driver signature before loading (default true).</summary>
    public bool ValidateOfficialWinDivertSupply { get; init; } = true;

    /// <summary>WinDivert receive queue capacity (1..65536).</summary>
    public int WinDivertQueueCapacity { get; init; } = 1024;

    /// <summary>Native provider receive batch size (1..4096).</summary>
    public int ReceiveBatchSize { get; init; } = 32;

    /// <summary>Native provider poll interval in milliseconds (1..60000).</summary>
    public int PollMilliseconds { get; init; } = 50;

    /// <summary>Environment variable name holding the base64/base64url/hex FastTCP admission key (at least 16 bytes; never stored in config). Empty uses LINGRAN_FASTTCP_ADMISSION_KEY.</summary>
    public string AdmissionKeyEnv { get; init; } = string.Empty;

    /// <summary>Effective environment variable name for the admission key.</summary>
    public string EffectiveAdmissionKeyEnv => string.IsNullOrWhiteSpace(AdmissionKeyEnv)
        ? ConfigDefaults.FastTcpRawAdmissionKeyEnvironment : AdmissionKeyEnv;

    /// <summary>Absolute bootstrap route on the cover front door.</summary>
    public string BootstrapPath { get; init; } = DefaultBootstrapPath;

    /// <summary>Path MTU used by the raw FastTCP appearance carrier (576..65535, default 1500).</summary>
    public int MtuBytes { get; init; } = 1500;

    /// <summary>Offer TCP timestamps on the raw FastTCP carrier (IPv6 record-look symbol budget becomes 1396).</summary>
    public bool EnableTcpTimestamps { get; init; }

    /// <summary>Protocol tuning profile; lossyWan is the default and requires the matching server-side raw profile. Use default for the original tuning.</summary>
    public FastTcpRawProtocolProfile ProtocolProfile { get; init; } = FastTcpRawProtocolProfile.LossyWan;
}
