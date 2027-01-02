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
/// Tuning for the client carrier policy. The default profile is StreamCoreV1 with T1/TLS-TCP
/// fallback enabled; tlsTcpV1 selects T1 only; http3Exit is the explicit opt-in HTTP/3 cover
/// profile with no speed/data-plane role. Trust anchors are supplied by the operator with the
/// CLI --trust-root file and are never stored in config.
/// </summary>
public sealed record ClientQuicStreamConfig
{
    /// <summary>Carrier profile used for every configured node. Omitted in JSON means <see cref="QuicStreamProfile.StreamCoreV1"/>.</summary>
    public QuicStreamProfile Profile { get; init; } = QuicStreamProfile.StreamCoreV1;

    /// <summary>
    /// TLS 1.3 backend for <see cref="QuicStreamProfile.StreamCoreV1"/> only. Omitted means <see cref="QuicStreamTlsBackend.Auto"/>
    /// (native SslStream where TLS 1.3 is supported, portable pure C# TLS 1.3 on Windows 10). A non-Auto value is rejected
    /// for every other profile.
    /// </summary>
    public QuicStreamTlsBackend TlsBackend { get; init; } = QuicStreamTlsBackend.Auto;

    /// <summary>Optional client-only wire-look profile. Omitted in JSON means <see cref="QuicStreamLookProfile.Default"/>; <c>u2Look</c> requires <see cref="QuicStreamProfile.Http3Exit"/>.</summary>
    public QuicStreamLookProfile LookProfile { get; init; } = QuicStreamLookProfile.Default;

    /// <summary>T1/TLS-TCP per-flow receive window in 4 KiB..16 MiB. Defaults to 4 MiB. Used by tlsTcpV1 or streamCoreV1 with TCP fallback.</summary>
    public int TlsTcpFlowWindowBytes { get; init; } = ConfigDefaults.TlsTcpFlowWindowBytes;

    /// <summary>
    /// TCP fallback policy. Null (omitted) enables the T1/TLS-TCP fallback by default for
    /// <see cref="QuicStreamProfile.StreamCoreV1"/> and leaves it disabled for the other profiles.
    /// False disables the fallback explicitly (UDP-only StreamCoreV1); true is only valid for
    /// StreamCoreV1. Fallback is used only when UDP is unavailable or loses connectivity, with
    /// bounded recovery probes; established flows are never migrated and an Open failure is never
    /// replayed automatically.
    /// </summary>
    public bool? TcpFallback { get; init; }

    /// <summary>Whether T1/TLS-TCP fallback is enabled for this configuration.</summary>
    public bool TcpFallbackEnabled => Profile == QuicStreamProfile.StreamCoreV1 && (TcpFallback ?? true);

    /// <summary>Explicit opt-in raw-packet FastTCP client configuration. Null keeps the existing UDP/T1 carriers; when set the profile is raw-only and requires tcpFallback=false.</summary>
    public ClientFastTcpRawConfig? FastTcpRaw { get; init; }

    /// <summary>
    /// Opt-in three-tier fallback switch. Null (omitted) keeps legacy semantics: a configured
    /// <see cref="FastTcpRaw"/> is raw-only and requires tcpFallback=false. True enables
    /// StreamCoreV1 → FastTCP(raw) → T1 for <see cref="QuicStreamProfile.StreamCoreV1"/> with
    /// tcpFallback enabled; requires a distinct <see cref="ClientFastTcpRawConfig.ServerPort"/>.
    /// False is the kill switch that bypasses the raw FastTCP tier while retaining the validated
    /// raw block: the client then behaves as if only the ordinary StreamCoreV1/T1 choices were
    /// configured (StreamCoreV1 → T1 when tcpFallback is enabled, otherwise StreamCoreV1 only).
    /// </summary>
    public bool? FastTcpFallback { get; init; }

    /// <summary>Three-tier StreamCoreV1 → FastTCP → T1 fallback is explicitly enabled.</summary>
    public bool FastTcpFallbackEnabled => Profile == QuicStreamProfile.StreamCoreV1 && FastTcpRaw is not null
        && FastTcpFallback == true && TcpFallbackEnabled;

    /// <summary>Legacy raw-only mode: raw FastTCP is the single carrier and no T1 fallback is configured.</summary>
    public bool FastTcpRawOnlyEnabled => Profile == QuicStreamProfile.StreamCoreV1 && FastTcpRaw is not null
        && FastTcpFallback is null && TcpFallback == false;

    public bool Equals(ClientQuicStreamConfig? other) =>
        other is not null
        && Profile == other.Profile
        && TlsBackend == other.TlsBackend
        && LookProfile == other.LookProfile
        && TlsTcpFlowWindowBytes == other.TlsTcpFlowWindowBytes
        && TcpFallback == other.TcpFallback
        && FastTcpRaw == other.FastTcpRaw
        && FastTcpFallback == other.FastTcpFallback;

    public override int GetHashCode() => HashCode.Combine(Profile, TlsBackend, LookProfile, TlsTcpFlowWindowBytes, TcpFallback, FastTcpRaw, FastTcpFallback);
}

/// <summary>Explicit opt-in raw FastTCP protocol tuning profiles. Default preserves the existing product defaults.</summary>
public enum FastTcpRawProtocolProfile
{
    /// <summary>Existing raw FastTCP protocol defaults (Fate, initial rate 50 Mbps, mid-loss base parity cap 3).</summary>
    Default = 0,

    /// <summary>Lossy/high-RTT WAN opt-in: BBR rate control, initial pacing 100 Mbps, failure target 0.02, initial loss estimate 0.05, loss EWMA alpha 0.10 and mid-loss base-row cap 20 (clamped to AdaptiveMaxBaseParityRows).</summary>
    LossyWan = 1,
}

/// <summary>Explicit opt-in raw-packet FastTCP client configuration (Linux TUN or WinDivert; Windows uses the bundled WinDivert 2.2.2 supply by default).</summary>
public sealed record ClientFastTcpRawConfig
{
    /// <summary>Default HTTPS bootstrap route on the cover front door.</summary>
    public const string DefaultBootstrapPath = "/api/fasttcp/bootstrap";

    /// <summary>HTTPS base URI of the real Kestrel cover front door used for Bearer bootstrap-token requests.</summary>
    public Uri CoverBaseUri { get; init; } = null!;

    /// <summary>Client-side source IP address used by raw packets (same address family as ServerAddress).</summary>
    public string LocalAddress { get; init; } = string.Empty;

    /// <summary>Server-side raw FastTCP IP address (an IP literal; the port comes from the node endpoint).</summary>
    public string ServerAddress { get; init; } = string.Empty;

    /// <summary>
    /// Optional raw FastTCP destination port (1..65535). Omitted uses the node endpoint port (legacy
    /// raw-only mode). Three-tier fallback requires an explicit port distinct from the node/T1 port so
    /// the raw FastTCP listener and the kernel T1 listener can coexist on one server.
    /// </summary>
    public int? ServerPort { get; init; }

    /// <summary>Existing Linux TUN interface name; required when this configuration runs on Linux.</summary>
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

    /// <summary>Environment variable name holding the base64/base64url/hex FastTCP admission key (at least 16 bytes; never stored in config).</summary>
    public string AdmissionKeyEnv { get; init; } = string.Empty;

    /// <summary>Absolute bootstrap route on the cover front door.</summary>
    public string BootstrapPath { get; init; } = DefaultBootstrapPath;

    /// <summary>Path MTU used by the raw FastTCP appearance carrier (576..65535, default 1500).</summary>
    public int MtuBytes { get; init; } = 1500;

    /// <summary>Offer TCP timestamps on the raw FastTCP carrier (IPv6 record-look symbol budget becomes 1396).</summary>
    public bool EnableTcpTimestamps { get; init; }

    /// <summary>Explicit opt-in protocol tuning profile. Default preserves existing behavior; lossyWan requires the matching server-side raw profile. Unknown values are rejected.</summary>
    public FastTcpRawProtocolProfile ProtocolProfile { get; init; } = FastTcpRawProtocolProfile.Default;
}
