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

    public bool Equals(ClientQuicStreamConfig? other) =>
        other is not null
        && Profile == other.Profile
        && TlsBackend == other.TlsBackend
        && LookProfile == other.LookProfile
        && TlsTcpFlowWindowBytes == other.TlsTcpFlowWindowBytes
        && TcpFallback == other.TcpFallback;

    public override int GetHashCode() => HashCode.Combine(Profile, TlsBackend, LookProfile, TlsTcpFlowWindowBytes, TcpFallback);
}
