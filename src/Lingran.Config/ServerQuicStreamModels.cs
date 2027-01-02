using System.Collections.Immutable;

namespace Lingran.Config;

/// <summary>TLS 1.3 backend selection for the StreamCoreV1 carrier (never negotiates a version below TLS 1.3).</summary>
public enum QuicStreamTlsBackend
{
    /// <summary>Native SslStream where the platform supports TLS 1.3; portable pure C# TLS 1.3 on Windows 10.</summary>
    Auto = 0,
    /// <summary>Require the platform SslStream provider; fails closed when the platform has no TLS 1.3.</summary>
    Platform = 1,
    /// <summary>Require the portable pure C# TLS 1.3 backend (BouncyCastle, explicit roots, no system trust).</summary>
    Portable = 2,
}

/// <summary>Wire/carrier profile selected for the quicStream configuration section.</summary>
public enum QuicStreamProfile
{
    /// <summary>HTTP/3 exit profile layered on the public cover endpoint (ALPN <c>h3</c>, standard HTTP/3 requests). Opt-in cover/anti-detection only; never the default data-plane candidate.</summary>
    Http3Exit = 1,

    /// <summary>
    /// Default StreamCoreV1 UDP carrier: one independent StreamCore transport session per
    /// proxied TCP flow, carrying TLS 1.3 inside the StreamCore byte stream (ALPN
    /// <c>ts1-streamcore/1</c>, TS1Q admission inside TLS; no mux, no HTTP/3 cover, and no QUIC
    /// UDP exit or DATAGRAM). With <see cref="TcpFallbackEnabled"/> a T1/TLS-TCP fallback listener
    /// shares the same bind IP, numeric port, certificate, token store and allowlist.
    /// </summary>
    StreamCoreV1 = 2,

    /// <summary>
    /// Explicit T1 carrier profile: standard platform TLS 1.3 over a real TCP connection
    /// (ALPN <c>ts1-tls-tcp/1</c>) carrying TS1Q admission and length-framed, credit-windowed
    /// multiplexed TCP exit flows. TCP only; UDP exits are fail-closed.
    /// </summary>
    TlsTcpV1 = 3,
}

/// <summary>
/// Exit listener configuration for the two supported product carriers: StreamCoreV1 (default
/// UDP primary with optional T1/TLS-TCP fallback on the same numeric port) and T1/TLS-TCP
/// (TCP only). Http3Exit is the explicit opt-in HTTP/3 cover profile. The section requires a
/// real bearer token store plus an explicit numeric TCP destination allowlist.
/// </summary>
public sealed record ServerQuicStreamConfig
{
    /// <summary>Carrier profile. Omitted in JSON means <see cref="QuicStreamProfile.StreamCoreV1"/>.</summary>
    public QuicStreamProfile Profile { get; init; } = QuicStreamProfile.StreamCoreV1;

    /// <summary>
    /// TLS 1.3 backend for <see cref="QuicStreamProfile.StreamCoreV1"/> only. Omitted means <see cref="QuicStreamTlsBackend.Auto"/>.
    /// A non-Auto value is rejected for every other profile.
    /// </summary>
    public QuicStreamTlsBackend TlsBackend { get; init; } = QuicStreamTlsBackend.Auto;

    /// <summary>
    /// TCP fallback policy. Null (omitted) enables the T1/TLS-TCP fallback listener by default for
    /// <see cref="QuicStreamProfile.StreamCoreV1"/> and leaves it disabled for the other profiles.
    /// False disables the fallback listener explicitly; true is only valid for StreamCoreV1.
    /// </summary>
    public bool? TcpFallback { get; init; }

    /// <summary>Whether the T1/TLS-TCP fallback listener is enabled for this configuration.</summary>
    public bool TcpFallbackEnabled => Profile == QuicStreamProfile.StreamCoreV1 && (TcpFallback ?? true);

    /// <summary>IP literal to bind the listener on.</summary>
    public required string Bind { get; init; }

    /// <summary>Numeric port of the listener, 1..65535. StreamCoreV1 with TCP fallback binds UDP and TCP on this same port.</summary>
    public required int Port { get; init; }

    /// <summary>Absolute path of the host-local bearer token store directory.</summary>
    public required string TokenStoreDirectory { get; init; }

    /// <summary>Destination CIDR and TCP port allow rules. An empty list is invalid.</summary>
    public ImmutableArray<ExitAllowRuleConfig> Allow { get; init; } = [];

    /// <summary>T1/TLS-TCP per-flow credit window in 4 KiB..16 MiB. Defaults to 4 MiB. Used by tlsTcpV1 or streamCoreV1 with TCP fallback; bounded by ReceiveWindowBudgetBytes across concurrent flows.</summary>
    public int TlsTcpFlowWindowBytes { get; init; } = ConfigDefaults.TlsTcpFlowWindowBytes;

    /// <summary>Receive-window budget across concurrent sessions, 64 MiB..long.MaxValue/2. Defaults to 256 MiB.</summary>
    public long ReceiveWindowBudgetBytes { get; init; } = ConfigDefaults.QuicStreamReceiveWindowBudgetBytes;

    /// <summary>Maximum concurrently admitted sessions, 1..32. Defaults to 4.</summary>
    public int MaxConcurrentSessions { get; init; } = ConfigDefaults.QuicStreamMaxConcurrentSessions;

    /// <summary>Maximum concurrent TCP flows per connection, 1..256. Defaults to 64.</summary>
    public int MaxConcurrentFlowsPerConnection { get; init; } = ConfigDefaults.QuicStreamMaxConcurrentFlowsPerConnection;

    /// <summary>Maximum concurrent TCP flows across the listener, 1..4096 (StreamCoreV1/V1 carrier at most 1024). Defaults to 64.</summary>
    public int MaxConcurrentFlows { get; init; } = ConfigDefaults.QuicStreamMaxConcurrentFlows;

    /// <summary>FastTCP raw listener settings. Null enables the automatic default listener for streamCoreV1; a configured block overrides individual fields, and Enabled=false disables the raw listener.</summary>
    public ServerFastTcpRawConfig? FastTcpRaw { get; init; }

    /// <summary>Effective raw FastTCP settings: the configured block or automatic defaults.</summary>
    public ServerFastTcpRawConfig EffectiveFastTcpRaw => FastTcpRaw ?? new ServerFastTcpRawConfig();

    /// <summary>Whether the streamCoreV1 configuration requests the raw FastTCP listener (enabled by default).</summary>
    public bool FastTcpRawEnabled => Profile == QuicStreamProfile.StreamCoreV1 && (FastTcpRaw?.Enabled ?? true);

    public bool Equals(ServerQuicStreamConfig? other) =>
        other is not null
        && Profile == other.Profile
        && TlsBackend == other.TlsBackend
        && TcpFallback == other.TcpFallback
        && string.Equals(Bind, other.Bind, StringComparison.Ordinal)
        && Port == other.Port
        && string.Equals(TokenStoreDirectory, other.TokenStoreDirectory, StringComparison.Ordinal)
        && ConfigModelEquality.SequenceEqual(Allow, other.Allow)
        && TlsTcpFlowWindowBytes == other.TlsTcpFlowWindowBytes
        && ReceiveWindowBudgetBytes == other.ReceiveWindowBudgetBytes
        && MaxConcurrentSessions == other.MaxConcurrentSessions
        && MaxConcurrentFlowsPerConnection == other.MaxConcurrentFlowsPerConnection
        && MaxConcurrentFlows == other.MaxConcurrentFlows
        && FastTcpRaw == other.FastTcpRaw;

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Profile);
        hash.Add(TlsBackend);
        hash.Add(TcpFallback);
        hash.Add(Bind, StringComparer.Ordinal);
        hash.Add(Port);
        hash.Add(TokenStoreDirectory, StringComparer.Ordinal);
        hash.Add(ConfigModelEquality.SequenceHash(Allow));
        hash.Add(TlsTcpFlowWindowBytes);
        hash.Add(ReceiveWindowBudgetBytes);
        hash.Add(MaxConcurrentSessions);
        hash.Add(MaxConcurrentFlowsPerConnection);
        hash.Add(MaxConcurrentFlows);
        hash.Add(FastTcpRaw);
        return hash.ToHashCode();
    }
}

/// <summary>Server-side raw FastTCP listener configuration. Omitted values use the automatic defaults.</summary>
public sealed record ServerFastTcpRawConfig
{
    /// <summary>Whether the raw FastTCP listener is requested. Null enables it by default for streamCoreV1; false disables it.</summary>
    public bool? Enabled { get; init; }

    /// <summary>Dedicated raw TCP port (1..65535). Null uses quicStream.port plus one so the raw listener stays separate from the UDP/T1 listeners.</summary>
    public int? Port { get; init; }

    /// <summary>Protocol tuning profile; lossyWan is the default and must match the client. Use default for the original tuning.</summary>
    public FastTcpRawProtocolProfile ProtocolProfile { get; init; } = FastTcpRawProtocolProfile.LossyWan;

    /// <summary>Environment variable name holding the shared admission key. Empty uses LINGRAN_FASTTCP_ADMISSION_KEY.</summary>
    public string AdmissionKeyEnv { get; init; } = string.Empty;

    /// <summary>Effective environment variable name for the admission key.</summary>
    public string EffectiveAdmissionKeyEnv => string.IsNullOrWhiteSpace(AdmissionKeyEnv)
        ? ConfigDefaults.FastTcpRawAdmissionKeyEnvironment : AdmissionKeyEnv;

    /// <summary>Linux TUN interface name. Null auto-detects an existing TUN interface on Linux.</summary>
    public string? LinuxTunInterface { get; init; }

    /// <summary>WinDivert.dll path or directory containing it. Null auto-discovers the bundled WinDivert supply.</summary>
    public string? WinDivertDllPath { get; init; }

    /// <summary>WinDivert network-layer filter. Null derives tcp and tcp.DstPort == port.</summary>
    public string? WinDivertFilter { get; init; }

    /// <summary>Validate the WinDivert 2.2.2 hashes and driver signature before loading (default true).</summary>
    public bool ValidateOfficialWinDivertSupply { get; init; } = true;

    /// <summary>Path MTU used by the raw FastTCP appearance carrier (576..65535, default 1500).</summary>
    public int MtuBytes { get; init; } = 1500;

    /// <summary>Offer TCP timestamps on the raw FastTCP carrier.</summary>
    public bool EnableTcpTimestamps { get; init; }
}
