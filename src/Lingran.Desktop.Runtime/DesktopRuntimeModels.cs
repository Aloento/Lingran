using System.Globalization;
using System.Net;
using Lingran.Config;
using Lingran.ClientHost;

namespace Lingran.Desktop.Runtime;

/// <summary>Lifecycle state of the desktop client runtime controller.</summary>
public enum DesktopRuntimeState
{
    Idle,
    Loading,
    Connecting,
    Connected,
    Disconnecting,
    Failed,
    Stopped,
}

/// <summary>Stable classification of a sanitized runtime error.</summary>
public enum DesktopRuntimeErrorKind
{
    Validation,
    UnsupportedCapability,
    Credential,
    TrustRoot,
    Dns,
    Policy,
    RuleSet,
    Cancelled,
    InvalidState,
    Disposed,
    Startup,
    Cleanup,
    Unexpected,
}

public enum DesktopRuntimeDiagnosticSeverity
{
    Error,
    Warning,
    Information,
}

public enum DesktopRuntimeLogLevel
{
    Information,
    Warning,
    Error,
}

public enum DesktopRuntimeValidationState
{
    Unknown,
    Healthy,
    Degraded,
    Unhealthy,
}

public enum DesktopRuntimeExitState
{
    Unknown,
    Idle,
    Connecting,
    Connected,
    Reconnecting,
    Unavailable,
    Faulted,
    Closed,
}

/// <summary>A configuration, policy, credential or composition diagnostic. Messages are fixed or config-validator text and never include resolved secrets.</summary>
public sealed record DesktopRuntimeDiagnostic
{
    public DesktopRuntimeDiagnostic() { }

    [System.Diagnostics.CodeAnalysis.SetsRequiredMembers]
    public DesktopRuntimeDiagnostic(string code, string? path, string message, DesktopRuntimeDiagnosticSeverity severity = DesktopRuntimeDiagnosticSeverity.Error)
    {
        Code = code;
        Path = path;
        Message = message;
        Severity = severity;
    }

    public required string Code { get; init; }
    public string? Path { get; init; }
    public required string Message { get; init; }
    public DesktopRuntimeDiagnosticSeverity Severity { get; init; } = DesktopRuntimeDiagnosticSeverity.Error;

    public override string ToString() => Code + (Path is null ? "" : " [" + Path + "]") + ": " + Message;
}

/// <summary>A typed, already-sanitized error. It never carries an exception, raw carrier error, credential name or configuration body.</summary>
public sealed record DesktopRuntimeError
{
    public required DesktopRuntimeErrorKind Kind { get; init; }
    public required string Code { get; init; }
    public required string Message { get; init; }
    public string? Path { get; init; }

    public override string ToString() => Code + (Path is null ? "" : " [" + Path + "]") + ": " + Message;
}

public sealed record DesktopRuntimeOperationResult
{
    public bool Succeeded { get; init; }
    public DesktopRuntimeError? Error { get; init; }
    public IReadOnlyList<DesktopRuntimeDiagnostic> Diagnostics { get; init; } = [];

    public override string ToString() => Succeeded ? "Succeeded" : "Failed: " + Error;
}

/// <summary>Where the currently loaded configuration came from. Only the source location is stored; the document body is never in the snapshot.</summary>
public sealed record DesktopRuntimeConfigSource
{
    public required string Kind { get; init; }
    public string? Location { get; init; }

    public override string ToString() => Location is null ? Kind : Kind + ":" + Location;
}

/// <summary>Non-secret summary of the validated configuration. Endpoints, credential reference names and document bodies are intentionally omitted.</summary>
public sealed record DesktopRuntimeConfigSummary
{
    public required int NodeCount { get; init; }
    public required int PoolCount { get; init; }
    public string? DefaultPoolId { get; init; }
    public IReadOnlyList<string> RuleSetIds { get; init; } = [];
    public IReadOnlyList<DesktopRuntimeConfiguredNode> Nodes { get; init; } = [];
    public required int LocalProxyPort { get; init; }
    public required bool UsesCustomDns { get; init; }
    public bool HasPolicyRules { get; init; }
    /// <summary>The configured carrier plan derived from quicStream; never contains resolved secrets.</summary>
    public DesktopRuntimeCarrierPlan? Carrier { get; init; }
    /// <summary>The configured TUN capture intent; never the live state.</summary>
    public TunMode TunMode { get; init; } = TunMode.Disabled;
    public bool TunIncludeIpv6 { get; init; }
    public IReadOnlyList<string> TunRoutes { get; init; } = [];
    /// <summary>tun.bypassLan from the validated configuration (default true).</summary>
    public bool TunBypassLan { get; init; } = true;
    /// <summary>tun.mtu from the validated configuration (default 1400, 1280..1500).</summary>
    public int TunMtu { get; init; } = ConfigDefaults.TunMtu;

    public override string ToString() => "nodes=" + NodeCount.ToString(CultureInfo.InvariantCulture)
        + " pools=" + PoolCount.ToString(CultureInfo.InvariantCulture)
        + " rules=" + (HasPolicyRules ? "yes" : "no");
}

public sealed record DesktopRuntimeConfiguredNode(string Id, string? Name);

/// <summary>The effective carrier mode selected by the validated quicStream configuration.</summary>
public enum DesktopRuntimeCarrierMode
{
    StreamCoreWithTlsTcpFallback,
    StreamCoreOnly,
    TlsTcpOnly,
    ThreeTier,
    FastTcpRawOnly,
}

/// <summary>
/// The configured carrier plan reported by the runtime. It mirrors the Config semantics for FastTCP raw
/// and three-tier fallback without changing them, and it carries only the admission-key environment
/// variable name, never a key value.
/// </summary>
public sealed record DesktopRuntimeCarrierPlan
{
    public QuicStreamProfile Profile { get; init; } = QuicStreamProfile.StreamCore;
    public QuicStreamTlsBackend TlsBackend { get; init; } = QuicStreamTlsBackend.Auto;
    public bool? TcpFallback { get; init; }
    public bool TcpFallbackEnabled { get; init; }
    public int TlsTcpFlowWindowBytes { get; init; }
    public bool FastTcpRawConfigured { get; init; }
    public bool? FastTcpFallback { get; init; }
    public bool FastTcpFallbackEnabled { get; init; }
    public bool FastTcpRawOnlyEnabled { get; init; }
    public bool FastTcpRawKillSwitch { get; init; }
    public FastTcpRawProtocolProfile? FastTcpRawProtocolProfile { get; init; }
    public string? AdmissionKeyEnvironment { get; init; }
    public int? FastTcpRawServerPort { get; init; }

    /// <summary>The mode the composition entry point selects for a validated configuration.</summary>
    public DesktopRuntimeCarrierMode Mode => Profile switch
    {
        QuicStreamProfile.TlsTcp => DesktopRuntimeCarrierMode.TlsTcpOnly,
        QuicStreamProfile.StreamCore when FastTcpFallbackEnabled => DesktopRuntimeCarrierMode.ThreeTier,
        QuicStreamProfile.StreamCore when FastTcpRawOnlyEnabled => DesktopRuntimeCarrierMode.FastTcpRawOnly,
        QuicStreamProfile.StreamCore when TcpFallbackEnabled => DesktopRuntimeCarrierMode.StreamCoreWithTlsTcpFallback,
        _ => DesktopRuntimeCarrierMode.StreamCoreOnly,
    };

    /// <summary>Builds the carrier plan from a validated client quicStream section, applying Config defaults.</summary>
    public static DesktopRuntimeCarrierPlan From(ClientQuicStreamConfig? config)
    {
        config ??= new ClientQuicStreamConfig();
        bool rawActive = config.FastTcpFallbackEnabled || config.FastTcpRawOnlyEnabled;
        return new DesktopRuntimeCarrierPlan
        {
            Profile = config.Profile,
            TlsBackend = config.TlsBackend,
            TcpFallback = config.TcpFallback,
            TcpFallbackEnabled = config.TcpFallbackEnabled,
            TlsTcpFlowWindowBytes = config.TlsTcpFlowWindowBytes,
            FastTcpRawConfigured = config.FastTcpRaw is not null || rawActive,
            FastTcpFallback = config.FastTcpFallback,
            FastTcpFallbackEnabled = config.FastTcpFallbackEnabled,
            FastTcpRawOnlyEnabled = config.FastTcpRawOnlyEnabled,
            FastTcpRawKillSwitch = config.FastTcpRaw is not null && config.FastTcpFallback == false,
            FastTcpRawProtocolProfile = config.FastTcpRaw?.ProtocolProfile ?? (rawActive ? Lingran.Config.FastTcpRawProtocolProfile.LossyWan : null),
            AdmissionKeyEnvironment = config.FastTcpRaw is not null ? config.EffectiveFastTcpRaw.EffectiveAdmissionKeyEnv
                : rawActive ? ConfigDefaults.FastTcpRawAdmissionKeyEnvironment : null,
            FastTcpRawServerPort = config.FastTcpRaw?.ServerPort,
        };
    }
}

/// <summary>The real bound loopback entry endpoint. SOCKS5 CONNECT and HTTP CONNECT share this endpoint; SOCKS5 UDP ASSOCIATE is available when the active carrier is StreamCore.</summary>
public sealed record DesktopRuntimeLocalProxy
{
    public required string Address { get; init; }
    public required int Port { get; init; }
    public bool Socks5Connect => true;
    /// <summary>True when the host was started with a native UDP-capable active carrier.</summary>
    public bool UdpAssociateAvailable { get; init; }
    public bool Socks5UdpAssociate => UdpAssociateAvailable;
    public bool HttpConnect => true;
    public bool IsLoopback => IPAddress.TryParse(Address, out IPAddress? address) && IPAddress.IsLoopback(address);
    public string Authority => (Address.Contains(':', StringComparison.Ordinal) ? "[" + Address + "]" : Address) + ":" + Port.ToString(CultureInfo.InvariantCulture);

    public override string ToString() => Authority;
}

/// <summary>Traffic counters for one configured node over the current connection session.</summary>
public sealed record DesktopRuntimeNodeTrafficSnapshot
{
    public required string NodeId { get; init; }
    public long UploadedBytes { get; init; }
    public long DownloadedBytes { get; init; }
    public double UploadBytesPerSecond { get; init; }
    public double DownloadBytesPerSecond { get; init; }
    public int ActiveFlows { get; init; }
    public long TotalConnections { get; init; }

    public override string ToString() => NodeId + " ↑" + UploadedBytes.ToString(CultureInfo.InvariantCulture)
        + " B ↓" + DownloadedBytes.ToString(CultureInfo.InvariantCulture) + " B";
}

/// <summary>
/// TCP traffic measured by the desktop ClientHost. UploadedBytes counts payload written to exits
/// (client to exit); DownloadedBytes counts payload read from exits (exit to client). Speeds are
/// averaged over <see cref="Window"/> using monotonic time and drop to zero when the flow is idle.
/// No latency or carrier wire overhead is reported.
/// </summary>
public sealed record DesktopRuntimeTrafficSnapshot
{
    public long UploadedBytes { get; init; }
    public long DownloadedBytes { get; init; }
    public double UploadBytesPerSecond { get; init; }
    public double DownloadBytesPerSecond { get; init; }
    public int ActiveFlows { get; init; }
    public long TotalConnections { get; init; }
    public TimeSpan Window { get; init; }
    public IReadOnlyList<DesktopRuntimeNodeTrafficSnapshot> Nodes { get; init; } = [];

    public override string ToString() => "↑" + UploadedBytes.ToString(CultureInfo.InvariantCulture)
        + " B ↓" + DownloadedBytes.ToString(CultureInfo.InvariantCulture) + " B, "
        + ActiveFlows.ToString(CultureInfo.InvariantCulture) + " active flows";
}

/// <summary>The carrier actually in use by a connected exit (StreamCore, TLS-TCP or FastTCP raw), with TlsVersion "tls1.3" only for a verified TLS 1.3 session.</summary>
public sealed record DesktopRuntimeCarrier
{
    public required string Name { get; init; }
    public required string TlsVersion { get; init; }

    public override string ToString() => Name + " + " + TlsVersion;
}

/// <summary>One configured node as observed from the real ClientHost runtime. No latency, throughput or success rate is invented.</summary>
public sealed record DesktopRuntimeExitSnapshot
{
    public required string NodeId { get; init; }
    public DesktopRuntimeExitState State { get; init; } = DesktopRuntimeExitState.Unknown;
    public DesktopRuntimeValidationState Health { get; init; } = DesktopRuntimeValidationState.Unknown;
    public DesktopRuntimeCarrier? Carrier { get; init; }
    public DateTimeOffset? ObservedAtUtc { get; init; }

    public override string ToString() => NodeId + " " + State + " " + Health + (Carrier is null ? "" : " " + Carrier);
}

public sealed record DesktopRuntimeLogEntry
{
    public required long Sequence { get; init; }
    public required DateTimeOffset TimestampUtc { get; init; }
    public required DesktopRuntimeLogLevel Level { get; init; }
    public required string Code { get; init; }
    public required string Message { get; init; }

    public override string ToString() => TimestampUtc.ToString("O", CultureInfo.InvariantCulture) + " " + Level + " " + Code + ": " + Message;
}

public sealed record DesktopRuntimeFeature
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required bool Available { get; init; }
    public required string Detail { get; init; }
}

/// <summary>The compile-time product boundary of this runtime. Unavailable entries are explicit and never silently attempted.</summary>
public static class DesktopRuntimeCapabilities
{
    public static IReadOnlyList<DesktopRuntimeFeature> All { get; } =
    [
        new() { Id = "transport.streamcore-tls13", Name = "StreamCore over UDP with TLS 1.3", Available = true, Detail = "Default UDP carrier with native UDP datagrams; quicStream.tcpFallback defaults to true, adding TLS-TCP fallback with caller-supplied trust roots and strict hostname validation." },
        new() { Id = "transport.tls-tcp", Name = "TLS-TCP fallback", Available = true, Detail = "Real TCP + TLS 1.3 carrier used when StreamCore UDP is unavailable, or selected directly with quicStream.profile: tlsTcp; TCP exits only, UDP ASSOCIATE fails closed." },
        new() { Id = "transport.fasttcp-raw", Name = "FastTCP raw packet carrier (enabled by default)", Available = true, Detail = "Enabled by default for the default single-node StreamCore profile with the lossyWan profile and quicStream.port + 1 raw port. Addresses, cover URI, source address and raw port are derived unless explicitly set; an admission key is read from LINGRAN_FASTTCP_ADMISSION_KEY or the configured admissionKeyEnv (the key value is never shown). Linux TUN and Windows WinDivert (bundled 2.2.2 supply or an explicit path) are auto-detected; when the key or device is unavailable only the raw tier is skipped with a warning, and StreamCore/TLS-TCP continue with unchanged TLS and identity checks. When the raw prerequisites resolve but the process lacks network-administrator privilege, Connect requests Windows UAC or (on other platforms) shows the administrator/sudo hint before connecting, and shows a retryable error if elevation is denied. Explicit fastTcpFallback: true keeps the same optional skipping semantics; legacy raw-only mode still fails closed." },
        new() { Id = "transport.three-tier-fallback", Name = "StreamCore -> FastTCP raw -> TLS-TCP three-tier fallback (default)", Available = true, Detail = "Default for a single-node StreamCore configuration with tcpFallback enabled: StreamCore first, FastTCP raw second (lossyWan, default port and derived addresses), TLS-TCP last. fastTcpFallback: false is a kill switch that skips the raw tier and keeps ordinary StreamCore/TLS-TCP; tcpFallback: false selects legacy raw-only mode. A raw prerequisite failure degrades to StreamCore/TLS-TCP with a warning." },
        new() { Id = "entry.socks5-connect", Name = "SOCKS5 CONNECT", Available = true, Detail = "Served on the real loopback mixed entry endpoint." },
        new() { Id = "entry.socks5-udp-associate", Name = "SOCKS5 UDP ASSOCIATE", Available = true, Detail = "Native UDP datagrams through StreamCore while it is the active carrier; TLS-TCP and FastTCP raw fail closed." },
        new() { Id = "entry.http-connect", Name = "HTTP CONNECT", Available = true, Detail = "Served on the same loopback entry endpoint as SOCKS5." },
        new() { Id = "dns.custom", Name = "Explicit DNS host", Available = true, Detail = "Custom DNS pools run in-process and require explicit trust roots for DoH/DoT; UDP/TCP upstreams are explicit." },
        new() { Id = "policy.builtin-rulesets", Name = "Compiled rules and built-in rule sets", Available = true, Detail = "Compiled by PolicyCompiler with BuiltinPolicyRuleSetCatalog, or an explicit RuleSetBundleStore snapshot loaded at configuration load." },
        new() { Id = "diagnostics.config-derived", Name = "Config-derived diagnostic checks", Available = true, Detail = "DiagnosticEngine checks backed by registered config probes and the rule-set snapshot probe; no network measurement is implied." },
        new() { Id = "system-proxy", Name = "System proxy", Available = false, Detail = "Not supported. System proxy settings are never read, changed or restored." },
        new() { Id = "system-dns", Name = "System DNS takeover (explicit opt-in)", Available = true, Detail = "Off by default. Requires a custom DNS configuration, explicit DoH/DoT trust roots and IP-literal endpoints (or loopback-only plain DNS), and administrator/root privileges; Connect requests Windows UAC or shows the administrator/sudo hint when the process is not elevated. Listens on loopback UDP/TCP port 53 and connects directly to the configured upstreams; queries are not routed through the proxy tunnel. Restores the captured system DNS settings on disconnect and keeps a recovery journal." },
        new() { Id = "tun", Name = "TUN global VPN (TCP, UDP, ICMP)", Available = true, Detail = "Explicit opt-in through tun.mode full or split with optional routes and includeIpv6. When connected, ProxyTunHost captures TCP, UDP and ICMP packets into the connected ClientHost, reusing policy, exit selection and TCP traffic metrics; the loopback SOCKS/HTTP entry remains available. IPv4 and IPv6 are supported on Windows, Linux and macOS when includeIpv6 is enabled; a backend without IPv6 support reports a clear error. Requires administrator/root privileges, a TUN device and connected direct-exit relay endpoints; TUN cannot be combined with system DNS takeover and never changes system proxy settings." },
        new() { Id = "fake-ip", Name = "Fake-IP DNS", Available = false, Detail = "Not supported. Fake-IP fields fail closed; no implicit DNS fallback exists." },
        new() { Id = "lan-share", Name = "LAN sharing", Available = false, Detail = "Not supported. The entry listens on loopback only." },
        new() { Id = "relay", Name = "Relay", Available = false, Detail = "Not exposed by this runtime or its configuration." },
        new() { Id = "traffic-metrics", Name = "TCP traffic and live speed", Available = true, Detail = "Counts TCP payload bytes forwarded by the loopback entry (client to exit upload, exit to client download) and TCP flows accepted from the TUN host, active flows, total flows and per-node totals from ClientHost. Current speed is averaged over a 3-second sliding window and drops to zero when idle; latency and carrier wire overhead are not measured." },
    ];
}

/// <summary>Explicit, non-secret options for one configuration load. The same options remain attached to that configuration for ValidateAsync/ConnectAsync.</summary>
public sealed record DesktopRuntimeLoadOptions
{
    /// <summary>PEM file of public trust anchors for the configured carrier (StreamCore or TLS-TCP). Required to compose or connect: the strict validator uses only these caller-supplied roots.</summary>
    public string? TrustRootPath { get; init; }
    /// <summary>Optional PEM file of public trust anchors for encrypted DNS upstreams. Required when a DoH or DoT upstream is configured.</summary>
    public string? DnsTrustRootPath { get; init; }
    /// <summary>Directory that bounds file credential references. Required only when a node credential reference uses kind "file".</summary>
    public string? SecretFileRoot { get; init; }
    /// <summary>Optional active rule-set bundle store directory (state.json is required). Null uses BuiltinPolicyRuleSetCatalog only.</summary>
    public string? RuleSetStorePath { get; init; }
    /// <summary>Explicit environment for credential lookups. Null uses the process environment. The dictionary values are secrets and never appear in ToString.</summary>
    public IReadOnlyDictionary<string, string?>? SecretEnvironment { get; init; }
    /// <summary>Explicit opt-in to system DNS takeover on Connect. Disabled by default; failure never breaks the proxy connection.</summary>
    public bool EnableSystemDns { get; init; }
    /// <summary>Optional directory for the system DNS lock and recovery journal. Null uses LocalApplicationData/Lingran.</summary>
    public string? SystemDnsStateDirectory { get; init; }
    /// <summary>Optional Windows interface name; null selects the active IPv4 default-route interface.</summary>
    public string? SystemDnsInterface { get; init; }
    /// <summary>Required macOS enabled network service name for system DNS takeover; null on other platforms.</summary>
    public string? SystemDnsService { get; init; }
    /// <summary>Optional TUN interface name. Null uses the platform default: "Lingran" on Windows, kernel-assigned on Linux, utunN on macOS.</summary>
    public string? TunInterface { get; init; }
    /// <summary>Optional directory for the durable TUN route journal. Null uses LocalApplicationData/Lingran/tun.</summary>
    public string? TunStateDirectory { get; init; }

    public override string ToString() => "DesktopRuntimeLoadOptions { TrustRootPath = " + (TrustRootPath is null ? "none" : "set")
        + ", DnsTrustRootPath = " + (DnsTrustRootPath is null ? "none" : "set")
        + ", SecretFileRoot = " + (SecretFileRoot is null ? "none" : "set")
        + ", RuleSetStorePath = " + (RuleSetStorePath is null ? "none" : "set")
        + ", SecretEnvironment = " + (SecretEnvironment is null ? "process" : "explicit-redacted")
        + ", EnableSystemDns = " + (EnableSystemDns ? "true" : "false")
        + ", SystemDnsStateDirectory = " + (SystemDnsStateDirectory is null ? "default" : "set")
        + ", SystemDnsInterface = " + (SystemDnsInterface is null ? "none" : "set")
        + ", SystemDnsService = " + (SystemDnsService is null ? "none" : "set")
        + ", TunInterface = " + (TunInterface is null ? "default" : "set")
        + ", TunStateDirectory = " + (TunStateDirectory is null ? "default" : "set") + " }";
}

/// <summary>Non-secret projection of the system DNS takeover attempt for the current connection.</summary>
public sealed record DesktopRuntimeSystemDns
{
    public bool Enabled { get; init; }
    public bool Active { get; init; }
    public string? Target { get; init; }
    public string? Outcome { get; init; }
    public string? Message { get; init; }

    public override string ToString() => Enabled ? (Active ? "Enabled (active on " + Target + ")" : "Enabled (not active)") : "Disabled";
}

/// <summary>Non-secret projection of the TUN capture attempt for the current connection.</summary>
public sealed record DesktopRuntimeTun
{
    public bool Enabled { get; init; }
    public bool Active { get; init; }
    public string Mode { get; init; } = "disabled";
    public bool IncludeIpv6 { get; init; }
    /// <summary>Configured TUN interface MTU (default 1400).</summary>
    public int Mtu { get; init; } = ConfigDefaults.TunMtu;
    /// <summary>When true, private LAN ranges (RFC1918/CGNAT/ULA) are excluded from TUN capture.</summary>
    public bool BypassLan { get; init; } = true;
    public bool Tcp { get; init; }
    public bool Udp { get; init; }
    public bool Icmp { get; init; }
    /// <summary>Effective capture routes actually installed by the running TUN host.</summary>
    public IReadOnlyList<string> CaptureRoutes { get; init; } = [];
    /// <summary>Effective bypass routes actually installed by the running TUN host.</summary>
    public IReadOnlyList<string> BypassRoutes { get; init; } = [];
    /// <summary>True when the TUN host intercepts UDP/53 and TCP/53 into the in-process DNS engine.</summary>
    public bool DnsInterceptActive { get; init; }
    public string? InterfaceName { get; init; }
    public string? State { get; init; }
    public string? Message { get; init; }
    public string? ErrorCode { get; init; }

    public override string ToString() => Enabled
        ? (Active ? "TUN " + Mode + " active on " + (InterfaceName ?? "the default interface") : "TUN " + Mode + " " + (State ?? "inactive"))
        : "TUN disabled";
}

/// <summary>Non-secret prerequisite report for the loaded configuration; satisfied means the current token already has it.</summary>
public sealed record DesktopRuntimePrivilegeRequirement
{
    public static DesktopRuntimePrivilegeRequirement NotRequired { get; } = new();

    public bool Required { get; init; }
    public IReadOnlyList<string> Reasons { get; init; } = [];
    public bool SatisfiedByCurrentProcess { get; init; } = true;
    public string Message { get; init; } = string.Empty;

    public override string ToString() => Required ? string.Join(",", Reasons) + (SatisfiedByCurrentProcess ? " (satisfied)" : " (elevation required)") : "not required";
}

/// <summary>Result of a non-connecting full preflight of the loaded configuration. Nothing is bound and no network request is sent.</summary>
public sealed record DesktopRuntimeValidationReport
{
    public bool IsValid { get; init; }
    public DateTimeOffset CheckedAtUtc { get; init; }
    public IReadOnlyList<DesktopRuntimeDiagnostic> Diagnostics { get; init; } = [];
    public DesktopRuntimeError? Error { get; init; }
    public bool CheckedPolicy { get; init; }
    public bool ResolvedSecrets { get; init; }
    public bool LoadedTrustRoots { get; init; }
    public bool CreatedDnsHost { get; init; }
    public bool ComposedHost { get; init; }
    public IReadOnlyList<string> NotEvaluated { get; init; } = DesktopRuntimeValidationNotEvaluated.All;

    public override string ToString() => (IsValid ? "Valid" : "Invalid: " + Error) + " (no network or listener was opened)";
}

/// <summary>The preflight boundary: validation composes but never starts a host, and never claims network or OS checks.</summary>
public static class DesktopRuntimeValidationNotEvaluated
{
    public static IReadOnlyList<string> All { get; } =
    [
        "server-reachability: ValidateAsync does not open a connection; ConnectAsync composes and starts the configured carrier (StreamCore UDP/TLS 1.3 with FastTCP raw and TLS-TCP fallback by default, or the explicitly configured TLS-TCP or FastTCP raw-only profile) and reports the real handshake and active exit carrier.",
        "policy-health-probes: ValidateAsync compiles the policy and enables ClientHost-derived health at runtime only; it runs no latency or reachability measurement.",
        "tun: ValidateAsync opens no TUN device and changes no route; ConnectAsync starts the configured TUN host only after a connected direct exit reports its actual relay endpoint and rolls it back on disconnect, exit change or cleanup. system-proxy, fake-ip, lan-share and relay are unsupported and fail closed; validation reads or changes no system setting. System DNS takeover is an explicit opt-in that starts only on ConnectAsync and restores the original settings on disconnect; its DNS upstream is contacted directly, not through the proxy tunnel, and it cannot be combined with TUN capture.",
        "node-snapshot-store: not part of Original configuration loading; no snapshot bundle is read or written by this runtime.",
    ];
}

/// <summary>Immutable point-in-time projection of the controller. Time-dependent Uptime is refreshed by Snapshot/Refresh; no worker or polling timer is created.</summary>
public sealed record DesktopRuntimeSnapshot
{
    public DesktopRuntimeState State { get; init; } = DesktopRuntimeState.Idle;
    public long Revision { get; init; }
    public DateTimeOffset StateChangedAtUtc { get; init; }
    public DateTimeOffset CapturedAtUtc { get; init; }
    public DateTimeOffset? ConnectedAtUtc { get; init; }
    public TimeSpan? Uptime { get; init; }
    public DesktopRuntimeConfigSource? ConfigSource { get; init; }
    public DesktopRuntimeConfigSummary? Configuration { get; init; }
    public IReadOnlyList<DesktopRuntimeDiagnostic> Diagnostics { get; init; } = [];
    public DesktopRuntimeError? Error { get; init; }
    public DesktopRuntimeCarrier? Carrier { get; init; }
    public DesktopRuntimeLocalProxy? LocalProxy { get; init; }
    public IReadOnlyList<DesktopRuntimeExitSnapshot> Exits { get; init; } = [];
    /// <summary>Real ClientHostStatus.ActiveConnections of the loopback entry server. This is not a carrier connection count.</summary>
    public int? LocalProxyActiveConnections { get; init; }
    /// <summary>Real TCP traffic counters for the current connection, or null while no host is connected.</summary>
    public DesktopRuntimeTrafficSnapshot? Traffic { get; init; }
    public IReadOnlyList<DesktopRuntimeLogEntry> LogEntries { get; init; } = [];
    /// <summary>Current system DNS takeover state for this connection; null when no connection is active.</summary>
    public DesktopRuntimeSystemDns? SystemDns { get; init; }
    /// <summary>Current TUN capture state for this connection; null when no connection is active.</summary>
    public DesktopRuntimeTun? Tun { get; init; }
    public IReadOnlyList<DesktopRuntimeFeature> Features { get; init; } = DesktopRuntimeCapabilities.All;

    public bool HasConfiguration => Configuration is not null;

    public override string ToString() => "DesktopRuntimeSnapshot { State = " + State + ", Revision = " + Revision.ToString(CultureInfo.InvariantCulture)
        + ", Configuration = " + (Configuration is null ? "none" : Configuration.ToString())
        + ", Carrier = " + (Carrier?.ToString() ?? "none")
        + ", LocalProxy = " + (LocalProxy?.ToString() ?? "none")
        + ", Error = " + (Error?.ToString() ?? "none") + " }";
}
