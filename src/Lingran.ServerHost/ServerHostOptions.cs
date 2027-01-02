using System.Net;
using Microsoft.Extensions.Logging;
using Lingran.Config;
using Lingran.Cover.Certificates;
using Lingran.Auth;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.L3.Hosts;
using Lingran.QuicStreams;
using Lingran.StreamCore;
using Lingran.StreamCore.Carrier;
using Lingran.TlsTcp;

namespace Lingran.ServerHost;

/// <summary>Host-owned integration settings. All sensitive or filesystem access is opt-in.</summary>
public sealed class ServerHostOptions
{
    /// <summary>Permit manual PEM/PFX references to be resolved (path or secret). Default false.</summary>
    public bool AllowExternalCertificateFiles { get; init; }

    /// <summary>Enable TLS 1.2 in addition to TLS 1.3 for legacy or test interoperability only.</summary>
    public bool AllowTls12Compatibility { get; init; }

    /// <summary>
    /// Testing only: bind every configured listener to an unused port. Ordinary listeners use port 0;
    /// HTTP/3 listeners use a concrete coordinated test-only TCP/UDP port because they cannot share port 0.
    /// </summary>
    public bool UseEphemeralPortsForTesting { get; init; }

    /// <summary>Explicit StreamCoreV1 rate-control mode (--streamcore-rate-control); null keeps Fate.</summary>
    public RateControlMode? StreamCoreRateControlMode { get; init; }

    /// <summary>Fixed StreamCoreV1 send rate in Mbps for Brutal mode (--streamcore-rate-mbps).</summary>
    public double? StreamCoreBrutalRateMbps { get; init; }

    /// <summary>Opt in to Linux UDP_SEGMENT (GSO) and UDP_GRO for the shared StreamCoreV1 UDP listener (--streamcore-udp-offload). Default off.</summary>
    public bool StreamCoreUdpOffload { get; init; }

    /// <summary>Resolver for SecretReferenceKind.Environment. Null reports resolver-not-configured.</summary>
    public IEnvironmentSecretResolver? EnvironmentSecretResolver { get; init; } = new EnvironmentSecretResolver();

    /// <summary>Resolver for SecretReferenceKind.File. Null reports resolver-not-configured.</summary>
    public IFileSecretResolver? FileSecretResolver { get; init; }

    /// <summary>Optional certificate-material seam. Null uses <see cref="DefaultCertificateMaterialProvider"/>.</summary>
    public ICertificateMaterialProvider? CertificateMaterialProvider { get; init; }

    /// <summary>Optional logging for Cover certificate warnings and lifecycle events.</summary>
    public ILoggerFactory? LoggerFactory { get; init; }

    /// <summary>
    /// Optional test seams and process-local collaborators for an ACME certificate source. Configuration
    /// alone (including allowIssuance) opts in; this object never contains credentials.
    /// </summary>
    public ServerHostAcmeOptions? Acme { get; init; }

    /// <summary>
    /// Optional embedding/test seam selecting the platform L3 gateway backend. Null uses the real Linux kernel
    /// gateway on Linux and fails closed on unsupported platforms. The factory receives validated options.
    /// </summary>
    public Func<L3LinuxGatewayOptions, IL3GatewayBackend>? L3GatewayBackendFactory { get; init; }

    /// <summary>
    /// Optional embedding/test seam selecting the macOS PF/utun L3 gateway backend. When set (and the Linux factory
    /// is null), the l3 section is mapped and validated as macOS gateway options regardless of the host OS.
    /// </summary>
    public Func<L3MacOsGatewayOptions, IL3GatewayBackend>? L3MacOsGatewayBackendFactory { get; init; }

    /// <summary>
    /// Optional embedding/test seam selecting the Windows WinDivert L3 gateway backend. When set (and the Linux/macOS
    /// factories are null), the l3 section is mapped and validated as Windows gateway options regardless of the host OS.
    /// The real Windows backend still validates its pinned WinDivert supply directory before loading native code.
    /// </summary>
    public Func<L3WindowsGatewayOptions, IL3GatewayBackend>? L3WindowsGatewayBackendFactory { get; init; }

    /// <summary>
    /// Test-only seam replacing the per-session TLS/TS1Q establishment of <see cref="StreamCoreServerHost"/>
    /// with an in-process StreamCore session. Production leaves this null and always runs
    /// <c>StreamCoreTlsSecurity.CreateServerAsync</c> (TLS 1.3 + ALPN ts1-streamcore/1 + TS1Q).
    /// </summary>
    internal Func<IStreamCoreDatagramTransport, StreamCoreSessionContext, IPEndPoint, CancellationToken, ValueTask<IStreamCoreHostSession>>? StreamCoreSessionFactory { get; init; }

    /// <summary>
    /// Optional TLS 1.3 stream backend for the explicit T1/TLS-TCP listener. Null uses the platform
    /// SslStream backend; a portable TLS 1.3 factory can be injected on hosts whose Schannel has no TLS 1.3.
    /// </summary>
    public ITlsTcpStreamFactory? TlsTcpStreamFactory { get; init; }

    /// <summary>
    /// Optional FastTCP bootstrap front door. When set, the real Cover HTTPS listener also serves the
    /// authenticated bootstrap route described by <see cref="ServerHostFastTcpBootstrapOptions"/>.
    /// Leave null to keep the cover surface unchanged.
    /// </summary>
    public ServerHostFastTcpBootstrapOptions? FastTcpBootstrap { get; init; }

    /// <summary>
    /// Raw-packet FastTCP listener carried by the Linux TUN or Windows WinDivert native provider. When null and
    /// quicStream.profile=streamCoreV1, the host automatically enables it on quicStream.port+1 when its admission key
    /// and packet device are available; unavailable prerequisites skip only this listener with a warning, leaving
    /// StreamCore and TLS-TCP running. The listener rides beside the real Cover front door: unauthenticated or replayed
    /// flows are relayed to the real Kestrel cover backend, never to static content.
    /// </summary>
    public ServerHostFastTcpRawOptions? FastTcpRaw { get; init; }

    internal Func<string, string?>? RawEnvironmentReader { get; init; }
    internal FastTcpRawPlatform? RawPlatformOverride { get; init; }
    internal IEnumerable<string>? RawWinDivertSearchRoots { get; init; }
    internal string? RawLinuxSysClassNetRoot { get; init; }
}

/// <summary>Configuration for the raw-packet FastTCP listener (streamCoreV1 + bootstrap front door).</summary>
public sealed class ServerHostFastTcpRawOptions
{
    /// <summary>Native packet device configuration. Opened only at serve/start time, never by check-config.</summary>
    public FastTcpRawDeviceOptions Device { get; init; } = null!;

    /// <summary>Shared FastTCP admission key used for SYN-token verification and record-look masking (at least 16 bytes).</summary>
    public byte[] AdmissionKey { get; init; } = null!;

    /// <summary>Bootstrap token authority shared with the Cover front-door bootstrap endpoint.</summary>
    public FastTcpBootstrapTokenAuthority Authority { get; init; } = null!;

    /// <summary>
    /// Optional dedicated TCP port (1..65535) for the raw FastTCP listener. Null keeps the legacy meaning:
    /// the raw listener uses quicStream.port and therefore requires quicStream.tcpFallback=false. When set it
    /// must differ from quicStream.port so the raw listener can coexist with the kernel T1 listener; the
    /// bootstrap endpoint target port must equal this port.
    /// </summary>
    public int? Port { get; init; }

    /// <summary>OS appearance template; null selects the current platform template.</summary>
    public FastTcpAppearanceOsTemplate? OsTemplate { get; init; }

    public int MtuBytes { get; init; } = FastTcpTlsRecordLook.StandardMtuBytes;
    public bool EnableTcpTimestamps { get; init; }
    public int MaxConcurrentSessions { get; init; } = 64;
    public int PumpReceiveBatchSize { get; init; } = 32;
    public int PumpSendBatchSize { get; init; } = 32;
    public int OutboundCapacity { get; init; } = 4096;

    /// <summary>Raw FastTCP protocol tuning profile; client and server must select the same profile. Default lossyWan uses BBR, 100 Mbps initial rate and adaptive lossy-WAN tuning; use default for the original tuning.</summary>
    public FastTcpRawProtocolProfile ProtocolProfile { get; init; } = FastTcpRawProtocolProfile.LossyWan;

    /// <summary>True for host-derived default listeners that may skip raw startup with a warning; explicit listeners fail closed.</summary>
    internal bool Optional { get; init; }

    internal void Validate()
    {
        if (Device is null) throw new ArgumentException("FastTcpRaw.Device must not be null.");
        if (AdmissionKey is null || AdmissionKey.Length < 16)
            throw new ArgumentException("FastTcpRaw.AdmissionKey must be at least 16 bytes.");
        if (Authority is null) throw new ArgumentException("FastTcpRaw.Authority must not be null.");
        if (Port is int port and (< 1 or > 65535)) throw new ArgumentException("FastTcpRaw.Port must be in 1..65535 when specified.");
        if (MtuBytes is < 576 or > 65535) throw new ArgumentException("FastTcpRaw.MtuBytes must be in 576..65535.");
        if (MaxConcurrentSessions is < 1 or > 1024) throw new ArgumentException("FastTcpRaw.MaxConcurrentSessions must be in 1..1024.");
        if (PumpReceiveBatchSize is < 1 or > 4096) throw new ArgumentException("FastTcpRaw.PumpReceiveBatchSize must be in 1..4096.");
        if (PumpSendBatchSize is < 1 or > 4096) throw new ArgumentException("FastTcpRaw.PumpSendBatchSize must be in 1..4096.");
        if (OutboundCapacity is < 1 or > 1_000_000) throw new ArgumentException("FastTcpRaw.OutboundCapacity must be in 1..1000000.");
        if (!Enum.IsDefined(ProtocolProfile)) throw new ArgumentException("FastTcpRaw.ProtocolProfile must be default or lossyWan.");
    }
}

/// <summary>Configuration for mounting the FastTCP bootstrap-token endpoint on the Cover front door.</summary>
public sealed class ServerHostFastTcpBootstrapOptions
{
    /// <summary>Shared short-lived token authority also given to the FastTCP appearance server.</summary>
    public FastTcpBootstrapTokenAuthority Authority { get; init; } = null!;

    /// <summary>FastTCP destination port the issued tokens are bound to.</summary>
    public int TargetPort { get; init; }

    /// <summary>Time source shared by the Bearer service and the authority (default system clock).</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Absolute bootstrap route on the cover listener.</summary>
    public string Path { get; init; } = "/api/fasttcp/bootstrap";

    /// <summary>Optional durable Bearer token store shared with the token CLI (for example a JsonFileBearerTokenStore).
    /// When null the cover host uses a private in-memory store, which is only suitable for tests and single-process hosts.</summary>
    public IBearerTokenStore? BearerTokenStore { get; init; }

    internal bool AutoMounted { get; init; }

    /// <summary>Testing-only escape hatch to mount the front door beside a TLS 1.2 compatibility listener.
    /// The endpoint still rejects non-TLS-1.3 requests with 403; production and CLI paths keep this false.</summary>
    public bool AllowTls12CompatibilityForTesting { get; init; }
}

/// <summary>Input supplied to an <see cref="ICertificateMaterialProvider"/> after config validation.</summary>
public sealed class CertificateMaterialRequest
{
    public CertificateConfig Certificate { get; init; } = null!;
    public IReadOnlyList<string> Domains { get; init; } = [];
    public bool AllowExternalCertificateFiles { get; init; }

    /// <summary>Host-owned secret dispatcher. Implementations must not log or format the returned value.</summary>
    public Func<SecretReference, CancellationToken, ValueTask<SecretResolution>> ResolveSecretAsync { get; init; }
        = static (_, _) => ValueTask.FromResult(SecretResolution.Fail(SecretResolutionFailure.ResolverNotConfigured));
}

/// <summary>Result of certificate-material construction. The caller owns a returned source.</summary>
public sealed class CertificateMaterialResult
{
    public ICertificateSource? Source { get; init; }
    public IReadOnlyList<HostDiagnostic> Diagnostics { get; init; } = [];
    public bool Succeeded => Source is not null && Diagnostics.Count == 0;

    public static CertificateMaterialResult Success(ICertificateSource source)
    {
        ArgumentNullException.ThrowIfNull(source);
        return new CertificateMaterialResult { Source = source };
    }

    public static CertificateMaterialResult Failure(IEnumerable<HostDiagnostic> diagnostics)
    {
        ArgumentNullException.ThrowIfNull(diagnostics);
        var copy = diagnostics.ToArray();
        if (copy.Length == 0) throw new ArgumentException("A failure requires at least one diagnostic.", nameof(diagnostics));
        return new CertificateMaterialResult { Diagnostics = copy };
    }

    public static CertificateMaterialResult Failure(string code, string path, string message)
        => Failure([new HostDiagnostic(code, path, message)]);
}

/// <summary>
/// Turns validated certificate configuration into a Cover certificate source. Implementations receive
/// a host-owned secret dispatcher and must return value-free diagnostics; log only code/path/message.
/// </summary>
public interface ICertificateMaterialProvider
{
    ValueTask<CertificateMaterialResult> CreateAsync(CertificateMaterialRequest request, CancellationToken cancellationToken = default);
}