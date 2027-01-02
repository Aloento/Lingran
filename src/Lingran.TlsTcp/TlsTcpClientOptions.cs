using System.Security.Cryptography.X509Certificates;

namespace Lingran.TlsTcp;

/// <summary>Stable value-free binding diagnostics for the explicit tlsTcp client profile.</summary>
public static class TlsTcpClientHostErrorCodes
{
    public const string OptionsInvalid = "client_host.tls_tcp_options_invalid";
    public const string TrustRootsInvalid = "client_host.tls_tcp_trust_roots_invalid";
    public const string DuplicateNodeId = "client_host.tls_tcp_duplicate_node_id";
    public const string EndpointInvalid = "client_host.tls_tcp_endpoint_invalid";
    public const string EndpointNotHttps = "client_host.tls_tcp_endpoint_not_https";
    public const string EndpointUserInfoForbidden = "client_host.tls_tcp_endpoint_userinfo_forbidden";
    public const string EndpointQueryForbidden = "client_host.tls_tcp_endpoint_query_forbidden";
    public const string EndpointFragmentForbidden = "client_host.tls_tcp_endpoint_fragment_forbidden";
    public const string ServerNameInvalid = "client_host.tls_tcp_server_name_invalid";
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string CredentialMissing = "client_host.tls_tcp_credential_missing";
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string CredentialDisposed = "client_host.tls_tcp_credential_disposed";
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string CredentialExpired = "client_host.tls_tcp_credential_expired";
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string SecretCountMismatch = "client_host.tls_tcp_secret_count_mismatch";
}

/// <summary>Thrown when a plan, credential set or options cannot be bound to the explicit tlsTcp carrier.</summary>
public sealed class TlsTcpClientHostBindingException : Exception
{
    public TlsTcpClientHostBindingException(string code, string message) : base(message) => Code = code;
    public string Code { get; }
}

/// <summary>Client options for the explicit TLS-TCP carrier (real TCP + TLS 1.3 with StreamCore admission and flow mux).</summary>
public sealed class TlsTcpClientOptions
{
    /// <summary>Explicit caller-owned trust anchors. Required (non-empty); system roots are never implicitly trusted.</summary>
    public IReadOnlyList<X509Certificate2> TrustRoots { get; init; } = [];
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan FlowOpenTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    /// <summary>Per-flow receive window advertised to the server; also the maximum queued bytes per flow.</summary>
    public int FlowReceiveWindowBytes { get; init; } = 4 * 1024 * 1024;
    /// <summary>Maximum concurrently open flows on the single TLS/TCP session.</summary>
    public int MaxConcurrentFlows { get; init; } = 64;
    /// <summary>How long one ICMP echo request waits for its reply before the flow is closed; null is returned to the caller.</summary>
    public TimeSpan IcmpEchoTimeout { get; init; } = TimeSpan.FromSeconds(5);
    /// <summary>Per-UDP-flow outbound queue capacity in messages; the oldest queued datagram is dropped when full.</summary>
    public int UdpSendQueueCapacity { get; init; } = 128;
    /// <summary>Per-UDP-flow inbound queue capacity in datagrams; the newest datagram is dropped when full.</summary>
    public int UdpReceiveQueueCapacity { get; init; } = 128;
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
    /// <summary>Pluggable TLS 1.3 backend; defaults to the platform SslStream backend.</summary>
    public ITlsTcpStreamFactory StreamFactory { get; init; } = SslTcpStreamFactory.Instance;

    public void Validate()
    {
        if (TrustRoots is null || TrustRoots.Count == 0 || TrustRoots.Any(static root => root is null))
            throw new ArgumentException("At least one caller-supplied trust root certificate is required for TLS-TCP.", nameof(TrustRoots));
        ValidateTimeout(ConnectTimeout, nameof(ConnectTimeout), TimeSpan.FromMinutes(5), allowZero: false);
        ValidateTimeout(HandshakeTimeout, nameof(HandshakeTimeout), TimeSpan.FromMinutes(5), allowZero: false);
        ValidateTimeout(AdmissionTimeout, nameof(AdmissionTimeout), TimeSpan.FromMinutes(5), allowZero: false);
        ValidateTimeout(FlowOpenTimeout, nameof(FlowOpenTimeout), TimeSpan.FromMinutes(10), allowZero: false);
        ValidateTimeout(IdleTimeout, nameof(IdleTimeout), TimeSpan.FromDays(1), allowZero: true);
        ValidateTimeout(IcmpEchoTimeout, nameof(IcmpEchoTimeout), TimeSpan.FromSeconds(60), allowZero: false);
        if (UdpSendQueueCapacity is < 1 or > 4096)
            throw new ArgumentOutOfRangeException(nameof(UdpSendQueueCapacity), "The UDP send queue capacity must be in 1..4096 messages.");
        if (UdpReceiveQueueCapacity is < 1 or > 4096)
            throw new ArgumentOutOfRangeException(nameof(UdpReceiveQueueCapacity), "The UDP receive queue capacity must be in 1..4096 datagrams.");
        if (FlowReceiveWindowBytes is < 4096 or > TlsTcpProtocol.MaxFlowWindowBytes)
            throw new ArgumentOutOfRangeException(nameof(FlowReceiveWindowBytes), "The TLS-TCP flow receive window must be in 4096..33554432 bytes.");
        if (MaxConcurrentFlows is < 1 or > 1024)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows), "The TLS-TCP per-session flow limit must be in 1..1024.");
        if (TimeProvider is null) throw new ArgumentNullException(nameof(TimeProvider));
        if (StreamFactory is null) throw new ArgumentNullException(nameof(StreamFactory));
    }

    private static void ValidateTimeout(TimeSpan value, string name, TimeSpan maximum, bool allowZero)
    {
        if (value < TimeSpan.Zero || (!allowZero && value == TimeSpan.Zero) || value > maximum)
            throw new ArgumentOutOfRangeException(name, "The TLS-TCP timeout is outside the supported range.");
    }
}
