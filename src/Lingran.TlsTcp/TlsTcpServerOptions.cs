using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Lingran.Exit;

namespace Lingran.TlsTcp;

/// <summary>Server certificate material supplied by the owning host (real cover certificate snapshot).</summary>
public sealed class TlsTcpServerCertificate
{
    public required X509Certificate2 Certificate { get; init; }
    public required IReadOnlyList<X509Certificate2> IntermediateCertificates { get; init; }
    public SslStreamCertificateContext? ServerCertificateContext { get; init; }
}

/// <summary>Bounded TLS-TCP server listener and flow settings. All limits apply per server instance.</summary>
public sealed class TlsTcpServerOptions
{
    public required IPAddress BindAddress { get; init; }
    public int Port { get; init; }
    public int MaxConcurrentSessions { get; init; } = 4;
    public int MaxConcurrentFlowsPerConnection { get; init; } = 64;
    public int MaxConcurrentFlows { get; init; } = 64;
    public int FlowReceiveWindowBytes { get; init; } = 4 * 1024 * 1024;
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    public int RelayBufferSize { get; init; } = 256 * 1024;
    /// <summary>Authorizes UDP associations; defaults to denying every destination.</summary>
    public IUdpExitAuthorizer UdpAuthorizer { get; init; } = DenyAllUdpExitAuthorizer.Instance;
    /// <summary>Creates UDP exit sockets; when null, every UDP association fails closed.</summary>
    public IUdpExitConnector? UdpConnector { get; init; }
    /// <summary>Authorizes ICMP echo destinations; defaults to denying every destination.</summary>
    public IIcmpExitAuthorizer IcmpAuthorizer { get; init; } = DenyAllIcmpExitAuthorizer.Instance;
    /// <summary>Creates ICMP echo connections; when null, every ICMP flow fails closed.</summary>
    public IIcmpExitConnector? IcmpConnector { get; init; }
    /// <summary>Closes a UDP association or ICMP flow after this much inactivity.</summary>
    public TimeSpan DatagramFlowIdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    /// <summary>Maximum lifetime of one UDP association or ICMP flow, even while active.</summary>
    public TimeSpan DatagramFlowLifetimeTimeout { get; init; } = TimeSpan.FromMinutes(10);
    /// <summary>How long one ICMP echo request may wait for the exit connector.</summary>
    public TimeSpan IcmpEchoTimeout { get; init; } = TimeSpan.FromSeconds(5);
    /// <summary>Server-wide limit on concurrent ICMP echo requests.</summary>
    public int IcmpMaxConcurrentEchoes { get; init; } = 64;
    /// <summary>Minimum spacing between echo requests on one ICMP flow.</summary>
    public TimeSpan IcmpMinEchoInterval { get; init; } = TimeSpan.FromMilliseconds(50);
    public required Func<CancellationToken, ValueTask<TlsTcpServerCertificate>> CertificateProvider { get; init; }
    public ITlsTcpStreamFactory StreamFactory { get; init; } = SslTcpStreamFactory.Instance;
    /// <summary>
    /// Optional real TLS cover listener. When set, connections that are not an authenticated tunnel start (ordinary
    /// HTTP/1.1 or HTTP/2 browser and curl probes, clients without ALPN, wrong or missing bearer admission and
    /// replayed non-admitted probes) are relayed byte-for-byte to this real listener so they observe the genuine
    /// cover site. Only bytes received before authentication are replayed; admitted tunnel payload never reaches
    /// the cover upstream. Null keeps the bare engine fail-closed without any HTTP fallback.
    /// </summary>
    public TlsTcpCoverFallback? CoverFallback { get; init; }
    /// <summary>Idle timeout of one cover-fallback relay (reset on every forwarded chunk). Default 120 s; 5..600 s.</summary>
    public TimeSpan CoverFallbackIdleTimeout { get; init; } = TimeSpan.FromSeconds(120);

    public void Validate()
    {
        if (BindAddress is null) throw new ArgumentNullException(nameof(BindAddress));
        if (BindAddress.AddressFamily is not (System.Net.Sockets.AddressFamily.InterNetwork or System.Net.Sockets.AddressFamily.InterNetworkV6))
            throw new ArgumentException("The TLS-TCP listener bind address must be IPv4 or IPv6.", nameof(BindAddress));
        if (Port is < 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(Port));
        if (MaxConcurrentSessions is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(MaxConcurrentSessions));
        if (MaxConcurrentFlowsPerConnection is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlowsPerConnection));
        if (MaxConcurrentFlows is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows));
        if (FlowReceiveWindowBytes is < 4096 or > TlsTcpProtocol.MaxFlowWindowBytes) throw new ArgumentOutOfRangeException(nameof(FlowReceiveWindowBytes));
        // The listener enforces MaxConcurrentFlows globally; the per-connection limit bounds how many of
        // those flows can be active at once, so this is the actual worst-case advertised-credit memory.
        long effectiveFlows = Math.Min(MaxConcurrentFlows, (long)MaxConcurrentSessions * MaxConcurrentFlowsPerConnection);
        if (effectiveFlows * FlowReceiveWindowBytes > 256L * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(FlowReceiveWindowBytes), "The TLS-TCP server receive-window budget exceeds 256 MiB.");
        if (HandshakeTimeout <= TimeSpan.Zero || HandshakeTimeout > TimeSpan.FromMinutes(5)) throw new ArgumentOutOfRangeException(nameof(HandshakeTimeout));
        if (AdmissionTimeout <= TimeSpan.Zero || AdmissionTimeout > TimeSpan.FromMinutes(5)) throw new ArgumentOutOfRangeException(nameof(AdmissionTimeout));
        if (ConnectTimeout <= TimeSpan.Zero || ConnectTimeout > TimeSpan.FromMinutes(5)) throw new ArgumentOutOfRangeException(nameof(ConnectTimeout));
        if (IdleTimeout < TimeSpan.Zero || IdleTimeout > TimeSpan.FromDays(1)) throw new ArgumentOutOfRangeException(nameof(IdleTimeout));
        if (RelayBufferSize is < 512 or > 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(RelayBufferSize));
        if (UdpAuthorizer is null) throw new ArgumentNullException(nameof(UdpAuthorizer));
        if (IcmpAuthorizer is null) throw new ArgumentNullException(nameof(IcmpAuthorizer));
        if (DatagramFlowIdleTimeout <= TimeSpan.Zero || DatagramFlowIdleTimeout > TimeSpan.FromHours(1)) throw new ArgumentOutOfRangeException(nameof(DatagramFlowIdleTimeout));
        if (DatagramFlowLifetimeTimeout <= TimeSpan.Zero || DatagramFlowLifetimeTimeout > TimeSpan.FromHours(24)) throw new ArgumentOutOfRangeException(nameof(DatagramFlowLifetimeTimeout));
        if (IcmpEchoTimeout <= TimeSpan.Zero || IcmpEchoTimeout > TimeSpan.FromSeconds(60)) throw new ArgumentOutOfRangeException(nameof(IcmpEchoTimeout));
        if (IcmpMaxConcurrentEchoes is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(IcmpMaxConcurrentEchoes));
        if (IcmpMinEchoInterval < TimeSpan.Zero || IcmpMinEchoInterval > TimeSpan.FromSeconds(5)) throw new ArgumentOutOfRangeException(nameof(IcmpMinEchoInterval));
        if (CertificateProvider is null) throw new ArgumentNullException(nameof(CertificateProvider));
        if (StreamFactory is null) throw new ArgumentNullException(nameof(StreamFactory));
        if (CoverFallbackIdleTimeout < TimeSpan.FromSeconds(5) || CoverFallbackIdleTimeout > TimeSpan.FromSeconds(600))
            throw new ArgumentOutOfRangeException(nameof(CoverFallbackIdleTimeout), "The cover fallback idle timeout must be between 5 and 600 seconds.");
    }
}
