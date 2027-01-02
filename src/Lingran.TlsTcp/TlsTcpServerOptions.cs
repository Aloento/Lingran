using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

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
    public required Func<CancellationToken, ValueTask<TlsTcpServerCertificate>> CertificateProvider { get; init; }
    public ITlsTcpStreamFactory StreamFactory { get; init; } = SslTcpStreamFactory.Instance;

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
        if (CertificateProvider is null) throw new ArgumentNullException(nameof(CertificateProvider));
        if (StreamFactory is null) throw new ArgumentNullException(nameof(StreamFactory));
    }
}
