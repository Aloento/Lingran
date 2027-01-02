using System.Net.Security;
using Lingran.Exit;
using Lingran.TunnelCore;

namespace Lingran.TlsTcp;

/// <summary>Raised when the remote exit answered an OPEN with a non-Success TcpExitStatus on TLS-TCP.</summary>
public sealed class TlsTcpOpenRejectedException : Exception
{
    public TlsTcpOpenRejectedException(TcpExitStatus status) : base("The TLS-TCP exit rejected the TCP flow with status " + status + ".")
        => Status = status;

    public TcpExitStatus Status { get; }
}

/// <summary>
/// TLS-TCP wire constants. The framing engine itself lives in <see cref="TunnelProtocol"/> and the shared
/// <see cref="TunnelFlowMuxConnection"/>; TLS-TCP binds it to a real TLS 1.3 stream over kernel TCP with the
/// standard HTTPS ALPN <see cref="Alpn"/>. Kernel TCP owns reliability and congestion control; TLS-TCP only multiplexes flows with
/// bounded receiver credit. Values are wire constants shared with FastTCP.
/// </summary>
public static class TlsTcpProtocol
{
    /// <summary>Standard HTTPS ALPN identifier for TLS-TCP.</summary>
    public const string Alpn = "h2";

    /// <summary>Standard HTTPS HTTP/1.1 ALPN identifier advertised alongside <see cref="Alpn"/> when a real cover fallback is configured.</summary>
    public const string Http1Alpn = "http/1.1";

    /// <summary>Prebuilt ALPN value for <see cref="SslApplicationProtocol"/> options.</summary>
    public static SslApplicationProtocol ApplicationProtocol { get; } = new(Alpn);

    /// <summary>
    /// Ordered server ALPN list used when TLS-TCP transparently falls back unauthenticated connections to a real
    /// HTTPS cover listener: the same h2-then-http/1.1 preference a default Kestrel HTTPS listener advertises.
    /// </summary>
    public static IReadOnlyList<string> CoverParityApplicationProtocols { get; } = [Alpn, Http1Alpn];

    /// <summary>StreamCore admission version reused unchanged inside TLS.</summary>
    public const byte AdmissionVersion = 1;

    /// <summary>Frame header length in bytes.</summary>
    public const int HeaderSize = TunnelProtocol.HeaderSize;

    /// <summary>Maximum DATA payload carried in one frame.</summary>
    public const int MaxDataPayload = TunnelProtocol.MaxDataPayload;

    /// <summary>Upper bound on credit either side may grant to a single flow.</summary>
    public const int MaxFlowWindowBytes = TunnelProtocol.MaxFlowWindowBytes;

    /// <summary>Exact payload length of a WindowUpdate frame (u32 big-endian credit).</summary>
    public const int WindowUpdatePayloadLength = TunnelProtocol.WindowUpdatePayloadLength;

    /// <summary>Exact payload length of an OpenResult frame (existing 2-byte TcpExit response).</summary>
    public const int OpenResultPayloadLength = TunnelProtocol.OpenResultPayloadLength;
}
