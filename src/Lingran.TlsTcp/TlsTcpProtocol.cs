using System.Net.Security;
using Lingran.Exit;
using Lingran.TunnelCore;

namespace Lingran.TlsTcp;

/// <summary>Raised when the remote exit answered an OPEN with a non-Success TcpExitStatus on T1.</summary>
public sealed class TlsTcpOpenRejectedException : Exception
{
    public TlsTcpOpenRejectedException(TcpExitStatus status) : base("The T1 exit rejected the TCP flow with status " + status + ".")
        => Status = status;

    public TcpExitStatus Status { get; }
}

/// <summary>
/// T1 wire constants. The framing engine itself lives in <see cref="TunnelProtocol"/> and the shared
/// <see cref="TunnelFlowMuxConnection"/>; T1 binds it to a real TLS 1.3 stream over kernel TCP with the
/// standard HTTPS ALPN <see cref="Alpn"/>. Kernel TCP owns reliability and congestion control; T1 only multiplexes flows with
/// bounded receiver credit. Values are wire constants shared with T2.
/// </summary>
public static class TlsTcpProtocol
{
    /// <summary>Standard HTTPS ALPN identifier for T1.</summary>
    public const string Alpn = "h2";

    /// <summary>Prebuilt ALPN value for <see cref="SslApplicationProtocol"/> options.</summary>
    public static SslApplicationProtocol ApplicationProtocol { get; } = new(Alpn);

    /// <summary>TS1Q admission version reused unchanged inside TLS.</summary>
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
