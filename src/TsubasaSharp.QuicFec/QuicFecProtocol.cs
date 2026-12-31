using System.Net.Security;

namespace TsubasaSharp.QuicFec;

/// <summary>Wire constants and limits for the isolated QUIC-FEC/1 profile (ALPN ts1-quic-fec/1).</summary>
public static class QuicFecProtocol
{
    /// <summary>The exact ALPN token for QUIC-FEC/1.</summary>
    public const string AlpnText = "ts1-quic-fec/1";

    /// <summary>The exact ALPN token as an <see cref="SslApplicationProtocol"/>.</summary>
    public static readonly SslApplicationProtocol Alpn = new(AlpnText);

    /// <summary>Wire version for DATAGRAM headers and FecHello.</summary>
    public const byte Version = 1;

    /// <summary>Fixed RFC 9221 DATAGRAM payload header length.</summary>
    public const int DatagramHeaderLength = 20;

    /// <summary>Fixed FecHello record length (client and server capability records).</summary>
    public const int HelloLength = 6;

    /// <summary>FIN marker used for an empty sending direction: LastBlockId=0, LastSymbolIndex=0xFFFF, LastDataLen=0.</summary>
    public const ushort EmptyFinSymbolIndex = 0xFFFF;

    /// <summary>Bounded MsQuic receive queue used while QUIC-FEC/1 DATAGRAM negotiation is active.</summary>
    public const int ReceiveQueueCapacity = 1024;

    /// <summary>FEC admission response byte: capability negotiation failed after valid authentication.</summary>
    public const byte AdmissionCapabilityMismatch = 2;

    /// <summary>Capability flag bit for TCP CDRL flows.</summary>
    public const byte TcpFecFlag = 0x01;

    /// <summary>Capability flag bit for UDP CDF associations.</summary>
    public const byte UdpFecFlag = 0x02;

    /// <summary>Capability flag bit requiring SYNC/REPORT_V2 feedback semantics.</summary>
    public const byte FeedbackV2Flag = 0x04;

    /// <summary>Largest control-frame payload after the u16 length prefix.</summary>
    public const int MaxControlFramePayload = 4096;

    /// <summary>Largest entry count in a REPORT control frame.</summary>
    public const int MaxReportEntries = 64;

    /// <summary>Largest completed raw block sample count in a REPORT_V2 control frame.</summary>
    public const int MaxRawReportEntries = 64;

    /// <summary>Default negotiated maximum block data symbols.</summary>
    public const byte DefaultMaxBlockK = 64;

    /// <summary>Default negotiated maximum repair symbols per block.</summary>
    public const byte DefaultMaxParityR = 96;

    /// <summary>Default negotiated maximum logical symbol size in bytes.</summary>
    public const ushort DefaultMaxSymbolBytes = 1400;

    /// <summary>Minimum maxBlockK accepted in FecHello.</summary>
    public const byte MinHelloBlockK = 8;

    /// <summary>Maximum maxBlockK accepted in FecHello.</summary>
    public const byte MaxHelloBlockK = 64;

    /// <summary>Minimum maxSymbolBytes accepted in FecHello.</summary>
    public const ushort MinHelloSymbolBytes = 64;

    /// <summary>Maximum maxSymbolBytes accepted in FecHello.</summary>
    public const ushort MaxHelloSymbolBytes = 1400;

    /// <summary>Default TCP block flush timer (milliseconds) from the M0/M1 design.</summary>
    public const int DefaultBlockFlushMs = 10;

    /// <summary>Default UDP block flush timer (milliseconds).</summary>
    public const int DefaultUdpBlockFlushMs = 5;

    /// <summary>Default REPORT interval (milliseconds).</summary>
    public const int DefaultReportIntervalMs = 20;

    /// <summary>Default UDP_REPORT interval (milliseconds).</summary>
    public const int DefaultUdpReportIntervalMs = 50;

    /// <summary>Default per-direction application window (32 MiB).</summary>
    public const int DefaultFlowWindowBytes = 32 * 1024 * 1024;

    /// <summary>Default per-connection application window (64 MiB).</summary>
    public const int DefaultConnectionWindowBytes = 64 * 1024 * 1024;

    /// <summary>Default receive-window block bound.</summary>
    public const int DefaultMaxBlocksAhead = 512;
}
