using System.Net.Security;

namespace TsubasaSharp.QuicFec;

/// <summary>
/// Constants of the QUIC-UDP-FEC/1 profile (ALPN <c>ts1-quic-udp-fec/1</c>).
/// The profile carries best-effort UDP exit datagrams over RFC 9221 DATAGRAM frames
/// and never replaces QUIC reliability, TLS or congestion control.
/// </summary>
public static class UdpFecProtocol
{
    /// <summary>ALPN token of the UDP-only best-effort FEC profile.</summary>
    public const string AlpnText = "ts1-quic-udp-fec/1";
    /// <summary>ALPN identifier of the UDP-only best-effort FEC profile.</summary>
    public static SslApplicationProtocol Alpn { get; } = new(AlpnText);
    /// <summary>Wire and capability version of this profile.</summary>
    public const byte Version = 1;
    /// <summary>Size in bytes of a PLAIN header (<c>kind | flowTag24</c>).</summary>
    public const int PlainHeaderLength = 4;
    /// <summary>Size in bytes of a DATA or REPAIR header before any symbol bytes.</summary>
    public const int CodedHeaderLength = 12;
    /// <summary>Size in bytes of the DATA header including the 2-byte inner length.</summary>
    public const int DataHeaderLength = 14;
    /// <summary>Largest encodable 24-bit flow tag.</summary>
    public const uint MaxFlowTag = 0x00FFFFFF;
    /// <summary>Connection DATAGRAM receive queue capacity used by this profile.</summary>
    public const int ReceiveQueueCapacity = 256;
    /// <summary>Minimum QUIC <c>MaxDatagramSendSize</c> accepted before sending bearer or opening flows.</summary>
    public const int MinDatagramSendSize = 76;
    /// <summary>Largest UDP payload carried by one PLAIN datagram.</summary>
    public const int MaxPlainPayloadBytes = 65507;
    /// <summary>Default threshold of small datagrams eligible for tail repetition.</summary>
    public const int DefaultSmallDatagramBytes = 128;
    /// <summary>Default per-flow tail repetition quota in packets per second.</summary>
    public const int DefaultSmallMaxPacketsPerSecond = 200;
    /// <summary>Default minimum estimated loss probability that enables tail repetition.</summary>
    public const double DefaultTailMinLoss = 0.005;
    /// <summary>Default maximum number of tail deduplication tombstones retained per receiver.</summary>
    public const int MaxTailTombstones = 256;
    /// <summary>Upper bound in milliseconds for the tail deduplication window.</summary>
    public const int MaxTailDeadlineMs = 300;
    /// <summary>Minimum in milliseconds of the tail deduplication window.</summary>
    public const int MinTailDeadlineMs = 50;
    /// <summary>Upper bound in milliseconds for flow-tag quarantine after a flow closes.</summary>
    public const int MaxFlowTagQuarantineMs = 1000;
    /// <summary>Tail block data symbol count (systematic repetition, k=1).</summary>
    public const byte TailBlockK = 1;
    /// <summary>Tail block parity row (Cauchy row 0 coefficient is 1).</summary>
    public const byte TailParityRow = 0;
    /// <summary>Tail block parity count (r=1).</summary>
    public const byte TailParityCount = 1;
    /// <summary>Default maximum data symbols in an opt-in UDP-FEC block.</summary>
    public const int DefaultMaxBlockK = 64;
    /// <summary>Default maximum repair symbols in an opt-in UDP-FEC block.</summary>
    public const int DefaultMaxParityR = 96;
    /// <summary>Default maximum symbol width in bytes.</summary>
    public const int DefaultMaxSymbolBytes = 1400;
    /// <summary>Default block flush delay from the first DATA symbol in milliseconds.</summary>
    public const int DefaultBlockFlushMs = 5;
    /// <summary>Default target residual block failure probability for block parity selection.</summary>
    public const double DefaultTargetResidual = 0.002;
    /// <summary>Default maximum repair-to-data overhead ratio for UDP-FEC blocks.</summary>
    /// <remarks>
    /// For full k=64 blocks with a byte-exact loss estimate and the default 0.002 residual target,
    /// the smallest repair count is r=10 at 5% loss, r=17 at 10%, r=31 at 20% and r=70 at 40%
    /// loss, so the 1.25 ratio (up to r=80 at k=64) meets the target over 0-40%. This is a design
    /// calculation, not a guarantee: smaller or flushed partial blocks, the upper-bound loss
    /// estimate, and loss beyond the overhead cap remain best effort, and the sender reports
    /// unmet targets through UdpFecSender.TargetUnmetBlocks. At zero loss r=0, and parity is only
    /// emitted after the connection loss estimate reaches tailMinLoss.
    /// </remarks>
    public const double DefaultMaxOverheadRatio = 1.25;
    /// <summary>Default reserved report interval in milliseconds (UDP_FEC_REPORT is not emitted yet).</summary>
    public const int DefaultReportIntervalMs = 50;
    /// <summary>Default per-flow per-direction receive memory window in bytes.</summary>
    public const int DefaultFlowWindowBytes = 1024 * 1024;
    /// <summary>Default per-connection shared receive memory window in bytes.</summary>
    public const int DefaultConnectionWindowBytes = 8 * 1024 * 1024;
    /// <summary>Default maximum active or ahead-of-window coded blocks retained by a receiver.</summary>
    public const int DefaultMaxBlocksAhead = 8;
    /// <summary>Minimum block receive deadline in milliseconds.</summary>
    public const int MinBlockDeadlineMs = 80;
    /// <summary>Maximum block receive deadline in milliseconds.</summary>
    public const int MaxBlockDeadlineMs = 500;

    /// <summary>Computes the tail deduplication window <c>clamp(srttMs + 25, 50, 300)</c>.</summary>
    public static int GetTailDeadlineMs(int srttMs)
    {
        long value = (long)Math.Clamp(srttMs, 0, 65535) + 25;
        return (int)Math.Clamp(value, MinTailDeadlineMs, MaxTailDeadlineMs);
    }

    /// <summary>Computes the best-effort block deadline <c>clamp(2 * srttMs + blockFlushMs, 80, 500)</c>.</summary>
    public static int GetBlockDeadlineMs(int srttMs, int blockFlushMs)
    {
        if (blockFlushMs is < 1 or > 20) throw new ArgumentOutOfRangeException(nameof(blockFlushMs), "BlockFlushMs must be in 1..20.");
        long value = 2L * Math.Clamp(srttMs, 0, 65535) + blockFlushMs;
        return (int)Math.Clamp(value, MinBlockDeadlineMs, MaxBlockDeadlineMs);
    }

    /// <summary>Computes the flow-tag quarantine <c>clamp(2 * T_small, 100, 1000)</c> milliseconds.</summary>
    public static int GetFlowTagQuarantineMs(int srttMs)
    {
        long value = 2L * GetTailDeadlineMs(srttMs);
        return (int)Math.Clamp(value, 100, MaxFlowTagQuarantineMs);
    }
}
