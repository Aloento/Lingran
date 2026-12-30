using TsubasaSharp.Config;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>Maps the validated <see cref="QuicStreamFecConfig"/> section to runtime QUIC-FEC/1 options.</summary>
public static class QuicFecConfiguration
{
    /// <summary>
    /// Creates runtime options from configuration. The M2 profile is TCP CDRL only, so UdpFec is
    /// always false. <paramref name="enabledOverride"/> is the optional CLI --quic-fec/--no-quic-fec
    /// override; null keeps the configuration value.
    /// </summary>
    public static QuicFecOptions FromConfig(QuicStreamFecConfig config, bool? enabledOverride = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        return new QuicFecOptions
        {
            Enabled = enabledOverride ?? config.Enabled,
            TcpFec = true,
            UdpFec = false,
            MaxBlockK = checked((byte)config.MaxBlockK),
            MaxParityR = checked((byte)config.MaxParityR),
            MaxSymbolBytes = checked((ushort)config.MaxSymbolBytes),
            BlockFlushMs = config.BlockFlushMs,
            TargetResidual = config.TargetResidual,
            MaxOverheadRatio = config.MaxOverheadRatio,
            ReportIntervalMs = config.ReportIntervalMs,
            HarqEnabled = config.HarqEnabled,
            DirectRetransmitEnabled = config.DirectRetransmitEnabled,
            FlowWindowBytes = config.FlowWindowBytes,
            ConnectionWindowBytes = config.ConnectionWindowBytes,
            MaxBlocksAhead = config.MaxBlocksAhead,
            AllowPlainFallback = config.AllowPlainFallback,
        };
    }
}
