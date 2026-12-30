using System.Globalization;
using TsubasaSharp.Config;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>Maps the validated <see cref="QuicStreamFecConfig"/> section plus explicit CLI overrides to runtime QUIC-FEC/1 options.</summary>
public static class QuicFecConfiguration
{
    /// <summary>Applies CLI tuning overrides without mutating the configured record.</summary>
    public static QuicStreamFecConfig ApplyOverrides(QuicStreamFecConfig config, QuicFecOverrides? overrides)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (overrides is null) return config;
        return config with
        {
            MaxBlockK = overrides.MaxBlockK ?? config.MaxBlockK,
            MaxParityR = overrides.MaxParityR ?? config.MaxParityR,
            MaxSymbolBytes = overrides.MaxSymbolBytes ?? config.MaxSymbolBytes,
            BlockFlushMs = overrides.BlockFlushMs ?? config.BlockFlushMs,
            TargetResidual = overrides.TargetResidual ?? config.TargetResidual,
            MaxOverheadRatio = overrides.MaxOverheadRatio ?? config.MaxOverheadRatio,
            ReportIntervalMs = overrides.ReportIntervalMs ?? config.ReportIntervalMs,
            HarqEnabled = overrides.HarqEnabled ?? config.HarqEnabled,
            DirectRetransmitEnabled = overrides.DirectRetransmitEnabled ?? config.DirectRetransmitEnabled,
            FlowWindowBytes = overrides.FlowWindowBytes ?? config.FlowWindowBytes,
            ConnectionWindowBytes = overrides.ConnectionWindowBytes ?? config.ConnectionWindowBytes,
            MaxBlocksAhead = overrides.MaxBlocksAhead ?? config.MaxBlocksAhead,
            AllowPlainFallback = overrides.AllowPlainFallback ?? config.AllowPlainFallback,
            TcpFec = overrides.TcpFec ?? config.TcpFec,
            UdpFec = overrides.UdpFec ?? config.UdpFec,
        };
    }

    /// <summary>
    /// Creates runtime options from configuration, including the explicit TCP/UDP switches. This
    /// build implements TCP CDRL only: enabled UdpFec or disabled TcpFec are rejected by Resolve and
    /// by the runtime option validators (UDP associations fail closed). The optional
    /// <paramref name="enabledOverride"/> is --quic-fec/--no-quic-fec; null keeps the config value.
    /// </summary>
    public static QuicFecOptions FromConfig(
        QuicStreamFecConfig config,
        bool? enabledOverride = null,
        QuicFecOverrides? overrides = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        QuicStreamFecConfig effective = ApplyOverrides(config, overrides);
        return new QuicFecOptions
        {
            Enabled = enabledOverride ?? effective.Enabled,
            TcpFec = effective.TcpFec,
            UdpFec = effective.UdpFec,
            MaxBlockK = checked((byte)effective.MaxBlockK),
            MaxParityR = checked((byte)effective.MaxParityR),
            MaxSymbolBytes = checked((ushort)effective.MaxSymbolBytes),
            BlockFlushMs = effective.BlockFlushMs,
            TargetResidual = effective.TargetResidual,
            MaxOverheadRatio = effective.MaxOverheadRatio,
            ReportIntervalMs = effective.ReportIntervalMs,
            HarqEnabled = effective.HarqEnabled,
            DirectRetransmitEnabled = effective.DirectRetransmitEnabled,
            FlowWindowBytes = effective.FlowWindowBytes,
            ConnectionWindowBytes = effective.ConnectionWindowBytes,
            MaxBlocksAhead = effective.MaxBlocksAhead,
            AllowPlainFallback = effective.AllowPlainFallback,
        };
    }

    /// <summary>Builds and fully validates runtime options, returning a diagnostic string on failure.</summary>
    public static QuicFecOptions Resolve(
        QuicStreamFecConfig config,
        bool? enabledOverride,
        QuicFecOverrides? overrides,
        out string? error)
    {
        QuicFecOptions options = FromConfig(config, enabledOverride, overrides);
        try
        {
            if (!options.TcpFec) throw new NotSupportedException("QUIC-FEC/1 supports only the TCP CDRL profile; tcpFec must be true.");
            if (options.UdpFec) throw new NotSupportedException("UDP FEC (CDF) is not implemented; udpFec must be false.");
            options.Validate();
            error = null;
            return options;
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException)
        {
            error = exception.Message;
            return options;
        }
    }

    /// <summary>One-line effective-value echo containing every FEC knob; printed at startup and check-config.</summary>
    public static string Describe(
        QuicStreamFecConfig config,
        bool? enabledOverride = null,
        QuicFecOverrides? overrides = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        QuicFecOptions o = FromConfig(config, enabledOverride, overrides);
        return "quic-fec: enabled=" + (o.Enabled ? "true" : "false") +
            " alpn=" + (o.Enabled ? QuicFecProtocol.AlpnText : "none") +
            " tcpFec=" + (o.TcpFec ? "true" : "false") +
            " udpFec=" + (o.UdpFec ? "true" : "false") +
            " maxBlockK=" + o.MaxBlockK.ToString(CultureInfo.InvariantCulture) +
            " maxParityR=" + o.MaxParityR.ToString(CultureInfo.InvariantCulture) +
            " maxSymbolBytes=" + o.MaxSymbolBytes.ToString(CultureInfo.InvariantCulture) +
            " blockFlushMs=" + o.BlockFlushMs.ToString(CultureInfo.InvariantCulture) +
            " targetResidual=" + o.TargetResidual.ToString("R", CultureInfo.InvariantCulture) +
            " maxOverheadRatio=" + o.MaxOverheadRatio.ToString("R", CultureInfo.InvariantCulture) +
            " reportIntervalMs=" + o.ReportIntervalMs.ToString(CultureInfo.InvariantCulture) +
            " harqEnabled=" + (o.HarqEnabled ? "true" : "false") +
            " directRetransmitEnabled=" + (o.DirectRetransmitEnabled ? "true" : "false") +
            " flowWindowBytes=" + o.FlowWindowBytes.ToString(CultureInfo.InvariantCulture) +
            " connectionWindowBytes=" + o.ConnectionWindowBytes.ToString(CultureInfo.InvariantCulture) +
            " maxBlocksAhead=" + o.MaxBlocksAhead.ToString(CultureInfo.InvariantCulture) +
            " allowPlainFallback=" + (o.AllowPlainFallback ? "true" : "false");
    }
}
