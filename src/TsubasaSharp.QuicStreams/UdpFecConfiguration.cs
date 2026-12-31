using System.Globalization;
using TsubasaSharp.Config;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>Maps the <see cref="QuicStreamUdpFecConfig"/> section plus explicit CLI overrides to runtime QUIC-UDP-FEC/1 options.</summary>
public static class UdpFecConfiguration
{
    /// <summary>Applies CLI tuning overrides without mutating the configured record.</summary>
    public static QuicStreamUdpFecConfig ApplyOverrides(QuicStreamUdpFecConfig config, UdpFecOverrides? overrides)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (overrides is null) return config;
        return config with
        {
            Enabled = overrides.Enabled ?? config.Enabled,
            Mode = overrides.Mode ?? config.Mode,
            SmallDatagramBytes = overrides.SmallDatagramBytes ?? config.SmallDatagramBytes,
            SmallMaxPacketsPerSecond = overrides.SmallMaxPacketsPerSecond ?? config.SmallMaxPacketsPerSecond,
            TailMinLoss = overrides.TailMinLoss ?? config.TailMinLoss,
            AllowPlainFallback = overrides.AllowPlainFallback ?? config.AllowPlainFallback,
            MaxBlockK = overrides.MaxBlockK ?? config.MaxBlockK,
            MaxParityR = overrides.MaxParityR ?? config.MaxParityR,
            MaxSymbolBytes = overrides.MaxSymbolBytes ?? config.MaxSymbolBytes,
            BlockFlushMs = overrides.BlockFlushMs ?? config.BlockFlushMs,
            TargetResidual = overrides.TargetResidual ?? config.TargetResidual,
            MaxOverheadRatio = overrides.MaxOverheadRatio ?? config.MaxOverheadRatio,
            ReportIntervalMs = overrides.ReportIntervalMs ?? config.ReportIntervalMs,
            FlowWindowBytes = overrides.FlowWindowBytes ?? config.FlowWindowBytes,
            ConnectionWindowBytes = overrides.ConnectionWindowBytes ?? config.ConnectionWindowBytes,
            MaxBlocksAhead = overrides.MaxBlocksAhead ?? config.MaxBlocksAhead,
        };
    }

    /// <summary>Creates runtime options from configuration/overrides. Callers must run <see cref="Resolve"/> before use.</summary>
    public static UdpFecOptions FromConfig(QuicStreamUdpFecConfig config, UdpFecOverrides? overrides = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        QuicStreamUdpFecConfig effective = ApplyOverrides(config, overrides);
        return new UdpFecOptions
        {
            Enabled = effective.Enabled,
            Mode = effective.Mode switch
            {
                QuicStreamUdpFecMode.Tail => UdpFecMode.Tail,
                QuicStreamUdpFecMode.Block => UdpFecMode.Block,
                QuicStreamUdpFecMode.Both => UdpFecMode.Both,
                _ => throw new ArgumentException("udpFec.mode must be tail, block or both.", nameof(config)),
            },
            SmallDatagramBytes = effective.SmallDatagramBytes,
            SmallMaxPacketsPerSecond = effective.SmallMaxPacketsPerSecond,
            TailMinLoss = effective.TailMinLoss,
            AllowPlainFallback = effective.AllowPlainFallback,
            MaxBlockK = effective.MaxBlockK,
            MaxParityR = effective.MaxParityR,
            MaxSymbolBytes = effective.MaxSymbolBytes,
            BlockFlushMs = effective.BlockFlushMs,
            TargetResidual = effective.TargetResidual,
            MaxOverheadRatio = effective.MaxOverheadRatio,
            ReportIntervalMs = effective.ReportIntervalMs,
            FlowWindowBytes = effective.FlowWindowBytes,
            ConnectionWindowBytes = effective.ConnectionWindowBytes,
            MaxBlocksAhead = effective.MaxBlocksAhead,
        };
    }

    /// <summary>Builds and fully validates runtime options, returning a diagnostic string on failure.</summary>
    public static UdpFecOptions Resolve(
        QuicStreamUdpFecConfig config,
        UdpFecOverrides? overrides,
        out string? error)
    {
        try
        {
            UdpFecOptions options = FromConfig(config, overrides);
            options.Validate();
            error = null;
            return options;
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException)
        {
            error = exception.Message;
            return new UdpFecOptions();
        }
    }

    /// <summary>One-line effective-value echo containing every QUIC-UDP-FEC/1 knob; printed at startup and check-config.</summary>
    public static string Describe(QuicStreamUdpFecConfig config, UdpFecOverrides? overrides = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        UdpFecOptions o = FromConfig(config, overrides);
        return "quic-udp-fec: enabled=" + (o.Enabled ? "true" : "false") +
            " mode=" + o.Mode.ToString().ToLowerInvariant() +
            " smallDatagramBytes=" + o.SmallDatagramBytes.ToString(CultureInfo.InvariantCulture) +
            " smallMaxPacketsPerSecond=" + o.SmallMaxPacketsPerSecond.ToString(CultureInfo.InvariantCulture) +
            " tailMinLoss=" + o.TailMinLoss.ToString("R", CultureInfo.InvariantCulture) +
            " maxBlockK=" + o.MaxBlockK.ToString(CultureInfo.InvariantCulture) +
            " maxParityR=" + o.MaxParityR.ToString(CultureInfo.InvariantCulture) +
            " maxSymbolBytes=" + o.MaxSymbolBytes.ToString(CultureInfo.InvariantCulture) +
            " blockFlushMs=" + o.BlockFlushMs.ToString(CultureInfo.InvariantCulture) +
            " targetResidual=" + o.TargetResidual.ToString("R", CultureInfo.InvariantCulture) +
            " maxOverheadRatio=" + o.MaxOverheadRatio.ToString("R", CultureInfo.InvariantCulture) +
            " reportIntervalMs=" + o.ReportIntervalMs.ToString(CultureInfo.InvariantCulture) +
            " flowWindowBytes=" + o.FlowWindowBytes.ToString(CultureInfo.InvariantCulture) +
            " connectionWindowBytes=" + o.ConnectionWindowBytes.ToString(CultureInfo.InvariantCulture) +
            " maxBlocksAhead=" + o.MaxBlocksAhead.ToString(CultureInfo.InvariantCulture) +
            " allowPlainFallback=" + (o.AllowPlainFallback ? "true" : "false");
    }
}
