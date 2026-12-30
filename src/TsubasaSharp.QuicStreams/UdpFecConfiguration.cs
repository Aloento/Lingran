using System.Globalization;
using TsubasaSharp.Config;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>Maps the <see cref="QuicStreamUdpFecConfig"/> section plus explicit CLI overrides to runtime QUIC-UDP-FEC/1 tail options.</summary>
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
        };
    }

    /// <summary>Builds and fully validates runtime options, returning a diagnostic string on failure.</summary>
    public static UdpFecOptions Resolve(
        QuicStreamUdpFecConfig config,
        UdpFecOverrides? overrides,
        out string? error)
    {
        UdpFecOptions options = FromConfig(config, overrides);
        try
        {
            if (options.Mode != UdpFecMode.Tail)
                throw new NotSupportedException("QUIC-UDP-FEC/1 in this build implements only udpFec.mode=tail; block and both are not supported.");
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

    /// <summary>One-line effective-value echo containing every M1 UDP-FEC knob; printed at startup and check-config.</summary>
    public static string Describe(QuicStreamUdpFecConfig config, UdpFecOverrides? overrides = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        UdpFecOptions o = FromConfig(config, overrides);
        return "quic-udp-fec: enabled=" + (o.Enabled ? "true" : "false") +
            " mode=" + o.Mode.ToString().ToLowerInvariant() +
            " smallDatagramBytes=" + o.SmallDatagramBytes.ToString(CultureInfo.InvariantCulture) +
            " smallMaxPacketsPerSecond=" + o.SmallMaxPacketsPerSecond.ToString(CultureInfo.InvariantCulture) +
            " tailMinLoss=" + o.TailMinLoss.ToString("R", CultureInfo.InvariantCulture) +
            " allowPlainFallback=" + (o.AllowPlainFallback ? "true" : "false");
    }
}
