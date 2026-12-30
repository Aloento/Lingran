using System.Globalization;
using TsubasaSharp.Config;

namespace TsubasaSharp.QuicStreams;

/// <summary>CLI overrides for the opt-in QUIC-UDP-FEC/1 tail fields. Null fields keep config/default values.</summary>
public sealed record UdpFecOverrides
{
    /// <summary>Override for Enabled (--quic-udp-fec / --no-quic-udp-fec).</summary>
    public bool? Enabled { get; init; }
    /// <summary>Override for Mode; this build validates only Tail.</summary>
    public QuicStreamUdpFecMode? Mode { get; init; }
    /// <summary>Override for SmallDatagramBytes (0..1400).</summary>
    public int? SmallDatagramBytes { get; init; }
    /// <summary>Override for SmallMaxPacketsPerSecond (1..10000).</summary>
    public int? SmallMaxPacketsPerSecond { get; init; }
    /// <summary>Override for TailMinLoss (0..0.2).</summary>
    public double? TailMinLoss { get; init; }
    /// <summary>Override for AllowPlainFallback (client-only; ALPN 0x178 fallback before bearer).</summary>
    public bool? AllowPlainFallback { get; init; }
}

/// <summary>Shared strict parser for the --quic-udp-fec* tail tunables used by both product CLIs.</summary>
public static class UdpFecCommandLine
{
    /// <summary>Help block listing every M1 QUIC-UDP-FEC/1 flag. Only mode=tail is implemented.</summary>
    public const string HelpText =
        "  --quic-udp-fec / --no-quic-udp-fec Enable or disable the UDP-only QUIC-UDP-FEC/1 profile (default off)\n" +
        "  --quic-udp-fec-mode <tail|block|both> Protection mode; M1 implements tail only, block/both are rejected\n" +
        "  --quic-udp-fec-small-bytes <0..1400> Largest payload eligible for k=1 tail repetition (0 disables it)\n" +
        "  --quic-udp-fec-small-pps <1..10000> Per-flow tail repetition token bucket in packets per second\n" +
        "  --quic-udp-fec-tail-min-loss <0..0.2> Minimum loss estimate that enables tail repetition\n" +
        "  --quic-udp-fec-allow-plain-fallback / --no-quic-udp-fec-allow-plain-fallback Retry plain v1 UDP on ALPN 0x178 before bearer\n" +
        "  QUIC-UDP-FEC/1 in this build is UDP-only tail repetition (k=1, r=1); block/both modes are not implemented.\n";

    /// <summary>
    /// Attempts to parse one --quic-udp-fec* tuning flag. On Parsed, <paramref name="index"/> has
    /// advanced past any value token.
    /// </summary>
    public static QuicFecOptionParseResult TryParse(
        string argument,
        ReadOnlySpan<string> args,
        ref int index,
        ref UdpFecOverrides? overrides,
        HashSet<string> seen,
        out string? error)
    {
        error = null;
        string? value = null;
        bool needsValue = argument is not (
            "--quic-udp-fec" or "--no-quic-udp-fec" or
            "--quic-udp-fec-allow-plain-fallback" or "--no-quic-udp-fec-allow-plain-fallback");
        string key;
        switch (argument)
        {
            case "--quic-udp-fec":
            case "--no-quic-udp-fec": key = "enabled"; break;
            case "--quic-udp-fec-mode": key = "mode"; break;
            case "--quic-udp-fec-small-bytes": key = "small-bytes"; break;
            case "--quic-udp-fec-small-pps": key = "small-pps"; break;
            case "--quic-udp-fec-tail-min-loss": key = "tail-min-loss"; break;
            case "--quic-udp-fec-allow-plain-fallback":
            case "--no-quic-udp-fec-allow-plain-fallback": key = "allow-plain-fallback"; break;
            default: return QuicFecOptionParseResult.NotRecognized;
        }
        if (!seen.Add(key))
        {
            error = argument + " conflicts with an earlier QUIC-UDP-FEC tuning flag for " + key + ".";
            return QuicFecOptionParseResult.Error;
        }
        if (needsValue)
        {
            if (index + 1 >= args.Length)
            {
                error = argument + " requires a value.";
                return QuicFecOptionParseResult.Error;
            }
            value = args[index + 1];
            if (string.IsNullOrWhiteSpace(value) || value.StartsWith("--", StringComparison.Ordinal))
            {
                error = argument + " requires a value.";
                return QuicFecOptionParseResult.Error;
            }
        }
        UdpFecOverrides next = overrides ?? new UdpFecOverrides();
        switch (argument)
        {
            case "--quic-udp-fec": next = next with { Enabled = true }; break;
            case "--no-quic-udp-fec": next = next with { Enabled = false }; break;
            case "--quic-udp-fec-mode":
                switch (value!)
                {
                    case "tail": next = next with { Mode = QuicStreamUdpFecMode.Tail }; break;
                    case "block": next = next with { Mode = QuicStreamUdpFecMode.Block }; break;
                    case "both": next = next with { Mode = QuicStreamUdpFecMode.Both }; break;
                    default:
                        error = "--quic-udp-fec-mode must be one of tail, block or both.";
                        return QuicFecOptionParseResult.Error;
                }
                break;
            case "--quic-udp-fec-small-bytes":
                if (!TryInt(value!, 0, 1400, out int smallBytes)) { error = "--quic-udp-fec-small-bytes must be an integer between 0 and 1400."; return QuicFecOptionParseResult.Error; }
                next = next with { SmallDatagramBytes = smallBytes };
                break;
            case "--quic-udp-fec-small-pps":
                if (!TryInt(value!, 1, 10000, out int smallPps)) { error = "--quic-udp-fec-small-pps must be an integer between 1 and 10000."; return QuicFecOptionParseResult.Error; }
                next = next with { SmallMaxPacketsPerSecond = smallPps };
                break;
            case "--quic-udp-fec-tail-min-loss":
                if (!TryDouble(value!, 0, 0.2, out double minLoss)) { error = "--quic-udp-fec-tail-min-loss must be a number between 0 and 0.2."; return QuicFecOptionParseResult.Error; }
                next = next with { TailMinLoss = minLoss };
                break;
            case "--quic-udp-fec-allow-plain-fallback": next = next with { AllowPlainFallback = true }; break;
            case "--no-quic-udp-fec-allow-plain-fallback": next = next with { AllowPlainFallback = false }; break;
        }
        if (needsValue) index++;
        overrides = next;
        return QuicFecOptionParseResult.Parsed;
    }

    private static bool TryInt(string value, int min, int max, out int parsed)
    {
        if (!int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed)) return false;
        return parsed >= min && parsed <= max;
    }

    private static bool TryDouble(string value, double min, double max, out double parsed)
    {
        if (!double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out parsed)) return false;
        return double.IsFinite(parsed) && parsed >= min && parsed <= max;
    }
}
