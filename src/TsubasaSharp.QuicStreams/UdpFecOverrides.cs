using System.Globalization;
using TsubasaSharp.Config;

namespace TsubasaSharp.QuicStreams;

/// <summary>CLI overrides for the opt-in QUIC-UDP-FEC/1 fields. Null fields keep config/default values.</summary>
public sealed record UdpFecOverrides
{
    /// <summary>Override for Enabled (--quic-udp-fec / --no-quic-udp-fec).</summary>
    public bool? Enabled { get; init; }
    /// <summary>Override for Mode: tail, block or both.</summary>
    public QuicStreamUdpFecMode? Mode { get; init; }
    /// <summary>Override for SmallDatagramBytes (0..1400).</summary>
    public int? SmallDatagramBytes { get; init; }
    /// <summary>Override for SmallMaxPacketsPerSecond (1..10000).</summary>
    public int? SmallMaxPacketsPerSecond { get; init; }
    /// <summary>Override for TailMinLoss (0..0.2).</summary>
    public double? TailMinLoss { get; init; }
    /// <summary>Override for AllowPlainFallback (client-only; ALPN 0x178 fallback before bearer).</summary>
    public bool? AllowPlainFallback { get; init; }
    /// <summary>Override for MaxBlockK (8..64).</summary>
    public int? MaxBlockK { get; init; }
    /// <summary>Override for MaxParityR (0..96).</summary>
    public int? MaxParityR { get; init; }
    /// <summary>Override for MaxSymbolBytes (64..1400).</summary>
    public int? MaxSymbolBytes { get; init; }
    /// <summary>Override for BlockFlushMs (1..20).</summary>
    public int? BlockFlushMs { get; init; }
    /// <summary>Override for TargetResidual (0.0001..0.05).</summary>
    public double? TargetResidual { get; init; }
    /// <summary>Override for MaxOverheadRatio (0..1.25).</summary>
    public double? MaxOverheadRatio { get; init; }
    /// <summary>Override for reserved ReportIntervalMs (20..200).</summary>
    public int? ReportIntervalMs { get; init; }
    /// <summary>Override for FlowWindowBytes (256 KiB..16 MiB).</summary>
    public int? FlowWindowBytes { get; init; }
    /// <summary>Override for ConnectionWindowBytes (1..64 MiB).</summary>
    public int? ConnectionWindowBytes { get; init; }
    /// <summary>Override for MaxBlocksAhead (1..32).</summary>
    public int? MaxBlocksAhead { get; init; }
}

/// <summary>Shared strict parser for the --quic-udp-fec* tunables used by both product CLIs.</summary>
public static class UdpFecCommandLine
{
    /// <summary>Help block listing every QUIC-UDP-FEC/1 flag.</summary>
    public const string HelpText =
        "  --quic-udp-fec / --no-quic-udp-fec Enable or disable the UDP-only QUIC-UDP-FEC/1 profile (default off)\n" +
        "  --quic-udp-fec-mode <tail|block|both> Protection mode (default tail)\n" +
        "  --quic-udp-fec-small-bytes <0..1400> Largest payload eligible for k=1 tail repetition (0 disables it)\n" +
        "  --quic-udp-fec-small-pps <1..10000> Per-flow tail repetition token bucket in packets per second\n" +
        "  --quic-udp-fec-tail-min-loss <0..0.2> Minimum loss estimate that enables tail/block protection\n" +
        "  --quic-udp-fec-block-k <8..64> Maximum data symbols per block\n" +
        "  --quic-udp-fec-parity-r <0..96> Maximum repair symbols per block\n" +
        "  --quic-udp-fec-symbol-bytes <64..1400> Maximum symbol width in bytes\n" +
        "  --quic-udp-fec-block-flush-ms <1..20> Block flush delay from first DATA symbol\n" +
        "  --quic-udp-fec-target-residual <0.0001..0.05> Target residual block failure probability\n" +
        "  --quic-udp-fec-max-overhead-ratio <0..1.25> Maximum repair/data ratio per block (default 0.25)\n" +
        "  --quic-udp-fec-report-interval-ms <20..200> Reserved UDP_FEC_REPORT interval (no report frames are emitted yet)\n" +
        "  --quic-udp-fec-flow-window-bytes <262144..16777216> Per-flow per-direction receive memory window\n" +
        "  --quic-udp-fec-connection-window-bytes <1048576..67108864> Per-connection shared receive memory window\n" +
        "  --quic-udp-fec-max-blocks-ahead <1..32> Maximum active/ahead coded blocks per receiver\n" +
        "  --quic-udp-fec-allow-plain-fallback / --no-quic-udp-fec-allow-plain-fallback Retry plain v1 UDP on ALPN 0x178 before bearer\n" +
        "  QUIC-UDP-FEC/1 is UDP-only best-effort tail/block protection; block parity does not increase saturated iid goodput.\n";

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
            case "--quic-udp-fec-block-k": key = "block-k"; break;
            case "--quic-udp-fec-parity-r": key = "parity-r"; break;
            case "--quic-udp-fec-symbol-bytes": key = "symbol-bytes"; break;
            case "--quic-udp-fec-block-flush-ms": key = "block-flush-ms"; break;
            case "--quic-udp-fec-target-residual": key = "target-residual"; break;
            case "--quic-udp-fec-max-overhead-ratio": key = "max-overhead-ratio"; break;
            case "--quic-udp-fec-report-interval-ms": key = "report-interval-ms"; break;
            case "--quic-udp-fec-flow-window-bytes": key = "flow-window-bytes"; break;
            case "--quic-udp-fec-connection-window-bytes": key = "connection-window-bytes"; break;
            case "--quic-udp-fec-max-blocks-ahead": key = "max-blocks-ahead"; break;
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
            case "--quic-udp-fec-block-k":
                if (!TryInt(value!, 8, 64, out int blockK)) { error = "--quic-udp-fec-block-k must be an integer between 8 and 64."; return QuicFecOptionParseResult.Error; }
                next = next with { MaxBlockK = blockK };
                break;
            case "--quic-udp-fec-parity-r":
                if (!TryInt(value!, 0, 96, out int parityR)) { error = "--quic-udp-fec-parity-r must be an integer between 0 and 96."; return QuicFecOptionParseResult.Error; }
                next = next with { MaxParityR = parityR };
                break;
            case "--quic-udp-fec-symbol-bytes":
                if (!TryInt(value!, 64, 1400, out int symbolBytes)) { error = "--quic-udp-fec-symbol-bytes must be an integer between 64 and 1400."; return QuicFecOptionParseResult.Error; }
                next = next with { MaxSymbolBytes = symbolBytes };
                break;
            case "--quic-udp-fec-block-flush-ms":
                if (!TryInt(value!, 1, 20, out int flushMs)) { error = "--quic-udp-fec-block-flush-ms must be an integer between 1 and 20."; return QuicFecOptionParseResult.Error; }
                next = next with { BlockFlushMs = flushMs };
                break;
            case "--quic-udp-fec-target-residual":
                if (!TryDouble(value!, 0.0001, 0.05, out double residual)) { error = "--quic-udp-fec-target-residual must be a number between 0.0001 and 0.05."; return QuicFecOptionParseResult.Error; }
                next = next with { TargetResidual = residual };
                break;
            case "--quic-udp-fec-max-overhead-ratio":
                if (!TryDouble(value!, 0, 1.25, out double overhead)) { error = "--quic-udp-fec-max-overhead-ratio must be a number between 0 and 1.25."; return QuicFecOptionParseResult.Error; }
                next = next with { MaxOverheadRatio = overhead };
                break;
            case "--quic-udp-fec-report-interval-ms":
                if (!TryInt(value!, 20, 200, out int reportMs)) { error = "--quic-udp-fec-report-interval-ms must be an integer between 20 and 200."; return QuicFecOptionParseResult.Error; }
                next = next with { ReportIntervalMs = reportMs };
                break;
            case "--quic-udp-fec-flow-window-bytes":
                if (!TryInt(value!, 256 * 1024, 16 * 1024 * 1024, out int flowWindow)) { error = "--quic-udp-fec-flow-window-bytes must be an integer between 262144 and 16777216."; return QuicFecOptionParseResult.Error; }
                next = next with { FlowWindowBytes = flowWindow };
                break;
            case "--quic-udp-fec-connection-window-bytes":
                if (!TryInt(value!, 1024 * 1024, 64 * 1024 * 1024, out int connectionWindow)) { error = "--quic-udp-fec-connection-window-bytes must be an integer between 1048576 and 67108864."; return QuicFecOptionParseResult.Error; }
                next = next with { ConnectionWindowBytes = connectionWindow };
                break;
            case "--quic-udp-fec-max-blocks-ahead":
                if (!TryInt(value!, 1, 32, out int ahead)) { error = "--quic-udp-fec-max-blocks-ahead must be an integer between 1 and 32."; return QuicFecOptionParseResult.Error; }
                next = next with { MaxBlocksAhead = ahead };
                break;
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
