using System.Globalization;
using TsubasaSharp.Config;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>CLI overrides for the opt-in QUIC-FEC/1 tuning fields. Null fields keep config/default values.</summary>
public sealed record QuicFecOverrides
{
    /// <summary>Override for MaxBlockK (8..64).</summary>
    public int? MaxBlockK { get; init; }
    /// <summary>Override for MaxParityR (0..96).</summary>
    public int? MaxParityR { get; init; }
    /// <summary>Override for MaxSymbolBytes (64..1400).</summary>
    public int? MaxSymbolBytes { get; init; }
    /// <summary>Override for BlockFlushMs (1..50).</summary>
    public int? BlockFlushMs { get; init; }
    /// <summary>Override for TargetResidual (0.0001..0.05).</summary>
    public double? TargetResidual { get; init; }
    /// <summary>Override for MaxOverheadRatio (0..1.5).</summary>
    public double? MaxOverheadRatio { get; init; }
    /// <summary>Override for ReportIntervalMs (5..100).</summary>
    public int? ReportIntervalMs { get; init; }
    /// <summary>Override for HarqEnabled.</summary>
    public bool? HarqEnabled { get; init; }
    /// <summary>Override for DirectRetransmitEnabled.</summary>
    public bool? DirectRetransmitEnabled { get; init; }
    /// <summary>Override for FlowWindowBytes (1 MiB..64 MiB).</summary>
    public int? FlowWindowBytes { get; init; }
    /// <summary>Override for ConnectionWindowBytes (1 MiB..256 MiB, at least FlowWindowBytes).</summary>
    public int? ConnectionWindowBytes { get; init; }
    /// <summary>Override for MaxBlocksAhead (1..512).</summary>
    public int? MaxBlocksAhead { get; init; }
    /// <summary>Override for AllowPlainFallback.</summary>
    public bool? AllowPlainFallback { get; init; }
    /// <summary>Override for TcpFec. This build only supports true.</summary>
    public bool? TcpFec { get; init; }
    /// <summary>Override for UdpFec. UDP CDF is not implemented, so true is rejected at validation.</summary>
    public bool? UdpFec { get; init; }
}

/// <summary>Shared strict parser for the per-knob --quic-fec-* tunables used by both product CLIs.</summary>
public static class QuicFecCommandLine
{
    /// <summary>Help block listing every tunable flag. --quic-fec-udp is recognized for visibility but rejected at validation because UDP CDF is not implemented.</summary>
    public const string HelpText =
        "  --quic-fec-block-k <8..64>          Effective max data symbols per block (FecHello maxBlockK)\n" +
        "  --quic-fec-parity-r <0..96>         Effective max repair symbols per block (FecHello maxParityR)\n" +
        "  --quic-fec-symbol-bytes <64..1400>  Effective max logical symbol size in bytes (FecHello maxSymbolBytes)\n" +
        "  --quic-fec-block-flush-ms <1..50>   Partial-block flush timer in milliseconds\n" +
        "  --quic-fec-target-residual <f>      Target residual block failure probability, 0.0001..0.05\n" +
        "  --quic-fec-max-overhead-ratio <f>   Maximum repair/data ratio, 0..1.5\n" +
        "  --quic-fec-report-interval-ms <5..100> REPORT interval in milliseconds\n" +
        "  --quic-fec-harq / --no-quic-fec-harq Enable or disable feedback-driven additional parity\n" +
        "  --quic-fec-direct-retransmit / --no-quic-fec-direct-retransmit Enable or disable deadline direct DATA retransmit\n" +
        "  --quic-fec-flow-window-bytes <n>    Per-direction application credit window, 1 MiB..64 MiB\n" +
        "  --quic-fec-connection-window-bytes <n> Per-connection credit window, 1 MiB..256 MiB, >= flow window\n" +
        "  --quic-fec-max-blocks-ahead <1..512> Maximum receiver block states ahead\n" +
        "  --quic-fec-allow-plain-fallback / --no-quic-fec-allow-plain-fallback Retry plain v1 on ALPN 0x178 before bearer\n" +
        "  --quic-fec-tcp / --no-quic-fec-tcp     Enable the TCP CDRL path (must remain true in this build)\n" +
        "  --quic-fec-udp / --no-quic-fec-udp     Request the UDP CDF path; --quic-fec-udp is rejected at validation (not implemented)\n" +
        "  QUIC-FEC/1 in this build is TCP CDRL only: UDP CDF is not implemented and UDP associations fail closed.\n";

    /// <summary>
    /// Attempts to parse one --quic-fec-* tunable (not --quic-fec/--no-quic-fec itself).
    /// On Parsed, <paramref name="index"/> has advanced past any value token.
    /// </summary>
    public static QuicFecOptionParseResult TryParse(
        string argument,
        ReadOnlySpan<string> args,
        ref int index,
        ref QuicFecOverrides? overrides,
        HashSet<string> seen,
        out string? error)
    {
        error = null;
        string? value = null;
        bool needsValue = argument is not (
            "--quic-fec-harq" or "--no-quic-fec-harq" or
            "--quic-fec-direct-retransmit" or "--no-quic-fec-direct-retransmit" or
            "--quic-fec-allow-plain-fallback" or "--no-quic-fec-allow-plain-fallback" or
            "--quic-fec-tcp" or "--no-quic-fec-tcp" or
            "--quic-fec-udp" or "--no-quic-fec-udp");
        string key;
        switch (argument)
        {
            case "--quic-fec-block-k": key = "block-k"; break;
            case "--quic-fec-parity-r": key = "parity-r"; break;
            case "--quic-fec-symbol-bytes": key = "symbol-bytes"; break;
            case "--quic-fec-block-flush-ms": key = "block-flush-ms"; break;
            case "--quic-fec-target-residual": key = "target-residual"; break;
            case "--quic-fec-max-overhead-ratio": key = "max-overhead-ratio"; break;
            case "--quic-fec-report-interval-ms": key = "report-interval-ms"; break;
            case "--quic-fec-flow-window-bytes": key = "flow-window-bytes"; break;
            case "--quic-fec-connection-window-bytes": key = "connection-window-bytes"; break;
            case "--quic-fec-max-blocks-ahead": key = "max-blocks-ahead"; break;
            case "--quic-fec-harq":
            case "--no-quic-fec-harq": key = "harq"; break;
            case "--quic-fec-direct-retransmit":
            case "--no-quic-fec-direct-retransmit": key = "direct-retransmit"; break;
            case "--quic-fec-allow-plain-fallback":
            case "--no-quic-fec-allow-plain-fallback": key = "allow-plain-fallback"; break;
            case "--quic-fec-tcp":
            case "--no-quic-fec-tcp": key = "tcp-fec"; break;
            case "--quic-fec-udp":
            case "--no-quic-fec-udp": key = "udp-fec"; break;
            default: return QuicFecOptionParseResult.NotRecognized;
        }
        if (!seen.Add(key))
        {
            error = argument + " conflicts with an earlier QUIC-FEC tuning flag for " + key + ".";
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
        QuicFecOverrides next = overrides ?? new QuicFecOverrides();
        switch (argument)
        {
            case "--quic-fec-block-k":
                if (!TryInt(value!, 8, 64, out int blockK)) { error = "--quic-fec-block-k must be an integer between 8 and 64."; return QuicFecOptionParseResult.Error; }
                next = next with { MaxBlockK = blockK };
                break;
            case "--quic-fec-parity-r":
                if (!TryInt(value!, 0, 96, out int parityR)) { error = "--quic-fec-parity-r must be an integer between 0 and 96."; return QuicFecOptionParseResult.Error; }
                next = next with { MaxParityR = parityR };
                break;
            case "--quic-fec-symbol-bytes":
                if (!TryInt(value!, 64, 1400, out int symbolBytes)) { error = "--quic-fec-symbol-bytes must be an integer between 64 and 1400."; return QuicFecOptionParseResult.Error; }
                next = next with { MaxSymbolBytes = symbolBytes };
                break;
            case "--quic-fec-block-flush-ms":
                if (!TryInt(value!, 1, 50, out int flushMs)) { error = "--quic-fec-block-flush-ms must be an integer between 1 and 50."; return QuicFecOptionParseResult.Error; }
                next = next with { BlockFlushMs = flushMs };
                break;
            case "--quic-fec-target-residual":
                if (!TryDouble(value!, 0.0001, 0.05, out double residual)) { error = "--quic-fec-target-residual must be a number between 0.0001 and 0.05."; return QuicFecOptionParseResult.Error; }
                next = next with { TargetResidual = residual };
                break;
            case "--quic-fec-max-overhead-ratio":
                if (!TryDouble(value!, 0, 1.5, out double ratio)) { error = "--quic-fec-max-overhead-ratio must be a number between 0 and 1.5."; return QuicFecOptionParseResult.Error; }
                next = next with { MaxOverheadRatio = ratio };
                break;
            case "--quic-fec-report-interval-ms":
                if (!TryInt(value!, 5, 100, out int reportMs)) { error = "--quic-fec-report-interval-ms must be an integer between 5 and 100."; return QuicFecOptionParseResult.Error; }
                next = next with { ReportIntervalMs = reportMs };
                break;
            case "--quic-fec-harq": next = next with { HarqEnabled = true }; break;
            case "--no-quic-fec-harq": next = next with { HarqEnabled = false }; break;
            case "--quic-fec-direct-retransmit": next = next with { DirectRetransmitEnabled = true }; break;
            case "--no-quic-fec-direct-retransmit": next = next with { DirectRetransmitEnabled = false }; break;
            case "--quic-fec-flow-window-bytes":
                if (!TryInt(value!, 1 * 1024 * 1024, 64 * 1024 * 1024, out int flowWindow)) { error = "--quic-fec-flow-window-bytes must be an integer between 1048576 and 67108864."; return QuicFecOptionParseResult.Error; }
                next = next with { FlowWindowBytes = flowWindow };
                break;
            case "--quic-fec-connection-window-bytes":
                if (!TryInt(value!, 1 * 1024 * 1024, 256 * 1024 * 1024, out int connectionWindow)) { error = "--quic-fec-connection-window-bytes must be an integer between 1048576 and 268435456."; return QuicFecOptionParseResult.Error; }
                next = next with { ConnectionWindowBytes = connectionWindow };
                break;
            case "--quic-fec-max-blocks-ahead":
                if (!TryInt(value!, 1, 512, out int blocksAhead)) { error = "--quic-fec-max-blocks-ahead must be an integer between 1 and 512."; return QuicFecOptionParseResult.Error; }
                next = next with { MaxBlocksAhead = blocksAhead };
                break;
            case "--quic-fec-allow-plain-fallback": next = next with { AllowPlainFallback = true }; break;
            case "--no-quic-fec-allow-plain-fallback": next = next with { AllowPlainFallback = false }; break;
            case "--quic-fec-tcp": next = next with { TcpFec = true }; break;
            case "--no-quic-fec-tcp": next = next with { TcpFec = false }; break;
            case "--quic-fec-udp": next = next with { UdpFec = true }; break;
            case "--no-quic-fec-udp": next = next with { UdpFec = false }; break;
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

/// <summary>Result of parsing a QUIC-FEC option token.</summary>
public enum QuicFecOptionParseResult
{
    /// <summary>The token is not a --quic-fec-* tuning flag.</summary>
    NotRecognized,
    /// <summary>The token was parsed and applied to the overrides.</summary>
    Parsed,
    /// <summary>The token was recognized but its value or duplicate use is invalid.</summary>
    Error,
}
