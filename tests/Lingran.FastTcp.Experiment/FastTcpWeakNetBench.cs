using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.FastTcp.Experiment;

/// <summary>
/// Local-only FastTCP weak-network directional validation. Both endpoints, the synthetic packet shaper, TLS/TunnelCore,
/// kernel TCP entry and loopback TcpExit backend share one process. The shaper is an emulated link (serialization,
/// propagation delay, seeded random loss, queue drops), NOT a WAN or hard-gate measurement. Forward loss applies to the
/// client-to-server payload direction, matching StreamCore.Bench WeakNetBench.
/// </summary>
internal static class FastTcpWeakNetBench
{
    internal const int ChunkBytes = 64 * 1024;

    internal sealed class ProtocolTuning
    {
        public string RateControl = "bbr";
        public string ParityMode = "adaptive";
        public int ParityRows = 12;
        public int MaxParityRows = 20;
        public int ExtraRepairRows = 8;
        public double InitialLoss = 0.05;
        public double FailureTarget = 0.02;
        public double LossEwmaAlpha = 0.10;
        public int MidLossRows = 3;
        public int ProbeRows = 1;
        public int RepairRedundancy = 1;
        public int RepairMaxPerReport = 4;
        public int MaxDataRepairs = 4;
        public int RepairBytesPerReport = 8 << 10;
        public bool PartialParityScale = false;
        public double ProbeGain = 1.10;
        public int ProbeIntervalRounds = 8;
        public double DrainGain = 0.80;
        public double PacingMargin = 0.04;
        public double StartupOvershootCap = 1.18;
        public double RttAlarmMinMs = 10.0;
        public double LossSpikeFraction = 0.08;
        public int TailFlushMs = 1;
        public double StartupRateGuardMbps = 0.0;
        public bool CongestionAwareParity = false;
        public bool BbrIgnoreCongestedLossBaseline = false;
        public bool AdaptiveFlowWindow = false;
        public int AdaptiveFlowWindowMinBytes = 1024 * 1024;
        public double AdaptiveFlowWindowBdpFactor = 2.0;
        public double AdaptiveFlowWindowUpgradeMbps = 35.0;
    }

    public static async Task<int> RunAsync(string[] args)
    {
        double lossPct = 1.0;
        double reverseLossPct = 0.0;
        double rttMs = 20.0;
        double linkMbps = 100.0;
        double rateMbps = 50.0;
        double tailSkipPercent = 25.0;
        string layer = "full";
        int totalMib = 16;
        int warmupMib = 4;
        int queueKib = 1024;
        int flowWindowBytes = 4 * 1024 * 1024;
        int symbolBytes = 1408;
        bool recordLook = true;
        ulong seed = 7;
        string label = "";
        string? outPath = null;
        ProtocolTuning tuning = new();
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            string Value() => i + 1 < args.Length ? args[++i] : throw new ArgumentException("Missing value after " + arg);
            switch (arg)
            {
                case "--loss-pct": lossPct = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--reverse-loss-pct": reverseLossPct = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--rtt-ms": rttMs = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--link-mbps": linkMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--rate-mbps" or "--initial-rate-mbps": rateMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--cc": tuning.RateControl = Value().ToLowerInvariant(); break;
                case "--parity": tuning.ParityMode = Value().ToLowerInvariant(); break;
                case "--parity-rows": tuning.ParityRows = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--max-parity-rows": tuning.MaxParityRows = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--extra-repair-rows": tuning.ExtraRepairRows = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--initial-loss": tuning.InitialLoss = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--failure-target": tuning.FailureTarget = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--loss-ewma-alpha": tuning.LossEwmaAlpha = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--mid-loss-rows": tuning.MidLossRows = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--probe-rows": tuning.ProbeRows = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--repair-redundancy": tuning.RepairRedundancy = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--repair-max-per-report": tuning.RepairMaxPerReport = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--max-data-repairs": tuning.MaxDataRepairs = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--repair-bytes-per-report": tuning.RepairBytesPerReport = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--partial-parity-scale": tuning.PartialParityScale = ParseBool(Value(), "--partial-parity-scale"); break;
                case "--probe-gain": tuning.ProbeGain = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--probe-interval-rounds": tuning.ProbeIntervalRounds = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--drain-gain": tuning.DrainGain = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--pacing-margin": tuning.PacingMargin = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--startup-overshoot-cap": tuning.StartupOvershootCap = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--rtt-alarm-min-ms": tuning.RttAlarmMinMs = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--loss-spike-fraction": tuning.LossSpikeFraction = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--tail-flush-ms": tuning.TailFlushMs = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--startup-rate-guard": tuning.StartupRateGuardMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--congestion-aware-parity": tuning.CongestionAwareParity = ParseBool(Value(), "--congestion-aware-parity"); break;
                case "--bbr-ignore-congested-loss-baseline": tuning.BbrIgnoreCongestedLossBaseline = ParseBool(Value(), "--bbr-ignore-congested-loss-baseline"); break;
                case "--adaptive-flow-window": tuning.AdaptiveFlowWindow = ParseBool(Value(), "--adaptive-flow-window"); break;
                case "--adaptive-flow-window-min-bytes": tuning.AdaptiveFlowWindowMinBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--adaptive-flow-window-bdp-factor": tuning.AdaptiveFlowWindowBdpFactor = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--adaptive-flow-window-upgrade-mbps": tuning.AdaptiveFlowWindowUpgradeMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--bytes-mib": totalMib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--warmup-mib": warmupMib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--queue-kib": queueKib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--flow-window-bytes": flowWindowBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--symbol-bytes": symbolBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--record-look": recordLook = ParseBool(Value(), "--record-look"); break;
                case "--tail-skip-percent": tailSkipPercent = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--layer": layer = Value().ToLowerInvariant(); break;
                case "--seed": seed = ulong.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--label": label = Value(); break;
                case "--out": outPath = Value(); break;
                default: throw new ArgumentException("Unknown weaknet-fasttcp argument: " + arg);
            }
        }
        if (totalMib < 1 || warmupMib < 1 || warmupMib >= totalMib) throw new ArgumentException("--warmup-mib must be positive and less than --bytes-mib.");
        if (chunkTotal(totalMib) % ChunkBytes != 0 || warmupMib * 1024 * 1024 % ChunkBytes != 0) throw new ArgumentException("--bytes-mib and --warmup-mib must align to 64 KiB chunks.");
        if (lossPct is < 0 or > 100 || reverseLossPct is < 0 or > 100) throw new ArgumentException("loss percentages must be 0..100.");
        if (rttMs <= 0 || linkMbps <= 0 || rateMbps <= 0) throw new ArgumentException("rtt/link/rate must be positive.");
        if (queueKib < 1 || flowWindowBytes < 512 || symbolBytes is < 64 or > StreamCoreWire.WireMaxSymbolBytes) throw new ArgumentException("queue/window/symbol setting out of range.");
        if (tailSkipPercent is < 0 or >= 100) throw new ArgumentException("--tail-skip-percent must be in [0,100).");
        if (layer is not ("full" or "tls")) throw new ArgumentException("--layer must be full or tls.");
        ValidateTuning(tuning);

        string line;
        int exitCode = 0;
        try
        {
            line = await RunOnceAsync(lossPct, reverseLossPct, rttMs, linkMbps, rateMbps, totalMib, warmupMib,
                (long)queueKib << 10, flowWindowBytes, symbolBytes, recordLook, seed, label, tailSkipPercent, layer, tuning).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            exitCode = 1;
            line = JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["kind"] = "fasttcp-weaknet",
                ["layer"] = layer,
                ["label"] = label,
                ["valid"] = false,
                ["error"] = exception.ToString(),
                ["lossPct"] = lossPct,
                ["rttMs"] = rttMs,
                ["linkMbps"] = linkMbps,
                ["rateMbps"] = rateMbps,
                ["flowWindowBytes"] = flowWindowBytes,
                ["recordLook"] = recordLook,
                ["symbolBytes"] = symbolBytes,
                ["seed"] = seed,
            });
            Console.Error.WriteLine("WEAKNET_FASTTCP_ERROR " + exception);
        }
        Console.WriteLine("WEAKNET_FASTTCP " + line);
        if (!string.IsNullOrEmpty(outPath))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
            File.AppendAllText(outPath, line + Environment.NewLine);
        }
        return exitCode;
    }

    private static long chunkTotal(int mib) => (long)mib * 1024 * 1024;

    internal static void ValidateTuning(ProtocolTuning t)
    {
        if (t.RateControl is not ("bbr" or "fate")) throw new ArgumentException("--cc must be bbr or fate.");
        if (t.ParityMode is not ("adaptive" or "fixed")) throw new ArgumentException("--parity must be adaptive or fixed.");
        if (t.ParityRows is < 1 or > 32) throw new ArgumentException("--parity-rows must be 1..32.");
        if (t.MaxParityRows is < 1 or > 32) throw new ArgumentException("--max-parity-rows must be 1..32.");
        if (t.ExtraRepairRows is < 0 or > 32) throw new ArgumentException("--extra-repair-rows must be 0..32.");
        int totalRows = (t.ParityMode == "adaptive" ? t.MaxParityRows : t.ParityRows) + t.ExtraRepairRows;
        if (totalRows > 32) throw new ArgumentException("total parity rows (max/base + extra) must be <= 32; got " + totalRows + ".");
        if (!(t.InitialLoss >= 0 && t.InitialLoss < 1)) throw new ArgumentException("--initial-loss must be in [0,1).");
        if (!(t.FailureTarget > 0 && t.FailureTarget < 1)) throw new ArgumentException("--failure-target must be in (0,1).");
        if (!(t.LossEwmaAlpha > 0 && t.LossEwmaAlpha <= 0.5)) throw new ArgumentException("--loss-ewma-alpha must be in (0,0.5].");
        if (t.MidLossRows < 1 || t.MidLossRows > t.MaxParityRows) throw new ArgumentException("--mid-loss-rows must be in [1,--max-parity-rows].");
        if (t.ProbeRows < 0 || t.ProbeRows > t.MaxParityRows) throw new ArgumentException("--probe-rows must be in [0,--max-parity-rows].");
        if (t.RepairRedundancy is < 0 or > 4) throw new ArgumentException("--repair-redundancy must be 0..4.");
        if (t.RepairMaxPerReport < 1) throw new ArgumentException("--repair-max-per-report must be >= 1.");
        if (t.MaxDataRepairs is < 1 or > 1024) throw new ArgumentException("--max-data-repairs must be 1..1024.");
        if (t.RepairBytesPerReport is < 2048 or > (1 << 20)) throw new ArgumentException("--repair-bytes-per-report must be 2048..1048576.");
        if (!(t.ProbeGain >= 1.0 && t.ProbeGain <= 2.0)) throw new ArgumentException("--probe-gain must be in [1,2].");
        if (t.ProbeIntervalRounds < 1 || t.ProbeIntervalRounds > 64) throw new ArgumentException("--probe-interval-rounds must be 1..64.");
        if (!(t.DrainGain > 0.2 && t.DrainGain <= 1.0)) throw new ArgumentException("--drain-gain must be in (0.2,1].");
        if (!(t.PacingMargin >= 0 && t.PacingMargin < 0.5)) throw new ArgumentException("--pacing-margin must be in [0,0.5).");
        if (!(t.StartupOvershootCap >= 1.0 && t.StartupOvershootCap <= 2.0)) throw new ArgumentException("--startup-overshoot-cap must be in [1,2].");
        if (!(t.RttAlarmMinMs >= 0 && t.RttAlarmMinMs < 5000)) throw new ArgumentException("--rtt-alarm-min-ms must be in [0,5000).");
        if (!(t.LossSpikeFraction >= 0 && t.LossSpikeFraction <= 1)) throw new ArgumentException("--loss-spike-fraction must be in [0,1].");
        if (t.TailFlushMs < 0 || t.TailFlushMs > 1000) throw new ArgumentException("--tail-flush-ms must be 0..1000.");
        if (!(t.StartupRateGuardMbps >= 0 && t.StartupRateGuardMbps < 10000)) throw new ArgumentException("--startup-rate-guard must be in [0,10000).");
        if (t.AdaptiveFlowWindowMinBytes < 4096 || t.AdaptiveFlowWindowMinBytes > TunnelProtocol.MaxFlowWindowBytes) throw new ArgumentException("--adaptive-flow-window-min-bytes must be in 4096..16777216.");
        if (!(t.AdaptiveFlowWindowBdpFactor >= 1.0 && t.AdaptiveFlowWindowBdpFactor <= 8.0)) throw new ArgumentException("--adaptive-flow-window-bdp-factor must be in [1,8].");
        if (!(t.AdaptiveFlowWindowUpgradeMbps >= 1.0 && t.AdaptiveFlowWindowUpgradeMbps <= 1000.0)) throw new ArgumentException("--adaptive-flow-window-upgrade-mbps must be in [1,1000].");
    }

    internal static bool TrySetTuningOption(ProtocolTuning tuning, string arg, Func<string> value)
    {
        switch (arg)
        {
            case "--cc": tuning.RateControl = value().ToLowerInvariant(); return true;
            case "--parity": tuning.ParityMode = value().ToLowerInvariant(); return true;
            case "--parity-rows": tuning.ParityRows = int.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--max-parity-rows": tuning.MaxParityRows = int.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--extra-repair-rows": tuning.ExtraRepairRows = int.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--initial-loss": tuning.InitialLoss = double.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--failure-target": tuning.FailureTarget = double.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--loss-ewma-alpha": tuning.LossEwmaAlpha = double.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--mid-loss-rows": tuning.MidLossRows = int.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--probe-rows": tuning.ProbeRows = int.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--repair-redundancy": tuning.RepairRedundancy = int.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--repair-max-per-report": tuning.RepairMaxPerReport = int.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--max-data-repairs": tuning.MaxDataRepairs = int.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--repair-bytes-per-report": tuning.RepairBytesPerReport = int.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--partial-parity-scale": tuning.PartialParityScale = value().ToLowerInvariant() is "on" or "true" or "1"; return true;
            case "--probe-gain": tuning.ProbeGain = double.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--probe-interval-rounds": tuning.ProbeIntervalRounds = int.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--drain-gain": tuning.DrainGain = double.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--pacing-margin": tuning.PacingMargin = double.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--startup-overshoot-cap": tuning.StartupOvershootCap = double.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--rtt-alarm-min-ms": tuning.RttAlarmMinMs = double.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--loss-spike-fraction": tuning.LossSpikeFraction = double.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--tail-flush-ms": tuning.TailFlushMs = int.Parse(value(), CultureInfo.InvariantCulture); return true;
            case "--startup-rate-guard": tuning.StartupRateGuardMbps = double.Parse(value(), CultureInfo.InvariantCulture); return true;
                case "--congestion-aware-parity": tuning.CongestionAwareParity = value().ToLowerInvariant() is "on" or "true" or "1"; return true;
                case "--bbr-ignore-congested-loss-baseline": tuning.BbrIgnoreCongestedLossBaseline = ParseBool(value(), "--bbr-ignore-congested-loss-baseline"); return true;
                case "--adaptive-flow-window": tuning.AdaptiveFlowWindow = ParseBool(value(), "--adaptive-flow-window"); return true;
                case "--adaptive-flow-window-min-bytes": tuning.AdaptiveFlowWindowMinBytes = int.Parse(value(), CultureInfo.InvariantCulture); return true;
                case "--adaptive-flow-window-bdp-factor": tuning.AdaptiveFlowWindowBdpFactor = double.Parse(value(), CultureInfo.InvariantCulture); return true;
                case "--adaptive-flow-window-upgrade-mbps": tuning.AdaptiveFlowWindowUpgradeMbps = double.Parse(value(), CultureInfo.InvariantCulture); return true;
            default: return false;
        }
    }

    internal static void AppendTuningArgs(List<string> args, ProtocolTuning t)
    {
        args.AddRange(new[]
        {
            "--cc", t.RateControl, "--parity", t.ParityMode,
            "--parity-rows", t.ParityRows.ToString(CultureInfo.InvariantCulture),
            "--max-parity-rows", t.MaxParityRows.ToString(CultureInfo.InvariantCulture),
            "--extra-repair-rows", t.ExtraRepairRows.ToString(CultureInfo.InvariantCulture),
            "--initial-loss", t.InitialLoss.ToString("R", CultureInfo.InvariantCulture),
            "--failure-target", t.FailureTarget.ToString("R", CultureInfo.InvariantCulture),
            "--loss-ewma-alpha", t.LossEwmaAlpha.ToString("R", CultureInfo.InvariantCulture),
            "--mid-loss-rows", t.MidLossRows.ToString(CultureInfo.InvariantCulture),
            "--probe-rows", t.ProbeRows.ToString(CultureInfo.InvariantCulture),
            "--repair-redundancy", t.RepairRedundancy.ToString(CultureInfo.InvariantCulture),
            "--repair-max-per-report", t.RepairMaxPerReport.ToString(CultureInfo.InvariantCulture),
            "--max-data-repairs", t.MaxDataRepairs.ToString(CultureInfo.InvariantCulture),
            "--repair-bytes-per-report", t.RepairBytesPerReport.ToString(CultureInfo.InvariantCulture),
            "--partial-parity-scale", t.PartialParityScale ? "on" : "off",
            "--probe-gain", t.ProbeGain.ToString("R", CultureInfo.InvariantCulture),
            "--probe-interval-rounds", t.ProbeIntervalRounds.ToString(CultureInfo.InvariantCulture),
            "--drain-gain", t.DrainGain.ToString("R", CultureInfo.InvariantCulture),
            "--pacing-margin", t.PacingMargin.ToString("R", CultureInfo.InvariantCulture),
            "--startup-overshoot-cap", t.StartupOvershootCap.ToString("R", CultureInfo.InvariantCulture),
            "--rtt-alarm-min-ms", t.RttAlarmMinMs.ToString("R", CultureInfo.InvariantCulture),
            "--loss-spike-fraction", t.LossSpikeFraction.ToString("R", CultureInfo.InvariantCulture),
            "--tail-flush-ms", t.TailFlushMs.ToString(CultureInfo.InvariantCulture),
            "--startup-rate-guard", t.StartupRateGuardMbps.ToString("R", CultureInfo.InvariantCulture),
            "--congestion-aware-parity", t.CongestionAwareParity ? "on" : "off",
            "--bbr-ignore-congested-loss-baseline", t.BbrIgnoreCongestedLossBaseline ? "on" : "off",
            "--adaptive-flow-window", t.AdaptiveFlowWindow ? "on" : "off",
            "--adaptive-flow-window-min-bytes", t.AdaptiveFlowWindowMinBytes.ToString(CultureInfo.InvariantCulture),
            "--adaptive-flow-window-bdp-factor", t.AdaptiveFlowWindowBdpFactor.ToString("R", CultureInfo.InvariantCulture),
            "--adaptive-flow-window-upgrade-mbps", t.AdaptiveFlowWindowUpgradeMbps.ToString("R", CultureInfo.InvariantCulture),
        });
    }

    internal static Dictionary<string, object?> DescribeTuning(ProtocolTuning t) => new()
    {
        ["rateControl"] = t.RateControl,
        ["parity"] = t.ParityMode,
        ["parityRows"] = t.ParityRows,
        ["maxParityRows"] = t.MaxParityRows,
        ["extraRepairRows"] = t.ExtraRepairRows,
        ["initialLoss"] = t.InitialLoss,
        ["failureTarget"] = t.FailureTarget,
        ["lossEwmaAlpha"] = t.LossEwmaAlpha,
        ["midLossRows"] = t.MidLossRows,
        ["probeRows"] = t.ProbeRows,
        ["repairRedundancy"] = t.RepairRedundancy,
        ["repairMaxPerReport"] = t.RepairMaxPerReport,
        ["maxDataRepairs"] = t.MaxDataRepairs,
        ["repairBytesPerReport"] = t.RepairBytesPerReport,
        ["partialParityScale"] = t.PartialParityScale,
        ["probeGain"] = t.ProbeGain,
        ["probeIntervalRounds"] = t.ProbeIntervalRounds,
        ["drainGain"] = t.DrainGain,
        ["pacingMargin"] = t.PacingMargin,
        ["startupOvershootCap"] = t.StartupOvershootCap,
        ["rttAlarmMinMs"] = t.RttAlarmMinMs,
        ["lossSpikeFraction"] = t.LossSpikeFraction,
        ["tailFlushMs"] = t.TailFlushMs,
        ["startupRateGuardMbps"] = t.StartupRateGuardMbps,
            ["congestionAwareParity"] = t.CongestionAwareParity,
            ["bbrIgnoreCongestedLossBaseline"] = t.BbrIgnoreCongestedLossBaseline,
            ["adaptiveFlowWindow"] = t.AdaptiveFlowWindow,
            ["adaptiveFlowWindowMinBytes"] = t.AdaptiveFlowWindowMinBytes,
            ["adaptiveFlowWindowBdpFactor"] = t.AdaptiveFlowWindowBdpFactor,
            ["adaptiveFlowWindowUpgradeMbps"] = t.AdaptiveFlowWindowUpgradeMbps,
    };

    internal static ProtocolConfig CreateProtocol(double rateMbps, int symbolBytes, bool recordLook, ProtocolTuning? tuning = null)
    {
        tuning ??= new ProtocolTuning();
        // Mirrors the StreamCore WeakNetBench adaptive-BBR profile, with the TLS-record-look geometry symbol size.
        var config = new ProtocolConfig
        {
            RateControlMode = tuning.RateControl == "fate" ? RateControlMode.Fate : RateControlMode.Bbr,
            AdaptiveParity = tuning.ParityMode == "adaptive",
            AdaptiveMaxBaseParityRows = tuning.MaxParityRows,
            BaseParityRows = tuning.ParityRows,
            MaxExtraRepairRows = tuning.ExtraRepairRows,
            AdaptiveInitialLossEstimate = tuning.InitialLoss,
            AdaptiveBlockFailureTarget = tuning.FailureTarget,
            AdaptiveMidLossMaxBaseRows = tuning.MidLossRows,
            AdaptiveLossEwmaAlpha = tuning.LossEwmaAlpha,
            AdaptivePartialBlockParityScaling = tuning.PartialParityScale,
            AdaptiveParitySuppressCongestionExpansion = tuning.CongestionAwareParity,
            AdaptiveMinDeltaPackets = 64,
            AdaptiveProbeBaseParityRows = tuning.ProbeRows,
            K = 64,
            SymbolBytes = symbolBytes,
            MtuBytes = 1500,
            ReportIntervalMs = 5,
            LoopDrivenReports = true,
            TailFlushMs = tuning.TailFlushMs,
            KeepAliveIntervalMs = 0,
            WarmupDurationMs = 0,
            BurstPackets = 128,
            PrequeuePackets = 192,
            MaxSendBufferBytes = 8 << 20,
            MaxReceiveBufferBytes = 8 << 20,
            FlowWindowBytes = 64L << 20,
            FlowWindowRttFactor = 1.25,
            FlowWindowMinBytes = 0,
            WindowBlocks = 512,
            CloseTimeoutMs = 400,
            InitialRateMbps = rateMbps,
            FloorMbps = 1.0,
            RepairBytesPerSecond = 8 << 20,
            RepairBytesPerReport = tuning.RepairBytesPerReport,
            RepairMaxPerReport = tuning.RepairMaxPerReport,
            RepairRedundancyRows = tuning.RepairRedundancy,
            RepairRedundancyMinLoss = 0.03,
            RepairMinIntervalMs = 25,
            RepairSettleRttFraction = 0.5,
            EnableLinuxBatchIo = true,
            BbrRttAlarmMinMs = tuning.RttAlarmMinMs,
            BbrLossSpikeFraction = tuning.LossSpikeFraction,
            BbrStartupOvershootCapRatio = tuning.StartupOvershootCap,
            BbrStartupRateGuardMbps = tuning.StartupRateGuardMbps,
            BbrIgnoreCongestedLossBaseline = tuning.BbrIgnoreCongestedLossBaseline,
            BbrBandwidthFilterMs = 2000,
            BbrPacingMargin = tuning.PacingMargin,
            ProbeGain = tuning.ProbeGain,
            ProbeIntervalRounds = tuning.ProbeIntervalRounds,
            DrainGain = tuning.DrainGain,
            MaxDataRepairsBeforeParity = tuning.MaxDataRepairs,
        };
        StreamCoreFairRatePolicy.EnsureFairCapacity(config);
        config.Validate();
        if (recordLook) FakeTcpStreamCoreGeometry.ValidateForRecordLook(config, isIpv6: false, tcpTimestamps: false);
        return config;
    }

    private static bool ParseBool(string value, string name) => value.ToLowerInvariant() switch
    {
        "on" or "true" or "1" => true,
        "off" or "false" or "0" => false,
        _ => throw new ArgumentException(name + " must be on or off."),
    };

    internal static void FillChunk(byte[] buffer, int chunkIndex, ulong seed)
    {
        ulong chunkSalt = unchecked((ulong)(uint)chunkIndex << 32);
        for (int j = 0; j < buffer.Length; j += 8)
        {
            ulong value = unchecked(chunkSalt ^ (ulong)(j / 8) * 0x9E3779B97F4A7C15UL ^ seed);
            BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(j, 8), value);
        }
    }

    internal static byte[] ExpectedHash(int chunkCount, ulong seed)
    {
        byte[] buffer = new byte[ChunkBytes];
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        for (int i = 0; i < chunkCount; i++)
        {
            FillChunk(buffer, i, seed);
            hash.AppendData(buffer);
        }
        return hash.GetHashAndReset();
    }

    private static double Percentile(double[] sorted, double p)
    {
        if (sorted.Length == 0) return 0;
        return sorted[Math.Clamp((int)Math.Ceiling(sorted.Length * p) - 1, 0, sorted.Length - 1)];
    }

    private static async Task<string> RunOnceAsync(double lossPct, double reverseLossPct, double rttMs, double linkMbps, double rateMbps,
        int totalMib, int warmupMib, long queueBytes, int flowWindowBytes, int symbolBytes, bool recordLook, ulong seed,
        string label, double tailSkipPercent, string layer, ProtocolTuning tuning)
    {
        long totalBytes = chunkTotal(totalMib);
        long warmupBytes = chunkTotal(warmupMib);
        int chunkCount = (int)(totalBytes / ChunkBytes);
        int warmupChunks = (int)(warmupBytes / ChunkBytes);
        int measuredChunks = chunkCount - warmupChunks;
        ProtocolConfig config = CreateProtocol(rateMbps, symbolBytes, recordLook, tuning);
        byte[] expectedHash = ExpectedHash(chunkCount, seed);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(180));
        using V2CarrierLabFixtures fixtures = V2CarrierLabFixtures.Create("localhost");
        var muxOptions = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = flowWindowBytes,
            AdaptiveFlowWindow = tuning.AdaptiveFlowWindow,
            AdaptiveFlowWindowMinBytes = tuning.AdaptiveFlowWindowMinBytes,
            AdaptiveFlowWindowBdpFactor = tuning.AdaptiveFlowWindowBdpFactor,
            AdaptiveFlowWindowUpgradeMbps = tuning.AdaptiveFlowWindowUpgradeMbps,
            MaxConcurrentFlows = 8,
            FlowOpenTimeout = TimeSpan.FromSeconds(10),
            IdleTimeout = TimeSpan.FromSeconds(30),
        };
        var clientTlsOptions = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost",
            TrustRoots = new X509Certificate2Collection { fixtures.Root },
            BearerToken = fixtures.BearerToken,
            ProtocolConfig = config,
            HandshakeTimeout = TimeSpan.FromSeconds(30),
            AdmissionTimeout = TimeSpan.FromSeconds(30),
        };
        var serverTlsOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = fixtures.Leaf,
            Authenticator = fixtures.Tokens,
            ProtocolConfig = config,
            HandshakeTimeout = TimeSpan.FromSeconds(30),
            AdmissionTimeout = TimeSpan.FromSeconds(30),
        };
        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
        var serverEndPoint = new IPEndPoint(IPAddress.Loopback, 18080);
        FakeTcpStreamCoreServer? streamServerRef = null;
        FakeTcpAppearanceClient? appClientRef = null;
        WeakNetShaper? shaper = null;
        FakeTcpAppearanceSessionTransport? serverTransport = null;
        StreamCoreTlsSession? serverTls = null;
        StreamCoreTlsSession? clientTls = null;
        TunnelSessionServer? tunnelServer = null;
        TunnelClientSession? tunnelClient = null;
        TunnelFlow? flow = null;
        Task backendTask = Task.CompletedTask;
        Task writerTask = Task.CompletedTask;
        string? timelineEnv = Environment.GetEnvironmentVariable("LINGRAN_T2_TIMELINE");
        string? timelinePath = string.IsNullOrWhiteSpace(timelineEnv) ? null
            : timelineEnv == "1" ? Path.Combine(Directory.GetCurrentDirectory(), "t2-timeline.jsonl") : timelineEnv;
        using var timelineStop = new CancellationTokenSource();
        Task timelineTask = Task.CompletedTask;
        long submittedChunks = 0;
        long bytesReadProgress = 0;
        try
        {
            shaper = new WeakNetShaper(linkMbps, rttMs, lossPct, reverseLossPct, queueBytes, seed,
                packet => appClientRef!.ProcessIncomingPacket(packet),
                packet => streamServerRef!.ProcessIncomingPacket(packet));
            FakeTcpStreamCoreServer streamServer = new(new FakeTcpAppearanceServerOptions
            {
                ListenEndPoint = serverEndPoint, AdmissionKey = fixtures.AdmissionKey, RequireAdmission = !recordLook, EnableCover = false,
                EnableTlsRecordLook = recordLook, EnableTcpTimestamps = false,
            }, shaper.ServerSink, protocolConfig: config);
            streamServerRef = streamServer;
            FakeTcpAppearanceClient appClient = new(new FakeTcpAppearanceClientOptions
            {
                LocalAddress = IPAddress.Loopback, ServerEndPoint = serverEndPoint, AdmissionKey = fixtures.AdmissionKey,
                EnableTlsRecordLook = recordLook, SendSynAdmissionToken = !recordLook,
                EnableTcpTimestamps = false,
                SynRetryMs = 200, MaxSynAttempts = 20,
            }, shaper.ClientSink);
            appClientRef = appClient;
            tunnelServer = layer == "full" ? new TunnelSessionServer(new TunnelEstablishedServerOptions
            {
                Authorizer = new AllowAllExitAuthorizer(),
                Connector = new SocketTcpExitConnector(),
                MuxOptions = muxOptions,
                MaxConcurrentSessions = 2,
                MaxConcurrentFlows = 8,
                RelayBufferSize = 64 * 1024,
                ConnectTimeout = TimeSpan.FromSeconds(10),
            }) : null;
            TunnelSessionServer? admittedServer = tunnelServer;
            var serverReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task serverTask = Task.Run(async () =>
            {
                try
                {
                    FakeTcpStreamCoreAcceptedSession accepted = await streamServer.AcceptAsync(timeout.Token).ConfigureAwait(false);
                    serverTransport = accepted.Transport;
                    serverTls = await StreamCoreTlsSecurity.CreateServerAsync(accepted.Transport, accepted.Context, serverTlsOptions, timeout.Token).ConfigureAwait(false);
                    if (layer == "full" && !admittedServer!.TryStartAdmittedSession(serverTls)) throw new IOException("TunnelSessionServer refused admitted TLS session.");
                    serverReady.TrySetResult();
                }
                catch (Exception exception)
                {
                    serverReady.TrySetException(exception);
                }
            }, timeout.Token);
            FakeTcpAppearanceSessionTransport clientTransport = await appClient.ConnectAsync(0, timeout.Token).ConfigureAwait(false);
            clientTls = await StreamCoreTlsSecurity.CreateClientAsync(clientTransport, clientTlsOptions, timeout.Token).ConfigureAwait(false);
            tunnelClient = layer == "full" ? TunnelClientSession.CreateAdmitted(clientTls, muxOptions) : null;
            await serverReady.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
            await serverTask.ConfigureAwait(false);
            if (layer == "full")
            {
                byte[] openPayload = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, backendPort));
                flow = await tunnelClient!.OpenFlowAsync(openPayload, timeout.Token).ConfigureAwait(false);
            }

            long[] submitTicks = new long[chunkCount];
            long[] completionTicks = new long[chunkCount];
            var backendAccepted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Process process = Process.GetCurrentProcess();
            TimeSpan cpuStart = default, cpuEnd = default;
            WeakNetSnapshot startSnapshot = default!, endSnapshot = default!;
            byte[]? actualHash = null;
            long bytesReceived = 0;
            long[]? computedCompletionTicks = null;

            async Task ReadDataAsync(Func<Memory<byte>, CancellationToken, ValueTask<int>> read)
            {
                byte[] readBuffer = new byte[ChunkBytes];
                using IncrementalHash actual = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                long received = 0;
                int boundary = 0;
                while (received < totalBytes)
                {
                    int n = await read(readBuffer.AsMemory(), timeout.Token).ConfigureAwait(false);
                    if (n == 0) throw new EndOfStreamException((layer == "full" ? "TcpExit backend" : "TLS stream") + " ended after " + received + " bytes.");
                    actual.AppendData(readBuffer, 0, n);
                    received += n;
                    Volatile.Write(ref bytesReadProgress, received);
                    long now = Stopwatch.GetTimestamp();
                    while (boundary < chunkCount && received >= (long)(boundary + 1) * ChunkBytes)
                    {
                        completionTicks[boundary] = now;
                        boundary++;
                        if (boundary == warmupChunks)
                        {
                            process.Refresh();
                            cpuStart = process.TotalProcessorTime;
                            startSnapshot = shaper.Snapshot();
                        }
                        if (boundary == chunkCount)
                        {
                            process.Refresh();
                            cpuEnd = process.TotalProcessorTime;
                            endSnapshot = shaper.Snapshot();
                        }
                    }
                }
                bytesReceived = received;
                actualHash = actual.GetHashAndReset();
                computedCompletionTicks = completionTicks;
            }

            if (layer == "full")
            {
                backendTask = Task.Run(async () =>
                {
                    using TcpClient backendClient = await backend.AcceptTcpClientAsync(timeout.Token).ConfigureAwait(false);
                    backendAccepted.TrySetResult();
                    NetworkStream stream = backendClient.GetStream();
                    await ReadDataAsync((buffer, token) => stream.ReadAsync(buffer, token)).ConfigureAwait(false);
                }, timeout.Token);
                await backendAccepted.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
                writerTask = Task.Run(async () =>
                {
                    byte[] chunk = new byte[ChunkBytes];
                    for (int i = 0; i < chunkCount; i++)
                    {
                        FillChunk(chunk, i, seed);
                        submitTicks[i] = Stopwatch.GetTimestamp();
                        await flow!.WriteAsync(chunk, timeout.Token).ConfigureAwait(false);
                        Interlocked.Increment(ref submittedChunks);
                    }
                    await flow!.CompleteWritesAsync(timeout.Token).ConfigureAwait(false);
                }, timeout.Token);
            }
            else
            {
                StreamCoreTlsSession serverSession = serverTls ?? throw new InvalidOperationException("server TLS session was not established.");
                backendTask = Task.Run(() => ReadDataAsync((buffer, token) => serverSession.ReadAsync(buffer, token)), timeout.Token);
                writerTask = Task.Run(async () =>
                {
                    byte[] chunk = new byte[ChunkBytes];
                    for (int i = 0; i < chunkCount; i++)
                    {
                        FillChunk(chunk, i, seed);
                        submitTicks[i] = Stopwatch.GetTimestamp();
                        await clientTls!.WriteAsync(chunk, timeout.Token).ConfigureAwait(false);
                        Interlocked.Increment(ref submittedChunks);
                    }
                    await clientTls!.FlushAsync(timeout.Token).ConfigureAwait(false);
                }, timeout.Token);
            }

            if (timelinePath is not null)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(timelinePath))!);
                Process samplerProcess = Process.GetCurrentProcess();
                long timelineStart = Stopwatch.GetTimestamp();
                timelineTask = Task.Run(async () =>
                {
                    try
                    {
                        await using var writer = new StreamWriter(new FileStream(timelinePath, FileMode.Create, FileAccess.Write, FileShare.Read));
                        while (!timelineStop.IsCancellationRequested)
                        {
                            try
                            {
                                samplerProcess.Refresh();
                                WeakNetSnapshot network = shaper.Snapshot();
                                var sample = new Dictionary<string, object?>
                                {
                                    ["tMs"] = Math.Round(Stopwatch.GetElapsedTime(timelineStart).TotalMilliseconds, 1),
                                    ["cpuSeconds"] = Math.Round(samplerProcess.TotalProcessorTime.TotalSeconds, 4),
                                    ["submittedChunks"] = Interlocked.Read(ref submittedChunks),
                                    ["bytesRead"] = Volatile.Read(ref bytesReadProgress),
                                    ["clientStreamCore"] = clientTls?.GetStreamCoreStats(),
                                    ["serverStreamCore"] = serverTls?.GetStreamCoreStats(),
                                    ["tunnel"] = tunnelServer?.GetStats(),
                                    ["appearanceServer"] = serverTransport?.GetStats(),
                                    ["appearanceClient"] = clientTransport.GetStats(),
                                    ["network"] = new Dictionary<string, object?>
                                    {
                                        ["forward"] = ToNetworkObject(network.Forward),
                                        ["reverse"] = ToNetworkObject(network.Reverse),
                                    },
                                };
                                await writer.WriteLineAsync(JsonSerializer.Serialize(sample)).ConfigureAwait(false);
                                await writer.FlushAsync().ConfigureAwait(false);
                            }
                            catch (Exception) { }
                            try { await Task.Delay(50, timelineStop.Token).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
                        }
                    }
                    catch (Exception) { }
                }, CancellationToken.None);
            }

            await Task.WhenAll(backendTask, writerTask).WaitAsync(timeout.Token).ConfigureAwait(false);
            shaper.ThrowIfFaulted();
            completionTicks = computedCompletionTicks ?? throw new InvalidOperationException("backend did not publish completion ticks.");
            actualHash ??= [];
            long endTick = completionTicks[chunkCount - 1];
            double freq = Stopwatch.Frequency;
            long windowBytes = totalBytes - warmupBytes;
            double windowSeconds = (endTick - submitTicks[warmupChunks]) / freq;
            double postWarmupSeconds = (endTick - completionTicks[warmupChunks - 1]) / freq;
            int skipChunks = (int)(measuredChunks * tailSkipPercent / 100.0);
            int tailBoundaryIndex = warmupChunks + skipChunks - 1;
            int tailChunks = chunkCount - (tailBoundaryIndex + 1);
            double tailSeconds = (endTick - completionTicks[tailBoundaryIndex]) / freq;
            double goodputMbps = windowBytes * 8.0 / windowSeconds / 1e6;
            double postWarmupMbps = windowBytes * 8.0 / postWarmupSeconds / 1e6;
            double tailMbps = (double)tailChunks * ChunkBytes * 8.0 / tailSeconds / 1e6;
            double cpuSeconds = (cpuEnd - cpuStart).TotalSeconds;
            double windowGib = windowBytes / (double)(1L << 30);
            var latencies = new double[measuredChunks];
            for (int i = 0; i < measuredChunks; i++) latencies[i] = (completionTicks[warmupChunks + i] - submitTicks[warmupChunks + i]) * 1000.0 / freq;
            var sortedLatencies = (double[])latencies.Clone();
            Array.Sort(sortedLatencies);
            double submitGapMaxMs = 0;
            int submitGapAtChunk = 0;
            for (int i = 1; i < chunkCount; i++)
            {
                double gap = (submitTicks[i] - submitTicks[i - 1]) * 1000.0 / freq;
                if (gap > submitGapMaxMs) { submitGapMaxMs = gap; submitGapAtChunk = i; }
            }
            double completionGapMaxMs = 0;
            for (int i = 1; i < chunkCount; i++)
            {
                double gap = (completionTicks[i] - completionTicks[i - 1]) * 1000.0 / freq;
                if (gap > completionGapMaxMs) completionGapMaxMs = gap;
            }
            WeakNetCounters forward = Subtract(endSnapshot.Forward, startSnapshot.Forward);
            WeakNetCounters reverse = Subtract(endSnapshot.Reverse, startSnapshot.Reverse);
            WeakNetCounters totalForward = endSnapshot.Forward;
            WeakNetCounters totalReverse = endSnapshot.Reverse;
            long wireBytes = forward.BytesIn + reverse.BytesIn;
            long wireDeliveredBytes = forward.BytesOut + reverse.BytesOut;
            long wirePackets = forward.PacketsIn + reverse.PacketsIn;
            long wireDeliveredPackets = forward.PacketsOut + reverse.PacketsOut;
            FakeTcpAppearanceTransportStats appearanceStats = serverTransport!.GetStats();
            StreamCoreSessionStats? streamStats = serverTls?.GetStreamCoreStats();
            object? tunnelStats = tunnelServer?.GetStats();
            bool exact = bytesReceived == totalBytes && completionTicks[chunkCount - 1] > 0;
            bool shaMatch = CryptographicOperations.FixedTimeEquals(expectedHash, actualHash);
            bool valid = exact && shaMatch;
            var result = new Dictionary<string, object?>
            {
                ["kind"] = "fasttcp-weaknet",
                ["layer"] = layer,
                ["label"] = label,
                ["valid"] = valid,
                ["mode"] = "bbr",
                ["recordLook"] = recordLook,
                ["symbolBytes"] = symbolBytes,
                ["exactBytes"] = exact,
                ["sha256Match"] = shaMatch,
                ["sha256Skipped"] = false,
                ["expectedSha256"] = Convert.ToHexString(expectedHash),
                ["actualSha256"] = Convert.ToHexString(actualHash),
                ["totalBytes"] = totalBytes,
                ["warmupBytes"] = warmupBytes,
                ["windowBytes"] = windowBytes,
                ["bytesRead"] = bytesReceived,
                ["chunkBytes"] = ChunkBytes,
                ["windowSeconds"] = Math.Round(windowSeconds, 6),
                ["postWarmupSeconds"] = Math.Round(postWarmupSeconds, 6),
                ["tailSeconds"] = Math.Round(tailSeconds, 6),
                ["elapsedSeconds"] = Math.Round((endTick - submitTicks[0]) / freq, 6),
                ["goodputMbps"] = Math.Round(goodputMbps, 3),
                ["postWarmupMbps"] = Math.Round(postWarmupMbps, 3),
                ["tailMbps"] = Math.Round(tailMbps, 3),
                ["tailSkipPercent"] = tailSkipPercent,
                ["tailChunks"] = tailChunks,
                ["cpuSeconds"] = Math.Round(cpuSeconds, 6),
                ["cpuSecondsPerGiB"] = Math.Round(cpuSeconds / windowGib, 3),
                ["latencyP50Ms"] = Math.Round(Percentile(sortedLatencies, 0.50), 4),
                ["latencyP95Ms"] = Math.Round(Percentile(sortedLatencies, 0.95), 4),
                ["latencyMaxMs"] = Math.Round(sortedLatencies[^1], 4),
                ["submitGapMaxMs"] = Math.Round(submitGapMaxMs, 3),
                ["submitGapAtChunk"] = submitGapAtChunk,
                ["completionGapMaxMs"] = Math.Round(completionGapMaxMs, 3),
                ["wireBytes"] = wireBytes,
                ["wireTotalBytes"] = totalForward.BytesIn + totalReverse.BytesIn,
                ["wireTotalPackets"] = totalForward.PacketsIn + totalReverse.PacketsIn,
                ["wireTotalPps"] = Math.Round((totalForward.PacketsIn + totalReverse.PacketsIn) / windowSeconds, 2),
                ["wireDeliveredBytes"] = wireDeliveredBytes,
                ["wirePackets"] = wirePackets,
                ["wireDeliveredPackets"] = wireDeliveredPackets,
                ["wirePps"] = Math.Round(wireDeliveredPackets / windowSeconds, 2),
                ["wireMbps"] = Math.Round(wireBytes * 8.0 / windowSeconds / 1e6, 3),
                ["wireBytesPerGiB"] = Math.Round(wireBytes / windowGib, 2),
                ["networkMeasured"] = new Dictionary<string, object?>
                {
                    ["forward"] = ToNetworkObject(forward),
                    ["reverse"] = ToNetworkObject(reverse),
                },
                ["networkTotal"] = new Dictionary<string, object?>
                {
                    ["forward"] = ToNetworkObject(totalForward),
                    ["reverse"] = ToNetworkObject(totalReverse),
                },
                ["config"] = new Dictionary<string, object?>
                {
                    ["lossPct"] = lossPct,
                    ["reverseLossPct"] = reverseLossPct,
                    ["rttMs"] = rttMs,
                    ["linkMbps"] = linkMbps,
                    ["rateMbps"] = rateMbps,
                    ["bytesMiB"] = totalMib,
                    ["warmupMiB"] = warmupMib,
                    ["chunkKiB"] = ChunkBytes / 1024,
                    ["queueKiB"] = (int)(queueBytes / 1024),
                    ["seed"] = seed,
                    ["flowWindowBytes"] = flowWindowBytes,
                    ["symbolBytes"] = symbolBytes,
                    ["recordLook"] = recordLook,
                    ["rateControl"] = tuning.RateControl,
                    ["parity"] = tuning.ParityMode,
                    ["parityRows"] = tuning.ParityRows,
                    ["maxParityRows"] = tuning.MaxParityRows,
                    ["extraRepairRows"] = tuning.ExtraRepairRows,
                    ["initialLoss"] = tuning.InitialLoss,
                    ["failureTarget"] = tuning.FailureTarget,
                    ["lossEwmaAlpha"] = tuning.LossEwmaAlpha,
                    ["midLossRows"] = tuning.MidLossRows,
                    ["probeRows"] = tuning.ProbeRows,
                    ["repairRedundancy"] = tuning.RepairRedundancy,
                    ["repairMaxPerReport"] = tuning.RepairMaxPerReport,
                    ["maxDataRepairs"] = tuning.MaxDataRepairs,
                    ["repairBytesPerReport"] = tuning.RepairBytesPerReport,
                    ["tailFlushMs"] = tuning.TailFlushMs,
                    ["flowWindowRttFactor"] = 1.25,
                    ["layer"] = layer,
                    ["protocolPacketWireBytes"] = config.PacketWireBytes,
                    ["tuning"] = DescribeTuning(tuning),
                },
                ["timelineFile"] = timelinePath,
                ["notes"] = layer == "full" ? "In-process synthetic link shim (not WAN/gate): TunnelFlow client write -> shared StreamCore/TLS1.3/TS1Q session -> appearance (record-look geometry) -> synthetic shaper -> server -> TcpExit loopback backend read; forward loss is client->server payload; wire counters are shaper offered/delivered IP packets including handshake." : "In-process synthetic link shim (not WAN/gate): TLS session write -> StreamCore/TLS1.3/TS1Q -> appearance (record-look geometry) -> synthetic shaper -> server TLS read; NO TunnelCore/TcpExit; forward loss is client->server payload; wire counters are shaper offered/delivered IP packets including handshake.",
                ["stats"] = new Dictionary<string, object?>
                {
                    ["appearance"] = appearanceStats,
                    ["appearanceClient"] = clientTransport.GetStats(),
                    ["streamCoreServer"] = streamStats,
                    ["streamCoreClient"] = clientTls?.GetStreamCoreStats(),
                    ["tunnel"] = tunnelStats,
                },
            };
            return JsonSerializer.Serialize(result);
        }
        finally
        {
            timelineStop.Cancel();
            try { await timelineTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception) { }
            timeout.Cancel();
            try { if (flow is not null) await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { shaper?.Dispose(); } catch (Exception) { }
            try { if (tunnelClient is not null) await tunnelClient.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (tunnelServer is not null) await tunnelServer.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (appClientRef is not null) await appClientRef.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (streamServerRef is not null) await streamServerRef.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { await Task.WhenAll(backendTask, writerTask).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private static WeakNetCounters Subtract(WeakNetCounters end, WeakNetCounters start) => new(
        end.PacketsIn - start.PacketsIn, end.PacketsOut - start.PacketsOut,
        end.BytesIn - start.BytesIn, end.BytesOut - start.BytesOut,
        end.RandomLoss - start.RandomLoss, end.QueueDrops - start.QueueDrops,
        end.InboundDrops - start.InboundDrops);

    private static Dictionary<string, object?> ToNetworkObject(WeakNetCounters c) => new()
    {
        ["packetsIn"] = c.PacketsIn, ["packetsOut"] = c.PacketsOut,
        ["bytesIn"] = c.BytesIn, ["bytesOut"] = c.BytesOut,
        ["randomLoss"] = c.RandomLoss, ["queueDrops"] = c.QueueDrops, ["inboundDrops"] = c.InboundDrops,
    };

    private sealed class AllowAllExitAuthorizer : ITcpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(true);
    }

    private sealed class WeakNetCounters
    {
        public long PacketsIn { get; init; }
        public long PacketsOut { get; init; }
        public long BytesIn { get; init; }
        public long BytesOut { get; init; }
        public long RandomLoss { get; init; }
        public long QueueDrops { get; init; }
        public long InboundDrops { get; init; }
        public WeakNetCounters() { }
        public WeakNetCounters(long packetsIn, long packetsOut, long bytesIn, long bytesOut, long randomLoss, long queueDrops, long inboundDrops)
        {
            PacketsIn = packetsIn; PacketsOut = packetsOut; BytesIn = bytesIn; BytesOut = bytesOut;
            RandomLoss = randomLoss; QueueDrops = queueDrops; InboundDrops = inboundDrops;
        }
    }

    private sealed class WeakNetSnapshot
    {
        public required WeakNetCounters Forward { get; init; }
        public required WeakNetCounters Reverse { get; init; }
    }

    private sealed class Packet
    {
        public byte[] Data = Array.Empty<byte>();
        public int Length;
        public long DueTicks;
    }

    private struct SplitMix64
    {
        private ulong _state;
        public SplitMix64(ulong seed) { _state = seed; }
        public ulong Next()
        {
            ulong z = _state += 0x9E3779B97F4A7C15UL;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
            return z ^ (z >> 31);
        }
        public double NextDouble() => (Next() >> 11) * (1.0 / 9007199254740992.0);
    }

    private sealed class Direction
    {
        public string Name = "";
        public double LossPct;
        public double RateBytesPerSecond;
        public long QueueLimitBytes;
        public SplitMix64 Rng;
        public long NextFreeTicks;
        public long PacketsIn, PacketsOut, BytesIn, BytesOut, RandomLoss, QueueDrops;
    }

    /// <summary>Seeded IP-packet shaper patterned after StreamCore.Bench WeakNetBench: one lock, one pump thread, per-direction FIFO serialization, half-RTT propagation delay and buffer-limited queue drops.</summary>
    private sealed class WeakNetShaper : IDisposable
    {
        private readonly object _sync = new();
        private readonly Queue<Packet> _clientToServer = new();
        private readonly Queue<Packet> _serverToClient = new();
        private readonly Direction _forward;
        private readonly Direction _reverse;
        private readonly Action<ReadOnlyMemory<byte>> _deliverToClient;
        private readonly Action<ReadOnlyMemory<byte>> _deliverToServer;
        private readonly Thread _thread;
        private readonly long _freq = Stopwatch.Frequency;
        private readonly double _delayTicks;
        private bool _stop;
        private Exception? _failure;

        public IFakeTcpPacketSink ClientSink { get; }
        public IFakeTcpPacketSink ServerSink { get; }

        public WeakNetShaper(double linkMbps, double rttMs, double lossPct, double reverseLossPct, long queueBytes, ulong seed,
            Action<ReadOnlyMemory<byte>> deliverToClient, Action<ReadOnlyMemory<byte>> deliverToServer)
        {
            double rate = linkMbps * 1_000_000.0 / 8.0;
            _delayTicks = rttMs / 2.0 / 1000.0 * _freq;
            _forward = new Direction { Name = "clientToServer", LossPct = lossPct, RateBytesPerSecond = rate, QueueLimitBytes = queueBytes, Rng = new SplitMix64(seed * 2UL + 1UL) };
            _reverse = new Direction { Name = "serverToClient", LossPct = reverseLossPct, RateBytesPerSecond = rate, QueueLimitBytes = queueBytes, Rng = new SplitMix64(seed * 2UL + 2UL) };
            _deliverToClient = deliverToClient;
            _deliverToServer = deliverToServer;
            ClientSink = new Sink(this, fromClient: true);
            ServerSink = new Sink(this, fromClient: false);
            _thread = new Thread(Pump) { IsBackground = true, Name = "fasttcp-weaknet-shaper" };
            _thread.Start();
        }

        public void Send(bool fromClient, ReadOnlySpan<byte> payload)
        {
            Direction dir = fromClient ? _forward : _reverse;
            Queue<Packet> queue = fromClient ? _clientToServer : _serverToClient;
            lock (_sync)
            {
                dir.PacketsIn++;
                dir.BytesIn += payload.Length;
                if (_stop) return;
                if (dir.LossPct > 0 && dir.Rng.NextDouble() * 100.0 < dir.LossPct)
                {
                    dir.RandomLoss++;
                    return;
                }
                long now = Stopwatch.GetTimestamp();
                long serializationTicks = Math.Max(1L, (long)Math.Ceiling(payload.Length * _freq / dir.RateBytesPerSecond));
                long start = Math.Max(now, dir.NextFreeTicks);
                long finish = start + serializationTicks;
                double pendingSeconds = Math.Max(0, dir.NextFreeTicks - now) / (double)_freq;
                double queuedBytes = pendingSeconds * dir.RateBytesPerSecond;
                if (queuedBytes + payload.Length > dir.QueueLimitBytes)
                {
                    dir.QueueDrops++;
                    return;
                }
                dir.NextFreeTicks = finish;
                byte[] data = ArrayPool<byte>.Shared.Rent(payload.Length);
                payload.CopyTo(data);
                queue.Enqueue(new Packet { Data = data, Length = payload.Length, DueTicks = finish + (long)_delayTicks });
                Monitor.PulseAll(_sync);
            }
        }

        private void Pump()
        {
            try
            {
                while (true)
                {
                    lock (_sync)
                    {
                        while (true)
                        {
                            if (_stop) return;
                            long now = Stopwatch.GetTimestamp();
                            while (true)
                            {
                                Packet? pa = _clientToServer.Count > 0 ? _clientToServer.Peek() : null;
                                Packet? pb = _serverToClient.Count > 0 ? _serverToClient.Peek() : null;
                                if (pa is null && pb is null) break;
                                bool takeA = pa is not null && (pb is null || pa.DueTicks <= pb.DueTicks);
                                Packet next = takeA ? pa! : pb!;
                                if (next.DueTicks > now) break;
                                if (takeA)
                                {
                                    _clientToServer.Dequeue();
                                    _forward.PacketsOut++;
                                    _forward.BytesOut += next.Length;
                                    _deliverToServer(next.Data.AsMemory(0, next.Length));
                                }
                                else
                                {
                                    _serverToClient.Dequeue();
                                    _reverse.PacketsOut++;
                                    _reverse.BytesOut += next.Length;
                                    _deliverToClient(next.Data.AsMemory(0, next.Length));
                                }
                                ArrayPool<byte>.Shared.Return(next.Data);
                            }
                            Packet? qa = _clientToServer.Count > 0 ? _clientToServer.Peek() : null;
                            Packet? qb = _serverToClient.Count > 0 ? _serverToClient.Peek() : null;
                            long earliest = long.MaxValue;
                            if (qa is not null) earliest = Math.Min(earliest, qa.DueTicks);
                            if (qb is not null) earliest = Math.Min(earliest, qb.DueTicks);
                            if (earliest == long.MaxValue) { Monitor.Wait(_sync); continue; }
                            long delta = earliest - Stopwatch.GetTimestamp();
                            if (delta > 0)
                            {
                                long ms = (long)Math.Ceiling(delta * 1000.0 / _freq);
                                Monitor.Wait(_sync, (int)Math.Clamp(ms, 1, 50));
                            }
                        }
                    }
                }
            }
            catch (Exception exception)
            {
                lock (_sync)
                {
                    _failure = exception;
                    _stop = true;
                }
            }
        }

        public WeakNetSnapshot Snapshot()
        {
            lock (_sync)
            {
                return new WeakNetSnapshot
                {
                    Forward = new WeakNetCounters(_forward.PacketsIn, _forward.PacketsOut, _forward.BytesIn, _forward.BytesOut, _forward.RandomLoss, _forward.QueueDrops, 0),
                    Reverse = new WeakNetCounters(_reverse.PacketsIn, _reverse.PacketsOut, _reverse.BytesIn, _reverse.BytesOut, _reverse.RandomLoss, _reverse.QueueDrops, 0),
                };
            }
        }

        public void ThrowIfFaulted()
        {
            lock (_sync)
            {
                if (_failure is not null) throw new InvalidOperationException("Synthetic wire handler failed.", _failure);
            }
        }

        public void Dispose()
        {
            lock (_sync) { _stop = true; Monitor.PulseAll(_sync); }
            _thread.Join(1000);
            lock (_sync)
            {
                while (_clientToServer.Count > 0) ArrayPool<byte>.Shared.Return(_clientToServer.Dequeue().Data);
                while (_serverToClient.Count > 0) ArrayPool<byte>.Shared.Return(_serverToClient.Dequeue().Data);
            }
        }

        private sealed class Sink : IFakeTcpPacketSink
        {
            private readonly WeakNetShaper _shaper;
            private readonly bool _fromClient;
            public Sink(WeakNetShaper shaper, bool fromClient) { _shaper = shaper; _fromClient = fromClient; }
            public void Send(ReadOnlySpan<byte> packet) => _shaper.Send(_fromClient, packet);
        }
    }
}
