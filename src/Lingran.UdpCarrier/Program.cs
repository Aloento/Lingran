using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Lingran.UdpCarrier;

internal static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintUsage();
            return args.Length == 0 ? 2 : 0;
        }
        try
        {
            return args[0] switch
            {
                "sim" => RunSim(args[1..]),
                "loopback" => RunLoopback(args[1..]),
                "policy" => RunPolicy(),
                _ => Unknown(args[0]),
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("error: " + ex);
            return 1;
        }
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine("unknown command: " + command);
        PrintUsage();
        return 2;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Lingran.UdpCarrier — experimental LUC/1 UDP carrier prototype (not wired into the product)");
        Console.WriteLine("usage:");
        Console.WriteLine("  sim [--label name] [--flow datagram|stream] [--loss-pct 5] [--rtt-ms 120] [--link-mbps 1000]");
        Console.WriteLine("      [--warmup-ms 1000] [--measure-ms 4000] [--drain-ms 1000] [--offer-interval-us 100]");
        Console.WriteLine("      [--datagram-bytes 1100] [--symbol-bytes 1102] [--block-k 64] [--cc auto|fixed] [--fixed-rate-mbps 950]");
        Console.WriteLine("      [--initial-rate-mbps 100] [--max-rate-mbps 2000] [--min-rate-mbps 2] [--fec on|off] [--aead] [--no-echo]");
        Console.WriteLine("      [--queue-limit 1000] [--max-overhead 0.5] [--target-residual 0.002] [--max-parity 32] [--seed 1]");
        Console.WriteLine("      [--startup-gain 1.12] [--drain-gain 0.95] [--cruise-gain 0.98] [--probe-gain 1.01] [--cruise-rounds 6]");
        Console.WriteLine("      [--bw-window-rtts 2] [--cwnd-gain 2] [--queue-delay-ms 1.5] [--queue-rtt-fraction 0.015] [--out file.json]");
        Console.WriteLine("  loopback [--label name] [--datagram-bytes 1100] [--symbol-bytes 1102] [--block-k 64]");
        Console.WriteLine("      [--warmup-ms 1000] [--measure-ms 3000] [--drain-ms 300] [--aead] [--cc auto|fixed]");
        Console.WriteLine("      [--fixed-rate-mbps 950] [--initial-rate-mbps 100] [--startup-gain 1.12] [--max-rate-mbps 2000] [--fec on|off] [--stream]");
        Console.WriteLine("      [--socket-buffer-mb 16] [--io-mode auto|managed|batch] [--io-batch 64] [same CC tuning flags as sim] [--out file.json]");
        Console.WriteLine("  policy   print the FEC parity policy table at k=64");
    }

    private static int RunPolicy()
    {
        Console.WriteLine("LUC/1 FEC policy table (BlockK=64, targetResidual=0.002, maxOverheadRatio=0.5, maxParityR=32):");
        Console.WriteLine("lossUpperBound r/kActual  overheadPct  blockFailureAtBound");
        foreach (double p in new[] { 0.0, 0.005, 0.01, 0.02, 0.05, 0.10, 0.20 })
        {
            int r = LucFec.ChooseParity(64, p, 0.002, 32, 0.5);
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{p,14:F4} {r,9} {r / 64.0 * 100,11:F2} {LucFec.BlockFailureProbability(64, r, p),22:E3}"));
        }
        return 0;
    }

    private static bool TryTune(string key, string value, Action<int> maxParity, Action<int> blockFlushUs, Action<long> feedbackIntervalUs, Action<double> minRateMbps, Action<double> startupGain, Action<double> drainGain, Action<double> cruiseGain, Action<double> probeGain, Action<int> cruiseRounds, Action<double> bwWindowRtts, Action<double> cwndGain, Action<double> startupCwndGain, Action<double> startupMinGrowth, Action<int> rekeyThreshold, Action<long> lossNormHoldoffUs, Action<double> maxLossNormalization, Action<double> queueDelayMs, Action<double> queueRttFraction, Action<double> targetResidual, Action<double> maxOverhead)
    {
        switch (key)
        {
            case "--max-parity": maxParity(int.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--block-flush-us": blockFlushUs(int.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--feedback-interval-us": feedbackIntervalUs(long.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--min-rate-mbps": minRateMbps(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--startup-gain": startupGain(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--drain-gain": drainGain(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--cruise-gain": cruiseGain(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--probe-gain": probeGain(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--cruise-rounds": cruiseRounds(int.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--bw-window-rtts": bwWindowRtts(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--cwnd-gain": cwndGain(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--startup-cwnd-gain": startupCwndGain(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--startup-min-growth": startupMinGrowth(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--rekey-threshold": rekeyThreshold(int.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--loss-norm-holdoff-ms": lossNormHoldoffUs((long)(double.Parse(value, CultureInfo.InvariantCulture) * 1000)); return true;
            case "--max-loss-normalization": maxLossNormalization(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--queue-delay-ms": queueDelayMs(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--queue-rtt-fraction": queueRttFraction(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--target-residual": targetResidual(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            case "--max-overhead": maxOverhead(double.Parse(value, CultureInfo.InvariantCulture)); return true;
            default: return false;
        }
    }

    private static bool IsTuningKey(string key) => key is "--max-parity" or "--block-flush-us" or "--feedback-interval-us" or "--min-rate-mbps" or "--startup-gain" or "--drain-gain" or "--cruise-gain" or "--probe-gain" or "--cruise-rounds" or "--bw-window-rtts" or "--cwnd-gain" or "--startup-cwnd-gain" or "--startup-min-growth" or "--rekey-threshold" or "--loss-norm-holdoff-ms" or "--max-loss-normalization" or "--queue-delay-ms" or "--queue-rtt-fraction" or "--target-residual" or "--max-overhead";

    private static bool ApplyTuning(string key, string value, LucSimOptions sim)
        => TryTune(key, value, v => sim.MaxParityR = v, v => sim.BlockFlushUs = v, v => sim.FeedbackMinIntervalUs = v, v => sim.MinRateMbps = v, v => sim.StartupGain = v, v => sim.DrainGain = v, v => sim.CruiseGain = v, v => sim.ProbeGain = v, v => sim.CruiseRounds = v, v => sim.BandwidthWindowRtts = v, v => sim.CwndGain = v, v => sim.StartupCwndGain = v, v => sim.StartupMinGrowthFraction = v, v => sim.RekeyThresholdPackets = (uint)v, v => sim.LossNormalizationHoldoffUs = v, v => sim.MaxLossNormalization = v, v => sim.QueueDelayMinUs = v * 1000.0, v => sim.QueueDelayMinRttFraction = v, v => sim.TargetResidual = v, v => sim.MaxOverheadRatio = v);

    private static bool ApplyTuning(string key, string value, LucLoopbackOptions options)
        => TryTune(key, value, v => options.MaxParityR = v, v => options.BlockFlushUs = v, v => options.FeedbackMinIntervalUs = v, v => options.MinRateMbps = v, v => options.StartupGain = v, v => options.DrainGain = v, v => options.CruiseGain = v, v => options.ProbeGain = v, v => options.CruiseRounds = v, v => options.BandwidthWindowRtts = v, v => options.CwndGain = v, v => options.StartupCwndGain = v, v => options.StartupMinGrowthFraction = v, v => options.RekeyThresholdPackets = (uint)v, v => options.LossNormalizationHoldoffUs = v, v => options.MaxLossNormalization = v, v => options.QueueDelayMinUs = v * 1000.0, v => options.QueueDelayMinRttFraction = v, v => options.TargetResidual = v, v => options.MaxOverheadRatio = v);

    private static int RunSim(string[] args)
    {
        var sim = new LucSimOptions();
        string? outPath = null;
        for (int i = 0; i < args.Length; i++)
        {
            string key = args[i];
            string Next() { if (i + 1 >= args.Length) throw new ArgumentException("missing value for " + key); return args[++i]; }
            if (IsTuningKey(key))
            {
                if (!ApplyTuning(key, Next(), sim)) throw new ArgumentException("unknown sim option: " + key);
                continue;
            }
            switch (key)
            {
                case "--label": sim.Label = Next(); break;
                case "--flow": sim.FlowKind = Enum.Parse<LucFlowKind>(Next(), ignoreCase: true); break;
                case "--loss-pct": sim.LossPercent = double.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--rtt-ms": sim.RttMs = double.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--link-mbps": sim.LinkMbps = double.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--warmup-ms": sim.WarmupUs = (long)(double.Parse(Next(), CultureInfo.InvariantCulture) * 1000); break;
                case "--measure-ms": sim.MeasureUs = (long)(double.Parse(Next(), CultureInfo.InvariantCulture) * 1000); break;
                case "--drain-ms": sim.DrainUs = (long)(double.Parse(Next(), CultureInfo.InvariantCulture) * 1000); break;
                case "--offer-interval-us": sim.OfferIntervalUs = long.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--datagram-bytes": sim.DatagramBytes = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--symbol-bytes": sim.SymbolBytes = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--block-k": sim.BlockK = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--cc": sim.FixedRate = Next().Equals("fixed", StringComparison.OrdinalIgnoreCase); break;
                case "--fixed-rate-mbps": sim.FixedRateMbps = double.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--initial-rate-mbps": sim.InitialRateMbps = double.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--max-rate-mbps": sim.MaxRateMbps = double.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--fec": sim.FecEnabled = Next().Equals("on", StringComparison.OrdinalIgnoreCase); break;
                case "--aead": sim.UseAead = true; break;
                case "--no-echo": sim.Echo = false; break;
                case "--queue-limit": sim.QueueLimitPackets = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--seed": sim.Seed = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--out": outPath = Next(); break;
                default: throw new ArgumentException("unknown sim option: " + key);
            }
        }
        LucRunResult result = LucSimulator.Run(sim);
        Emit(result, outPath);
        return result.Error == null ? 0 : 3;
    }

    private static int RunLoopback(string[] args)
    {
        var options = new LucLoopbackOptions();
        string? outPath = null;
        for (int i = 0; i < args.Length; i++)
        {
            string key = args[i];
            string Next() { if (i + 1 >= args.Length) throw new ArgumentException("missing value for " + key); return args[++i]; }
            if (IsTuningKey(key))
            {
                if (!ApplyTuning(key, Next(), options)) throw new ArgumentException("unknown loopback option: " + key);
                continue;
            }
            switch (key)
            {
                case "--label": options.Label = Next(); break;
                case "--datagram-bytes": options.DatagramBytes = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--symbol-bytes": options.SymbolBytes = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--block-k": options.BlockK = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--warmup-ms": options.WarmupMs = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--measure-ms": options.MeasureMs = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--drain-ms": options.DrainMs = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--aead": options.UseAead = true; break;
                case "--cc": options.FixedRate = Next().Equals("fixed", StringComparison.OrdinalIgnoreCase); break;
                case "--fixed-rate-mbps": options.FixedRateMbps = double.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--initial-rate-mbps": options.InitialRateMbps = double.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--max-rate-mbps": options.MaxRateMbps = double.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--fec": options.FecEnabled = Next().Equals("on", StringComparison.OrdinalIgnoreCase); break;
                case "--stream": options.FlowKind = LucFlowKind.Stream; break;
                case "--socket-buffer-mb": options.SocketBufferMegabytes = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--io-mode": options.IoMode = Enum.Parse<LucUdpIoMode>(Next(), ignoreCase: true); break;
                case "--io-batch": options.IoBatchSize = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--out": outPath = Next(); break;
                default: throw new ArgumentException("unknown loopback option: " + key);
            }
        }
        LucRunResult result = LucLoopback.Run(options);
        Emit(result, outPath);
        return result.Error == null ? 0 : 3;
    }

    private static void Emit(LucRunResult result, string? outPath)
    {
        string json = result.ToJson();
        Console.WriteLine(json);
        if (!string.IsNullOrEmpty(outPath))
        {
            string? dir = Path.GetDirectoryName(Path.GetFullPath(outPath));
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(outPath, json + Environment.NewLine, new UTF8Encoding(false));
        }
    }
}
