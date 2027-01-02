using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Bench;

/// <summary>
/// Reproducible in-process weak-network harness for the StreamCore engine. A deterministic two-direction
/// shaper applies RTT/2 propagation, byte serialization at a fixed link rate, a bounded serialization queue
/// and per-direction random loss, mirroring the team's FairBench model without requiring Linux or A1.
/// Benchmark-harness only: the product engine is exercised through its public session API.
/// </summary>
public static class WeakNetBench
{
    private sealed class Options
    {
        public string Mode = "fate";
        public string BatchIo = "auto";
        public double LinkMbps = 100.0;
        public double RateMbps = 100.0;
        public double RttMs = 20.0;
        public double LossPct = 0.0;
        public double ReverseLossPct = 0.0;
        public int BytesMiB = 16;
        public int WarmupMiB = 4;
        public int ChunkKiB = 64;
        public int QueueKiB = 1024;
        public int TimeoutSeconds = 60;
        public int Runs = 1;
        public string Parity = "adaptive";
        public int ParityRows = 12;
        public int MaxParityRows = 20;
        public int ExtraRepairRows = 8;
        public double InitialLossEstimate = 0.05;
        public int ReportMs = 5;
        public int MidLossMaxRows = 3;
        public bool LoopDrivenReports = true;
        public double RepairBytesPerSecond = 8 << 20;
        public int RepairBytesPerReport = 8 << 10;
        public int RepairMaxPerReport = 4;
        public int RepairRedundancyRows = 1;
        public double RepairRedundancyMinLoss = 0.03;
        public int RepairMinIntervalMs = 25;
        public double RepairSettleRttFraction = 0.5;
        public double FailureTarget = 0.02;
        public double LossEwmaAlpha = 0.10;
        public int LossMinDeltaPackets = 64;
        public int ProbeRows = 1;
        public double FlowWindowRttFactor = 1.25;
        public int FlowWindowMinKiB = 0;
        public int TailFlushMs = 1;
        public int TimelineMs = 0;
        public int BurstPackets = 128;
        public int MaxSendKiB = 8192;
        public string JsonOut = "";
        public ulong Seed = 1;
        public string Label = "";
        public double FloorMbps = 1.0;
        public double BbrRttAlarmMs = 10.0;
        public double BbrLossSpike = 0.08;
        public double BbrStartupCap = 1.18;
        public double BbrProbeGain = 1.10;
        public int BbrFilterMs = 2000;
        public double BbrMargin = 0.04;
        public double FateProbeGain = 1.10;
        public int FateProbeInterval = 8;
        public bool ProfileNoHash = false;
        public int FlowRounds = 0;
        public int FlowBytes = 4096;
    }

    private static Options Parse(string[] args)
    {
        var o = new Options();
        for (int i = 1; i < args.Length; i++)
        {
            string k = args[i];
            string Next() => ++i < args.Length ? args[i] : throw new ArgumentException("Missing value for " + k);
            switch (k)
            {
                case "--mode": o.Mode = Next().ToLowerInvariant(); break;
                case "--batch-io": o.BatchIo = Next().ToLowerInvariant(); break;
                case "--link-mbps": o.LinkMbps = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--rate-mbps": o.RateMbps = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--rtt-ms": o.RttMs = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--loss-pct": o.LossPct = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--reverse-loss-pct": o.ReverseLossPct = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--bytes-mib": o.BytesMiB = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--warmup-mib": o.WarmupMiB = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--chunk-kib": o.ChunkKiB = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--queue-kib": o.QueueKiB = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--timeout-seconds": o.TimeoutSeconds = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--runs": o.Runs = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--parity": o.Parity = Next().ToLowerInvariant(); break;
                case "--parity-rows": o.ParityRows = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--max-parity-rows": o.MaxParityRows = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--extra-repair-rows": o.ExtraRepairRows = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--initial-loss": o.InitialLossEstimate = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--report-ms": o.ReportMs = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--mid-loss-max-rows": o.MidLossMaxRows = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--timer-reports": o.LoopDrivenReports = false; break;
                case "--repair-bytes-per-second": o.RepairBytesPerSecond = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--repair-bytes-per-report": o.RepairBytesPerReport = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
        case "--repair-max-per-report": o.RepairMaxPerReport = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
        case "--repair-redundancy": o.RepairRedundancyRows = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
        case "--repair-redundancy-min-loss": o.RepairRedundancyMinLoss = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--repair-min-ms": o.RepairMinIntervalMs = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--repair-settle-rtt-fraction": o.RepairSettleRttFraction = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--failure-target": o.FailureTarget = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--loss-ewma-alpha": o.LossEwmaAlpha = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--loss-min-delta": o.LossMinDeltaPackets = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--probe-rows": o.ProbeRows = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--flow-window-factor": o.FlowWindowRttFactor = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--flow-window-min-kib": o.FlowWindowMinKiB = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--tail-flush-ms": o.TailFlushMs = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--timeline-ms": o.TimelineMs = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--burst-packets": o.BurstPackets = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--max-send-kib": o.MaxSendKiB = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--floor-mbps": o.FloorMbps = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--bbr-rtt-alarm-ms": o.BbrRttAlarmMs = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--bbr-loss-spike": o.BbrLossSpike = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--bbr-startup-cap": o.BbrStartupCap = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--bbr-probe-gain": o.BbrProbeGain = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--bbr-filter-ms": o.BbrFilterMs = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--bbr-margin": o.BbrMargin = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--fate-probe-gain": o.FateProbeGain = double.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--fate-probe-interval": o.FateProbeInterval = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--json": o.JsonOut = Next(); break;
                case "--seed": o.Seed = ulong.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--label": o.Label = Next(); break;
                case "--profile-no-hash": o.ProfileNoHash = true; break;
                case "--flow-rounds": o.FlowRounds = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                case "--flow-bytes": o.FlowBytes = int.Parse(Next(), System.Globalization.CultureInfo.InvariantCulture); break;
                default: throw new ArgumentException("Unknown weaknet option " + k);
            }
        }
        if (o.Runs < 1 || o.Runs > 20) throw new ArgumentException("--runs must be in 1..20");
        if (o.BatchIo is not ("auto" or "on" or "off")) throw new ArgumentException("--batch-io must be auto, on or off");
        return o;
    }

    private static ProtocolConfig BuildConfig(Options o)
    {
        bool adaptive = o.Parity == "adaptive";
        if (o.Parity is not ("adaptive" or "fixed")) throw new ArgumentException("--parity must be adaptive or fixed");
        RateControlMode mode = o.Mode switch
        {
            "fate" => RateControlMode.Fate,
            "brutal" => RateControlMode.Brutal,
            "bbr" => RateControlMode.Bbr,
            _ => throw new ArgumentException("--mode must be fate, brutal or bbr"),
        };
        var cfg = new ProtocolConfig
        {
            RateControlMode = mode,
            BrutalRateMbps = mode == RateControlMode.Brutal ? o.RateMbps : 0.0,
            AdaptiveParity = adaptive,
            AdaptiveMaxBaseParityRows = adaptive ? o.MaxParityRows : 20,
            BaseParityRows = Math.Clamp(o.ParityRows, 1, 32),
            MaxExtraRepairRows = o.ExtraRepairRows,
            AdaptiveInitialLossEstimate = adaptive ? o.InitialLossEstimate : 0.05,
            AdaptiveBlockFailureTarget = o.FailureTarget,
            AdaptiveMidLossMaxBaseRows = o.MidLossMaxRows,
            AdaptiveLossEwmaAlpha = o.LossEwmaAlpha,
            AdaptiveMinDeltaPackets = o.LossMinDeltaPackets,
            AdaptiveProbeBaseParityRows = o.ProbeRows,
            K = 64,
            SymbolBytes = 1400,
            ReportIntervalMs = o.ReportMs,
            LoopDrivenReports = o.LoopDrivenReports,
            TailFlushMs = o.TailFlushMs,
            KeepAliveIntervalMs = 0,
            WarmupDurationMs = 0,
            BurstPackets = o.BurstPackets,
            PrequeuePackets = 192,
            MaxSendBufferBytes = o.MaxSendKiB << 10,
            MaxReceiveBufferBytes = 8 << 20,
            FlowWindowBytes = 64L << 20,
            FlowWindowRttFactor = o.FlowWindowRttFactor,
            FlowWindowMinBytes = (long)o.FlowWindowMinKiB << 10,
            WindowBlocks = 512,
            CloseTimeoutMs = 400,
            InitialRateMbps = o.RateMbps,
            FloorMbps = o.FloorMbps,
            RepairBytesPerSecond = checked((int)Math.Round(o.RepairBytesPerSecond)),
            RepairBytesPerReport = o.RepairBytesPerReport,
            RepairMaxPerReport = o.RepairMaxPerReport,
            RepairRedundancyRows = o.RepairRedundancyRows,
            RepairRedundancyMinLoss = o.RepairRedundancyMinLoss,
            RepairMinIntervalMs = o.RepairMinIntervalMs,
            RepairSettleRttFraction = o.RepairSettleRttFraction,
            // auto/on try Linux sendmmsg/recvmmsg when available and transparently fall back to managed sends on
            // Windows or when the native ABI is unavailable; off always selects the managed loop.
            EnableLinuxBatchIo = o.BatchIo != "off",
            BbrRttAlarmMinMs = o.BbrRttAlarmMs,
            BbrLossSpikeFraction = o.BbrLossSpike,
            BbrStartupOvershootCapRatio = o.BbrStartupCap,
            BbrBandwidthFilterMs = o.BbrFilterMs,
            BbrPacingMargin = o.BbrMargin,
            ProbeGain = mode == RateControlMode.Bbr ? o.BbrProbeGain : o.FateProbeGain,
            ProbeIntervalRounds = o.FateProbeInterval,
        };
        cfg.Validate();
        return cfg;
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
        public long PacketsIn, PacketsOut, BytesIn, BytesOut, RandomLoss, QueueDrops, InboundDrops;
    }

    private sealed class Endpoint
    {
        public required EmulatedNetwork Network;
        public required Direction Outbound;
        public readonly object Sync = new();
        public readonly Queue<Packet> Inbound = new();
        public long InboundBytes;
        public const long InboundMaxBytes = 8 << 20;
        public bool Closed;

        public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken ct)
        {
            lock (Sync)
            {
                while (Inbound.Count == 0)
                {
                    if (Closed || ct.IsCancellationRequested) return new ValueTask<int>(0);
                    Monitor.Wait(Sync);
                }
                Packet p = Inbound.Dequeue();
                InboundBytes -= p.Length;
                int n = Math.Min(p.Length, buffer.Length);
                p.Data.AsSpan(0, n).CopyTo(buffer.Span);
                ArrayPool<byte>.Shared.Return(p.Data);
                return new ValueTask<int>(n);
            }
        }

        public void Inject(Packet p)
        {
            lock (Sync)
            {
                if (Closed || Inbound.Count >= 65536 || InboundBytes + p.Length > InboundMaxBytes)
                {
                    Network.CountInboundDrop(Outbound);
                    ArrayPool<byte>.Shared.Return(p.Data);
                    return;
                }
                Inbound.Enqueue(p);
                InboundBytes += p.Length;
                Monitor.PulseAll(Sync);
            }
        }

        public void Close()
        {
            lock (Sync)
            {
                Closed = true;
                while (Inbound.Count > 0) ArrayPool<byte>.Shared.Return(Inbound.Dequeue().Data);
                InboundBytes = 0;
                Monitor.PulseAll(Sync);
            }
        }
    }

    private sealed class EmulatedNetwork : IDisposable
    {
        private readonly object _sync = new();
        private readonly Queue<Packet> _aToB = new();
        private readonly Queue<Packet> _bToA = new();
        private readonly Direction _aToBDir;
        private readonly Direction _bToADir;
        private readonly Thread _thread;
        private readonly long _freq = Stopwatch.Frequency;
        private readonly double _delayTicks;
        private readonly long _queueLimitBytes;
        private bool _stop;
        public readonly Endpoint A;
        public readonly Endpoint B;

        public EmulatedNetwork(double linkMbps, double rttMs, double lossPct, double reverseLossPct, long queueBytes, ulong seed)
        {
            double rate = linkMbps * 1_000_000.0 / 8.0;
            _queueLimitBytes = queueBytes;
            _delayTicks = rttMs / 2.0 / 1000.0 * _freq;
            _aToBDir = new Direction { Name = "clientToServer", LossPct = lossPct, RateBytesPerSecond = rate, QueueLimitBytes = queueBytes, Rng = new SplitMix64(seed * 2UL + 1UL) };
            _bToADir = new Direction { Name = "serverToClient", LossPct = reverseLossPct, RateBytesPerSecond = rate, QueueLimitBytes = queueBytes, Rng = new SplitMix64(seed * 2UL + 2UL) };
            A = new Endpoint { Network = this, Outbound = _aToBDir };
            B = new Endpoint { Network = this, Outbound = _bToADir };
            _thread = new Thread(Pump) { IsBackground = true, Name = "weaknet-shaper" };
            _thread.Start();
        }

        public void CountInboundDrop(Direction dir) { lock (_sync) dir.InboundDrops++; }

        public void Send(Endpoint from, ReadOnlySpan<byte> payload)
        {
            Direction dir = from.Outbound;
            Queue<Packet> queue = ReferenceEquals(from, A) ? _aToB : _bToA;
            lock (_sync)
            {
                dir.PacketsIn++;
                dir.BytesIn += payload.Length;
                if (dir.LossPct > 0 && dir.Rng.NextDouble() * 100.0 < dir.LossPct)
                {
                    dir.RandomLoss++;
                    return;
                }
                long now = Stopwatch.GetTimestamp();
                long serializationTicks = Math.Max(1L, (long)Math.Ceiling(payload.Length * 8.0 * _freq / (dir.RateBytesPerSecond * 8.0)));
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
                            Packet? pa = _aToB.Count > 0 ? _aToB.Peek() : null;
                            Packet? pb = _bToA.Count > 0 ? _bToA.Peek() : null;
                            if (pa is null && pb is null) break;
                            bool takeA = pa is not null && (pb is null || pa.DueTicks <= pb.DueTicks);
                            Packet next = takeA ? pa! : pb!;
                            if (next.DueTicks > now) break;
                            if (takeA) { _aToB.Dequeue(); _aToBDir.PacketsOut++; _aToBDir.BytesOut += next.Length; B.Inject(next); }
                            else { _bToA.Dequeue(); _bToADir.PacketsOut++; _bToADir.BytesOut += next.Length; A.Inject(next); }
                        }
                        Packet? qa = _aToB.Count > 0 ? _aToB.Peek() : null;
                        Packet? qb = _bToA.Count > 0 ? _bToA.Peek() : null;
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

        public void Dispose()
        {
            lock (_sync) { _stop = true; Monitor.PulseAll(_sync); }
            _thread.Join(1000);
            lock (_sync)
            {
                while (_aToB.Count > 0) ArrayPool<byte>.Shared.Return(_aToB.Dequeue().Data);
                while (_bToA.Count > 0) ArrayPool<byte>.Shared.Return(_bToA.Dequeue().Data);
            }
            A.Close(); B.Close();
        }

        public object Snapshot() => new
        {
            forward = new { _aToBDir.PacketsIn, _aToBDir.PacketsOut, _aToBDir.BytesIn, _aToBDir.BytesOut, _aToBDir.RandomLoss, _aToBDir.QueueDrops, _aToBDir.InboundDrops },
            reverse = new { _bToADir.PacketsIn, _bToADir.PacketsOut, _bToADir.BytesIn, _bToADir.BytesOut, _bToADir.RandomLoss, _bToADir.QueueDrops, _bToADir.InboundDrops },
        };
    }

    private sealed class EndpointTransport : IStreamCoreDatagramTransport, IStreamCoreSyncSendTransport
    {
        private readonly EmulatedNetwork _network;
        private readonly Endpoint _endpoint;
        public EndpointTransport(EmulatedNetwork network, Endpoint endpoint) { _network = network; _endpoint = endpoint; }
        public void Send(ReadOnlySpan<byte> datagram) => _network.Send(_endpoint, datagram);
        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        {
            _network.Send(_endpoint, datagram.Span);
            return ValueTask.CompletedTask;
        }
        public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken) => _endpoint.ReceiveAsync(buffer, cancellationToken);
        public ValueTask DisposeAsync()
        {
            _endpoint.Close();
            return ValueTask.CompletedTask;
        }
    }

    private static double Percentile(double[] values, double p)
    {
        if (values.Length == 0) return 0;
        Array.Sort(values);
        int idx = (int)Math.Ceiling(p * values.Length) - 1;
        return values[Math.Clamp(idx, 0, values.Length - 1)];
    }

    private static Dictionary<string, double> CaptureThreadCpu(Process process)
    {
        var map = new Dictionary<string, double>(StringComparer.Ordinal);
        foreach (ProcessThread thread in process.Threads)
        {
            try
            {
                if (!TryGetThreadCpuSeconds(thread.Id, out double seconds)) continue;
                string name = TryGetThreadName(thread.Id);
                map.TryGetValue(name, out double current);
                map[name] = current + seconds;
            }
            catch (InvalidOperationException) { }
            catch (System.ComponentModel.Win32Exception) { }
        }
        return map;
    }

    private const uint ThreadQueryLimitedInformation = 0x0800;
    private const uint ThreadQueryInformation = 0x0040;

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint Low;
        public uint High;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetThreadTimes(IntPtr threadHandle, out FileTime creationTime, out FileTime exitTime, out FileTime kernelTime, out FileTime userTime);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenThread(uint desiredAccess, bool inheritHandle, uint threadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int GetThreadDescription(IntPtr threadHandle, out IntPtr description);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    private static string TryGetThreadName(int threadId)
    {
        if (!OperatingSystem.IsWindows()) return "unnamed-threadpool";
        IntPtr handle = IntPtr.Zero;
        IntPtr description = IntPtr.Zero;
        try
        {
            handle = OpenThread(ThreadQueryLimitedInformation, false, (uint)threadId);
            if (handle == IntPtr.Zero) return "unnamed-threadpool";
            if (GetThreadDescription(handle, out description) < 0 || description == IntPtr.Zero) return "unnamed-threadpool";
            string? name = Marshal.PtrToStringUni(description);
            return string.IsNullOrWhiteSpace(name) ? "unnamed-threadpool" : name;
        }
        catch
        {
            return "unnamed-threadpool";
        }
        finally
        {
            if (description != IntPtr.Zero) LocalFree(description);
            if (handle != IntPtr.Zero) CloseHandle(handle);
        }
    }

    private static bool TryGetThreadCpuSeconds(int threadId, out double seconds)
    {
        seconds = 0;
        if (!OperatingSystem.IsWindows()) return false;
        IntPtr handle = OpenThread(ThreadQueryLimitedInformation | ThreadQueryInformation, false, (uint)threadId);
        if (handle == IntPtr.Zero) return false;
        try
        {
            if (!GetThreadTimes(handle, out _, out _, out FileTime kernel, out FileTime user)) return false;
            long kernelTicks = ((long)kernel.High << 32) | kernel.Low;
            long userTicks = ((long)user.High << 32) | user.Low;
            seconds = (kernelTicks + userTicks) / 10_000_000.0;
            return seconds > 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private static async Task<object> RunOnceAsync(Options o, ProtocolConfig cfg, int runIndex)
    {
        const int MiB = 1024 * 1024;
        long totalBytes = (long)o.BytesMiB * MiB;
        long warmupBytes = (long)o.WarmupMiB * MiB;
        int chunkBytes = o.ChunkKiB * 1024;
        if (warmupBytes >= totalBytes || totalBytes <= 0) throw new ArgumentException("--warmup-mib must be smaller than --bytes-mib");
        if (totalBytes % chunkBytes != 0) throw new ArgumentException("--bytes-mib must be a multiple of --chunk-kib");
        int chunkCount = (int)(totalBytes / chunkBytes);
        int warmupChunks = (int)(warmupBytes / chunkBytes);
        var submitTicks = new long[chunkCount];
        var completionTicks = new long[chunkCount];
        using var network = new EmulatedNetwork(o.LinkMbps, o.RttMs, o.LossPct, o.ReverseLossPct, (long)o.QueueKiB * 1024, o.Seed + (ulong)runIndex);
        var clientTransport = new EndpointTransport(network, network.A);
        var serverTransport = new EndpointTransport(network, network.B);
        var id = StreamCoreSessionId.CreateRandom();
        var clientCtx = new StreamCoreSessionContext(id, StreamCoreRole.Initiator);
        var serverCtx = new StreamCoreSessionContext(id, StreamCoreRole.Responder);
        var client = new StreamCoreDuplexSession(clientTransport, clientCtx, cfg, leaveTransportOpen: false);
        var server = new StreamCoreDuplexSession(serverTransport, serverCtx, cfg, leaveTransportOpen: false);
        using var cts = new CancellationTokenSource();
        var process = Process.GetCurrentProcess();
        var freq = Stopwatch.Frequency;
        long startTick = Stopwatch.GetTimestamp();
        long runStartTick = startTick;
        long firstReadTick = 0;
        long warmupDeliveredTick = 0;
        process.Refresh();
        TimeSpan cpuStart = process.TotalProcessorTime;
        Dictionary<string, double> threadCpuStart = CaptureThreadCpu(process);
        long allocStart = GC.GetTotalAllocatedBytes(precise: false);
        long endTick = 0;
        TimeSpan cpuEnd = default;
        long allocEnd = 0;
        Dictionary<string, double> threadCpuEnd = new(StringComparer.Ordinal);
        long read = 0;
        int completedChunks = 0;
        bool warmupCaptured = warmupChunks == 0;
        string error = "";
        byte[] expectedHash = Array.Empty<byte>();
        byte[] actualHash = Array.Empty<byte>();
        bool hashComputed = false;

        var writer = Task.Run(async () =>
        {
            byte[] buffer = new byte[chunkBytes];
            using IncrementalHash? sha = o.ProfileNoHash ? null : IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            for (int i = 0; i < chunkCount; i++)
            {
                for (int j = 0; j < chunkBytes; j += 8)
                {
                    ulong value = unchecked(((ulong)i << 32) ^ (ulong)(j / 8) * 0x9E3779B97F4A7C15UL ^ o.Seed);
                    BitConverter.TryWriteBytes(buffer.AsSpan(j, 8), value);
                }
                submitTicks[i] = Stopwatch.GetTimestamp();
                if (sha is not null) sha.AppendData(buffer, 0, chunkBytes);
                await client.Stream.WriteAsync(buffer.AsMemory(0, chunkBytes), cts.Token).ConfigureAwait(false);
            }
            expectedHash = sha is null ? Array.Empty<byte>() : sha.GetHashAndReset();
            await client.Stream.CompleteWritingAsync(cts.Token).ConfigureAwait(false);
        });

        var reader = Task.Run(async () =>
        {
            byte[] buffer = new byte[chunkBytes];
            using IncrementalHash? sha = o.ProfileNoHash ? null : IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long nextBoundary = chunkBytes;
            while (read < totalBytes)
            {
                int want = (int)Math.Min(chunkBytes, totalBytes - read);
                int n = await server.Stream.ReadAsync(buffer.AsMemory(0, want), cts.Token).ConfigureAwait(false);
                if (n <= 0) break;
                if (sha is not null) sha.AppendData(buffer, 0, n);
                long tick = Stopwatch.GetTimestamp();
                if (firstReadTick == 0) firstReadTick = tick;
                read += n;
                while (read >= nextBoundary && completedChunks < chunkCount)
                {
                    completionTicks[completedChunks] = tick;
                    completedChunks++;
                    nextBoundary += chunkBytes;
                }
                if (!warmupCaptured && read >= warmupBytes)
                {
                    warmupCaptured = true;
                    warmupDeliveredTick = tick;
                    startTick = tick;
                    process.Refresh();
                    cpuStart = process.TotalProcessorTime;
                    threadCpuStart = CaptureThreadCpu(process);
                    allocStart = GC.GetTotalAllocatedBytes(precise: false);
                }
                if (read >= totalBytes)
                {
                    endTick = tick;
                    process.Refresh();
                    cpuEnd = process.TotalProcessorTime;
                    threadCpuEnd = CaptureThreadCpu(process);
                    allocEnd = GC.GetTotalAllocatedBytes(precise: false);
                }
            }
            actualHash = sha is null ? Array.Empty<byte>() : sha.GetHashAndReset();
            hashComputed = read == totalBytes;
        });

        var transfer = Task.WhenAll(writer, reader);
        List<object>? timeline = null;
        Task? timelineTask = null;
        if (o.TimelineMs > 0)
        {
            timeline = new List<object>();
            long timelineStartTick = Stopwatch.GetTimestamp();
            int timelineMs = o.TimelineMs;
            timelineTask = Task.Run(async () =>
            {
                while (!transfer.IsCompleted)
                {
                    await Task.Delay(timelineMs).ConfigureAwait(false);
                    if (transfer.IsCompleted) break;
                    try
                    {
                        StreamCoreSessionStats cs = client.GetStats();
                        StreamCoreSessionStats ss = server.GetStats();
                        double elapsedMs = (Stopwatch.GetTimestamp() - timelineStartTick) * 1000.0 / freq;
                        lock (timeline)
                        {
                            timeline.Add(new
                            {
                                tMs = elapsedMs,
                                readBytes = read,
                                appBytesSent = cs.AppBytesSent,
                                largestSeq = cs.DatagramsSent,
                                lossEwma = cs.AdaptiveLossEwma,
                                baseRows = cs.CurrentBaseParityRows,
                                extraRowsSent = cs.ExtraRepairRowsSent,
                                harqSent = cs.HarqRepairPacketsSent,
                                repairQueueBytes = cs.RepairQueueBytes,
                                repairQueueHighWatermark = cs.RepairQueueHighWatermarkBytes,
                                srttMs = cs.ControlSrttMs,
                                pacingMbps = cs.PacingRateMbps,
                                deliveredMaxMbps = cs.ControlDeliveredMaxMbps,
                                controlState = cs.ControlState,
                                controlReason = cs.ControlReason,
                                controlProbes = cs.ControlProbes,
                                serverPackets = ss.DatagramsReceived,
                                serverBlocks = ss.BlocksReceived,
                                serverDirect = ss.BlocksCompletedDirect,
                                serverFec = ss.BlocksRecoveredWithFec,
                                serverDecodeFailures = ss.DecodeFailures,
                                serverAppBytes = ss.AppBytesReceived,
                                serverExtraRepairPackets = ss.ExtraRepairPacketsReceived,
                                serverHarqRepairPackets = ss.HarqRepairPacketsReceived,
                            });
                        }
                    }
                    catch (ObjectDisposedException) { break; }
                    catch (InvalidOperationException) { break; }
                }
            });
        }
        Task finished = await Task.WhenAny(transfer, Task.Delay(TimeSpan.FromSeconds(o.TimeoutSeconds))).ConfigureAwait(false);
        bool timedOut = finished != transfer;
        if (timedOut)
        {
            error = "timeout after " + o.TimeoutSeconds + "s at read=" + read + "/" + totalBytes;
            endTick = Stopwatch.GetTimestamp();
            process.Refresh();
            cpuEnd = process.TotalProcessorTime;
            threadCpuEnd = CaptureThreadCpu(process);
            allocEnd = GC.GetTotalAllocatedBytes(precise: false);
            cts.Cancel();
        }
        else
        {
            try { await transfer.ConfigureAwait(false); }
            catch (Exception ex) { error = ex.GetType().Name + ": " + ex.Message; }
        }
        if (endTick == 0)
        {
            endTick = Stopwatch.GetTimestamp();
            process.Refresh();
            cpuEnd = process.TotalProcessorTime;
            threadCpuEnd = CaptureThreadCpu(process);
            allocEnd = GC.GetTotalAllocatedBytes(precise: false);
        }
        StreamCoreSessionStats clientStats = client.GetStats();
        StreamCoreSessionStats serverStats = server.GetStats();
        object networkSnapshot = network.Snapshot();
        bool exact = read == totalBytes;
        bool hashOk = o.ProfileNoHash || (hashComputed && expectedHash.Length > 0 && actualHash.AsSpan().SequenceEqual(expectedHash));
        if (error.Length == 0 && !exact) error = "short read";
        if (error.Length == 0 && !hashOk) error = "sha256 mismatch";
        try { await client.DisposeAsync().ConfigureAwait(false); } catch { }
        try { await server.DisposeAsync().ConfigureAwait(false); } catch { }
        try { await Task.WhenAny(transfer, Task.Delay(1000)).ConfigureAwait(false); } catch { }
        bool hasAllCompletions = completionTicks[chunkCount - 1] > 0 && submitTicks[warmupChunks] > 0;
        double windowSeconds = hasAllCompletions ? (completionTicks[chunkCount - 1] - submitTicks[warmupChunks]) / (double)freq : 0;
        int measuredChunks = chunkCount - warmupChunks;
        int skipChunks = (int)(measuredChunks * 0.25);
        int tailBoundaryIndex = Math.Max(0, warmupChunks + skipChunks - 1);
        int tailChunks = Math.Max(0, chunkCount - tailBoundaryIndex - 1);
        double postWarmupSeconds = hasAllCompletions && warmupChunks > 0 ? (completionTicks[chunkCount - 1] - completionTicks[warmupChunks - 1]) / (double)freq : 0;
        double tailSeconds = hasAllCompletions && tailBoundaryIndex < chunkCount ? (completionTicks[chunkCount - 1] - completionTicks[tailBoundaryIndex]) / (double)freq : 0;
        double steadySeconds = (endTick - startTick) / (double)freq;
        long windowBytes = read - warmupBytes;
        double FirstEventMs(long tick) => tick > 0 ? (tick - runStartTick) * 1000.0 / freq : -1.0;
        double firstMeasuredSubmitMs = FirstEventMs(submitTicks[warmupChunks]);
        double finalCompletionMs = FirstEventMs(completionTicks[chunkCount - 1]);
        double warmupDrainInsideOfficialWindowSeconds = warmupDeliveredTick > 0 && submitTicks[warmupChunks] > 0
            ? (warmupDeliveredTick - submitTicks[warmupChunks]) / (double)freq
            : -1.0;
        if (windowBytes < 1) windowBytes = Math.Max(0, read - 0);
        double cpuSeconds = Math.Max(0, (cpuEnd - cpuStart).TotalSeconds);
        double p95 = Percentile(completionTicks.Skip(warmupChunks).Select((t, i) => (t - submitTicks[i + warmupChunks]) * 1000.0 / freq).Where(v => v > 0).ToArray(), 0.95);
        double p50 = Percentile(completionTicks.Skip(warmupChunks).Select((t, i) => (t - submitTicks[i + warmupChunks]) * 1000.0 / freq).Where(v => v > 0).ToArray(), 0.50);
        double max = Percentile(completionTicks.Skip(warmupChunks).Select((t, i) => (t - submitTicks[i + warmupChunks]) * 1000.0 / freq).Where(v => v > 0).ToArray(), 1.0);
        bool valid = error.Length == 0 && exact && hashOk && windowBytes > 0 && windowSeconds > 0 && hasAllCompletions;
        var threadCpu = new Dictionary<string, double>(StringComparer.Ordinal);
        double threadCpuMeasured = 0;
        foreach (var pair in threadCpuEnd)
        {
            threadCpuStart.TryGetValue(pair.Key, out double before);
            double delta = Math.Max(0, pair.Value - before);
            if (delta > 0)
            {
                threadCpu[pair.Key] = delta;
                threadCpuMeasured += delta;
            }
        }
        object[]? timelineSnapshot = null;
        if (timeline is not null)
        {
            await Task.WhenAny(timelineTask!, Task.Delay(250)).ConfigureAwait(false);
            lock (timeline) timelineSnapshot = timeline.ToArray();
        }
        return new
        {
            run = runIndex,
            label = o.Label,
            mode = o.Mode,
            valid,
            error,
            exactBytes = exact,
            sha256Match = hashOk,
            sha256Skipped = o.ProfileNoHash,
            bytesRead = read,
            totalBytes,
            windowBytes,
            windowSeconds,
            goodputMbps = windowSeconds > 0 ? windowBytes * 8.0 / windowSeconds / 1e6 : 0.0,
            postWarmupSeconds,
            postWarmupMbps = postWarmupSeconds > 0 ? windowBytes * 8.0 / postWarmupSeconds / 1e6 : 0.0,
            tailSeconds,
            tailMbps = tailSeconds > 0 ? (double)tailChunks * chunkBytes * 8.0 / tailSeconds / 1e6 : 0.0,
            tailSkipPercent = 25.0,
            tailChunks,
            steadySeconds,
            steadyGoodputMbps = steadySeconds > 0 ? windowBytes * 8.0 / steadySeconds / 1e6 : 0.0,
            firstReadMs = FirstEventMs(firstReadTick),
            firstMeasuredSubmitMs,
            finalCompletionMs = finalCompletionMs,
            warmupDrainInsideOfficialWindowSeconds,
            cpuSeconds,
            cpuSecondsPerGiB = windowBytes > 0 ? cpuSeconds / (windowBytes / (double)(1L << 30)) : 0.0,
            allocMiB = (allocEnd - allocStart) / (double)MiB,
            allocBytesPerGiB = windowBytes > 0 ? (allocEnd - allocStart) / (double)windowBytes : 0.0,
            threadCpuSeconds = threadCpu,
            threadCpuMeasuredSeconds = threadCpuMeasured,
            timeline = timelineSnapshot,
            latencyP50Ms = p50,
            latencyP95Ms = p95,
            latencyMaxMs = max,
            config = new { o.Mode, o.BatchIo, o.LinkMbps, o.RateMbps, o.RttMs, o.LossPct, o.ReverseLossPct, o.BytesMiB, o.WarmupMiB, o.ChunkKiB, o.QueueKiB, o.Parity, o.ParityRows, o.MaxParityRows, o.ExtraRepairRows, o.InitialLossEstimate, o.ReportMs, o.MidLossMaxRows, o.LoopDrivenReports, o.RepairBytesPerSecond, o.RepairBytesPerReport, o.RepairMaxPerReport, o.RepairMinIntervalMs, o.RepairSettleRttFraction, o.RepairRedundancyRows, o.RepairRedundancyMinLoss, o.FailureTarget, o.LossEwmaAlpha, o.LossMinDeltaPackets, o.ProbeRows, o.FlowWindowRttFactor, o.FlowWindowMinKiB, o.TailFlushMs, o.BurstPackets, o.FloorMbps, o.Seed },
            client = clientStats,
            server = serverStats,
            network = networkSnapshot,
        };
    }

    private static async Task<object> RunFlowOnceAsync(Options o, ProtocolConfig cfg, int runIndex)
    {
        // Small request/response rounds over a fresh StreamCore session (TLS-handshake-shaped: a few KB per
        // direction, one RTT apart). Measures first-flow establishment latency and high-loss tail stalls, which a
        // bulk throughput number hides.
        int bytes = Math.Max(1, o.FlowBytes);
        int rounds = Math.Max(1, o.FlowRounds);
        using var network = new EmulatedNetwork(o.LinkMbps, o.RttMs, o.LossPct, o.ReverseLossPct, (long)o.QueueKiB * 1024, o.Seed + (ulong)runIndex);
        var clientTransport = new EndpointTransport(network, network.A);
        var serverTransport = new EndpointTransport(network, network.B);
        var id = StreamCoreSessionId.CreateRandom();
        var clientCtx = new StreamCoreSessionContext(id, StreamCoreRole.Initiator);
        var serverCtx = new StreamCoreSessionContext(id, StreamCoreRole.Responder);
        var client = new StreamCoreDuplexSession(clientTransport, clientCtx, cfg, leaveTransportOpen: false);
        var server = new StreamCoreDuplexSession(serverTransport, serverCtx, cfg, leaveTransportOpen: false);
        var roundLatency = new List<double>();
        int completed = 0;
        string error = "";
        bool exact = true;
        double firstRoundMs = 0;
        double totalMs = 0;
        var freq = Stopwatch.Frequency;
        long totalStart = Stopwatch.GetTimestamp();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(o.TimeoutSeconds));
        byte[] send = new byte[bytes];
        byte[] recv = new byte[bytes];
        async Task<int> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
        {
            int got = 0;
            while (got < buffer.Length)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(got, buffer.Length - got), ct).ConfigureAwait(false);
                if (n <= 0) break;
                got += n;
            }
            return got;
        }
        try
        {
            for (int r = 0; r < rounds; r++)
            {
                for (int i = 0; i < bytes; i++) send[i] = unchecked((byte)(r * 31 + i * 7 + 3));
                long roundStart = Stopwatch.GetTimestamp();
                await client.Stream.WriteAsync(send.AsMemory(0, bytes), cts.Token).ConfigureAwait(false);
                int got = await ReadExactAsync(server.Stream, recv, cts.Token).ConfigureAwait(false);
                if (got != bytes) { error = "server short read round " + r + ": " + got + "/" + bytes; exact = false; break; }
                for (int i = 0; i < bytes; i++) if (recv[i] != send[i]) { error = "server byte mismatch round " + r + " at " + i; exact = false; break; }
                if (!exact) break;
                for (int i = 0; i < bytes; i++) send[i] = unchecked((byte)(r * 17 + i * 11 + 5));
                await server.Stream.WriteAsync(send.AsMemory(0, bytes), cts.Token).ConfigureAwait(false);
                got = await ReadExactAsync(client.Stream, recv, cts.Token).ConfigureAwait(false);
                if (got != bytes) { error = "client short read round " + r + ": " + got + "/" + bytes; exact = false; break; }
                for (int i = 0; i < bytes; i++) if (recv[i] != send[i]) { error = "client byte mismatch round " + r + " at " + i; exact = false; break; }
                if (!exact) break;
                double ms = (Stopwatch.GetTimestamp() - roundStart) * 1000.0 / freq;
                roundLatency.Add(ms);
                if (r == 0) firstRoundMs = ms;
                completed++;
            }
            totalMs = (Stopwatch.GetTimestamp() - totalStart) * 1000.0 / freq;
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or IOException)
        {
            totalMs = (Stopwatch.GetTimestamp() - totalStart) * 1000.0 / freq;
            error = ex.GetType().Name + ": " + ex.Message + " after " + completed + " rounds";
            exact = false;
        }
        StreamCoreSessionStats clientStats;
        StreamCoreSessionStats serverStats;
        try { clientStats = client.GetStats(); } catch { clientStats = new StreamCoreSessionStats(); }
        try { serverStats = server.GetStats(); } catch { serverStats = new StreamCoreSessionStats(); }
        object networkSnapshot = network.Snapshot();
        try { await client.DisposeAsync().ConfigureAwait(false); } catch { }
        try { await server.DisposeAsync().ConfigureAwait(false); } catch { }
        double[] lat = roundLatency.ToArray();
        Array.Sort(lat);
        double p50 = lat.Length == 0 ? 0 : lat[Math.Clamp((int)Math.Ceiling(0.5 * lat.Length) - 1, 0, lat.Length - 1)];
        double p95 = lat.Length == 0 ? 0 : lat[Math.Clamp((int)Math.Ceiling(0.95 * lat.Length) - 1, 0, lat.Length - 1)];
        double max = lat.Length == 0 ? 0 : lat[^1];
        bool valid = error.Length == 0 && exact && completed == rounds;
        return new
        {
            run = runIndex,
            label = o.Label,
            mode = "flow",
            valid,
            error,
            rounds = rounds,
            completedRounds = completed,
            flowBytes = bytes,
            exactBytes = exact,
            firstRoundMs,
            p50Ms = p50,
            p95Ms = p95,
            maxMs = max,
            totalMs,
            roundLatencyMs = roundLatency.ToArray(),
            config = new { o.Mode, o.LinkMbps, o.RttMs, o.LossPct, o.ReverseLossPct, o.QueueKiB, o.InitialLossEstimate, o.FailureTarget, o.LossEwmaAlpha, o.FlowWindowRttFactor, o.TailFlushMs, o.FlowRounds, o.FlowBytes, o.Seed },
            client = clientStats,
            server = serverStats,
            network = networkSnapshot,
        };
    }

    public static async Task<int> RunAsync(string[] args)
    {
        Options o = Parse(args);
        ProtocolConfig cfg = BuildConfig(o);
        var results = new List<object>();
        for (int r = 0; r < o.Runs; r++)
        {
            object result = await (o.FlowRounds > 0 ? RunFlowOnceAsync(o, cfg, r) : RunOnceAsync(o, cfg, r)).ConfigureAwait(false);
            results.Add(result);
            Console.WriteLine(JsonSerializer.Serialize(result));
        }
        if (!string.IsNullOrEmpty(o.JsonOut))
        {
            string full = Path.GetFullPath(o.JsonOut);
            string? dir = Path.GetDirectoryName(full);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            await File.WriteAllTextAsync(full, JsonSerializer.Serialize(results, new JsonSerializerOptions { WriteIndented = true })).ConfigureAwait(false);
        }
        return results.Count > 0 ? 0 : 1;
    }
}
