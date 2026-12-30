using System.Diagnostics;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicFec.Bench;

internal static class Program
{
    private static int Main(string[] args)
    {
        int blockIterations = 400;
        for (int i = 0; i + 1 < args.Length; i++)
        {
            if (args[i] == "--blocks" && int.TryParse(args[i + 1], out int parsed) && parsed > 0) blockIterations = parsed;
        }
        Console.WriteLine("QUIC-FEC/1 M0 codec microbench (in-process loopback, no network)");
        Console.WriteLine("runtime=" + Environment.Version + " acceleration=" + GaloisField256.AccelerationName + " blocks=" + blockIterations);
        Console.WriteLine();
        Console.WriteLine("encode:");
        BenchmarkEncode(64, 10, 1200, blockIterations);
        BenchmarkEncode(64, 70, 1400, Math.Max(20, blockIterations / 8));
        BenchmarkEncode(17, 5, 1200, blockIterations);
        Console.WriteLine();
        Console.WriteLine("decode (missing DATA, repair rows 0..d-1, original buffer restored by copy not timed):");
        BenchmarkDecode(64, 10, 1200, 1, blockIterations);
        BenchmarkDecode(64, 10, 1200, 4, blockIterations);
        BenchmarkDecode(64, 70, 1400, 32, Math.Max(10, blockIterations / 8));
        BenchmarkDecode(64, 96, 1400, 64, 20);
        Console.WriteLine();
        Console.WriteLine("loopback block simulation (fixed 8 dropped symbols out of 74, k=64 r=10 W=1200):");
        LoopbackSimulation(64, 10, 1200, 8, blockIterations);
        Console.WriteLine();
        Console.WriteLine("all benchmarks are local microbenchmarks, not P4/A1 network results");
        return 0;
    }

    private static void BenchmarkEncode(int k, int r, int symbolBytes, int iterations)
    {
        var random = new Random(100 + k + r + symbolBytes);
        byte[] data = new byte[k * symbolBytes];
        byte[] parity = new byte[r * symbolBytes];
        random.NextBytes(data);
        if (iterations < 5) iterations = 5;
        for (int i = 0; i < 20; i++) CauchyReedSolomon.Encode(k, r, symbolBytes, data, parity);
        long allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
        long started = Stopwatch.GetTimestamp();
        for (int i = 0; i < iterations; i++) CauchyReedSolomon.Encode(k, r, symbolBytes, data, parity);
        long elapsed = Stopwatch.GetTimestamp() - started;
        long allocated = GC.GetAllocatedBytesForCurrentThread() - allocatedBefore;
        double seconds = (double)elapsed / Stopwatch.Frequency;
        double payloadBytes = (double)k * symbolBytes * iterations;
        double codedBytes = (double)(k + r) * symbolBytes * iterations;
        Console.WriteLine($"  k={k,2} r={r,2} W={symbolBytes,4}: {seconds * 1000.0 / iterations,9:F3} ms/block  payload={payloadBytes / seconds / (1024 * 1024),7:F1} MiB/s  coded={codedBytes / seconds / (1024 * 1024),7:F1} MiB/s  alloc={allocated} B");
    }

    private static void BenchmarkDecode(int k, int r, int symbolBytes, int missing, int iterations)
    {
        var random = new Random(200 + k + r + symbolBytes + missing);
        byte[] original = new byte[k * symbolBytes];
        random.NextBytes(original);
        byte[] parity = new byte[r * symbolBytes];
        CauchyReedSolomon.Encode(k, r, symbolBytes, original, parity);
        byte[] data = (byte[])original.Clone();
        ulong mask = k == 64 ? ulong.MaxValue : (1UL << k) - 1;
        for (int i = 0; i < missing; i++)
        {
            mask &= ~(1UL << i);
            data.AsSpan(i * symbolBytes, symbolBytes).Clear();
        }
        int[] rows = Enumerable.Range(0, missing).ToArray();
        byte[] selectedParity = new byte[Math.Max(1, missing) * symbolBytes];
        for (int t = 0; t < missing; t++) parity.AsSpan(t * symbolBytes, symbolBytes).CopyTo(selectedParity.AsSpan(t * symbolBytes));
        byte[] workspace = new byte[Math.Max(1, missing) * symbolBytes];
        byte[] restore = (byte[])original.Clone();
        for (int i = 0; i < 10; i++)
        {
            restore.CopyTo(data, 0);
            for (int m = 0; m < missing; m++) data.AsSpan(m * symbolBytes, symbolBytes).Clear();
            if (!CauchyReedSolomon.TryDecode(k, symbolBytes, data, mask, selectedParity, rows, missing, workspace, out _) || !data.AsSpan().SequenceEqual(original))
                throw new InvalidOperationException("Decode benchmark warmup failed.");
        }
        long allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
        long started = Stopwatch.GetTimestamp();
        int recovered = 0;
        for (int i = 0; i < iterations; i++)
        {
            restore.CopyTo(data, 0);
            for (int m = 0; m < missing; m++) data.AsSpan(m * symbolBytes, symbolBytes).Clear();
            if (CauchyReedSolomon.TryDecode(k, symbolBytes, data, mask, selectedParity, rows, missing, workspace, out int count)) recovered += count;
        }
        long elapsed = Stopwatch.GetTimestamp() - started;
        long allocated = GC.GetAllocatedBytesForCurrentThread() - allocatedBefore;
        double seconds = (double)elapsed / Stopwatch.Frequency;
        double payloadBytes = (double)k * symbolBytes * iterations;
        Console.WriteLine($"  k={k,2} r={r,2} W={symbolBytes,4} missing={missing,2}: {seconds * 1000.0 / iterations,9:F3} ms/block  payload={payloadBytes / seconds / (1024 * 1024),7:F1} MiB/s  alloc={allocated} B  recovered={recovered}");
    }

    private static void LoopbackSimulation(int k, int r, int symbolBytes, int droppedSymbols, int blocks)
    {
        var random = new Random(4242);
        long payloadBytesTotal = 0;
        long wireBytesTotal = 0;
        long blocksRecovered = 0;
        long blocksFirstShot = 0;
        long started = Stopwatch.GetTimestamp();
        for (int block = 0; block < blocks; block++)
        {
            byte[] original = new byte[k * symbolBytes];
            random.NextBytes(original);
            byte[] parity = new byte[r * symbolBytes];
            CauchyReedSolomon.Encode(k, r, symbolBytes, original, parity);
            var sent = new List<(bool IsData, int Index)>();
            for (int i = 0; i < k; i++) sent.Add((true, i));
            for (int i = 0; i < r; i++) sent.Add((false, i));
            for (int i = sent.Count - 1; i > 0; i--)
            {
                int j = random.Next(i + 1);
                (sent[i], sent[j]) = (sent[j], sent[i]);
            }
            var dropped = new HashSet<(bool IsData, int Index)>(sent.Take(droppedSymbols));
            byte[] receivedData = new byte[k * symbolBytes];
            byte[] receivedParity = new byte[r * symbolBytes];
            int[] rows = new int[r];
            int parityCount = 0;
            ulong mask = 0;
            foreach (var symbol in sent)
            {
                if (dropped.Contains(symbol)) continue;
                if (symbol.IsData)
                {
                    original.AsSpan(symbol.Index * symbolBytes, symbolBytes).CopyTo(receivedData.AsSpan(symbol.Index * symbolBytes));
                    mask |= 1UL << symbol.Index;
                }
                else
                {
                    rows[parityCount] = symbol.Index;
                    parity.AsSpan(symbol.Index * symbolBytes, symbolBytes).CopyTo(receivedParity.AsSpan(parityCount * symbolBytes));
                    parityCount++;
                }
            }
            payloadBytesTotal += k * symbolBytes;
            wireBytesTotal += (k + r) * symbolBytes + ((k + r) * 20);
            int missing = k - System.Numerics.BitOperations.PopCount(mask);
            byte[] workspace = new byte[Math.Max(1, missing) * symbolBytes];
            bool decoded = CauchyReedSolomon.TryDecode(k, symbolBytes, receivedData, mask, receivedParity, rows, parityCount, workspace, out _);
            if (decoded && receivedData.AsSpan().SequenceEqual(original)) blocksRecovered++;
            if (decoded && missing > 0) blocksFirstShot++;
        }
        double seconds = (double)(Stopwatch.GetTimestamp() - started) / Stopwatch.Frequency;
        Console.WriteLine($"  blocks={blocks} recovered={blocksRecovered}/{blocks} with-erasure-decoded={blocksFirstShot} simulated-payload={payloadBytesTotal / (1024.0 * 1024):F1} MiB elapsed={seconds * 1000:F1} ms payload-rate={payloadBytesTotal / seconds / (1024 * 1024):F1} MiB/s wire-ratio={(double)wireBytesTotal / payloadBytesTotal:F3} (includes 20 B headers, excludes QUIC/UDP/IP)");
    }
}
