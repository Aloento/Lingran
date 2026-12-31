using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using TsubasaSharp.StreamCore;

namespace StreamCorePerfLab;

/// <summary>
/// Local-only C# microbenchmarks and analytic models used by the lingran-speed-exploration report.
/// This project links read-only copies of the existing StreamCore GF(256)/OwnFecBlock sources; it is not product code.
/// </summary>
internal static class Program
{
    private const int K = 64;
    private const int SymbolBytes = 1400;
    private const int Stride = (SymbolBytes + 63) & ~63;
    private const double BlocksPerSecAt1Gbps = 1_000_000_000.0 / 8.0 / (K * SymbolBytes);
    private const double BlocksPerGB = BlocksPerSecAt1Gbps * 8.0;

    private static int Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0] : "all";
        if (mode is "all" or "fec") RunFec();
        if (mode is "all" or "kernel") RunRecovery();
        if (mode is "all" or "model") RunModel();
        return 0;
    }

    private static void RunFec()
    {
        Console.WriteLine($"== FEC encode (K={K}, symbol={SymbolBytes}, stride={Stride}, host={Environment.MachineName}, {RuntimeInformation.FrameworkDescription}, {RuntimeInformation.OSArchitecture}/{RuntimeInformation.ProcessArchitecture}, Avx2={Avx2.IsSupported}) ==");
        Console.WriteLine("rows  encode_us_per_block  encode_cpu_s_per_GB_at_1Gbps_app  parity_share_of_payload_pct");
        foreach (int rows in new[] { 4, 6, 8, 10, 12, 16, 18, 20 })
        {
            var block = new OwnFecBlock(K, rows, SymbolBytes);
            for (int i = 0; i < block.Data.Length; i++) block.Data[i] = (byte)(i * 31 + 7);
            for (int i = 0; i < 100; i++) Encode(block);
            int iterations = 500;
            long start = Stopwatch.GetTimestamp();
            for (int i = 0; i < iterations; i++) Encode(block);
            double us = (Stopwatch.GetTimestamp() - start) * 1e6 / Stopwatch.Frequency / iterations;
            double cpuPerGB = us / 1e6 * BlocksPerGB;
            Console.WriteLine($"{rows,4}  {us,20:F2}  {cpuPerGB,36:F3}  {(double)rows / K * 100.0,29:F2}");
        }
    }

    private static void Encode(OwnFecBlock block)
    {
        Array.Clear(block.Parity);
        G0Gf256.AddMulBatch(block.Data, block.K, block.Stride, block.Parity, block.Stride, block.R, block.Coefficients);
    }

    private static void RunRecovery()
    {
        Console.WriteLine();
        Console.WriteLine($"== FEC recovery (K={K}, symbol={SymbolBytes}, AVX2={Avx2.IsSupported}) ==");
        Console.WriteLine("missing  old_recover_us  fast_recover_us  speedup  old_cpu_s_per_GB_if_all_blocks  fast_cpu_s_per_GB_if_all_blocks  plan_create_us  plan_alloc_B");
        if (!Avx2.IsSupported) { Console.WriteLine("AVX2 not supported: fast candidate skipped."); return; }
        var (low, high) = BuildTables();
        var block = new OwnFecBlock(K, 28, SymbolBytes);
        fill(block);
        foreach (int s in new[] { 1, 2, 3, 4, 6, 8, 10, 12 })
        {
            int[] missing = new int[s];
            bool[] present = new bool[K];
            Array.Fill(present, true);
            for (int i = 0; i < s; i++) { missing[i] = (i * 3 + 1) % K; present[missing[i]] = false; }
            int[] parityRows = new int[s];
            for (int i = 0; i < s; i++) parityRows[i] = i;
            RecoveryPlan plan = block.TryCreateRecoveryPlan(present, parityRows) ?? throw new InvalidOperationException("plan");
            // correctness check: both paths must produce identical recovered data
            var a = new OwnFecBlock(K, 28, SymbolBytes); fill(a); a.Recover(plan);
            var b = new OwnFecBlock(K, 28, SymbolBytes); fill(b); FastRecover(b, plan, low, high);
            foreach (int m in missing)
            {
                if (!a.Data.AsSpan(m * Stride, Stride).SequenceEqual(b.Data.AsSpan(m * Stride, Stride)))
                    throw new InvalidOperationException($"fast recover mismatch for missing={s}");
            }
            int iterations = 400;
            for (int i = 0; i < 20; i++) a.Recover(plan);
            long t0 = Stopwatch.GetTimestamp();
            for (int i = 0; i < iterations; i++) a.Recover(plan);
            double oldUs = (Stopwatch.GetTimestamp() - t0) * 1e6 / Stopwatch.Frequency / iterations;
            for (int i = 0; i < 20; i++) FastRecover(b, plan, low, high);
            long t1 = Stopwatch.GetTimestamp();
            for (int i = 0; i < iterations; i++) FastRecover(b, plan, low, high);
            double fastUs = (Stopwatch.GetTimestamp() - t1) * 1e6 / Stopwatch.Frequency / iterations;
            long alloc0 = GC.GetAllocatedBytesForCurrentThread();
            int planIters = 1000;
            for (int i = 0; i < planIters; i++)
            {
                RecoveryPlan p = block.TryCreateRecoveryPlan(present, parityRows)!;
                if (p.Missing.Length != s) throw new InvalidOperationException();
            }
            long alloc1 = GC.GetAllocatedBytesForCurrentThread();
            long t2 = Stopwatch.GetTimestamp();
            for (int i = 0; i < planIters; i++)
            {
                RecoveryPlan p = block.TryCreateRecoveryPlan(present, parityRows)!;
                if (p.Missing.Length != s) throw new InvalidOperationException();
            }
            double planUs = (Stopwatch.GetTimestamp() - t2) * 1e6 / Stopwatch.Frequency / planIters;
            Console.WriteLine($"{s,7}  {oldUs,15:F2}  {fastUs,15:F2}  {oldUs / fastUs,7:F2}x  {oldUs / 1e6 * BlocksPerGB,30:F3}  {fastUs / 1e6 * BlocksPerGB,31:F3}  {planUs,14:F2}  {(alloc1 - alloc0) / (double)planIters,12:F1}");
        }
        static void fill(OwnFecBlock blk)
        {
            for (int i = 0; i < blk.Data.Length; i++) blk.Data[i] = (byte)(i * 17 + 3);
            for (int i = 0; i < blk.Parity.Length; i++) blk.Parity[i] = (byte)(i * 29 + 11);
        }
    }

    private static (Vector256<byte>[] low, Vector256<byte>[] high) BuildTables()
    {
        const int polynomial = 0x11D;
        byte[] exp = new byte[512];
        byte[] log = new byte[256];
        int x = 1;
        for (int i = 0; i < 255; i++)
        {
            exp[i] = (byte)x; log[x] = (byte)i; x <<= 1; if ((x & 0x100) != 0) x ^= polynomial;
        }
        for (int i = 255; i < 512; i++) exp[i] = exp[i - 255];
        byte[] mul = new byte[65536];
        for (int aVal = 1; aVal < 256; aVal++)
            for (int bVal = 1; bVal < 256; bVal++) mul[(aVal << 8) | bVal] = exp[log[aVal] + log[bVal]];
        var low = new Vector256<byte>[256];
        var high = new Vector256<byte>[256];
        Span<byte> lo128 = stackalloc byte[16];
        Span<byte> hi128 = stackalloc byte[16];
        for (int c = 0; c < 256; c++)
        {
            for (int n = 0; n < 16; n++) { lo128[n] = mul[(c << 8) | n]; hi128[n] = mul[(c << 8) | (n << 4)]; }
            Vector128<byte> l = Vector128.Create(lo128);
            Vector128<byte> h = Vector128.Create(hi128);
            low[c] = Vector256.Create(l, l);
            high[c] = Vector256.Create(h, h);
        }
        return (low, high);
    }

    private static void FastRecover(OwnFecBlock block, RecoveryPlan plan, Vector256<byte>[] low, Vector256<byte>[] high)
    {
        int s = plan.Missing.Length;
        if (s == 0) return;
        int stride = block.Stride;
        for (int q = 0; q < s; q++)
            Buffer.BlockCopy(block.Parity, plan.ParityRows[q] * stride, plan.Rhs, q * stride, stride);
        G0Gf256.AddMulBatch(block.Data, block.K, stride, plan.Rhs, stride, s, plan.RhsCoefficients);
        Vector256<byte> nibbleMask = Vector256.Create((byte)0x0F);
        for (int m = 0; m < s; m++)
        {
            int dataOffset = plan.Missing[m] * stride;
            Array.Clear(block.Data, dataOffset, stride);
            ref byte dstBase = ref block.Data[dataOffset];
            for (int q = 0; q < s; q++)
            {
                byte coefficient = plan.Inverse[(m * s) + q];
                if (coefficient == 0) continue;
                ref byte srcBase = ref plan.Rhs[q * stride];
                Vector256<byte> lowTable = low[coefficient];
                Vector256<byte> highTable = high[coefficient];
                for (int off = 0; off < stride; off += 32)
                {
                    Vector256<byte> value = Unsafe.ReadUnaligned<Vector256<byte>>(ref Unsafe.Add(ref srcBase, off));
                    Vector256<byte> lowIndex = Avx2.And(value, nibbleMask);
                    Vector256<byte> highIndex = Avx2.And(Avx2.ShiftRightLogical(value.AsUInt16(), 4).AsByte(), nibbleMask);
                    Vector256<byte> product = Avx2.Xor(Avx2.Shuffle(lowTable, lowIndex), Avx2.Shuffle(highTable, highIndex));
                    ref byte dst = ref Unsafe.Add(ref dstBase, off);
                    Unsafe.WriteUnaligned(ref dst, Avx2.Xor(Unsafe.ReadUnaligned<Vector256<byte>>(ref dst), product));
                }
            }
        }
    }

    private static void RunModel()
    {
        Console.WriteLine();
        Console.WriteLine($"== Analytic block model (K={K}, symbol={SymbolBytes}, product wire-v2 header=40, IPv4+UDP=28; assumed per-block wire bytes = (K+r+extra+harq)*(symbol+68); reports/probes excluded) ==");
        Console.WriteLine("loss_p  r  direct_fail_pct  E_extra_rows  E_harq_data  L3_wire_per_app  app_ceiling_at_1Gbps_L3_Mbps  ideal_plain_goodput_Mbps_no_FEC");
        foreach (double p in new[] { 0.01, 0.02, 0.03, 0.05, 0.10, 0.20, 0.40 })
        {
            foreach (int r in new[] { 0, 4, 6, 8, 10, 12, 14, 16, 18, 20, 24, 32 })
            {
                int n = K + r;
                double pmf = Math.Pow(1.0 - p, n);
                double directFail = 0, extra = 0, harq = 0;
                for (int lost = 0; lost <= n; lost++)
                {
                    if (lost > r) { directFail += pmf; extra += Math.Min(lost - r, 8) * pmf; if (lost > r + 8) harq += (lost - r - 8) * pmf; }
                    if (lost < n) pmf *= (double)(n - lost) / (lost + 1) * p / (1.0 - p);
                }
                double l3Ratio = (K + r + extra + harq) * (SymbolBytes + 40.0 + 28.0) / ((double)K * SymbolBytes);
                double ceiling = 1000.0 / l3Ratio;
                Console.WriteLine($"{p,6:F2}  {r,2}  {directFail * 100.0,15:F4}  {extra,12:F4}  {harq,11:F4}  {l3Ratio,15:F5}  {ceiling,29:F2}  {1000.0 * (1.0 - p) / 1.03143,36:F2}");
            }
            Console.WriteLine();
        }
    }
}