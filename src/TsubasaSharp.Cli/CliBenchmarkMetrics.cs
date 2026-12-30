using System.Diagnostics;
using System.Text.Json;

namespace TsubasaSharp.Cli;

/// <summary>
/// Opt-in local benchmark telemetry. Setting <c>TSUBASHARP_CLI_BENCH_METRICS</c> to a file path appends one JSON
/// sample every 250 ms (managed allocations, heap, working set, private bytes, CPU time and GC counts). It is inert
/// unless the environment variable is present and is only used by the local M4 performance harness.
/// </summary>
internal static class CliBenchmarkMetrics
{
    private static int started;

    internal static void StartIfRequested()
    {
        string? path = Environment.GetEnvironmentVariable("TSUBASHARP_CLI_BENCH_METRICS");
        if (string.IsNullOrWhiteSpace(path)) return;
        if (Interlocked.Exchange(ref started, 1) != 0) return;
        var thread = new Thread(() =>
        {
            try
            {
                string? directory = Path.GetDirectoryName(Path.GetFullPath(path));
                if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
                using var writer = new StreamWriter(path, append: true) { AutoFlush = true };
                using Process process = Process.GetCurrentProcess();
                var watch = Stopwatch.StartNew();
                while (true)
                {
                    process.Refresh();
                    writer.WriteLine(JsonSerializer.Serialize(new
                    {
                        tMs = watch.ElapsedMilliseconds,
                        allocatedBytes = GC.GetTotalAllocatedBytes(precise: false),
                        heapBytes = GC.GetTotalMemory(forceFullCollection: false),
                        workingSetBytes = process.WorkingSet64,
                        privateBytes = process.PrivateMemorySize64,
                        cpuMs = process.TotalProcessorTime.TotalMilliseconds,
                        gen0 = GC.CollectionCount(0),
                        gen1 = GC.CollectionCount(1),
                        gen2 = GC.CollectionCount(2),
                    }));
                    Thread.Sleep(250);
                }
            }
            catch (Exception)
            {
                // Benchmark telemetry must never affect the product process lifetime or exit code.
            }
        })
        { IsBackground = true, Name = "tsubasa-bench-metrics" };
        thread.Start();
    }
}
