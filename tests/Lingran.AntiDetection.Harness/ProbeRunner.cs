using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Lingran.AntiDetection.Harness;

internal static class ProbeRunner
{
    private static async Task<(string Stdout, string Stderr, int ExitCode)> RunGitAsync(string workingDirectory, IReadOnlyList<string> arguments)
    {
        var startInfo = new ProcessStartInfo("git")
        {
            WorkingDirectory = workingDirectory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (string argument in arguments) startInfo.ArgumentList.Add(argument);
        try
        {
            using Process? process = Process.Start(startInfo);
            if (process is null) return ("", "git process could not start", -1);
            Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
            Task<string> stderrTask = process.StandardError.ReadToEndAsync();
            using var timeout = new CancellationTokenSource(5000);
            try { await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException)
            {
                try { process.Kill(entireProcessTree: true); } catch (Exception) { }
                return ("", "git command timed out", -1);
            }
            return ((await stdoutTask.ConfigureAwait(false)).Trim(), (await stderrTask.ConfigureAwait(false)).Trim(), process.ExitCode);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return ("", exception.Message, -1);
        }
    }

    private static async Task<string> ResolveRepositoryRootAsync(string cwd)
    {
        (string stdout, _, int exit) = await RunGitAsync(cwd, ["rev-parse", "--show-toplevel"]).ConfigureAwait(false);
        if (exit == 0 && !string.IsNullOrWhiteSpace(stdout)) return Path.GetFullPath(stdout);
        return Path.GetFullPath(cwd);
    }

    private static async Task<RepositoryInfo> ReadRepositoryInfoAsync(string repositoryRoot)
    {
        (string branchOut, _, int branchExit) = await RunGitAsync(repositoryRoot, ["rev-parse", "--abbrev-ref", "HEAD"]).ConfigureAwait(false);
        (string commitOut, _, int commitExit) = await RunGitAsync(repositoryRoot, ["rev-parse", "HEAD"]).ConfigureAwait(false);
        (string statusOut, _, int statusExit) = await RunGitAsync(repositoryRoot, ["status", "--porcelain", "--untracked-files=no"]).ConfigureAwait(false);
        return new RepositoryInfo
        {
            Branch = branchExit == 0 && branchOut.Length > 0 ? branchOut : "unknown",
            Commit = commitExit == 0 && commitOut.Length > 0 ? commitOut : "unknown",
            DirtyTrackedFiles = statusExit == 0 ? statusOut.Length > 0 : true,
        };
    }

    private static EnvironmentInfo ReadEnvironmentInfo()
    {
        bool win10 = OperatingSystem.IsWindows() && Environment.OSVersion.Version.Build < 22000;
        return new EnvironmentInfo
        {
            OsDescription = RuntimeInformation.OSDescription,
            OsArchitecture = RuntimeInformation.OSArchitecture.ToString(),
            ProcessArchitecture = RuntimeInformation.ProcessArchitecture.ToString(),
            RuntimeVersion = RuntimeInformation.FrameworkDescription,
            ProcessTlsBackend = OperatingSystem.IsWindows() ? "Windows SslStream/Schannel (platform client)" : "Platform SslStream in-process",
            NativeTls13Expected = !win10,
            CoverTls12FallbackForHarness = win10,
            PublicNetworkUsed = false,
            RawPacketDeviceUsed = false,
        };
    }

    private static void PrintHelp()
    {
        Console.WriteLine("Lingran.AntiDetection.Harness - offline loopback/static anti-detection probe matrix");
        Console.WriteLine("Usage: dotnet run --project tests/Lingran.AntiDetection.Harness -- [--out <manifest.json>] [--repo <path>] [--timeout-seconds <n>]");
        Console.WriteLine("Exit codes: 0 = manifest written and all security gates passed; 2 = security gate fail/unknown; 1 = fatal error.");
        Console.WriteLine("This harness never opens public-network sockets, never reads raw packet devices, and is not a public red-team or C1 result.");
    }

    private static string Sanitize(string text)
    {
        string oneLine = text.Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);
        return oneLine.Length > 300 ? oneLine[..300] : oneLine;
    }

    public static async Task<int> RunAsync(string[] args)
    {
        string cwd = Environment.CurrentDirectory;
        string? repoArgument = null;
        string? outArgument = null;
        int timeoutSeconds = 180;
        for (int index = 0; index < args.Length; index++)
        {
            switch (args[index])
            {
                case "--help" or "-h":
                    PrintHelp();
                    return 0;
                case "--out" when index + 1 < args.Length:
                    outArgument = args[++index];
                    break;
                case "--repo" when index + 1 < args.Length:
                    repoArgument = args[++index];
                    break;
                case "--timeout-seconds" when index + 1 < args.Length:
                    if (!int.TryParse(args[++index], out timeoutSeconds) || timeoutSeconds < 1 || timeoutSeconds > 3600)
                    {
                        Console.Error.WriteLine("--timeout-seconds must be an integer in 1..3600.");
                        return 1;
                    }
                    break;
                default:
                    Console.Error.WriteLine("Unknown or incomplete argument: " + args[index]);
                    PrintHelp();
                    return 1;
            }
        }

        string repositoryRoot = await ResolveRepositoryRootAsync(repoArgument ?? cwd).ConfigureAwait(false);
        string outPath = Path.GetFullPath(outArgument ?? Path.Combine("docs", "evidence", "anti-detection-baseline.json"), repositoryRoot);
        RepositoryInfo repository = await ReadRepositoryInfoAsync(repositoryRoot).ConfigureAwait(false);
        var recorder = new EvidenceRecorder();
        var totalTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
        CancellationToken cancellationToken = totalTimeout.Token;
        TlsHarness? tlsHarness = null;
        try
        {
            StaticChecks.Run(recorder);
            try
            {
                tlsHarness = await TlsHarness.StartAsync(cancellationToken).ConfigureAwait(false);
                await TlsProbes.RunAsync(tlsHarness, recorder, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                recorder.Unknown("INFRA-TLS-01", "cross", "TCP", "infrastructure", "observation",
                    "Loopback Kestrel cover plus TLS-TCP harness starts and executes",
                    "Harness starts both listeners and runs all TCP probes",
                    "probe_exception: " + exception.GetType().Name + ": " + Sanitize(exception.Message), null,
                    ["tests/Lingran.AntiDetection.Harness/TlsProbes.cs"]);
            }
            try
            {
                await UdpProbes.RunAsync(recorder, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                recorder.Unknown("INFRA-UDP-01", "StreamCore", "UDP", "infrastructure", "observation",
                    "Loopback StreamCore UDP harness starts and executes",
                    "Harness binds loopback UDP and runs all UDP probes",
                    "probe_exception: " + exception.GetType().Name + ": " + Sanitize(exception.Message), null,
                    ["tests/Lingran.AntiDetection.Harness/UdpProbes.cs"]);
            }
            try
            {
                await FastTcpProbes.RunAsync(tlsHarness, recorder, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                recorder.Unknown("INFRA-FTCP-01", "FastTCP", "TCP", "infrastructure", "observation",
                    "In-memory FastTCP appearance harness runs",
                    "Harness executes all FastTCP appearance probes",
                    "probe_exception: " + exception.GetType().Name + ": " + Sanitize(exception.Message), null,
                    ["tests/Lingran.AntiDetection.Harness/FastTcpProbes.cs"]);
            }
        }
        finally
        {
            if (tlsHarness is not null) await tlsHarness.DisposeAsync().ConfigureAwait(false);
            totalTimeout.Dispose();
        }

        ManifestSummary summary = recorder.Summarize();
        var manifest = new EvidenceManifest
        {
            GeneratedAtUtc = DateTimeOffset.UtcNow,
            Repository = repository,
            Environment = ReadEnvironmentInfo(),
            Harness = new HarnessInfo(),
            Scope = "Offline local loopback Kestrel/TLS-TCP/FastTcpAppearance/StreamCore UDP probe matrix plus static byte checks. No public-network traffic, no raw packet capture device, no long-duration passive capture, no external Hysteria2/VLESS/REALITY binaries. Failures marked as parity gaps are known architecture/detection gaps, not security bypasses. This is not a public red-team result and does not claim C1.",
            Summary = summary,
            Checks = recorder.Checks,
        };
        try
        {
            string? directory = Path.GetDirectoryName(outPath);
            if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
            string json = JsonSerializer.Serialize(manifest, HarnessJson.Options) + Environment.NewLine;
            await File.WriteAllTextAsync(outPath, json, System.Text.Encoding.UTF8).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            Console.Error.WriteLine("Failed to write manifest: " + exception.GetType().Name + ": " + Sanitize(exception.Message));
            return 1;
        }

        Console.WriteLine("manifest: " + outPath);
        Console.WriteLine("repo: branch=" + repository.Branch + " commit=" + repository.Commit + " dirtyTracked=" + repository.DirtyTrackedFiles);
        Console.WriteLine("summary: total=" + summary.Total + " pass=" + summary.Passed + " fail=" + summary.Failed + " unknown=" + summary.Unknown);
        Console.WriteLine("security: checks=" + summary.SecurityGateChecks + " failures=" + summary.SecurityGateFailures + " unknown=" + summary.SecurityGateUnknown);
        Console.WriteLine("parity: checks=" + summary.ParityChecks + " matches=" + summary.ParityMatches + " gaps=" + summary.ParityGaps + " unknown=" + summary.ParityUnknown);
        Console.WriteLine("observation: checks=" + summary.Observations + " unknown=" + summary.ObservationUnknown);
        foreach (ProbeCheck check in recorder.Checks.Where(c => c.Status != "pass"))
            Console.WriteLine("  [" + check.Status + "] " + check.Id + " (" + check.Gate + "): " + Sanitize(check.Observed));

        if (summary.SecurityGateFailures > 0 || summary.SecurityGateUnknown > 0) return 2;
        return 0;
    }
}
