using System.Diagnostics;
using System.Globalization;
using System.Text.Json;

namespace Lingran.FairBench;

/// <summary>
/// FairBench-shaped ingestion adapter for Lingran.FastTcp.Experiment "weaknet-fasttcp". It runs the external
/// synthetic-shim arm (or normalizes an existing raw JSONL file) and emits explicit official/postWarmup/tail,
/// latency, CPU, wire, transfer exactness/SHA and boundary fields. It is deliberately NOT a SOCKS5 proxy runner:
/// the synthetic arm is a single-process in-emulated-link measurement, not WAN/raw-packet/hard-gate evidence.
/// </summary>
internal static class FastTcpWeakNetAdapter
{
    public const string Schema = "lingran.fairbench.fasttcp-weaknet.v1";

    public static int Run(string[] args)
    {
        var options = new OptionBag(args, 0, "--help");
        if (options.Has("--help"))
        {
            PrintUsage(Console.Out);
            return 0;
        }
        options.AllowOnly("--runner", "--input", "--cells", "--layer", "--loss-pct", "--rtt-ms", "--link-mbps", "--rate-mbps",
            "--bytes-mib", "--warmup-mib", "--queue-kib", "--flow-window-bytes", "--symbol-bytes", "--record-look",
            "--tail-skip-percent", "--seed", "--label", "--json", "--raw-json", "--timeout-seconds");
        string? runner = options.Get("--runner");
        string? input = options.Get("--input");
        if ((runner is null) == (input is null))
            throw new ArgumentException("specify exactly one of --runner or --input");
        string? jsonPath = options.Get("--json");
        string? rawJsonPath = options.Get("--raw-json");
        List<JsonElement> rawRecords = new();
        List<string> processNotes = new();
        bool runnerFailed = false;
        if (input is not null)
        {
            foreach (JsonElement rawRecord in ReadRawRecords(input))
            {
                rawRecords.Add(rawRecord);
            }
            processNotes.Add("input=" + Path.GetFullPath(input));
        }
        else
        {
            string[] cells = ParseCells(options.Get("--cells"), options.Double("--loss-pct", 1.0), options.Double("--rtt-ms", 20.0));
            int timeoutSeconds = options.Int("--timeout-seconds", 180);
            if (timeoutSeconds < 1) throw new ArgumentException("--timeout-seconds must be positive");
            string labelPrefix = options.Get("--label") ?? "";
            for (int index = 0; index < cells.Length; index++)
            {
                string[] parts = cells[index].Split('/', StringSplitOptions.TrimEntries);
                if (parts.Length != 2 || !double.TryParse(parts[0], NumberStyles.Float, CultureInfo.InvariantCulture, out double loss) ||
                    !double.TryParse(parts[1], NumberStyles.Float, CultureInfo.InvariantCulture, out double rtt))
                    throw new ArgumentException("--cells entries must look like lossPct/rttMs, got '" + cells[index] + "'");
                List<string> arguments = new() { "weaknet-fasttcp", "--loss-pct", loss.ToString(CultureInfo.InvariantCulture), "--rtt-ms", rtt.ToString(CultureInfo.InvariantCulture) };
                PassOption(options, arguments, "--layer");
                PassOption(options, arguments, "--link-mbps");
                PassOption(options, arguments, "--rate-mbps");
                PassOption(options, arguments, "--bytes-mib");
                PassOption(options, arguments, "--warmup-mib");
                PassOption(options, arguments, "--queue-kib");
                PassOption(options, arguments, "--flow-window-bytes");
                PassOption(options, arguments, "--symbol-bytes");
                PassOption(options, arguments, "--record-look");
                PassOption(options, arguments, "--tail-skip-percent");
                PassOption(options, arguments, "--seed");
                string label = (labelPrefix.Length > 0 ? labelPrefix + "-" : "") + "loss" + parts[0] + "-rtt" + parts[1];
                arguments.Add("--label");
                arguments.Add(label);
                (int exitCode, string stdout, string stderr) = RunExternal(runner!, arguments, timeoutSeconds);
                string? json = ExtractRecord(stdout);
                if (json is null)
                {
                    runnerFailed = true;
                    Console.Error.WriteLine("fasttcp-weaknet: runner produced no WEAKNET_FASTTCP record (exit=" + exitCode + ") for " + label);
                    if (stderr.Length > 0) Console.Error.WriteLine(stderr);
                    continue;
                }
                using JsonDocument document = JsonDocument.Parse(json);
                JsonElement raw = document.RootElement.Clone();
                rawRecords.Add(raw);
                processNotes.Add("cell=" + label + ";exit=" + exitCode + ";runner=" + Path.GetFullPath(runner!));
                if (exitCode != 0) runnerFailed = true;
                Console.Error.WriteLine("fasttcp-weaknet: ran " + label + " exit=" + exitCode);
            }
        }

        var normalized = new List<Dictionary<string, object?>>();
        bool allValid = rawRecords.Count > 0;
        foreach (JsonElement raw in rawRecords)
        {
            Dictionary<string, object?> record = Normalize(raw, runner is null ? "input" : Path.GetFullPath(runner));
            normalized.Add(record);
            if (!(record["valid"] is true)) allValid = false;
        }
        var output = new Dictionary<string, object?>
        {
            ["schema"] = Schema,
            ["arm"] = "fasttcp-weaknet-synthetic",
            ["generatedAtUtc"] = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            ["adapter"] = new Dictionary<string, object?>
            {
                ["name"] = "Lingran.FairBench fasttcp-weaknet",
                ["mode"] = input is null ? "execute-external-synthetic-runner" : "normalize-raw-jsonl",
                ["processNotes"] = processNotes,
            },
            ["boundary"] = Boundary(),
            ["allValid"] = allValid,
            ["cells"] = normalized,
        };
        string serialized = JsonSerializer.Serialize(output);
        if (!string.IsNullOrEmpty(jsonPath))
        {
            string full = Path.GetFullPath(jsonPath);
            string? dir = Path.GetDirectoryName(full);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(full, JsonSerializer.Serialize(output, new JsonSerializerOptions { WriteIndented = true }) + Environment.NewLine);
        }
        if (!string.IsNullOrEmpty(rawJsonPath))
        {
            string full = Path.GetFullPath(rawJsonPath);
            string? dir = Path.GetDirectoryName(full);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllLines(full, rawRecords.Select(r => JsonSerializer.Serialize(r)));
        }
        foreach (Dictionary<string, object?> cell in normalized)
        {
            Console.WriteLine("FASTTCP_WEAKNET_ADAPTER " + JsonSerializer.Serialize(cell));
        }
        if (!string.IsNullOrEmpty(jsonPath)) Console.WriteLine("fasttcp-weaknet: wrote " + Path.GetFullPath(jsonPath));
        return runnerFailed || !allValid ? 1 : 0;
    }

    private static void PrintUsage(TextWriter writer)
    {
        writer.WriteLine("Usage: Lingran.FairBench fasttcp-weaknet (--runner PATH | --input RAW.jsonl) [options]");
        writer.WriteLine("  Normalizes Lingran.FastTcp.Experiment weaknet-fasttcp records into schema " + Schema + ".");
        writer.WriteLine("  --runner PATH       weaknet runner .dll (invoked via dotnet) or executable; runs one or more cells.");
        writer.WriteLine("  --input FILE        existing raw JSONL or JSON array of weaknet-fasttcp records (no process run).");
        writer.WriteLine("  --cells LIST        semicolon/comma list lossPct/rttMs, default '1/20'. Example: '1/20;1/120;5/20;5/120'.");
        writer.WriteLine("  Pass-through runner options: --loss-pct --rtt-ms --link-mbps --rate-mbps --bytes-mib --warmup-mib --queue-kib");
        writer.WriteLine("  --layer full|tls --flow-window-bytes --symbol-bytes --record-look --tail-skip-percent --seed --label --timeout-seconds.");
        writer.WriteLine("  --json PATH         write full FairBench-shaped normalized document; --raw-json PATH keeps raw records as JSONL.");
        writer.WriteLine("  BOUNDARY: synthetic in-process link shim only (no raw packet I/O, no WAN, not a gate/SOCKS proxy result).");
    }

    private static void PassOption(OptionBag options, List<string> arguments, string name)
    {
        if (options.Get(name) is { } value)
        {
            arguments.Add(name);
            arguments.Add(value);
        }
    }

    private static string[] ParseCells(string? cells, double lossPct, double rttMs)
        => string.IsNullOrWhiteSpace(cells)
            ? new[] { lossPct.ToString(CultureInfo.InvariantCulture) + "/" + rttMs.ToString(CultureInfo.InvariantCulture) }
            : cells.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static IEnumerable<JsonElement> ReadRawRecords(string path)
    {
        string[] lines = File.ReadAllLines(Path.GetFullPath(path));
        string joined = string.Join(Environment.NewLine, lines).Trim();
        if (joined.Length == 0) throw new ArgumentException("input raw file is empty: " + path);
        if (joined.StartsWith("[", StringComparison.Ordinal))
        {
            using JsonDocument array = JsonDocument.Parse(joined);
            foreach (JsonElement item in array.RootElement.EnumerateArray()) yield return item.Clone();
            yield break;
        }
        foreach (string line in lines)
        {
            string trimmed = line.Trim();
            if (trimmed.Length == 0) continue;
            const string prefix = "WEAKNET_FASTTCP ";
            if (trimmed.StartsWith(prefix, StringComparison.Ordinal)) trimmed = trimmed[prefix.Length..].Trim();
            if (!trimmed.StartsWith("{", StringComparison.Ordinal)) continue;
            using JsonDocument document = JsonDocument.Parse(trimmed);
            yield return document.RootElement.Clone();
        }
    }

    private static (int ExitCode, string StdOut, string StdErr) RunExternal(string runner, List<string> arguments, int timeoutSeconds)
    {
        string fullRunner = Path.GetFullPath(runner);
        var startInfo = new ProcessStartInfo
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        if (fullRunner.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
        {
            startInfo.FileName = "dotnet";
            startInfo.ArgumentList.Add(fullRunner);
        }
        else
        {
            startInfo.FileName = fullRunner;
        }
        foreach (string argument in arguments) startInfo.ArgumentList.Add(argument);
        using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("failed to start weaknet runner: " + fullRunner);
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(timeoutSeconds * 1000))
        {
            try { process.Kill(entireProcessTree: true); } catch (Exception) { }
            return (-1, "", "timed out after " + timeoutSeconds + "s");
        }
        process.WaitForExit();
        return (process.ExitCode, stdout.GetAwaiter().GetResult(), stderr.GetAwaiter().GetResult());
    }

    private static string? ExtractRecord(string stdout)
    {
        const string prefix = "WEAKNET_FASTTCP ";
        string? record = null;
        foreach (string line in stdout.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = line.Trim();
            if (trimmed.StartsWith(prefix, StringComparison.Ordinal)) record = trimmed[prefix.Length..].Trim();
        }
        return record;
    }

    private static Dictionary<string, object?> Normalize(JsonElement raw, string source)
    {
        Require(raw, "valid"); Require(raw, "exactBytes"); Require(raw, "sha256Match"); Require(raw, "bytesRead");
        Require(raw, "totalBytes"); Require(raw, "warmupBytes"); Require(raw, "windowBytes");
        Require(raw, "windowSeconds"); Require(raw, "postWarmupSeconds"); Require(raw, "tailSeconds"); Require(raw, "tailChunks");
        Require(raw, "chunkBytes"); Require(raw, "tailSkipPercent"); Require(raw, "goodputMbps"); Require(raw, "postWarmupMbps");
        Require(raw, "tailMbps"); Require(raw, "latencyP50Ms"); Require(raw, "latencyP95Ms"); Require(raw, "latencyMaxMs");
        Require(raw, "cpuSeconds"); Require(raw, "cpuSecondsPerGiB"); Require(raw, "wireBytes"); Require(raw, "wirePps");
        Require(raw, "wireTotalBytes"); Require(raw, "wireTotalPackets"); Require(raw, "wireTotalPps"); Require(raw, "config");
        Require(raw, "label");
        JsonElement config = raw.GetProperty("config");
        string kind = StringOr(raw, "kind", "fasttcp-weaknet");
        bool rawTun = string.Equals(kind, "fasttcp-weaknet-raw-tun", StringComparison.OrdinalIgnoreCase);
        long windowBytes = Long(raw, "windowBytes");
        long tailChunks = Long(raw, "tailChunks");
        long chunkBytes = Long(raw, "chunkBytes");
        bool exact = Bool(raw, "exactBytes");
        bool shaMatch = Bool(raw, "sha256Match");
        bool valid = Bool(raw, "valid");
        string expectedSha = StringOr(raw, "expectedSha256", "");
        string actualSha = StringOr(raw, "actualSha256", "");
        Dictionary<string, object?> cell = new()
        {
            ["schema"] = Schema,
            ["arm"] = rawTun ? "fasttcp-weaknet-raw-tun" : "fasttcp-weaknet-synthetic",
            ["layer"] = StringOr(raw, "layer", rawTun ? "full" : "full"),
            ["label"] = StringOr(raw, "label", ""),
            ["source"] = source,
            ["valid"] = valid,
            ["boundary"] = rawTun ? RawTunBoundary() : Boundary(),
            ["shaping"] = new Dictionary<string, object?>
            {
                ["shaped"] = true,
                ["owner"] = "adapter-synthetic-shim",
                ["kind"] = StringOr(config, "topology", "in-process-serialization+propagation-delay+seeded-loss+queue-limit"),
                ["transport"] = StringOr(config, "transport", "in-process-synthetic"),
                ["rawPacketIo"] = rawTun,
                ["wan"] = false,
                ["hardGate"] = false,
                ["lossPct"] = Double(config, "lossPct"),
                ["reverseLossPct"] = Double(config, "reverseLossPct"),
                ["rttMs"] = Double(config, "rttMs"),
                ["linkMbps"] = Double(config, "linkMbps"),
                ["rateMbps"] = Double(config, "rateMbps"),
                ["queueKiB"] = Double(config, "queueKiB"),
                ["seed"] = Long(config, "seed"),
                ["flowWindowBytes"] = Long(config, "flowWindowBytes"),
                ["symbolBytes"] = Long(config, "symbolBytes"),
                ["recordLook"] = Bool(config, "recordLook"),
            },
            ["transfer"] = new Dictionary<string, object?>
            {
                ["exactBytes"] = exact,
                ["sha256Match"] = shaMatch,
                ["sha256Skipped"] = BoolOr(raw, "sha256Skipped", false),
                ["bytesRead"] = Long(raw, "bytesRead"),
                ["totalBytes"] = Long(raw, "totalBytes"),
                ["warmupBytes"] = Long(raw, "warmupBytes"),
                ["windowBytes"] = windowBytes,
                ["expectedSha256"] = expectedSha,
                ["actualSha256"] = actualSha,
            },
            ["windows"] = new Dictionary<string, object?>
            {
                ["official"] = new Dictionary<string, object?>
                {
                    ["bytes"] = windowBytes,
                    ["seconds"] = Double(raw, "windowSeconds"),
                    ["goodputMbps"] = Double(raw, "goodputMbps"),
                    ["cpuSeconds"] = Double(raw, "cpuSeconds"),
                    ["cpuSecondsPerGiB"] = Double(raw, "cpuSecondsPerGiB"),
                    ["note"] = "measured bytes (total-warmup) / first measured submit to final backend read, includes warmup backlog; CPU snapshot warmup-boundary completion to final read; not recomputed on auxiliary windows",
                },
                ["postWarmup"] = new Dictionary<string, object?>
                {
                    ["bytes"] = windowBytes,
                    ["seconds"] = Double(raw, "postWarmupSeconds"),
                    ["goodputMbps"] = Double(raw, "postWarmupMbps"),
                },
                ["tail"] = new Dictionary<string, object?>
                {
                    ["bytes"] = checked(tailChunks * chunkBytes),
                    ["chunks"] = tailChunks,
                    ["skipPercent"] = Double(raw, "tailSkipPercent"),
                    ["seconds"] = Double(raw, "tailSeconds"),
                    ["goodputMbps"] = Double(raw, "tailMbps"),
                },
            },
            ["latency"] = new Dictionary<string, object?>
            {
                ["p50Ms"] = Double(raw, "latencyP50Ms"),
                ["p95Ms"] = Double(raw, "latencyP95Ms"),
                ["maxMs"] = Double(raw, "latencyMaxMs"),
                ["unit"] = "per measured chunk: submit tick before TunnelFlow write to backend read completion",
            },
            ["cpu"] = new Dictionary<string, object?>
            {
                ["seconds"] = Double(raw, "cpuSeconds"),
                ["secondsPerGiB"] = Double(raw, "cpuSecondsPerGiB"),
                ["accounting"] = StringOr(raw, "cpuAccounting", "in-process client+server+shaper+harness process TotalProcessorTime from warmup-boundary completion to final backend read"),
            },
            ["wire"] = new Dictionary<string, object?>
            {
                ["measuredBytes"] = Long(raw, "wireBytes"),
                ["measuredDeliveredBytes"] = LongOr(raw, "wireDeliveredBytes", 0),
                ["measuredPackets"] = LongOr(raw, "wirePackets", 0),
                ["measuredDeliveredPackets"] = LongOr(raw, "wireDeliveredPackets", 0),
                ["measuredPps"] = Double(raw, "wirePps"),
                ["measuredMbps"] = DoubleOr(raw, "wireMbps", 0),
                ["measuredBytesPerGiB"] = DoubleOr(raw, "wireBytesPerGiB", 0),
                ["totalBytes"] = Long(raw, "wireTotalBytes"),
                ["totalPackets"] = Long(raw, "wireTotalPackets"),
                ["totalPps"] = Double(raw, "wireTotalPps"),
                ["note"] = "shaper offered/delivered IP packets incl. handshake; measured fields use warmup-boundary to final-read window",
            },
            ["config"] = config.Clone(),
            ["raw"] = raw.Clone(),
        };
        return cell;
    }

    private static Dictionary<string, object?> Boundary() => new()
    {
        ["syntheticShim"] = true,
        ["rawPacketIo"] = false,
        ["wan"] = false,
        ["hardGate"] = false,
        ["socks5ProxyRunner"] = false,
        ["notes"] = "Lingran.FastTcp.Experiment weaknet-fasttcp is an in-process emulated link (user-space serialization/delay/loss/queue) over the FastTCP appearance+TLS+TunnelCore+TcpExit stack. It is directional evidence only and must not be presented as WAN, raw-packet/TUN, or gate evidence. The FairBench proxy SOCKS5 runner path is separate and requires real raw capture/root drivers.",
    };

    private static Dictionary<string, object?> RawTunBoundary() => new()
    {
        ["syntheticShim"] = false,
        ["rawPacketIo"] = true,
        ["linuxTun"] = true,
        ["tcNetemVeth"] = true,
        ["wan"] = false,
        ["hardGate"] = false,
        ["socks5ProxyRunner"] = false,
        ["notes"] = "Root Linux two-netns lab measurement: FastTcpRawCarrier/Listener over LinuxTunPacketProvider with TUN each, veth pair and tc-netem on both egress directions. Real raw-packet/TUN lab evidence only, not WAN/hard-gate; CPU is approximate two-process whole-run accounting (server official window + client before-first-write to after-writes).",
    };

    private static JsonElement Require(JsonElement raw, string name)
        => raw.TryGetProperty(name, out JsonElement value) ? value : throw new ArgumentException("weaknet record is missing required field '" + name + "'");

    private static bool Bool(JsonElement raw, string name) => Require(raw, name).GetBoolean();
    private static bool BoolOr(JsonElement raw, string name, bool fallback) => raw.TryGetProperty(name, out JsonElement v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : fallback;
    private static long Long(JsonElement raw, string name) => Require(raw, name).GetInt64();
    private static long LongOr(JsonElement raw, string name, long fallback) => raw.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number ? v.GetInt64() : fallback;
    private static double Double(JsonElement raw, string name) => Require(raw, name).GetDouble();
    private static double DoubleOr(JsonElement raw, string name, double fallback) => raw.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number ? v.GetDouble() : fallback;
    private static string StringOr(JsonElement raw, string name, string fallback) => raw.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? fallback : fallback;
}
