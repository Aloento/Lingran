using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Lingran.Auth;

namespace Lingran.FairBench;

/// <summary>Minimal runner lifecycle and evidence adapter for fair-3traffic. Executes setup/files/server/client/cleanup and records observations, stats and evidence using the existing RunnerSpec shape.</summary>
public sealed class TrafficRunnerSession : IDisposable
{
    private readonly RunnerSpec _spec;
    private readonly string _runDir;
    private readonly PlaceholderMap _placeholders;
    private readonly List<ChildProcess> _children = new();
    private readonly List<Dictionary<string, object?>> _auxRecords = new();
    private readonly List<string> _writtenFiles = new();
    private ChildProcess? _server;
    private ChildProcess? _client;
    private bool _disposed;
    private bool _collected;

    private TrafficRunnerSession(RunnerSpec spec, string runDir, PlaceholderMap placeholders)
    {
        _spec = spec;
        _runDir = runDir;
        _placeholders = placeholders;
    }

    public static Dictionary<string, object?> BuildCapabilityEvidence(RunnerSpec spec, string runnerPath, string mode, string status, string reason, RunnerTrafficCapability? capability)
    {
        return new Dictionary<string, object?>
        {
            ["status"] = status,
            ["mode"] = mode,
            ["entry"] = spec.Fair3?.Entry ?? "",
            ["scope"] = spec.Fair3?.Scope ?? "",
            ["baseCommit"] = spec.Fair3?.BaseCommit ?? "",
            ["description"] = spec.Fair3?.Description ?? "",
            ["notes"] = spec.Fair3?.Notes ?? new List<string>(),
            ["capability"] = new Dictionary<string, object?> { ["status"] = capability?.Status ?? status, ["reason"] = capability?.Reason ?? reason },
            ["blocked"] = status == "blocked",
            ["notRun"] = status == "not_run",
            ["blockedReason"] = status == "ready" ? null : reason,
            ["runnerName"] = spec.Name,
            ["runnerPath"] = Path.GetFullPath(runnerPath),
        };
    }

    public static async Task<TrafficRunnerSession> StartAsync(RunnerSpec spec, string runnerPath, string upstreamDir, string runDir, PlaceholderMap placeholders)
    {
        RunnerShapingValidation.Validate(spec.Shaping, fairBenchShapingActive: false);
        var session = new TrafficRunnerSession(spec, runDir, placeholders) { _upstreamDir = upstreamDir };
        try
        {
            if (spec.Fixtures.Pki is { } pki)
            {
                PkiFixture.Generate(new RunnerPki
                {
                    Root = placeholders.Substitute(pki.Root),
                    Certificate = placeholders.Substitute(pki.Certificate),
                    PrivateKey = placeholders.Substitute(pki.PrivateKey),
                    CommonName = pki.CommonName,
                    SubjectAlternativeNames = pki.SubjectAlternativeNames,
                });
            }
            string edgeFixtureValue = "lf-" + Guid.NewGuid().ToString("N")[..16];
            if (!string.IsNullOrWhiteSpace(spec.Fixtures.BearerTokenStore))
            {
                string tokenStoreDirectory = placeholders.Substitute(spec.Fixtures.BearerTokenStore!);
                var tokens = new BearerTokenService(new JsonFileBearerTokenStore(tokenStoreDirectory));
                using IssuedBearerToken issued = await tokens.IssueAsync("fairbench-" + spec.Name, TimeSpan.FromMinutes(30)).ConfigureAwait(false);
                edgeFixtureValue = issued.RevealSecret();
            }
            placeholders.Set("credential", edgeFixtureValue);
            foreach (RunnerFile file in spec.Files)
            {
                string path = ResolveRunPath(placeholders.Substitute(file.Path), runDir);
                string? directory = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
                File.WriteAllText(path, placeholders.Substitute(file.Content), new UTF8Encoding(false));
                session._writtenFiles.Add(path);
            }
            foreach (RunnerSetup setup in spec.Setup)
                await session.RunAuxCommandAsync("setup", setup, upstreamDir).ConfigureAwait(false);
            session._server = StartProcess("upstream-server", spec.Server, upstreamDir, runDir, "upstream-server.log", placeholders, session._children);
            await WaitReadyAsync(session._server, spec.Server, placeholders, TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            session._client = StartProcess("upstream-client", spec.Client, upstreamDir, runDir, "upstream-client.log", placeholders, session._children);
            await WaitReadyAsync(session._client, spec.Client, placeholders, TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    private static ChildProcess StartProcess(string label, RunnerProcess process, string upstreamDir, string runDir, string logName, PlaceholderMap placeholders, List<ChildProcess> children)
    {
        string exe = ResolveExe(process.Exe, upstreamDir, placeholders);
        List<string> args = process.Args.Select(placeholders.Substitute).ToList();
        Dictionary<string, string> env = ResolveEnvironment(process.Env, placeholders);
        ChildProcess child = ChildProcess.Start(label, exe, args, runDir, Path.Combine(runDir, logName), env);
        children.Add(child);
        return child;
    }

    private static string ResolveExe(string exe, string upstreamDir, PlaceholderMap placeholders)
    {
        string substituted = placeholders.Substitute(exe);
        return Path.IsPathRooted(substituted) ? substituted : Path.GetFullPath(Path.Combine(upstreamDir, substituted));
    }

    private static string ResolveRunPath(string path, string runDir) => Path.IsPathRooted(path) ? Path.GetFullPath(path) : Path.GetFullPath(Path.Combine(runDir, path));

    private static Dictionary<string, string> ResolveEnvironment(IReadOnlyDictionary<string, string> environment, PlaceholderMap placeholders)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, string> pair in environment) result[placeholders.Substitute(pair.Key)] = placeholders.Substitute(pair.Value);
        if (!result.ContainsKey("DOTNET_ROOT") && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DOTNET_ROOT")))
        {
            string? host = Environment.ProcessPath;
            string? dir = host is null ? null : Path.GetDirectoryName(host);
            if (!string.IsNullOrEmpty(dir) && string.Equals(Path.GetFileNameWithoutExtension(host), "dotnet", StringComparison.OrdinalIgnoreCase))
                result["DOTNET_ROOT"] = dir;
        }
        return result;
    }

    private static async Task WaitReadyAsync(ChildProcess child, RunnerProcess process, PlaceholderMap placeholders, TimeSpan fallback)
    {
        TimeSpan timeout = process.ReadyTimeoutSeconds > 0 ? TimeSpan.FromSeconds(process.ReadyTimeoutSeconds) : fallback;
        var logs = new List<string>();
        if (!string.IsNullOrWhiteSpace(process.ReadyLog)) logs.Add(process.ReadyLog!);
        logs.AddRange(process.ReadyLogs);
        foreach (string log in logs) child.WaitForLog(placeholders.Substitute(log), timeout);
        foreach (string regex in process.ReadyRegexes.Where(item => !string.IsNullOrWhiteSpace(item))) child.WaitForRegex(placeholders.Substitute(regex), timeout);
        if (!string.IsNullOrWhiteSpace(process.ReadyTcp))
            await ChildProcess.WaitForTcpAsync(placeholders.Substitute(process.ReadyTcp!), timeout).ConfigureAwait(false);
    }

    private async Task RunAuxCommandAsync(string phase, RunnerSetup setup, string upstreamDir)
    {
        string exe = ResolveExe(setup.Exe, upstreamDir, _placeholders);
        List<string> args = setup.Args.Select(_placeholders.Substitute).ToList();
        Dictionary<string, string> env = ResolveEnvironment(setup.Env, _placeholders);
        string logPath = Path.Combine(_runDir, "runner-" + phase + "-" + _auxRecords.Count.ToString(CultureInfo.InvariantCulture) + ".log");
        using ChildProcess child = ChildProcess.Start("aux-" + phase, exe, args, _runDir, logPath, env);
        double timeout = setup.TimeoutSeconds > 0 ? setup.TimeoutSeconds : 60;
        bool exited = child.WaitForExit(TimeSpan.FromSeconds(timeout));
        if (!exited) child.Kill();
        int exitCode = exited ? child.ExitCode : -1;
        _auxRecords.Add(new Dictionary<string, object?>
        {
            ["phase"] = phase, ["exe"] = exe, ["args"] = args, ["envNames"] = env.Keys.ToArray(),
            ["exitCode"] = exitCode, ["timedOut"] = !exited, ["logPath"] = logPath,
        });
        if (!exited) throw new TimeoutException("runner " + phase + " command timed out after " + timeout.ToString(CultureInfo.InvariantCulture) + "s: " + exe);
        if (exitCode != 0) throw new InvalidOperationException("runner " + phase + " command exited " + exitCode.ToString(CultureInfo.InvariantCulture) + ": " + exe);
        await Task.CompletedTask.ConfigureAwait(false);
    }

    public double ChildrenCpuSeconds()
    {
        double seconds = 0;
        foreach (ChildProcess child in _children) seconds += child.CpuSeconds();
        return seconds;
    }

    public async Task<Dictionary<string, object?>> StopAndCollectAsync()
    {
        if (_collected) throw new InvalidOperationException("runner session already collected");
        _collected = true;
        var failures = new List<string>();
        StopChild(_client, _spec.Client, "client", failures);
        StopChild(_server, _spec.Server, "server", failures);
        foreach (RunnerSetup cleanup in _spec.Cleanup)
        {
            try { await RunAuxCommandAsync("cleanup", cleanup, _upstreamDir!).ConfigureAwait(false); }
            catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or IOException or System.ComponentModel.Win32Exception) { failures.Add(ex.Message); }
        }
        var clientObservations = _spec.Observations.Client.Count > 0 && _client is not null ? RunnerObservationEvaluator.Evaluate(_client.SnapshotLog(), _spec.Observations.Client) : new List<ObservedLogMatch>();
        var serverObservations = _spec.Observations.Server.Count > 0 && _server is not null ? RunnerObservationEvaluator.Evaluate(_server.SnapshotLog(), _spec.Observations.Server) : new List<ObservedLogMatch>();
        var missingRequired = new List<string>();
        missingRequired.AddRange(RunnerObservationEvaluator.MissingRequired(clientObservations, "client"));
        missingRequired.AddRange(RunnerObservationEvaluator.MissingRequired(serverObservations, "server"));
        var statsReport = await CaptureStatsAsync().ConfigureAwait(false);
        if (statsReport.TryGetValue("missingRequiredFields", out object? missingStats) && missingStats is List<string> missingStatsList)
            foreach (string field in missingStatsList) missingRequired.Add("stats:" + field);
        var evidence = new Dictionary<string, object?>
        {
            ["runnerName"] = _spec.Name,
            ["entry"] = _spec.Fair3?.Entry ?? "",
            ["baseCommit"] = _spec.Fair3?.BaseCommit ?? "",
            ["scope"] = _spec.Fair3?.Scope ?? "",
            ["notes"] = _spec.Fair3?.Notes ?? new List<string>(),
            ["files"] = _writtenFiles,
            ["runnerAux"] = _auxRecords,
            ["cleanupFailures"] = failures,
            ["observations"] = new Dictionary<string, object?> { ["client"] = clientObservations, ["server"] = serverObservations },
            ["missingRequiredObservations"] = missingRequired,
            ["stats"] = statsReport,
            ["evidenceFiles"] = CaptureEvidenceFiles(),
            ["childExits"] = new Dictionary<string, object?>
            {
                ["client"] = _client is null ? null : new Dictionary<string, object?> { ["exitCode"] = _client.HasExited ? _client.ExitCode : null, ["logPath"] = _client.LogPath },
                ["server"] = _server is null ? null : new Dictionary<string, object?> { ["exitCode"] = _server.HasExited ? _server.ExitCode : null, ["logPath"] = _server.LogPath },
            },
            ["shaping"] = _spec.Shaping.Shaped ? new Dictionary<string, object?>
            {
                ["owner"] = _spec.Shaping.Owner, ["kind"] = _spec.Shaping.Kind, ["shaped"] = _spec.Shaping.Shaped,
                ["topology"] = _spec.Shaping.Topology, ["limitations"] = _spec.Shaping.Limitations,
                ["kernelSoftirqCpuExcluded"] = _spec.Shaping.KernelSoftirqCpuExcluded, ["cpuAccounting"] = _spec.Shaping.CpuAccounting,
                ["resolvedCommands"] = _spec.Shaping.Commands.Select(_placeholders.Substitute).ToList(),
            } : null,
        };
        return evidence;
    }

    private string? _upstreamDir;

    private void StopChild(ChildProcess? child, RunnerProcess process, string label, List<string> failures)
    {
        if (child is null) return;
        try
        {
            if (!child.HasExited && !string.IsNullOrWhiteSpace(process.StopLine))
                child.StopGracefully(process.StopLine!, TimeSpan.FromSeconds(process.StopTimeoutSeconds > 0 ? process.StopTimeoutSeconds : 5));
            if (!child.HasExited) child.Kill();
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException) { failures.Add(label + ": " + ex.Message); }
    }

    private async Task<Dictionary<string, object?>> CaptureStatsAsync()
    {
        string? clientPath = _spec.Stats.ClientPath is null ? null : ResolveRunPath(_placeholders.Substitute(_spec.Stats.ClientPath), _runDir);
        string? serverPath = _spec.Stats.ServerPath is null ? null : ResolveRunPath(_placeholders.Substitute(_spec.Stats.ServerPath), _runDir);
        var wait = Stopwatch.StartNew();
        double waitSeconds = Math.Max(0, _spec.Stats.WaitSeconds);
        while (waitSeconds > 0 && wait.Elapsed.TotalSeconds < waitSeconds
            && ((clientPath is not null && !File.Exists(clientPath)) || (serverPath is not null && !File.Exists(serverPath))))
            await Task.Delay(50).ConfigureAwait(false);
        Dictionary<string, object?>? client = await ReadStatsFileAsync(clientPath, _spec.Stats.Fields).ConfigureAwait(false);
        Dictionary<string, object?>? server = await ReadStatsFileAsync(serverPath, _spec.Stats.Fields).ConfigureAwait(false);
        var missing = _spec.Stats.RequiredFields.Where(field => !HasMappedValue(client, field) && !HasMappedValue(server, field)).ToList();
        return new Dictionary<string, object?>
        {
            ["client"] = client, ["server"] = server, ["fields"] = _spec.Stats.Fields,
            ["requiredFields"] = _spec.Stats.RequiredFields, ["missingRequiredFields"] = missing,
        };
    }

    private static async Task<Dictionary<string, object?>?> ReadStatsFileAsync(string? path, IReadOnlyDictionary<string, string> fields)
    {
        if (path is null) return null;
        var file = new Dictionary<string, object?> { ["path"] = path, ["exists"] = File.Exists(path), ["configured"] = true };
        if (!File.Exists(path)) { file["mapped"] = JsonFieldMap.Map(null, fields); return file; }
        try
        {
            byte[] bytes = await File.ReadAllBytesAsync(path).ConfigureAwait(false);
            file["lengthBytes"] = bytes.Length;
            file["sha256"] = TrafficMath.Hex(SHA256.HashData(bytes));
            using JsonDocument document = JsonDocument.Parse(bytes);
            JsonElement root = document.RootElement.Clone();
            file["raw"] = root;
            file["mapped"] = JsonFieldMap.Map(root, fields);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            file["error"] = ex.GetType().Name + ": " + ex.Message;
            file["mapped"] = JsonFieldMap.Map(null, fields);
        }
        return file;
    }

    private static bool HasMappedValue(Dictionary<string, object?>? file, string field)
    {
        if (file is null || !file.TryGetValue("mapped", out object? mappedObject) || mappedObject is not Dictionary<string, object?> mapped) return false;
        return mapped.TryGetValue(field, out object? value) && value is not null && (value is not JsonElement element || element.ValueKind != JsonValueKind.Null);
    }

    private List<Dictionary<string, object?>> CaptureEvidenceFiles()
    {
        var results = new List<Dictionary<string, object?>>();
        foreach (string raw in _spec.EvidenceFiles)
        {
            string path = ResolveRunPath(_placeholders.Substitute(raw), _runDir);
            var entry = new Dictionary<string, object?> { ["path"] = path };
            if (!File.Exists(path)) { entry["exists"] = false; results.Add(entry); continue; }
            byte[] bytes = File.ReadAllBytes(path);
            entry["exists"] = true;
            entry["lengthBytes"] = bytes.Length;
            entry["sha256"] = TrafficMath.Hex(SHA256.HashData(bytes));
            try
            {
                using JsonDocument document = JsonDocument.Parse(bytes);
                entry["json"] = document.RootElement.Clone();
            }
            catch (JsonException)
            {
                if (bytes.Length <= 1024 * 1024 && Array.IndexOf(bytes, (byte)0) < 0)
                    entry["text"] = Encoding.UTF8.GetString(bytes);
                else
                    entry["binary"] = true;
            }
            results.Add(entry);
        }
        return results;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        foreach (ChildProcess child in _children)
        {
            try { child.Dispose(); } catch { }
        }
    }
}
