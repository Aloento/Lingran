using System.Text.Json;

namespace Lingran.FairBench;

/// <summary>External black-box proxy runner description. Binaries and generated configs stay outside git.</summary>
public sealed class RunnerSpec
{
    public string Name { get; set; } = "external";
    public List<RunnerSetup> Setup { get; set; } = new();
    /// <summary>Commands run after server/client are stopped, even when the run fails (for example deleting a runner-created namespace or TUN). Failures are recorded but do not replace the transfer result.</summary>
    public List<RunnerSetup> Cleanup { get; set; } = new();
    /// <summary>Commands launched at AtSeconds after the first measured application write begins (for example an external switch trigger or a tc change).</summary>
    public List<RunnerTrigger> Triggers { get; set; } = new();
    public RunnerProcess Server { get; set; } = new();
    public RunnerProcess Client { get; set; } = new();
    public RunnerSocks5 Socks5 { get; set; } = new();
    public List<RunnerFile> Files { get; set; } = new();
    /// <summary>Optional target address requested through SOCKS5 and used for the bench TCP listener; supports {tokens}.</summary>
    public string TargetHost { get; set; } = "127.0.0.1";
    /// <summary>Benchmark-only generated fixtures (synthetic PKI, bearer token store). Never production trust material.</summary>
    public RunnerFixtures Fixtures { get; set; } = new();
    /// <summary>For UDP transports that open one socket per proxied flow (StreamCoreV1): relay each distinct client UDP endpoint through its own server-facing socket in the shaper.</summary>
    public bool MultiEndpoint { get; set; }
    /// <summary>When true this runner describes a SOCKS5-less UDP packet relay (client/server with an upstream echo target), not a TCP proxy.</summary>
    public bool UdpRelay { get; set; }
    /// <summary>Optional runner-specific log watches and required switch/failback markers recorded from the captured client/server logs.</summary>
    public RunnerObservations Observations { get; set; } = new();
    /// <summary>Optional runner-produced JSON statistics with a runner-defined dotted-path field mapping.</summary>
    public RunnerStats Stats { get; set; } = new();
    /// <summary>Additional runner-produced evidence files (JSON, text or binary) captured after the run; paths support placeholders and are relative to runDir when not rooted.</summary>
    public List<string> EvidenceFiles { get; set; } = new();

    public static RunnerSpec Load(string path)
    {
        string json = File.ReadAllText(Path.GetFullPath(path));
        RunnerSpec? spec = JsonSerializer.Deserialize<RunnerSpec>(json, new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true,
            ReadCommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true,
        });
        if (spec is null) throw new ArgumentException("runner spec is empty: " + path);
        if (string.IsNullOrWhiteSpace(spec.Server.Exe) || string.IsNullOrWhiteSpace(spec.Client.Exe))
            throw new ArgumentException("runner spec must define server.exe and client.exe");
        if (!spec.UdpRelay && string.IsNullOrWhiteSpace(spec.Socks5.Port))
            throw new ArgumentException("runner spec must define socks5.port");
        Normalize(spec);
        return spec;
    }

    private static void Normalize(RunnerSpec spec)
    {
        spec.Setup ??= new();
        spec.Cleanup ??= new();
        spec.Triggers ??= new();
        spec.Files ??= new();
        spec.EvidenceFiles ??= new();
        spec.Observations ??= new();
        spec.Observations.Client ??= new();
        spec.Observations.Server ??= new();
        spec.Observations.Client.RemoveAll(item => item is null);
        spec.Observations.Server.RemoveAll(item => item is null);
        spec.Stats ??= new();
        spec.Stats.Fields ??= new(StringComparer.Ordinal);
        spec.Stats.RequiredFields ??= new();
        NormalizeProcess(spec.Server);
        NormalizeProcess(spec.Client);
    }

    private static void NormalizeProcess(RunnerProcess process)
    {
        process.Args ??= new();
        process.ReadyLogs ??= new();
        process.ReadyRegexes ??= new();
        process.Env ??= new(StringComparer.Ordinal);
    }
}

public sealed class RunnerSetup
{
    public string Exe { get; set; } = "";
    public List<string> Args { get; set; } = new();
    public Dictionary<string, string> Env { get; set; } = new(StringComparer.Ordinal);
    /// <summary>Command timeout; a timed-out command is terminated with its process tree.</summary>
    public double TimeoutSeconds { get; set; } = 60;
}

public sealed class RunnerTrigger
{
    public string Exe { get; set; } = "";
    public List<string> Args { get; set; } = new();
    public Dictionary<string, string> Env { get; set; } = new(StringComparer.Ordinal);
    public double AtSeconds { get; set; }
    public string Label { get; set; } = "trigger";
    /// <summary>When true a launch failure, timeout or non-zero exit invalidates the run so a failed trigger cannot silently be reported as a switching result.</summary>
    public bool Required { get; set; } = true;
    public double TimeoutSeconds { get; set; } = 30;
}

public sealed class RunnerProcess
{
    public string Exe { get; set; } = "";
    public List<string> Args { get; set; } = new();
    public string? ReadyLog { get; set; }
    /// <summary>Additional log substrings that must all appear before the process is considered ready.</summary>
    public List<string> ReadyLogs { get; set; } = new();
    /// <summary>Regular expressions (one per entry) that must match some output line before the process is considered ready.</summary>
    public List<string> ReadyRegexes { get; set; } = new();
    /// <summary>Seconds allowed for each ready log/regex wait.</summary>
    public double ReadyTimeoutSeconds { get; set; } = 25;
    public string? ReadyTcp { get; set; }
    /// <summary>Extra environment variables for this process (values allow {tokens}; names are recorded, values are never logged).</summary>
    public Dictionary<string, string> Env { get; set; } = new(StringComparer.Ordinal);
    /// <summary>Optional graceful stdin stop line (for example "exit") sent before killing the process so runner stats can flush.</summary>
    public string? StopLine { get; set; }
    public double StopTimeoutSeconds { get; set; } = 5;
}

public sealed class RunnerFixtures
{
    /// <summary>When set, generates a synthetic self-signed root CA and a serverAuth leaf (PEM files) for the run.</summary>
    public RunnerPki? Pki { get; set; }
    /// <summary>When set, issues a fresh secret through Lingran.Auth JsonFileBearerTokenStore and exposes it as {credential}.</summary>
    public string? BearerTokenStore { get; set; }
    /// <summary>When true, generates an ephemeral X25519 key pair for {realityPrivateKey}/{realityPublicKey}; the private key is never reported.</summary>
    public bool X25519KeyPair { get; set; }
}

public sealed class RunnerPki
{
    public string Root { get; set; } = "";
    public string Certificate { get; set; } = "";
    public string PrivateKey { get; set; } = "";
    public string CommonName { get; set; } = "localhost";
    public List<string> SubjectAlternativeNames { get; set; } = new();
}

public sealed class RunnerSocks5
{
    public string Host { get; set; } = "127.0.0.1";
    public string Port { get; set; } = "";
}

public sealed class RunnerFile
{
    public string Path { get; set; } = "";
    public string Content { get; set; } = "";
}

public sealed class RunnerObservations
{
    public List<RunnerLogPattern> Client { get; set; } = new();
    public List<RunnerLogPattern> Server { get; set; } = new();
}

public sealed class RunnerLogPattern
{
    /// <summary>Stable output name for this watch; defaults to the pattern itself.</summary>
    public string Name { get; set; } = "";
    public string Pattern { get; set; } = "";
    /// <summary>When false Pattern is a literal substring; when true it is a .NET regular expression matched per log line.</summary>
    public bool Regex { get; set; }
    public bool IgnoreCase { get; set; }
    /// <summary>When true at least one matching line is required for the run to be valid.</summary>
    public bool Required { get; set; }
}

public sealed class RunnerStats
{
    /// <summary>Client stats JSON path (placeholders allowed; relative paths resolve under runDir).</summary>
    public string? ClientPath { get; set; }
    /// <summary>Server stats JSON path (placeholders allowed; relative paths resolve under runDir).</summary>
    public string? ServerPath { get; set; }
    /// <summary>How long to wait after children stop for configured stats files to appear.</summary>
    public double WaitSeconds { get; set; } = 5;
    /// <summary>Output field name to dot/bracket JSON path (for example "carrier": "session.carrier", "goodputMbps": "transport.goodputMbps").</summary>
    public Dictionary<string, string> Fields { get; set; } = new(StringComparer.Ordinal);
    /// <summary>Mapped output names that must exist in at least one configured stats JSON (client or server); missing required fields invalidate the run.</summary>
    public List<string> RequiredFields { get; set; } = new();
}

/// <summary>Exact-token placeholder substitution ({name}); unknown placeholders are left untouched.</summary>
public sealed class PlaceholderMap
{
    private readonly Dictionary<string, string> _values = new(StringComparer.Ordinal);

    public void Set(string key, string value) => _values[key] = value;

    public string Substitute(string text)
    {
        if (!text.Contains('{', StringComparison.Ordinal)) return text;
        foreach (KeyValuePair<string, string> pair in _values)
            text = text.Replace("{" + pair.Key + "}", pair.Value, StringComparison.Ordinal);
        return text;
    }
}
