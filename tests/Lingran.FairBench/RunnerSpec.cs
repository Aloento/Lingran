using System.Text.Json;

namespace Lingran.FairBench;

/// <summary>External black-box proxy runner description. Binaries and generated configs stay outside git.</summary>
public sealed class RunnerSpec
{
    public string Name { get; set; } = "external";
    public List<RunnerSetup> Setup { get; set; } = new();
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
        return spec;
    }
}

public sealed class RunnerSetup
{
    public string Exe { get; set; } = "";
    public List<string> Args { get; set; } = new();
}

public sealed class RunnerProcess
{
    public string Exe { get; set; } = "";
    public List<string> Args { get; set; } = new();
    public string? ReadyLog { get; set; }
    /// <summary>Additional log substrings that must all appear before the process is considered ready.</summary>
    public List<string> ReadyLogs { get; set; } = new();
    public string? ReadyTcp { get; set; }
    /// <summary>Extra environment variables for this process (values allow {tokens}; names are recorded, values are never logged).</summary>
    public Dictionary<string, string> Env { get; set; } = new(StringComparer.Ordinal);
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
