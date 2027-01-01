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
        if (string.IsNullOrWhiteSpace(spec.Socks5.Port))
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
    public string? ReadyTcp { get; set; }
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
