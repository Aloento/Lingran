using System.Text.RegularExpressions;

namespace TsubasaSharp.Firewall.Tests;

internal sealed record NftCall(string[] Args, string? Stdin)
{
    public bool IsScript => Args.Length == 2 && Args[0] == "-f" && Args[1] == "-";
}

/// <summary>Thread-safe in-memory nft simulator for table ownership, script transactions and trusted set elements.</summary>
internal sealed class FakeNftRunner : INftCommandRunner
{
    private static readonly Regex AddElement = new(@"^add element inet (?<table>\S+) (?<set>trusted[46]) \{ (?<addr>\S+) timeout (?<timeout>\d+)s \}$", RegexOptions.CultureInvariant);
    private static readonly Regex DeleteElement = new(@"^delete element inet (?<table>\S+) (?<set>trusted[46]) \{ (?<addr>\S+) \}$", RegexOptions.CultureInvariant);
    private readonly object _gate = new();
    private readonly Dictionary<string, string> _tables = new(StringComparer.Ordinal);
    private readonly Dictionary<(string Table, string Set), HashSet<string>> _elements = new();
    private readonly List<NftCall> _calls = new();

    public bool NftExists { get; set; } = true;
    public int VersionExitCode { get; set; }
    public string? CreateFailure { get; set; }
    public string? ListFailure { get; set; }
    public string? DeleteTableFailure { get; set; }
    public string? ElementFailure { get; set; }

    public NftCall[] Calls
    {
        get
        {
            lock (_gate) return _calls.ToArray();
        }
    }

    public bool HasTable(string tableName)
    {
        lock (_gate) return _tables.ContainsKey(tableName);
    }

    public string? TableOutput(string tableName)
    {
        lock (_gate) return _tables.TryGetValue(tableName, out string? output) ? output : null;
    }

    public string[] Trusted(string tableName, string setName)
    {
        lock (_gate)
            return _elements.TryGetValue((tableName, setName), out HashSet<string>? values)
                ? values.OrderBy(static value => value, StringComparer.Ordinal).ToArray()
                : Array.Empty<string>();
    }

    public void SetForeignTable(string tableName)
    {
        lock (_gate)
        {
            _tables[tableName] = "table inet " + tableName + " {\n\tchain input {\n\t}\n}";
            RemoveElementsLocked(tableName);
        }
    }

    public void SimulateHostReload()
    {
        lock (_gate)
        {
            _tables.Clear();
            _elements.Clear();
        }
    }

    public int ScriptsContaining(string text)
    {
        lock (_gate) return _calls.Count(call => call.IsScript && call.Stdin is not null && call.Stdin.Contains(text, StringComparison.Ordinal));
    }

    public NftCommandResult Run(IReadOnlyList<string> arguments, string? stdin = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            _calls.Add(new NftCall(arguments.ToArray(), stdin));
            if (!NftExists) return new NftCommandResult(-1, string.Empty, "nft: command not found", true, false);
            if (arguments.Count == 0) return new NftCommandResult(1, string.Empty, "missing nft arguments", false, false);
            switch (arguments[0])
            {
                case "--version":
                    return VersionExitCode == 0
                        ? new NftCommandResult(0, "nftables v1.0.9", string.Empty, false, false)
                        : new NftCommandResult(VersionExitCode, string.Empty, "version probe failed", false, false);
                case "list":
                    if (arguments.Count != 4 || arguments[1] != "table" || arguments[2] != "inet")
                        return new NftCommandResult(1, string.Empty, "unsupported list invocation", false, false);
                    if (ListFailure is not null) return new NftCommandResult(1, string.Empty, ListFailure, false, false);
                    return _tables.TryGetValue(arguments[3], out string? listed)
                        ? new NftCommandResult(0, listed, string.Empty, false, false)
                        : Missing();
                case "delete":
                    if (arguments.Count != 4 || arguments[1] != "table" || arguments[2] != "inet")
                        return new NftCommandResult(1, string.Empty, "unsupported delete invocation", false, false);
                    if (!_tables.ContainsKey(arguments[3])) return Missing();
                    if (DeleteTableFailure is not null) return new NftCommandResult(1, string.Empty, DeleteTableFailure, false, false);
                    _tables.Remove(arguments[3]);
                    RemoveElementsLocked(arguments[3]);
                    return new NftCommandResult(0, string.Empty, string.Empty, false, false);
                case "-f":
                    return stdin is null
                        ? new NftCommandResult(1, string.Empty, "missing nft script", false, false)
                        : ExecuteScript(stdin);
                default:
                    return new NftCommandResult(1, string.Empty, "unsupported nft invocation", false, false);
            }
        }
    }

    private NftCommandResult ExecuteScript(string script)
    {
        string[] lines = script.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length == 0) return new NftCommandResult(1, string.Empty, "empty nft script", false, false);
        if (lines[0].StartsWith("add table inet ", StringComparison.Ordinal))
        {
            if (CreateFailure is not null) return new NftCommandResult(1, string.Empty, CreateFailure, false, false);
            string[] parts = lines[0].Split(' ');
            if (parts.Length != 4) return new NftCommandResult(1, string.Empty, "malformed add table line", false, false);
            string table = parts[3];
            _tables[table] = "table inet " + table + " {\n\tcomment \"" + NftFloodTableScript.Marker + "\"\n}";
            RemoveElementsLocked(table);
            return new NftCommandResult(0, string.Empty, string.Empty, false, false);
        }
        foreach (string line in lines)
        {
            Match add = AddElement.Match(line);
            if (add.Success)
            {
                if (ElementFailure is not null) return new NftCommandResult(1, string.Empty, ElementFailure, false, false);
                if (!_tables.ContainsKey(add.Groups["table"].Value)) return Missing();
                (string, string) key = (add.Groups["table"].Value, add.Groups["set"].Value);
                if (!_elements.TryGetValue(key, out HashSet<string>? values))
                {
                    values = new HashSet<string>(StringComparer.Ordinal);
                    _elements[key] = values;
                }
                values.Add(add.Groups["addr"].Value);
                continue;
            }
            Match delete = DeleteElement.Match(line);
            if (!delete.Success) return new NftCommandResult(1, string.Empty, "unexpected nft script line: " + line, false, false);
            if (ElementFailure is not null) return new NftCommandResult(1, string.Empty, ElementFailure, false, false);
            if (!_tables.ContainsKey(delete.Groups["table"].Value)) return Missing();
            (string, string) deleteKey = (delete.Groups["table"].Value, delete.Groups["set"].Value);
            if (!_elements.TryGetValue(deleteKey, out HashSet<string>? existing) || !existing.Remove(delete.Groups["addr"].Value))
                return Missing();
        }
        return new NftCommandResult(0, string.Empty, string.Empty, false, false);
    }

    private void RemoveElementsLocked(string tableName)
    {
        foreach ((string Table, string Set) key in _elements.Keys.Where(key => key.Table == tableName).ToArray())
            _elements.Remove(key);
    }

    private static NftCommandResult Missing()
        => new(1, string.Empty, "Error: Could not process rule: No such file or directory", false, false);
}
