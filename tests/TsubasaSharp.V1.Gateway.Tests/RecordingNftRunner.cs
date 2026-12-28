using System.Text;
using System.Text.Json;

namespace TsubasaSharp.V1.Gateway.Tests;

internal sealed record NftCall(string[] Arguments, string? Stdin)
{
    public bool IsScript => Arguments.Length == 2 && Arguments[0] == "-f" && Arguments[1] == "-";
}

/// <summary>
/// In-memory nft table simulator. It understands only the minimal syntax produced by
/// ListenerFirewallPlan and records every invocation; no process, socket, or network is involved.
/// </summary>
internal sealed class RecordingNftRunner : IGatewayNftCommandRunner
{
    private sealed class TableState
    {
        internal TableState(string marker, List<string> rules)
        {
            Marker = marker;
            Rules = rules;
        }

        internal string Marker { get; }
        internal List<string> Rules { get; set; }
    }

    private readonly object _gate = new();
    private readonly List<NftCall> _calls = [];
    private readonly Dictionary<string, TableState> _tables = new(StringComparer.Ordinal);

    public bool NftAvailable { get; set; } = true;
    public int VersionExitCode { get; set; }
    public string? ListError { get; set; }
    public string? CreateError { get; set; }
    public string? ReplaceError { get; set; }
    public string? DeleteError { get; set; }

    public NftCall[] Calls
    {
        get
        {
            lock (_gate) return _calls.ToArray();
        }
    }

    public void SeedForeignTable(string name)
    {
        lock (_gate) _tables[name] = new TableState("foreign-owner", []);
    }

    public bool HasTable(string name)
    {
        lock (_gate) return _tables.ContainsKey(name);
    }

    public string? TableOutput(string name)
    {
        lock (_gate) return _tables.TryGetValue(name, out TableState? state) ? Render(name, state) : null;
    }

    public string[] RuleTexts(string name)
    {
        lock (_gate) return _tables.TryGetValue(name, out TableState? state) ? state.Rules.ToArray() : [];
    }

    public int ScriptsContaining(string text)
    {
        lock (_gate) return _calls.Count(call => call.IsScript && call.Stdin is not null &&
            call.Stdin.Contains(text, StringComparison.Ordinal));
    }

    public GatewayNftCommandResult Run(IReadOnlyList<string> arguments, string? stdin = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            _calls.Add(new NftCall(arguments.ToArray(), stdin));
            if (!NftAvailable)
            {
                return new GatewayNftCommandResult(-1, string.Empty, "nft: command not found", true, false);
            }
            if (arguments.Count == 0)
            {
                return new GatewayNftCommandResult(1, string.Empty, "missing nft arguments", false, false);
            }
            switch (arguments[0])
            {
                case "--version":
                    return VersionExitCode == 0
                        ? new GatewayNftCommandResult(0, "nftables v1.0.9", string.Empty, false, false)
                        : new GatewayNftCommandResult(VersionExitCode, string.Empty, "version probe failed", false, false);
                case "list":
                    if (arguments.Count != 4 || arguments[1] != "table" || arguments[2] != "inet")
                    {
                        return new GatewayNftCommandResult(1, string.Empty, "unsupported list invocation", false, false);
                    }
                    if (ListError is not null) return new GatewayNftCommandResult(1, string.Empty, ListError, false, false);
                    return _tables.TryGetValue(arguments[3], out TableState? listed)
                        ? new GatewayNftCommandResult(0, Render(arguments[3], listed), string.Empty, false, false)
                        : Missing();
                case "delete":
                    if (arguments.Count != 4 || arguments[1] != "table" || arguments[2] != "inet")
                    {
                        return new GatewayNftCommandResult(1, string.Empty, "unsupported delete invocation", false, false);
                    }
                    if (DeleteError is not null) return new GatewayNftCommandResult(1, string.Empty, DeleteError, false, false);
                    if (!_tables.ContainsKey(arguments[3])) return Missing();
                    _tables.Remove(arguments[3]);
                    return Success();
                case "-f":
                    return stdin is null
                        ? new GatewayNftCommandResult(1, string.Empty, "missing nft script", false, false)
                        : ExecuteScript(stdin);
                default:
                    return new GatewayNftCommandResult(1, string.Empty, "unsupported nft invocation", false, false);
            }
        }
    }

    private GatewayNftCommandResult ExecuteScript(string script)
    {
        string[] lines = script.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length == 0) return new GatewayNftCommandResult(1, string.Empty, "empty nft script", false, false);

        const string createPrefix = "table inet ";
        const string flushPrefix = "flush chain inet ";
        if (lines[0].StartsWith(createPrefix, StringComparison.Ordinal) && lines[0].EndsWith(" {", StringComparison.Ordinal))
        {
            if (CreateError is not null) return new GatewayNftCommandResult(1, string.Empty, CreateError, false, false);
            string name = lines[0][createPrefix.Length..^2];
            if (_tables.ContainsKey(name))
            {
                return new GatewayNftCommandResult(1, string.Empty, "Error: Could not process rule: File exists", false, false);
            }
            string? markerLine = lines.FirstOrDefault(static line => line.StartsWith("comment ", StringComparison.Ordinal));
            if (markerLine is null) return new GatewayNftCommandResult(1, string.Empty, "missing ownership marker", false, false);
            string? marker;
            try { marker = JsonSerializer.Deserialize<string>(markerLine["comment ".Length..]); }
            catch (JsonException) { marker = null; }
            if (marker is null) return new GatewayNftCommandResult(1, string.Empty, "invalid ownership marker", false, false);

            var rules = lines.Where(static line => line.Contains(" dport ", StringComparison.Ordinal)).ToList();
            _tables.Add(name, new TableState(marker, rules));
            return Success();
        }

        if (lines[0].StartsWith(flushPrefix, StringComparison.Ordinal) && lines[0].EndsWith(" input", StringComparison.Ordinal))
        {
            string name = lines[0][flushPrefix.Length..^" input".Length];
            if (!_tables.TryGetValue(name, out TableState? state)) return Missing();
            if (ReplaceError is not null) return new GatewayNftCommandResult(1, string.Empty, ReplaceError, false, false);
            string addPrefix = "add rule inet " + name + " input ";
            var rules = new List<string>();
            foreach (string line in lines.Skip(1))
            {
                if (!line.StartsWith(addPrefix, StringComparison.Ordinal))
                {
                    return new GatewayNftCommandResult(1, string.Empty, "unexpected replacement script line", false, false);
                }
                rules.Add(line[addPrefix.Length..]);
            }
            state.Rules = rules;
            return Success();
        }

        return new GatewayNftCommandResult(1, string.Empty, "unexpected nft script", false, false);
    }

    private static string Render(string name, TableState state)
    {
        var output = new StringBuilder();
        output.Append("table inet ").Append(name).AppendLine(" {");
        output.Append("    comment ").Append(JsonSerializer.Serialize(state.Marker)).AppendLine();
        output.AppendLine("    chain input {");
        foreach (string rule in state.Rules) output.Append("        ").AppendLine(rule);
        output.AppendLine("    }");
        output.Append('}');
        return output.ToString();
    }

    private static GatewayNftCommandResult Success() => new(0, string.Empty, string.Empty, false, false);

    private static GatewayNftCommandResult Missing() =>
        new(1, string.Empty, "Error: Could not process rule: No such file or directory", false, false);
}
