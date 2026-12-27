using System.Text.Json;
using TsubasaSharp.Cli;

namespace TsubasaSharp.Protocol.Tests;

public sealed class SettingsDescribeCommandTests
{
    private static (int ExitCode, string Stdout, string Stderr) Invoke(params string[] args)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        int exit = SettingsCommand.Run(args, stdout, stderr);
        return (exit, stdout.ToString(), stderr.ToString());
    }

    [Fact]
    public void Describe_Json_IsVersionedCatalogWithTypedConstraintsAndCapabilities()
    {
        var result = Invoke("describe", "--json");
        Assert.Equal(0, result.ExitCode); Assert.Equal(string.Empty, result.Stderr);
        using JsonDocument doc = JsonDocument.Parse(result.Stdout);
        JsonElement root = doc.RootElement;
        Assert.Equal("tsubasa-sharp.settings-catalog", root.GetProperty("schema").GetString());
        Assert.Equal(1, root.GetProperty("v").GetInt32());
        Assert.True(root.GetProperty("ok").GetBoolean());
        JsonElement[] settings = root.GetProperty("settings").EnumerateArray().ToArray();
        Assert.Equal(20, settings.Length);
        Assert.Equal(19, settings.Count(s => s.GetProperty("name").GetString()!.StartsWith("tuning.", StringComparison.Ordinal)));
        JsonElement target = settings.Single(s => s.GetProperty("name").GetString() == "tuning.fecResidualTarget");
        Assert.Equal("floatingPoint", target.GetProperty("kind").GetString());
        Assert.Equal(0.001, target.GetProperty("defaultValue").GetDouble());
        Assert.True(target.GetProperty("minimumExclusive").GetBoolean());
        Assert.True(target.GetProperty("maximumExclusive").GetBoolean());
        Assert.Equal("--fec-target", target.GetProperty("cliFlag").GetString());
        JsonElement policy = settings.Single(s => s.GetProperty("name").GetString() == "tuning.sizingPolicy");
        Assert.Equal(new[] { "auto", "padup", "split" }, policy.GetProperty("choices").EnumerateArray().Select(c => c.GetString()).ToArray());
        JsonElement window = settings.Single(s => s.GetProperty("name").GetString() == "tuning.pathMtuWindowLow");
        Assert.Equal("optionalInteger", window.GetProperty("kind").GetString());
        Assert.Equal(JsonValueKind.Null, window.GetProperty("defaultValue").ValueKind);
        Assert.Equal(JsonValueKind.Null, window.GetProperty("maximum").ValueKind);
        Assert.Equal(0, window.GetProperty("minimum").GetInt32());
        JsonElement firewall = settings.Single(s => s.GetProperty("name").GetString() == "server.firewall");
        Assert.Equal("boolean", firewall.GetProperty("kind").GetString());
        Assert.True(firewall.GetProperty("defaultValue").GetBoolean());
        Assert.Equal("--firewall on|off", firewall.GetProperty("cliFlag").GetString());
        Assert.Equal("--firewall on|off", firewall.GetProperty("serverLiveFlag").GetString());
        Assert.Equal(new[] { "serverConfig" }, firewall.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()).ToArray());
        JsonElement[] capabilities = root.GetProperty("capabilities").EnumerateArray().ToArray();
        Assert.Contains(capabilities, c => c.GetProperty("name").GetString() == "server.controlReload" && c.GetProperty("supported").GetBoolean());
        Assert.Contains(capabilities, c => c.GetProperty("name").GetString() == "profile.tuning" && c.GetProperty("persisted").GetBoolean());
        Assert.Equal(capabilities.Length, capabilities.Select(c => c.GetProperty("name").GetString()).Distinct().Count());
    }

    [Fact]
    public void Describe_TextHumanReadable_AndUsesSameCountsAsJson()
    {
        var result = Invoke("describe");
        Assert.Equal(0, result.ExitCode); Assert.Equal(string.Empty, result.Stderr);
        Assert.Contains("tuning.fecMinRepairs", result.Stdout);
        Assert.Contains("server live override: --firewall on|off", result.Stdout);
        Assert.Contains("Capabilities:", result.Stdout);
        Assert.Contains("server.controlReload: supported=yes, persisted=yes", result.Stdout);
        Assert.DoesNotContain("Password", result.Stdout, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Describe_InvalidOrRepeatedArguments_AreUsageErrors()
    {
        Assert.Throws<CommandLineException>(() => Invoke());
        Assert.Throws<CommandLineException>(() => Invoke("reset"));
        Assert.Throws<CommandLineException>(() => Invoke("describe", "--bogus"));
        Assert.Throws<CommandLineException>(() => Invoke("describe", "--json", "--json"));
        using var stdout = new StringWriter();
        SettingsCommand.WriteHelp(stdout);
        Assert.Contains("settings describe [--json]", stdout.ToString());
        Assert.Contains("optionalInteger", stdout.ToString());
    }
}
