using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.Cli;

namespace TsubasaSharp.Protocol.Tests;

/// <summary>Strict v4 config and CLI wiring for the opt-out Linux nftables anti-flood table.</summary>
public sealed partial class CliServerProductTests
{
    [Fact]
    public async Task ServerConfigFile_Firewall_IsAnOptionalBooleanDefaultingToTrue()
    {
        using var dir = new TempDir();
        string path = Path.Combine(dir.Path, "server.json");
        ServerConfigFile config = LatestTestConfig();
        Assert.True(config.Firewall);
        string serialized = config.Serialize();
        using (JsonDocument document = JsonDocument.Parse(serialized))
        {
            Assert.True(document.RootElement.GetProperty("firewall").GetBoolean());
        }
        await File.WriteAllTextAsync(path, serialized);
        Assert.True(ServerConfigFile.Load(path).Firewall);

        JsonObject legacy = JsonNode.Parse(serialized)!.AsObject();
        legacy.Remove("firewall");
        await File.WriteAllTextAsync(path, legacy.ToJsonString());
        ServerConfigFile loadedLegacy = ServerConfigFile.Load(path);
        Assert.True(loadedLegacy.Firewall);
        using (JsonDocument document = JsonDocument.Parse(loadedLegacy.Serialize()))
        {
            Assert.True(document.RootElement.GetProperty("firewall").GetBoolean());
        }

        ServerConfigFile disabled = LatestTestConfig() with { Firewall = false };
        await File.WriteAllTextAsync(path, disabled.Serialize());
        ServerConfigFile loadedDisabled = ServerConfigFile.Load(path);
        Assert.False(loadedDisabled.Firewall);
        using (JsonDocument document = JsonDocument.Parse(loadedDisabled.Serialize()))
        {
            Assert.False(document.RootElement.GetProperty("firewall").GetBoolean());
        }

        Assert.True(ServerConfigFile.Create("firewall-test", LatestTestPassword, "127.0.0.1", 443,
            new IPEndPoint(IPAddress.Loopback, 443)).Firewall);
        Assert.False(ServerConfigFile.Create("firewall-test", LatestTestPassword, "127.0.0.1", 443,
            new IPEndPoint(IPAddress.Loopback, 443), firewall: false).Firewall);

        JsonObject invalid = JsonNode.Parse(serialized)!.AsObject();
        invalid["firewall"] = "off";
        await File.WriteAllTextAsync(path, invalid.ToJsonString());
        CliOperationException error = Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path));
        Assert.Equal("E_SERVER_CONFIG_INVALID", error.Code);
        Assert.Contains("firewall", error.Message, StringComparison.Ordinal);
        Assert.Contains("boolean", error.Message, StringComparison.Ordinal);

        JsonObject missingRequired = JsonNode.Parse(serialized)!.AsObject();
        missingRequired.Remove("streams");
        await File.WriteAllTextAsync(path, missingRequired.ToJsonString());
        Assert.Equal("E_SERVER_CONFIG_INVALID", Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path)).Code);

        JsonObject unknown = JsonNode.Parse(serialized)!.AsObject();
        unknown["firewallMode"] = "nftables";
        await File.WriteAllTextAsync(path, unknown.ToJsonString());
        Assert.Equal("E_SERVER_CONFIG_INVALID", Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path)).Code);
    }

    [Fact]
    public void ServeCommand_FirewallOption_IsAnInvocationOverrideAndHelpDocumentsDefaults()
    {
        ServeOptions defaults = ServeCommand.Parse(new[] { "--config", "server.json" });
        Assert.Null(defaults.Firewall);
        Assert.True(ServeCommand.Parse(new[] { "--config", "server.json", "--firewall", "on" }).Firewall);
        Assert.False(ServeCommand.Parse(new[] { "--config", "server.json", "--firewall=off" }).Firewall);
        Assert.True(ServeCommand.Parse(new[] { "--config", "server.json", "--firewall", "ON" }).Firewall);
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--firewall", "maybe" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--firewall" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--firewall", "on", "--firewall", "off" }));

        using var help = new StringWriter();
        ServeCommand.WriteHelp(help);
        string text = help.ToString();
        Assert.Contains("--firewall on|off", text, StringComparison.Ordinal);
        Assert.Contains("inet tsubasa_<listenPort>", text, StringComparison.Ordinal);
        Assert.Contains("1000 packets/s with a 2000-packet burst per source address (IPv6 /64)", text, StringComparison.Ordinal);
        Assert.Contains("10000 packets/s", text, StringComparison.Ordinal);
        Assert.Contains("foreign same-named table", text, StringComparison.Ordinal);
        Assert.Contains("Non-Linux hosts make no firewall changes.", text, StringComparison.Ordinal);
    }

    [Fact]
    public void SetupCommand_FirewallOption_DefaultsOnAndAcceptsOnOff()
    {
        SetupServerOptions defaults = SetupCommand.Parse(new[] { "server", "--port", "443" });
        Assert.True(defaults.Firewall);
        Assert.True(SetupCommand.Parse(new[] { "server", "--port", "443", "--firewall", "on" }).Firewall);
        Assert.False(SetupCommand.Parse(new[] { "server", "--port", "443", "--firewall", "off" }).Firewall);
        Assert.False(SetupCommand.Parse(new[] { "server", "--port", "443", "--firewall=off" }).Firewall);
        CommandLineException invalid = Assert.Throws<CommandLineException>(() =>
            SetupCommand.Parse(new[] { "server", "--port", "443", "--firewall", "maybe" }));
        Assert.Contains("--firewall must be on or off", invalid.Message, StringComparison.Ordinal);
        Assert.Throws<CommandLineException>(() => SetupCommand.Parse(new[] { "server", "--port", "443", "--firewall" }));

        using var help = new StringWriter();
        SetupCommand.WriteHelp(help);
        string text = help.ToString();
        Assert.Contains("--firewall on|off", text, StringComparison.Ordinal);
        Assert.Contains("--firewall off records firewall=false so serve makes no firewall changes", text, StringComparison.Ordinal);
        Assert.Contains("Setup itself changes no firewall rules.", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SetupServer_FirewallOff_IsRecordedAndReportedByTextAndJsonOutput()
    {
        using var dir = new TempDir();
        int port = GetUnusedUdpPort();
        string jsonConfig = Path.Combine(dir.Path, "json-server.json");
        string jsonUri = Path.Combine(dir.Path, "json.uri");
        CliResult json = await RunCliAsync(new[]
        {
            "setup", "server", "--port", port.ToString(), "--host", "127.0.0.1",
            "--firewall", "off", "--config", jsonConfig, "--uri-file", jsonUri, "--json",
        });
        Assert.Equal(0, json.ExitCode);
        Assert.Equal(string.Empty, json.Stderr);
        using (JsonDocument document = JsonDocument.Parse(json.Stdout))
        {
            JsonElement root = document.RootElement;
            Assert.True(root.GetProperty("ok").GetBoolean());
            Assert.False(root.GetProperty("firewall").GetBoolean());
            Assert.Contains(root.GetProperty("nextSteps").EnumerateArray(),
                step => step.GetString()!.Contains("firewall=false is recorded in this config", StringComparison.Ordinal));
        }
        Assert.False(ServerConfigFile.Load(jsonConfig).Firewall);

        string textConfig = Path.Combine(dir.Path, "text-server.json");
        string textUri = Path.Combine(dir.Path, "text.uri");
        CliResult text = await RunCliAsync(new[]
        {
            "setup", "server", "--port", port.ToString(), "--host", "127.0.0.1",
            "--firewall=off", "--config", textConfig, "--uri-file", textUri,
        });
        Assert.Equal(0, text.ExitCode);
        Assert.Equal(string.Empty, text.Stderr);
        Assert.Contains("firewall: false", text.Stdout, StringComparison.Ordinal);
        Assert.Contains("firewall=false is recorded in this config", text.Stdout, StringComparison.Ordinal);
        Assert.Contains("serve will not install its Linux nftables anti-flood table", text.Stdout, StringComparison.Ordinal);
        Assert.False(ServerConfigFile.Load(textConfig).Firewall);

        CliResult invalid = await RunCliAsync(new[] { "setup", "server", "--port", port.ToString(), "--firewall", "maybe" });
        Assert.Equal(2, invalid.ExitCode);
        Assert.Contains("--firewall must be on or off", invalid.Stderr, StringComparison.Ordinal);

        CliResult help = await RunCliAsync(new[] { "setup", "server", "--help" });
        Assert.Equal(0, help.ExitCode);
        Assert.Contains("--firewall on|off", help.Stdout, StringComparison.Ordinal);
        CliResult general = await RunCliAsync(new[] { "--help" });
        Assert.Equal(0, general.ExitCode);
        Assert.Contains("serve --config PATH", general.Stdout, StringComparison.Ordinal);
        Assert.Contains("--firewall on|off", general.Stdout, StringComparison.Ordinal);
    }
}
