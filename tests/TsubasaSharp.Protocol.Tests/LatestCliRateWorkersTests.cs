using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Core;

namespace TsubasaSharp.Protocol.Tests;

/// <summary>Additive v6 tuning fields, CLI overrides and careful rejection of unsupported rate knob values.</summary>
public sealed partial class CliServerProductTests
{
    [Fact]
    public async Task TuningOptions_MaxRateAndTailRepair_AreOptionalAdditiveV6Fields_AndProfileRoundTrip()
    {
        using var dir = new TempDir();
        string path = Path.Combine(dir.Path, "server.json");
        ServerConfigFile baseline = LatestTestConfig();
        using (JsonDocument document = JsonDocument.Parse(baseline.Serialize()))
        {
            JsonElement tuning = document.RootElement.GetProperty("tuning");
            Assert.False(tuning.TryGetProperty("maxRateBitsPerSecond", out _));
            Assert.False(tuning.TryGetProperty("tailRepairEnabled", out _));
        }
        var tuningOptions = new TuningOptions { MaxRateBitsPerSecond = 100_000_000, TailRepairEnabled = false };
        ServerConfigFile configured = ServerConfigFile.Create("rate-tuned", LatestTestPassword, "127.0.0.1", 443,
            new IPEndPoint(IPAddress.Loopback, 41000), tuning: tuningOptions);
        string serialized = configured.Serialize();
        using (JsonDocument document = JsonDocument.Parse(serialized))
        {
            JsonElement tuning = document.RootElement.GetProperty("tuning");
            Assert.Equal(100_000_000, tuning.GetProperty("maxRateBitsPerSecond").GetInt64());
            Assert.False(tuning.GetProperty("tailRepairEnabled").GetBoolean());
        }
        await File.WriteAllTextAsync(path, serialized);
        ServerConfigFile loaded = ServerConfigFile.Load(path);
        Assert.Equal(6, ServerConfigFile.Version);
        Assert.Equal(100_000_000, loaded.Tuning.MaxRateBitsPerSecond);
        Assert.False(loaded.Tuning.TailRepairEnabled);
        // The stream wire cap is not an outer transport option and must not silently alter the transport.
        Assert.Equal(baseline.ToTransportOptions().MaxWireDatagram, loaded.ToTransportOptions().MaxWireDatagram);

        JsonObject omitted = JsonNode.Parse(serialized)!.AsObject();
        omitted["tuning"]!.AsObject().Remove("maxRateBitsPerSecond");
        omitted["tuning"]!.AsObject().Remove("tailRepairEnabled");
        await File.WriteAllTextAsync(path, omitted.ToJsonString());
        ServerConfigFile legacy = ServerConfigFile.Load(path);
        Assert.Null(legacy.Tuning.MaxRateBitsPerSecond);
        Assert.Null(legacy.Tuning.TailRepairEnabled);
        using (JsonDocument document = JsonDocument.Parse(legacy.Serialize()))
        {
            JsonElement tuning = document.RootElement.GetProperty("tuning");
            Assert.False(tuning.TryGetProperty("maxRateBitsPerSecond", out _));
            Assert.False(tuning.TryGetProperty("tailRepairEnabled", out _));
        }

        foreach ((string name, JsonNode? value) in new (string, JsonNode?)[]
        {
            ("maxRateBitsPerSecond", 0), ("maxRateBitsPerSecond", -1), ("maxRateBitsPerSecond", 1_000_000_000_001L),
            ("maxRateBitsPerSecond", 1.5), ("maxRateBitsPerSecond", "100M"),
            ("tailRepairEnabled", "off"), ("tailRepairEnabled", 1),
        })
        {
            JsonObject bad = JsonNode.Parse(serialized)!.AsObject();
            bad["tuning"]![name] = value?.DeepClone();
            await File.WriteAllTextAsync(path, bad.ToJsonString());
            CliOperationException error = Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path));
            Assert.Equal("E_SERVER_CONFIG_INVALID", error.Code);
            Assert.Contains(name, error.Message, StringComparison.Ordinal);
        }

        string profilePath = Path.Combine(dir.Path, "profile-rate.json");
        ClientProfile profile = ClientProfile.Basic with { Name = "rate-tuned", Tuning = tuningOptions };
        new ProfileStore(profilePath).Save(profile);
        ClientProfile loadedProfile = new ProfileStore(profilePath).Load();
        Assert.Equal(100_000_000, loadedProfile.Tuning?.MaxRateBitsPerSecond);
        Assert.False(loadedProfile.Tuning?.TailRepairEnabled);
        string profileJson = await File.ReadAllTextAsync(profilePath);
        Assert.Contains("maxRateBitsPerSecond", profileJson, StringComparison.Ordinal);
        Assert.Contains("tailRepairEnabled", profileJson, StringComparison.Ordinal);
    }

    [Fact]
    public void ServeCommand_MaxRateTailRepairAndWorkers_ParseStrictlyAndAreDocumented()
    {
        ServeOptions defaults = ServeCommand.Parse(new[] { "--config", "server.json" });
        Assert.Null(defaults.MaxRateBitsPerSecond);
        Assert.Null(defaults.TailRepair);
        Assert.Equal(1, defaults.Workers);
        Assert.Equal(100_000_000, ServeCommand.Parse(new[] { "--config", "server.json", "--max-rate", "100M" }).MaxRateBitsPerSecond);
        Assert.Equal(1_500_000, ServeCommand.Parse(new[] { "--config", "server.json", "--max-rate=1.5M" }).MaxRateBitsPerSecond);
        Assert.Equal(500, ServeCommand.Parse(new[] { "--config", "server.json", "--max-rate", "0.5K" }).MaxRateBitsPerSecond);
        Assert.Equal(0, ServeCommand.Parse(new[] { "--config", "server.json", "--max-rate", "off" }).MaxRateBitsPerSecond);
        Assert.Equal(0, ServeCommand.Parse(new[] { "--config", "server.json", "--max-rate=NONE" }).MaxRateBitsPerSecond);
        Assert.Equal(1_000_000_000_000, ServeCommand.Parse(new[] { "--config", "server.json", "--max-rate", "1T" }).MaxRateBitsPerSecond);
        foreach (string bad in new[] { "", "-1", "1.5", "1X", "1000000000001", "1000000000001", "NaN", "1e6" })
            Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--max-rate", bad }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--max-rate" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--max-rate", "1M", "--max-rate", "2M" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--max-rate", "0", "--max-rate", "off" }));

        Assert.False(ServeCommand.Parse(new[] { "--config", "server.json", "--tail-repair", "off" }).TailRepair);
        Assert.True(ServeCommand.Parse(new[] { "--config", "server.json", "--tail-repair=ON" }).TailRepair);
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--tail-repair", "maybe" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--tail-repair" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--tail-repair", "on", "--tail-repair", "off" }));

        Assert.Equal(1, ServeCommand.Parse(new[] { "--config", "server.json", "--workers", "1" }).Workers);
        Assert.Equal(256, ServeCommand.Parse(new[] { "--config", "server.json", "--workers=256" }).Workers);
        foreach (string bad in new[] { "0", "257", "-1", "one", "1.0", "" })
            Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--workers", bad }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--workers" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--workers", "1", "--workers", "1" }));

        using var help = new StringWriter();
        ServeCommand.WriteHelp(help);
        string text = help.ToString();
        Assert.Contains("--max-rate RATE", text, StringComparison.Ordinal);
        Assert.Contains("--tail-repair on|off", text, StringComparison.Ordinal);
        Assert.Contains("--workers 1", text, StringComparison.Ordinal);
        Assert.Contains("streamShaper counters", text, StringComparison.Ordinal);
        Assert.Contains("tuning.maxRateBitsPerSecond", text, StringComparison.Ordinal);
        Assert.Contains("queues are bounded and excess is dropped", text, StringComparison.Ordinal);
        Assert.Contains("SO_REUSEPORT receive workers would split", text, StringComparison.Ordinal);
    }

    [Fact]
    public void TailRepair_IsWiredThroughProxyRunOptionsAndProfileFallback_AndRejectedElsewhere()
    {
        RunOptions direct = CommandLine.Parse(new[]
        {
            "socks5", "--listen", "127.0.0.1:1080", "--server", "127.0.0.1:443", "--password", "secret", "--tail-repair", "off",
        });
        Assert.False(direct.TailRepair);
        Assert.True(CommandLine.Parse(new[]
        {
            "socks5", "--listen", "127.0.0.1:1080", "--server", "127.0.0.1:443", "--password", "secret", "--tail-repair=on",
        }).TailRepair);
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
        {
            "socks5", "--listen", "127.0.0.1:1080", "--server", "127.0.0.1:443", "--password", "secret", "--tail-repair", "maybe",
        }));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[] { "status", "--tail-repair", "off" }));

        using var dir = new TempDir();
        string path = Path.Combine(dir.Path, "proxy-tail.json");
        new ProfileStore(path).Save(ClientProfile.Basic with
        {
            Name = "proxy-tail", PasswordEnvironmentVariable = "TSUBASA_PROXY_TAIL_TEST",
            Tuning = new TuningOptions { TailRepairEnabled = false },
        });
        RunOptions fromProfile = CommandLine.Parse(new[] { "socks5", "--profile", path, "--listen", "127.0.0.1:1080" },
            name => name == "TSUBASA_PROXY_TAIL_TEST" ? LatestTestPassword : null);
        Assert.False(fromProfile.TailRepair);
        RunOptions overridden = CommandLine.Parse(new[] { "socks5", "--profile", path, "--listen", "127.0.0.1:1080", "--tail-repair", "on" },
            name => name == "TSUBASA_PROXY_TAIL_TEST" ? LatestTestPassword : null);
        Assert.True(overridden.TailRepair);
    }

    [Fact]
    public async Task ServeCli_RejectsWorkersAboveOneBeforeLoadingConfig_WithOperationalFailureOne()
    {
        using var dir = new TempDir();
        CliResult result = await RunCliAsync(new[]
        {
            "serve", "--config", Path.Combine(dir.Path, "missing.json"), "--workers", "2",
        });
        // Parsed values reach the serve operation; operational refusals use the CLI's
        // CliOperationException contract (exit 1 with a stable code), not a usage parse error.
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("E_SERVE_WORKERS_UNSUPPORTED", result.Stderr, StringComparison.Ordinal);
        Assert.Contains("Use --workers 1", result.Stderr, StringComparison.Ordinal);
        Assert.Contains("before any socket is bound", result.Stderr, StringComparison.Ordinal);
    }
}
