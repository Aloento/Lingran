using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.Cli;
using TsubasaSharp.Telemetry.Management;
using Xunit;

namespace TsubasaSharp.Protocol.Tests;

/// <summary>Operator-facing control surface: serve preflight, about, redacted logs and validated settings.</summary>
public sealed partial class CliServerProductTests
{
    [Fact]
    public async Task ServeCommand_CheckOption_IsStrictAndDocumented()
    {
        ServeOptions check = ServeCommand.Parse(new[] { "--config", "server.json", "--check" });
        Assert.True(check.Check);
        Assert.False(ServeCommand.Parse(new[] { "--config", "server.json" }).Check);
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--check=true" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--check", "--check" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--check", "--windows-service" }));
        using var help = new StringWriter();
        ServeCommand.WriteHelp(help);
        string text = help.ToString();
        foreach (string expected in new[]
        {
            "[--check]", "/v1/about", "/v1/logs?after=SEQ", "/v1/settings",
            "restart_required", "preflight: PASS", "cannot be combined with --windows-service", "does not reserve the",
        })
            Assert.Contains(expected, text, StringComparison.Ordinal);

        CliResult usage = await RunCliAsync(new[] { "serve", "--config", "server.json", "--check", "--check" });
        Assert.Equal(2, usage.ExitCode);
        Assert.Contains("--check may be specified only once", usage.Stderr, StringComparison.Ordinal);
        Assert.DoesNotContain("preflight:", usage.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ServeCommand_Check_ReportsPassWithoutLeakingStateOrHoldingPorts()
    {
        using var dir = new TempDir();
        int udpPort = GetUnusedUdpPort();
        int controlPort = GetUnusedTcpPort();
        ServerConfigFile config = LatestTestConfig(listenPort: udpPort);
        string configPath = Path.Combine(dir.Path, "server.json");
        string statePath = Path.Combine(dir.Path, "state.json");
        await File.WriteAllTextAsync(configPath, config.Serialize());

        CliResult result = await RunCliAsync(new[]
        {
            "serve", "--config", configPath, "--check", "--state-file", statePath, "--control", $"127.0.0.1:{controlPort}",
        });

        Assert.Equal(0, result.ExitCode);
        Assert.Equal("", result.Stderr);
        AssertNoServePassword(config, result.Stdout);
        string[] lines = result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.Equal(6, lines.Length);
        Assert.Equal("preflight: PASS", lines[0]);
        Assert.StartsWith("[pass] config:", lines[1], StringComparison.Ordinal);
        Assert.StartsWith("[pass] credentials:", lines[2], StringComparison.Ordinal);
        Assert.StartsWith("[pass] platform:", lines[3], StringComparison.Ordinal);
        Assert.StartsWith("[pass] bind:", lines[4], StringComparison.Ordinal);
        Assert.StartsWith("[pass] control:", lines[5], StringComparison.Ordinal);
        Assert.False(File.Exists(statePath));
        Assert.False(File.Exists(Path.Combine(dir.Path, "serve.log")));

        using (var udpProbe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
            if (OperatingSystem.IsWindows()) udpProbe.ExclusiveAddressUse = true;
            udpProbe.Bind(new IPEndPoint(IPAddress.Loopback, udpPort));
        }
        var tcpProbe = new TcpListener(IPAddress.Loopback, controlPort);
        tcpProbe.Start();
        tcpProbe.Stop();
    }

    [Fact]
    public async Task ServeCommand_Check_InvalidConfigFailsBeforeListening()
    {
        using var dir = new TempDir();
        ServerConfigFile config = LatestTestConfig(listenPort: GetUnusedUdpPort());
        string configPath = Path.Combine(dir.Path, "server.json");
        string statePath = Path.Combine(dir.Path, "state.json");
        JsonObject invalid = JsonNode.Parse(config.Serialize())!.AsObject();
        invalid["fecRepairs"] = 999;
        await File.WriteAllTextAsync(configPath, invalid.ToJsonString());

        CliResult result = await RunCliAsync(new[]
        {
            "serve", "--config", configPath, "--check", "--state-file", statePath, "--control", $"127.0.0.1:{GetUnusedTcpPort()}",
        });

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.Stderr);
        AssertNoServePassword(config, result.Stdout);
        string[] lines = result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.Equal(6, lines.Length);
        Assert.Equal("preflight: FAIL", lines[0]);
        Assert.StartsWith("[fail] config (E_SERVER_CONFIG_INVALID):", lines[1], StringComparison.Ordinal);
        Assert.StartsWith("[skip] credentials:", lines[2], StringComparison.Ordinal);
        Assert.StartsWith("[skip] platform:", lines[3], StringComparison.Ordinal);
        Assert.StartsWith("[skip] bind:", lines[4], StringComparison.Ordinal);
        Assert.StartsWith("[skip] control:", lines[5], StringComparison.Ordinal);
        for (int i = 2; i < lines.Length; i++)
            Assert.Contains("not checked because config failed", lines[i], StringComparison.Ordinal);
        Assert.False(File.Exists(statePath));
        Assert.False(File.Exists(Path.Combine(dir.Path, "serve.log")));
    }

    [Fact]
    public async Task ServeCommand_Check_ReportsOccupiedGatewayAndControlPorts()
    {
        using var dir = new TempDir();
        string configPath = Path.Combine(dir.Path, "server.json");
        string statePath = Path.Combine(dir.Path, "state.json");

        int occupiedUdpPort = GetUnusedUdpPort();
        using (var udpHolder = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
            if (OperatingSystem.IsWindows()) udpHolder.ExclusiveAddressUse = true;
            udpHolder.Bind(new IPEndPoint(IPAddress.Loopback, occupiedUdpPort));
            ServerConfigFile occupiedUdpConfig = LatestTestConfig(listenPort: occupiedUdpPort);
            await File.WriteAllTextAsync(configPath, occupiedUdpConfig.Serialize());
            CliResult bindFailure = await RunCliAsync(new[] { "serve", "--config", configPath, "--check", "--state-file", statePath });
            Assert.Equal(1, bindFailure.ExitCode);
            Assert.Equal("", bindFailure.Stderr);
            AssertNoServePassword(occupiedUdpConfig, bindFailure.Stdout);
            string[] lines = bindFailure.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            Assert.Equal(6, lines.Length);
            Assert.Equal("preflight: FAIL", lines[0]);
            Assert.StartsWith("[pass] config:", lines[1], StringComparison.Ordinal);
            Assert.StartsWith("[pass] credentials:", lines[2], StringComparison.Ordinal);
            Assert.StartsWith("[pass] platform:", lines[3], StringComparison.Ordinal);
            Assert.StartsWith("[fail] bind (E_SERVE_LISTEN_FAILED):", lines[4], StringComparison.Ordinal);
            Assert.StartsWith("[skip] control:", lines[5], StringComparison.Ordinal);
            Assert.Contains("not checked because bind failed", lines[5], StringComparison.Ordinal);
            Assert.False(File.Exists(statePath));
        }

        int freeUdpPort = GetUnusedUdpPort();
        int occupiedControlPort = GetUnusedTcpPort();
        var tcpHolder = new TcpListener(IPAddress.Loopback, occupiedControlPort);
        tcpHolder.Start();
        try
        {
            ServerConfigFile occupiedControlConfig = LatestTestConfig(listenPort: freeUdpPort);
            await File.WriteAllTextAsync(configPath, occupiedControlConfig.Serialize());
            CliResult controlFailure = await RunCliAsync(new[]
            {
                "serve", "--config", configPath, "--check", "--state-file", statePath,
                "--control", $"127.0.0.1:{occupiedControlPort}",
            });
            Assert.Equal(1, controlFailure.ExitCode);
            Assert.Equal("", controlFailure.Stderr);
            AssertNoServePassword(occupiedControlConfig, controlFailure.Stdout);
            string[] lines = controlFailure.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            Assert.Equal(6, lines.Length);
            Assert.Equal("preflight: FAIL", lines[0]);
            Assert.StartsWith("[pass] config:", lines[1], StringComparison.Ordinal);
            Assert.StartsWith("[pass] credentials:", lines[2], StringComparison.Ordinal);
            Assert.StartsWith("[pass] platform:", lines[3], StringComparison.Ordinal);
            Assert.StartsWith("[pass] bind:", lines[4], StringComparison.Ordinal);
            Assert.StartsWith("[fail] control (E_SERVE_CONTROL_FAILED):", lines[5], StringComparison.Ordinal);
            Assert.False(File.Exists(statePath));
        }
        finally
        {
            tcpHolder.Stop();
        }

        // The gateway listener from the control-failure preflight was released even though the later check failed.
        using var udpProbe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        if (OperatingSystem.IsWindows()) udpProbe.ExclusiveAddressUse = true;
        udpProbe.Bind(new IPEndPoint(IPAddress.Loopback, freeUdpPort));
    }

    [Fact]
    public async Task ServePreflight_UnsupportedPlatformStopsBeforeBinding()
    {
        using var dir = new TempDir();
        ServerConfigFile config = LatestTestConfig(transport: "faketcp", listenPort: GetUnusedUdpPort());
        string configPath = Path.Combine(dir.Path, "server.json");
        string statePath = Path.Combine(dir.Path, "state.json");
        await File.WriteAllTextAsync(configPath, config.Serialize());
        bool bindCalled = false;
        var hooks = new ServePreflightHooks
        {
            Platform = _ => new ServePlatformResult(false, "raw sockets require CAP_NET_RAW"),
            BindGateway = (_, _, _, _) =>
            {
                bindCalled = true;
                throw new InvalidOperationException("bind must not run after a platform failure");
            },
        };
        var options = new ServeOptions(configPath, statePath, ControlAddress: $"127.0.0.1:{GetUnusedTcpPort()}", Check: true);

        ServePreflightReport report = await new ServePreflight(hooks).RunAsync(options, CancellationToken.None);

        Assert.False(report.Passed);
        Assert.Equal(new[] { "config", "credentials", "platform", "bind", "control" }, report.Checks.Select(check => check.Name).ToArray());
        Assert.Equal("pass", report.Checks.Single(check => check.Name == "config").Status);
        Assert.Equal("pass", report.Checks.Single(check => check.Name == "credentials").Status);
        ServePreflightCheck platform = report.Checks.Single(check => check.Name == "platform");
        Assert.Equal("fail", platform.Status);
        Assert.Equal("E_SERVE_PLATFORM_UNSUPPORTED", platform.Code);
        Assert.Contains("raw sockets require CAP_NET_RAW", platform.Message, StringComparison.Ordinal);
        ServePreflightCheck bind = report.Checks.Single(check => check.Name == "bind");
        Assert.Equal("skip", bind.Status);
        Assert.Contains("not checked because platform failed", bind.Message, StringComparison.Ordinal);
        Assert.Equal("skip", report.Checks.Single(check => check.Name == "control").Status);
        Assert.False(bindCalled);
        Assert.False(File.Exists(statePath));
        Assert.False(File.Exists(Path.Combine(dir.Path, "serve.log")));

        using var reportText = new StringWriter();
        ServePreflight.WriteReport(reportText, report);
        string rendered = reportText.ToString();
        Assert.StartsWith("preflight: FAIL", rendered, StringComparison.Ordinal);
        Assert.Contains("[fail] platform (E_SERVE_PLATFORM_UNSUPPORTED):", rendered, StringComparison.Ordinal);
        Assert.Contains("[skip] bind:", rendered, StringComparison.Ordinal);
        Assert.Contains("[skip] control:", rendered, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ServeControl_AboutLogsSettingsAndLiveReload_WorkEndToEnd()
    {
        using var dir = new TempDir();
        int listenPort = GetUnusedUdpPort();
        int controlPort = GetUnusedTcpPort();
        ServerConfigFile config = LatestTestConfig(listenPort: listenPort, fecRepairs: 4);
        string configPath = Path.Combine(dir.Path, "server.json");
        string statePath = Path.Combine(dir.Path, "state.json");
        string originalConfig = config.Serialize();
        await File.WriteAllTextAsync(configPath, originalConfig);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        Task<int> serve = ServeCommand.RunAsync(new[]
        {
            "--config", configPath, "--state-file", statePath, "--control", $"127.0.0.1:{controlPort}",
        }, cts.Token);
        try
        {
            await WaitForStateFileAsync(statePath, "running", serveTask: serve);
            using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{controlPort}/") };

            using (HttpResponseMessage aboutResponse = await http.GetAsync("/v1/about", cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, aboutResponse.StatusCode);
                string aboutText = await aboutResponse.Content.ReadAsStringAsync(cts.Token);
                AssertNoServePassword(config, aboutText);
                using JsonDocument aboutDocument = JsonDocument.Parse(aboutText);
                JsonElement about = aboutDocument.RootElement;
                Assert.Equal("tsubasa-sharp", about.GetProperty("program").GetString());
                Assert.False(string.IsNullOrWhiteSpace(about.GetProperty("version").GetString()));
                Assert.Equal(JsonValueKind.String, about.GetProperty("build").ValueKind);
                Assert.Equal("latest-server", about.GetProperty("protocol").GetString());
                string startedAt = about.GetProperty("started_at").GetString()!;
                Assert.EndsWith("Z", startedAt, StringComparison.Ordinal);
                Assert.True(DateTimeOffset.TryParse(startedAt, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out DateTimeOffset parsedStarted));
                Assert.Equal(TimeSpan.Zero, parsedStarted.Offset);
                Assert.True(about.GetProperty("uptime_ms").GetInt64() >= 0);
            }

            JsonElement initialLogs = await ReadServeControlJsonAsync(http, "/v1/logs?after=0", cts.Token);
            ulong last = initialLogs.GetProperty("last").GetUInt64();
            Assert.True(last >= 1);
            JsonElement[] initialLines = initialLogs.GetProperty("lines").EnumerateArray().ToArray();
            Assert.NotEmpty(initialLines);
            ulong previousSequence = 0;
            var initialTexts = new List<string>();
            foreach (JsonElement line in initialLines)
            {
                ulong sequence = line.GetProperty("n").GetUInt64();
                Assert.True(sequence > previousSequence);
                previousSequence = sequence;
                initialTexts.Add(line.GetProperty("text").GetString()!);
            }
            Assert.Equal(last, previousSequence);
            string startupLog = string.Join("\n", initialTexts);
            Assert.Contains("control listening at", startupLog, StringComparison.Ordinal);
            Assert.Contains("running protocol=latest-server", startupLog, StringComparison.Ordinal);
            AssertNoServePassword(config, startupLog);

            JsonElement tail = await ReadServeControlJsonAsync(http, $"/v1/logs?after={last}", cts.Token);
            foreach (JsonElement line in tail.GetProperty("lines").EnumerateArray())
                Assert.True(line.GetProperty("n").GetUInt64() > last);
            Assert.True(tail.GetProperty("last").GetUInt64() >= last);
            JsonElement restartedTail = await ReadServeControlJsonAsync(http, $"/v1/logs?after={last + 1000}", cts.Token);
            Assert.Equal(1UL, restartedTail.GetProperty("lines")[0].GetProperty("n").GetUInt64());
            Assert.Equal(last, restartedTail.GetProperty("last").GetUInt64());

            using (HttpResponseMessage invalidAfter = await http.GetAsync("/v1/logs?after=-1", cts.Token))
            {
                Assert.Equal(HttpStatusCode.BadRequest, invalidAfter.StatusCode);
                Assert.Contains("after must be", await invalidAfter.Content.ReadAsStringAsync(cts.Token), StringComparison.Ordinal);
            }

            string rawProbeSecret = "control-probe-" + Guid.NewGuid().ToString("N");
            Task<HttpResponseMessage> waiting = http.GetAsync($"/v1/logs?after={last}&wait=5000", cts.Token);
            await Task.Delay(100, cts.Token);
            CliLog.Info("control-probe", $"password={rawProbeSecret}");
            using (HttpResponseMessage polled = await waiting.WaitAsync(TimeSpan.FromSeconds(10), cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, polled.StatusCode);
                string polledBody = await polled.Content.ReadAsStringAsync(cts.Token);
                Assert.Contains("control-probe: password= [redacted]", polledBody, StringComparison.Ordinal);
                Assert.DoesNotContain(rawProbeSecret, polledBody, StringComparison.Ordinal);
                using JsonDocument polledDocument = JsonDocument.Parse(polledBody);
                ulong polledLast = polledDocument.RootElement.GetProperty("last").GetUInt64();
                Assert.True(polledLast > last);
                Assert.True(polledDocument.RootElement.GetProperty("lines")[0].GetProperty("n").GetUInt64() > last);
                last = polledLast;
            }
            using (HttpResponseMessage timedOut = await http.GetAsync($"/v1/logs?after={last}&wait=100ms", cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, timedOut.StatusCode);
                using JsonDocument timedOutDocument = JsonDocument.Parse(await timedOut.Content.ReadAsStringAsync(cts.Token));
                foreach (JsonElement line in timedOutDocument.RootElement.GetProperty("lines").EnumerateArray())
                    Assert.True(line.GetProperty("n").GetUInt64() > last);
            }

            JsonElement settingsRoot = await ReadServeControlJsonAsync(http, "/v1/settings", cts.Token);
            var settings = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (JsonElement entry in settingsRoot.GetProperty("settings").EnumerateArray())
            {
                AssertJsonPropertyNames(entry, "name", "value", "default", "meaning", "source", "reload");
                string settingName = entry.GetProperty("name").GetString()!;
                Assert.True(settings.TryAdd(settingName, entry), $"duplicate setting {settingName}");
                Assert.False(string.IsNullOrWhiteSpace(entry.GetProperty("meaning").GetString()));
                Assert.True(entry.GetProperty("reload").GetString() is "live" or "restart");
                Assert.True(entry.GetProperty("source").GetString() is "config" or "command-line");
            }
            Assert.Equal(22, settings.Count);
            Assert.Equal("latest-cli-test", settings["name"].GetProperty("value").GetString());
            Assert.Equal(JsonValueKind.Null, settings["name"].GetProperty("default").ValueKind);
            Assert.Equal("live", settings["name"].GetProperty("reload").GetString());
            Assert.Equal("config", settings["name"].GetProperty("source").GetString());
            Assert.Equal("udp", settings["transport"].GetProperty("value").GetString());
            Assert.Equal("udp", settings["transport"].GetProperty("default").GetString());
            Assert.Equal("restart", settings["transport"].GetProperty("reload").GetString());
            Assert.Equal(16, settings["fecGeneration"].GetProperty("value").GetInt32());
            Assert.Equal(16, settings["fecGeneration"].GetProperty("default").GetInt32());
            Assert.Equal(4, settings["fecRepairs"].GetProperty("value").GetInt32());
            Assert.Equal(2, settings["fecRepairs"].GetProperty("default").GetInt32());
            Assert.Equal("restart", settings["fecRepairs"].GetProperty("reload").GetString());
            Assert.Equal(64, settings["gateway.maxSessions"].GetProperty("value").GetInt32());
            Assert.Equal(64, settings["gateway.maxSessions"].GetProperty("default").GetInt32());
            Assert.Equal(config.Gateway.MaxPacketBytes, settings["gateway.maxPacketBytes"].GetProperty("value").GetInt32());
            Assert.Equal($"127.0.0.1:{controlPort}", settings["control.address"].GetProperty("value").GetString());
            Assert.Equal(JsonValueKind.Null, settings["control.address"].GetProperty("default").ValueKind);
            Assert.Equal("command-line", settings["control.address"].GetProperty("source").GetString());
            Assert.Equal("restart", settings["control.address"].GetProperty("reload").GetString());
            Assert.False(settings["control.congestionControl"].GetProperty("value").GetBoolean());
            Assert.False(settings["control.congestionControl"].GetProperty("default").GetBoolean());
            Assert.Equal("command-line", settings["control.congestionControl"].GetProperty("source").GetString());
            Assert.Equal("restart", settings["control.congestionControl"].GetProperty("reload").GetString());
            Assert.DoesNotContain(settings.Keys, key => key.Contains("password", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(settings.Keys, key => key.Contains("peer", StringComparison.OrdinalIgnoreCase));

            async Task<(HttpStatusCode Status, JsonElement Root)> PostSettingsAsync(string body)
            {
                using var content = new StringContent(body, Encoding.UTF8, "application/json");
                using HttpResponseMessage response = await http.PostAsync("/v1/settings", content, cts.Token);
                string text = await response.Content.ReadAsStringAsync(cts.Token);
                AssertNoServePassword(config, text);
                using JsonDocument document = JsonDocument.Parse(text);
                return (response.StatusCode, document.RootElement.Clone());
            }
            string GetSettingValue(JsonElement payload, string key)
            {
                JsonElement array = payload.ValueKind == JsonValueKind.Array ? payload : payload.GetProperty("settings");
                return array.EnumerateArray().Single(entry => entry.GetProperty("name").GetString() == key).GetProperty("value").GetString()!;
            }
            string[] StringArray(JsonElement array) => array.EnumerateArray().Select(item => item.GetString()!).ToArray();

            var noOp = await PostSettingsAsync("""{"fecRepairs":4}""");
            Assert.Equal(HttpStatusCode.OK, noOp.Status);
            Assert.Empty(StringArray(noOp.Root.GetProperty("applied")));
            Assert.Equal(0, noOp.Root.GetProperty("sessions_closed").GetInt32());
            Assert.Equal(originalConfig, await File.ReadAllTextAsync(configPath));

            var transportChange = await PostSettingsAsync("""{"transport":"faketcp"}""");
            Assert.Equal(HttpStatusCode.Conflict, transportChange.Status);
            Assert.Equal("restart_required", transportChange.Root.GetProperty("code").GetString());
            Assert.True(transportChange.Root.GetProperty("restart_required").GetBoolean());
            Assert.Equal(new[] { "transport" }, StringArray(transportChange.Root.GetProperty("fields")));
            Assert.False(transportChange.Root.TryGetProperty("applied", out _));

            var mixed = await PostSettingsAsync("""{"name":"must-not-apply","fecRepairs":8}""");
            Assert.Equal(HttpStatusCode.Conflict, mixed.Status);
            Assert.Equal("restart_required", mixed.Root.GetProperty("code").GetString());
            Assert.Equal(new[] { "fecRepairs" }, StringArray(mixed.Root.GetProperty("fields")));
            Assert.Equal("latest-cli-test", GetSettingValue(await ReadServeControlJsonAsync(http, "/v1/settings", cts.Token), "name"));

            var outOfRange = await PostSettingsAsync("""{"fecRepairs":999}""");
            Assert.Equal(HttpStatusCode.BadRequest, outOfRange.Status);
            Assert.Equal("invalid_value", outOfRange.Root.GetProperty("code").GetString());
            Assert.Equal("fecRepairs", outOfRange.Root.GetProperty("field").GetString());
            Assert.False(outOfRange.Root.GetProperty("restart_required").GetBoolean());
            var wrongType = await PostSettingsAsync("""{"streams":"yes"}""");
            Assert.Equal(HttpStatusCode.BadRequest, wrongType.Status);
            Assert.Equal("invalid_value", wrongType.Root.GetProperty("code").GetString());
            Assert.Equal("streams", wrongType.Root.GetProperty("field").GetString());
            var unknown = await PostSettingsAsync("""{"unknown.thing":1}""");
            Assert.Equal(HttpStatusCode.BadRequest, unknown.Status);
            Assert.Equal("unknown_setting", unknown.Root.GetProperty("code").GetString());
            Assert.Equal("unknown.thing", unknown.Root.GetProperty("field").GetString());
            var malformed = await PostSettingsAsync("""{""");
            Assert.Equal(HttpStatusCode.BadRequest, malformed.Status);
            Assert.Equal("invalid_json", malformed.Root.GetProperty("code").GetString());
            Assert.False(malformed.Root.GetProperty("restart_required").GetBoolean());

            var resetToDefault = await PostSettingsAsync("""{"fecRepairs":null}""");
            Assert.Equal(HttpStatusCode.Conflict, resetToDefault.Status);
            Assert.Equal("restart_required", resetToDefault.Root.GetProperty("code").GetString());
            Assert.Equal(new[] { "fecRepairs" }, StringArray(resetToDefault.Root.GetProperty("fields")));
            var nullName = await PostSettingsAsync("""{"name":null}""");
            Assert.Equal(HttpStatusCode.BadRequest, nullName.Status);
            Assert.Equal("invalid_value", nullName.Root.GetProperty("code").GetString());
            Assert.Equal("name", nullName.Root.GetProperty("field").GetString());
            var nullControl = await PostSettingsAsync("""{"control.address":null}""");
            Assert.Equal(HttpStatusCode.BadRequest, nullControl.Status);
            Assert.Equal("invalid_value", nullControl.Root.GetProperty("code").GetString());
            Assert.Equal("control.address", nullControl.Root.GetProperty("field").GetString());
            var controlChange = await PostSettingsAsync("""{"control.address":"127.0.0.1:1"}""");
            Assert.Equal(HttpStatusCode.Conflict, controlChange.Status);
            Assert.Equal(new[] { "control.address" }, StringArray(controlChange.Root.GetProperty("fields")));
            Assert.Equal(originalConfig, await File.ReadAllTextAsync(configPath));

            var rename = await PostSettingsAsync("""{"name":"control-renamed"}""");
            Assert.Equal(HttpStatusCode.OK, rename.Status);
            Assert.Equal(new[] { "name" }, StringArray(rename.Root.GetProperty("applied")));
            Assert.Equal(0, rename.Root.GetProperty("sessions_closed").GetInt32());
            Assert.Equal("control-renamed", GetSettingValue(rename.Root, "name"));
            ServerConfigFile saved = ServerConfigFile.Load(configPath);
            Assert.Equal("control-renamed", saved.Name);
            Assert.Equal(config.Password, saved.Password);
            Assert.Equal(4, saved.FecRepairs);
            JsonElement renamedSettings = await ReadServeControlJsonAsync(http, "/v1/settings", cts.Token);
            Assert.Equal("control-renamed", GetSettingValue(renamedSettings, "name"));
            JsonElement statusAfterRename = await ReadServeControlJsonAsync(http, "/v1/status", cts.Token);
            Assert.Equal("control-renamed", statusAfterRename.GetProperty("name").GetString());

            using (HttpResponseMessage reload = await http.PostAsync("/v1/reload", content: null, cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, reload.StatusCode);
                string reloadText = await reload.Content.ReadAsStringAsync(cts.Token);
                AssertNoServePassword(config, reloadText);
            }

            await cts.CancelAsync();
            Assert.Equal(0, await serve.WaitAsync(TimeSpan.FromSeconds(15)));
            JsonElement stopped = await WaitForStateFileAsync(statePath, "stopped");
            Assert.Equal("stopped", stopped.GetProperty("state").GetString());
        }
        finally
        {
            if (!serve.IsCompleted)
            {
                await cts.CancelAsync();
                try { await serve.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            }
        }
    }

    private static async Task<JsonElement> ReadServeControlJsonAsync(HttpClient http, string path, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await http.GetAsync(path, cancellationToken);
        string text = await response.Content.ReadAsStringAsync(cancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{path} returned {(int)response.StatusCode}: {text}");
        using JsonDocument document = JsonDocument.Parse(text);
        return document.RootElement.Clone();
    }

    private static void AssertNoServePassword(ServerConfigFile config, string text)
    {
        if (config.Password is { Length: > 0 } password)
            Assert.DoesNotContain(password, text, StringComparison.Ordinal);
    }
}
