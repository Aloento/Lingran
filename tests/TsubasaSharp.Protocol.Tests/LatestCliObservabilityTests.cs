using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Cli;
using TsubasaSharp.Crypto;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.Transport;
using TsubasaSharp.Telemetry;
using TsubasaSharp.Telemetry.Management;
using TsubasaSharp.Telemetry.Report;
using TsubasaSharp.TunnelHost;

namespace TsubasaSharp.Protocol.Tests;

public sealed partial class CliServerProductTests
{
    [Fact]
    public void ObservabilityCliOptions_ParseTelemetryControlAndReportFlags()
    {
        TunCliOptions tun = TunCommand.Parse(new[] { "--profile", "profile.json", "--metrics", "127.0.0.1:0", "--report", "1m30s" });
        Assert.Equal("127.0.0.1:0", tun.MetricsAddress);
        Assert.Equal(TimeSpan.FromSeconds(90), tun.ReportInterval);
        TunCliOptions plain = TunCommand.Parse(new[] { "--profile", "profile.json" });
        Assert.Null(plain.MetricsAddress);
        Assert.Null(plain.ReportInterval);
        Assert.Null(TunCommand.ParseReportInterval("0"));
        Assert.Equal(TimeSpan.FromMilliseconds(500), TunCommand.ParseReportInterval("500ms"));
        Assert.Equal(TimeSpan.FromMicroseconds(250), TunCommand.ParseReportInterval("250us"));
        Assert.Equal(TimeSpan.FromMilliseconds(1500), TunCommand.ParseReportInterval("1.5s"));
        Assert.Equal(TimeSpan.FromHours(24), TunCommand.ParseReportInterval("24h"));
        foreach (string invalid in new[] { "", "-1s", "1x", "abc", "0s", "25h", ".", "1.2.3s", "1s ", "1e3ms", "100ns", "0.5ns" })
            Assert.Throws<CommandLineException>(() => TunCommand.ParseReportInterval(invalid));
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(new[] { "--profile", "profile.json", "--report", "nope" }));
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(new[] { "--profile", "profile.json", "--metrics", "" }));
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(new[] { "--profile", "profile.json", "--report" }));

        ServeOptions serve = ServeCommand.Parse(new[] { "--config", "server.json", "--control", "unix:/tmp/tsubasa-test.sock" });
        Assert.Equal("unix:/tmp/tsubasa-test.sock", serve.ControlAddress);
        Assert.Null(ServeCommand.Parse(new[] { "--config", "server.json" }).ControlAddress);
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--control", "" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--control", " " }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--control", "127.0.0.1:1", "--control", "127.0.0.1:2" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--control" }));

        using var tunHelp = new StringWriter();
        TunCommand.WriteHelp(tunHelp);
        Assert.Contains("--metrics ADDRESS", tunHelp.ToString(), StringComparison.Ordinal);
        Assert.Contains("--report DURATION", tunHelp.ToString(), StringComparison.Ordinal);
        using var serveHelp = new StringWriter();
        ServeCommand.WriteHelp(serveHelp);
        Assert.Contains("--control ADDRESS", serveHelp.ToString(), StringComparison.Ordinal);
        Assert.Contains("/v1/reload", serveHelp.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task TunObservability_ProjectsLiveRoundTripMeasurements()
    {
        ServerConfigFile config = LatestTestConfig();
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
        IPAddress clientV6 = IPAddress.Parse("fd74:7375:6261::1");
        IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
            await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
            await gateway.StartAsync(timeout.Token);
            TransportOptions transportOptions = RawClientOptions(psk, config, new InnerPrefix(clientV4, 32), new InnerPrefix(clientV6, 128));
            await using var client = new UdpTransportClient(gateway.LocalEndPoint, transportOptions);
            await client.StartAsync(timeout.Token);
            long tunnelUp = 0;
            long tunnelDown = 0;
            bool running = true;
            var observability = new TunObservability(transportOptions, client,
                () => new RawIpTunnelStatistics(0, 0, tunnelUp, tunnelDown, 0, 0), () => running);
            HealthReport initially = observability.Health();
            Assert.True(initially.Live);
            Assert.True(initially.Ready);
            Assert.Equal(HealthStatus.Healthy, initially.Status);
            Assert.Null(observability.Hops());

            await AssertEchoRoundTripAsync(client, clientV4, gatewayV4, "observability-probe", timeout.Token);
            await WaitUntilCliAsync(() => client.PathStatistics.Any(path => path.Path == 0 && path.HasReport && path.RttMilliseconds is not null),
                "client path report with an RTT measurement", 10000);
            tunnelUp = 120;
            tunnelDown = 80;
            DateTimeOffset firstAt = DateTimeOffset.UtcNow;
            ReportSample first = observability.Sample(firstAt);
            Assert.False(first.Silent);
            Assert.NotNull(first.Paths);
            PathSample path = Assert.Single(first.Paths!, sample => sample.Id == 0);
            Assert.True(path.Active);
            Assert.True(path.CarriesIn);
            Assert.True(path.MinRtt > TimeSpan.Zero);
            Assert.True(path.Srtt > TimeSpan.Zero);
            Assert.Equal(TimeSpan.Zero, path.RttVar);
            Assert.Equal(TimeSpan.Zero, path.Queue);
            Assert.Equal(0, path.LossIn);
            Assert.False(path.InKnown);
            Assert.True(path.Went > 0);
            Assert.True(path.Came > 0);
            TransportPathStatistics transportPath = Assert.Single(client.PathStatistics, sample => sample.Path == 0);
            Assert.Equal(transportPath.HasLoss, path.OutKnown);
            Assert.Equal(TimeSpan.FromMilliseconds(transportPath.RttMilliseconds ?? 0), path.Srtt);
            ulong deliveredBefore = first.Delivered;

            await Task.Delay(120, timeout.Token);
            await AssertEchoRoundTripAsync(client, clientV4, gatewayV4, "observability-probe-2", timeout.Token);
            ReportSample second = observability.Sample(firstAt.AddSeconds(1));
            Assert.True(second.Delivered > deliveredBefore);
            Assert.Equal(second.Delivered, second.Sent);
            PathSample secondPath = Assert.Single(second.Paths!, sample => sample.Id == 0);
            Assert.True(secondPath.Rate > 0);
            Assert.True(secondPath.MinRtt <= secondPath.Srtt);

            TelemetrySnapshot snapshot = observability.Snapshot();
            Assert.True(snapshot.Secured);
            Assert.True(snapshot.MinRtt > TimeSpan.Zero);
            Assert.True(snapshot.LastRtt > TimeSpan.Zero);
            Assert.Equal(120UL, snapshot.BytesUp);
            Assert.Equal(80UL, snapshot.BytesDown);
            Assert.True(snapshot.Delivered > 0);
            Assert.True(snapshot.Recovered <= snapshot.Delivered);
            Assert.Equal(transportOptions.MaxWireDatagram, snapshot.MaxWire);
            Assert.InRange(snapshot.Loss, 0, 1);
            Assert.Equal(0, snapshot.BottleneckBytesPerSecond);
            Assert.False(snapshot.Window.IsActive);
            string prometheus = TelemetryExposition.Prometheus(snapshot, observability.Hops());
            Assert.Contains("tsubasa_app_bytes_total{direction=\"up\"} 120", prometheus, StringComparison.Ordinal);

            running = false;
            HealthReport stopped = observability.Health();
            Assert.False(stopped.Live);
            Assert.False(stopped.Ready);
            Assert.Equal(HealthStatus.Unhealthy, stopped.Status);
            Assert.Contains("not running", stopped.Reasons[0], StringComparison.Ordinal);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task TunCommand_MetricsAndReport_ServeLiveTelemetryAndScorecard()
    {
        using var dir = new TempDir();
        ServerConfigFile config = LatestTestConfig();
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        try
        {
            using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
            await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
            await gateway.StartAsync(timeout.Token);
            const string environmentName = "TSUBASA_TUN_OBSERVABILITY_PASSWORD";
            string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName);
            string journalPath = Path.Combine(dir.Path, "tun.journal.json");
            var platform = new FakeTunnelHostPlatform();
            FakeTunDevice? createdDevice = null;
            var stdout = new CapturingTextWriter();
            var stderr = new CapturingTextWriter();
            using var runCts = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            Task<int> run = TunCommand.RunAsync(
                new[] { "--profile", profilePath, "--transport", "udp", "--interface", "tsutest0", "--mtu", "1380", "--journal", journalPath, "--control", "--ipv6", "auto", "--metrics", "127.0.0.1:0", "--report", "150ms" },
                stdout, stderr, runCts.Token,
                environment: name => name == environmentName ? LatestTestPassword : null,
                resolveHost: _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
                standardInput: TextReader.Null,
                platform: platform,
                deviceFactory: _ => createdDevice ??= new FakeTunDevice("tsutest0"),
                ipv6ProbeTimeout: TimeSpan.FromSeconds(2));
            await WaitForControlEventAsync(stdout, "ready", timeoutMs: 10000);
            await WaitUntilCliAsync(() => stderr.Text.Contains("metrics listening at http://127.0.0.1:", StringComparison.Ordinal), "metrics listener announcement");
            string line = stderr.Text.Split('\n').Single(text => text.Contains("metrics listening at ", StringComparison.Ordinal));
            int marker = line.IndexOf("http://", StringComparison.Ordinal);
            string metricsAddress = line[marker..].Trim();
            using var http = new HttpClient { BaseAddress = new Uri(metricsAddress), Timeout = TimeSpan.FromSeconds(30) };
            using (HttpResponseMessage health = await http.GetAsync("/healthz", timeout.Token))
            {
                Assert.Equal(HttpStatusCode.OK, health.StatusCode);
                Assert.Equal("text/plain", health.Content.Headers.ContentType?.MediaType);
                Assert.Equal("ok\n", await health.Content.ReadAsStringAsync(timeout.Token));
            }
            using (HttpResponseMessage ready = await http.GetAsync("/readyz", timeout.Token))
            {
                Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
                Assert.Equal("ready\n", await ready.Content.ReadAsStringAsync(timeout.Token));
            }

            Assert.NotNull(createdDevice);
            IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
            IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
            byte[] ping = RawIpTestPackets.IcmpEcho(clientV4, gatewayV4, 0x2222, 1, "tun-observability"u8);
            Assert.True(createdDevice!.Inject(ping));
            byte[] reply = await createdDevice.ReadOutputAsync(packet => IsIcmpReplyFrom(packet, gatewayV4, clientV4), 8000);
            AssertIcmpEchoReply(reply, gatewayV4, clientV4);

            JsonElement root = await WaitForJsonAsync(async () =>
            {
                using HttpResponseMessage response = await http.GetAsync("/", timeout.Token);
                if (!response.IsSuccessStatusCode) return null;
                Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
                using JsonDocument document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(timeout.Token));
                JsonElement value = document.RootElement.Clone();
                return value.GetProperty("secured").GetBoolean() && value.GetProperty("delivered").GetUInt64() > 0 &&
                    value.GetProperty("bytes_up").GetUInt64() > 0 && value.GetProperty("bytes_down").GetUInt64() > 0 &&
                    (value.GetProperty("min_rtt_ms").GetDouble() > 0 || value.GetProperty("rtt_ms").GetDouble() > 0) ? value : null;
            }, "live client metrics");
            Assert.True(root.GetProperty("min_rtt_ms").GetDouble() > 0 || root.GetProperty("rtt_ms").GetDouble() > 0);
            Assert.True(root.GetProperty("recovered") .GetUInt64() <= root.GetProperty("delivered").GetUInt64());
            Assert.True(root.GetProperty("max_wire").GetInt32() >= 1380);
            Assert.InRange(root.GetProperty("loss_pct").GetDouble(), 0, 100);
            Assert.False(root.TryGetProperty("hops", out _));

            using (HttpResponseMessage metrics = await http.GetAsync("/metrics", timeout.Token))
            {
                Assert.Equal(HttpStatusCode.OK, metrics.StatusCode);
                Assert.Equal("text/plain; version=0.0.4", metrics.Content.Headers.ContentType?.ToString());
                string body = await metrics.Content.ReadAsStringAsync(timeout.Token);
                Assert.Contains("# TYPE tsubasa_rtt_ms gauge", body, StringComparison.Ordinal);
                Assert.Contains("tsubasa_app_bytes_total{direction=\"up\"} ", body, StringComparison.Ordinal);
                Assert.Contains("tsubasa_app_bytes_total{direction=\"down\"} ", body, StringComparison.Ordinal);
                Assert.DoesNotContain("tsubasa_hop_", body, StringComparison.Ordinal);
            }
            await WaitUntilCliAsync(() => stderr.Text.Contains("═══ tsubasa scorecard", StringComparison.Ordinal), "scorecard on stderr with --control", 8000);
            Assert.StartsWith("{\"v\":1,\"event\":\"ready\"", stdout.Text.TrimStart(), StringComparison.Ordinal);
            await runCts.CancelAsync();
            Assert.Equal(0, await run.WaitAsync(TimeSpan.FromSeconds(15)));
            Assert.Contains("\"event\":\"stopped\"", stdout.Text, StringComparison.Ordinal);
            Assert.Contains("path 0", stderr.Text, StringComparison.Ordinal);
            Assert.Contains("SCORE ", stderr.Text, StringComparison.Ordinal);
            Assert.DoesNotContain("═══ tsubasa scorecard", stdout.Text, StringComparison.Ordinal);
            Assert.False(File.Exists(journalPath));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task TunCommand_ReportWithoutControl_WritesScorecardToStdout()
    {
        using var dir = new TempDir();
        ServerConfigFile config = LatestTestConfig();
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        try
        {
            using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
            await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
            await gateway.StartAsync(timeout.Token);
            const string environmentName = "TSUBASA_TUN_OBSERVABILITY_PASSWORD";
            string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName);
            string journalPath = Path.Combine(dir.Path, "tun.journal.json");
            var platform = new FakeTunnelHostPlatform();
            FakeTunDevice? createdDevice = null;
            var stdout = new CapturingTextWriter();
            var stderr = new CapturingTextWriter();
            using var runCts = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            Task<int> run = TunCommand.RunAsync(
                new[] { "--profile", profilePath, "--transport", "udp", "--interface", "tsutest0", "--mtu", "1380", "--journal", journalPath, "--ipv6", "auto", "--report", "200ms" },
                stdout, stderr, runCts.Token,
                environment: name => name == environmentName ? LatestTestPassword : null,
                resolveHost: _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
                standardInput: TextReader.Null,
                platform: platform,
                deviceFactory: _ => createdDevice ??= new FakeTunDevice("tsutest0"),
                ipv6ProbeTimeout: TimeSpan.FromSeconds(2));
            await WaitUntilCliAsync(() => stdout.Text.Contains("tun: running interface=tsutest0", StringComparison.Ordinal), "tun ready line", 10000);
            Assert.NotNull(createdDevice);
            IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
            IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
            Assert.True(createdDevice!.Inject(RawIpTestPackets.IcmpEcho(clientV4, gatewayV4, 0x2222, 1, "tun-report"u8)));
            byte[] reply = await createdDevice.ReadOutputAsync(packet => IsIcmpReplyFrom(packet, gatewayV4, clientV4), 8000);
            AssertIcmpEchoReply(reply, gatewayV4, clientV4);
            await WaitUntilCliAsync(() => stdout.Text.Contains("═══ tsubasa scorecard", StringComparison.Ordinal), "scorecard on stdout", 8000);
            await runCts.CancelAsync();
            Assert.Equal(0, await run.WaitAsync(TimeSpan.FromSeconds(15)));
            string output = stdout.Text;
            Assert.Contains("═══ tsubasa scorecard", output, StringComparison.Ordinal);
            Assert.Contains("path 0", output, StringComparison.Ordinal);
            Assert.Contains("window ", output, StringComparison.Ordinal);
            Assert.Contains("SCORE ", output, StringComparison.Ordinal);
            Assert.Contains("tun: stopped interface=tsutest0", output, StringComparison.Ordinal);
            Assert.Equal(string.Empty, stderr.Text.Trim());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task ServeCommand_ControlPlane_ReportsLiveUsersStatusFlowsAndReloads()
    {
        using var dir = new TempDir();
        int port = GetUnusedUdpPort();
        int controlPort = GetUnusedTcpPort();
        const string sharedPassword = "serve-control-shared-password-0123456789";
        const string alicePassword = "serve-control-alice-password-0123456789";
        const string carolPassword = "serve-control-carol-password-0123456789";
        const string carolNewPassword = "serve-control-carol-new-password-0123456789";
        const string bobPassword = "serve-control-bob-password-0123456789";
        ServerPeerConfigFile alicePeer = new() { Name = "alice", Password = alicePassword, AllowedClientPrefixes = new[] { "10.111.222.5/32", "fd74:7375:6261::5/128" } };
        ServerPeerConfigFile carolPeer = new() { Name = "carol", Password = carolPassword, AllowedClientPrefixes = new[] { "10.111.222.6/32" } };
        ServerPeerConfigFile bobPeer = new() { Name = "bob", Password = bobPassword, AllowedClientPrefixes = new[] { "10.111.222.9/32", "fd74:7375:6261::9/128" } };
        ServerConfigFile config = ServerConfigFile.Create("control-serve-test", sharedPassword, "127.0.0.1", port,
            new IPEndPoint(IPAddress.Loopback, port), peers: new[] { alicePeer, carolPeer });
        string configPath = Path.Combine(dir.Path, "server.json");
        string statePath = Path.Combine(dir.Path, "serve.state.json");
        await File.WriteAllTextAsync(configPath, config.Serialize());
        byte[] alicePsk = PasswordKeyDerivation.DerivePsk(alicePassword);
        byte[] bobPsk = PasswordKeyDerivation.DerivePsk(bobPassword);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        Task<int> serve = ServeCommand.RunAsync(new[] { "--config", configPath, "--state-file", statePath, "--control", $"127.0.0.1:{controlPort}" }, cts.Token);
        string aliceBase64 = Convert.ToBase64String(alicePsk);
        string aliceHex = Convert.ToHexString(alicePsk);
        var bodies = new List<string>();
        try
        {
            await WaitForStateFileAsync(statePath, "running", serveTask: serve);
            using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{controlPort}/"), Timeout = TimeSpan.FromSeconds(30) };
            using (HttpResponseMessage usersResponse = await http.GetAsync("/v1/users", cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, usersResponse.StatusCode);
                Assert.Equal("application/json", usersResponse.Content.Headers.ContentType?.MediaType);
                string body = await usersResponse.Content.ReadAsStringAsync(cts.Token);
                bodies.Add(body);
                using JsonDocument users = JsonDocument.Parse(body);
                Assert.Equal(JsonValueKind.Array, users.RootElement.ValueKind);
                Assert.Equal(new[] { "", "alice", "carol" }, users.RootElement.EnumerateArray().Select(user => user.GetProperty("name").GetString()).ToArray());
                foreach (JsonElement user in users.RootElement.EnumerateArray())
                {
                    Assert.Equal(0, user.GetProperty("sessions").GetInt32());
                    Assert.Equal(0, user.GetProperty("flows").GetInt32());
                    Assert.Equal(0UL, user.GetProperty("bytes_from_client").GetUInt64());
                    Assert.Equal(0UL, user.GetProperty("bytes_to_client").GetUInt64());
                    Assert.EndsWith("Z", user.GetProperty("since").GetString(), StringComparison.Ordinal);
                }
            }
            using (HttpResponseMessage flowsResponse = await http.GetAsync("/v1/flows", cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, flowsResponse.StatusCode);
                string body = await flowsResponse.Content.ReadAsStringAsync(cts.Token);
                bodies.Add(body);
                Assert.Equal("[]", body.Trim());
            }
            using (HttpResponseMessage rootResponse = await http.GetAsync("/", cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, rootResponse.StatusCode);
                Assert.Equal("application/json", rootResponse.Content.Headers.ContentType?.MediaType);
                string body = await rootResponse.Content.ReadAsStringAsync(cts.Token);
                bodies.Add(body);
                Assert.Contains("\n  \"active\": \"control-serve-test\"", body, StringComparison.Ordinal);
                Assert.EndsWith("\n", body, StringComparison.Ordinal);
                using JsonDocument status = JsonDocument.Parse(body);
                Assert.Equal(CliProductInfo.Version, status.RootElement.GetProperty("version").GetString());
                Assert.Equal("udp", status.RootElement.GetProperty("transport").GetString());
            }
            using (HttpResponseMessage health = await http.GetAsync("/healthz", cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, health.StatusCode);
                Assert.Equal("ok\n", await health.Content.ReadAsStringAsync(cts.Token));
            }

            IPAddress aliceV4 = IPAddress.Parse("10.111.222.5");
            IPAddress aliceV6 = IPAddress.Parse("fd74:7375:6261::5");
            IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
            using var aliceTimeout = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            aliceTimeout.CancelAfter(TimeSpan.FromSeconds(25));
            await using var alice = new UdpTransportClient(new IPEndPoint(IPAddress.Loopback, port),
                RawClientOptions(alicePsk, config, new InnerPrefix(aliceV4, 32), new InnerPrefix(aliceV6, 128)));
            await alice.StartAsync(aliceTimeout.Token);
            await AssertEchoRoundTripAsync(alice, aliceV4, gatewayV4, "control-alice", aliceTimeout.Token);
            JsonElement usersAfterAlice = await WaitForJsonAsync(async () =>
            {
                using HttpResponseMessage response = await http.GetAsync("/v1/users", cts.Token);
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                using JsonDocument document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cts.Token));
                JsonElement root = document.RootElement.Clone();
                if (!TryFindUser(root, "alice", out JsonElement alice)) return null;
                return alice.GetProperty("sessions").GetInt32() == 1 && alice.GetProperty("flows").GetInt32() == 0 &&
                    alice.GetProperty("bytes_from_client").GetUInt64() > 0 && alice.GetProperty("bytes_to_client").GetUInt64() > 0 ? root : null;
            }, "alice session and byte accounting");
            JsonElement aliceBefore = FindUser(usersAfterAlice, "alice");
            ulong aliceFromBefore = aliceBefore.GetProperty("bytes_from_client").GetUInt64();
            ulong aliceToBefore = aliceBefore.GetProperty("bytes_to_client").GetUInt64();
            string aliceSinceBefore = aliceBefore.GetProperty("since").GetString()!;
            JsonElement statusAfterAlice = await WaitForJsonAsync(async () =>
            {
                using HttpResponseMessage response = await http.GetAsync("/v1/status", cts.Token);
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                using JsonDocument document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cts.Token));
                JsonElement root = document.RootElement.Clone();
                return root.GetProperty("sessions").GetInt32() == 1 && root.GetProperty("stats").GetProperty("secured").GetBoolean() ? root : null;
            }, "live status with one established session");
            Assert.Equal("control-serve-test", statusAfterAlice.GetProperty("name").GetString());
            Assert.True(statusAfterAlice.GetProperty("gateway").GetProperty("echo_replies").GetInt64() > 0);
            Assert.True(statusAfterAlice.GetProperty("gateway").GetProperty("datagrams_received").GetInt64() > 0);
            Assert.False(string.IsNullOrEmpty(statusAfterAlice.GetProperty("version").GetString()));
            Assert.Equal(3, statusAfterAlice.GetProperty("clients").GetInt32());
            Assert.True(statusAfterAlice.GetProperty("stats").GetProperty("delivered").GetUInt64() > 0);
            Assert.True(statusAfterAlice.GetProperty("stats").GetProperty("bytes_up").GetUInt64() > 0);
            using (HttpResponseMessage metrics = await http.GetAsync("/metrics", cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, metrics.StatusCode);
                Assert.Equal("text/plain; version=0.0.4", metrics.Content.Headers.ContentType?.ToString());
                string body = await metrics.Content.ReadAsStringAsync(cts.Token);
                bodies.Add(body);
                Assert.Contains("# TYPE tsubasa_delivered_total counter", body, StringComparison.Ordinal);
                Assert.Contains("tsubasa_app_bytes_total{direction=\"up\"} ", body, StringComparison.Ordinal);
                Assert.DoesNotContain("tsubasa_hop_", body, StringComparison.Ordinal);
            }

            ServerPeerConfigFile carolChanged = carolPeer with { Password = carolNewPassword };
            ServerConfigFile reloaded = config with { Name = "control-serve-renamed", Peers = new[] { alicePeer, carolChanged, bobPeer } };
            await File.WriteAllTextAsync(configPath, reloaded.Serialize());
            using (HttpResponseMessage reload = await http.PostAsync("/v1/reload", content: null, cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, reload.StatusCode);
                Assert.Equal("application/json", reload.Content.Headers.ContentType?.MediaType);
                string body = await reload.Content.ReadAsStringAsync(cts.Token);
                bodies.Add(body);
                using JsonDocument result = JsonDocument.Parse(body);
                Assert.Equal(new[] { "bob" }, Strings(result.RootElement, "added"));
                Assert.Equal(new[] { "carol" }, Strings(result.RootElement, "changed"));
                Assert.Empty(Strings(result.RootElement, "removed"));
                Assert.Equal(0, result.RootElement.GetProperty("sessions_closed").GetInt32());
                Assert.Empty(result.RootElement.GetProperty("final").EnumerateArray().ToArray());
            }
            JsonElement usersAfterReload = await WaitForJsonAsync(async () =>
            {
                using HttpResponseMessage response = await http.GetAsync("/v1/users", cts.Token);
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                using JsonDocument document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cts.Token));
                JsonElement root = document.RootElement.Clone();
                if (!TryFindUser(root, "alice", out JsonElement alice) || !TryFindUser(root, "bob", out _)) return null;
                return alice.GetProperty("sessions").GetInt32() == 1 && alice.GetProperty("bytes_from_client").GetUInt64() >= aliceFromBefore &&
                    alice.GetProperty("bytes_to_client").GetUInt64() >= aliceToBefore ? root : null;
            }, "unchanged alice kept across reload");
            using (JsonDocument renamed = await GetJsonAsync(http, "/v1/status", cts.Token))
                Assert.Equal("control-serve-renamed", renamed.RootElement.GetProperty("name").GetString());
            Assert.Equal(4, usersAfterReload.EnumerateArray().Count());
            Assert.Equal(aliceSinceBefore, FindUser(usersAfterReload, "alice").GetProperty("since").GetString());

            IPAddress bobV4 = IPAddress.Parse("10.111.222.9");
            IPAddress bobV6 = IPAddress.Parse("fd74:7375:6261::9");
            await using UdpTransportClient bob = new(new IPEndPoint(IPAddress.Loopback, port),
                RawClientOptions(bobPsk, reloaded, new InnerPrefix(bobV4, 32), new InnerPrefix(bobV6, 128)));
            await bob.StartAsync(aliceTimeout.Token);
            await AssertEchoRoundTripAsync(bob, bobV4, gatewayV4, "control-bob", aliceTimeout.Token);
            await WaitForJsonAsync(async () =>
            {
                using HttpResponseMessage response = await http.GetAsync("/v1/status", cts.Token);
                using JsonDocument document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cts.Token));
                JsonElement root = document.RootElement.Clone();
                return root.GetProperty("sessions").GetInt32() == 2 ? root : null;
            }, "two established sessions after adding bob");

            ServerConfigFile aliceRemoved = reloaded with { Peers = new[] { bobPeer, carolChanged } };
            await File.WriteAllTextAsync(configPath, aliceRemoved.Serialize());
            using (HttpResponseMessage reload = await http.PostAsync("/v1/reload", content: null, cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, reload.StatusCode);
                string body = await reload.Content.ReadAsStringAsync(cts.Token);
                bodies.Add(body);
                using JsonDocument result = JsonDocument.Parse(body);
                Assert.Empty(Strings(result.RootElement, "added"));
                Assert.Empty(Strings(result.RootElement, "changed"));
                Assert.Equal(new[] { "alice" }, Strings(result.RootElement, "removed"));
                Assert.Equal(1, result.RootElement.GetProperty("sessions_closed").GetInt32());
                JsonElement final = Assert.Single(result.RootElement.GetProperty("final").EnumerateArray());
                Assert.Equal("alice", final.GetProperty("name").GetString());
                Assert.True(final.GetProperty("bytes_from_client").GetUInt64() >= aliceFromBefore);
                Assert.True(final.GetProperty("bytes_to_client").GetUInt64() >= aliceToBefore);
                Assert.Equal(3, final.EnumerateObject().Count());
            }
            JsonElement usersAfterRemoval = await WaitForJsonAsync(async () =>
            {
                using HttpResponseMessage response = await http.GetAsync("/v1/users", cts.Token);
                using JsonDocument document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cts.Token));
                JsonElement root = document.RootElement.Clone();
                if (TryFindUser(root, "alice", out _)) return null;
                if (!TryFindUser(root, "bob", out JsonElement bob)) return null;
                return bob.GetProperty("sessions").GetInt32() == 1 && bob.GetProperty("bytes_from_client").GetUInt64() > 0 ? root : null;
            }, "removed alice and preserved bob");
            Assert.Equal(new[] { "", "bob", "carol" }, usersAfterRemoval.EnumerateArray().Select(user => user.GetProperty("name").GetString()).ToArray());
            using (JsonDocument afterRemoval = await GetJsonAsync(http, "/v1/status", cts.Token))
                Assert.Equal(1, afterRemoval.RootElement.GetProperty("sessions").GetInt32());
            await AssertEchoRoundTripAsync(bob, bobV4, gatewayV4, "control-bob-after-reload", aliceTimeout.Token);

            await File.WriteAllTextAsync(configPath, "{ \"schema\": \"tsubasa-sharp.server.config\", \"version\": 4, \"mode\": \"server\", \"streams\": true, \"leaked-secret-marker\": \"supersecretvalue\" }");
            using (HttpResponseMessage reload = await http.PostAsync("/v1/reload", content: null, cts.Token))
            {
                Assert.Equal(HttpStatusCode.BadRequest, reload.StatusCode);
                string body = await reload.Content.ReadAsStringAsync(cts.Token);
                bodies.Add(body);
                Assert.Contains("\"error\"", body, StringComparison.Ordinal);
                Assert.DoesNotContain("supersecretvalue", body, StringComparison.Ordinal);
                Assert.DoesNotContain(alicePassword, body, StringComparison.Ordinal);
            }
            ServerConfigFile changedRuntime = aliceRemoved with { FecRepairs = aliceRemoved.FecRepairs + 1 };
            await File.WriteAllTextAsync(configPath, changedRuntime.Serialize());
            using (HttpResponseMessage reload = await http.PostAsync("/v1/reload", content: null, cts.Token))
            {
                Assert.Equal(HttpStatusCode.BadRequest, reload.StatusCode);
                string body = await reload.Content.ReadAsStringAsync(cts.Token);
                bodies.Add(body);
                Assert.Contains("restart", body, StringComparison.Ordinal);
                Assert.DoesNotContain(alicePassword, body, StringComparison.Ordinal);
            }
            using (JsonDocument afterFailedReload = await GetJsonAsync(http, "/v1/status", cts.Token))
                Assert.Equal(1, afterFailedReload.RootElement.GetProperty("sessions").GetInt32());
            await AssertEchoRoundTripAsync(bob, bobV4, gatewayV4, "control-bob-still-valid", aliceTimeout.Token);
            ServerConfigFile changedStreams = aliceRemoved with { Streams = !aliceRemoved.Streams };
            await File.WriteAllTextAsync(configPath, changedStreams.Serialize());
            using (HttpResponseMessage reload = await http.PostAsync("/v1/reload", content: null, cts.Token))
            {
                Assert.Equal(HttpStatusCode.BadRequest, reload.StatusCode);
                string body = await reload.Content.ReadAsStringAsync(cts.Token);
                bodies.Add(body);
                Assert.Contains("restart", body, StringComparison.Ordinal);
                Assert.DoesNotContain(alicePassword, body, StringComparison.Ordinal);
            }

            await File.WriteAllTextAsync(configPath, aliceRemoved.Serialize());
            await cts.CancelAsync();
            Assert.Equal(0, await serve.WaitAsync(TimeSpan.FromSeconds(15)));
            JsonElement stopped = await WaitForStateFileAsync(statePath, "stopped");
            Assert.Equal("stopped", stopped.GetProperty("state").GetString());
            foreach (string body in bodies)
            {
                Assert.DoesNotContain(sharedPassword, body, StringComparison.Ordinal);
                Assert.DoesNotContain(alicePassword, body, StringComparison.Ordinal);
                Assert.DoesNotContain(carolPassword, body, StringComparison.Ordinal);
                Assert.DoesNotContain(carolNewPassword, body, StringComparison.Ordinal);
                Assert.DoesNotContain(bobPassword, body, StringComparison.Ordinal);
                Assert.DoesNotContain(aliceBase64, body, StringComparison.Ordinal);
                Assert.DoesNotContain(aliceHex, body, StringComparison.OrdinalIgnoreCase);
            }
            string logPath = Path.Combine(dir.Path, "serve.log");
            if (File.Exists(logPath))
            {
                string log = await File.ReadAllTextAsync(logPath);
                foreach (string secret in new[] { sharedPassword, alicePassword, carolPassword, carolNewPassword, bobPassword, aliceBase64, aliceHex })
                    Assert.DoesNotContain(secret, log, StringComparison.Ordinal);
            }
        }
        finally
        {
            if (!serve.IsCompleted)
            {
                await cts.CancelAsync();
                try { await serve.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            }
            CryptographicOperations.ZeroMemory(alicePsk);
            CryptographicOperations.ZeroMemory(bobPsk);
        }
    }

    [Fact]
    public async Task ServeCommand_UnixControlSocket_ServesUsersAndRemovesSocket()
    {
        using var dir = new TempDir();
        int port = GetUnusedUdpPort();
        string socketPath = Path.Combine(dir.Path, "control.sock");
        string configPath = Path.Combine(dir.Path, "server.json");
        string statePath = Path.Combine(dir.Path, "serve.state.json");
        ServerConfigFile config = ServerConfigFile.Create("unix-control-test", LatestTestPassword, "127.0.0.1", port,
            new IPEndPoint(IPAddress.Loopback, port));
        await File.WriteAllTextAsync(configPath, config.Serialize());
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Task<int> serve = ServeCommand.RunAsync(new[] { "--config", configPath, "--state-file", statePath, "--control", "unix:" + socketPath }, cts.Token);
        try
        {
            await WaitForStateFileAsync(statePath, "running", serveTask: serve);
            Assert.True(File.Exists(socketPath));
            using var handler = new SocketsHttpHandler
            {
                ConnectCallback = async (context, cancellationToken) =>
                {
                    var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                    try
                    {
                        await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), cancellationToken);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch
                    {
                        socket.Dispose();
                        throw;
                    }
                },
            };
            using var http = new HttpClient(handler) { BaseAddress = new Uri("http://localhost/"), Timeout = TimeSpan.FromSeconds(5) };
            using (HttpResponseMessage users = await http.GetAsync("/v1/users", cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, users.StatusCode);
                using JsonDocument document = JsonDocument.Parse(await users.Content.ReadAsStringAsync(cts.Token));
                JsonElement single = Assert.Single(document.RootElement.EnumerateArray());
                Assert.Equal("", single.GetProperty("name").GetString());
                Assert.Equal(0, single.GetProperty("sessions").GetInt32());
            }
            using (HttpResponseMessage health = await http.GetAsync("/healthz", cts.Token))
            {
                Assert.Equal(HttpStatusCode.OK, health.StatusCode);
                Assert.Equal("ok\n", await health.Content.ReadAsStringAsync(cts.Token));
            }
            await cts.CancelAsync();
            Assert.Equal(0, await serve.WaitAsync(TimeSpan.FromSeconds(15)));
            Assert.False(File.Exists(socketPath));
            await WaitForStateFileAsync(statePath, "stopped");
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

    private static int GetUnusedTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static bool TryFindUser(JsonElement users, string name, out JsonElement user)
    {
        foreach (JsonElement candidate in users.EnumerateArray())
        {
            if (string.Equals(candidate.GetProperty("name").GetString(), name, StringComparison.Ordinal))
            {
                user = candidate;
                return true;
            }
        }
        user = default;
        return false;
    }

    private static JsonElement FindUser(JsonElement users, string name)
    {
        Assert.True(TryFindUser(users, name, out JsonElement user), $"user '{name}' was not present");
        return user;
    }

    private static string[] Strings(JsonElement element, string property)
    {
        var values = new List<string>();
        foreach (JsonElement item in element.GetProperty(property).EnumerateArray())
            values.Add(item.GetString()!);
        return values.ToArray();
    }

    private static async Task<JsonDocument> GetJsonAsync(HttpClient http, string path, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await http.GetAsync(path, cancellationToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
    }

    private static async Task<JsonElement> WaitForJsonAsync(Func<Task<JsonElement?>> probe, string what, int timeoutMs = 10000)
    {
        Stopwatch watch = Stopwatch.StartNew();
        while (true)
        {
            JsonElement? value = await probe();
            if (value.HasValue) return value.Value;
            if (watch.ElapsedMilliseconds > timeoutMs) throw new TimeoutException("Timed out waiting for " + what + ".");
            await Task.Delay(40);
        }
    }
}
