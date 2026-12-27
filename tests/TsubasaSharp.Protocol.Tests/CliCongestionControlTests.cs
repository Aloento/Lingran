using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Crypto;
using TsubasaSharp.Transport;
using TsubasaSharp.TunnelHost;

namespace TsubasaSharp.Protocol.Tests;

/// <summary>CLI opt-in wiring for the per-session congestion controller and pacer.</summary>
public sealed partial class CliServerProductTests
{
    [Fact]
    public async Task TunAndServe_CcOption_IsStrictOptInAndReachesTransportOptions()
    {
        using var dir = new TempDir();
        const string environmentName = "TSUBASA_TUN_CC_PASSWORD";
        string profilePath = SaveLatestTunProfile(dir, 443, environmentName);
        Func<string, string?> environment = name => name == environmentName ? LatestTestPassword : null;
        Func<string, IPAddress[]> noResolution = _ => throw new InvalidOperationException("literal profile hosts must not be resolved");

        TunCliOptions tunDefault = TunCommand.Parse(new[] { "--profile", profilePath });
        Assert.Null(tunDefault.CongestionControl);
        using (TunPreparedOptions prepared = await TunCommand.PrepareAsync(tunDefault, CancellationToken.None, noResolution, environment))
            Assert.False(prepared.TransportOptions.CongestionControlEnabled);
        TunCliOptions tunOn = TunCommand.Parse(new[] { "--profile", profilePath, "--cc", "on" });
        Assert.True(tunOn.CongestionControl);
        using (TunPreparedOptions prepared = await TunCommand.PrepareAsync(tunOn, CancellationToken.None, noResolution, environment))
        {
            Assert.True(prepared.TransportOptions.CongestionControlEnabled);
            Assert.True(prepared.TransportOptions.FecEnabled);
        }
        Assert.False(TunCommand.Parse(new[] { "--profile", profilePath, "--cc=off" }).CongestionControl);
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(new[] { "--profile", profilePath, "--cc", "yes" }));
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(new[] { "--profile", profilePath, "--cc" }));

        ServeOptions serveDefault = ServeCommand.Parse(new[] { "--config", "server.json" });
        Assert.False(serveDefault.CongestionControl);
        ServeOptions serveOn = ServeCommand.Parse(new[] { "--config", "server.json", "--cc", "on" });
        Assert.True(serveOn.CongestionControl);
        Assert.False(ServeCommand.Parse(new[] { "--config", "server.json", "--cc=off" }).CongestionControl);
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--cc", "maybe" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--cc" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--cc", "on", "--cc", "off" }));

        using var tunHelp = new StringWriter();
        TunCommand.WriteHelp(tunHelp);
        Assert.Contains("--cc on|off", tunHelp.ToString(), StringComparison.Ordinal);
        Assert.Contains("off", tunHelp.ToString(), StringComparison.Ordinal);
        using var serveHelp = new StringWriter();
        ServeCommand.WriteHelp(serveHelp);
        Assert.Contains("--cc on|off", serveHelp.ToString(), StringComparison.Ordinal);
        Assert.Contains("not a field in the strict v6 config", serveHelp.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ServeGateway_CcOption_EnablesPerSessionEstimatorAndEchoesThroughPacing()
    {
        using var dir = new TempDir();
        ServerConfigFile config = LatestTestConfig(listenPort: GetUnusedUdpPort());
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        ServeOptions serve = ServeCommand.Parse(new[] { "--config", Path.Combine(dir.Path, "server.json"), "--cc", "on" });
        await using LatestLayer3Gateway gateway = ServeCommand.CreateGateway(serve, config, credentials);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        await gateway.StartAsync(timeout.Token);
        byte[] psk = PasswordKeyDerivation.DerivePsk(LatestTestPassword);
        try
        {
            var options = new TransportOptions
            {
                Psk = psk,
                InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("10.111.222.1"), 32) },
                FecEnabled = config.FecRepairs > 0,
                FecGeneration = config.FecGeneration,
                FecRepairs = config.FecRepairs,
                HarqEnabled = config.Harq,
                ReorderEnabled = config.Reorder,
                ReorderHold = TimeSpan.FromMilliseconds(10),
                CongestionControlEnabled = true,
            };
            await using var client = new UdpTransportClient(gateway.LocalEndPoint, options);
            using var connect = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            await client.StartAsync(connect.Token);
            await WaitUntilCliAsync(() => gateway.ActiveSessionCount == 1 && gateway.Sessions.Count == 1, "CC gateway session");
            uint sessionId = client.SessionId;
            Assert.True(client.CongestionControlEnabled);
            Assert.True(client.CongestionStatistics.Enabled);
            Assert.True(gateway.IsCongestionControlEnabled(sessionId));
            await AssertEchoRoundTripAsync(client, IPAddress.Parse("10.111.222.1"), IPAddress.Parse("10.111.222.2"), "cc-serve", timeout.Token);
            await WaitUntilCliAsync(() => client.CongestionStatistics.Paths.Any(path => path.HasReport && path.PacingRate > 0 && path.Bandwidth > 0),
                "client congestion estimate", 20000);
            await WaitUntilCliAsync(() => gateway.GetCongestionStatistics(sessionId).Paths.Any(path => path.HasReport),
                "server congestion estimate", 20000);
            Assert.Equal(0, client.CongestionStatistics.QueuedDatagrams);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task TunCommand_CcOption_PumpsRawIpv4ThroughCongestionControlledGateway()
    {
        using var dir = new TempDir();
        ServerConfigFile config = LatestTestConfig();
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials, congestionControl: true);
        await gateway.StartAsync(timeout.Token);
        const string environmentName = "TSUBASA_TUN_CC_LIVE_PASSWORD";
        string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName);
        string journalPath = Path.Combine(dir.Path, "cc.journal.json");
        var platform = new FakeTunnelHostPlatform();
        FakeTunDevice? createdDevice = null;
        var stdout = new CapturingTextWriter();
        var stderr = new CapturingTextWriter();
        using var runCts = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        Task<int> run = TunCommand.RunAsync(
            new[] { "--profile", profilePath, "--transport", "udp", "--interface", "tsucc0", "--mtu", "1380", "--journal", journalPath, "--control", "--ipv6", "off", "--cc", "on" },
            stdout, stderr, runCts.Token,
            environment: name => name == environmentName ? LatestTestPassword : null,
            resolveHost: _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
            standardInput: TextReader.Null,
            platform: platform,
            deviceFactory: _ => createdDevice ??= new FakeTunDevice("tsucc0"));
        try
        {
            JsonElement ready = await WaitForControlEventAsync(stdout, "ready", timeoutMs: 12000);
            Assert.Equal("tun", ready.GetProperty("command").GetString());
            Assert.Equal("udp", ready.GetProperty("transport").GetString());
            Assert.True(gateway.ActiveSessionCount == 1);
            Assert.True(gateway.IsCongestionControlEnabled(gateway.Sessions[0].SessionId));
            Assert.NotNull(createdDevice);
            FakeTunDevice device = createdDevice!;
            IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
            IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
            byte[] ping = RawIpTestPackets.IcmpEcho(clientV4, gatewayV4, 0x7a7a, 1, "cc-tun-v4"u8);
            Assert.True(device.Inject(ping));
            byte[] reply = await device.ReadOutputAsync(packet => IsIcmpReplyFrom(packet, gatewayV4, clientV4), 12000);
            AssertIcmpEchoReply(reply, gatewayV4, clientV4);
            Assert.Equal("cc-tun-v4"u8.ToArray(), reply.AsSpan(reply.Length - 9).ToArray());
            await runCts.CancelAsync();
            Assert.Equal(0, await run.WaitAsync(TimeSpan.FromSeconds(15)));
            Assert.Equal(string.Empty, stderr.Text.Trim());
            Assert.True(device.IsDisposed);
            Assert.False(File.Exists(journalPath));
        }
        finally
        {
            if (!run.IsCompleted)
            {
                await runCts.CancelAsync();
                try { await run.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            }
        }
    }
}
