using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost.Tests;
using TsubasaSharp.ServerHost;
using TsubasaSharp.TcpStack;
using TsubasaSharp.Tun.Host;
using TsubasaSharp.Tun.Windows;

namespace TsubasaSharp.Cli.Tests;

/// <summary>
/// Real CLI + ServerHost HTTP/3 exit path: one SOCKS5 TCP tunnel stays idle for more than 30 seconds after
/// a 512 KiB download and then transfers a second 512 KiB response on the same exit flow. This covers the
/// Kestrel per-request minimum data-rate cancellation (>5 s) and the QUIC keepalive idle boundary (>30 s).
/// </summary>
[Collection(ThinQuicCliNativeCollection.Name)]
public sealed class CliHttp3IdleResumeTests
{
    private const string ServerName = "localhost";
    private const int BlockLength = 512 * 1024;
    private static readonly TimeSpan StartupTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan TransferTimeout = TimeSpan.FromSeconds(30);

    private static IPAddress FindNonLoopbackIPv4()
    {
        foreach (NetworkInterface networkInterface in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (networkInterface.OperationalStatus != OperationalStatus.Up
                || networkInterface.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;
            foreach (UnicastIPAddressInformation unicast in networkInterface.GetIPProperties().UnicastAddresses)
            {
                if (unicast.Address.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(unicast.Address))
                    continue;
                if (unicast.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal))
                    continue;
                return unicast.Address;
            }
        }
        throw new InvalidOperationException(
            "The HTTP/3 CLI idle-resume test needs one active non-loopback IPv4 interface for an exit target.");
    }

    private static int FindFreeLoopbackPort()
    {
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    private static int ParsePort(string output, string linePrefix)
    {
        string line = output.Split('\n')
            .Select(static text => text.TrimEnd('\r'))
            .First(text => text.StartsWith(linePrefix, StringComparison.Ordinal));
        string token = line.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .First(static part => part.StartsWith("port=", StringComparison.Ordinal));
        return int.Parse(token["port=".Length..], NumberStyles.None, CultureInfo.InvariantCulture);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, string failureMessage)
    {
        var watch = Stopwatch.StartNew();
        while (!condition())
        {
            if (watch.Elapsed > timeout) throw new TimeoutException(failureMessage);
            await Task.Delay(25);
        }
    }

    private static void FillPattern(byte[] buffer, int seed)
    {
        for (int index = 0; index < buffer.Length; index++)
            buffer[index] = (byte)((index * 31 + seed * 17 + (index >> 7)) & 0xFF);
    }

    private static async Task<(TcpClient Client, byte Reply)> ConnectThroughSocksAsync(
        int proxyPort, IPAddress destinationAddress, int destinationPort, CancellationToken cancellationToken)
    {
        var watch = Stopwatch.StartNew();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                return await ClientHostWireClient.Socks5Async(
                    proxyPort, destinationAddress, destinationPort: destinationPort, cancellationToken: cancellationToken);
            }
            catch (Exception ex) when (ex is SocketException or IOException && watch.Elapsed < TimeSpan.FromSeconds(20))
            {
                await Task.Delay(100, cancellationToken);
            }
        }
    }

    private sealed class IdleResumeTarget : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cancellation = new();
        private readonly Task _run;
        private int _accepted;
        private double _secondRequestIdleMs;

        internal int Port { get; }
        internal int AcceptedCount => Volatile.Read(ref _accepted);
        internal double SecondRequestIdleMs => Volatile.Read(ref _secondRequestIdleMs);
        internal Task Completion => _run;

        internal IdleResumeTarget()
        {
            _listener = new TcpListener(IPAddress.Any, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _run = Task.Run(RunAsync);
        }

        private async Task RunAsync()
        {
            using TcpClient accepted = await _listener.AcceptTcpClientAsync(_cancellation.Token);
            Interlocked.Increment(ref _accepted);
            NetworkStream stream = accepted.GetStream();
            byte[] request = new byte[1];
            await stream.ReadExactlyAsync(request, _cancellation.Token);
            if (request[0] != 1) throw new InvalidOperationException("Expected the first request marker, got " + request[0] + ".");
            byte[] block = new byte[BlockLength];
            FillPattern(block, seed: 1);
            await stream.WriteAsync(block, _cancellation.Token);
            long firstResponseWritten = Stopwatch.GetTimestamp();

            await stream.ReadExactlyAsync(request, _cancellation.Token);
            Volatile.Write(ref _secondRequestIdleMs, Stopwatch.GetElapsedTime(firstResponseWritten).TotalMilliseconds);
            if (request[0] != 2) throw new InvalidOperationException("Expected the second request marker, got " + request[0] + ".");
            FillPattern(block, seed: 2);
            await stream.WriteAsync(block, _cancellation.Token);

            byte[] drain = new byte[16];
            while (await stream.ReadAsync(drain, _cancellation.Token) > 0) { }
        }

        public async ValueTask DisposeAsync()
        {
            _cancellation.Cancel();
            _listener.Stop();
            try { await _run.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception) { }
            _cancellation.Dispose();
        }
    }

    [ThinQuicFact]
    public async Task Server_serve_and_client_run_resume_same_socks_connection_after_more_than_30_seconds_idle()
    {
        using var temp = new CliTempDirectory();
        using var pki = CliSyntheticPki.Create(ServerName, ServerName, "127.0.0.1");
        string certificatePath = temp.WriteText("server-cert.pem", pki.CertificatePem);
        string keyPath = temp.WriteText("server-key.pem", pki.PrivateKeyPem);
        string trustRootPath = CliThinTestSupport.WriteTrustRoot(temp, pki.Root);

        string storeDirectory = Path.Combine(temp.Root, "h3-idle-token-store");
        _ = new JsonFileBearerTokenStore(storeDirectory);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(storeDirectory));
        using var issued = await tokens.IssueAsync("synthetic-h3-cli-idle-resume", TimeSpan.FromMinutes(5));
        string secret = issued.RevealSecret();

        IPAddress targetAddress = FindNonLoopbackIPv4();
        await using var target = new IdleResumeTarget();
        int targetPort = target.Port;

        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(150));
        using var serverCancellation = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        using var clientCancellation = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);

        var serverDocument = new JsonObject
        {
            ["version"] = 1,
            ["domains"] = new JsonArray(ServerName),
            ["listeners"] = new JsonArray
            {
                new JsonObject { ["id"] = "primary", ["bind"] = "127.0.0.1", ["port"] = 18443 },
            },
            ["certificate"] = new JsonObject
            {
                ["kind"] = "manualPem",
                ["certificate"] = new JsonObject { ["path"] = certificatePath },
                ["privateKey"] = new JsonObject { ["path"] = keyPath },
            },
            ["cover"] = new JsonObject
            {
                ["mode"] = "welcome",
                ["welcome"] = new JsonObject { ["brandName"] = "H3 CLI Idle Brand" },
            },
            ["quicStream"] = new JsonObject
            {
                ["bind"] = "127.0.0.1",
                ["port"] = 18443,
                ["profile"] = "http3Exit",
                ["tokenStoreDirectory"] = storeDirectory,
                ["allow"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["cidr"] = targetAddress + "/32",
                        ["ports"] = new JsonArray { targetPort },
                    },
                },
                ["congestionControl"] = "cubic",
            },
        };
        string serverConfigPath = temp.WriteText("server.json", serverDocument.ToJsonString());

        using var serverOutput = new PollingTextWriter();
        using var serverError = new PollingTextWriter();
        Task<int> serverRun = ServerHostCommandLine.RunAsync(
            [
                "serve", "--config", serverConfigPath, "--allow-external-certificate-files",
                "--ephemeral-ports-for-testing",
            ],
            serverOutput, serverError, serverCancellation.Token);
        using var clientOutput = new PollingTextWriter();
        using var clientError = new PollingTextWriter();
        Task<int>? clientRun = null;
        try
        {
            await WaitUntilAsync(
                () => serverOutput.Text.Contains("profile: http3Exit", StringComparison.Ordinal)
                      && serverOutput.Text.Contains("serve: listening", StringComparison.Ordinal)
                      && serverOutput.Text.Contains("carrier: QUIC-STREAM/1", StringComparison.Ordinal)
                      && serverOutput.Text.Contains("quic-stream:", StringComparison.Ordinal),
                StartupTimeout,
                "The server CLI did not start the HTTP/3 exit profile. stdout: " + serverOutput.Text
                + " stderr: " + serverError.Text);
            string serverStartup = serverOutput.Text;
            Assert.Contains("alpn=h3", serverStartup, StringComparison.Ordinal);
            int quicPort = ParsePort(serverStartup, "quic-stream:");
            int listenerPort = ParsePort(serverStartup, "listener:");
            Assert.True(quicPort > 0);
            Assert.Equal(listenerPort, quicPort);
            Assert.False(serverRun.IsCompleted, "Server serve exited before the idle-resume flow. stderr: " + serverError.Text);

            int proxyPort = FindFreeLoopbackPort();
            string tunStateDirectory = Path.Combine(temp.Root, "h3-idle-tun-state");
            var clientDocument = new JsonObject
            {
                ["version"] = 1,
                ["localProxy"] = new JsonObject { ["bind"] = "127.0.0.1", ["port"] = proxyPort },
                ["nodes"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["id"] = "edge-a",
                        ["name"] = "Edge A",
                        ["endpoint"] = "https://127.0.0.1:" + quicPort.ToString(CultureInfo.InvariantCulture) + "/",
                        ["serverName"] = ServerName,
                        ["credential"] = new JsonObject
                        {
                            ["kind"] = "environment",
                            ["name"] = CliTestConfig.EnvironmentNameA,
                        },
                    },
                },
                ["pools"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["id"] = "primary",
                        ["members"] = new JsonArray("edge-a"),
                        ["selector"] = "failover",
                    },
                },
                ["policy"] = new JsonObject
                {
                    ["defaultPool"] = "primary",
                    ["rulesVersion"] = 1,
                    ["rules"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["id"] = "h3-idle-resume-route",
                            ["match"] = new JsonObject
                            {
                                ["destinationCidr"] = new JsonArray(targetAddress + "/32"),
                                ["destinationPorts"] = new JsonArray { targetPort },
                                ["transport"] = "tcp",
                            },
                            ["action"] = "route",
                            ["pool"] = "primary",
                        },
                    },
                },
                ["quicStream"] = new JsonObject
                {
                    ["profile"] = "http3Exit",
                    ["streamReceiveWindowBytes"] = 16777216,
                    ["streamReceiveBufferBytes"] = 65536,
                    ["connectionFlowControlWindowBytes"] = 67108864,
                    ["congestionControl"] = "cubic",
                },
                ["tun"] = new JsonObject
                {
                    ["mode"] = "split",
                    ["includeIpv6"] = false,
                    ["routes"] = new JsonArray("203.0.113.0/24"),
                },
            };
            string clientConfigPath = temp.WriteText("client.json", clientDocument.ToJsonString());

            var tunBackend = new CliTunTests.CliTestPlatformBackend();
            var tunDevice = new CliTunTests.CliTestTunDevice("ts-tun-h3-idle", 1500);
            WindowsTunHost? createdTunHost = null;
            var tunRuntime = new CliTunRuntime
            {
                CreateHost = options =>
                {
                    createdTunHost = new WindowsTunHost(options with
                    {
                        Backend = tunBackend,
                        OpenDevice = _ => tunDevice,
                        TcpOptions = new VpnHoodTcpTerminatorOptions { HandlerTimeout = TimeSpan.FromSeconds(5) },
                    });
                    return createdTunHost;
                },
            };

            using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, secret);
            clientRun = CliCommandLine.RunAsync(
                ["run", "--config", clientConfigPath, "--trust-root", trustRootPath,
                 "--tun-adapter", "ts-tun-h3-idle", "--tun-state-dir", tunStateDirectory, "--tun-create"],
                clientOutput, clientError, clientCancellation.Token, tunRuntime: tunRuntime);
            await WaitUntilAsync(
                () => clientOutput.Text.Contains("run: listening on 127.0.0.1:" + proxyPort.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
                      && clientOutput.Text.Contains("carrier: QUIC-STREAM/1", StringComparison.Ordinal)
                      && clientOutput.Text.Contains("tun: ready adapter=ts-tun-h3-idle", StringComparison.Ordinal)
                      || clientRun.IsCompleted,
                StartupTimeout,
                "The client CLI did not start its loopback listener. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);
            Assert.False(clientRun.IsCompleted,
                "Client run exited before its listener started. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);
            await WaitUntilAsync(
                () => clientOutput.Text.Contains("exit: edge-a state=Connected carrier=QUIC-STREAM/1", StringComparison.Ordinal)
                      || clientRun.IsCompleted,
                StartupTimeout,
                "The HTTP/3 exit session did not reach Connected. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);
            Assert.False(clientRun.IsCompleted,
                "Client run exited before connecting its HTTP/3 exit session. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);

            (TcpClient socksClient, byte socksReply) = await ConnectThroughSocksAsync(
                proxyPort, targetAddress, targetPort, lifetime.Token);
            using (socksClient)
            {
                Assert.True(socksReply == 0, "SOCKS5 reply was " + socksReply + ". Client stdout: " + clientOutput.Text
                    + " stderr: " + clientError.Text + " Server stdout: " + serverOutput.Text
                    + " stderr: " + serverError.Text);
                NetworkStream stream = socksClient.GetStream();

                await stream.WriteAsync(new byte[] { 1 }, lifetime.Token);
                byte[] received = new byte[BlockLength];
                using (var firstTransfer = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token))
                {
                    firstTransfer.CancelAfter(TransferTimeout);
                    await ClientHostWireClient.ReadExactlyAsync(stream, received, firstTransfer.Token);
                }
                byte[] expected = new byte[BlockLength];
                FillPattern(expected, seed: 1);
                Assert.Equal(expected, received);
                Assert.Equal(1, target.AcceptedCount);

                var idle = Stopwatch.StartNew();
                await Task.Delay(TimeSpan.FromMilliseconds(30_500), lifetime.Token);
                Assert.True(idle.Elapsed > TimeSpan.FromSeconds(30));
                Assert.False(clientRun.IsCompleted,
                    "Client run exited during the >30 s idle gap. stdout: " + clientOutput.Text
                    + " stderr: " + clientError.Text);
                Assert.False(serverRun.IsCompleted,
                    "Server serve exited during the >30 s idle gap. stdout: " + serverOutput.Text
                    + " stderr: " + serverError.Text);

                await stream.WriteAsync(new byte[] { 2 }, lifetime.Token);
                using (var secondTransfer = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token))
                {
                    secondTransfer.CancelAfter(TransferTimeout);
                    await ClientHostWireClient.ReadExactlyAsync(stream, received, secondTransfer.Token);
                }
                FillPattern(expected, seed: 2);
                Assert.Equal(expected, received);
                Assert.Equal(1, target.AcceptedCount);
                Assert.True(target.SecondRequestIdleMs > 30_000,
                    "The second request reached the exit target after only " + target.SecondRequestIdleMs + " ms.");

                socksClient.Client.Shutdown(SocketShutdown.Send);
                Assert.Empty(await ClientHostWireClient.ReadToEndAsync(stream, lifetime.Token));
            }
            await target.Completion.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(1, target.AcceptedCount);
            Assert.False(clientRun.IsCompleted,
                "The client run exited after the idle-resume flow. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);
            Assert.False(serverRun.IsCompleted,
                "The server run exited after the idle-resume flow. stdout: " + serverOutput.Text
                + " stderr: " + serverError.Text);

            clientCancellation.Cancel();
            int clientExit = await clientRun.WaitAsync(StopTimeout);
            Assert.Equal(0, clientExit);
            string clientFinal = clientOutput.Text;
            Assert.Contains("run: stopped", clientFinal, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, clientFinal + clientError.Text, StringComparison.Ordinal);
            Assert.Equal(string.Empty, clientError.Text);
            Assert.True(tunDevice.Disposed);
            Assert.Empty(tunBackend.State);
            Assert.Equal(WindowsTunHostState.Stopped, createdTunHost!.Status.State);

            serverCancellation.Cancel();
            int serverExit = await serverRun.WaitAsync(StopTimeout);
            Assert.Equal(0, serverExit);
            string serverFinal = serverOutput.Text;
            Assert.Contains("serve: stopped", serverFinal, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, serverFinal + serverError.Text, StringComparison.Ordinal);
            Assert.DoesNotContain(storeDirectory, serverFinal + serverError.Text, StringComparison.Ordinal);
        }
        finally
        {
            lifetime.Cancel();
            if (serverRun is { IsCompleted: false })
            {
                try { await serverRun.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            }
            if (clientRun is { IsCompleted: false })
            {
                try { await clientRun.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            }
        }
    }
}

