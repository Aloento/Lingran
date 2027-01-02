using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.ClientHost.Tests;
using Lingran.ServerHost;

namespace Lingran.Cli.Tests;

/// <summary>
/// Real socket end-to-end StreamCoreV1 product path without native dependencies: server CLI serve from a
/// config document starts the shared StreamCore UDP listener and TLS 1.3 endpoint, and client CLI run
/// selects StreamCoreV1 and carries a SOCKS5 TCP exit flow through TLS 1.3 + TS1Q + StreamCore to the
/// server's TcpExit relay and a real echo socket. Runs with the native SslStream backend on Linux/Windows 11
/// and with the pure C# portable TLS 1.3 backend on Windows 10 via tlsBackend auto or portable.
/// </summary>
public sealed class StreamCoreCliEndToEndTests
{
    private const string ServerName = "localhost";
    private static readonly TimeSpan StartupTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan FlowTimeout = TimeSpan.FromSeconds(25);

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
            "The StreamCore CLI E2E test needs one active non-loopback IPv4 interface for an exit target.");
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

    private static async Task EchoOnceAsync(TcpListener listener, CancellationToken cancellationToken)
    {
        using TcpClient accepted = await listener.AcceptTcpClientAsync(cancellationToken);
        NetworkStream stream = accepted.GetStream();
        byte[] buffer = new byte[8192];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken);
            if (read == 0) break;
            await stream.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
        }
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

    [Theory]
    [InlineData("auto")]
    [InlineData("portable")]
    public async Task Server_serve_and_client_run_carry_a_socks_tcp_exit_flow_over_StreamCoreV1_TLS13(string tlsBackend)
    {
        using var temp = new CliTempDirectory();
        using var pki = CliSyntheticPki.Create(ServerName, ServerName, "127.0.0.1");
        string certificatePath = temp.WriteText("server-cert.pem", pki.CertificatePem);
        string keyPath = temp.WriteText("server-key.pem", pki.PrivateKeyPem);
        string trustRootPath = CliNativeTestSupport.WriteTrustRoot(temp, pki.Root);

        string storeDirectory = Path.Combine(temp.Root, "streamcore-token-store");
        _ = new JsonFileBearerTokenStore(storeDirectory);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(storeDirectory));
        using var issued = await tokens.IssueAsync("synthetic-streamcore-cli-e2e", TimeSpan.FromMinutes(5));
        string secret = issued.RevealSecret();

        // Loopback destinations are platform-protected and never rerouted by client policy; use this host's
        // private IPv4 interface as the exit target. Explicit RuleBased routing permits private destinations.
        IPAddress targetAddress = FindNonLoopbackIPv4();
        using var echoListener = new TcpListener(IPAddress.Any, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;

        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(120));
        using var serverCancellation = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        using var clientCancellation = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        using var echoCancellation = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);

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
                ["welcome"] = new JsonObject { ["brandName"] = "StreamCore CLI E2E Brand" },
            },
            ["quicStream"] = new JsonObject
            {
                ["bind"] = "127.0.0.1",
                ["port"] = 18443,
                ["profile"] = "streamCoreV1",
                ["tlsBackend"] = tlsBackend,
                ["tokenStoreDirectory"] = storeDirectory,
                ["allow"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["cidr"] = targetAddress + "/32",
                        ["ports"] = new JsonArray { echoPort },
                    },
                },
            },
        };
        string serverConfigPath = temp.WriteText("server.json", serverDocument.ToJsonString());

        using (var checkOutput = new StringWriter(CultureInfo.InvariantCulture))
        using (var checkError = new StringWriter(CultureInfo.InvariantCulture))
        {
            int checkExit = await ServerHostCommandLine.RunAsync(
                ["check-config", "--config", serverConfigPath, "--allow-external-certificate-files"],
                checkOutput, checkError, lifetime.Token);
            Assert.True(checkExit == 0, "check-config rejected the StreamCoreV1 profile. stdout: " + checkOutput
                + " stderr: " + checkError);
            string checkText = checkOutput.ToString();
            Assert.Contains("check-config: accepted", checkText, StringComparison.Ordinal);
            Assert.Contains("profile: streamCoreV1", checkText, StringComparison.Ordinal);
            Assert.Contains("carrier: StreamCoreV1", checkText, StringComparison.Ordinal);
            Assert.Contains("alpn=ts1-streamcore/1", checkText, StringComparison.Ordinal);
            Assert.Contains("tlsBackend=" + tlsBackend, checkText, StringComparison.Ordinal);
        }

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
        Task? echoRun = null;
        try
        {
            await WaitUntilAsync(
                () => serverOutput.Text.Contains("serve: listening", StringComparison.Ordinal)
                      && serverOutput.Text.Contains("carrier: StreamCoreV1", StringComparison.Ordinal)
                      && serverOutput.Text.Contains("streamcore:", StringComparison.Ordinal),
                StartupTimeout,
                "The server CLI did not start the StreamCoreV1 listener. stdout: " + serverOutput.Text
                + " stderr: " + serverError.Text);
            string serverStartup = serverOutput.Text;
            Assert.Contains("carrier: StreamCoreV1", serverStartup, StringComparison.Ordinal);
            Assert.Contains("alpn=ts1-streamcore/1", serverStartup, StringComparison.Ordinal);
            Assert.Contains("tls=TLS 1.3", serverStartup, StringComparison.Ordinal);
            Assert.Contains("tlsBackend=" + tlsBackend, serverStartup, StringComparison.Ordinal);
            int streamCorePort = ParsePort(serverStartup, "streamcore:");
            Assert.True(streamCorePort > 0);
            Assert.False(serverRun.IsCompleted, "Server serve exited before any flow. stderr: " + serverError.Text);

            int proxyPort = FindFreeLoopbackPort();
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
                        ["endpoint"] = "https://127.0.0.1:" + streamCorePort.ToString(CultureInfo.InvariantCulture) + "/",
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
                            ["id"] = "streamcore-e2e-explicit-private-route",
                            ["match"] = new JsonObject
                            {
                                ["destinationCidr"] = new JsonArray(targetAddress + "/32"),
                                ["destinationPorts"] = new JsonArray { echoPort },
                                ["transport"] = "tcp",
                            },
                            ["action"] = "route",
                            ["pool"] = "primary",
                        },
                    },
                },
                ["quicStream"] = new JsonObject
                {
                    ["profile"] = "streamCoreV1",
                    ["tlsBackend"] = tlsBackend,
                },
            };
            string clientConfigPath = temp.WriteText("client.json", clientDocument.ToJsonString());

            echoRun = EchoOnceAsync(echoListener, echoCancellation.Token);
            using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, secret);
            clientRun = CliCommandLine.RunAsync(
                ["run", "--config", clientConfigPath, "--trust-root", trustRootPath],
                clientOutput, clientError, clientCancellation.Token);
            await WaitUntilAsync(
                () => (clientOutput.Text.Contains("run: listening on 127.0.0.1:" + proxyPort.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
                       && clientOutput.Text.Contains("carrier: StreamCoreV1", StringComparison.Ordinal))
                      || clientRun.IsCompleted,
                StartupTimeout,
                "The client CLI did not start its loopback listener. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);
            Assert.False(clientRun.IsCompleted,
                "Client run exited before its listener started. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);
            Assert.Contains("carrier: StreamCoreV1", clientOutput.Text, StringComparison.Ordinal);
            await WaitUntilAsync(
                () => clientOutput.Text.Contains("exit: edge-a state=Connected carrier=StreamCoreV1", StringComparison.Ordinal)
                      || clientRun.IsCompleted,
                StartupTimeout,
                "The StreamCoreV1 exit session did not reach Connected. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);
            Assert.False(clientRun.IsCompleted,
                "Client run exited before connecting its StreamCoreV1 exit session. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);

            byte[] payload = ClientHostWireClient.CreatePayload(8193);
            (TcpClient socksClient, byte socksReply) = await ConnectThroughSocksAsync(
                proxyPort, targetAddress, echoPort, lifetime.Token);
            using (socksClient)
            {
                Assert.True(socksReply == 0, "SOCKS5 reply was " + socksReply + ". Client stdout: " + clientOutput.Text
                    + " stderr: " + clientError.Text + " Server stdout: " + serverOutput.Text
                    + " stderr: " + serverError.Text);
                NetworkStream stream = socksClient.GetStream();
                await stream.WriteAsync(payload, lifetime.Token);
                byte[] echoed = new byte[payload.Length];
                await ClientHostWireClient.ReadExactlyAsync(stream, echoed, lifetime.Token);
                Assert.Equal(payload, echoed);
                socksClient.Client.Shutdown(SocketShutdown.Send);
                Assert.Empty(await ClientHostWireClient.ReadToEndAsync(stream, lifetime.Token));
            }
            await echoRun.WaitAsync(FlowTimeout);
            Assert.False(clientRun.IsCompleted,
                "The client run exited after the flow. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);

            clientCancellation.Cancel();
            int clientExit = await clientRun.WaitAsync(StopTimeout);
            Assert.Equal(0, clientExit);
            string clientFinal = clientOutput.Text;
            Assert.Contains("carrier: StreamCoreV1", clientFinal, StringComparison.Ordinal);
            Assert.Contains(
                "run: listening on 127.0.0.1:" + proxyPort.ToString(CultureInfo.InvariantCulture),
                clientFinal, StringComparison.Ordinal);
            Assert.Contains("exit: edge-a state=Connected carrier=StreamCoreV1", clientFinal, StringComparison.Ordinal);
            Assert.Contains("run: stopping", clientFinal, StringComparison.Ordinal);
            Assert.Contains("run: stopped", clientFinal, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, clientFinal + clientError.Text, StringComparison.Ordinal);
            Assert.Contains("warning: cli.fasttcp_raw_skipped", clientError.Text, StringComparison.Ordinal);
            Assert.Contains("StreamCore/TLS-TCP", clientError.Text, StringComparison.Ordinal);

            serverCancellation.Cancel();
            int serverExit = await serverRun.WaitAsync(StopTimeout);
            Assert.Equal(0, serverExit);
            string serverFinal = serverOutput.Text;
            Assert.Contains("profile: streamCoreV1", serverFinal, StringComparison.Ordinal);
            Assert.Contains("serve: stopping", serverFinal, StringComparison.Ordinal);
            Assert.Contains("serve: stopped", serverFinal, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, serverFinal + serverError.Text, StringComparison.Ordinal);
            Assert.DoesNotContain(storeDirectory, serverFinal + serverError.Text, StringComparison.Ordinal);
            Assert.Equal(string.Empty, serverError.Text);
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
            if (echoRun is { IsCompleted: false })
            {
                try { await echoRun.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception) { }
            }
            echoListener.Stop();
        }
    }
}
