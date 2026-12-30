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
/// Real end-to-end HTTP/3 exit profile product path: server CLI serve from a config document starts
/// one same-port HTTPS/HTTP3 cover endpoint with the authenticated tunnel middleware, and client CLI run
/// selects profile http3Exit from config and carries SOCKS5 and HTTP CONNECT TCP exit flows to a loopback echo target.
/// Requires TSUBASHARP_MSQUIC_INTEGRATION=1 and an app-local official MsQuic 2.6.5 OpenSSL DLL.
/// </summary>
[Collection(ThinQuicCliNativeCollection.Name)]
public sealed class CliHttp3EndToEndTests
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
            "The HTTP/3 CLI E2E test needs one active non-loopback IPv4 interface for an exit target.");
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

    private static async Task<TcpClient> ConnectThroughHttpConnectAsync(
        int proxyPort, string authority, CancellationToken cancellationToken)
    {
        var watch = Stopwatch.StartNew();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                (TcpClient client, string header) = await ClientHostWireClient.HttpConnectAsync(
                    proxyPort, authority, cancellationToken);
                Assert.StartsWith("HTTP/1.1 200 Connection Established\r\n", header);
                return client;
            }
            catch (Exception ex) when (ex is SocketException or IOException && watch.Elapsed < TimeSpan.FromSeconds(20))
            {
                await Task.Delay(100, cancellationToken);
            }
        }
    }

    [ThinQuicFact]
    public Task Server_serve_http3_profile_and_client_run_carry_socks_and_http_connect_flows_over_h3()
        => RunEndToEndAsync("127.0.0.1", expectHostnameFallback: false);

    [ThinQuicFact]
    public Task Hostname_endpoint_skips_non_h3_address_and_reports_connected_ipv4_endpoint()
        => RunEndToEndAsync("localhost", expectHostnameFallback: true);

    private async Task RunEndToEndAsync(string endpointHost, bool expectHostnameFallback)
    {
        using var temp = new CliTempDirectory();
        using var pki = CliSyntheticPki.Create(ServerName, ServerName, "127.0.0.1");
        if (expectHostnameFallback)
        {
            IPAddress[] resolved = await System.Net.Dns.GetHostAddressesAsync(endpointHost);
            int ipv6 = Array.FindIndex(resolved, address => address.Equals(IPAddress.IPv6Loopback));
            int ipv4 = Array.FindIndex(resolved, address => address.Equals(IPAddress.Loopback));
            Assert.True(ipv6 >= 0 && ipv4 >= 0 && ipv6 < ipv4,
                $"The hostname endpoint test requires {endpointHost} to resolve ::1 before 127.0.0.1; got: "
                + string.Join(", ", resolved.Select(static address => address.ToString())));
        }
        string certificatePath = temp.WriteText("server-cert.pem", pki.CertificatePem);
        string keyPath = temp.WriteText("server-key.pem", pki.PrivateKeyPem);
        string trustRootPath = CliThinTestSupport.WriteTrustRoot(temp, pki.Root);

        string storeDirectory = Path.Combine(temp.Root, "h3-token-store");
        _ = new JsonFileBearerTokenStore(storeDirectory);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(storeDirectory));
        using var issued = await tokens.IssueAsync("synthetic-h3-cli-e2e", TimeSpan.FromMinutes(5));
        string secret = issued.RevealSecret();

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
                ["welcome"] = new JsonObject { ["brandName"] = "H3 CLI E2E Brand" },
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
                        ["ports"] = new JsonArray { echoPort },
                    },
                },
                ["congestionControl"] = "cubic",
            },
        };
        string serverConfigPath = temp.WriteText("server.json", serverDocument.ToJsonString());

        using (var checkOutput = new StringWriter(CultureInfo.InvariantCulture))
        using (var checkError = new StringWriter(CultureInfo.InvariantCulture))
        {
            int checkExit = await ServerHostCommandLine.RunAsync(
                ["check-config", "--config", serverConfigPath, "--allow-external-certificate-files"],
                checkOutput, checkError, lifetime.Token);
            Assert.True(checkExit == 0, "check-config rejected the HTTP/3 profile. stdout: " + checkOutput
                + " stderr: " + checkError);
            string checkText = checkOutput.ToString();
            Assert.Contains("check-config: accepted", checkText, StringComparison.Ordinal);
            Assert.Contains("http=HTTP/1.1,HTTP/2,HTTP/3", checkText, StringComparison.Ordinal);
            Assert.Contains("profile: http3Exit", checkText, StringComparison.Ordinal);
            Assert.Contains("alpn=h3", checkText, StringComparison.Ordinal);
            Assert.DoesNotContain("alpn=ts1-quic-stream/1", checkText, StringComparison.Ordinal);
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
                () => serverOutput.Text.Contains("profile: http3Exit", StringComparison.Ordinal)
                      && serverOutput.Text.Contains("serve: listening", StringComparison.Ordinal)
                      && serverOutput.Text.Contains("carrier: QUIC-STREAM/1", StringComparison.Ordinal)
                      && serverOutput.Text.Contains("quic-stream:", StringComparison.Ordinal),
                StartupTimeout,
                "The server CLI did not start the HTTP/3 exit profile. stdout: " + serverOutput.Text
                + " stderr: " + serverError.Text);
            string serverStartup = serverOutput.Text;
            Assert.Contains("carrier: QUIC-STREAM/1", serverStartup, StringComparison.Ordinal);
            Assert.Contains("alpn=h3", serverStartup, StringComparison.Ordinal);
            Assert.Contains("http=HTTP/1.1,HTTP/2,HTTP/3", serverStartup, StringComparison.Ordinal);
            Assert.DoesNotContain("alpn=ts1-quic-stream/1", serverStartup, StringComparison.Ordinal);
            int quicPort = ParsePort(serverStartup, "quic-stream:");
            int listenerPort = ParsePort(serverStartup, "listener:");
            Assert.True(quicPort > 0);
            Assert.Equal(listenerPort, quicPort);
            Assert.False(serverRun.IsCompleted, "Server serve exited before any flow. stderr: " + serverError.Text);

            int proxyPort = FindFreeLoopbackPort();
            string tunStateDirectory = Path.Combine(temp.Root, "h3-tun-state");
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
                        ["endpoint"] = "https://" + endpointHost + ":" + quicPort.ToString(CultureInfo.InvariantCulture) + "/",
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
                            ["id"] = "h3-e2e-explicit-private-route",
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
            var tunDevice = new CliTunTests.CliTestTunDevice("ts-tun-h3", 1500);
            WindowsTunHostOptions? createdTunOptions = null;
            WindowsTunHost? createdTunHost = null;
            var tunRuntime = new CliTunRuntime
            {
                CreateHost = options =>
                {
                    createdTunOptions = options;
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
                 "--tun-adapter", "ts-tun-h3", "--tun-state-dir", tunStateDirectory, "--tun-create"],
                clientOutput, clientError, clientCancellation.Token, tunRuntime: tunRuntime);
            await WaitUntilAsync(
                () => (clientOutput.Text.Contains("run: listening on 127.0.0.1:" + proxyPort.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
                       && clientOutput.Text.Contains("carrier: QUIC-STREAM/1", StringComparison.Ordinal)
                       && clientOutput.Text.Contains("tun: ready adapter=ts-tun-h3", StringComparison.Ordinal))
                      || clientRun.IsCompleted,
                StartupTimeout,
                "The client CLI did not start its loopback listener. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);
            Assert.False(clientRun.IsCompleted,
                "Client run exited before its listener started. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);
            Assert.Contains("carrier: QUIC-STREAM/1", clientOutput.Text, StringComparison.Ordinal);
            await WaitUntilAsync(
                () => clientOutput.Text.Contains("exit: edge-a state=Connected carrier=QUIC-STREAM/1", StringComparison.Ordinal)
                      || clientRun.IsCompleted,
                StartupTimeout,
                "The HTTP/3 exit session did not reach Connected. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);
            Assert.False(clientRun.IsCompleted,
                "Client run exited before connecting its HTTP/3 exit session. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);

            Assert.Contains("tun: starting adapter=ts-tun-h3 mode=create", clientOutput.Text, StringComparison.Ordinal);
            Assert.Contains("tun: ready adapter=ts-tun-h3", clientOutput.Text, StringComparison.Ordinal);
            WindowsTunHostOptions selectedTun = Assert.IsType<WindowsTunHostOptions>(createdTunOptions);
            Assert.NotNull(createdTunHost);
            // RelayEndpoints comes from QuicStreamExitSession.ConnectedRemoteEndPoint, so this also
            // proves the endpoint recorded for the hostname case is the reachable IPv4 address.
            Assert.Equal(["127.0.0.1"], selectedTun.RelayEndpoints.Select(static address => address.ToString()).ToArray());

            // H3 has no UDP exit: the entry must not advertise UDP and must leave the session usable.
            (TcpClient udpAssociateClient, byte udpAssociateReply) = await ClientHostWireClient.Socks5Async(
                proxyPort, targetAddress, destinationPort: echoPort, command: 3, cancellationToken: lifetime.Token);
            using (udpAssociateClient)
                Assert.Equal(7, udpAssociateReply);

            // Flow 1: SOCKS5 CONNECT through the ClientHost entry to the H3 exit relay.
            byte[] socksPayload = ClientHostWireClient.CreatePayload(8193);
            echoRun = EchoOnceAsync(echoListener, echoCancellation.Token);
            (TcpClient socksClient, byte socksReply) = await ConnectThroughSocksAsync(
                proxyPort, targetAddress, echoPort, lifetime.Token);
            using (socksClient)
            {
                Assert.True(socksReply == 0, "SOCKS5 reply was " + socksReply + ". Client stdout: " + clientOutput.Text
                    + " stderr: " + clientError.Text + " Server stdout: " + serverOutput.Text
                    + " stderr: " + serverError.Text);
                NetworkStream stream = socksClient.GetStream();
                await stream.WriteAsync(socksPayload, lifetime.Token);
                byte[] echoed = new byte[socksPayload.Length];
                await ClientHostWireClient.ReadExactlyAsync(stream, echoed, lifetime.Token);
                Assert.Equal(socksPayload, echoed);
                socksClient.Client.Shutdown(SocketShutdown.Send);
                Assert.Empty(await ClientHostWireClient.ReadToEndAsync(stream, lifetime.Token));
            }
            await echoRun.WaitAsync(FlowTimeout);

            // Flow 2: HTTP CONNECT through the same ClientHost entry and H3 exit session.
            byte[] httpPayload = ClientHostWireClient.CreatePayload(6000);
            echoRun = EchoOnceAsync(echoListener, echoCancellation.Token);
            using (TcpClient httpClient = await ConnectThroughHttpConnectAsync(
                proxyPort, targetAddress + ":" + echoPort.ToString(CultureInfo.InvariantCulture), lifetime.Token))
            {
                NetworkStream stream = httpClient.GetStream();
                await stream.WriteAsync(httpPayload, lifetime.Token);
                httpClient.Client.Shutdown(SocketShutdown.Send);
                byte[] echoed = await ClientHostWireClient.ReadToEndAsync(stream, lifetime.Token);
                Assert.Equal(httpPayload, echoed);
            }
            await echoRun.WaitAsync(FlowTimeout);
            Assert.False(clientRun.IsCompleted,
                "The client run exited after the flows. stdout: " + clientOutput.Text
                + " stderr: " + clientError.Text);

            clientCancellation.Cancel();
            int clientExit = await clientRun.WaitAsync(StopTimeout);
            Assert.Equal(0, clientExit);
            string clientFinal = clientOutput.Text;
            Assert.Contains("carrier: QUIC-STREAM/1", clientFinal, StringComparison.Ordinal);
            Assert.Contains(
                "run: listening on 127.0.0.1:" + proxyPort.ToString(CultureInfo.InvariantCulture),
                clientFinal, StringComparison.Ordinal);
            Assert.Contains("exit: edge-a state=Connected carrier=QUIC-STREAM/1", clientFinal, StringComparison.Ordinal);
            Assert.Contains("run: stopping", clientFinal, StringComparison.Ordinal);
            Assert.Contains("run: stopped", clientFinal, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, clientFinal + clientError.Text, StringComparison.Ordinal);
            Assert.Equal(string.Empty, clientError.Text);
            Assert.True(tunDevice.Disposed);
            Assert.Empty(tunBackend.State);
            Assert.Equal(WindowsTunHostState.Stopped, createdTunHost.Status.State);

            serverCancellation.Cancel();
            int serverExit = await serverRun.WaitAsync(StopTimeout);
            Assert.Equal(0, serverExit);
            string serverFinal = serverOutput.Text;
            Assert.Contains("profile: http3Exit", serverFinal, StringComparison.Ordinal);
            Assert.Contains("serve: stopping", serverFinal, StringComparison.Ordinal);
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
            if (echoRun is { IsCompleted: false })
            {
                try { await echoRun.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception) { }
            }
            echoListener.Stop();
        }
    }
}
