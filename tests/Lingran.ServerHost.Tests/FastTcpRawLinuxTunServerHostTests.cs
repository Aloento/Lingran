using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;
using Xunit.Abstractions;

namespace Lingran.ServerHost.Tests;

/// <summary>
/// Opt-in real Linux TUN regression for the raw ServerHost pipeline. It is inert unless LINGRAN_RAW_TUN_A1=1 and must
/// run as root inside an isolated network namespace (for example: sudo ip netns exec &lt;ns&gt; env LINGRAN_RAW_TUN_A1=1
/// dotnet vstest Lingran.ServerHost.Tests.dll). It creates two TUN interfaces plus /32 routes only inside that namespace,
/// starts the real ServerHost/Kestrel cover with auto-mounted bootstrap, and runs a complete TLS1.3+TS1Q+TcpExit echo
/// over raw packets, followed by a replayed-token flow that must be relayed to the real cover backend.
/// </summary>
public sealed class FastTcpRawLinuxTunServerHostTests
{
    private const string ClientAddress = "10.77.0.1";
    private const string ServerAddress = "10.77.0.2";
    private const int RawPort = 18443;
    private readonly ITestOutputHelper _output;

    public FastTcpRawLinuxTunServerHostTests(ITestOutputHelper output) => _output = output;

    [DllImport("libc")]
    private static extern uint geteuid();

    private sealed class LoopbackEchoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptTask;

        internal LoopbackEchoServer()
        {
            _listener.Start();
            _acceptTask = Task.Run(AcceptLoopAsync);
        }

        internal int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false); }
                catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException) { break; }
                _ = Task.Run(() => EchoAsync(client));
            }
        }

        private static async Task EchoAsync(TcpClient client)
        {
            using (client)
            {
                NetworkStream stream = client.GetStream();
                byte[] buffer = new byte[8192];
                try
                {
                    while (true)
                    {
                        int read = await stream.ReadAsync(buffer).ConfigureAwait(false);
                        if (read == 0) break;
                        await stream.WriteAsync(buffer.AsMemory(0, read)).ConfigureAwait(false);
                        await stream.FlushAsync().ConfigureAwait(false);
                    }
                    client.Client.Shutdown(SocketShutdown.Send);
                }
                catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException) { }
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            try { _listener.Stop(); } catch (Exception) { }
            try { await _acceptTask.ConfigureAwait(false); } catch (Exception) { }
            _cts.Dispose();
        }
    }

    private static int ReserveLoopbackPort(SocketType type, ProtocolType protocol)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, type, protocol);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    private static JsonObject RawDocument(string store, int exitPort, TestPkiFiles pki, int coverPort)
    {
        JsonObject document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: coverPort), store, ServerAddress, RawPort, exitPort);
        JsonObject quic = document["quicStream"]!.AsObject();
        quic["profile"] = "streamCoreV1";
        quic["tcpFallback"] = false;
        quic["tlsBackend"] = "portable";
        quic["maxConcurrentFlows"] = 16;
        document["certificate"] = new JsonObject
        {
            ["kind"] = "manualPem",
            ["certificate"] = HostConfigJson.PathReference(pki.CertificatePath),
            ["privateKey"] = HostConfigJson.PathReference(pki.KeyPath),
        };
        return document;
    }

    private static async Task<CommandResult> RunCommandAsync(string fileName, params string[] arguments)
    {
        var start = new ProcessStartInfo(fileName)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        using Process process = Process.Start(start) ?? throw new InvalidOperationException($"Could not start {fileName}.");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try { await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch (Exception) { }
            throw new TimeoutException($"Command timed out: {fileName} {string.Join(' ', arguments)}");
        }
        string output = await stdout.ConfigureAwait(false);
        string error = await stderr.ConfigureAwait(false);
        return new CommandResult(process.ExitCode, output, error);
    }

    private static async Task RunCheckedAsync(string fileName, params string[] arguments)
    {
        CommandResult result = await RunCommandAsync(fileName, arguments).ConfigureAwait(false);
        if (result.ExitCode != 0)
        {
            throw new InvalidOperationException($"Command failed ({fileName} {string.Join(' ', arguments)}): exit {result.ExitCode}: {result.Error.Trim()} {result.Output.Trim()}");
        }
    }

    private readonly record struct CommandResult(int ExitCode, string Output, string Error);

    [Fact]
    public async Task LinuxTun_RawServerHost_AdmitsBootstrap_RelaysTcpExit_AndKeepsReplayOnCover()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable("LINGRAN_RAW_TUN_A1"), "1", StringComparison.Ordinal)) return;
        Assert.True(OperatingSystem.IsLinux(), "LINGRAN_RAW_TUN_A1=1 requires Linux.");
        Assert.True(geteuid() == 0, "LINGRAN_RAW_TUN_A1=1 requires root (CAP_NET_ADMIN) inside an isolated network namespace.");
        CommandResult selfNamespace = await RunCommandAsync("readlink", "/proc/self/ns/net");
        CommandResult initNamespace = await RunCommandAsync("readlink", "/proc/1/ns/net");
        Assert.Equal(0, selfNamespace.ExitCode);
        Assert.Equal(0, initNamespace.ExitCode);
        string selfNetNs = selfNamespace.Output.Trim();
        string initNetNs = initNamespace.Output.Trim();
        Assert.NotEmpty(selfNetNs);
        Assert.NotEmpty(initNetNs);
        Assert.NotEqual(initNetNs, selfNetNs);

        string suffix = Guid.NewGuid().ToString("N")[..6];
        string clientTun = "adc" + suffix;
        string serverTun = "ads" + suffix;
        _output.WriteLine($"{DateTime.UtcNow:O} prestate netns={selfNetNs} clientTun={clientTun} serverTun={serverTun} rawPort={RawPort}");
        bool tunSetup = false;
        try
        {
            await RunCheckedAsync("ip", "link", "set", "lo", "up");
            await RunCheckedAsync("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.ip_nonlocal_bind=1",
                "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0", "net.ipv4.conf.all.accept_local=1");
            await RunCheckedAsync("ip", "tuntap", "add", "dev", clientTun, "mode", "tun");
            await RunCheckedAsync("ip", "tuntap", "add", "dev", serverTun, "mode", "tun");
            tunSetup = true;
            await RunCheckedAsync("ip", "link", "set", "dev", clientTun, "up", "mtu", "1500");
            await RunCheckedAsync("ip", "link", "set", "dev", serverTun, "up", "mtu", "1500");
            // Neither virtual endpoint is a local address: the kernel forwards raw packets between the two TUN devices.
            await RunCheckedAsync("ip", "route", "add", ServerAddress + "/32", "dev", serverTun);
            await RunCheckedAsync("ip", "route", "add", ClientAddress + "/32", "dev", clientTun);
            _output.WriteLine("topology: " + (await RunCommandAsync("ip", "route", "show")).Output.Replace('\n', ' '));

            using var workspace = new TestDirectory();
            await using var echo = new LoopbackEchoServer();
            string store = workspace.PathOf("tokens");
            var bearerStore = new JsonFileBearerTokenStore(store);
            var tokens = new BearerTokenService(bearerStore);
            using IssuedBearerToken issued = await tokens.IssueAsync("fasttcp-raw-tun-a1", TimeSpan.FromMinutes(10));
            string bearer = issued.RevealSecret();
            using var authority = TestCertificateAuthority.CreateRoot();
            using IssuedTestCertificate leaf = authority.IssueLeaf([HostConfigJson.Domain]);
            TestPkiFiles pki = TestPkiFilesFactory.Write(workspace, authority, leaf);
            int coverPort = ReserveLoopbackPort(SocketType.Stream, ProtocolType.Tcp);
            ServerConfig config = HostConfigJson.Parse(RawDocument(store, echo.Port, pki, coverPort));
            byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
            var bootstrapAuthority = new FakeTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
            FakeTcpBootstrapTokenIssueResult ticket = bootstrapAuthority.Issue(IPAddress.Parse(ClientAddress), RawPort);
            Assert.Equal(FakeTcpBootstrapTokenIssueStatus.Issued, ticket.Status);
            var options = new ServerHostOptions
            {
                AllowExternalCertificateFiles = true,
                FastTcpRaw = new ServerHostFastTcpRawOptions
                {
                    Device = new FastTcpRawDeviceOptions { LinuxTunInterface = serverTun, ReceiveBatchSize = 32, PollMilliseconds = 50 },
                    AdmissionKey = admissionKey,
                    Authority = bootstrapAuthority,
                },
            };
            await using StreamCoreServerHost host = await StreamCoreServerHost.StartAsync(config, options);
            Assert.True(host.IsFastTcpRawEnabled);
            FastTcpRawServerRuntime runtime = Assert.IsType<FastTcpRawServerRuntime>(host.FastTcpRaw);
            ServerHostFastTcpBootstrapOptions autoBootstrap = Assert.IsType<ServerHostFastTcpBootstrapOptions>(host.Host.Options.FastTcpBootstrap);
            Assert.Same(bootstrapAuthority, autoBootstrap.Authority);
            Assert.Equal(RawPort, autoBootstrap.TargetPort);
            Assert.NotNull(autoBootstrap.BearerTokenStore);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));

            IPEndPoint serverRawEndPoint = new(IPAddress.Parse(ServerAddress), RawPort);
            FakeTcpAppearanceClientOptions clientAppearance = FakeTcpAppearancePublicProfile.CreateClientOptions(
                IPAddress.Parse(ClientAddress), serverRawEndPoint, admissionKey, FakeTcpAppearanceOsTemplate.Linux,
                bootstrapToken: ticket.Ticket!.Token);
            ProtocolConfig clientProtocol = clientAppearance.CreateSessionProtocolConfig(symbolBytes => new ProtocolConfig
            {
                K = 64, SymbolBytes = symbolBytes, MtuBytes = 1500,
            });
            IFastTcpPacketDevice clientDevice = new FastTcpRawDeviceOptions
            {
                LinuxTunInterface = clientTun, ReceiveBatchSize = 32, PollMilliseconds = 50,
            }.Open();
            await using var carrier = new FastTcpRawCarrier(clientDevice, clientAppearance, receiveBatchSize: 32, sendBatchSize: 32, outboundCapacity: 4096);
            var clientTlsOptions = new StreamCoreTlsClientOptions
            {
                TargetHost = HostConfigJson.Domain,
                TrustRoots = new X509Certificate2Collection { authority.Certificate },
                BearerToken = bearer,
                ProtocolConfig = clientProtocol,
                HandshakeTimeout = TimeSpan.FromSeconds(20),
                AdmissionTimeout = TimeSpan.FromSeconds(20),
                TlsBackend = StreamCoreTlsBackend.Portable,
            };

            FastTcpRawTlsClientSession connectedTls;
            try { connectedTls = await carrier.ConnectTlsAsync(clientTlsOptions, localPort: 40001, cts.Token); }
            catch (Exception exception)
            {
                throw new InvalidOperationException($"TUN handshake failed: clientRecv={carrier.PacketsReceived} clientSent={carrier.PacketsSent} " +
                    $"serverRecv={runtime.Listener.PacketsReceived} serverSent={runtime.Listener.PacketsSent} acceptErr={runtime.LastAcceptError} " +
                    $"pumpErr={runtime.Listener.LastPumpError} carrierPumpErr={carrier.LastPumpError} unknownResets={runtime.Listener.Appearance.UnknownResets} " +
                    $"accepted={runtime.Listener.Appearance.AcceptedSessions} coverConns={runtime.Listener.Appearance.CoverBackendConnections}", exception);
            }
            await using (FastTcpRawTlsClientSession tls = connectedTls)
            {
                Assert.Equal(System.Security.Authentication.SslProtocols.Tls13, tls.Session.SslProtocol);
                await tls.Session.WriteAsync(TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, echo.Port)), cts.Token);
                await tls.Session.FlushAsync(cts.Token);
                byte[] statusBytes = new byte[2];
                await ReadExactAsync(tls.Session, statusBytes, cts.Token);
                Assert.True(TcpExitProtocol.TryDecodeResponse(statusBytes, out TcpExitStatus status, out TcpExitProtocolError decodeError));
                Assert.Equal(TcpExitProtocolError.None, decodeError);
                Assert.Equal(TcpExitStatus.Success, status);
                byte[] payload = RandomNumberGenerator.GetBytes(9000);
                await tls.Session.WriteAsync(payload, cts.Token);
                await tls.Session.FlushAsync(cts.Token);
                byte[] echoed = new byte[payload.Length];
                await ReadExactAsync(tls.Session, echoed, cts.Token);
                Assert.Equal(payload, echoed);
            }

            Assert.Equal(1, runtime.AcceptedSessions);
            Assert.Equal(1, bootstrapAuthority.RedeemedTokenCount);
            Assert.Equal(1, runtime.Listener.Appearance.BootstrapTokensAccepted);
            Assert.Equal(0, runtime.Listener.Appearance.BootstrapTokenRejections);
            Assert.Equal(1, runtime.Listener.Appearance.AcceptedSessions);
            Assert.Equal(0, runtime.Listener.Appearance.CoverBackendConnections);
            Assert.True(carrier.PacketsSent > 0 && carrier.PacketsReceived > 0);
            Assert.True(runtime.Listener.PacketsSent > 0 && runtime.Listener.PacketsReceived > 0);
            Assert.Null(carrier.LastPumpError);
            Assert.Null(runtime.Listener.LastPumpError);
            _output.WriteLine($"M1_OK tls={connectedTls.Session.SslProtocol} accepted={runtime.AcceptedSessions} tokensAccepted={runtime.Listener.Appearance.BootstrapTokensAccepted} " +
                $"redeemed={bootstrapAuthority.RedeemedTokenCount} coverBackendConnections={runtime.Listener.Appearance.CoverBackendConnections} " +
                $"carrierSent={carrier.PacketsSent} carrierRecv={carrier.PacketsReceived} listenerSent={runtime.Listener.PacketsSent} listenerRecv={runtime.Listener.PacketsReceived}");

            IFastTcpPacketDevice replayDevice = new FastTcpRawDeviceOptions
            {
                LinuxTunInterface = clientTun, ReceiveBatchSize = 32, PollMilliseconds = 50,
            }.Open();
            await using var replayCarrier = new FastTcpRawCarrier(replayDevice, clientAppearance, receiveBatchSize: 32, sendBatchSize: 32, outboundCapacity: 4096);
            FakeTcpAppearanceSessionTransport replayTransport = await replayCarrier.ConnectAsync(40002, cts.Token);
            byte[] httpProbe = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: cover.example\r\nConnection: close\r\n\r\n");
            await replayTransport.SendAsync(httpProbe, cts.Token);
            DateTime deadline = DateTime.UtcNow.AddSeconds(15);
            while ((runtime.Listener.Appearance.CoverBackendConnections == 0 || runtime.Listener.Appearance.BootstrapTokenRejections == 0)
                && DateTime.UtcNow < deadline)
            {
                await Task.Delay(20, cts.Token);
            }
            Assert.Equal(1, bootstrapAuthority.RedeemedTokenCount);
            Assert.Equal(1, runtime.Listener.Appearance.BootstrapTokensAccepted);
            Assert.True(runtime.Listener.Appearance.BootstrapTokenRejections >= 1);
            Assert.True(runtime.Listener.Appearance.CoverBackendConnections >= 1);
            Assert.Equal(1, runtime.Listener.Appearance.AcceptedSessions);
            Assert.Equal(0, runtime.Listener.Appearance.CoverResponses);
            Assert.Equal(1, runtime.AcceptedSessions);
            await replayTransport.DisposeAsync();
            await replayCarrier.DisposeAsync();
            _output.WriteLine($"M2_TUN_REPLAY_OK rejections={runtime.Listener.Appearance.BootstrapTokenRejections} coverBackendConnections={runtime.Listener.Appearance.CoverBackendConnections} accepted={runtime.Listener.Appearance.AcceptedSessions}");
            Assert.Null(runtime.LastAcceptError);
            await host.DisposeAsync();
        }
        finally
        {
            if (tunSetup)
            {
                _ = await RunCommandAsync("ip", "link", "del", "dev", clientTun);
                _ = await RunCommandAsync("ip", "link", "del", "dev", serverTun);
            }
        }
    }

    private static async Task ReadExactAsync(StreamCoreTlsSession session, byte[] destination, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < destination.Length)
        {
            int read = await session.ReadAsync(destination.AsMemory(offset), cancellationToken);
            if (read <= 0) throw new IOException("The session ended before the requested bytes arrived.");
            offset += read;
        }
    }
}