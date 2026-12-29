using System.Net.Sockets;
using System.Text;
using TsubasaSharp.Exit;

namespace TsubasaSharp.EndToEnd.Tests;

/// <summary>
/// Compiled-CLI evidence for the operator HTTP/2 stream-window opt-in. The 32 MiB arm can
/// only connect if the CLI entry raised the .NET flow-control ceiling before the handler was
/// constructed and also selected the 32 MiB InitialHttp2StreamWindowSize; the default and
/// explicit 16 MiB arms prove the original path still completes the real TLS 1.3 exchange.
/// </summary>
public sealed partial class CliEndToEndTests
{
    [Tls13PlatformFact]
    public Task Compiled_cli_default_http2_stream_window_echoes_over_real_tls13_http2() =>
        RunHttp2StreamWindowEchoAsync([]);

    [Tls13PlatformFact]
    public Task Compiled_cli_explicit_16_mib_http2_stream_window_echoes_over_real_tls13_http2() =>
        RunHttp2StreamWindowEchoAsync(["--http2-stream-window-mib", "16"]);

    [Tls13PlatformFact]
    public Task Compiled_cli_explicit_32_mib_http2_stream_window_echoes_over_real_tls13_http2() =>
        RunHttp2StreamWindowEchoAsync(["--http2-stream-window-mib", "32"]);

    [Fact]
    public async Task Compiled_cli_rejects_invalid_http2_stream_window_value_before_reading_config_or_listening()
    {
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;
        string missingConfig = Path.Combine(workspace.Root, "missing-client.json");
        await using CliChildProcess child = CliChildProcess.Start(
            missingConfig, additionalArguments: ["--http2-stream-window-mib", "33"]);

        int exitCode = await child.WaitForExitAsync(NetworkTimeout, cancellationToken);

        Assert.Equal(2, exitCode);
        Assert.Equal("", child.StandardOutput);
        Assert.Contains("error: --http2-stream-window-mib must be 16 or 32.", child.StandardError);
        Assert.Contains("Usage:", child.StandardError);
        Assert.DoesNotContain("run: starting", child.StandardOutput + child.StandardError);
        Assert.DoesNotContain("run: listening on", child.StandardOutput + child.StandardError);
        Assert.DoesNotContain("client_host.config_file_unreadable", child.StandardOutput + child.StandardError);
    }

    private async Task RunHttp2StreamWindowEchoAsync(string[] additionalArguments)
    {
        await using CliEndToEndServer server = await CliEndToEndServer.StartAsync();
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        int proxyPort = ReserveLoopbackPort();
        string configPath = workspace.WriteText("client.json",
            CreateClientConfiguration(proxyPort, server.ServerPort, "environment", EnvironmentTokenName).ToJsonString());
        string trustRootPath = workspace.WriteText("trust.pem", server.TrustRoot.ExportCertificatePem() + Environment.NewLine);
        var childEnvironment = new Dictionary<string, string> { [EnvironmentTokenName] = server.Token };
        await using CliChildProcess child = CliChildProcess.Start(
            configPath, trustRootPath, environment: childEnvironment, additionalArguments: additionalArguments);

        int announcedPort = await child.WaitForListeningAsync(NetworkTimeout, cancellationToken);
        Assert.Equal(proxyPort, announcedPort);
        Assert.False(child.HasExited, "The compiled CLI exited after announcing the loopback listener.");

        byte[] payload = EndToEndWireClient.CreatePayload(4097);
        (TcpClient client, byte reply) = await EndToEndWireClient.Socks5Async(
            proxyPort, TcpExitEndToEndHost.RoutedDestination, server.UpstreamPort, cancellationToken);
        using (client)
        {
            Assert.Equal(0, reply);
            NetworkStream stream = client.GetStream();
            byte[] banner = new byte[LoopbackEchoServer.Banner.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, banner, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Banner, Encoding.ASCII.GetString(banner));
            await TestWait.AssertEventuallyAsync(
                () => server.Connector.Calls == 1,
                "The HTTP/2 exit connector was not reached by the compiled CLI flow.",
                cancellationToken: cancellationToken);
            TcpExitRequest request = Assert.Single(server.Connector.Requests);
            Assert.Equal(TcpExitEndToEndHost.RoutedDestination, request.DestinationAddress);
            Assert.Equal(server.UpstreamPort, request.DestinationPort);

            Task write = stream.WriteAsync(payload, cancellationToken).AsTask();
            byte[] echoed = new byte[payload.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            await write;
            Assert.Equal(payload, echoed);

            EndToEndWireClient.ShutdownSend(client);
            byte[] tail = await EndToEndWireClient.ReadToEndAsync(stream, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Tail, Encoding.ASCII.GetString(tail));
        }

        await TestWait.AssertEventuallyAsync(
            () => server.Upstream.ReceivedBytes == payload.Length,
            "The loopback upstream did not receive exactly the bytes sent through the compiled CLI.",
            cancellationToken: cancellationToken);
        Assert.Equal(1, server.Upstream.AcceptedConnections);
        Assert.Null(server.Upstream.UnexpectedError);
        AssertTokenNotLeaked(child, server.Token);

        int exitCode = await child.StopAsync(TimeSpan.FromSeconds(20));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(0, exitCode);
            Assert.Contains("run: stopping", child.StandardOutput);
            Assert.Contains("run: stopped", child.StandardOutput);
        }
        Assert.Contains("exit: edge-a state=Connected carrier=T1TlsHttp2", child.StandardOutput);
        AssertTokenNotLeaked(child, server.Token);
    }
}
