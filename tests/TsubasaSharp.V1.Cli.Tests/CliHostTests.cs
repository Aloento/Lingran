using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.ClientHost.Tests;

namespace TsubasaSharp.V1.Cli.Tests;

public sealed class CliHostTests
{
    [Fact]
    public void Policy_bridge_probes_the_nonfirst_default_pool_and_selects_a_member()
    {
        JsonObject document = CliTestConfig.TwoNodes();
        document["policy"]!["defaultPool"] = "secondary";
        ClientHostConfigResult config = ClientHostConfigLoader.Parse(document.ToJsonString());
        Assert.True(config.IsValid, string.Join(" | ", config.Diagnostics));

        CliPolicyBuild build = CliPolicyBridge.Build(config.GetPlanOrThrow());

        Assert.True(build.IsValid, string.Join(" | ", build.Errors));
        Assert.Equal("secondary", build.Probe?.Exit?.PoolId);
        Assert.Equal("edge-b", build.Probe?.Exit?.SelectedNodeId);
    }

    [Fact]
    public async Task Serve_host_accepts_socks5_and_http_connect_through_client_host_then_stops()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        using var error = new StringWriter(CultureInfo.InvariantCulture);

        Task<int> serveTask = CliCommandLine.ServeHostAsync(build.Host, output, error, lifetime.Token);
        bool running = await ClientHostTestData.WaitUntilAsync(
            () => build.Host.Status.State == ClientHostState.Running, TimeSpan.FromSeconds(10));
        Assert.True(running, "The client host did not reach the Running state.");
        Assert.Equal(build.Port, build.Host.Status.LocalProxyEndPoint?.Port);

        byte[] payload = ClientHostWireClient.CreatePayload(8193);
        (TcpClient socksClient, byte socksReply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: lifetime.Token);
        using (socksClient)
        {
            Assert.Equal(0, socksReply);
            NetworkStream stream = socksClient.GetStream();
            await stream.WriteAsync(payload, lifetime.Token);
            byte[] echoed = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echoed, lifetime.Token);
            Assert.Equal(payload, echoed);
        }
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.EchoedBytes >= payload.Length, TimeSpan.FromSeconds(3)));

        byte[] secondPayload = ClientHostWireClient.CreatePayload(6000);
        string authority = ClientHostTestData.TestDestination + ":" + ClientHostTestData.TestDestinationPort;
        (TcpClient httpClient, string header) = await ClientHostWireClient.HttpConnectAsync(
            build.Port, authority, lifetime.Token);
        using (httpClient)
        {
            Assert.StartsWith("HTTP/1.1 200 Connection Established\r\n", header);
            NetworkStream stream = httpClient.GetStream();
            await stream.WriteAsync(secondPayload, lifetime.Token);
            httpClient.Client.Shutdown(SocketShutdown.Send);
            byte[] echoed = await ClientHostWireClient.ReadToEndAsync(stream, lifetime.Token);
            Assert.Equal(secondPayload, echoed);
        }
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.EchoedBytes >= payload.Length + secondPayload.Length, TimeSpan.FromSeconds(3)));
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Host.Status.ActiveConnections == 0, TimeSpan.FromSeconds(5)));
        Assert.False(serveTask.IsCompleted);

        lifetime.Cancel();
        using var stopTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        int exitCode = await serveTask.WaitAsync(stopTimeout.Token);

        Assert.Equal(0, exitCode);
        string stdout = output.ToString();
        string stderr = error.ToString();
        Assert.Contains("run: starting", stdout);
        Assert.Contains("run: listening on 127.0.0.1:" + build.Port.ToString(CultureInfo.InvariantCulture), stdout);
        Assert.Contains("exit: edge-a state=Connected carrier=T1TlsHttp2", stdout);
        Assert.Contains("run: stopping", stdout);
        Assert.Contains("run: stopped", stdout);
        Assert.Equal("", stderr);
        Assert.Equal(ClientHostState.Stopped, build.Host.Status.State);
        Assert.Equal(0, build.Host.Status.ActiveConnections);
        Assert.Equal(0, build.Secrets.Count);
        Assert.Empty(build.Factory.ServerErrors);
        ClientHostTestData.AssertLoopbackPortAvailable(build.Port);
    }

    [Fact]
    public async Task Serve_host_reports_a_gate_failure_without_claiming_the_listener_is_up()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        build.Gate.Failure = new InvalidOperationException("synthetic gate failure sentinel");
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        using var error = new StringWriter(CultureInfo.InvariantCulture);

        int exitCode = await CliCommandLine.ServeHostAsync(
            build.Host, output, error, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(15));

        Assert.Equal(1, exitCode);
        string stdout = output.ToString();
        string stderr = error.ToString();
        Assert.Contains("run: starting", stdout);
        Assert.DoesNotContain("run: listening", stdout);
        Assert.Contains("error: client_host.authentication_or_security_fault [$]", stderr);
        Assert.Contains("run: rejected", stderr);
        Assert.DoesNotContain("synthetic gate failure sentinel", stdout + stderr);
        Assert.Equal(ClientHostState.Faulted, build.Host.Status.State);
        Assert.Null(build.Host.Status.LocalProxyEndPoint);
        ClientHostTestData.AssertLoopbackPortAvailable(build.Port);
    }
}
