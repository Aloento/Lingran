using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Policy;

namespace Lingran.ClientHost.Tests;

public sealed class ClientHostTrafficMetricsTests
{
    [Fact]
    public async Task NewHost_ReportsZeroTrafficWithConfiguredNodes()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();

        ClientHostTrafficSnapshot snapshot = build.Host.CaptureTraffic();

        Assert.Equal(0, snapshot.UploadedBytes);
        Assert.Equal(0, snapshot.DownloadedBytes);
        Assert.Equal(0, snapshot.ActiveFlows);
        Assert.Equal(0, snapshot.TotalConnections);
        ClientHostNodeTraffic node = Assert.Single(snapshot.Nodes);
        Assert.Equal(ClientHostTestData.NodeId, node.NodeId);
        Assert.Equal(0, node.UploadedBytes);
        Assert.Equal(0, node.DownloadedBytes);
        Assert.Equal(0, node.ActiveFlows);
        Assert.Equal(0, node.TotalConnections);
    }

    [Fact]
    public async Task EntryRelay_CountsEchoedPayloadAndReleasesActiveFlowOnClose()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;
        byte[] payload = ClientHostWireClient.CreatePayload(8193);

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: cancellationToken);
        using (client)
        {
            Assert.Equal(0, reply);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(payload, cancellationToken);
            byte[] echoed = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            Assert.Equal(payload, echoed);

            bool counted = await ClientHostTestData.WaitUntilAsync(() =>
            {
                ClientHostTrafficSnapshot current = build.Host.CaptureTraffic();
                return current.UploadedBytes == payload.Length && current.DownloadedBytes == payload.Length;
            }, TimeSpan.FromSeconds(5));
            Assert.True(counted, "Traffic counters did not reach the echoed payload size.");
            ClientHostTrafficSnapshot active = build.Host.CaptureTraffic();
            Assert.Equal(1, active.ActiveFlows);
            Assert.Equal(1, active.TotalConnections);
            ClientHostNodeTraffic activeNode = Assert.Single(active.Nodes);
            Assert.Equal(payload.Length, activeNode.UploadedBytes);
            Assert.Equal(payload.Length, activeNode.DownloadedBytes);
            Assert.Equal(1, activeNode.ActiveFlows);
            Assert.Equal(1, activeNode.TotalConnections);
        }

        bool closed = await ClientHostTestData.WaitUntilAsync(
            () => build.Host.CaptureTraffic().ActiveFlows == 0, TimeSpan.FromSeconds(5));
        Assert.True(closed, "The active flow was not released after the client closed.");
        ClientHostTrafficSnapshot finished = build.Host.CaptureTraffic();
        Assert.Equal(0, finished.ActiveFlows);
        Assert.Equal(1, finished.TotalConnections);
        Assert.Equal(payload.Length, finished.UploadedBytes);
        Assert.Equal(payload.Length, finished.DownloadedBytes);
    }

    [Fact]
    public async Task FailedFlowOpen_DoesNotCountBytesOrConnections()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        build.Factory.ExitStatus = TcpExitStatus.Denied;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: timeout.Token);
        using (client)
            Assert.Equal(2, reply);

        ClientHostTrafficSnapshot snapshot = build.Host.CaptureTraffic();
        Assert.Equal(0, snapshot.UploadedBytes);
        Assert.Equal(0, snapshot.DownloadedBytes);
        Assert.Equal(0, snapshot.ActiveFlows);
        Assert.Equal(0, snapshot.TotalConnections);
        ClientHostNodeTraffic node = Assert.Single(snapshot.Nodes);
        Assert.Equal(0, node.ActiveFlows);
        Assert.Equal(0, node.TotalConnections);
    }

    [Fact]
    public async Task DirectDispatch_CountsDirectionalBytesAndDisposeIsIdempotent()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;

        IEntryTcpFlow flow = await build.Host.DispatchTunTcpAsync(
            new IPEndPoint(IPAddress.Loopback, 50000),
            new IPEndPoint(IPAddress.Parse(ClientHostTestData.TestDestination), ClientHostTestData.TestDestinationPort),
            cancellationToken);
        byte[] payload = ClientHostWireClient.CreatePayload(1234);
        await flow.WriteAsync(payload, cancellationToken);
        byte[] echoed = new byte[payload.Length];
        int read = await flow.ReadAsync(echoed, cancellationToken);
        Assert.Equal(payload.Length, read);
        Assert.Equal(payload, echoed.AsSpan(0, read).ToArray());

        ClientHostTrafficSnapshot active = build.Host.CaptureTraffic();
        Assert.Equal(payload.Length, active.UploadedBytes);
        Assert.Equal(payload.Length, active.DownloadedBytes);
        Assert.Equal(1, active.ActiveFlows);
        Assert.Equal(1, active.TotalConnections);

        await flow.DisposeAsync();
        await flow.DisposeAsync();
        ClientHostTrafficSnapshot disposed = build.Host.CaptureTraffic();
        Assert.Equal(0, disposed.ActiveFlows);
        Assert.Equal(1, disposed.TotalConnections);
        Assert.Equal(payload.Length, disposed.UploadedBytes);
        Assert.Equal(payload.Length, disposed.DownloadedBytes);
    }

    [Fact]
    public async Task ConcurrentFlows_AreCountedAtomically()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken cancellationToken = timeout.Token;
        const int flowCount = 6;
        var clients = new TcpClient[flowCount];
        var payloads = new byte[flowCount][];
        long expectedBytes = 0;
        try
        {
            for (int index = 0; index < flowCount; index++)
            {
                (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
                    build.Port,
                    IPAddress.Parse(ClientHostTestData.TestDestination),
                    destinationPort: ClientHostTestData.TestDestinationPort,
                    cancellationToken: cancellationToken);
                Assert.Equal(0, reply);
                clients[index] = client;
                payloads[index] = ClientHostWireClient.CreatePayload(4096 + index * 777);
                expectedBytes += payloads[index].Length;
            }

            bool opened = await ClientHostTestData.WaitUntilAsync(
                () => build.Host.CaptureTraffic().ActiveFlows == flowCount, TimeSpan.FromSeconds(5));
            Assert.True(opened, "All concurrent flows were not tracked as active.");

            await Task.WhenAll(Enumerable.Range(0, flowCount).Select(async index =>
            {
                NetworkStream stream = clients[index].GetStream();
                await stream.WriteAsync(payloads[index], cancellationToken);
                byte[] echoed = new byte[payloads[index].Length];
                await ClientHostWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
                Assert.Equal(payloads[index], echoed);
            }));

            bool counted = await ClientHostTestData.WaitUntilAsync(() =>
            {
                ClientHostTrafficSnapshot current = build.Host.CaptureTraffic();
                return current.ActiveFlows == flowCount
                    && current.TotalConnections == flowCount
                    && current.UploadedBytes == expectedBytes
                    && current.DownloadedBytes == expectedBytes;
            }, TimeSpan.FromSeconds(5));
            Assert.True(counted, "Concurrent traffic totals did not match the echoed payloads.");
            ClientHostTrafficSnapshot snapshot = build.Host.CaptureTraffic();
            Assert.Equal(expectedBytes, snapshot.UploadedBytes);
            Assert.Equal(expectedBytes, snapshot.DownloadedBytes);
            Assert.Equal(flowCount, snapshot.ActiveFlows);
            Assert.Equal(flowCount, snapshot.TotalConnections);
        }
        finally
        {
            foreach (TcpClient? client in clients)
                client?.Dispose();
        }

        bool closed = await ClientHostTestData.WaitUntilAsync(
            () => build.Host.CaptureTraffic().ActiveFlows == 0, TimeSpan.FromSeconds(5));
        Assert.True(closed, "Active flows were not released after all clients closed.");
        ClientHostTrafficSnapshot finished = build.Host.CaptureTraffic();
        Assert.Equal(flowCount, finished.TotalConnections);
        Assert.Equal(expectedBytes, finished.UploadedBytes);
        Assert.Equal(expectedBytes, finished.DownloadedBytes);
    }

    [Fact]
    public async Task SwitchingNodes_AttributesEachFlowToItsSelectedNodeWithoutMigratingOpenFlows()
    {
        var built = await CreateTwoNodeHostAsync();
        ClientHost host = built.Host;
        try
        {
            await host.StartAsync();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            CancellationToken cancellationToken = timeout.Token;
            byte[] firstPayload = ClientHostWireClient.CreatePayload(3000);
            byte[] secondPayload = ClientHostWireClient.CreatePayload(5000);

            (TcpClient firstClient, byte firstReply) = await ClientHostWireClient.Socks5Async(
                built.Port,
                IPAddress.Parse(ClientHostTestData.TestDestination),
                destinationPort: ClientHostTestData.TestDestinationPort,
                cancellationToken: cancellationToken);
            using (firstClient)
            {
                Assert.Equal(0, firstReply);
                NetworkStream stream = firstClient.GetStream();
                await stream.WriteAsync(firstPayload, cancellationToken);
                byte[] firstEcho = new byte[firstPayload.Length];
                await ClientHostWireClient.ReadExactlyAsync(stream, firstEcho, cancellationToken);
                Assert.Equal(firstPayload, firstEcho);
                Assert.True(await ClientHostTestData.WaitUntilAsync(() =>
                {
                    ClientHostTrafficSnapshot current = host.CaptureTraffic();
                    return current.UploadedBytes == firstPayload.Length && current.DownloadedBytes == firstPayload.Length;
                }, TimeSpan.FromSeconds(5)));

                built.ExitA.Healthy = false;
                (TcpClient secondClient, byte secondReply) = await ClientHostWireClient.Socks5Async(
                    built.Port,
                    IPAddress.Parse(ClientHostTestData.TestDestination),
                    destinationPort: ClientHostTestData.TestDestinationPort,
                    cancellationToken: cancellationToken);
                using (secondClient)
                {
                    Assert.Equal(0, secondReply);
                    NetworkStream secondStream = secondClient.GetStream();
                    await secondStream.WriteAsync(secondPayload, cancellationToken);
                    byte[] secondEcho = new byte[secondPayload.Length];
                    await ClientHostWireClient.ReadExactlyAsync(secondStream, secondEcho, cancellationToken);
                    Assert.Equal(secondPayload, secondEcho);
                    Assert.True(await ClientHostTestData.WaitUntilAsync(() =>
                    {
                        ClientHostTrafficSnapshot current = host.CaptureTraffic();
                        return current.UploadedBytes == firstPayload.Length + secondPayload.Length
                            && current.DownloadedBytes == firstPayload.Length + secondPayload.Length;
                    }, TimeSpan.FromSeconds(5)));

                    ClientHostTrafficSnapshot both = host.CaptureTraffic();
                    Assert.Equal(2, both.ActiveFlows);
                    Assert.Equal(2, both.TotalConnections);
                    ClientHostNodeTraffic nodeA = both.Nodes.Single(node => node.NodeId == "edge-a");
                    ClientHostNodeTraffic nodeB = both.Nodes.Single(node => node.NodeId == "edge-b");
                    Assert.Equal(firstPayload.Length, nodeA.UploadedBytes);
                    Assert.Equal(firstPayload.Length, nodeA.DownloadedBytes);
                    Assert.Equal(1, nodeA.ActiveFlows);
                    Assert.Equal(1, nodeA.TotalConnections);
                    Assert.Equal(secondPayload.Length, nodeB.UploadedBytes);
                    Assert.Equal(secondPayload.Length, nodeB.DownloadedBytes);
                    Assert.Equal(1, nodeB.ActiveFlows);
                    Assert.Equal(1, nodeB.TotalConnections);

                    firstClient.Dispose();
                    Assert.True(await ClientHostTestData.WaitUntilAsync(() =>
                    {
                        ClientHostTrafficSnapshot current = host.CaptureTraffic();
                        return current.Nodes.Single(node => node.NodeId == "edge-a").ActiveFlows == 0;
                    }, TimeSpan.FromSeconds(5)), "The open flow on edge-a was not released after its client closed.");
                    ClientHostTrafficSnapshot afterFirstClose = host.CaptureTraffic();
                    Assert.Equal(1, afterFirstClose.ActiveFlows);
                    Assert.Equal(1, afterFirstClose.Nodes.Single(node => node.NodeId == "edge-b").ActiveFlows);
                    Assert.Equal(firstPayload.Length, afterFirstClose.Nodes.Single(node => node.NodeId == "edge-a").UploadedBytes);
                }
            }
            Assert.True(await ClientHostTestData.WaitUntilAsync(
                () => host.CaptureTraffic().ActiveFlows == 0, TimeSpan.FromSeconds(5)));
            ClientHostTrafficSnapshot finished = host.CaptureTraffic();
            Assert.Equal(2, finished.TotalConnections);
            Assert.Equal(firstPayload.Length + secondPayload.Length, finished.UploadedBytes);
            Assert.Equal(firstPayload.Length + secondPayload.Length, finished.DownloadedBytes);
        }
        finally
        {
            await host.DisposeAsync();
            await built.ExitA.DisposeAsync();
            await built.ExitB.DisposeAsync();
        }
    }

    private static async Task<(ClientHost Host, TestOnlyDirectExit ExitA, TestOnlyDirectExit ExitB, int Port)> CreateTwoNodeHostAsync()
    {
        int port = ClientHostTestData.ReserveLoopbackPort();
        string json = "{\n"
            + "  \"version\": 1,\n"
            + "  \"localProxy\": { \"bind\": \"127.0.0.1\", \"port\": " + port.ToString(CultureInfo.InvariantCulture) + " },\n"
            + "  \"nodes\": [\n"
            + "    { \"id\": \"edge-a\", \"name\": \"Edge A\", \"endpoint\": \"https://edge-a.example.com:8443/lingran\", \"serverName\": \"edge-a.example.com\", \"credential\": { \"kind\": \"environment\", \"name\": \"clienthost_synthetic_reference\" } },\n"
            + "    { \"id\": \"edge-b\", \"name\": \"Edge B\", \"endpoint\": \"https://edge-b.example.com:8443/lingran\", \"serverName\": \"edge-b.example.com\", \"credential\": { \"kind\": \"environment\", \"name\": \"clienthost_synthetic_reference_b\" } }\n"
            + "  ],\n"
            + "  \"pools\": [ { \"id\": \"primary\", \"members\": [\"edge-a\", \"edge-b\"], \"selector\": \"failover\" } ],\n"
            + "  \"policy\": { \"defaultPool\": \"primary\" }\n"
            + "}\n";
        ClientHostPlan plan = ClientHostConfigLoader.Parse(json).GetPlanOrThrow();
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, new TestOnlySecretResolver());
        Assert.True(secretResult.IsValid, string.Join(" | ", secretResult.Diagnostics));
        var exitA = new TestOnlyDirectExit("edge-a");
        var exitB = new TestOnlyDirectExit("edge-b");
        ClientHost host = ClientHost.Create(
            plan,
            CompileTwoNodePolicy(),
            [new ClientHostExit("edge-a", exitA), new ClientHostExit("edge-b", exitB)],
            secretResult.GetSecretsOrThrow(),
            ClientHostTestData.CreateOptions());
        return (host, exitA, exitB, port);
    }

    private static CompiledPolicySnapshot CompileTwoNodePolicy()
    {
        var document = new PolicyDocument
        {
            Id = "clienthost-traffic-two-node",
            Rules = [new PolicyRuleDefinition(PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route-traffic"), "match-all")],
            ExitPools =
            [
                new ExitPoolDefinition("primary",
                [
                    new ExitCandidateDefinition("edge-a"),
                    new ExitCandidateDefinition("edge-b"),
                ]),
            ],
            RoutePolicies = [new RoutePolicyDefinition("route-traffic", "primary", ExitSelector.Failover())],
        };
        PolicyCompilationResult compiled = PolicyCompiler.Compile(document);
        Assert.True(compiled.Succeeded, "Policy compilation failed: " + string.Join(" | ", compiled.Diagnostics));
        return compiled.Snapshot!;
    }
}
