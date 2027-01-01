using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.StreamCore.Security;

namespace Lingran.TlsTcp.Tests;

public sealed class TlsTcpEndToEndTests
{
    private static readonly byte[] Request = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Parse("127.0.0.1"), 8080));

    private static bool PlatformTls13Available => !RuntimeInformation.IsOSPlatform(OSPlatform.Windows) || Environment.OSVersion.Version.Build >= 20348;

    [Fact]
    public async Task Session_admits_bearer_token_and_relays_large_flow_with_half_close()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance, flowWindow: 32 * 1024);
        var session = T1TestData.Session(server, cert, PassthroughStreamFactory.Instance, flowWindow: 32 * 1024);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try
        {
            await session.StartAsync(timeout.Token);
            Assert.Equal(ClientRuntimeState.Connected, session.State);
            Assert.Equal(ClientCarrierKind.TlsTcp, session.CarrierKind);
            await using IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token);
            byte[] payload = T1TestData.Payload(300 * 1024, 3);
            Task write = Task.Run(async () =>
            {
                await T1TestData.WriteAllFlowAsync(flow, payload, timeout.Token);
                await flow.CompleteWritesAsync(timeout.Token);
            }, timeout.Token);
            byte[] echoed;
            try { echoed = await T1TestData.ReadToEndFlowAsync(flow, timeout.Token); }
            catch (OperationCanceledException) { throw new Xunit.Sdk.XunitException($"read timed out: state={session.State} stats={server.Server.GetStats()} connectorDisposed={server.Connector.Disposed}"); }
            await write;
            if (!echoed.AsSpan().SequenceEqual(payload))
            {
                int diff = 0; while (diff < Math.Min(echoed.Length, payload.Length) && echoed[diff] == payload[diff]) diff++;
                int shift = int.MinValue;
                for (int d = -8192; d <= 8192; d++)
                {
                    if (d == 0 || diff + d < 0 || diff + d + 32 > payload.Length) continue;
                    if (echoed.AsSpan(diff, 32).SequenceEqual(payload.AsSpan(diff + d, 32))) { shift = d; break; }
                }
                throw new Xunit.Sdk.XunitException($"echo mismatch: echoed={echoed.Length} expected={payload.Length} diff={diff} shift={shift} stats={server.Server.GetStats()}");
            }
            TlsTcpServerStats stats = server.Server.GetStats();
            Assert.True(stats.AcceptedSessions >= 1);
            Assert.True(stats.FlowsOpened >= 1);
            Assert.True(stats.BytesToExit >= payload.Length);
            Assert.True(stats.BytesToClient >= payload.Length);
            Assert.True(server.Connector.Calls >= 1);
            Assert.True(server.Authorizer.Calls >= 1);
            Assert.True(await T1TestData.WaitUntilAsync(() => server.Connector.Disposed >= 1, TimeSpan.FromSeconds(5)));
        }
        finally
        {
            await session.CloseAsync();
        }
    }

    [Fact]
    public async Task Session_rejects_wrong_bearer_token_and_never_connects_exit()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance);
        var session = new TlsTcpExitSession(T1TestData.NodeId, new Uri($"https://localhost:{server.EndPoint.Port}"), "localhost",
            Ts1Credential.FromToken(T1TestData.NodeId, T1TestData.RandomInvalidToken()),
            T1TestData.ClientOptions(cert, PassthroughStreamFactory.Instance));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            await session.StartAsync(timeout.Token);
            Assert.Equal(ClientRuntimeState.Faulted, session.State);
            Assert.False(await T1TestData.WaitUntilAsync(() => server.Connector.Calls > 0, TimeSpan.FromMilliseconds(200)));
            Assert.True(await T1TestData.WaitUntilAsync(() => server.Server.GetStats().AdmissionFailures >= 1, TimeSpan.FromSeconds(5)));
        }
        finally
        {
            await session.CloseAsync();
        }
    }

    [Fact]
    public async Task Session_denied_target_is_rejected_and_flow_cancel_disposes_exit_connection()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var deny = new TestAuthorizer();
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance, authorizer: deny);
        var session = T1TestData.Session(server, cert, PassthroughStreamFactory.Instance);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            await session.StartAsync(timeout.Token);
            deny.Handler = static (_, _) => ValueTask.FromResult(false);
            EntryFlowDispatchException denied = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            {
                await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token);
            });
            Assert.Equal(EntryFlowFailure.Denied, denied.Failure);
            Assert.IsType<TlsTcpOpenRejectedException>(denied.InnerException);
            Assert.Equal(0, server.Connector.Calls);
            deny.Handler = static (_, _) => ValueTask.FromResult(true);
            IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token);
            await T1TestData.WriteAllFlowAsync(flow, "cancel-me"u8.ToArray(), timeout.Token);
            Assert.Equal("cancel-me", System.Text.Encoding.ASCII.GetString(await T1TestData.ReadExactlyFlowAsync(flow, 9, timeout.Token)));
            await flow.DisposeAsync();
            Assert.True(await T1TestData.WaitUntilAsync(() => server.Connector.Disposed >= 1, TimeSpan.FromSeconds(5)));
            Assert.True(server.Server.GetStats().FlowsRefused >= 1);
        }
        finally
        {
            await session.CloseAsync();
        }
    }

    [Fact]
    public async Task Server_enforces_global_flow_limit_across_sessions()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance, maxFlows: 1);
        var first = T1TestData.Session(server, cert, PassthroughStreamFactory.Instance);
        var second = T1TestData.Session(server, cert, PassthroughStreamFactory.Instance);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            await first.StartAsync(timeout.Token);
            await second.StartAsync(timeout.Token);
            await using IEntryTcpFlow a = await first.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token);
            EntryFlowDispatchException rejected = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            {
                await second.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token);
            });
            Assert.Equal(EntryFlowFailure.Unavailable, rejected.Failure);
            Assert.Equal(TcpExitStatus.LimitExceeded, Assert.IsType<TlsTcpOpenRejectedException>(rejected.InnerException).Status);
        }
        finally
        {
            await first.CloseAsync(); await second.CloseAsync();
        }
    }

    [Fact]
    public async Task Real_TLS13_socket_roundtrip_multiplexes_two_flows_and_rejects_bad_credentials()
    {
        if (!T1TestData.PlatformTls13Available) return;
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, T1TestData.RealStreamFactory, flowWindow: 32 * 1024);
        var session = T1TestData.Session(server, cert, T1TestData.RealStreamFactory, flowWindow: 32 * 1024);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        try
        {
            await session.StartAsync(timeout.Token);
            Assert.Equal(ClientRuntimeState.Connected, session.State);
            Task[] flows = Enumerable.Range(0, 2).Select(async i =>
            {
                await using IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token);
                byte[] payload = T1TestData.Payload(220 * 1024 + i * 101, (byte)(10 + i));
                Task write = Task.Run(async () =>
                {
                    await T1TestData.WriteAllFlowAsync(flow, payload, timeout.Token);
                    await flow.CompleteWritesAsync(timeout.Token);
                }, timeout.Token);
                byte[] echoed = await T1TestData.ReadToEndFlowAsync(flow, timeout.Token);
                await write;
                Assert.Equal(payload, echoed);
            }).ToArray();
            await Task.WhenAll(flows);

            var badToken = new TlsTcpExitSession(T1TestData.NodeId, new Uri($"https://localhost:{server.EndPoint.Port}"), "localhost",
                Ts1Credential.FromToken(T1TestData.NodeId, T1TestData.RandomInvalidToken()),
                T1TestData.ClientOptions(cert, T1TestData.RealStreamFactory));
            await badToken.StartAsync(timeout.Token);
            Assert.Equal(ClientRuntimeState.Faulted, badToken.State);
            await badToken.CloseAsync();
            await session.CloseAsync();
            var wrongHost = new TlsTcpExitSession(T1TestData.NodeId, new Uri($"https://localhost:{server.EndPoint.Port}"), "wrong.example",
                Ts1Credential.FromToken(T1TestData.NodeId, server.Token),
                T1TestData.ClientOptions(cert, T1TestData.RealStreamFactory));
            await wrongHost.StartAsync(timeout.Token);
            Assert.Equal(ClientRuntimeState.Faulted, wrongHost.State);
            await wrongHost.CloseAsync();
        }
        finally
        {
            await session.CloseAsync();
        }
    }
}
