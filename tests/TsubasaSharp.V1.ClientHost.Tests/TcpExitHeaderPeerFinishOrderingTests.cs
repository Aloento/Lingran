using System.Net;
using System.Net.Sockets;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.V1.Exit;

namespace TsubasaSharp.V1.ClientHost.Tests;

public sealed class TcpExitHeaderPeerFinishOrderingTests
{
    [Fact]
    public async Task Exit_status_delivered_after_the_peer_finish_is_not_treated_as_a_truncated_status()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;
        build.Factory.ExitStatus = TcpExitStatus.Denied;
        build.Factory.ExitStatusGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        int armed = 0;
        uint exitFlowId = 0;
        byte[]? held = null;
        TaskCompletionSource released = new(TaskCreationOptions.RunContinuationsAsynchronously);

        build.Factory.ConfigureClientConnection = client =>
        {
            TestOnlyCarrierConnection server = client.Peer!;
            server.InterceptDelivery = packet =>
            {
                if (Volatile.Read(ref armed) == 0)
                    return true;
                // The reliable TS1 flow delivers the FINISH marker before the unit carrying the two status bytes.
                DecodedPacket decoded = PacketCodec.Decode(packet.Span, server.Mps);
                if (!decoded.IsOk)
                    return true;
                if (held is null)
                {
                    foreach (Ts1Record record in decoded.Records)
                    {
                        if (record is DataReliableRecord data && data.FlowId == exitFlowId)
                        {
                            held = packet.ToArray();
                            _ = ReleaseAfterFinishAsync(server, () => released.Task, packet: held);
                            return false;
                        }
                    }
                    return true;
                }
                foreach (Ts1Record record in decoded.Records)
                {
                    if (record is FlowFinishRecord finish && finish.FlowId == exitFlowId)
                        released.TrySetResult();
                }
                return true;
            };
        };

        await build.Host.StartAsync();

        Task<(TcpClient Client, byte Reply)> socks = ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: cancellationToken);

        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.LastExitRequest is not null, TimeSpan.FromSeconds(5)));
        exitFlowId = build.Factory.LastAcceptedFlow!.FlowId;
        Volatile.Write(ref armed, 1);
        build.Factory.ExitStatusGate.SetResult();

        (TcpClient client, byte reply) = await socks;
        using (client)
        {
            if (reply != 2)
                Assert.Fail("Expected SOCKS5 reply 2 for Denied, but got " + reply
                    + ". ClientHost diagnostic: " + (build.Host.LastTcpDispatchDiagnostic ?? "<none>"));
        }

        Assert.NotNull(held);
        Assert.True(released.Task.IsCompleted, "The held FLOW_FINISH was not delivered.");
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.LastAcceptedFlow is { IsClosed: true }, TimeSpan.FromSeconds(5)));
        Assert.Empty(build.Factory.ServerErrors);
    }

    private static async Task ReleaseAfterFinishAsync(
        TestOnlyCarrierConnection server, Func<Task> finishDelivered, byte[] packet)
    {
        await finishDelivered().ConfigureAwait(false);
        await Task.Delay(200).ConfigureAwait(false);
        server.Deliver(packet);
    }
}
