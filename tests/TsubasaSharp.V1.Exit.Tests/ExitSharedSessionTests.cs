using System.Net;
using System.Text;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit.Tests;

public sealed class ExitSharedSessionTests
{
    private static readonly TcpExitServiceOptions FastTcpOptions = new()
    {
        CleanupTimeout = TimeSpan.FromSeconds(2),
        PollInterval = TimeSpan.FromMilliseconds(2),
    };

    [Fact]
    public async Task Pending_tcp_and_udp_flows_are_routed_to_their_own_services_without_stealing_or_refusal()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create(new Ts1SessionOptions
        {
            PingIdleMs = 600_000,
            PingTimeoutMs = 600_000,
            AcceptTimeoutMs = 30_000,
        });
        var tcpAuthorizer = new RecordingTcpExitAuthorizer
        {
            Policy = static (_, _) => ValueTask.FromResult(true),
        };
        var udpAuthorizer = new RecordingUdpExitAuthorizer
        {
            Policy = static (_, _) => ValueTask.FromResult(true),
        };
        var holding = new HoldingExitConnection();
        var tcpConnector = new FakeTcpExitConnector
        {
            Handler = (_, _) => ValueTask.FromResult<ITcpExitConnection>(holding),
        };
        var udpConnection = new FakeUdpExitConnection();
        var udpConnector = new FakeUdpExitConnector
        {
            Handler = (_, _) => ValueTask.FromResult<IUdpExitConnection>(udpConnection),
        };
        UdpExitServiceOptions udpOptions = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.IdleTimeout = TimeSpan.FromSeconds(30);
            builder.MaxFlowLifetime = TimeSpan.FromSeconds(30);
        });

        // Construct both services before opening either flow. No RunAsync is active yet, so
        // both pending flow kinds exist together before either service can accept anything.
        var tcpService = new TcpExitService(pair.ServerSession, tcpAuthorizer, tcpConnector, FastTcpOptions);
        var udpService = new UdpExitService(pair.ServerSession, udpAuthorizer, udpConnector, udpOptions);
        using var lifetime = new CancellationTokenSource();
        Task? tcpRun = null;
        Task? udpRun = null;
        Exception? cleanupFailure = null;
        try
        {
            // Both FLOW_OPEN records reach the responder before either service starts. These two
            // flows are therefore pending at the same time when the services begin accepting.
            Ts1Flow tcpFlow = await pair.ClientSession.OpenReliableBytesAsync(cancellationToken: ct);
            Ts1Flow udpFlow = await pair.ClientSession.OpenUnreliableMessagesAsync(
                receiveParameters: new FlowReceiveParameters(0, 0, 0, 0, 65536, 60_000),
                cancellationToken: ct);
            var tcpReader = new FlowReader(tcpFlow);
            tcpRun = tcpService.RunAsync(lifetime.Token);
            udpRun = udpService.RunAsync(lifetime.Token);
            await Task.WhenAll(tcpFlow.WaitUntilEstablishedAsync(ct), udpFlow.WaitUntilEstablishedAsync(ct));

            var tcpRequest = new TcpExitRequest(IPAddress.Parse("203.0.113.10"), 443);
            var udpRequest = new UdpExitRequest(IPAddress.Parse("203.0.113.11"), 5353);
            await FlowTestHelpers.WriteAllAsync(tcpFlow, TcpExitProtocol.EncodeRequest(tcpRequest), ct);
            await UdpExitTestHelpers.SendAsync(udpFlow, UdpExitProtocol.EncodeOpen(udpRequest), ct);
            TcpExitStatus tcpStatus = await FlowTestHelpers.ReadStatusAsync(tcpReader, ct);
            var udpStatus = Assert.IsType<UdpExitServerMessage.StatusMessage>(
                await UdpExitTestHelpers.ReceiveServerMessageAsync(udpFlow, ct));
            Assert.Equal(TcpExitStatus.Success, tcpStatus);
            Assert.Equal(UdpExitStatus.Success, udpStatus.Status);
            Assert.Single(tcpAuthorizer.Calls);
            Assert.Single(udpAuthorizer.CallList);
            Assert.Equal(1, tcpConnector.Calls);
            Assert.Equal(1, udpConnector.Calls);
            Assert.Equal(tcpRequest, Assert.Single(tcpConnector.Requests));
            Assert.Equal(udpRequest, Assert.Single(udpConnector.Requests));
            Assert.Equal(1L, tcpService.Statistics.AcceptedFlows);
            Assert.Equal(1L, udpService.Statistics.AcceptedFlows);
            Assert.Equal(0L, tcpService.Statistics.RefusedFlows);
            Assert.Equal(0L, udpService.Statistics.RefusedFlows);
            Assert.Equal(0L, udpService.Statistics.RejectedFlows);
            Assert.Equal(1, tcpService.Statistics.ActiveFlows);
            Assert.Equal(1, udpService.Statistics.ActiveFlows);

            byte[] tcpPayload = Encoding.ASCII.GetBytes("tcp-flow-still-alive");
            byte[] udpPayload = Encoding.ASCII.GetBytes("udp-flow-still-alive");
            await FlowTestHelpers.WriteAllAsync(tcpFlow, tcpPayload, ct);
            await UdpExitTestHelpers.SendAsync(udpFlow, UdpExitProtocol.EncodeData(udpPayload), ct);
            await UdpExitTestHelpers.WaitUntilAsync(
                () => holding.WrittenBytes == tcpPayload.Length && udpConnection.Sent.Count == 1,
                "The TCP and UDP services did not both deliver their own flow payload.",
                ct);
            Assert.Equal(udpPayload, Assert.Single(udpConnection.Sent));

            byte[] udpReply = Encoding.ASCII.GetBytes("udp-reply-after-tcp-send");
            udpConnection.Enqueue(udpReply);
            var replyMessage = Assert.IsType<UdpExitServerMessage.Data>(
                await UdpExitTestHelpers.ReceiveServerMessageAsync(udpFlow, ct));
            Assert.Equal(udpReply, replyMessage.Payload.ToArray());

            // Resetting the reliable TCP flow must not close or reset the unrelated UDP flow.
            await tcpFlow.ResetAsync(Ts1ErrorCode.Cancelled, ct);
            await tcpFlow.WaitUntilClosedAsync(ct);
            await FlowTestHelpers.AssertEventuallyAsync(
                () => tcpService.Statistics.CompletedFlows == 1 && tcpService.Statistics.ActiveFlows == 0,
                "The TCP exit service did not reap its flow after RESET.");
            Assert.True(holding.IsDisposed);
            Assert.Equal(1, udpService.Statistics.ActiveFlows);
            byte[] afterTcpClose = Encoding.ASCII.GetBytes("udp-after-tcp-close");
            await UdpExitTestHelpers.SendAsync(udpFlow, UdpExitProtocol.EncodeData(afterTcpClose), ct);
            await UdpExitTestHelpers.WaitUntilAsync(
                () => udpConnection.Sent.Count == 2,
                "The UDP flow stopped relaying after the TCP flow closed.",
                ct);
            Assert.Equal(afterTcpClose, udpConnection.Sent[1]);

            await UdpExitTestHelpers.SendAsync(udpFlow, UdpExitProtocol.EncodeClose(), ct);
            await udpFlow.FinishAsync(ct);
            await UdpExitTestHelpers.WaitClosedAsync(udpFlow, ct);
            await UdpExitTestHelpers.WaitUntilAsync(
                () => udpService.Statistics.CompletedFlows == 1 && udpService.Statistics.ActiveFlows == 0,
                "The UDP exit service did not reap its flow after CLOSE and FIN.",
                ct);
            Assert.True(udpConnection.IsDisposed);
            Assert.Equal(0, udpConnection.ActiveReceiveCalls);
            Assert.Equal(0L, tcpService.Statistics.RefusedFlows);
            Assert.Equal(0L, udpService.Statistics.RefusedFlows);
            Assert.Equal(0L, udpService.Statistics.RejectedFlows);
            Assert.Null(tcpService.LastError);
            Assert.Null(udpService.LastError);
        }
        finally
        {
            lifetime.Cancel();
            try
            {
                if (tcpRun is not null)
                {
                    try
                    {
                        await tcpRun.WaitAsync(TimeSpan.FromSeconds(5));
                    }
                    catch (OperationCanceledException)
                    {
                    }
                }
                if (udpRun is not null)
                {
                    try
                    {
                        await udpRun.WaitAsync(TimeSpan.FromSeconds(5));
                    }
                    catch (OperationCanceledException)
                    {
                    }
                }
            }
            catch (Exception exception)
            {
                cleanupFailure = exception;
            }
            try
            {
                await tcpService.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
                await udpService.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            }
            finally
            {
                await pair.DisposeAsync();
            }
        }
        if (cleanupFailure is not null)
            throw new InvalidOperationException("The shared exit services failed during teardown.", cleanupFailure);
    }
}
