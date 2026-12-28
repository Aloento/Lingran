using TsubasaSharp.TS1;
using Xunit;

namespace TsubasaSharp.Session.Tests;

public sealed class RuntimeInboundBatchTests
{
    [Fact]
    public async Task Queued_inbound_packets_use_bounded_batches_and_preserve_fifo_order_around_operations()
    {
        const int PacketCount = 80;
        const int FirstCount = 10;
        const int BatchLimit = 64;
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic);
        await runtime.StartAsync();

        Ts1Flow clientFlow = await runtime.OpenReliableBytesAsync();
        await SessionTestOps.PumpAsync(runtime, quic);
        Ts1Flow serverFlow = await quic.LatestServerSession.AcceptFlowAsync(clientFlow.FlowId);
        await SessionTestOps.PumpAsync(runtime, quic);
        await clientFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await runtime.PulseAsync();
        await SessionTestOps.PumpAsync(runtime, quic);

        Ts1Session clientSession = runtime.CurrentSession!;
        MemoryCarrierConnection clientConnection = quic.LatestClientConnection;
        MemoryCarrierConnection serverConnection = quic.LatestServerConnection;
        long receivedBefore = clientSession.GetCounter("rx_packets");
        int sendsBefore = serverConnection.SendCount;
        int batchesBefore = clientSession.InboundBatchCount;

        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        clientConnection.SendGate = gate;
        try
        {
            int gateWaitsBefore = clientConnection.SendGateWaits;
            Task<int> blockedWrite = clientFlow.WriteAsync(new byte[] { 0xEE });
            await SessionTestOps.WaitForAsync(() => clientConnection.SendGateWaits > gateWaitsBefore);

            // Hold the client actor in SendPacketAsync so all delivered packets queue in order.
            byte[] expected = new byte[PacketCount];
            for (int i = 0; i < PacketCount; i++) expected[i] = (byte)(i * 7 + 1);

            for (int i = 0; i < FirstCount; i++)
                Assert.Equal(1, await serverFlow.WriteAsync(new[] { expected[i] }));
            Assert.Equal(FirstCount, serverConnection.SendCount - sendsBefore);
            clientConnection.DeliverPendingToObserver();

            // This operation enters the queue after the first packets and before the rest.
            byte[] early = new byte[PacketCount];
            Task<int> earlyRead = clientFlow.ReadAsync(early);

            for (int i = FirstCount; i < PacketCount; i++)
                Assert.Equal(1, await serverFlow.WriteAsync(new[] { expected[i] }));
            Assert.Equal(PacketCount, serverConnection.SendCount - sendsBefore);
            clientConnection.DeliverPendingToObserver();

            gate.TrySetResult(true);
            Assert.Equal(1, await blockedWrite.WaitAsync(TimeSpan.FromSeconds(5)));

            // FIFO ordering is unchanged: the read between the bursts runs before later packets.
            int firstRead = await earlyRead.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(FirstCount, firstRead);
            Assert.Equal(expected[..FirstCount], early[..FirstCount]);

            await SessionTestOps.WaitForAsync(() =>
                clientSession.GetCounter("rx_packets") >= receivedBefore + PacketCount);
            // Bursts of 10, 64 and 6: no burst exceeds the batch limit, and none is lost.
            Assert.Equal(batchesBefore + 3, clientSession.InboundBatchCount);
            Assert.Equal(BatchLimit, clientSession.MaxInboundBatchSize);

            byte[] remaining = new byte[PacketCount - FirstCount];
            int read = 0;
            while (read < remaining.Length)
            {
                int count = await clientFlow.ReadAsync(remaining.AsMemory(read));
                Assert.True(count > 0);
                read += count;
            }
            Assert.Equal(expected[FirstCount..], remaining);

            await runtime.PulseAsync();
            Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
            Assert.Equal(1, runtime.Status.Generation);
            Assert.Equal(1, quic.ConnectCalls);
            Assert.False(clientFlow.IsClosed);
        }
        finally
        {
            gate.TrySetResult(true);
            clientConnection.SendGate = null;
        }
    }
}
