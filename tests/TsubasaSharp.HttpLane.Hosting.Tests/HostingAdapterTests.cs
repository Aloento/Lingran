using TsubasaSharp.TS1;
using TsubasaSharp.Session;

namespace TsubasaSharp.HttpLane.Hosting.Tests;

public sealed class HostingAdapterTests
{
    [Fact]
    public async Task FactoryOverRealH2c_ReportsTruthfulUnknownEvidence_AndAdapterBackpressureIsBoundedAndRecoverable()
    {
        const int mps = 16384;
        const int queueCapacity = 32;
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        int received = 0;
        int serverCloseCallbacks = 0;
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            MaxPacketSize = mps,
            OutboundQueueCapacity = queueCapacity,
            OnLaneStartedAsync = async (lane, _) =>
            {
                lane.PacketReceived += (_, _) => Interlocked.Increment(ref received);
                lane.Closed += (_, closure) =>
                {
                    Interlocked.Increment(ref serverCloseCallbacks);
                    serverClosed.TrySetResult(closure);
                };
                started.TrySetResult(lane);
                // Keep the server from reading the request body while the producer tests the transport window.
                await gate.Task.ConfigureAwait(false);
            },
        });
        await using RawLaneTestHost host = await RawLaneTestHost.StartAsync(server, options =>
        {
            options.Limits.Http2.InitialStreamWindowSize = 64 * 1024;
            options.Limits.Http2.InitialConnectionWindowSize = 64 * 1024;
        });
        var factory = new HttpLaneCarrierFactory(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            MaxPacketSize = mps,
            OutboundQueueCapacity = queueCapacity,
        });
        ITs1CarrierConnection? connection = null;
        try
        {
            connection = await factory.ConnectAsync(new Ts1CarrierConnectContext(1, 1)).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(Ts1CarrierKind.T1TlsHttp2, connection.Kind);
            Assert.Equal(Ts1TransportSecurity.Unknown, connection.Security.Transport);
            Assert.True(connection.Security.Authenticated);
            Assert.False(connection.Security.UsedZeroRtt);
            Assert.False(connection.Security.IsProductionReady);
            Assert.Equal(mps, connection.Mps);
            HttpLaneServerLane serverLane = await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(mps, connection.GetTxAllowanceBytes());

            byte[] packet = new byte[mps];
            Array.Fill(packet, (byte)0x5A);
            int accepted = 0;
            bool blocked = false;
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            for (int sequence = 0; sequence < 256; sequence++)
            {
                if (connection.GetTxAllowanceBytes() < packet.Length)
                {
                    using var wait = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
                    wait.CancelAfter(TimeSpan.FromMilliseconds(300));
                    try
                    {
                        await connection.WaitForTxAllowanceAsync(wait.Token);
                    }
                    catch (OperationCanceledException) when (!deadline.IsCancellationRequested)
                    {
                        blocked = true;
                        break;
                    }
                }
                Assert.Equal(mps, connection.GetTxAllowanceBytes());
                Ts1CarrierSendResult result = await connection.SendPacketAsync(packet, deadline.Token);
                Assert.Equal(Ts1CarrierSendResult.Accepted, result);
                accepted++;
            }

            Assert.True(blocked, $"The adapter never backpressured; accepted={accepted}.");
            Assert.InRange(accepted, 4, 128);
            Assert.Equal(0, connection.GetTxAllowanceBytes());
            Assert.Equal(0, Volatile.Read(ref received));
            Assert.Equal(0, Volatile.Read(ref serverCloseCallbacks));
            Assert.True(serverLane.IsOpen);
            using (var canceled = new CancellationTokenSource())
            {
                canceled.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await connection.WaitForTxAllowanceAsync(canceled.Token));
            }
            Assert.Equal(0, connection.GetTxAllowanceBytes());

            // Let Kestrel's lane reader drain the flow-controlled request. The adapter's pending reservation
            // clears and a fresh allowance is granted without dropping or duplicating an accepted frame.
            gate.TrySetResult();
            using var drain = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await connection.WaitForTxAllowanceAsync(drain.Token);
            Assert.Equal(mps, connection.GetTxAllowanceBytes());
            await HostingTestWait.UntilAsync(() => Volatile.Read(ref received) == accepted, 10_000);
            Assert.Equal(Ts1CarrierSendResult.Accepted, await connection.SendPacketAsync(packet, drain.Token));
            await HostingTestWait.UntilAsync(() => Volatile.Read(ref received) == accepted + 1, 10_000);
            Assert.Equal(accepted + 1, Volatile.Read(ref received));

            connection.Abort();
            await connection.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));
            HttpLaneClosure closure = await serverClosed.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.NotEqual(HttpLaneCloseReason.Completed, closure.Reason);
            Assert.False(serverLane.IsOpen);
            Assert.Equal(1, Volatile.Read(ref serverCloseCallbacks));
        }
        finally
        {
            gate.TrySetResult();
            if (connection is not null)
            {
                connection.Abort();
                try { await connection.DisposeAsync(); } catch { }
            }
        }
    }

    [Theory]
    [InlineData(64, 64, 16_777_216)]
    [InlineData(16384, 19, 16_777_216)]
    [InlineData(16384, 16_388, 16_777_216)]
    [InlineData(16384, 262_144, 65_534)]
    public void Factory_RejectsInvalidWriteBatchAndInitialStreamWindowOptions(int mps, int maxWriteBatchBytes, int initialStreamWindow)
    {
        var options = new HttpLaneClientOptions
        {
            Endpoint = new Uri("https://example.com/api/stream"),
            BearerToken = "synthetic-not-a-real-token",
            MaxPacketSize = mps,
            MaxWriteBatchBytes = maxWriteBatchBytes,
            InitialHttp2StreamWindowSize = initialStreamWindow,
        };

        Assert.Throws<ArgumentOutOfRangeException>("options", () => new HttpLaneCarrierFactory(options));
    }

    [Fact]
    public void Minimum_batch_size_is_one_encoded_frame_including_its_single_header()
    {
        const int mps = 16384;
        const int minimumBatch = mps + Ts1FrameCodec.HeaderSize;
        var client = new HttpLaneClientOptions
        {
            Endpoint = new Uri("https://example.com/api/stream"),
            BearerToken = "synthetic-not-a-real-token",
            MaxPacketSize = mps,
            MaxWriteBatchBytes = minimumBatch,
        };

        _ = new HttpLaneCarrierFactory(client);
        _ = new HttpLaneServer(new HttpLaneServerOptions { MaxPacketSize = mps, MaxWriteBatchBytes = minimumBatch });
        Assert.Throws<ArgumentOutOfRangeException>("options", () => new HttpLaneCarrierFactory(new HttpLaneClientOptions
        {
            Endpoint = client.Endpoint,
            BearerToken = client.BearerToken,
            MaxPacketSize = mps,
            MaxWriteBatchBytes = minimumBatch - 1,
        }));
    }

    [Fact]
    public void EvidenceFor_OnlyOwnedTls13ProducesProductionEvidence_AndSuppliedOrPlaintextDoNot()
    {
        Ts1CarrierSecurityEvidence owned = HttpLaneCarrierFactory.EvidenceFor(HttpLaneTransportSecurity.OwnedTls13Enforced);
        Assert.True(owned.IsProductionReady);
        Assert.Equal(Ts1TransportSecurity.VerifiedTls13, owned.Transport);
        Assert.True(owned.Authenticated);
        Assert.False(owned.UsedZeroRtt);

        Ts1CarrierSecurityEvidence supplied = HttpLaneCarrierFactory.EvidenceFor(HttpLaneTransportSecurity.CallerSuppliedUnknown);
        Assert.False(supplied.IsProductionReady);
        Assert.Equal(Ts1TransportSecurity.Unknown, supplied.Transport);
        Assert.False(supplied.Authenticated);

        Ts1CarrierSecurityEvidence plaintext = HttpLaneCarrierFactory.EvidenceFor(HttpLaneTransportSecurity.PlaintextLoopbackTest);
        Assert.False(plaintext.IsProductionReady);
        Assert.Equal(Ts1TransportSecurity.Unknown, plaintext.Transport);
        Assert.True(plaintext.Authenticated);
        Assert.False(plaintext.UsedZeroRtt);
    }
}
