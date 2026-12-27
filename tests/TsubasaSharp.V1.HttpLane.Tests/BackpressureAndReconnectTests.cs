using System.Buffers.Binary;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Channels;
using Microsoft.AspNetCore.Http;

namespace TsubasaSharp.V1.HttpLane.Tests;

/// <summary>Real loopback Kestrel/HttpClient tests for flow control, cancellation recovery and a fresh lane.</summary>
public sealed class BackpressureAndReconnectTests
{
    private static readonly TimeSpan TestTimeout = LaneTestSupport.Timeout;

    [Fact]
    public async Task RealTransportBackpressure_BlocksBoundedQueueAndSendAttempt_ThenDrainsAfterPeerReads()
    {
        const int mps = 16384;
        const int queueCapacity = 2;
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverStarted = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        var received = Channel.CreateUnbounded<int>();
        int serverCloseCallbacks = 0;
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            MaxPacketSize = mps,
            OnLaneStartedAsync = (lane, _) =>
            {
                lane.PacketReceived += (_, payload) => received.Writer.TryWrite(BinaryPrimitives.ReadInt32BigEndian(payload.Span));
                lane.Closed += (_, closure) =>
                {
                    Interlocked.Increment(ref serverCloseCallbacks);
                    serverClosed.TrySetResult(closure);
                };
                serverStarted.TrySetResult(lane);
                // Deliberately do not read the request body until the client has hit the HTTP/2 window.
                return new ValueTask(gate.Task);
            },
        });
        await using var host = new LaneTestHost(server, configureKestrel: options =>
        {
            options.Limits.Http2.InitialStreamWindowSize = 64 * 1024;
            options.Limits.Http2.InitialConnectionWindowSize = 64 * 1024;
        });
        var clientClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        var echoed = Channel.CreateUnbounded<byte[]>();
        int clientCloseCallbacks = 0;
        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            MaxPacketSize = mps,
            OutboundQueueCapacity = queueCapacity,
            OnPacketReceived = (_, packet) => echoed.Writer.TryWrite(packet.ToArray()),
            OnClosed = (_, closure) =>
            {
                Interlocked.Increment(ref clientCloseCallbacks);
                clientClosed.TrySetResult(closure);
            },
        }).AsTask().WaitAsync(TestTimeout);
        HttpLaneServerLane serverLane = await serverStarted.Task.WaitAsync(TestTimeout);

        byte[] payload = new byte[mps];
        Array.Fill(payload, (byte)0xA5);
        int accepted = 0;
        bool blocked = false;
        try
        {
            using var deadline = new CancellationTokenSource(TestTimeout);
            for (int sequence = 0; sequence < 128; sequence++)
            {
                BinaryPrimitives.WriteInt32BigEndian(payload, sequence);
                using var attempt = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
                attempt.CancelAfter(TimeSpan.FromMilliseconds(500));
                try
                {
                    await client.SendPacketAsync(payload, attempt.Token).AsTask().WaitAsync(TestTimeout);
                    accepted++;
                }
                catch (OperationCanceledException) when (!deadline.IsCancellationRequested)
                {
                    blocked = true;
                    break;
                }
            }

            Assert.True(blocked, $"Send never hit real backpressure; accepted={accepted}.");
            // At least the initial 64 KiB stream/connection window must be usable, and the bounded queue/window
            // must stop the producer well before an unbounded loop could grow memory.
            Assert.InRange(accepted, 4, 32);
            Assert.True(client.IsOpen, "Canceling one enqueue attempt must cancel only that attempt, not the lane.");
            Assert.True(serverLane.IsOpen);
            Assert.Equal(0, received.Reader.Count);
            Assert.Equal(0, serverCloseCallbacks);
            Assert.Equal(0, clientCloseCallbacks);

            gate.TrySetResult();
            int[] sequences = new int[accepted];
            for (int i = 0; i < sequences.Length; i++)
            {
                sequences[i] = await received.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
            }

            Assert.Equal(Enumerable.Range(0, accepted), sequences);
            Assert.Equal(0, received.Reader.Count);

            // The lane remains usable in the opposite direction after the blocked send attempt was canceled.
            await serverLane.SendPacketAsync(Encoding.ASCII.GetBytes("after-backpressure")).AsTask().WaitAsync(TestTimeout);
            byte[] serverPacket = await echoed.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
            Assert.Equal("after-backpressure", Encoding.ASCII.GetString(serverPacket));
            Assert.Equal(0, echoed.Reader.Count);

            client.CompleteSending();
            HttpLaneClosure close = await clientClosed.Task.WaitAsync(TestTimeout);
            Assert.Equal(HttpLaneCloseReason.Completed, close.Reason);
            HttpLaneClosure remoteClose = await serverClosed.Task.WaitAsync(TestTimeout);
            Assert.Equal(HttpLaneCloseReason.Completed, remoteClose.Reason);
            Assert.Equal(1, Volatile.Read(ref clientCloseCallbacks));
            Assert.Equal(1, Volatile.Read(ref serverCloseCallbacks));
            await LaneTestSupport.WaitUntilAsync(() => server.ActiveLaneCount == 0, "Completed lane remained active.");
            await Assert.ThrowsAsync<HttpLaneClosedException>(async () => await client.SendPacketAsync(new byte[8]));
        }
        finally
        {
            gate.TrySetResult();
            await client.DisposeAsync().AsTask().WaitAsync(TestTimeout);
        }
    }

    [Fact]
    public async Task ClientAbort_ReleasesRealServerLane_AndAFreshConnectionOpensAndEchoes()
    {
        var serverClosed = Channel.CreateUnbounded<HttpLaneClosure>();
        var serverStarted = Channel.CreateUnbounded<HttpLaneServerLane>();
        int startedCount = 0;
        int closedCount = 0;
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            OnLaneStartedAsync = (lane, cancellationToken) =>
            {
                _ = cancellationToken;
                Interlocked.Increment(ref startedCount);
                serverStarted.Writer.TryWrite(lane);
                lane.PacketReceived += (sender, payload) => { _ = EchoAsync(lane, payload.ToArray()); };
                lane.Closed += (_, closure) =>
                {
                    Interlocked.Increment(ref closedCount);
                    serverClosed.Writer.TryWrite(closure);
                };
                return ValueTask.CompletedTask;
            },
        });
        await using var host = new LaneTestHost(server);
        var received = Channel.CreateUnbounded<string>();
        HttpLaneClientOptions Options() => new()
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            OnPacketReceived = (_, packet) => received.Writer.TryWrite(Encoding.ASCII.GetString(packet.Span)),
        };

        await using (HttpLaneClient first = await HttpLaneClient.ConnectAsync(Options()).AsTask().WaitAsync(TestTimeout))
        {
            await serverStarted.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
            await first.SendPacketAsync(Encoding.ASCII.GetBytes("before-abort")).AsTask().WaitAsync(TestTimeout);
            Assert.Equal("before-abort", await received.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout));

            first.Abort();
            HttpLaneClosure local = await first.WaitForClosedAsync().WaitAsync(TestTimeout);
            Assert.Equal(HttpLaneCloseReason.LocalAbort, local.Reason);
            HttpLaneClosure remote = await serverClosed.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
            Assert.True(remote.Reason is HttpLaneCloseReason.Canceled or HttpLaneCloseReason.TransportError,
                $"Unexpected remote close after abort: {remote.Reason}");
            await LaneTestSupport.WaitUntilAsync(() => server.ActiveLaneCount == 0, "Aborted lane remained active.");
        }

        await using (HttpLaneClient second = await HttpLaneClient.ConnectAsync(Options()).AsTask().WaitAsync(TestTimeout))
        {
            HttpLaneServerLane secondLane = await serverStarted.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
            await second.SendPacketAsync(Encoding.ASCII.GetBytes("after-reconnect")).AsTask().WaitAsync(TestTimeout);
            Assert.Equal("after-reconnect", await received.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout));
            second.CompleteSending();
            HttpLaneClosure local = await second.WaitForClosedAsync().WaitAsync(TestTimeout);
            HttpLaneClosure remote = await serverClosed.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
            Assert.Equal(HttpLaneCloseReason.Completed, local.Reason);
            Assert.Equal(HttpLaneCloseReason.Completed, remote.Reason);
            Assert.False(secondLane.IsOpen);
            await LaneTestSupport.WaitUntilAsync(() => server.ActiveLaneCount == 0, "Reconnected lane remained active.");
        }

        Assert.Equal(2, Volatile.Read(ref startedCount));
        Assert.Equal(2, Volatile.Read(ref closedCount));
        Assert.Equal(0, serverStarted.Reader.Count);
        Assert.Equal(0, serverClosed.Reader.Count);
    }

    private static async Task EchoAsync(HttpLaneServerLane lane, byte[] packet)
    {
        try
        {
            await lane.SendPacketAsync(packet).ConfigureAwait(false);
        }
        catch (HttpLaneClosedException)
        {
        }
    }
}
