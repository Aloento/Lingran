using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.V1.H3Bridge.Tests;

public sealed class FabricListenerTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(8);

    private static async Task<FabricWireFrame> ExpectFrameAsync(FabricTestPeer peer, CancellationToken cancellationToken)
    {
        FabricWireFrame? frame = await peer.ReadFrameAsync(cancellationToken);
        Assert.True(frame.HasValue, "Expected a frame before EOF.");
        return frame.GetValueOrDefault();
    }

    private static byte[] RequirePayload(ReadOnlyMemory<byte>? payload)
    {
        Assert.True(payload.HasValue, "Expected DATA before terminal.");
        return payload.GetValueOrDefault().ToArray();
    }

    private static void AssertClose(FabricWireFrame frame)
    {
        Assert.Equal(FabricProtocol.Version, frame.Version);
        Assert.Equal(FabricTestWire.Close, frame.Type);
        Assert.Empty(frame.Payload);
    }

    private static async Task WriteAllowingPeerResetAsync(FabricTestPeer peer, ReadOnlyMemory<byte> bytes, CancellationToken cancellationToken)
    {
        try
        {
            await peer.WriteRawAsync(bytes, cancellationToken);
        }
        catch (IOException)
        {
        }
        catch (SocketException)
        {
        }
    }

    private static async Task AssertPeerTerminatedAsync(FabricTestPeer peer, CancellationToken cancellationToken)
    {
        // A listener stop can race the handler returning normally: the lane may send a best-effort
        // CLOSE before shutdown closes the socket. Accept either that frame then EOF, or direct EOF/reset.
        try
        {
            FabricWireFrame? terminal = await peer.ReadFrameAsync(cancellationToken);
            if (terminal is null)
            {
                return;
            }

            AssertClose(terminal.Value);
            Assert.True(await peer.IsClosedAsync(Patience, cancellationToken));
        }
        catch (IOException)
        {
        }
        catch (SocketException)
        {
        }
    }

    [Fact]
    public async Task ValidOpen_RoundTripsData_BothDirections()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        string laneId = new string('a', FabricProtocol.LaneIdLength);
        string subject = "example-subject-1";
        string tokenId = "example-token-record-1";
        byte[] firstPayload = Enumerable.Range(1, 8).Select(i => (byte)i).ToArray();
        byte[] secondPayload = [0xAA, 0xBB, 0xCC];
        byte[] replyPayload = [9, 8, 7, 6];

        var handler = new OneLaneHandler(async (lane, cancellationToken) =>
        {
            Assert.Equal(laneId, lane.LaneId);
            Assert.Equal(subject, lane.Subject);
            Assert.Equal(tokenId, lane.TokenId);
            Assert.Equal(8, lane.MaxDatagramPayload);
            Assert.Equal(firstPayload, RequirePayload(await lane.ReceiveAsync(cancellationToken)));
            await lane.SendAsync(replyPayload, cancellationToken);
            Assert.Equal(secondPayload, RequirePayload(await lane.ReceiveAsync(cancellationToken)));
        });

        await using var listener = new FabricListener(handler, new FabricListenerOptions { MaxConcurrentLanes = 4, OpenTimeout = TimeSpan.FromSeconds(5) });
        await listener.StartAsync(timeout.Token);
        await using var peer = await FabricTestPeer.ConnectAsync(listener.BoundPort, timeout.Token);
        await peer.WriteOpenAsync(FabricTestWire.OpenJson(laneId, subject, tokenId, 8), timeout.Token);
        await handler.Entered.WaitAsync(Patience);

        await peer.WriteFrameAsync(FabricTestWire.Data, firstPayload, timeout.Token);
        await peer.WriteFrameAsync(FabricTestWire.Data, secondPayload, timeout.Token);

        FabricWireFrame reply = await ExpectFrameAsync(peer, timeout.Token);
        Assert.Equal(FabricProtocol.Version, reply.Version);
        Assert.Equal(FabricTestWire.Data, reply.Type);
        Assert.Equal(replyPayload, reply.Payload);

        AssertClose(await ExpectFrameAsync(peer, timeout.Token));
        await handler.Completed.WaitAsync(Patience);
        handler.ThrowIfFailed();
        Assert.Equal(1, handler.Count);
    }

    [Fact]
    public async Task SendRejectsEmptyAndOversized_AndBoundarySucceeds()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new OneLaneHandler(async (lane, cancellationToken) =>
        {
            await release.Task.WaitAsync(cancellationToken);
        });

        await using var listener = new FabricListener(handler);
        await listener.StartAsync(timeout.Token);
        await using var peer = await FabricTestPeer.ConnectAsync(listener.BoundPort, timeout.Token);
        await peer.WriteOpenAsync(FabricTestWire.OpenJson(maxDatagramPayload: 16), timeout.Token);
        OpenedLane lane = await handler.Entered.WaitAsync(Patience);

        await Assert.ThrowsAsync<ArgumentException>(async () =>
        {
            await lane.SendAsync(ReadOnlyMemory<byte>.Empty);
        });
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
        {
            await lane.SendAsync(new byte[17]);
        });

        byte[] boundary = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        await lane.SendAsync(boundary, timeout.Token);
        FabricWireFrame boundaryFrame = await ExpectFrameAsync(peer, timeout.Token);
        Assert.Equal(FabricProtocol.Version, boundaryFrame.Version);
        Assert.Equal(FabricTestWire.Data, boundaryFrame.Type);
        Assert.Equal(boundary, boundaryFrame.Payload);

        byte[] tiny = [42];
        await lane.SendAsync(tiny, timeout.Token);
        FabricWireFrame tinyFrame = await ExpectFrameAsync(peer, timeout.Token);
        Assert.Equal(FabricTestWire.Data, tinyFrame.Type);
        Assert.Equal(tiny, tinyFrame.Payload);

        release.TrySetResult();
        await handler.Completed.WaitAsync(Patience);
        handler.ThrowIfFailed();
        AssertClose(await ExpectFrameAsync(peer, timeout.Token));
    }

    [Fact]
    public async Task PeerClose_IsTerminal_AndServerRepliesWithClose()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        byte[] payload = Encoding.UTF8.GetBytes("one-last-datagram");

        var handler = new OneLaneHandler(async (lane, cancellationToken) =>
        {
            Assert.Equal(payload, RequirePayload(await lane.ReceiveAsync(cancellationToken)));
            ReadOnlyMemory<byte>? terminal = await lane.ReceiveAsync(cancellationToken);
            Assert.False(terminal.HasValue);
            await lane.Completion.WaitAsync(TimeSpan.FromSeconds(1));
            Assert.True(lane.Completion.IsCompletedSuccessfully);
            await Assert.ThrowsAsync<FabricLaneClosedException>(async () =>
            {
                await lane.SendAsync(new byte[] { 1 }, cancellationToken);
            });
        });

        await using var listener = new FabricListener(handler);
        await listener.StartAsync(timeout.Token);
        await using var peer = await FabricTestPeer.ConnectAsync(listener.BoundPort, timeout.Token);
        await peer.WriteOpenAsync(FabricTestWire.OpenJson(maxDatagramPayload: 80), timeout.Token);
        await handler.Entered.WaitAsync(Patience);

        await peer.WriteFrameAsync(FabricTestWire.Data, payload, timeout.Token);
        await peer.WriteFrameAsync(FabricTestWire.Close, ReadOnlyMemory<byte>.Empty, timeout.Token);

        AssertClose(await ExpectFrameAsync(peer, timeout.Token));
        await handler.Completed.WaitAsync(Patience);
        handler.ThrowIfFailed();
        Assert.True(await peer.IsClosedAsync(Patience, timeout.Token));
    }

    [Fact]
    public async Task AbruptPeerDisconnect_FaultsReceive_AndCompletesLane()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var observed = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new OneLaneHandler(async (lane, cancellationToken) =>
        {
            Exception? caught = null;
            try
            {
                await lane.ReceiveAsync(cancellationToken);
            }
            catch (Exception exception)
            {
                caught = exception;
            }

            observed.TrySetResult(caught);
        });

        await using var listener = new FabricListener(handler);
        await listener.StartAsync(timeout.Token);
        await using var peer = await FabricTestPeer.ConnectAsync(listener.BoundPort, timeout.Token);
        await peer.WriteOpenAsync(timeout.Token);
        OpenedLane lane = await handler.Entered.WaitAsync(Patience);

        await peer.DisposeAsync();

        Exception? error = await observed.Task.WaitAsync(Patience);
        Assert.IsType<FabricLaneClosedException>(error);
        await lane.Completion.WaitAsync(Patience);
        Assert.True(lane.Completion.IsCompletedSuccessfully);
        await handler.Completed.WaitAsync(Patience);
        handler.ThrowIfFailed();
    }

    [Fact]
    public async Task TruncatedDataFrame_IsAnAbruptLaneClose()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var observed = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new OneLaneHandler(async (lane, cancellationToken) =>
        {
            Exception? caught = null;
            try
            {
                await lane.ReceiveAsync(cancellationToken);
            }
            catch (Exception exception)
            {
                caught = exception;
            }

            observed.TrySetResult(caught);
        });

        await using var listener = new FabricListener(handler);
        await listener.StartAsync(timeout.Token);
        await using var peer = await FabricTestPeer.ConnectAsync(listener.BoundPort, timeout.Token);
        await peer.WriteOpenAsync(timeout.Token);
        await handler.Entered.WaitAsync(Patience);

        await peer.WriteRawAsync(FabricTestWire.Header(FabricTestWire.Data, 4), timeout.Token);
        await peer.WriteRawAsync(new byte[] { 1, 2 }, timeout.Token);
        peer.ShutdownSend();

        Exception? error = await observed.Task.WaitAsync(Patience);
        Assert.IsType<FabricLaneClosedException>(error);
        await handler.Completed.WaitAsync(Patience);
        handler.ThrowIfFailed();
        Assert.True(await peer.IsClosedAsync(Patience, timeout.Token));
    }

    [Fact]
    public async Task ProtocolViolationsAfterOpen_FaultTheLane_AndCloseTheConnection()
    {
        (string Name, byte[] Frame)[] cases =
        [
            ("second-open", FabricTestWire.Frame(FabricTestWire.Open, FabricTestWire.OpenJson())),
            ("empty-data", FabricTestWire.Header(FabricTestWire.Data, 0)),
            ("oversize-data", FabricTestWire.Frame(FabricTestWire.Data, new byte[17])),
            ("unknown-type", FabricTestWire.Frame(99, new byte[] { 1 })),
            ("wrong-version", FabricTestWire.Frame(FabricTestWire.Data, new byte[] { 1 }, version: 2)),
            ("reserved-bits", FabricTestWire.Frame(FabricTestWire.Data, new byte[] { 1 }, reserved: 1)),
            ("close-with-payload", FabricTestWire.Frame(FabricTestWire.Close, new byte[] { 0 })),
            ("huge-data-length", FabricTestWire.Header(FabricTestWire.Data, uint.MaxValue)),
        ];

        foreach ((string name, byte[] frame) in cases)
        {
            using var caseTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var observed = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
            var handler = new OneLaneHandler(async (lane, cancellationToken) =>
            {
                Exception? caught = null;
                try
                {
                    ReadOnlyMemory<byte>? unexpected = await lane.ReceiveAsync(cancellationToken);
                    caught = new InvalidOperationException(unexpected.HasValue
                        ? "Received DATA after a rejected frame."
                        : "Receive returned terminal instead of a protocol error.");
                }
                catch (Exception exception)
                {
                    caught = exception;
                }

                observed.TrySetResult(caught);
            });

            await using var listener = new FabricListener(handler, new FabricListenerOptions { OpenTimeout = TimeSpan.FromSeconds(5) });
            await listener.StartAsync(caseTimeout.Token);
            await using var peer = await FabricTestPeer.ConnectAsync(listener.BoundPort, caseTimeout.Token);
            await peer.WriteOpenAsync(FabricTestWire.OpenJson(maxDatagramPayload: 16), caseTimeout.Token);
            await handler.Entered.WaitAsync(Patience);

            await WriteAllowingPeerResetAsync(peer, frame, caseTimeout.Token);

            Exception? error = await observed.Task.WaitAsync(Patience);
            Assert.IsType<FabricProtocolException>(error);
            Assert.True(await peer.IsClosedAsync(Patience, caseTimeout.Token), name);
            await handler.Completed.WaitAsync(Patience);
            handler.ThrowIfFailed();
        }
    }

    [Fact]
    public async Task InvalidFirstFrame_IsRejected_WithoutInvokingHandler()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        byte[] unknownField = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object?>
        {
            ["version"] = 1,
            ["laneId"] = FabricTestWire.LaneId,
            ["subject"] = FabricTestWire.Subject,
            ["tokenId"] = FabricTestWire.TokenId,
            ["maxDatagramPayload"] = 64,
            ["bearer"] = "not-a-credential",
        });

        (string Name, byte[] Frame)[] cases =
        [
            ("wrong-version", FabricTestWire.Frame(FabricTestWire.Open, FabricTestWire.OpenJson(), version: 2)),
            ("reserved-bits", FabricTestWire.Frame(FabricTestWire.Open, FabricTestWire.OpenJson(), reserved: 1)),
            ("data-first", FabricTestWire.Frame(FabricTestWire.Data, new byte[] { 1 })),
            ("close-first", FabricTestWire.Frame(FabricTestWire.Close, ReadOnlySpan<byte>.Empty)),
            ("unknown-first-type", FabricTestWire.Frame(99, new byte[] { 1 })),
            ("empty-open", FabricTestWire.Header(FabricTestWire.Open, 0)),
            ("oversized-open-header", FabricTestWire.Header(FabricTestWire.Open, (uint)FabricProtocol.MaxOpenPayloadSize + 1)),
            ("huge-open-header", FabricTestWire.Header(FabricTestWire.Open, uint.MaxValue)),
            ("malformed-json", FabricTestWire.Frame(FabricTestWire.Open, Encoding.UTF8.GetBytes("{not-json"))),
            ("unknown-field", FabricTestWire.Frame(FabricTestWire.Open, unknownField)),
            ("invalid-lane", FabricTestWire.Frame(FabricTestWire.Open, FabricTestWire.OpenJson(laneId: new string('A', FabricProtocol.LaneIdLength)))),
            ("invalid-max", FabricTestWire.Frame(FabricTestWire.Open, FabricTestWire.OpenJson(maxDatagramPayload: 0))),
        ];

        foreach ((string name, byte[] frame) in cases)
        {
            using var caseTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var handler = new OneLaneHandler((_, _) => Task.CompletedTask);

            await using var listener = new FabricListener(handler, new FabricListenerOptions { OpenTimeout = TimeSpan.FromSeconds(5) });
            await listener.StartAsync(caseTimeout.Token);
            await using var peer = await FabricTestPeer.ConnectAsync(listener.BoundPort, caseTimeout.Token);

            await WriteAllowingPeerResetAsync(peer, frame, caseTimeout.Token);

            Assert.True(await peer.IsClosedAsync(Patience, caseTimeout.Token), name);
            Assert.Equal(0, handler.Count);
            Assert.False(handler.Entered.IsCompleted);
        }
    }

    [Fact]
    public async Task OpenTimeout_ClosesIncompleteFirstFrame_WithoutHandler()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var handler = new OneLaneHandler((_, _) => Task.CompletedTask);
        await using var listener = new FabricListener(handler, new FabricListenerOptions { OpenTimeout = TimeSpan.FromMilliseconds(250) });
        await listener.StartAsync(timeout.Token);
        await using var peer = await FabricTestPeer.ConnectAsync(listener.BoundPort, timeout.Token);

        byte[] frame = FabricTestWire.Frame(FabricTestWire.Open, FabricTestWire.OpenJson());
        Stopwatch stopwatch = Stopwatch.StartNew();
        await peer.WriteRawAsync(frame[..3], timeout.Token);
        bool closed = await peer.IsClosedAsync(TimeSpan.FromSeconds(5), timeout.Token);
        stopwatch.Stop();

        Assert.True(closed);
        Assert.True(stopwatch.Elapsed >= TimeSpan.FromMilliseconds(100), "The listener closed before the configured open timeout elapsed.");
        Assert.Equal(0, handler.Count);
    }

    [Fact]
    public async Task Cancellation_OfReceiveWaitAndPreCanceledSend_LeavesLaneUsable()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var entered = new TaskCompletionSource<OpenedLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new OneLaneHandler(async (lane, cancellationToken) =>
        {
            entered.TrySetResult(lane);
            await release.Task.WaitAsync(cancellationToken);
        });

        await using var listener = new FabricListener(handler);
        await listener.StartAsync(timeout.Token);
        await using var peer = await FabricTestPeer.ConnectAsync(listener.BoundPort, timeout.Token);
        await peer.WriteOpenAsync(FabricTestWire.OpenJson(maxDatagramPayload: 32), timeout.Token);
        OpenedLane lane = await entered.Task.WaitAsync(Patience);

        using (var canceled = new CancellationTokenSource())
        {
            canceled.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            {
                await lane.ReceiveAsync(canceled.Token);
            });
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            {
                await lane.SendAsync(new byte[] { 7 }, canceled.Token);
            });
        }

        Assert.False(lane.Completion.IsCompleted);

        byte[] inbound = [5, 6, 7, 8];
        await peer.WriteFrameAsync(FabricTestWire.Data, inbound, timeout.Token);
        Assert.Equal(inbound, RequirePayload(await lane.ReceiveAsync(timeout.Token)));

        byte[] outbound = [9, 10, 11];
        await lane.SendAsync(outbound, timeout.Token);
        FabricWireFrame outboundFrame = await ExpectFrameAsync(peer, timeout.Token);
        Assert.Equal(FabricTestWire.Data, outboundFrame.Type);
        Assert.Equal(outbound, outboundFrame.Payload);

        release.TrySetResult();
        await handler.Completed.WaitAsync(Patience);
        handler.ThrowIfFailed();
        AssertClose(await ExpectFrameAsync(peer, timeout.Token));
        await lane.Completion.WaitAsync(Patience);
        Assert.True(lane.Completion.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task ConcurrentLaneLimit_RejectsExtraConnections_AndReleasesAfterHandlerReturns()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondEntered = new TaskCompletionSource<OpenedLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSecond = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        int bodyCalls = 0;
        var handler = new OneLaneHandler(async (lane, cancellationToken) =>
        {
            int call = Interlocked.Increment(ref bodyCalls);
            if (call == 1)
            {
                firstEntered.TrySetResult();
                await releaseFirst.Task.WaitAsync(cancellationToken);
            }
            else
            {
                secondEntered.TrySetResult(lane);
                await releaseSecond.Task.WaitAsync(cancellationToken);
            }
        });

        await using var listener = new FabricListener(handler, new FabricListenerOptions { MaxConcurrentLanes = 1, OpenTimeout = TimeSpan.FromSeconds(5) });
        await listener.StartAsync(timeout.Token);
        await using var first = await FabricTestPeer.ConnectAsync(listener.BoundPort, timeout.Token);
        await first.WriteOpenAsync(FabricTestWire.OpenJson(maxDatagramPayload: 64), timeout.Token);
        await firstEntered.Task.WaitAsync(Patience);
        Assert.Equal(1, handler.Count);

        await using (FabricTestPeer extra = await FabricTestPeer.ConnectAsync(listener.BoundPort, timeout.Token))
        {
            Assert.True(await extra.IsClosedAsync(Patience, timeout.Token), "A connection over MaxConcurrentLanes should be closed.");
        }

        Assert.Equal(1, handler.Count);
        Assert.False(secondEntered.Task.IsCompleted);

        releaseFirst.TrySetResult();
        AssertClose(await ExpectFrameAsync(first, timeout.Token));
        await handler.Completed.WaitAsync(Patience);
        handler.ThrowIfFailed();

        FabricTestPeer? replacement = null;
        for (int attempt = 0; attempt < 100 && replacement is null; attempt++)
        {
            FabricTestPeer candidate = await FabricTestPeer.ConnectAsync(listener.BoundPort, timeout.Token);
            try
            {
                await candidate.WriteOpenAsync(FabricTestWire.OpenJson(maxDatagramPayload: 64), timeout.Token);
            }
            catch (IOException)
            {
                await candidate.DisposeAsync();
                await Task.Delay(25, timeout.Token);
                continue;
            }
            catch (SocketException)
            {
                await candidate.DisposeAsync();
                await Task.Delay(25, timeout.Token);
                continue;
            }

            bool accepted = false;
            while (true)
            {
                if (secondEntered.Task.IsCompleted)
                {
                    accepted = true;
                    break;
                }

                if (candidate.IsClosedByPeer)
                {
                    break;
                }

                await Task.Delay(5, timeout.Token);
            }

            if (accepted)
            {
                replacement = candidate;
                break;
            }

            await candidate.DisposeAsync();
            await Task.Delay(25, timeout.Token);
        }

        if (replacement is null)
        {
            throw new InvalidOperationException("The lane slot was not released after the first handler returned.");
        }

        await using (replacement)
        {
            OpenedLane second = await secondEntered.Task;
            Assert.Equal(FabricTestWire.LaneId, second.LaneId);
            Assert.Equal(2, handler.Count);
            releaseSecond.TrySetResult();
            AssertClose(await ExpectFrameAsync(replacement, timeout.Token));
            Assert.True(await replacement.IsClosedAsync(Patience, timeout.Token));
        }

        handler.ThrowIfFailed();
        Assert.Equal(2, handler.Count);
    }

    [Fact]
    public async Task Lifecycle_StopCancelsHandlers_ClosesLanes_AndReleasesPort()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var cancellationObserved = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new OneLaneHandler(async (lane, cancellationToken) =>
        {
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                cancellationObserved.TrySetResult();
            }
        });

        await using var listener = new FabricListener(handler);
        Assert.Throws<InvalidOperationException>(() => _ = listener.BoundPort);

        await listener.StartAsync(timeout.Token);
        int port = listener.BoundPort;
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await listener.StartAsync());

        await using var peer = await FabricTestPeer.ConnectAsync(port, timeout.Token);
        await peer.WriteOpenAsync(FabricTestWire.OpenJson(maxDatagramPayload: 64), timeout.Token);
        OpenedLane lane = await handler.Entered.WaitAsync(Patience);

        await listener.StopAsync();
        await listener.StopAsync();

        Assert.True(cancellationObserved.Task.IsCompleted);
        await handler.Completed.WaitAsync(Patience);
        handler.ThrowIfFailed();
        await lane.Completion.WaitAsync(Patience);
        Assert.True(lane.Completion.IsCompletedSuccessfully);
        await AssertPeerTerminatedAsync(peer, timeout.Token);
        Assert.Equal(port, listener.BoundPort);

        using (var probe = new TcpListener(IPAddress.Loopback, port))
        {
            probe.Start();
            probe.Stop();
        }

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await listener.StartAsync());

        await listener.DisposeAsync();
        await listener.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await listener.StartAsync());
    }
}
