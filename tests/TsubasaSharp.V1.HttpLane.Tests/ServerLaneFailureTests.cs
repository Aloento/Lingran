using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.Http;

namespace TsubasaSharp.V1.HttpLane.Tests;

public sealed class ServerLaneFailureTests
{
    private static readonly TimeSpan TestTimeout = LaneTestSupport.Timeout;

    private static byte[] Payload(string value) => LaneTestSupport.Payload(value);

    private static async Task SendRawFramesAsync(LaneTestHost host, byte[] frames)
    {
        using var httpClient = new HttpClient { Timeout = TestTimeout };
        using var request = new HttpRequestMessage(HttpMethod.Post, host.Endpoint)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new ByteArrayContent(frames),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", host.Token);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        try
        {
            // Wait for the response to end (or reset) before disposing it. Disposing right after the early 200
            // headers while the request body is still open would cancel the stream and race the protocol-error check.
            using HttpResponseMessage response = await httpClient.SendAsync(request).WaitAsync(TestTimeout);
            // The authenticated 200 headers are flushed before any request frame is inspected, so a malformed
            // frame is reported with an HTTP/2 reset rather than by changing the already-sent status.
            Assert.Equal(StatusCodes.Status200OK, (int)response.StatusCode);
        }
        catch (HttpRequestException)
        {
            // The server may reset the stream while the client is still uploading the request body.
        }
        catch (IOException)
        {
        }
    }

    [Theory]
    [InlineData("00000000", Ts1FrameError.ZeroFrameLength, null)]
    [InlineData("000000020200", Ts1FrameError.UnknownFrameKind, null)]
    [InlineData("000000021100", Ts1FrameError.UnsupportedFrameKind, null)]
    [InlineData("00004002", Ts1FrameError.FrameTooLarge, null)]
    [InlineData("0000000901313233343536373800000000", Ts1FrameError.ZeroFrameLength, "3132333435363738")]
    [InlineData("00000009013132333435363738000000020200", Ts1FrameError.UnknownFrameKind, "3132333435363738")]
    [InlineData("00000009013132333435363738000000021100", Ts1FrameError.UnsupportedFrameKind, "3132333435363738")]
    [InlineData("0000000901313233343536373800004002", Ts1FrameError.FrameTooLarge, "3132333435363738")]
    [InlineData("00000009013132333435363738000000", Ts1FrameError.TruncatedFrame, "3132333435363738")]
    [InlineData("00000009013132333435363738000000090131323334", Ts1FrameError.TruncatedFrame, "3132333435363738")]
    [InlineData("000000090131323334", Ts1FrameError.TruncatedFrame, null)]
    [InlineData("000000", Ts1FrameError.TruncatedFrame, null)]
    public async Task MalformedRequestFrame_ClosesWithProtocolError_AfterOnlyValidPrefix(
        string hex,
        Ts1FrameError expectedError,
        string? expectedDeliveredHex)
    {
        byte[] requestBody = Convert.FromHexString(hex);
        var received = new ConcurrentQueue<string>();
        var serverStarted = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        int startedCount = 0;
        int closeCallbacks = 0;
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            OnLaneStartedAsync = (lane, _) =>
            {
                Interlocked.Increment(ref startedCount);
                lane.PacketReceived += (_, payload) => received.Enqueue(Convert.ToHexString(payload.Span));
                lane.Closed += (_, closure) =>
                {
                    Interlocked.Increment(ref closeCallbacks);
                    serverClosed.TrySetResult(closure);
                };
                serverStarted.TrySetResult(lane);
                return ValueTask.CompletedTask;
            },
        });
        await using var host = new LaneTestHost(server);

        Task sendTask = SendRawFramesAsync(host, requestBody);
        HttpLaneServerLane lane = await serverStarted.Task.WaitAsync(TestTimeout);
        HttpLaneClosure closure = await serverClosed.Task.WaitAsync(TestTimeout);
        await sendTask;

        Assert.Equal(1, Volatile.Read(ref startedCount));
        Assert.Equal(1, Volatile.Read(ref closeCallbacks));
        Assert.Equal(HttpLaneCloseReason.ProtocolError, closure.Reason);
        Assert.True(closure.IsProtocolError);
        var protocolError = Assert.IsType<Ts1ProtocolException>(closure.Error);
        Assert.Equal(expectedError, protocolError.Error);
        string[] expected = expectedDeliveredHex is null ? [] : [expectedDeliveredHex];
        Assert.Equal(expected, received.ToArray());
        Assert.False(lane.IsOpen);
        Assert.Same(closure, lane.Closure);
        await LaneTestSupport.WaitUntilAsync(() => server.ActiveLaneCount == 0, "Malformed lane remained active on the server.");
        await Assert.ThrowsAsync<HttpLaneClosedException>(async () => await lane.SendPacketAsync(Payload("after-protocol-error")));
    }

    [Fact]
    public async Task Server_PacketCallbackThrows_ClosesWithCallbackError()
    {
        var thrown = new InvalidOperationException("synthetic server packet callback failed");
        var serverStarted = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        var clientClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        int serverCloseCallbacks = 0;
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            OnLaneStartedAsync = (lane, _) =>
            {
                lane.PacketReceived += (_, _) => throw thrown;
                lane.Closed += (_, closure) =>
                {
                    Interlocked.Increment(ref serverCloseCallbacks);
                    serverClosed.TrySetResult(closure);
                };
                serverStarted.TrySetResult(lane);
                return ValueTask.CompletedTask;
            },
        });
        await using var host = new LaneTestHost(server);
        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            OnClosed = (_, closure) => clientClosed.TrySetResult(closure),
        }).AsTask().WaitAsync(TestTimeout);
        HttpLaneServerLane lane = await serverStarted.Task.WaitAsync(TestTimeout);
        try
        {
            await client.SendPacketAsync(Payload("trigger-callback")).AsTask().WaitAsync(TestTimeout);
        }
        catch (IOException)
        {
            // The server may reset the stream before the client body writer has finished sending this frame.
        }

        HttpLaneClosure closure = await serverClosed.Task.WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.CallbackError, closure.Reason);
        Assert.Same(thrown, closure.Error);
        Assert.Same(closure, lane.Closure);
        Assert.False(lane.IsOpen);
        Assert.Equal(1, Volatile.Read(ref serverCloseCallbacks));
        HttpLaneClosure clientClosure = await clientClosed.Task.WaitAsync(TestTimeout);
        Assert.True(
            clientClosure.Reason is HttpLaneCloseReason.Canceled or HttpLaneCloseReason.TransportError,
            $"Unexpected client closure after server callback failure: {clientClosure.Reason}");
        await LaneTestSupport.WaitUntilAsync(() => server.ActiveLaneCount == 0, "Callback-failed lane remained active on the server.");
    }

    [Fact]
    public async Task OnLaneStartedThrows_ClosesEstablishedLaneWithCallbackError()
    {
        var thrown = new InvalidOperationException("synthetic lane-start callback failed");
        var serverStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseCallback = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        var clientClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        int serverCloseCallbacks = 0;
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            OnLaneStartedAsync = async (lane, cancellationToken) =>
            {
                lane.Closed += (_, closure) =>
                {
                    Interlocked.Increment(ref serverCloseCallbacks);
                    serverClosed.TrySetResult(closure);
                };
                serverStarted.TrySetResult();
                try
                {
                    await releaseCallback.Task.WaitAsync(cancellationToken);
                    throw thrown;
                }
                finally
                {
                    releaseCallback.TrySetResult();
                }
            },
        });
        await using var host = new LaneTestHost(server);
        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            OnClosed = (_, closure) => clientClosed.TrySetResult(closure),
        }).AsTask().WaitAsync(TestTimeout);
        await serverStarted.Task.WaitAsync(TestTimeout);
        releaseCallback.TrySetResult();

        HttpLaneClosure closure = await serverClosed.Task.WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.CallbackError, closure.Reason);
        Assert.Same(thrown, closure.Error);
        Assert.Equal(1, Volatile.Read(ref serverCloseCallbacks));
        HttpLaneClosure clientClosure = await clientClosed.Task.WaitAsync(TestTimeout);
        Assert.True(
            clientClosure.Reason is HttpLaneCloseReason.Canceled or HttpLaneCloseReason.TransportError,
            $"Unexpected client closure after lane-start callback failure: {clientClosure.Reason}");
        await LaneTestSupport.WaitUntilAsync(() => server.ActiveLaneCount == 0, "Lane-start-failed lane remained active on the server.");
    }

    [Fact]
    public async Task Server_LaneAbort_ReportsLocalAbortAndReleasesResources()
    {
        var serverStarted = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        var clientClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        int serverCloseCallbacks = 0;
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            OnLaneStartedAsync = (lane, _) =>
            {
                lane.Closed += (_, closure) =>
                {
                    Interlocked.Increment(ref serverCloseCallbacks);
                    serverClosed.TrySetResult(closure);
                };
                serverStarted.TrySetResult(lane);
                return ValueTask.CompletedTask;
            },
        });
        await using var host = new LaneTestHost(server);
        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            OnClosed = (_, closure) => clientClosed.TrySetResult(closure),
        }).AsTask().WaitAsync(TestTimeout);
        HttpLaneServerLane lane = await serverStarted.Task.WaitAsync(TestTimeout);

        lane.Abort();

        HttpLaneClosure closure = await serverClosed.Task.WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.LocalAbort, closure.Reason);
        Assert.IsType<OperationCanceledException>(closure.Error);
        Assert.False(closure.IsProtocolError);
        Assert.Same(closure, lane.Closure);
        Assert.False(lane.IsOpen);
        Assert.Equal(1, Volatile.Read(ref serverCloseCallbacks));
        HttpLaneClosure clientClosure = await clientClosed.Task.WaitAsync(TestTimeout);
        Assert.True(
            clientClosure.Reason is HttpLaneCloseReason.Canceled or HttpLaneCloseReason.TransportError,
            $"Unexpected client closure after server abort: {clientClosure.Reason}");
        await LaneTestSupport.WaitUntilAsync(() => server.ActiveLaneCount == 0, "Aborted lane remained active on the server.");
        await Assert.ThrowsAsync<HttpLaneClosedException>(async () => await lane.SendPacketAsync(Payload("after-abort")));
    }
}
