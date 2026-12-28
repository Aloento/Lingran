using System.Collections.Concurrent;
using Microsoft.AspNetCore.Http;

namespace TsubasaSharp.V1.HttpLane.Tests;

public sealed class ClientLaneTests
{
    private static readonly TimeSpan TestTimeout = LaneTestSupport.Timeout;

    private static byte[] Payload(string value) => LaneTestSupport.Payload(value);

    [Theory]
    [InlineData(401, "application/json", "{\"error\":\"unauthorized\"}", 401, "application/json")]
    [InlineData(403, "text/plain", "forbidden", 403, "text/plain")]
    [InlineData(503, null, "unavailable", 503, null)]
    [InlineData(200, "application/json", "{\"error\":\"wrong body\"}", 200, "application/json")]
    [InlineData(200, "text/plain", "not a binary lane", 200, "text/plain")]
    [InlineData(200, null, null, 200, null)]
    public async Task NonSuccessOrNonBinaryResponse_IsRejectedWithoutCallbacks(
        int statusCode,
        string? mediaType,
        string? body,
        int expectedStatusCode,
        string? expectedMediaType)
    {
        var server = LaneTestSupport.CreateSyntheticFallbackServer();
        await using var host = new LaneTestHost(server, async context =>
        {
            context.Response.StatusCode = statusCode;
            if (mediaType is not null)
            {
                context.Response.ContentType = mediaType;
            }

            if (body is not null)
            {
                await context.Response.WriteAsync(body);
            }
        });
        int packetCallbacks = 0;
        int closeCallbacks = 0;

        var exception = await Assert.ThrowsAsync<HttpLaneRejectedException>(async () =>
            await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
            {
                Endpoint = host.Endpoint,
                BearerToken = host.Token,
                AllowInsecureLoopback = true,
                OnPacketReceived = (_, _) => Interlocked.Increment(ref packetCallbacks),
                OnClosed = (_, _) => Interlocked.Increment(ref closeCallbacks),
            }).AsTask().WaitAsync(TestTimeout));

        Assert.Equal(expectedStatusCode, exception.StatusCode);
        Assert.Equal(expectedMediaType, exception.MediaType);
        Assert.Equal(0, Volatile.Read(ref packetCallbacks));
        Assert.Equal(0, Volatile.Read(ref closeCallbacks));
        Assert.Equal(0, server.ActiveLaneCount);
    }

    [Fact]
    public async Task Client_WaitsForDelayedSuccessHeaders_BeforeFirstFrameAndFlushesHeadersWithEmptyT1Channel()
    {
        var headersEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseHeaders = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var requestBody = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        byte[] responseFrame = new Ts1FrameCodec().EncodePacket(Payload("delayed-ok"));
        var server = LaneTestSupport.CreateSyntheticFallbackServer();
        await using var host = new LaneTestHost(server, async context =>
        {
            headersEntered.TrySetResult();
            await releaseHeaders.Task.WaitAsync(context.RequestAborted);

            context.Response.StatusCode = StatusCodes.Status200OK;
            context.Response.ContentType = "application/octet-stream";
            context.Response.Headers.CacheControl = "no-store";
            // The T1 channel is still empty at this point. Flushing the headers with no DATA frames proves
            // that the request HEADERS were released by the client while its first frame was not yet queued.
            await context.Response.Body.FlushAsync(context.RequestAborted);

            using var buffer = new MemoryStream();
            await context.Request.Body.CopyToAsync(buffer, context.RequestAborted);
            requestBody.TrySetResult(buffer.ToArray());
            await context.Response.Body.WriteAsync(responseFrame, context.RequestAborted);
        });
        var clientClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);

        Task<HttpLaneClient> connectTask = HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            OnClosed = (_, closure) => clientClosed.TrySetResult(closure),
        }).AsTask();

        await headersEntered.Task.WaitAsync(TestTimeout);
        Assert.False(connectTask.IsCompleted);
        releaseHeaders.TrySetResult();

        await using HttpLaneClient client = await connectTask.WaitAsync(TestTimeout);
        byte[] firstPacket = Payload("gated-packet");
        await client.SendPacketAsync(firstPacket).AsTask().WaitAsync(TestTimeout);
        client.CompleteSending();

        byte[] observedRequest = await requestBody.Task.WaitAsync(TestTimeout);
        Assert.Equal(new Ts1FrameCodec().EncodePacket(firstPacket), observedRequest);
        HttpLaneClosure closure = await clientClosed.Task.WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.Completed, closure.Reason);
        Assert.Null(closure.Error);
        Assert.False(client.IsOpen);
        Assert.Equal(0, server.ActiveLaneCount);
    }

    [Fact]
    public async Task CancellationWhileWaitingForHeaders_ThrowsCancellationWithoutCallbacks()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = LaneTestSupport.CreateSyntheticFallbackServer();
        await using var host = new LaneTestHost(server, async context =>
        {
            entered.TrySetResult();
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, context.RequestAborted);
            }
            catch (OperationCanceledException)
            {
            }
        });
        int packetCallbacks = 0;
        int closeCallbacks = 0;
        using var cancellation = new CancellationTokenSource();
        Task<HttpLaneClient> connectTask = HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            OnPacketReceived = (_, _) => Interlocked.Increment(ref packetCallbacks),
            OnClosed = (_, _) => Interlocked.Increment(ref closeCallbacks),
        }, cancellation.Token).AsTask();

        await entered.Task.WaitAsync(TestTimeout);
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await connectTask.WaitAsync(TestTimeout));
        Assert.Equal(0, Volatile.Read(ref packetCallbacks));
        Assert.Equal(0, Volatile.Read(ref closeCallbacks));
        Assert.Equal(0, server.ActiveLaneCount);
    }

    [Fact]
    public async Task Client_PacketCallbackThrows_ClosesWithCallbackError()
    {
        byte[] responseFrame = new Ts1FrameCodec().EncodePacket(Payload("one-packet"));
        var thrown = new InvalidOperationException("synthetic client packet callback failed");
        var closed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        int closeCallbacks = 0;
        await using var host = new LaneTestHost(
            LaneTestSupport.CreateSyntheticFallbackServer(),
            context => LaneTestSupport.WriteBinaryResponseAsync(context, responseFrame));

        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            OnPacketReceived = (_, _) => throw thrown,
            OnClosed = (_, closure) =>
            {
                Interlocked.Increment(ref closeCallbacks);
                closed.TrySetResult(closure);
            },
        }).AsTask().WaitAsync(TestTimeout);

        HttpLaneClosure closure = await closed.Task.WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.CallbackError, closure.Reason);
        Assert.Same(thrown, closure.Error);
        Assert.False(client.IsOpen);
        Assert.Equal(1, Volatile.Read(ref closeCallbacks));
        HttpLaneClosure awaited = await client.WaitForClosedAsync().WaitAsync(TestTimeout);
        Assert.Same(closure, awaited);
    }

    [Theory]
    [InlineData("00000000", Ts1FrameError.ZeroFrameLength, null)]
    [InlineData("000000020200", Ts1FrameError.UnknownFrameKind, null)]
    [InlineData("000000021100", Ts1FrameError.UnsupportedFrameKind, null)]
    [InlineData("00004002", Ts1FrameError.FrameTooLarge, null)]
    [InlineData("00000009013132333435363738000000020200", Ts1FrameError.UnknownFrameKind, "3132333435363738")]
    [InlineData("0000000901313233343536373800000005014142", Ts1FrameError.TruncatedFrame, "3132333435363738")]
    [InlineData("000000090131323334353637380000", Ts1FrameError.TruncatedFrame, "3132333435363738")]
    [InlineData("000000", Ts1FrameError.TruncatedFrame, null)]
    public async Task MalformedResponseFrame_ClosesWithProtocolErrorWithoutDeliveringMalformedFrame(
        string hex,
        Ts1FrameError expectedError,
        string? expectedDeliveredHex)
    {
        byte[] responseBody = Convert.FromHexString(hex);
        var received = new ConcurrentQueue<string>();
        var closed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        int closeCallbacks = 0;
        await using var host = new LaneTestHost(
            LaneTestSupport.CreateSyntheticFallbackServer(),
            context => LaneTestSupport.WriteBinaryResponseAsync(context, responseBody));

        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            OnPacketReceived = (_, payload) => received.Enqueue(Convert.ToHexString(payload.Span)),
            OnClosed = (_, closure) =>
            {
                Interlocked.Increment(ref closeCallbacks);
                closed.TrySetResult(closure);
            },
        }).AsTask().WaitAsync(TestTimeout);

        HttpLaneClosure closure = await closed.Task.WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.ProtocolError, closure.Reason);
        Assert.True(closure.IsProtocolError);
        var protocolError = Assert.IsType<Ts1ProtocolException>(closure.Error);
        Assert.Equal(expectedError, protocolError.Error);
        string[] expected = expectedDeliveredHex is null ? [] : [expectedDeliveredHex];
        Assert.Equal(expected, received.ToArray());
        Assert.False(client.IsOpen);
        Assert.Equal(1, Volatile.Read(ref closeCallbacks));
    }

    [Fact]
    public async Task Client_Abort_ReportsLocalAbortAndReleasesServerLane()
    {
        var serverStarted = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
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
        var clientClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        int clientCloseCallbacks = 0;
        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            OnClosed = (_, closure) =>
            {
                Interlocked.Increment(ref clientCloseCallbacks);
                clientClosed.TrySetResult(closure);
            },
        }).AsTask().WaitAsync(TestTimeout);
        HttpLaneServerLane serverLane = await serverStarted.Task.WaitAsync(TestTimeout);

        client.Abort();

        HttpLaneClosure clientClosure = await clientClosed.Task.WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.LocalAbort, clientClosure.Reason);
        Assert.Null(clientClosure.Error);
        HttpLaneClosure serverClosure = await serverClosed.Task.WaitAsync(TestTimeout);
        Assert.True(
            serverClosure.Reason is HttpLaneCloseReason.Canceled or HttpLaneCloseReason.TransportError,
            $"Unexpected server closure after client abort: {serverClosure.Reason}");
        Assert.False(client.IsOpen);
        Assert.False(serverLane.IsOpen);
        Assert.Equal(1, Volatile.Read(ref clientCloseCallbacks));
        Assert.Equal(1, Volatile.Read(ref serverCloseCallbacks));
        await LaneTestSupport.WaitUntilAsync(() => server.ActiveLaneCount == 0, "Aborted lane remained active on the server.");
        await Assert.ThrowsAsync<HttpLaneClosedException>(async () => await client.SendPacketAsync(Payload("after-abort")));
    }

    [Fact]
    public async Task Client_DisposeWhileOpen_ReportsDisposedAndReleasesServerLane()
    {
        var serverStarted = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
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
        int clientCloseCallbacks = 0;
        HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            OnClosed = (_, _) => Interlocked.Increment(ref clientCloseCallbacks),
        }).AsTask().WaitAsync(TestTimeout);
        try
        {
            HttpLaneServerLane serverLane = await serverStarted.Task.WaitAsync(TestTimeout);
            await client.DisposeAsync().AsTask().WaitAsync(TestTimeout);

            HttpLaneClosure clientClosure = await client.WaitForClosedAsync().WaitAsync(TestTimeout);
            Assert.Equal(HttpLaneCloseReason.Disposed, clientClosure.Reason);
            Assert.Null(clientClosure.Error);
            Assert.NotNull(client.Closure);
            Assert.Same(clientClosure, client.Closure);
            HttpLaneClosure serverClosure = await serverClosed.Task.WaitAsync(TestTimeout);
            Assert.True(
                serverClosure.Reason is HttpLaneCloseReason.Canceled or HttpLaneCloseReason.TransportError,
                $"Unexpected server closure after client dispose: {serverClosure.Reason}");
            Assert.False(client.IsOpen);
            Assert.False(serverLane.IsOpen);
            Assert.Equal(1, Volatile.Read(ref clientCloseCallbacks));
            Assert.Equal(1, Volatile.Read(ref serverCloseCallbacks));
            await LaneTestSupport.WaitUntilAsync(() => server.ActiveLaneCount == 0, "Disposed lane remained active on the server.");
        }
        finally
        {
            await client.DisposeAsync();
        }
    }

    [Fact]
    public async Task ResponseEof_WithoutCompletedLocalRequestBody_IsTransportErrorNotCompleted()
    {
        // A server can make the response stream reach EOF after a valid frame while the client's
        // request body is still open. Some HTTP/2 stacks surface a server reset that way. This is
        // not a clean duplex completion and must not mask a hard server-side lane invalidation.
        byte[] responseFrame = new Ts1FrameCodec().EncodePacket(Payload("valid-frame-before-eof"));
        using var httpClient = new HttpClient(new PrematureResponseEofHandler(responseFrame));
        HttpLaneClient? client = null;
        try
        {
            client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
            {
                Endpoint = new Uri("http://127.0.0.1:1/api/stream"),
                BearerToken = new string('x', 43),
                AllowInsecureLoopback = true,
            }, httpClient).AsTask().WaitAsync(TestTimeout);

            HttpLaneClosure closure = await client.WaitForClosedAsync().WaitAsync(TestTimeout);
            Assert.Equal(HttpLaneCloseReason.TransportError, closure.Reason);
            IOException error = Assert.IsType<IOException>(closure.Error);
            Assert.Contains("request body", error.Message, StringComparison.OrdinalIgnoreCase);
            Assert.False(client.IsOpen);
            await Assert.ThrowsAsync<HttpLaneClosedException>(async () =>
                await client.SendPacketAsync(Payload("after-premature-eof")));
        }
        finally
        {
            if (client is not null)
            {
                await client.DisposeAsync();
            }
        }
    }

    private sealed class PrematureResponseEofHandler(byte[] responseFrame) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Version = new Version(2, 0),
                Content = new ByteArrayContent(responseFrame),
            };
            response.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
            return Task.FromResult(response);
        }
    }
}
