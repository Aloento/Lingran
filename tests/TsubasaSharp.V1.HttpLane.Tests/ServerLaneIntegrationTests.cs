using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Threading.Channels;
using Microsoft.AspNetCore.Http;
using TsubasaSharp.V1.Auth;

namespace TsubasaSharp.V1.HttpLane.Tests;

public sealed class ServerLaneIntegrationTests
{
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(15);

    private static byte[] Payload(string value) => Encoding.ASCII.GetBytes(value);

    [Fact]
    public async Task AuthenticatedLane_StreamsBothDirections_AndHalfCloseCompletes()
    {
        var serverReceived = Channel.CreateUnbounded<byte[]>();
        var started = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            OnLaneStartedAsync = async (lane, cancellationToken) =>
            {
                lane.PacketReceived += (_, payload) => serverReceived.Writer.TryWrite(payload.ToArray());
                lane.Closed += (_, closure) => serverClosed.TrySetResult(closure);
                started.TrySetResult(lane);
                await lane.SendPacketAsync(Payload("server-first"), cancellationToken);
            },
        });
        await using var host = new LaneTestHost(server);
        var clientReceived = Channel.CreateUnbounded<byte[]>();
        var clientClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            OnPacketReceived = (_, payload) => clientReceived.Writer.TryWrite(payload.ToArray()),
            OnClosed = (_, closure) => clientClosed.TrySetResult(closure),
        }).AsTask().WaitAsync(TestTimeout);

        HttpLaneServerLane serverLane = await started.Task.WaitAsync(TestTimeout);
        Assert.Equal(host.TokenId.ToString(), serverLane.TokenId);
        Assert.Equal(host.DeviceId.ToString(), serverLane.DeviceId);
        Assert.Equal(host.DeviceLabel, serverLane.DeviceLabel);
        Assert.True(serverLane.IsOpen);
        Assert.True(client.IsOpen);

        // The server may speak first: the client has already received an authenticated 2xx, so the lane is usable.
        byte[] greeting = await clientReceived.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
        Assert.Equal("server-first", Encoding.ASCII.GetString(greeting));

        byte[] clientPacket = Payload("client-payload-01");
        await client.SendPacketAsync(clientPacket).AsTask().WaitAsync(TestTimeout);
        byte[] onServer = await serverReceived.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
        Assert.Equal(clientPacket, onServer);

        byte[] echo = Payload("echo:client-payload-01");
        await serverLane.SendPacketAsync(echo).AsTask().WaitAsync(TestTimeout);
        byte[] onClient = await clientReceived.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
        Assert.Equal(echo, onClient);

        // Half-close the request body: the server half-close of the response completes the lane cleanly.
        client.CompleteSending();
        HttpLaneClosure serverOutcome = await serverClosed.Task.WaitAsync(TestTimeout);
        HttpLaneClosure clientOutcome = await clientClosed.Task.WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.Completed, serverOutcome.Reason);
        Assert.Equal(HttpLaneCloseReason.Completed, clientOutcome.Reason);
        Assert.Null(serverOutcome.Error);
        Assert.Null(clientOutcome.Error);
        Assert.False(serverLane.IsOpen);
        Assert.False(client.IsOpen);
        Assert.Equal(0, server.ActiveLaneCount);
        Assert.Equal(clientOutcome, await client.WaitForClosedAsync().WaitAsync(TestTimeout));

        await Assert.ThrowsAsync<HttpLaneClosedException>(async () =>
            await client.SendPacketAsync(Payload("after-half-close")));
    }

    [Fact]
    public async Task InvalidOrMissingBearer_ReturnsStandardChallenge_WithoutStartingLaneOrCallbacks()
    {
        int startedCount = 0;
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            OnLaneStartedAsync = (_, _) =>
            {
                Interlocked.Increment(ref startedCount);
                return ValueTask.CompletedTask;
            },
        });
        await using var host = new LaneTestHost(server);
        string invalidToken = new('A', 43);
        int clientPackets = 0;
        int clientClosures = 0;

        var exception = await Assert.ThrowsAsync<HttpLaneRejectedException>(async () =>
            await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
            {
                Endpoint = host.Endpoint,
                BearerToken = invalidToken,
                AllowInsecureLoopback = true,
                OnPacketReceived = (_, _) => Interlocked.Increment(ref clientPackets),
                OnClosed = (_, _) => Interlocked.Increment(ref clientClosures),
            }).AsTask().WaitAsync(TestTimeout));

        Assert.Equal(StatusCodes.Status401Unauthorized, exception.StatusCode);
        Assert.Equal(0, startedCount);
        Assert.Equal(0, clientPackets);
        Assert.Equal(0, clientClosures);
        Assert.Equal(0, server.ActiveLaneCount);

        using var httpClient = new HttpClient { Timeout = TestTimeout };
        string?[] credentials = [null, "Bearer " + invalidToken, "Basic dXNlcjpwYXNz", "Bearer"];
        foreach (string? credential in credentials)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, host.Endpoint)
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = new ByteArrayContent([]),
            };
            if (credential is not null)
            {
                Assert.True(request.Headers.TryAddWithoutValidation("Authorization", credential));
            }

            using HttpResponseMessage response = await httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead).WaitAsync(TestTimeout);
            Assert.Equal(StatusCodes.Status401Unauthorized, (int)response.StatusCode);
            Assert.Contains("Bearer", response.Headers.WwwAuthenticate.ToString(), StringComparison.OrdinalIgnoreCase);
            Assert.Contains("no-store", response.Headers.CacheControl?.ToString(), StringComparison.OrdinalIgnoreCase);
            Assert.Null(response.Content.Headers.ContentType);
            Assert.Empty(await response.Content.ReadAsByteArrayAsync().WaitAsync(TestTimeout));
        }

        Assert.Equal(0, startedCount);
        Assert.Equal(0, server.ActiveLaneCount);
    }

    [Fact]
    public async Task WrongMethodAndNonLanePath_UseOrdinaryErrorsAndFallback_WithoutLaneState()
    {
        int startedCount = 0;
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            OnLaneStartedAsync = (_, _) =>
            {
                Interlocked.Increment(ref startedCount);
                return ValueTask.CompletedTask;
            },
        });
        await using var host = new LaneTestHost(server);
        using var httpClient = new HttpClient { Timeout = TestTimeout };

        using (var getRequest = new HttpRequestMessage(HttpMethod.Get, host.Endpoint))
        {
            getRequest.Version = HttpVersion.Version20;
            getRequest.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
            getRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", host.Token);
            using HttpResponseMessage response = await httpClient.SendAsync(getRequest, HttpCompletionOption.ResponseHeadersRead).WaitAsync(TestTimeout);
            Assert.Equal(StatusCodes.Status405MethodNotAllowed, (int)response.StatusCode);
            Assert.Contains("POST", response.Content.Headers.Allow);
            Assert.Contains("no-store", response.Headers.CacheControl?.ToString(), StringComparison.OrdinalIgnoreCase);
            Assert.Equal("text/plain", response.Content.Headers.ContentType?.MediaType);
            Assert.False(string.IsNullOrWhiteSpace(await response.Content.ReadAsStringAsync().WaitAsync(TestTimeout)));
        }

        using (var otherRequest = new HttpRequestMessage(HttpMethod.Post, new Uri(host.Endpoint, "/not-the-lane")))
        {
            otherRequest.Version = HttpVersion.Version20;
            otherRequest.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
            otherRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", host.Token);
            otherRequest.Content = new ByteArrayContent([]);
            using HttpResponseMessage response = await httpClient.SendAsync(otherRequest, HttpCompletionOption.ResponseHeadersRead).WaitAsync(TestTimeout);
            Assert.Equal(StatusCodes.Status404NotFound, (int)response.StatusCode);
            Assert.Equal("1", response.Headers.GetValues("X-Test-Fallback").Single());
            Assert.Contains("not a lane path", await response.Content.ReadAsStringAsync().WaitAsync(TestTimeout));
        }

        Assert.Equal(0, startedCount);
        Assert.Equal(0, server.ActiveLaneCount);
    }

    [Fact]
    public async Task SecondLaneOnSameHttp2Connection_IsRejected_EvenAfterFirstLaneCompletes()
    {
        int startedCount = 0;
        var firstStarted = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstReceived = Channel.CreateUnbounded<byte[]>();
        var firstClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            OnLaneStartedAsync = (lane, _) =>
            {
                if (Interlocked.Increment(ref startedCount) == 1)
                {
                    lane.PacketReceived += (_, packet) => firstReceived.Writer.TryWrite(packet.ToArray());
                    lane.Closed += (_, closure) => firstClosed.TrySetResult(closure);
                    firstStarted.TrySetResult(lane);
                }

                return ValueTask.CompletedTask;
            },
        });
        await using var host = new LaneTestHost(server);
        using var handler = new SocketsHttpHandler { EnableMultipleHttp2Connections = false };
        using var sharedHttpClient = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        HttpLaneClientOptions Options() => new()
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
        };

        await using HttpLaneClient first = await HttpLaneClient.ConnectAsync(Options(), sharedHttpClient).AsTask().WaitAsync(TestTimeout);
        HttpLaneServerLane firstLane = await firstStarted.Task.WaitAsync(TestTimeout);

        HttpLaneRejectedException whileActive = await Assert.ThrowsAsync<HttpLaneRejectedException>(async () =>
            await HttpLaneClient.ConnectAsync(Options(), sharedHttpClient).AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(StatusCodes.Status429TooManyRequests, whileActive.StatusCode);
        Assert.Equal(1, startedCount);
        Assert.Equal(1, server.ActiveLaneCount);

        await first.SendPacketAsync(Payload("first-still-works")).AsTask().WaitAsync(TestTimeout);
        Assert.Equal("first-still-works", Encoding.ASCII.GetString(await firstReceived.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout)));
        first.CompleteSending();
        Assert.Equal(HttpLaneCloseReason.Completed, (await firstClosed.Task.WaitAsync(TestTimeout)).Reason);
        // Closed is raised when the lane finishes, just before the request handler's finally block
        // releases its active-lane slot. Wait for that bookkeeping to settle instead of racing it.
        await LaneTestSupport.WaitUntilAsync(() => server.ActiveLaneCount == 0, "Completed lane remained active on the server.");

        // The completed stream remains on the same pooled H2 connection; the v0 lifetime rule still rejects a new lane.
        HttpLaneRejectedException afterCompletion = await Assert.ThrowsAsync<HttpLaneRejectedException>(async () =>
            await HttpLaneClient.ConnectAsync(Options(), sharedHttpClient).AsTask().WaitAsync(TestTimeout));
        Assert.Equal(StatusCodes.Status429TooManyRequests, afterCompletion.StatusCode);
        Assert.Equal(1, startedCount);
        await LaneTestSupport.WaitUntilAsync(() => server.ActiveLaneCount == 0, "Completed lane remained active after the second request was rejected.");
        Assert.False(firstLane.IsOpen);
    }
}
