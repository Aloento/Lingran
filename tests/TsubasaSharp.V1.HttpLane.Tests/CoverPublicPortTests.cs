using System.Buffers.Binary;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Text;
using System.Threading.Channels;
using Microsoft.AspNetCore.Http;
using TsubasaSharp.V1.Cover;

namespace TsubasaSharp.V1.HttpLane.Tests;

/// <summary>
/// Public Cover listening port + existing bearer authentication + HTTP lane, wired only with CoverServerOptions.
/// These tests negotiate TLS 1.2 on the Windows 10 test host because Schannel cannot execute TLS 1.3 here.
/// </summary>
public sealed class CoverPublicPortTests
{
    private static readonly TimeSpan TestTimeout = LaneTestSupport.Timeout;

    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, HttpMethod method, Uri uri, string? authorization = null, HttpContent? content = null)
    {
        var request = new HttpRequestMessage(method, uri)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = content,
        };
        if (authorization is not null)
        {
            request.Headers.TryAddWithoutValidation("Authorization", authorization);
        }

        return await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead).WaitAsync(TestTimeout);
    }

    private static async Task AssertBearerChallengeAsync(HttpClient client, Uri endpoint, string? authorization)
    {
        using HttpResponseMessage response = await SendAsync(client, HttpMethod.Post, endpoint, authorization, new ByteArrayContent([]));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("Bearer", response.Headers.GetValues("WWW-Authenticate").Single());
        Assert.Contains("no-store", response.Headers.CacheControl?.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Null(response.Content.Headers.ContentType);
        Assert.Empty(await response.Content.ReadAsByteArrayAsync().WaitAsync(TestTimeout));
    }

    [Fact]
    public async Task PublicPort_ConfigureServicesAndPreprocessor_AuthenticateFullDuplexLane_AndKeepCoverFallback()
    {
        const int mps = 16384;
        var serverReceived = Channel.CreateUnbounded<byte[]>();
        var started = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        int startedCount = 0;
        int serverCloseCallbacks = 0;
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            // The test host is Windows 10; production composition uses the default RequireHttps=true guard.
            RequireHttps = false,
            MaxPacketSize = mps,
            OnLaneStartedAsync = (lane, _) =>
            {
                Interlocked.Increment(ref startedCount);
                lane.PacketReceived += (_, payload) => serverReceived.Writer.TryWrite(payload.ToArray());
                lane.Closed += (_, closure) =>
                {
                    Interlocked.Increment(ref serverCloseCallbacks);
                    serverClosed.TrySetResult(closure);
                };
                started.TrySetResult(lane);
                return ValueTask.CompletedTask;
            },
        });
        await using var host = new CoverLaneTestHost(server, SslProtocols.Tls12);
        Assert.Equal(SslProtocols.Tls12, host.TestTlsProtocols);
        Assert.True(host.BaseAddress.Port > 0);
        using HttpClient trustedHttpClient = host.CreateTrustedClient();
        var clientReceived = Channel.CreateUnbounded<byte[]>();
        var clientClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        int clientCloseCallbacks = 0;

        await using (HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            MaxPacketSize = mps,
            OnPacketReceived = (_, packet) => clientReceived.Writer.TryWrite(packet.ToArray()),
            OnClosed = (_, closure) =>
            {
                Interlocked.Increment(ref clientCloseCallbacks);
                clientClosed.TrySetResult(closure);
            },
        }, trustedHttpClient).AsTask().WaitAsync(TestTimeout))
       {
           HttpLaneServerLane lane = await started.Task.WaitAsync(TestTimeout);
            // Even though this test supplies a trusted pinned HttpClient, the lane must report the transport as
            // caller-attested only; it cannot claim TLS 1.3 from a caller-supplied client.
            Assert.Equal(HttpLaneTransportSecurity.CallerSuppliedUnknown, client.TransportSecurity);
            Assert.Equal(host.TokenId.ToString(), lane.TokenId);
            Assert.Equal(host.DeviceId.ToString(), lane.DeviceId);
            Assert.Equal(host.DeviceLabel, lane.DeviceLabel);
            Assert.True(lane.User.Identity?.IsAuthenticated);

            // CoverServer caps ordinary requests at 64 KiB. The lane clears that read-only-on-use limit after
            // authentication; these five maximum-sized frames carry more than that cap across the request body.
            byte[] largePacket = new byte[mps];
            Array.Fill(largePacket, (byte)0x5A);
            for (int sequence = 0; sequence < 5; sequence++)
            {
                BinaryPrimitives.WriteInt32BigEndian(largePacket, sequence);
                await client.SendPacketAsync(largePacket).AsTask().WaitAsync(TestTimeout);
            }

            for (int expected = 0; expected < 5; expected++)
            {
                byte[] packet = await serverReceived.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
                Assert.Equal(mps, packet.Length);
                Assert.Equal(expected, BinaryPrimitives.ReadInt32BigEndian(packet));
                Assert.Equal((byte)0x5A, packet[^1]);
            }

            byte[] ping = LaneTestSupport.Payload("cover-ping");
            await client.SendPacketAsync(ping).AsTask().WaitAsync(TestTimeout);
            Assert.Equal(ping, await serverReceived.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout));
            byte[] pong = LaneTestSupport.Payload("cover-pong");
            await lane.SendPacketAsync(pong).AsTask().WaitAsync(TestTimeout);
            Assert.Equal(pong, await clientReceived.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout));

            client.CompleteSending();
            HttpLaneClosure local = await clientClosed.Task.WaitAsync(TestTimeout);
            HttpLaneClosure remote = await serverClosed.Task.WaitAsync(TestTimeout);
            Assert.Equal(HttpLaneCloseReason.Completed, local.Reason);
            Assert.Equal(HttpLaneCloseReason.Completed, remote.Reason);
            Assert.Equal(1, Volatile.Read(ref clientCloseCallbacks));
            Assert.Equal(1, Volatile.Read(ref serverCloseCallbacks));
            await LaneTestSupport.WaitUntilAsync(() => server.ActiveLaneCount == 0, "Cover lane remained active after completion.");
        }

        // The same Cover listener still serves its welcome site and rejects the wrong method on the lane path.
        using (HttpResponseMessage home = await SendAsync(trustedHttpClient, HttpMethod.Get, host.BaseAddress))
        {
            Assert.Equal(HttpVersion.Version20, home.Version);
            Assert.Equal(HttpStatusCode.OK, home.StatusCode);
            Assert.Equal("text/html", home.Content.Headers.ContentType?.MediaType);
            Assert.Contains("Example Studio", await home.Content.ReadAsStringAsync().WaitAsync(TestTimeout), StringComparison.Ordinal);
        }

        using (HttpResponseMessage wrongMethod = await SendAsync(trustedHttpClient, HttpMethod.Get, host.Endpoint))
        {
            Assert.Equal(HttpStatusCode.MethodNotAllowed, wrongMethod.StatusCode);
            Assert.Equal("POST", wrongMethod.Content.Headers.Allow.Single());
            Assert.Contains("no-store", wrongMethod.Headers.CacheControl?.ToString(), StringComparison.OrdinalIgnoreCase);
        }

        Assert.Equal(1, Volatile.Read(ref startedCount));
        Assert.Equal(0, server.ActiveLaneCount);
    }

    [Fact]
    public async Task PublicPort_MissingInvalidOrRevokedBearer_IsChallengedWithoutLaneState_AndCoverStillAnswers()
    {
        int startedCount = 0;
        int clientPacketCallbacks = 0;
        int clientCloseCallbacks = 0;
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            OnLaneStartedAsync = (_, _) =>
            {
                Interlocked.Increment(ref startedCount);
                return ValueTask.CompletedTask;
            },
        });
        await using var host = new CoverLaneTestHost(server, SslProtocols.Tls12);
        using HttpClient trustedHttpClient = host.CreateTrustedClient();

        await AssertBearerChallengeAsync(trustedHttpClient, host.Endpoint, authorization: null);
        await AssertBearerChallengeAsync(trustedHttpClient, host.Endpoint, "Bearer " + new string('A', 43));
        await AssertBearerChallengeAsync(trustedHttpClient, host.Endpoint, "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes("synthetic:not-a-secret")));

        HttpLaneClientOptions invalidOptions = new()
        {
            Endpoint = host.Endpoint,
            BearerToken = new string('B', 43),
            OnPacketReceived = (_, _) => Interlocked.Increment(ref clientPacketCallbacks),
            OnClosed = (_, _) => Interlocked.Increment(ref clientCloseCallbacks),
        };
        HttpLaneRejectedException invalid = await Assert.ThrowsAsync<HttpLaneRejectedException>(async () =>
            await HttpLaneClient.ConnectAsync(invalidOptions, trustedHttpClient).AsTask().WaitAsync(TestTimeout));
        Assert.Equal(StatusCodes.Status401Unauthorized, invalid.StatusCode);
        Assert.Equal(0, server.ActiveLaneCount);

        Assert.True(await host.Tokens.RevokeAsync(host.TokenId));
        HttpLaneClientOptions revokedOptions = new()
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            OnPacketReceived = (_, _) => Interlocked.Increment(ref clientPacketCallbacks),
            OnClosed = (_, _) => Interlocked.Increment(ref clientCloseCallbacks),
        };
        HttpLaneRejectedException revoked = await Assert.ThrowsAsync<HttpLaneRejectedException>(async () =>
            await HttpLaneClient.ConnectAsync(revokedOptions, trustedHttpClient).AsTask().WaitAsync(TestTimeout));
        Assert.Equal(StatusCodes.Status401Unauthorized, revoked.StatusCode);
        Assert.Equal(0, Volatile.Read(ref startedCount));
        Assert.Equal(0, Volatile.Read(ref clientPacketCallbacks));
        Assert.Equal(0, Volatile.Read(ref clientCloseCallbacks));
        Assert.Equal(0, server.ActiveLaneCount);

        using HttpResponseMessage home = await SendAsync(trustedHttpClient, HttpMethod.Get, host.BaseAddress);
        Assert.Equal(HttpStatusCode.OK, home.StatusCode);
        Assert.Equal("text/html", home.Content.Headers.ContentType?.MediaType);
        Assert.Contains("Example Studio", await home.Content.ReadAsStringAsync().WaitAsync(TestTimeout), StringComparison.Ordinal);
    }

    [Fact]
    public async Task PublicPort_StandardCertificateValidation_RejectsCoverSelfSignedLeaf_WithoutLaneState()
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
        await using var host = new CoverLaneTestHost(server, SslProtocols.Tls12);
        using var handler = new SocketsHttpHandler
        {
            EnableMultipleHttp2Connections = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12,
                // No validation override/callback: use the platform chain and host-name validator.
            },
        };
        using var normalValidationClient = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        HttpLaneClientOptions options = new()
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            OnClosed = (_, _) => throw new InvalidOperationException("A rejected TLS handshake must not create lane state."),
        };

        HttpRequestException error = await Assert.ThrowsAsync<HttpRequestException>(async () =>
            await HttpLaneClient.ConnectAsync(options, normalValidationClient).AsTask().WaitAsync(TestTimeout));
        Assert.NotNull(error.InnerException);
        Assert.Equal(0, Volatile.Read(ref startedCount));
        Assert.Equal(0, host.Lane.ActiveLaneCount);

        // The server is healthy; a client that explicitly pins its synthetic test certificate can still reach Cover.
        using HttpClient trustedHttpClient = host.CreateTrustedClient();
        using HttpResponseMessage home = await SendAsync(trustedHttpClient, HttpMethod.Get, host.BaseAddress);
        Assert.Equal(HttpStatusCode.OK, home.StatusCode);
        Assert.Contains("Example Studio", await home.Content.ReadAsStringAsync().WaitAsync(TestTimeout), StringComparison.Ordinal);
        Assert.Equal(0, Volatile.Read(ref startedCount));
    }
}
