using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Text;
using System.Threading.Channels;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Cover;

namespace TsubasaSharp.V1.HttpLane.Tests;

/// <summary>
/// Real Kestrel/HttpClient regressions for credential invalidation of established lanes. Windows 10 cannot
/// negotiate TLS 1.3 here, so the Cover listener test negotiates TLS 1.2 and the remaining tests use h2c.
/// These are functional hard-close checks, not TLS 1.3 gate evidence.
/// </summary>
public sealed class TokenInvalidationLaneTests
{
    private static readonly TimeSpan TestTimeout = LaneTestSupport.Timeout;

    private sealed record ObservedServer(
        HttpLaneServer Server,
        Channel<byte[]> Received,
        TaskCompletionSource<HttpLaneServerLane> Started,
        TaskCompletionSource<HttpLaneClosure> Closed);

    private static ObservedServer CreateObservedServer(TimeSpan? revalidationInterval = null)
    {
        var received = Channel.CreateUnbounded<byte[]>();
        var started = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var closed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireHttps = false,
            MaxPacketSize = 16384,
            TokenRevalidationInterval = revalidationInterval ?? TimeSpan.FromSeconds(1),
            OnLaneStartedAsync = (lane, _) =>
            {
                lane.PacketReceived += (_, payload) => received.Writer.TryWrite(payload.ToArray());
                lane.Closed += (_, closure) => closed.TrySetResult(closure);
                started.TrySetResult(lane);
                return ValueTask.CompletedTask;
            },
        });
        return new ObservedServer(server, received, started, closed);
    }

    private static async Task<HttpLaneServerLane> ExchangeOnEstablishedLaneAsync(
        HttpLaneClient client, ObservedServer server, ChannelReader<byte[]> clientReceived, ChannelReader<HttpLaneClosure> clientClosed)
    {
        HttpLaneServerLane lane = await server.Started.Task.WaitAsync(TestTimeout);
        byte[] upstream = "before token invalidation"u8.ToArray();
        await client.SendPacketAsync(upstream).AsTask().WaitAsync(TestTimeout);
        Assert.Equal(upstream, await server.Received.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout));
        byte[] downstream = "before token invalidation reply"u8.ToArray();
        await lane.SendPacketAsync(downstream).AsTask().WaitAsync(TestTimeout);
        Assert.Equal(downstream, await clientReceived.ReadAsync().AsTask().WaitAsync(TestTimeout));
        Assert.True(lane.IsOpen);
        Assert.True(client.IsOpen);
        return lane;
    }

    private static HttpLaneClientOptions CreateClientOptions(
        Uri endpoint, string token, Channel<byte[]> received, Channel<HttpLaneClosure> closed, bool insecureLoopback = true) => new()
    {
        Endpoint = endpoint,
        BearerToken = token,
        AllowInsecureLoopback = insecureLoopback,
        MaxPacketSize = 16384,
        OnPacketReceived = (_, packet) => received.Writer.TryWrite(packet.ToArray()),
        OnClosed = (_, closure) => closed.Writer.TryWrite(closure),
    };

    [Fact]
    public async Task RealHttpsCoverPort_RevokedBearer_ImmediatelyHardClosesLane_AndCoverStillServes()
    {
        // A one-minute polling interval makes the immediate in-process store notification the only path that
        // can close this lane during the test timeout.
        ObservedServer server = CreateObservedServer(TimeSpan.FromMinutes(1));
        await using var host = new CoverLaneTestHost(server.Server, SslProtocols.Tls12);
        using HttpClient httpClient = host.CreateTrustedClient();
        var clientReceived = Channel.CreateUnbounded<byte[]>();
        var clientClosed = Channel.CreateUnbounded<HttpLaneClosure>();
        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(
            CreateClientOptions(host.Endpoint, host.Token, clientReceived, clientClosed, insecureLoopback: false),
            httpClient).AsTask().WaitAsync(TestTimeout);
        HttpLaneServerLane lane = await ExchangeOnEstablishedLaneAsync(client, server, clientReceived.Reader, clientClosed.Reader);
        HttpLaneServerLane firstLane = lane;

        Assert.True(await host.Tokens.RevokeAsync(host.TokenId).AsTask().WaitAsync(TestTimeout));
        HttpLaneClosure serverClosure = await server.Closed.Task.WaitAsync(TestTimeout);
        HttpLaneClosure clientClosure = await clientClosed.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.TokenInvalidated, serverClosure.Reason);
        Assert.Same(serverClosure, firstLane.Closure);
        Assert.False(firstLane.IsOpen);
        Assert.False(client.IsOpen);
        Assert.NotEqual(HttpLaneCloseReason.Completed, clientClosure.Reason);
        Assert.Equal(0, clientReceived.Reader.Count);

        HttpLaneClosedException sendError = await Assert.ThrowsAsync<HttpLaneClosedException>(async () =>
            await firstLane.SendPacketAsync("must not be sent after revocation"u8.ToArray()).AsTask().WaitAsync(TestTimeout));
        Assert.Equal(HttpLaneCloseReason.TokenInvalidated, sendError.Reason);
        await Assert.ThrowsAsync<HttpLaneClosedException>(async () =>
            await client.SendPacketAsync("must not be queued after closure"u8.ToArray()).AsTask().WaitAsync(TestTimeout));
        await LaneTestSupport.WaitUntilAsync(() => server.Server.ActiveLaneCount == 0, "Revoked Cover lane remained active.");
        Assert.Equal(0, clientReceived.Reader.Count);
        Assert.Equal(0, server.Received.Reader.Count);

        // The public listener and its ordinary cover response were not revoked with the bearer credential.
        // Use a fresh connection: the aborted HTTP/2 connection's final GOAWAY can race the next request on the old handler.
        using HttpClient coverClient = host.CreateTrustedClient();
        using var homeRequest = new HttpRequestMessage(HttpMethod.Get, host.BaseAddress)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        using (HttpResponseMessage home = await coverClient.SendAsync(homeRequest, HttpCompletionOption.ResponseHeadersRead).WaitAsync(TestTimeout))
        {
            Assert.Equal(HttpStatusCode.OK, home.StatusCode);
            Assert.Equal(HttpVersion.Version20, home.Version);
            Assert.Contains("Example Studio", await home.Content.ReadAsStringAsync().WaitAsync(TestTimeout), StringComparison.Ordinal);
        }

        HttpLaneRejectedException rejected = await Assert.ThrowsAsync<HttpLaneRejectedException>(async () =>
            await HttpLaneClient.ConnectAsync(
                CreateClientOptions(host.Endpoint, host.Token, Channel.CreateUnbounded<byte[]>(), Channel.CreateUnbounded<HttpLaneClosure>(), insecureLoopback: false),
                coverClient).AsTask().WaitAsync(TestTimeout));
        Assert.Equal(401, rejected.StatusCode);
        Assert.Equal(0, server.Server.ActiveLaneCount);
    }

    [Fact]
    public async Task RotatingBearer_HardClosesTheOldLane_AndTheSuccessorOpensAFreshLane()
    {
        ObservedServer server = CreateObservedServer(TimeSpan.FromMinutes(1));
        await using var host = new LaneTestHost(server.Server);
        var clientReceived = Channel.CreateUnbounded<byte[]>();
        var clientClosed = Channel.CreateUnbounded<HttpLaneClosure>();
        await using HttpLaneClient oldClient = await HttpLaneClient.ConnectAsync(
            CreateClientOptions(host.Endpoint, host.Token, clientReceived, clientClosed)).AsTask().WaitAsync(TestTimeout);
        HttpLaneServerLane oldLane = await ExchangeOnEstablishedLaneAsync(oldClient, server, clientReceived.Reader, clientClosed.Reader);

        BearerTokenRotationResult rotation = await host.Tokens.RotateAsync(host.TokenId).AsTask().WaitAsync(TestTimeout);
        Assert.True(rotation.Succeeded);
        using IssuedBearerToken successor = rotation.Issued!;
        HttpLaneClosure serverClosure = await server.Closed.Task.WaitAsync(TestTimeout);
        HttpLaneClosure oldClientClosure = await clientClosed.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.TokenInvalidated, serverClosure.Reason);
        Assert.False(oldLane.IsOpen);
        Assert.NotEqual(HttpLaneCloseReason.Completed, oldClientClosure.Reason);
        await LaneTestSupport.WaitUntilAsync(() => server.Server.ActiveLaneCount == 0, "Rotated lane remained active.");
        HttpLaneClosedException sendError = await Assert.ThrowsAsync<HttpLaneClosedException>(async () =>
            await oldLane.SendPacketAsync("old credential cannot send"u8.ToArray()).AsTask().WaitAsync(TestTimeout));
        Assert.Equal(HttpLaneCloseReason.TokenInvalidated, sendError.Reason);
        Assert.Equal(0, clientReceived.Reader.Count);

        HttpLaneRejectedException oldTokenRejected = await Assert.ThrowsAsync<HttpLaneRejectedException>(async () =>
            await HttpLaneClient.ConnectAsync(
                CreateClientOptions(host.Endpoint, host.Token, Channel.CreateUnbounded<byte[]>(), Channel.CreateUnbounded<HttpLaneClosure>())).AsTask().WaitAsync(TestTimeout));
        Assert.Equal(401, oldTokenRejected.StatusCode);
        Assert.Equal(0, server.Server.ActiveLaneCount);

        var successorReceived = Channel.CreateUnbounded<byte[]>();
        var successorClosed = Channel.CreateUnbounded<HttpLaneClosure>();
        await using HttpLaneClient newClient = await HttpLaneClient.ConnectAsync(
            CreateClientOptions(host.Endpoint, successor.RevealSecret(), successorReceived, successorClosed)).AsTask().WaitAsync(TestTimeout);
        await newClient.SendPacketAsync("successor lane works"u8.ToArray()).AsTask().WaitAsync(TestTimeout);
        Assert.Equal("successor lane works"u8.ToArray(), await server.Received.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout));
        await LaneTestSupport.WaitUntilAsync(() => server.Server.ActiveLaneCount == 1, "Successor lane did not register exactly one active lane.");
        Assert.True(newClient.IsOpen);
    }

    [Fact]
    public async Task RevokingTheDevice_HardClosesTheEstablishedLane_AndRefusesItsBearer()
    {
        ObservedServer server = CreateObservedServer(TimeSpan.FromMinutes(1));
        await using var host = new LaneTestHost(server.Server);
        var clientReceived = Channel.CreateUnbounded<byte[]>();
        var clientClosed = Channel.CreateUnbounded<HttpLaneClosure>();
        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(
            CreateClientOptions(host.Endpoint, host.Token, clientReceived, clientClosed)).AsTask().WaitAsync(TestTimeout);
        HttpLaneServerLane lane = await ExchangeOnEstablishedLaneAsync(client, server, clientReceived.Reader, clientClosed.Reader);

        Assert.True(await host.Tokens.RevokeDeviceAsync(host.DeviceId).AsTask().WaitAsync(TestTimeout) >= 1);
        HttpLaneClosure serverClosure = await server.Closed.Task.WaitAsync(TestTimeout);
        HttpLaneClosure clientClosure = await clientClosed.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.TokenInvalidated, serverClosure.Reason);
        Assert.False(lane.IsOpen);
        Assert.NotEqual(HttpLaneCloseReason.Completed, clientClosure.Reason);
        await LaneTestSupport.WaitUntilAsync(() => server.Server.ActiveLaneCount == 0, "Device-revoked lane remained active.");
        HttpLaneClosedException sendError = await Assert.ThrowsAsync<HttpLaneClosedException>(async () =>
            await lane.SendPacketAsync("device-revoked credential cannot send"u8.ToArray()).AsTask().WaitAsync(TestTimeout));
        Assert.Equal(HttpLaneCloseReason.TokenInvalidated, sendError.Reason);
        Assert.Equal(0, clientReceived.Reader.Count);

        HttpLaneRejectedException rejected = await Assert.ThrowsAsync<HttpLaneRejectedException>(async () =>
            await HttpLaneClient.ConnectAsync(
                CreateClientOptions(host.Endpoint, host.Token, Channel.CreateUnbounded<byte[]>(), Channel.CreateUnbounded<HttpLaneClosure>())).AsTask().WaitAsync(TestTimeout));
        Assert.Equal(401, rejected.StatusCode);
        Assert.Equal(0, server.Server.ActiveLaneCount);
    }

    [Fact]
    public async Task ExpiringBearer_HardClosesTheEstablishedLane_OnCredentialRevalidation()
    {
        var clock = new AdvancingTimeProvider(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero));
        ObservedServer server = CreateObservedServer(TimeSpan.FromMilliseconds(50));
        await using var host = new LaneTestHost(server.Server, timeProvider: clock);
        using IssuedBearerToken expiring = await host.Tokens.IssueAsync("short lived lane", TimeSpan.FromMinutes(2)).AsTask().WaitAsync(TestTimeout);
        var clientReceived = Channel.CreateUnbounded<byte[]>();
        var clientClosed = Channel.CreateUnbounded<HttpLaneClosure>();
        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(
            CreateClientOptions(host.Endpoint, expiring.RevealSecret(), clientReceived, clientClosed)).AsTask().WaitAsync(TestTimeout);
        HttpLaneServerLane lane = await ExchangeOnEstablishedLaneAsync(client, server, clientReceived.Reader, clientClosed.Reader);

        clock.Advance(TimeSpan.FromMinutes(2) - TimeSpan.FromTicks(1));
        await Task.Delay(150);
        Assert.True(lane.IsOpen, "The lane closed before the credential's exclusive expiry time.");
        clock.Advance(TimeSpan.FromTicks(1));
        HttpLaneClosure serverClosure = await server.Closed.Task.WaitAsync(TestTimeout);
        HttpLaneClosure clientClosure = await clientClosed.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.TokenInvalidated, serverClosure.Reason);
        Assert.False(lane.IsOpen);
        Assert.NotEqual(HttpLaneCloseReason.Completed, clientClosure.Reason);
        await LaneTestSupport.WaitUntilAsync(() => server.Server.ActiveLaneCount == 0, "Expired lane remained active.");
        HttpLaneClosedException sendError = await Assert.ThrowsAsync<HttpLaneClosedException>(async () =>
            await lane.SendPacketAsync("expired credential cannot send"u8.ToArray()).AsTask().WaitAsync(TestTimeout));
        Assert.Equal(HttpLaneCloseReason.TokenInvalidated, sendError.Reason);
        Assert.Equal(0, clientReceived.Reader.Count);
    }

    [Fact]
    public async Task StoreWithoutInvalidationEvents_IsStillClosedByBoundedCredentialPolling()
    {
        var silentStore = new SilentBearerTokenStore(new InMemoryBearerTokenStore());
        ObservedServer server = CreateObservedServer(TimeSpan.FromMilliseconds(50));
        await using var host = new LaneTestHost(server.Server, tokenStore: silentStore);
        var clientReceived = Channel.CreateUnbounded<byte[]>();
        var clientClosed = Channel.CreateUnbounded<HttpLaneClosure>();
        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(
            CreateClientOptions(host.Endpoint, host.Token, clientReceived, clientClosed)).AsTask().WaitAsync(TestTimeout);
        HttpLaneServerLane lane = await ExchangeOnEstablishedLaneAsync(client, server, clientReceived.Reader, clientClosed.Reader);

        var watch = Stopwatch.StartNew();
        Assert.True(await host.Tokens.RevokeAsync(host.TokenId).AsTask().WaitAsync(TestTimeout));
        HttpLaneClosure serverClosure = await server.Closed.Task.WaitAsync(TestTimeout);
        watch.Stop();
        HttpLaneClosure clientClosure = await clientClosed.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
        Assert.Equal(HttpLaneCloseReason.TokenInvalidated, serverClosure.Reason);
        Assert.False(lane.IsOpen);
        Assert.NotEqual(HttpLaneCloseReason.Completed, clientClosure.Reason);
        // The lane's configured 50 ms revalidation interval is the only invalidation source for this store.
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), $"Polling took {watch.Elapsed} for a 50 ms interval.");
        await LaneTestSupport.WaitUntilAsync(() => server.Server.ActiveLaneCount == 0, "Polling-invalidated lane remained active.");
        Assert.Equal(0, clientReceived.Reader.Count);
    }

    [Fact]
    public void TokenRevalidationOption_DefaultsToOneSecond_AndValidatesBounds()
    {
        Assert.Equal(TimeSpan.FromSeconds(1), new HttpLaneServerOptions().TokenRevalidationInterval);
        _ = new HttpLaneServer(new HttpLaneServerOptions { TokenRevalidationInterval = TimeSpan.FromMilliseconds(50) });
        _ = new HttpLaneServer(new HttpLaneServerOptions { TokenRevalidationInterval = TimeSpan.FromMinutes(5) });
        Assert.Throws<ArgumentOutOfRangeException>(() => _ = new HttpLaneServer(new HttpLaneServerOptions
        {
            TokenRevalidationInterval = TimeSpan.FromMilliseconds(49),
        }));
        Assert.Throws<ArgumentOutOfRangeException>(() => _ = new HttpLaneServer(new HttpLaneServerOptions
        {
            TokenRevalidationInterval = TimeSpan.FromMinutes(5) + TimeSpan.FromTicks(1),
        }));
    }

    private sealed class AdvancingTimeProvider(DateTimeOffset initial) : TimeProvider
    {
        private long _ticks = initial.UtcTicks;

        public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);

        public void Advance(TimeSpan delta) => Interlocked.Add(ref _ticks, delta.Ticks);
    }

    /// <summary>A store with no in-process invalidation signal; mutations only become visible through polling.</summary>
    private sealed class SilentBearerTokenStore(IBearerTokenStore inner) : IBearerTokenStore
    {
        public ValueTask<IReadOnlyList<BearerTokenRecord>> ListAsync(CancellationToken cancellationToken = default)
            => inner.ListAsync(cancellationToken);

        public ValueTask<bool> TryIssueAsync(BearerTokenRecord record, CancellationToken cancellationToken = default)
            => inner.TryIssueAsync(record, cancellationToken);

        public ValueTask<bool> TryRevokeAsync(Guid tokenId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
            => inner.TryRevokeAsync(tokenId, revokedAt, cancellationToken);

        public ValueTask<int> TryRevokeDeviceAsync(Guid deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
            => inner.TryRevokeDeviceAsync(deviceId, revokedAt, cancellationToken);

        public ValueTask<bool> TryRotateAsync(Guid tokenId, BearerTokenRecord replacement, DateTimeOffset rotatedAt, CancellationToken cancellationToken = default)
            => inner.TryRotateAsync(tokenId, replacement, rotatedAt, cancellationToken);
    }
}
