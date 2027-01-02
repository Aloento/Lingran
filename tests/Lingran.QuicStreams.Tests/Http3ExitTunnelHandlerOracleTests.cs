using Microsoft.AspNetCore.Http;
using Lingran.Auth;
using Lingran.Config;

namespace Lingran.QuicStreams.Tests;

public sealed class Http3ExitTunnelHandlerOracleTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("Basic dGVzdA==")]
    [InlineData("Bearer short")]
    [InlineData("Bearer " + "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")]
    [InlineData("Bearer " + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public async Task Tunnel_shaped_requests_always_validate_a_bearer_against_the_store(string? authorization)
    {
        var store = new CountingStore();
        Http3ExitTunnelHandler handler = CreateHandler(store);
        DefaultHttpContext context = CreateTunnelCandidate();
        if (authorization is not null) context.Request.Headers.Authorization = authorization;

        bool handled = await handler.HandleAsync(context, CancellationToken.None);

        Assert.False(handled);
        Assert.Equal(1, store.ListCalls);
        Assert.Equal(0, handler.AcceptedFlows);
        Assert.Equal(0, handler.ActiveSessions);
    }

    [Theory]
    [InlineData("GET", "/", "application/x-lingran-exit", "1", "HTTP/3")]
    [InlineData("POST", "/other", "application/x-lingran-exit", "1", "HTTP/3")]
    [InlineData("POST", "/", "application/json", "1", "HTTP/3")]
    [InlineData("POST", "/", "application/x-lingran-exit", "0", "HTTP/3")]
    [InlineData("POST", "/", "application/x-lingran-exit", "1", "HTTP/2")]
    public async Task Cover_traffic_never_reaches_bearer_validation(
        string method, string path, string contentType, string exitHeader, string protocol)
    {
        var store = new CountingStore();
        Http3ExitTunnelHandler handler = CreateHandler(store);
        DefaultHttpContext context = CreateTunnelCandidate();
        context.Request.Method = method;
        context.Request.Path = path;
        context.Request.ContentType = contentType;
        context.Request.Headers["x-lingran-exit"] = exitHeader;
        context.Request.Protocol = protocol;
        context.Request.Headers.Authorization = "Bearer " + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        bool handled = await handler.HandleAsync(context, CancellationToken.None);

        Assert.False(handled);
        Assert.Equal(0, store.ListCalls);
        Assert.Equal(0, handler.AcceptedFlows);
        Assert.Equal(0, handler.ActiveSessions);
    }

    private static Http3ExitTunnelHandler CreateHandler(CountingStore store)
    {
        return new Http3ExitTunnelHandler(new QuicStreamServerOptions
        {
            Profile = QuicStreamProfile.Http3Exit,
            Authenticator = new BearerTokenService(store),
        });
    }

    private static DefaultHttpContext CreateTunnelCandidate()
    {
        var context = new DefaultHttpContext();
        context.Request.Protocol = "HTTP/3";
        context.Request.Method = "POST";
        context.Request.Path = "/";
        context.Request.ContentType = "application/x-lingran-exit";
        context.Request.Headers["x-lingran-exit"] = "1";
        return context;
    }

    private sealed class CountingStore : IBearerTokenStore
    {
        private int _listCalls;

        internal int ListCalls => Volatile.Read(ref _listCalls);

        public ValueTask<IReadOnlyList<BearerTokenRecord>> ListAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _listCalls);
            return ValueTask.FromResult<IReadOnlyList<BearerTokenRecord>>(Array.Empty<BearerTokenRecord>());
        }

        public ValueTask<bool> TryIssueAsync(BearerTokenRecord record, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public ValueTask<bool> TryRevokeAsync(Guid tokenId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public ValueTask<int> TryRevokeDeviceAsync(Guid deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public ValueTask<bool> TryRotateAsync(Guid tokenId, BearerTokenRecord replacement, DateTimeOffset rotatedAt, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }
}
