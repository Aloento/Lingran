using System.Net;
using System.Net.Http;
using System.Text;

namespace TsubasaSharp.V1.H3Bridge.Tests;

internal sealed class ManualTimeProvider : TimeProvider
{
    private long _utcTicks;

    public ManualTimeProvider(DateTimeOffset start) => _utcTicks = start.UtcTicks;

    public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _utcTicks), TimeSpan.Zero);

    public void Advance(TimeSpan delta) => Interlocked.Add(ref _utcTicks, delta.Ticks);
}

/// <summary>Delegates token writes but fails every read, proving the endpoint fails closed on a store fault.</summary>
internal sealed class ThrowingBearerTokenStore(IBearerTokenStore inner) : IBearerTokenStore
{
    public ValueTask<IReadOnlyList<BearerTokenRecord>> ListAsync(CancellationToken cancellationToken = default)
        => throw new InvalidOperationException("Synthetic store failure.");

    public ValueTask<bool> TryIssueAsync(BearerTokenRecord record, CancellationToken cancellationToken = default)
        => inner.TryIssueAsync(record, cancellationToken);

    public ValueTask<bool> TryRevokeAsync(Guid tokenId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
        => inner.TryRevokeAsync(tokenId, revokedAt, cancellationToken);

    public ValueTask<int> TryRevokeDeviceAsync(Guid deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
        => inner.TryRevokeDeviceAsync(deviceId, revokedAt, cancellationToken);

    public ValueTask<bool> TryRotateAsync(Guid tokenId, BearerTokenRecord replacement, DateTimeOffset rotatedAt, CancellationToken cancellationToken = default)
        => inner.TryRotateAsync(tokenId, replacement, rotatedAt, cancellationToken);
}

internal static class IntrospectionTestHttp
{
    public static HttpClient CreateClient()
    {
        SocketsHttpHandler handler = new()
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
        };
        return new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(15),
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
    }

    public static HttpRequestMessage CreateRequest(Uri endpoint, HttpMethod method, params string[] authorizationValues)
    {
        HttpRequestMessage request = new(method, endpoint)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        foreach (string value in authorizationValues)
        {
            if (!request.Headers.TryAddWithoutValidation("Authorization", value))
            {
                throw new InvalidOperationException("The test header could not be added.");
            }
        }

        return request;
    }
}
