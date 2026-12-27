using System.Security.Cryptography;

namespace TsubasaSharp.V1.Auth.Tests;

public sealed class StoreFailureTests
{
    private const string SensitiveMessage = "SENSITIVE_STORE_DETAIL_do-not-log";

    [Fact]
    public async Task ReaderFailure_IsAnOrdinary401_AndLogsOnlyTheExceptionType()
    {
        ThrowingBearerTokenStore store = new(SensitiveMessage);
        await using AuthTestHost host = await AuthTestHost.CreateAsync(store: store);
        string token = CreateValidToken();

        using HttpRequestMessage missing = AuthTestHost.CreateRequest("/protected");
        using HttpResponseMessage missingResponse = await host.Client.SendAsync(missing);
        string missingChallenge = Assert.Single(missingResponse.Headers.WwwAuthenticate.Select(static value => value.ToString()));

        using HttpRequestMessage request = AuthTestHost.CreateRequest("/protected", "Bearer " + token);
        using HttpResponseMessage response = await host.Client.SendAsync(request);
        Assert.Equal(401, (int)response.StatusCode);
        Assert.Equal(string.Empty, await response.Content.ReadAsStringAsync());
        Assert.Equal(missingChallenge, Assert.Single(response.Headers.WwwAuthenticate.Select(static value => value.ToString())));
        Assert.Equal("no-store", Assert.Single(response.Headers.CacheControl?.ToString().Split(',') ?? [string.Empty]).Trim());
        Assert.False(response.Content.Headers.Contains("Content-Type"));
        Assert.Equal(0, response.Content.Headers.ContentLength);
        Assert.True(store.Calls > 0);

        string logs = string.Join('\n', host.Logs.Messages);
        Assert.Contains("InvalidOperationException", logs, StringComparison.Ordinal);
        Assert.DoesNotContain(SensitiveMessage, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(token, logs, StringComparison.Ordinal);
    }

    private static string CreateValidToken()
    {
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(BearerTokenFormat.SecretByteLength))
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }

    internal sealed class ThrowingBearerTokenStore(string message) : IBearerTokenStore
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<IReadOnlyList<BearerTokenRecord>> ListAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            throw new InvalidOperationException(message);
        }

        public ValueTask<bool> TryIssueAsync(BearerTokenRecord record, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            throw new InvalidOperationException(message);
        }

        public ValueTask<bool> TryRevokeAsync(Guid tokenId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            throw new InvalidOperationException(message);
        }

        public ValueTask<int> TryRevokeDeviceAsync(Guid deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            throw new InvalidOperationException(message);
        }

        public ValueTask<bool> TryRotateAsync(Guid tokenId, BearerTokenRecord replacement, DateTimeOffset rotatedAt, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            throw new InvalidOperationException(message);
        }
    }
}
