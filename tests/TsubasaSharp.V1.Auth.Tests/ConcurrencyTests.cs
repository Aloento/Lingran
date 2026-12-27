namespace TsubasaSharp.V1.Auth.Tests;

public sealed class ConcurrencyTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    [Fact]
    public async Task ParallelIssue_ProducesUniqueTokens_AndAllAuthenticate()
    {
        InMemoryBearerTokenStore store = new();
        BearerTokenService service = new(store, new ManualTimeProvider(Start));
        const int count = 128;

        IssuedBearerToken[] issued = await Task.WhenAll(Enumerable.Range(0, count).Select(index => service.IssueAsync("device-" + index.ToString(System.Globalization.CultureInfo.InvariantCulture)).AsTask()));
        try
        {
            HashSet<string> tokens = new(StringComparer.Ordinal);
            foreach (IssuedBearerToken token in issued)
            {
                string secret = token.RevealSecret();
                Assert.True(tokens.Add(secret), "Parallel issuance produced a duplicate token.");
                Assert.True((await service.AuthenticateAsync(secret)).Succeeded);
            }

            Assert.Equal(count, tokens.Count);
            Assert.Equal(count, (await store.ListAsync()).Count);
            Assert.Equal(count, (await service.ListAsync()).Count);
        }
        finally
        {
            foreach (IssuedBearerToken token in issued)
            {
                token.Dispose();
            }
        }
    }

    [Fact]
    public async Task ParallelRotate_SameToken_HasExactlyOneWinner()
    {
        InMemoryBearerTokenStore store = new();
        BearerTokenService service = new(store, new ManualTimeProvider(Start));
        using IssuedBearerToken issued = await service.IssueAsync("race");
        string oldToken = issued.RevealSecret();
        const int callers = 24;
        TaskCompletionSource barrier = new(TaskCreationOptions.RunContinuationsAsynchronously);

        Task<BearerTokenRotationResult>[] tasks = Enumerable.Range(0, callers).Select(async _ =>
        {
            await barrier.Task;
            return await service.RotateAsync(issued.TokenId);
        }).ToArray();

        barrier.SetResult();
        BearerTokenRotationResult[] results = await Task.WhenAll(tasks);
        try
        {
            BearerTokenRotationResult winner = Assert.Single(results, static result => result.Succeeded);
            using IssuedBearerToken winnerToken = Assert.IsType<IssuedBearerToken>(winner.Issued);
            Assert.All(results.Where(static result => !result.Succeeded), result =>
            {
                Assert.Null(result.Issued);
                Assert.True(result.FailureReason is BearerTokenFailureReason.Conflict or BearerTokenFailureReason.Rotated);
            });

            Assert.Equal(BearerTokenFailureReason.Rotated, (await service.AuthenticateAsync(oldToken)).FailureReason);
            Assert.True((await service.AuthenticateAsync(winnerToken.RevealSecret())).Succeeded);
            IReadOnlyList<BearerTokenRecord> records = await store.ListAsync();
            Assert.Equal(2, records.Count);
            BearerTokenRecord revoked = records.Single(record => record.TokenId == issued.TokenId);
            Assert.NotNull(revoked.RevokedAt);
            Assert.Equal(winnerToken.TokenId, revoked.ReplacedByTokenId);
            Assert.Single(records, static record => record.RevokedAt is null);
        }
        finally
        {
            foreach (BearerTokenRotationResult result in results)
            {
                result.Issued?.Dispose();
            }
        }
    }

    [Fact]
    public async Task ParallelRevoke_SameToken_HasExactlyOneWinner()
    {
        BearerTokenService service = new(new InMemoryBearerTokenStore(), new ManualTimeProvider(Start));
        using IssuedBearerToken issued = await service.IssueAsync("race");
        string token = issued.RevealSecret();
        TaskCompletionSource barrier = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<bool>[] tasks = Enumerable.Range(0, 24).Select(async _ =>
        {
            await barrier.Task;
            return await service.RevokeAsync(issued.TokenId);
        }).ToArray();

        barrier.SetResult();
        bool[] results = await Task.WhenAll(tasks);
        Assert.Equal(1, results.Count(static result => result));
        Assert.Equal(23, results.Count(static result => !result));
        Assert.Equal(BearerTokenFailureReason.Revoked, (await service.AuthenticateAsync(token)).FailureReason);
    }

    [Fact]
    public async Task ConcurrentAuthenticateAndRevoke_LeavesTokenRevokedWithoutCorruption()
    {
        InMemoryBearerTokenStore store = new();
        BearerTokenService service = new(store, new ManualTimeProvider(Start));
        using IssuedBearerToken issued = await service.IssueAsync("mixed");
        string token = issued.RevealSecret();
        TaskCompletionSource barrier = new(TaskCreationOptions.RunContinuationsAsynchronously);

        Task<BearerTokenAuthenticationResult>[] readers = Enumerable.Range(0, 64).Select(async _ =>
        {
            await barrier.Task;
            return await service.AuthenticateAsync(token);
        }).ToArray();
        Task<bool> revoker = Task.Run(async () =>
        {
            await barrier.Task;
            return await service.RevokeAsync(issued.TokenId);
        });
        barrier.SetResult();

        BearerTokenAuthenticationResult[] readerResults = await Task.WhenAll(readers);
        Assert.True(await revoker);
        Assert.All(readerResults, static result =>
        {
            if (result.Succeeded)
            {
                Assert.Equal(BearerTokenFailureReason.None, result.FailureReason);
            }
            else
            {
                Assert.Equal(BearerTokenFailureReason.Revoked, result.FailureReason);
            }
        });
        Assert.Equal(BearerTokenFailureReason.Revoked, (await service.AuthenticateAsync(token)).FailureReason);
        Assert.Single(await store.ListAsync());
    }

    [Fact]
    public async Task ConcurrentHttpRequests_MixedCredentials_GetOnlyTheirExpectedStatus()
    {
        await using AuthTestHost host = await AuthTestHost.CreateAsync();
        using IssuedBearerToken validA = await host.Tokens.IssueAsync("A");
        using IssuedBearerToken validB = await host.Tokens.IssueAsync("B");
        using IssuedBearerToken revoked = await host.Tokens.IssueAsync("revoked");
        Assert.True(await host.Tokens.RevokeAsync(revoked.TokenId));
        string tokenA = validA.RevealSecret();
        string tokenB = validB.RevealSecret();
        string tokenRevoked = revoked.RevealSecret();
        string unknown = new('A', 43);

        Task<(string Kind, int Status)>[] requests = Enumerable.Range(0, 160).Select(async index =>
        {
            (string kind, string? header) = (index % 4) switch
            {
                0 => ("validA", "Bearer " + tokenA),
                1 => ("validB", "Bearer " + tokenB),
                2 => ("revoked", "Bearer " + tokenRevoked),
                _ => ("unknown", "Bearer " + unknown),
            };
            using HttpRequestMessage request = AuthTestHost.CreateRequest("/protected", header);
            using HttpResponseMessage response = await host.Client.SendAsync(request);
            return (kind, (int)response.StatusCode);
        }).ToArray();

        (string Kind, int Status)[] results = await Task.WhenAll(requests);
        Assert.All(results, static result => Assert.Equal(result.Kind.StartsWith("valid", StringComparison.Ordinal) ? 200 : 401, result.Status));
        Assert.Equal(80, results.Count(static result => result.Status == 200));
        Assert.Equal(80, results.Count(static result => result.Status == 401));

        Assert.True(await host.Tokens.RevokeAsync(validA.TokenId));
        using HttpRequestMessage afterRevoke = AuthTestHost.CreateRequest("/protected", "Bearer " + tokenA);
        using HttpResponseMessage afterRevokeResponse = await host.Client.SendAsync(afterRevoke);
        Assert.Equal(401, (int)afterRevokeResponse.StatusCode);
        using HttpRequestMessage stillValid = AuthTestHost.CreateRequest("/protected", "Bearer " + tokenB);
        using HttpResponseMessage stillValidResponse = await host.Client.SendAsync(stillValid);
        Assert.Equal(200, (int)stillValidResponse.StatusCode);
    }
}
