namespace TsubasaSharp.Auth.Tests;

public sealed class BearerTokenInvalidationTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    [Fact]
    public async Task InMemory_CommittedMutationsPublishExactChanges_AndFailuresOrNoOpsStaySilent()
    {
        var store = new InMemoryBearerTokenStore();
        var clock = new ManualTimeProvider(Start);
        var service = new BearerTokenService(store, clock);
        var events = new List<BearerTokenInvalidation>();
        store.Invalidated += invalidation => events.Add(invalidation);

        using IssuedBearerToken revoked = await service.IssueAsync("revoke-me");
        Assert.Empty(events);
        Assert.True(await service.RevokeAsync(revoked.TokenId));
        BearerTokenInvalidation first = Assert.Single(events);
        Assert.Equal(revoked.TokenId, first.TokenId);
        Assert.Equal(revoked.DeviceId, first.DeviceId);
        Assert.Equal(BearerTokenInvalidationReason.Revoked, first.Reason);
        Assert.Equal(Start, first.OccurredAt);
        Assert.False(await service.RevokeAsync(revoked.TokenId));
        Assert.Single(events);

        using IssuedBearerToken original = await service.IssueAsync("rotate-me");
        events.Clear();
        clock.Advance(TimeSpan.FromSeconds(17));
        BearerTokenRotationResult rotated = await service.RotateAsync(original.TokenId);
        Assert.True(rotated.Succeeded);
        using IssuedBearerToken successor = rotated.Issued!;
        BearerTokenInvalidation second = Assert.Single(events);
        Assert.Equal(original.TokenId, second.TokenId);
        Assert.Equal(original.DeviceId, second.DeviceId);
        Assert.Equal(BearerTokenInvalidationReason.Rotated, second.Reason);
        Assert.Equal(clock.GetUtcNow(), second.OccurredAt);
        Assert.False((await service.RotateAsync(original.TokenId)).Succeeded);
        Assert.Single(events);

        using IssuedBearerToken deviceToken = await service.IssueAsync("device-revoke");
        clock.Advance(TimeSpan.FromSeconds(5));
        events.Clear();
        Assert.Equal(1, await service.RevokeDeviceAsync(deviceToken.DeviceId));
        BearerTokenInvalidation third = Assert.Single(events);
        Assert.Equal(deviceToken.TokenId, third.TokenId);
        Assert.Equal(deviceToken.DeviceId, third.DeviceId);
        Assert.Equal(BearerTokenInvalidationReason.DeviceRevoked, third.Reason);
        Assert.Equal(clock.GetUtcNow(), third.OccurredAt);
        Assert.Equal(0, await service.RevokeDeviceAsync(deviceToken.DeviceId));
        Assert.Single(events);
    }

    [Fact]
    public async Task InMemory_SubscriberExceptionIsIsolatedFromResultAndOtherSubscribers()
    {
        var store = new InMemoryBearerTokenStore();
        var service = new BearerTokenService(store);
        using IssuedBearerToken issued = await service.IssueAsync("isolated-observer");
        var observed = new List<BearerTokenInvalidation>();
        bool faultyCalled = false;
        store.Invalidated += _ => throw new InvalidOperationException("synthetic subscriber failure");
        store.Invalidated += invalidation =>
        {
            faultyCalled = true;
            observed.Add(invalidation);
        };

        Assert.True(await service.RevokeAsync(issued.TokenId));
        Assert.True(faultyCalled);
        BearerTokenInvalidation change = Assert.Single(observed);
        Assert.Equal(issued.TokenId, change.TokenId);
        Assert.Equal(BearerTokenInvalidationReason.Revoked, change.Reason);
        Assert.Equal(BearerTokenFailureReason.Revoked, (await service.AuthenticateAsync(issued.RevealSecret())).FailureReason);
    }

    [Fact]
    public async Task JsonFile_CommittedMutationsPublishAfterTheLeaseIsReleased_AndCommitIsVisible()
    {
        using TempStoreDirectory directory = new();
        var clock = new ManualTimeProvider(Start);
        var store = new JsonFileBearerTokenStore(directory.Path);
        var service = new BearerTokenService(store, clock);
        var observed = new List<BearerTokenInvalidation>();
        Exception? observerFailure = null;
        bool reentrantReadSawCommittedState = false;
        store.Invalidated += invalidation =>
        {
            try
            {
                // The observer reads synchronously through a separate store instance on this thread. If
                // notification ran while the mutating call still held the process/file lease, the store's
                // own bounded lock timeout would fail this read. Avoid Task.Run here: blocking a thread-pool
                // worker on WaitAsync can itself be starved on a loaded runner before the read even starts.
                var independent = new JsonFileBearerTokenStore(directory.Path);
                IReadOnlyList<BearerTokenRecord> snapshot = independent.ListAsync().AsTask().GetAwaiter().GetResult();
                reentrantReadSawCommittedState = snapshot.Any(record =>
                    record.TokenId == invalidation.TokenId
                    && record.RevokedAt is not null
                    && (invalidation.Reason == BearerTokenInvalidationReason.Rotated
                        ? record.ReplacedByTokenId is not null
                        : record.ReplacedByTokenId is null));
                observed.Add(invalidation);
                observerFailure = null;
            }
            catch (Exception ex)
            {
                // The production publisher isolates faulty observers. Record the failure so this test
                // reports the real cause rather than only an unexplained empty notification list.
                observerFailure = ex;
            }
        };

        using IssuedBearerToken revoked = await service.IssueAsync("json-revoke");
        Assert.Empty(observed);
        clock.Advance(TimeSpan.FromSeconds(3));
        Assert.True(await service.RevokeAsync(revoked.TokenId));
        Assert.Null(observerFailure);
        BearerTokenInvalidation revocation = Assert.Single(observed);
        Assert.Equal(revoked.TokenId, revocation.TokenId);
        Assert.Equal(revoked.DeviceId, revocation.DeviceId);
        Assert.Equal(BearerTokenInvalidationReason.Revoked, revocation.Reason);
        Assert.Equal(clock.GetUtcNow(), revocation.OccurredAt);
        Assert.True(reentrantReadSawCommittedState);

        using IssuedBearerToken original = await service.IssueAsync("json-rotate");
        observed.Clear();
        BearerTokenRotationResult rotated = await service.RotateAsync(original.TokenId);
        Assert.True(rotated.Succeeded);
        using IssuedBearerToken successor = rotated.Issued!;
        Assert.Null(observerFailure);
        BearerTokenInvalidation rotation = Assert.Single(observed);
        Assert.Equal(BearerTokenInvalidationReason.Rotated, rotation.Reason);
        Assert.Equal(original.TokenId, rotation.TokenId);
        Assert.True(reentrantReadSawCommittedState);
        Assert.False((await service.RotateAsync(original.TokenId)).Succeeded);
        Assert.Single(observed);

        using IssuedBearerToken deviceToken = await service.IssueAsync("json-device");
        observed.Clear();
        Assert.Equal(1, await service.RevokeDeviceAsync(deviceToken.DeviceId));
        Assert.Null(observerFailure);
        BearerTokenInvalidation deviceRevocation = Assert.Single(observed);
        Assert.Equal(BearerTokenInvalidationReason.DeviceRevoked, deviceRevocation.Reason);
        Assert.Equal(deviceToken.TokenId, deviceRevocation.TokenId);
        Assert.True(reentrantReadSawCommittedState);
        Assert.Equal(0, await service.RevokeDeviceAsync(deviceToken.DeviceId));
        Assert.Single(observed);
    }

    [Fact]
    public async Task GetActiveAsync_ReturnsOnlyCurrentlyUsableCredentials()
    {
        var store = new InMemoryBearerTokenStore();
        var clock = new ManualTimeProvider(Start);
        var service = new BearerTokenService(store, clock);
        Assert.Null(await service.GetActiveAsync(Guid.Empty));
        Assert.Null(await service.GetActiveAsync(Guid.NewGuid()));

        using IssuedBearerToken active = await service.IssueAsync("active", TimeSpan.FromMinutes(10));
        BearerTokenDescriptor descriptor = Assert.IsType<BearerTokenDescriptor>(await service.GetActiveAsync(active.TokenId));
        Assert.Equal(active.TokenId, descriptor.TokenId);
        Assert.Equal(active.DeviceId, descriptor.DeviceId);
        Assert.Equal("active", descriptor.Label);
        Assert.Equal(active.IssuedAt, descriptor.IssuedAt);
        Assert.Equal(active.ExpiresAt, descriptor.ExpiresAt);
        Assert.Null(descriptor.RevokedAt);
        Assert.Null(descriptor.ReplacedByTokenId);

        BearerTokenRotationResult rotated = await service.RotateAsync(active.TokenId, TimeSpan.FromMinutes(2));
        using IssuedBearerToken successor = rotated.Issued!;
        Assert.Null(await service.GetActiveAsync(active.TokenId));
        BearerTokenDescriptor successorDescriptor = Assert.IsType<BearerTokenDescriptor>(await service.GetActiveAsync(successor.TokenId));
        Assert.Equal(active.DeviceId, successorDescriptor.DeviceId);
        Assert.True(await service.RevokeAsync(successor.TokenId));
        Assert.Null(await service.GetActiveAsync(successor.TokenId));

        using IssuedBearerToken expiring = await service.IssueAsync("expiring", TimeSpan.FromMinutes(1));
        Assert.NotNull(await service.GetActiveAsync(expiring.TokenId));
        clock.Advance(TimeSpan.FromMinutes(1) - TimeSpan.FromTicks(1));
        Assert.NotNull(await service.GetActiveAsync(expiring.TokenId));
        clock.Advance(TimeSpan.FromTicks(1));
        Assert.Null(await service.GetActiveAsync(expiring.TokenId));
        Assert.Equal(BearerTokenFailureReason.Expired, (await service.AuthenticateAsync(expiring.RevealSecret())).FailureReason);
    }

    private sealed class TempStoreDirectory : IDisposable
    {
        public TempStoreDirectory()
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "tsubasa-auth-invalidation-tests-" + Guid.NewGuid().ToString("N"));
        }

        public string Path { get; }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(Path)) Directory.Delete(Path, recursive: true);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
