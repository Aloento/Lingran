using System.Security.Cryptography;

namespace TsubasaSharp.V1.Auth.Tests;

public sealed class PersistenceTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    [Fact]
    public async Task InMemoryStore_ReturnsIndependentSnapshots()
    {
        InMemoryBearerTokenStore store = new();
        BearerTokenRecord record = MakeRecord(Guid.NewGuid(), Guid.NewGuid(), 1, Start);
        Assert.True(await store.TryIssueAsync(record));

        IReadOnlyList<BearerTokenRecord> first = await store.ListAsync();
        IReadOnlyList<BearerTokenRecord> second = await store.ListAsync();
        Assert.NotSame(first, second);

        BearerTokenRecord[] firstArray = Assert.IsType<BearerTokenRecord[]>(first);
        firstArray[0] = MakeRecord(Guid.NewGuid(), Guid.NewGuid(), 2, Start);
        BearerTokenRecord only = Assert.Single(await store.ListAsync());
        Assert.Equal(record.TokenId, only.TokenId);
        Assert.Equal(record.Digest, only.Digest);

        BearerTokenRecord copyWithNewLabel = only with { Label = "tampered" };
        Assert.Equal("tampered", copyWithNewLabel.Label);
        Assert.Equal("device-1", Assert.Single(await store.ListAsync()).Label);
    }

    [Fact]
    public async Task InMemoryStore_Issue_EnforcesConflictsAndValidation()
    {
        InMemoryBearerTokenStore store = new();
        Guid tokenId = Guid.NewGuid();
        Guid deviceId = Guid.NewGuid();
        BearerTokenRecord record = MakeRecord(tokenId, deviceId, 1, Start);
        Assert.True(await store.TryIssueAsync(record));

        Assert.False(await store.TryIssueAsync(MakeRecord(tokenId, Guid.NewGuid(), 2, Start)));
        Assert.False(await store.TryIssueAsync(MakeRecord(Guid.NewGuid(), Guid.NewGuid(), 1, Start)));
        Assert.False(await store.TryIssueAsync(MakeRecord(Guid.NewGuid(), deviceId, 2, Start)));
        Assert.Single(await store.ListAsync());

        await Assert.ThrowsAsync<ArgumentException>(() => store.TryIssueAsync(record with { DeviceId = Guid.Empty }).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => store.TryIssueAsync(record with { Label = "   " }).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => store.TryIssueAsync(record with { Digest = default }).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => store.TryIssueAsync(record with { ExpiresAt = record.IssuedAt }).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => store.TryIssueAsync(record with { RevokedAt = null, ReplacedByTokenId = Guid.NewGuid() }).AsTask());
        await Assert.ThrowsAsync<ArgumentNullException>(() => store.TryIssueAsync(null!).AsTask());
        Assert.Single(await store.ListAsync());
    }

    [Fact]
    public async Task InMemoryStore_Rotate_IsAtomicAndConditional()
    {
        InMemoryBearerTokenStore store = new();
        Guid oldTokenId = Guid.NewGuid();
        Guid deviceId = Guid.NewGuid();
        DateTimeOffset rotatedAt = Start.AddMinutes(10);
        BearerTokenRecord oldRecord = MakeRecord(oldTokenId, deviceId, 1, Start, Start.AddHours(1));
        BearerTokenRecord replacement = MakeRecord(Guid.NewGuid(), deviceId, 2, rotatedAt, rotatedAt.AddHours(1));
        Assert.True(await store.TryIssueAsync(oldRecord));

        Assert.False(await store.TryRotateAsync(oldTokenId, replacement with { DeviceId = Guid.NewGuid() }, rotatedAt));
        Assert.False(await store.TryRotateAsync(oldTokenId, replacement with { Digest = oldRecord.Digest }, rotatedAt));
        Assert.False(await store.TryRotateAsync(oldTokenId, replacement with { TokenId = oldTokenId }, rotatedAt));
        Assert.False(await store.TryRotateAsync(oldTokenId, MakeRecord(Guid.NewGuid(), deviceId, 3, Start, rotatedAt), rotatedAt));
        Assert.False(await store.TryRotateAsync(oldTokenId, replacement, oldRecord.ExpiresAt));
        Assert.Single(await store.ListAsync());

        Assert.True(await store.TryRotateAsync(oldTokenId, replacement, rotatedAt));
        IReadOnlyList<BearerTokenRecord> after = await store.ListAsync();
        Assert.Equal(2, after.Count);
        BearerTokenRecord revoked = after.Single(record => record.TokenId == oldTokenId);
        Assert.Equal(rotatedAt, revoked.RevokedAt);
        Assert.Equal(replacement.TokenId, revoked.ReplacedByTokenId);
        Assert.Equal(replacement, after.Single(record => record.TokenId == replacement.TokenId));

        Assert.False(await store.TryRotateAsync(oldTokenId, MakeRecord(Guid.NewGuid(), deviceId, 4, rotatedAt, rotatedAt.AddHours(1)), rotatedAt));
        await Assert.ThrowsAsync<ArgumentException>(() => store.TryRotateAsync(replacement.TokenId, replacement with { Label = string.Empty }, rotatedAt).AsTask());
        await Assert.ThrowsAsync<ArgumentNullException>(() => store.TryRotateAsync(replacement.TokenId, null!, rotatedAt).AsTask());
        Assert.Equal(2, (await store.ListAsync()).Count);
    }

    [Fact]
    public async Task InMemoryStore_Revocation_PreservesReplacementMetadata_AndIsIdempotent()
    {
        InMemoryBearerTokenStore store = new();
        Guid oldTokenId = Guid.NewGuid();
        Guid deviceId = Guid.NewGuid();
        DateTimeOffset rotatedAt = Start.AddMinutes(10);
        BearerTokenRecord oldRecord = MakeRecord(oldTokenId, deviceId, 1, Start, Start.AddHours(1));
        BearerTokenRecord replacement = MakeRecord(Guid.NewGuid(), deviceId, 2, rotatedAt, rotatedAt.AddHours(1));
        Assert.True(await store.TryIssueAsync(oldRecord));
        Assert.True(await store.TryRotateAsync(oldTokenId, replacement, rotatedAt));

        DateTimeOffset later = rotatedAt.AddMinutes(5);
        Assert.False(await store.TryRevokeAsync(oldTokenId, later));
        BearerTokenRecord oldAfter = (await store.ListAsync()).Single(record => record.TokenId == oldTokenId);
        Assert.Equal(rotatedAt, oldAfter.RevokedAt);
        Assert.Equal(replacement.TokenId, oldAfter.ReplacedByTokenId);

        Assert.True(await store.TryRevokeAsync(replacement.TokenId, later));
        Assert.False(await store.TryRevokeAsync(replacement.TokenId, later));
        Assert.Equal(0, await store.TryRevokeDeviceAsync(deviceId, later));
        Assert.Equal(later, (await store.ListAsync()).Single(record => record.TokenId == replacement.TokenId).RevokedAt);

        InMemoryBearerTokenStore deviceStore = new();
        Guid otherDevice = Guid.NewGuid();
        BearerTokenRecord active = MakeRecord(Guid.NewGuid(), otherDevice, 5, Start);
        Assert.True(await deviceStore.TryIssueAsync(active));
        Assert.Equal(1, await deviceStore.TryRevokeDeviceAsync(otherDevice, Start.AddMinutes(1)));
        Assert.Equal(0, await deviceStore.TryRevokeDeviceAsync(otherDevice, Start.AddMinutes(2)));
        Assert.Equal(Start.AddMinutes(1), Assert.Single(await deviceStore.ListAsync()).RevokedAt);
        Assert.False(await deviceStore.TryRevokeAsync(active.TokenId, Start.AddMinutes(3)));
    }

    [Fact]
    public async Task JsonBackedStore_RoundTrip_StoresOnlyDigests_AndPreservesLifecycle()
    {
        ManualTimeProvider clock = new(Start);
        JsonBackedStore store = JsonBackedStore.Create();
        BearerTokenService service = new(store, clock);

        using IssuedBearerToken first = await service.IssueAsync("keep", TimeSpan.FromHours(4));
        string firstToken = first.RevealSecret();
        clock.Advance(TimeSpan.FromMinutes(1));
        BearerTokenRotationResult rotation = await service.RotateAsync(first.TokenId, TimeSpan.FromHours(8));
        Assert.True(rotation.Succeeded);
        using IssuedBearerToken second = rotation.Issued!;
        string secondToken = second.RevealSecret();
        clock.Advance(TimeSpan.FromMinutes(1));
        using IssuedBearerToken revoked = await service.IssueAsync("revoke-me");
        string revokedToken = revoked.RevealSecret();
        Assert.True(await service.RevokeAsync(revoked.TokenId));
        using IssuedBearerToken expired = await service.IssueAsync("expire-me", TimeSpan.FromMinutes(1));
        string expiredToken = expired.RevealSecret();

        string json = store.Json;
        foreach (string secret in new[] { firstToken, secondToken, revokedToken, expiredToken })
        {
            Assert.DoesNotContain(secret, json, StringComparison.Ordinal);
        }

        string expectedDigest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secondToken)));
        Assert.Contains(expectedDigest, json, StringComparison.Ordinal);
        Assert.Equal(4, (await store.ListAsync()).Count);

        clock.Advance(TimeSpan.FromMinutes(1));
        JsonBackedStore restoredStore = await JsonBackedStore.RestoreAsync(json);
        BearerTokenService restored = new(restoredStore, clock);
        Assert.True((await restored.AuthenticateAsync(secondToken)).Succeeded);
        Assert.Equal(BearerTokenFailureReason.Rotated, (await restored.AuthenticateAsync(firstToken)).FailureReason);
        Assert.Equal(BearerTokenFailureReason.Revoked, (await restored.AuthenticateAsync(revokedToken)).FailureReason);
        Assert.Equal(BearerTokenFailureReason.Expired, (await restored.AuthenticateAsync(expiredToken)).FailureReason);
        Assert.Equal(4, (await restored.ListAsync()).Count);

        BearerTokenRotationResult afterRestart = await restored.RotateAsync(second.TokenId, TimeSpan.FromHours(8));
        Assert.True(afterRestart.Succeeded);
        using IssuedBearerToken third = afterRestart.Issued!;
        string thirdToken = third.RevealSecret();
        Assert.DoesNotContain(secondToken, restoredStore.Json, StringComparison.Ordinal);
        Assert.DoesNotContain(thirdToken, restoredStore.Json, StringComparison.Ordinal);

        JsonBackedStore restoredAgainStore = await JsonBackedStore.RestoreAsync(restoredStore.Json);
        BearerTokenService restoredAgain = new(restoredAgainStore, clock);
        Assert.True((await restoredAgain.AuthenticateAsync(thirdToken)).Succeeded);
        Assert.Equal(BearerTokenFailureReason.Rotated, (await restoredAgain.AuthenticateAsync(secondToken)).FailureReason);
        Assert.Equal(BearerTokenFailureReason.Revoked, (await restoredAgain.AuthenticateAsync(revokedToken)).FailureReason);
        Assert.Equal(BearerTokenFailureReason.Expired, (await restoredAgain.AuthenticateAsync(expiredToken)).FailureReason);
        Assert.Equal(5, (await restoredAgain.ListAsync()).Count);
    }

    [Fact]
    public async Task CorruptStoredRecords_FailClosed()
    {
        ManualTimeProvider clock = new(Start);
        RecordingStore recording = new(new InMemoryBearerTokenStore());
        BearerTokenService service = new(recording, clock);
        using IssuedBearerToken issued = await service.IssueAsync("victim");
        string token = issued.RevealSecret();
        BearerTokenRecord canonical = recording.ObservedRecords.Single(record => record.TokenId == issued.TokenId);

        BearerTokenRecord[] corrupt =
        [
            canonical with { DeviceId = Guid.Empty },
            canonical with { Label = string.Empty },
            canonical with { ExpiresAt = canonical.IssuedAt },
            canonical with { IssuedAt = default },
            canonical with { RevokedAt = null, ReplacedByTokenId = Guid.NewGuid() },
            canonical with { Digest = default },
        ];

        foreach (BearerTokenRecord record in corrupt)
        {
            SnapshotStore stub = new([record]);
            BearerTokenService corruptService = new(stub, clock);
            BearerTokenAuthenticationResult result = await corruptService.AuthenticateAsync(token);
            Assert.False(result.Succeeded);
            Assert.Null(result.Identity);
            Assert.Equal(BearerTokenFailureReason.NotFound, result.FailureReason);
            Assert.Empty(await corruptService.ListAsync());
        }

        BearerTokenRecord futureRecord = canonical with { IssuedAt = Start.AddMinutes(1), ExpiresAt = Start.AddMinutes(2) };
        BearerTokenService futureService = new(new SnapshotStore([futureRecord]), clock);
        Assert.Equal(BearerTokenFailureReason.NotFound, (await futureService.AuthenticateAsync(token)).FailureReason);
        Assert.Single(await futureService.ListAsync());

        Assert.True((await service.AuthenticateAsync(token)).Succeeded);
        Assert.True((await service.ListAsync()).Any());
    }

    [Fact]
    public async Task ObservedStoreRecords_NeverContainPlaintext_ThroughFullLifecycle()
    {
        RecordingStore store = new(new InMemoryBearerTokenStore());
        ManualTimeProvider clock = new(Start);
        BearerTokenService service = new(store, clock);
        using IssuedBearerToken first = await service.IssueAsync("capture");
        string firstToken = first.RevealSecret();
        Assert.True((await service.AuthenticateAsync(firstToken)).Succeeded);
        clock.Advance(TimeSpan.FromMinutes(1));
        BearerTokenRotationResult rotation = await service.RotateAsync(first.TokenId);
        Assert.True(rotation.Succeeded);
        using IssuedBearerToken second = rotation.Issued!;
        string secondToken = second.RevealSecret();
        Assert.True(await service.RevokeAsync(second.TokenId));

        IReadOnlyList<BearerTokenRecord> observed = store.ObservedRecords;
        Assert.NotEmpty(observed);
        string serialized = JsonSerializer.Serialize(observed);
        foreach (string secret in new[] { firstToken, secondToken })
        {
            Assert.DoesNotContain(secret, serialized, StringComparison.Ordinal);
            foreach (BearerTokenRecord record in observed)
            {
                Assert.Equal(32, record.Digest.AsSpan().Length);
                Assert.DoesNotContain(secret, record.ToString(), StringComparison.Ordinal);
                Assert.DoesNotContain(secret, JsonSerializer.Serialize(record), StringComparison.Ordinal);
                Assert.DoesNotContain(secret, Encoding.UTF8.GetString(record.Digest.ToArray()), StringComparison.Ordinal);
            }
        }
    }

    private static BearerTokenRecord MakeRecord(
        Guid tokenId,
        Guid deviceId,
        byte digestSeed,
        DateTimeOffset issuedAt,
        DateTimeOffset? expiresAt = null,
        DateTimeOffset? revokedAt = null,
        Guid? replacedBy = null)
    {
        byte[] digest = new byte[BearerTokenDigest.ByteLength];
        digest[0] = digestSeed;
        digest[^1] = (byte)(digestSeed ^ 0x5A);
        return new BearerTokenRecord
        {
            TokenId = tokenId,
            DeviceId = deviceId,
            Label = $"device-{digestSeed}",
            Digest = BearerTokenDigest.FromBytes(digest),
            IssuedAt = issuedAt,
            ExpiresAt = expiresAt ?? issuedAt.AddHours(1),
            RevokedAt = revokedAt,
            ReplacedByTokenId = replacedBy,
        };
    }

    private sealed class SnapshotStore(IReadOnlyList<BearerTokenRecord> records) : IBearerTokenStore
    {
        public ValueTask<IReadOnlyList<BearerTokenRecord>> ListAsync(CancellationToken cancellationToken = default)
        {
            return ValueTask.FromResult(records);
        }

        public ValueTask<bool> TryIssueAsync(BearerTokenRecord record, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public ValueTask<bool> TryRevokeAsync(Guid tokenId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public ValueTask<int> TryRevokeDeviceAsync(Guid deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public ValueTask<bool> TryRotateAsync(Guid tokenId, BearerTokenRecord replacement, DateTimeOffset rotatedAt, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
