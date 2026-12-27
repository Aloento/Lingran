namespace TsubasaSharp.V1.Auth.Tests;

public sealed class TokenLifecycleTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    [Fact]
    public async Task Expiry_IsExclusive_AndCheckedOnEveryRequest()
    {
        ManualTimeProvider clock = new(Start);
        BearerTokenService service = new(new InMemoryBearerTokenStore(), clock);
        using IssuedBearerToken issued = await service.IssueAsync("expiring", TimeSpan.FromHours(1));
        string token = issued.RevealSecret();

        Assert.True((await service.AuthenticateAsync(token)).Succeeded);
        clock.Advance(TimeSpan.FromHours(1) - TimeSpan.FromTicks(1));
        Assert.True((await service.AuthenticateAsync(token)).Succeeded);
        clock.Advance(TimeSpan.FromTicks(1));

        BearerTokenAuthenticationResult expired = await service.AuthenticateAsync(token);
        Assert.False(expired.Succeeded);
        Assert.Null(expired.Identity);
        Assert.Equal(BearerTokenFailureReason.Expired, expired.FailureReason);

        clock.Advance(TimeSpan.FromDays(1));
        Assert.Equal(BearerTokenFailureReason.Expired, (await service.AuthenticateAsync(token)).FailureReason);
    }

    [Fact]
    public async Task Revoke_IsImmediate_Idempotent_AndRecorded()
    {
        ManualTimeProvider clock = new(Start);
        InMemoryBearerTokenStore store = new();
        BearerTokenService service = new(store, clock);
        using IssuedBearerToken issued = await service.IssueAsync("revocable");
        string token = issued.RevealSecret();
        clock.Advance(TimeSpan.FromMinutes(5));

        Assert.True(await service.RevokeAsync(issued.TokenId));
        Assert.False(await service.RevokeAsync(issued.TokenId));
        Assert.False(await service.RevokeAsync(Guid.NewGuid()));
        Assert.False(await service.RevokeAsync(Guid.Empty));
        Assert.Equal(0, await service.RevokeDeviceAsync(issued.DeviceId));

        BearerTokenAuthenticationResult result = await service.AuthenticateAsync(token);
        Assert.False(result.Succeeded);
        Assert.Equal(BearerTokenFailureReason.Revoked, result.FailureReason);

        BearerTokenDescriptor descriptor = Assert.Single(await service.ListAsync());
        Assert.Equal(issued.TokenId, descriptor.TokenId);
        Assert.Equal(issued.DeviceId, descriptor.DeviceId);
        Assert.Equal("revocable", descriptor.Label);
        Assert.Equal(issued.IssuedAt, descriptor.IssuedAt);
        Assert.Equal(issued.ExpiresAt, descriptor.ExpiresAt);
        Assert.Equal(Start.AddMinutes(5), descriptor.RevokedAt);
        Assert.Null(descriptor.ReplacedByTokenId);
        Assert.Single(await store.ListAsync());
    }

    [Fact]
    public async Task Rotation_RevokesOldToken_AndIssuesNewTokenForSameDevice()
    {
        ManualTimeProvider clock = new(Start);
        BearerTokenService service = new(new InMemoryBearerTokenStore(), clock);
        using IssuedBearerToken first = await service.IssueAsync("rotating", TimeSpan.FromHours(1));
        string firstToken = first.RevealSecret();
        clock.Advance(TimeSpan.FromMinutes(10));

        BearerTokenRotationResult rotation = await service.RotateAsync(first.TokenId, TimeSpan.FromHours(2));
        Assert.True(rotation.Succeeded);
        Assert.Equal(BearerTokenFailureReason.None, rotation.FailureReason);
        using IssuedBearerToken second = Assert.IsType<IssuedBearerToken>(rotation.Issued);
        string secondToken = second.RevealSecret();

        Assert.NotEqual(firstToken, secondToken);
        Assert.NotEqual(first.TokenId, second.TokenId);
        Assert.Equal(first.DeviceId, second.DeviceId);
        Assert.Equal("rotating", second.Label);
        Assert.Equal(clock.GetUtcNow(), second.IssuedAt);
        Assert.Equal(clock.GetUtcNow().AddHours(2), second.ExpiresAt);

        BearerTokenAuthenticationResult oldResult = await service.AuthenticateAsync(firstToken);
        Assert.False(oldResult.Succeeded);
        Assert.Equal(BearerTokenFailureReason.Rotated, oldResult.FailureReason);
        BearerTokenAuthenticationResult newResult = await service.AuthenticateAsync(secondToken);
        Assert.True(newResult.Succeeded);
        Assert.NotNull(newResult.Identity);
        Assert.Equal(second.TokenId, newResult.Identity.TokenId);
        Assert.Equal(first.DeviceId, newResult.Identity.DeviceId);
        Assert.Equal("rotating", newResult.Identity.Label);

        IReadOnlyList<BearerTokenDescriptor> descriptors = await service.ListAsync();
        Assert.Equal(2, descriptors.Count);
        BearerTokenDescriptor oldDescriptor = Assert.Single(descriptors, descriptor => descriptor.TokenId == first.TokenId);
        Assert.Equal(clock.GetUtcNow(), oldDescriptor.RevokedAt);
        Assert.Equal(second.TokenId, oldDescriptor.ReplacedByTokenId);
        BearerTokenDescriptor newDescriptor = Assert.Single(descriptors, descriptor => descriptor.TokenId == second.TokenId);
        Assert.Null(newDescriptor.RevokedAt);
        Assert.Null(newDescriptor.ReplacedByTokenId);
        Assert.DoesNotContain(secondToken, newDescriptor.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(typeof(BearerTokenDescriptor).GetProperties(), property => property.PropertyType == typeof(BearerTokenDigest));
    }

    [Fact]
    public async Task Rotation_RejectsExpiredRevokedRotatedAndUnknownTokens()
    {
        ManualTimeProvider clock = new(Start);
        InMemoryBearerTokenStore store = new();
        BearerTokenService service = new(store, clock);

        using IssuedBearerToken revoked = await service.IssueAsync("revoked");
        Assert.True(await service.RevokeAsync(revoked.TokenId));
        BearerTokenRotationResult revokedAttempt = await service.RotateAsync(revoked.TokenId);
        Assert.False(revokedAttempt.Succeeded);
        Assert.Null(revokedAttempt.Issued);
        Assert.Equal(BearerTokenFailureReason.Revoked, revokedAttempt.FailureReason);

        using IssuedBearerToken expired = await service.IssueAsync("expired", TimeSpan.FromMinutes(1));
        clock.Advance(TimeSpan.FromMinutes(1));
        BearerTokenRotationResult expiredAttempt = await service.RotateAsync(expired.TokenId);
        Assert.False(expiredAttempt.Succeeded);
        Assert.Null(expiredAttempt.Issued);
        Assert.Equal(BearerTokenFailureReason.Expired, expiredAttempt.FailureReason);

        using IssuedBearerToken rotating = await service.IssueAsync("rotating");
        BearerTokenRotationResult first = await service.RotateAsync(rotating.TokenId);
        Assert.True(first.Succeeded);
        using IssuedBearerToken successor = first.Issued!;

        BearerTokenRotationResult second = await service.RotateAsync(rotating.TokenId);
        Assert.False(second.Succeeded);
        Assert.Null(second.Issued);
        Assert.Equal(BearerTokenFailureReason.Rotated, second.FailureReason);

        BearerTokenRotationResult unknown = await service.RotateAsync(Guid.NewGuid());
        Assert.False(unknown.Succeeded);
        Assert.Equal(BearerTokenFailureReason.NotFound, unknown.FailureReason);
        BearerTokenRotationResult empty = await service.RotateAsync(Guid.Empty);
        Assert.False(empty.Succeeded);
        Assert.Equal(BearerTokenFailureReason.NotFound, empty.FailureReason);
        Assert.Equal(4, (await store.ListAsync()).Count);
    }

    [Fact]
    public async Task Rotation_InvalidLifetime_LeavesTokenActive()
    {
        ManualTimeProvider clock = new(Start);
        InMemoryBearerTokenStore store = new();
        BearerTokenService service = new(store, clock);
        using IssuedBearerToken issued = await service.IssueAsync("retained");
        string token = issued.RevealSecret();

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => service.RotateAsync(issued.TokenId, TimeSpan.Zero).AsTask());
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => service.RotateAsync(issued.TokenId, TimeSpan.FromDays(91)).AsTask());

        Assert.Single(await store.ListAsync());
        Assert.True((await service.AuthenticateAsync(token)).Succeeded);
        BearerTokenRotationResult valid = await service.RotateAsync(issued.TokenId);
        Assert.True(valid.Succeeded);
        valid.Issued!.Dispose();
    }

    [Fact]
    public async Task RevokeDevice_RevokesActiveSuccessor_AndPreservesHistory()
    {
        ManualTimeProvider clock = new(Start);
        BearerTokenService service = new(new InMemoryBearerTokenStore(), clock);
        using IssuedBearerToken first = await service.IssueAsync("device", TimeSpan.FromHours(1));
        string firstToken = first.RevealSecret();
        clock.Advance(TimeSpan.FromMinutes(1));
        BearerTokenRotationResult rotation = await service.RotateAsync(first.TokenId, TimeSpan.FromHours(1));
        using IssuedBearerToken second = rotation.Issued!;
        string secondToken = second.RevealSecret();
        DateTimeOffset firstRevokedAt = clock.GetUtcNow();
        BearerTokenDescriptor before = (await service.ListAsync()).Single(descriptor => descriptor.TokenId == first.TokenId);
        Assert.Equal(firstRevokedAt, before.RevokedAt);
        Assert.Equal(second.TokenId, before.ReplacedByTokenId);

        clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(1, await service.RevokeDeviceAsync(first.DeviceId));
        Assert.Equal(0, await service.RevokeDeviceAsync(first.DeviceId));
        Assert.Equal(0, await service.RevokeDeviceAsync(Guid.Empty));

        IReadOnlyList<BearerTokenDescriptor> descriptors = await service.ListAsync();
        BearerTokenDescriptor oldAfter = descriptors.Single(descriptor => descriptor.TokenId == first.TokenId);
        Assert.Equal(firstRevokedAt, oldAfter.RevokedAt);
        Assert.Equal(second.TokenId, oldAfter.ReplacedByTokenId);
        BearerTokenDescriptor newAfter = descriptors.Single(descriptor => descriptor.TokenId == second.TokenId);
        Assert.Equal(clock.GetUtcNow(), newAfter.RevokedAt);
        Assert.Null(newAfter.ReplacedByTokenId);

        Assert.Equal(BearerTokenFailureReason.Rotated, (await service.AuthenticateAsync(firstToken)).FailureReason);
        Assert.Equal(BearerTokenFailureReason.Revoked, (await service.AuthenticateAsync(secondToken)).FailureReason);
    }
}
