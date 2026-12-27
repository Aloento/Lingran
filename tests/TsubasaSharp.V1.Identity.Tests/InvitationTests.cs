using System.Text;

namespace TsubasaSharp.V1.Identity.Tests;

public sealed class InvitationTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 15, 12, 0, 0, TimeSpan.Zero);

    private static ValueTask<IssuedInvitation> IssueAsync(
        InvitationService service,
        TestMembership membership,
        DateTimeOffset expiresAt,
        int maxUses = InvitationService.DefaultMaxUses,
        MembershipPermissions permissions = MembershipPermissions.UseSharedResources,
        IdentityId? issuerId = null)
        => service.IssueAsync(
            new InvitationIssueRequest(membership.Id, issuerId ?? membership.Founder.Id, permissions, expiresAt, maxUses),
            membership.State);

    [Fact]
    public async Task Issued_tokens_have_256_random_bits_and_publish_only_a_sha256_digest()
    {
        using var membership = new TestMembership();
        var clock = new ManualTimeProvider(T0);
        var service = new InvitationService(new InMemoryInvitationStore(), clock);
        var tokens = new HashSet<string>(StringComparer.Ordinal);
        var ids = new HashSet<InvitationId>();

        for (int index = 0; index < 16; index++)
        {
            using IssuedInvitation issued = await IssueAsync(service, membership, T0.AddHours(1));
            string token = issued.RevealToken();

            Assert.Equal(43, token.Length);
            Assert.Matches("^[A-Za-z0-9_-]{43}$", token);
            Assert.DoesNotContain('=', token);
            Assert.Equal(issued.Record.TokenDigest, InvitationTokenCodec.Digest(token));
            Assert.Equal(
                Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(token))).ToLowerInvariant(),
                issued.Record.TokenDigest.Value);
            Assert.DoesNotContain(token, issued.ToString());
            Assert.Equal(0, issued.Record.Uses);
            Assert.True(tokens.Add(token));
            Assert.True(ids.Add(issued.Record.Id));
        }

        Assert.Equal(16, tokens.Count);
        Assert.Equal(16, ids.Count);
    }

    [Fact]
    public async Task Disposed_issued_invitation_zeroizes_its_revealed_token()
    {
        using var membership = new TestMembership();
        var service = new InvitationService(new InMemoryInvitationStore(), new ManualTimeProvider(T0));
        IssuedInvitation issued = await IssueAsync(service, membership, T0.AddHours(1));
        string token = issued.RevealToken();
        Assert.NotEmpty(token);

        issued.Dispose();
        Assert.Throws<ObjectDisposedException>(() => issued.RevealToken());
        issued.Dispose();
        Assert.False(issued.Record.Id.IsEmpty);
    }

    [Fact]
    public async Task Issue_enforces_authority_permission_subset_expiry_and_use_caps()
    {
        using var membership = new TestMembership();
        var clock = new ManualTimeProvider(T0);
        var service = new InvitationService(new InMemoryInvitationStore(), clock);
        IdentityKeyPair viewer = membership.NewMember(MembershipPermissions.UseSharedResources, "Viewer");
        IdentityKeyPair inviter = membership.NewMember(MembershipPermissions.ManageInvitations, "Inviter");
        DateTimeOffset expires = T0.AddHours(1);

        await Assert.ThrowsAsync<IdentityValidationException>(
            () => IssueAsync(service, membership, expires, issuerId: viewer.Id).AsTask());
        await Assert.ThrowsAsync<IdentityValidationException>(
            () => IssueAsync(service, membership, expires, issuerId: inviter.Id).AsTask());
        using IssuedInvitation byInviter = await IssueAsync(service, membership, expires, issuerId: inviter.Id,
            permissions: MembershipPermissions.ManageInvitations);
        Assert.Equal(MembershipPermissions.ManageInvitations, byInviter.Record.Permissions);
        await Assert.ThrowsAsync<IdentityValidationException>(
            () => service.IssueAsync(new InvitationIssueRequest(MembershipId.New(), membership.Founder.Id,
                MembershipPermissions.UseSharedResources, expires), membership.State).AsTask());
        await Assert.ThrowsAsync<IdentityValidationException>(
            () => service.IssueAsync(new InvitationIssueRequest(membership.Id, membership.Founder.Id,
                MembershipPermissions.None, expires), membership.State).AsTask());
        await Assert.ThrowsAsync<IdentityValidationException>(
            () => service.IssueAsync(new InvitationIssueRequest(membership.Id, membership.Founder.Id,
                (MembershipPermissions)0x100, expires), membership.State).AsTask());

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            () => IssueAsync(service, membership, expires, maxUses: 0).AsTask());
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            () => IssueAsync(service, membership, expires, maxUses: InvitationService.MaximumUses + 1).AsTask());
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            () => IssueAsync(service, membership, T0).AsTask());
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            () => IssueAsync(service, membership, T0.Add(InvitationService.MaximumLifetime).AddSeconds(1)).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(
            () => IssueAsync(service, membership, expires.ToOffset(TimeSpan.FromHours(1))).AsTask());

        using IssuedInvitation boundary = await IssueAsync(service, membership, T0.AddHours(24), maxUses: InvitationService.MaximumUses);
        Assert.Equal(InvitationService.MaximumUses, boundary.Record.MaxUses);
        Assert.Equal(T0, boundary.Record.CreatedAt);
        Assert.Equal(MembershipPermissions.UseSharedResources, boundary.Record.Permissions);

        using IssuedInvitation allPermissions = await IssueAsync(service, membership, T0.AddHours(2),
            permissions: MembershipPermissions.All);
        Assert.Equal(MembershipPermissions.All, allPermissions.Record.Permissions);
    }

    [Fact]
    public async Task Redemption_consumes_uses_and_stops_at_the_cap()
    {
        using var membership = new TestMembership();
        var clock = new ManualTimeProvider(T0);
        var service = new InvitationService(new InMemoryInvitationStore(), clock);
        using IssuedInvitation issued = await IssueAsync(service, membership, T0.AddHours(1), maxUses: 3);
        string token = issued.RevealToken();
        InvitationRecord original = issued.Record;

        InvitationConsumption first = await service.RedeemAsync(token, membership.State);
        Assert.Equal(InvitationRedemptionStatus.Redeemed, first.Status);
        Assert.True(first.IsRedeemed);
        Assert.Equal(1, first.Invitation!.Uses);

        InvitationConsumption second = await service.RedeemAsync(token, membership.State);
        Assert.Equal(InvitationRedemptionStatus.Redeemed, second.Status);
        Assert.Equal(2, second.Invitation!.Uses);

        InvitationConsumption third = await service.RedeemAsync(token, membership.State);
        Assert.Equal(InvitationRedemptionStatus.Redeemed, third.Status);
        Assert.Equal(3, third.Invitation!.Uses);

        InvitationConsumption fourth = await service.RedeemAsync(token, membership.State);
        Assert.Equal(InvitationRedemptionStatus.Exhausted, fourth.Status);
        Assert.False(fourth.IsRedeemed);
        Assert.Equal(3, fourth.Invitation!.Uses);

        Assert.Equal(0, original.Uses);
        InvitationRecord persisted = Assert.Single(await service.ListAsync(membership.Id, membership.Founder.Id, membership.State));
        Assert.Equal(3, persisted.Uses);
    }

    [Fact]
    public async Task Malformed_unknown_and_wrong_membership_tokens_are_rejected_without_consumption()
    {
        using var membership = new TestMembership();
        using var other = new TestMembership();
        var service = new InvitationService(new InMemoryInvitationStore(), new ManualTimeProvider(T0));
        using IssuedInvitation issued = await IssueAsync(service, membership, T0.AddHours(1));
        string token = issued.RevealToken();

        Assert.Equal(InvitationRedemptionStatus.MalformedToken, (await service.RedeemAsync(null, membership.State)).Status);
        Assert.Equal(InvitationRedemptionStatus.MalformedToken, (await service.RedeemAsync("", membership.State)).Status);
        Assert.Equal(InvitationRedemptionStatus.MalformedToken, (await service.RedeemAsync("not-a-token", membership.State)).Status);
        Assert.Equal(InvitationRedemptionStatus.MalformedToken, (await service.RedeemAsync(token + "=", membership.State)).Status);
        Assert.Equal(InvitationRedemptionStatus.MalformedToken, (await service.RedeemAsync(token[..^1] + "!", membership.State)).Status);

        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        int finalIndex = alphabet.IndexOf(token[^1]);
        Assert.True(finalIndex >= 0 && (finalIndex & 3) == 0);
        string nonCanonical = token[..^1] + alphabet[finalIndex + 1];
        Assert.Equal(InvitationRedemptionStatus.MalformedToken, (await service.RedeemAsync(nonCanonical, membership.State)).Status);

        string unknown = InvitationTokenCodec.Encode(RandomNumberGenerator.GetBytes(32));
        Assert.NotEqual(token, unknown);
        InvitationConsumption unknownResult = await service.RedeemAsync(unknown, membership.State);
        Assert.Equal(InvitationRedemptionStatus.NotFound, unknownResult.Status);
        Assert.Null(unknownResult.Invitation);

        InvitationConsumption wrongMembership = await service.RedeemAsync(token, other.State);
        Assert.Equal(InvitationRedemptionStatus.NotFound, wrongMembership.Status);
        Assert.Null(wrongMembership.Invitation);

        Assert.Equal(0, Assert.Single(await service.ListAsync(membership.Id, membership.Founder.Id, membership.State)).Uses);
        Assert.True((await service.RedeemAsync(token, membership.State)).IsRedeemed);
    }

    [Fact]
    public async Task Expiry_is_exclusive_and_does_not_consume_a_use()
    {
        using var membership = new TestMembership();
        var clock = new ManualTimeProvider(T0);
        var service = new InvitationService(new InMemoryInvitationStore(), clock);
        DateTimeOffset expiry = T0.AddHours(1);
        using IssuedInvitation issued = await IssueAsync(service, membership, expiry);
        string token = issued.RevealToken();

        clock.Set(expiry);
        InvitationConsumption atExpiry = await service.RedeemAsync(token, membership.State);
        Assert.Equal(InvitationRedemptionStatus.Expired, atExpiry.Status);
        Assert.Equal(0, atExpiry.Invitation!.Uses);
        clock.Advance(TimeSpan.FromTicks(1));
        Assert.Equal(InvitationRedemptionStatus.Expired, (await service.RedeemAsync(token, membership.State)).Status);

        clock.Set(expiry.AddTicks(-1));
        InvitationConsumption beforeExpiry = await service.RedeemAsync(token, membership.State);
        Assert.Equal(InvitationRedemptionStatus.Redeemed, beforeExpiry.Status);
        Assert.Equal(1, beforeExpiry.Invitation!.Uses);
    }

    [Fact]
    public async Task Revocation_is_permanent_even_past_expiry_and_consumes_no_use()
    {
        using var membership = new TestMembership();
        var clock = new ManualTimeProvider(T0);
        var service = new InvitationService(new InMemoryInvitationStore(), clock);
        DateTimeOffset expiry = T0.AddHours(1);
        using IssuedInvitation issued = await IssueAsync(service, membership, expiry);
        string token = issued.RevealToken();

        InvitationRecord? revoked = await service.RevokeAsync(issued.Record.Id, membership.Founder.Id, membership.State);
        Assert.NotNull(revoked);
        Assert.True(revoked!.IsRevoked);
        Assert.Equal(T0, revoked.RevokedAt);
        Assert.Equal(0, revoked.Uses);

        clock.Advance(TimeSpan.FromMinutes(5));
        InvitationRecord? again = await service.RevokeAsync(issued.Record.Id, membership.Founder.Id, membership.State);
        Assert.Equal(T0, again!.RevokedAt);
        InvitationConsumption denied = await service.RedeemAsync(token, membership.State);
        Assert.Equal(InvitationRedemptionStatus.Revoked, denied.Status);
        Assert.Equal(0, denied.Invitation!.Uses);

        clock.Set(expiry.AddHours(1));
        Assert.Equal(InvitationRedemptionStatus.Revoked, (await service.RedeemAsync(token, membership.State)).Status);
        Assert.Null(await service.RevokeAsync(InvitationId.New(), membership.Founder.Id, membership.State));
    }

    [Fact]
    public async Task Invitation_management_requires_an_active_manager_and_matching_membership()
    {
        using var membership = new TestMembership();
        using var other = new TestMembership();
        var service = new InvitationService(new InMemoryInvitationStore(), new ManualTimeProvider(T0));
        IdentityKeyPair viewer = membership.NewMember(MembershipPermissions.UseSharedResources, "Viewer");
        using IssuedInvitation issued = await IssueAsync(service, membership, T0.AddHours(1));

        await Assert.ThrowsAsync<UnauthorizedAccessException>(
            () => service.ListAsync(membership.Id, viewer.Id, membership.State).AsTask());
        await Assert.ThrowsAsync<UnauthorizedAccessException>(
            () => service.RevokeAsync(issued.Record.Id, viewer.Id, membership.State).AsTask());
        await Assert.ThrowsAsync<IdentityValidationException>(
            () => service.ListAsync(membership.Id, other.Founder.Id, other.State).AsTask());
        await Assert.ThrowsAsync<IdentityValidationException>(
            () => service.RevokeAsync(issued.Record.Id, other.Founder.Id, other.State).AsTask());

        InvitationRecord? stillThere = Assert.Single(await service.ListAsync(membership.Id, membership.Founder.Id, membership.State));
        Assert.False(stillThere.IsRevoked);
        Assert.Equal(0, stillThere.Uses);
    }

    [Fact]
    public async Task Redemption_rechecks_the_current_authority_and_permissions_of_the_issuer()
    {
        using var membership = new TestMembership();
        var service = new InvitationService(new InMemoryInvitationStore(), new ManualTimeProvider(T0));
        using IssuedInvitation permissionInvite = await IssueAsync(service, membership, T0.AddHours(1),
            permissions: MembershipPermissions.ManageShares | MembershipPermissions.UseSharedResources);
        using IssuedInvitation demotionInvite = await IssueAsync(service, membership, T0.AddHours(1));
        string permissionToken = permissionInvite.RevealToken();
        string demotionToken = demotionInvite.RevealToken();

        MembershipPermissions reduced = MembershipPermissions.All & ~MembershipPermissions.ManageShares;
        membership.Append(MembershipRecord.CreateUpdate(membership.Founder, membership.Id, membership.Log.NextLamport,
            membership.Founder.Id, reduced, "Founder"));

        InvitationConsumption missingPermission = await service.RedeemAsync(permissionToken, membership.State);
        Assert.Equal(InvitationRedemptionStatus.IssuerNotAuthorized, missingPermission.Status);
        Assert.False(missingPermission.IsRedeemed);
        Assert.Equal(0, missingPermission.Invitation!.Uses);

        using IssuedInvitation stillAllowed = await IssueAsync(service, membership, T0.AddHours(1));
        Assert.True((await service.RedeemAsync(stillAllowed.RevealToken(), membership.State)).IsRedeemed);

        IdentityKeyPair secondManager = membership.NewMember(reduced, "Second manager");
        membership.Append(MembershipRecord.CreateUpdate(secondManager, membership.Id, membership.Log.NextLamport,
            membership.Founder.Id, MembershipPermissions.UseSharedResources, "Founder"));

        InvitationConsumption demoted = await service.RedeemAsync(demotionToken, membership.State);
        Assert.Equal(InvitationRedemptionStatus.IssuerNotAuthorized, demoted.Status);
        Assert.Equal(0, demoted.Invitation!.Uses);
        Assert.False(membership.State.HasPermission(membership.Founder.Id, MembershipPermissions.ManageInvitations));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    public async Task Concurrent_redemption_never_exceeds_the_use_cap(int maxUses)
    {
        using var membership = new TestMembership();
        var service = new InvitationService(new InMemoryInvitationStore(), new ManualTimeProvider(T0));
        using IssuedInvitation issued = await IssueAsync(service, membership, T0.AddHours(1), maxUses);
        string token = issued.RevealToken();

        const int attempts = 48;
        Task<InvitationConsumption>[] tasks = Enumerable.Range(0, attempts)
            .Select(_ => Task.Run(async () => await service.RedeemAsync(token, membership.State)))
            .ToArray();
        InvitationConsumption[] results = await Task.WhenAll(tasks);

        Assert.Equal(maxUses, results.Count(result => result.IsRedeemed));
        Assert.Equal(attempts - maxUses, results.Count(result => result.Status == InvitationRedemptionStatus.Exhausted));
        Assert.All(results.Where(result => result.IsRedeemed), result => Assert.Equal(InvitationRedemptionStatus.Redeemed, result.Status));
        Assert.Equal(maxUses, Assert.Single(await service.ListAsync(membership.Id, membership.Founder.Id, membership.State)).Uses);
    }

    [Fact]
    public async Task File_store_persists_only_digests_survives_reload_and_keeps_revocation()
    {
        using var temp = new TempDirectory();
        string directory = temp.SubPath("invitations");
        using var membership = new TestMembership();
        var clock = new ManualTimeProvider(T0);
        var store = new FileInvitationStore(directory);
        var service = new InvitationService(store, clock);
        using IssuedInvitation issued = await IssueAsync(service, membership, T0.AddHours(2));
        string token = issued.RevealToken();
        InvitationRecord original = issued.Record;

        Assert.True(File.Exists(store.SnapshotPath));
        string snapshot = File.ReadAllText(store.SnapshotPath);
        Assert.Contains(original.TokenDigest.Value, snapshot);
        Assert.DoesNotContain(token, snapshot);
        Assert.True(InvitationTokenCodec.TryDecode(token, out byte[] raw));
        Assert.DoesNotContain(Convert.ToBase64String(raw), snapshot);
        Assert.DoesNotContain(Convert.ToHexString(raw).ToLowerInvariant(), snapshot);
        CryptographicOperations.ZeroMemory(raw);
        foreach (string file in Directory.GetFiles(store.DirectoryPath))
        {
            Assert.DoesNotContain(token, File.ReadAllText(file));
        }

        var reopenedStore = new FileInvitationStore(directory);
        var reopened = new InvitationService(reopenedStore, clock);
        InvitationRecord loaded = Assert.Single(await reopened.ListAsync(membership.Id, membership.Founder.Id, membership.State));
        Assert.Equal(original.Id, loaded.Id);
        Assert.Equal(original.TokenDigest, loaded.TokenDigest);
        Assert.Equal(original.MembershipId, loaded.MembershipId);
        Assert.Equal(original.IssuerId, loaded.IssuerId);
        Assert.Equal(original.Permissions, loaded.Permissions);
        Assert.Equal(original.CreatedAt, loaded.CreatedAt);
        Assert.Equal(original.ExpiresAt, loaded.ExpiresAt);
        Assert.Equal(original.MaxUses, loaded.MaxUses);
        Assert.Equal(original.Uses, loaded.Uses);
        Assert.Equal(original.RevokedAt, loaded.RevokedAt);

        InvitationConsumption redeemed = await reopened.RedeemAsync(token, membership.State);
        Assert.True(redeemed.IsRedeemed);
        Assert.Equal(1, redeemed.Invitation!.Uses);

        var afterRedeem = new InvitationService(new FileInvitationStore(directory), clock);
        Assert.Equal(1, Assert.Single(await afterRedeem.ListAsync(membership.Id, membership.Founder.Id, membership.State)).Uses);
        Assert.Equal(InvitationRedemptionStatus.Exhausted, (await afterRedeem.RedeemAsync(token, membership.State)).Status);

        InvitationRecord? revoked = await afterRedeem.RevokeAsync(original.Id, membership.Founder.Id, membership.State);
        Assert.NotNull(revoked);
        Assert.Equal(clock.GetUtcNow(), revoked!.RevokedAt);

        var afterRevoke = new InvitationService(new FileInvitationStore(directory), clock);
        InvitationRecord final = Assert.Single(await afterRevoke.ListAsync(membership.Id, membership.Founder.Id, membership.State));
        Assert.True(final.IsRevoked);
        Assert.Equal(1, final.Uses);
        Assert.Equal(InvitationRedemptionStatus.Revoked, (await afterRevoke.RedeemAsync(token, membership.State)).Status);
    }

    [Fact]
    public async Task File_store_rejects_corrupt_or_invariant_violating_snapshots_without_repairing_them()
    {
        using var temp = new TempDirectory();
        using var membership = new TestMembership();
        var store = new FileInvitationStore(temp.SubPath("invitations"));
        var service = new InvitationService(store, new ManualTimeProvider(T0));
        using IssuedInvitation issued = await IssueAsync(service, membership, T0.AddHours(1));
        string snapshotPath = store.SnapshotPath;
        string original = File.ReadAllText(snapshotPath);

        string invalidJson = "{ \"version\": 1, \"invitations\": [";
        File.WriteAllText(snapshotPath, invalidJson);
        await Assert.ThrowsAsync<InvalidDataException>(() => store.ListAsync(membership.Id).AsTask());
        Assert.Equal(invalidJson, File.ReadAllText(snapshotPath));

        string wrongVersion = original.Replace("\"version\": 1", "\"version\": 2", StringComparison.Ordinal);
        Assert.NotEqual(original, wrongVersion);
        File.WriteAllText(snapshotPath, wrongVersion);
        await Assert.ThrowsAsync<InvalidDataException>(() => store.ListAsync(membership.Id).AsTask());
        Assert.Equal(wrongVersion, File.ReadAllText(snapshotPath));

        string zeroUses = original.Replace("\"maxUses\": 1", "\"maxUses\": 0", StringComparison.Ordinal);
        Assert.NotEqual(original, zeroUses);
        File.WriteAllText(snapshotPath, zeroUses);
        await Assert.ThrowsAsync<InvalidDataException>(() => store.ListAsync(membership.Id).AsTask());
        Assert.Equal(zeroUses, File.ReadAllText(snapshotPath));

        File.WriteAllText(snapshotPath, original);
        Assert.Single(await store.ListAsync(membership.Id));
    }

    [Fact]
    public async Task File_store_serializes_concurrent_redemption_across_store_instances()
    {
        using var temp = new TempDirectory();
        string directory = temp.SubPath("invitations");
        using var membership = new TestMembership();
        var clock = new ManualTimeProvider(T0);
        var issuingStore = new FileInvitationStore(directory);
        var issuing = new InvitationService(issuingStore, clock);
        using IssuedInvitation issued = await IssueAsync(issuing, membership, T0.AddHours(1), maxUses: 4);
        string token = issued.RevealToken();

        InvitationService[] services =
        [
            new InvitationService(new FileInvitationStore(directory), clock),
            new InvitationService(new FileInvitationStore(directory), clock),
        ];
        const int attempts = 24;
        Task<InvitationConsumption>[] tasks = Enumerable.Range(0, attempts)
            .Select(index => Task.Run(async () => await services[index % services.Length].RedeemAsync(token, membership.State)))
            .ToArray();
        InvitationConsumption[] results = await Task.WhenAll(tasks);

        Assert.Equal(4, results.Count(result => result.IsRedeemed));
        Assert.Equal(attempts - 4, results.Count(result => result.Status == InvitationRedemptionStatus.Exhausted));
        Assert.Equal(4, Assert.Single(await issuingStore.ListAsync(membership.Id)).Uses);
    }
}
