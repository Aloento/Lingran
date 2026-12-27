namespace TsubasaSharp.V1.Identity.Tests;

public sealed class ShareGrantTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 15, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset DefaultExpiry = T0.AddHours(1);

    private static ShareGrant NewGrant(
        TestMembership membership,
        IdentityKeyPair grantee,
        ShareResourceId resourceId,
        SharePermissions permissions = SharePermissions.Read,
        long maxAuthorizations = 10,
        long maxBytes = 1000,
        DateTimeOffset? issuedAt = null,
        DateTimeOffset? expiresAt = null,
        IdentityKeyPair? grantor = null)
        => ShareGrant.Create(grantor ?? membership.Founder, membership.Id, resourceId, grantee.Id, permissions,
            new ShareQuota(maxAuthorizations, maxBytes), issuedAt ?? T0, expiresAt ?? DefaultExpiry);

    private static RecordId NewRecordId() => RecordId.FromBytes(RandomNumberGenerator.GetBytes(RecordId.ByteLength));

    private static ShareAccessRequest Request(
        ShareGrant grant,
        ShareRequestId requestId,
        SharePermissions permissions = SharePermissions.Read,
        long requestedBytes = 10)
        => new(grant.Id, permissions, requestedBytes, requestId);

    [Fact]
    public void Signed_grant_and_revocation_round_trip_and_reject_tampering()
    {
        using var membership = new TestMembership();
        IdentityKeyPair grantee = membership.NewMember(MembershipPermissions.UseSharedResources, "Grantee");
        ShareResourceId resourceId = ShareResourceId.New();
        ShareGrant grant = NewGrant(membership, grantee, resourceId, SharePermissions.Read | SharePermissions.Write, 3, 500);
        byte[] encoded = grant.Encode();

        Assert.True(grant.VerifySignature());
        ShareGrant decoded = ShareGrant.Decode(encoded);
        Assert.Equal(grant.Id, decoded.Id);
        Assert.Equal(grant.MembershipId, decoded.MembershipId);
        Assert.Equal(grant.ResourceId, decoded.ResourceId);
        Assert.Equal(grant.GrantorId, decoded.GrantorId);
        Assert.Equal(grant.GrantorKey, decoded.GrantorKey);
        Assert.Equal(grant.GranteeId, decoded.GranteeId);
        Assert.Equal(grant.Permissions, decoded.Permissions);
        Assert.Equal(grant.Quota, decoded.Quota);
        Assert.Equal(grant.IssuedAt, decoded.IssuedAt);
        Assert.Equal(grant.ExpiresAt, decoded.ExpiresAt);
        Assert.Equal(encoded, decoded.Encode());
        Assert.True(decoded.VerifySignature());

        byte[] tamperedSignature = (byte[])encoded.Clone();
        tamperedSignature[^1] ^= 0x01;
        ShareGrant badSignature = ShareGrant.Decode(tamperedSignature);
        Assert.False(badSignature.VerifySignature());
        Assert.Equal(grant.Id, badSignature.Id);

        byte[] tamperedBody = (byte[])encoded.Clone();
        tamperedBody[encoded.Length - IdentityKeyPair.SignatureLength - 1] ^= 0x01;
        ShareGrant changedGrant = ShareGrant.Decode(tamperedBody);
        Assert.False(changedGrant.VerifySignature());
        Assert.NotEqual(grant.Id, changedGrant.Id);

        Assert.Throws<IdentityFormatException>(() => ShareGrant.Decode(encoded.Concat(new byte[] { 0 }).ToArray()));
        Assert.Throws<IdentityFormatException>(() => ShareGrant.Decode(encoded.AsSpan(0, encoded.Length - 1)));
        Assert.Throws<IdentityFormatException>(() => ShareGrant.Decode([]));

        ShareGrantRevocation revocation = ShareGrantRevocation.Create(membership.Founder, membership.Id, grant.Id, T0.AddMinutes(1));
        byte[] revocationBytes = revocation.Encode();
        Assert.True(revocation.VerifySignature());
        ShareGrantRevocation decodedRevocation = ShareGrantRevocation.Decode(revocationBytes);
        Assert.Equal(revocation.Id, decodedRevocation.Id);
        Assert.Equal(revocation.MembershipId, decodedRevocation.MembershipId);
        Assert.Equal(revocation.GrantId, decodedRevocation.GrantId);
        Assert.Equal(revocation.IssuerId, decodedRevocation.IssuerId);
        Assert.Equal(revocation.IssuerKey, decodedRevocation.IssuerKey);
        Assert.Equal(revocation.RevokedAt, decodedRevocation.RevokedAt);
        Assert.Equal(revocationBytes, decodedRevocation.Encode());
        Assert.True(decodedRevocation.VerifySignature());

        byte[] tamperedRevocation = (byte[])revocationBytes.Clone();
        tamperedRevocation[^1] ^= 0x01;
        Assert.False(ShareGrantRevocation.Decode(tamperedRevocation).VerifySignature());
        Assert.Throws<IdentityFormatException>(() => ShareGrantRevocation.Decode(revocationBytes.Concat(new byte[] { 0 }).ToArray()));
    }

    [Fact]
    public void Grant_and_revocation_factories_reject_invalid_fields()
    {
        using var membership = new TestMembership();
        IdentityKeyPair grantee = membership.NewMember(MembershipPermissions.UseSharedResources, "Grantee");
        ShareResourceId resourceId = ShareResourceId.New();

        Assert.Throws<IdentityValidationException>(() => ShareGrant.Create(membership.Founder, membership.Id, resourceId,
            grantee.Id, SharePermissions.None, new ShareQuota(1, 1), T0, DefaultExpiry));
        Assert.Throws<IdentityValidationException>(() => ShareGrant.Create(membership.Founder, membership.Id, resourceId,
            grantee.Id, (SharePermissions)0x100, new ShareQuota(1, 1), T0, DefaultExpiry));
        Assert.Throws<IdentityValidationException>(() => ShareGrant.Create(membership.Founder, membership.Id, resourceId,
            grantee.Id, SharePermissions.Read, new ShareQuota(-1, 1), T0, DefaultExpiry));
        Assert.Throws<IdentityValidationException>(() => ShareGrant.Create(membership.Founder, membership.Id, resourceId,
            grantee.Id, SharePermissions.Read, new ShareQuota(1, -1), T0, DefaultExpiry));
        Assert.Throws<IdentityValidationException>(() => ShareGrant.Create(membership.Founder, membership.Id, resourceId,
            grantee.Id, SharePermissions.Read, new ShareQuota(1, 1), T0, T0));
        Assert.Throws<IdentityValidationException>(() => ShareGrant.Create(membership.Founder, membership.Id, resourceId,
            grantee.Id, SharePermissions.Read, new ShareQuota(1, 1), T0, T0.AddMinutes(-1)));
        Assert.Throws<IdentityValidationException>(() => ShareGrant.Create(membership.Founder, membership.Id, resourceId,
            grantee.Id, SharePermissions.Read, new ShareQuota(1, 1), T0.ToOffset(TimeSpan.FromHours(1)), DefaultExpiry));
        Assert.Throws<IdentityValidationException>(() => ShareGrant.Create(membership.Founder, default, resourceId,
            grantee.Id, SharePermissions.Read, new ShareQuota(1, 1), T0, DefaultExpiry));
        Assert.Throws<IdentityValidationException>(() => ShareGrant.Create(membership.Founder, membership.Id, default,
            grantee.Id, SharePermissions.Read, new ShareQuota(1, 1), T0, DefaultExpiry));
        Assert.Throws<IdentityValidationException>(() => ShareGrant.Create(membership.Founder, membership.Id, resourceId,
            default, SharePermissions.Read, new ShareQuota(1, 1), T0, DefaultExpiry));

        Assert.Throws<IdentityValidationException>(() => ShareGrantRevocation.Create(membership.Founder,
            membership.Id, default, T0));
        Assert.Throws<IdentityValidationException>(() => ShareGrantRevocation.Create(membership.Founder,
            default, NewRecordId(), T0));
        Assert.Throws<IdentityValidationException>(() => ShareGrantRevocation.Create(membership.Founder,
            membership.Id, NewRecordId(), T0.ToOffset(TimeSpan.FromHours(1))));
    }

    [Fact]
    public void Register_enforces_signature_membership_roles_and_expiry()
    {
        using var membership = new TestMembership();
        using var otherMembership = new TestMembership();
        using IdentityKeyPair unknownKey = IdentityKeyPair.Create();
        var clock = new ManualTimeProvider(T0);
        var ledger = new ShareGrantLedger(clock);
        IdentityKeyPair grantee = membership.NewMember(MembershipPermissions.UseSharedResources, "Grantee");
        IdentityKeyPair noUse = membership.NewMember(MembershipPermissions.ManageInvitations, "No use");
        ShareResourceId resourceId = ShareResourceId.New();

        ShareGrant good = NewGrant(membership, grantee, resourceId);
        byte[] tampered = good.Encode();
        tampered[^1] ^= 0x01;
        Assert.Equal(ShareGrantRegistrationStatus.InvalidSignature,
            ledger.Register(ShareGrant.Decode(tampered), membership.State));
        Assert.Equal(ShareGrantRegistrationStatus.MembershipMismatch,
            ledger.Register(good, otherMembership.State));

        ShareGrant byGrantee = ShareGrant.Create(grantee, membership.Id, resourceId, grantee.Id, SharePermissions.Read,
            new ShareQuota(1, 100), T0, DefaultExpiry);
        Assert.Equal(ShareGrantRegistrationStatus.GrantorNotAuthorized, ledger.Register(byGrantee, membership.State));
        Assert.Equal(ShareGrantRegistrationStatus.GranteeNotAuthorized,
            ledger.Register(NewGrant(membership, noUse, resourceId), membership.State));
        Assert.Equal(ShareGrantRegistrationStatus.GranteeNotAuthorized,
            ledger.Register(NewGrant(membership, unknownKey, resourceId), membership.State));

        ShareGrant expired = NewGrant(membership, grantee, resourceId,
            issuedAt: T0.AddHours(-2), expiresAt: T0.AddHours(-1));
        Assert.Equal(ShareGrantRegistrationStatus.Expired, ledger.Register(expired, membership.State));
        ShareGrant expiresNow = NewGrant(membership, grantee, resourceId,
            issuedAt: T0.AddHours(-1), expiresAt: T0);
        Assert.Equal(ShareGrantRegistrationStatus.Expired, ledger.Register(expiresNow, membership.State));

        Assert.Equal(ShareGrantRegistrationStatus.Registered, ledger.Register(good, membership.State));
        Assert.Equal(ShareGrantRegistrationStatus.AlreadyRegistered, ledger.Register(good, membership.State));
        Assert.Equal(ShareGrantRegistrationStatus.Registered,
            ledger.Register(NewGrant(membership, grantee, ShareResourceId.New()), membership.State));

        Assert.True(ledger.Authorize(Request(good, ShareRequestId.New()), grantee.Id, membership.State).IsAllowed);
    }

    [Fact]
    public void Authorize_rejects_invalid_requests_and_wrong_callers_without_consuming_quota()
    {
        using var membership = new TestMembership();
        using var otherMembership = new TestMembership();
        var ledger = new ShareGrantLedger(new ManualTimeProvider(T0));
        IdentityKeyPair grantee = membership.NewMember(MembershipPermissions.UseSharedResources, "Grantee");
        IdentityKeyPair other = membership.NewMember(MembershipPermissions.UseSharedResources, "Other");
        ShareResourceId resourceId = ShareResourceId.New();
        ShareGrant grant = NewGrant(membership, grantee, resourceId, SharePermissions.Read, 5, 1000);
        Assert.Equal(ShareGrantRegistrationStatus.Registered, ledger.Register(grant, membership.State));

        Assert.Equal(ShareAuthorizationStatus.InvalidRequest, ledger.Authorize(
            new ShareAccessRequest(default, SharePermissions.Read, 10, ShareRequestId.New()), grantee.Id, membership.State).Status);
        Assert.Equal(ShareAuthorizationStatus.InvalidRequest, ledger.Authorize(
            new ShareAccessRequest(grant.Id, SharePermissions.Read, 10, default), grantee.Id, membership.State).Status);
        Assert.Equal(ShareAuthorizationStatus.InvalidRequest, ledger.Authorize(
            new ShareAccessRequest(grant.Id, SharePermissions.Read, -1, ShareRequestId.New()), grantee.Id, membership.State).Status);
        Assert.Equal(ShareAuthorizationStatus.InvalidRequest, ledger.Authorize(
            new ShareAccessRequest(grant.Id, SharePermissions.None, 10, ShareRequestId.New()), grantee.Id, membership.State).Status);
        Assert.Equal(ShareAuthorizationStatus.InvalidRequest, ledger.Authorize(
            new ShareAccessRequest(grant.Id, (SharePermissions)0x100, 10, ShareRequestId.New()), grantee.Id, membership.State).Status);

        ShareAuthorizationResult unknown = ledger.Authorize(
            new ShareAccessRequest(NewRecordId(), SharePermissions.Read, 10, ShareRequestId.New()), grantee.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.GrantNotFound, unknown.Status);
        Assert.Equal(0, unknown.RemainingAuthorizations);
        Assert.Equal(0, unknown.RemainingBytes);

        ShareAuthorizationResult mismatch = ledger.Authorize(
            Request(grant, ShareRequestId.New()), grantee.Id, otherMembership.State);
        Assert.Equal(ShareAuthorizationStatus.MembershipMismatch, mismatch.Status);
        Assert.Equal(5, mismatch.RemainingAuthorizations);
        Assert.Equal(1000, mismatch.RemainingBytes);

        ShareAuthorizationResult wrongCaller = ledger.Authorize(
            Request(grant, ShareRequestId.New()), membership.Founder.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.GranteeNotAuthorized, wrongCaller.Status);
        Assert.Equal(5, wrongCaller.RemainingAuthorizations);
        Assert.Equal(1000, wrongCaller.RemainingBytes);

        ShareAuthorizationResult otherCaller = ledger.Authorize(
            Request(grant, ShareRequestId.New()), other.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.GranteeNotAuthorized, otherCaller.Status);

        ShareRequestId reusedRequestId = ShareRequestId.New();
        ShareAuthorizationResult deniedPermission = ledger.Authorize(
            Request(grant, reusedRequestId, SharePermissions.Read | SharePermissions.Write, 100), grantee.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.PermissionDenied, deniedPermission.Status);
        Assert.Equal(5, deniedPermission.RemainingAuthorizations);
        Assert.Equal(1000, deniedPermission.RemainingBytes);

        ShareAuthorizationResult allowed = ledger.Authorize(
            Request(grant, reusedRequestId, SharePermissions.Read, 100), grantee.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.Allowed, allowed.Status);
        Assert.True(allowed.IsAllowed);
        Assert.Equal(4, allowed.RemainingAuthorizations);
        Assert.Equal(900, allowed.RemainingBytes);

        ShareAuthorizationResult replayed = ledger.Authorize(
            Request(grant, reusedRequestId, SharePermissions.Read, 100), grantee.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.Replayed, replayed.Status);
        Assert.Equal(4, replayed.RemainingAuthorizations);
        Assert.Equal(900, replayed.RemainingBytes);
    }

    [Fact]
    public void Quota_enforcement_handles_byte_limits_authorization_counts_and_failed_attempts()
    {
        using var membership = new TestMembership();
        var ledger = new ShareGrantLedger(new ManualTimeProvider(T0));
        IdentityKeyPair grantee = membership.NewMember(MembershipPermissions.UseSharedResources, "Grantee");
        ShareResourceId resourceId = ShareResourceId.New();
        ShareGrant grant = NewGrant(membership, grantee, resourceId, SharePermissions.Read, 2, 100);
        Assert.Equal(ShareGrantRegistrationStatus.Registered, ledger.Register(grant, membership.State));

        ShareAuthorizationResult first = ledger.Authorize(Request(grant, ShareRequestId.New(), requestedBytes: 60),
            grantee.Id, membership.State);
        Assert.True(first.IsAllowed);
        Assert.Equal(1, first.RemainingAuthorizations);
        Assert.Equal(40, first.RemainingBytes);

        ShareRequestId tooLargeId = ShareRequestId.New();
        ShareAuthorizationResult tooLarge = ledger.Authorize(Request(grant, tooLargeId, requestedBytes: 50),
            grantee.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.QuotaExhausted, tooLarge.Status);
        Assert.Equal(1, tooLarge.RemainingAuthorizations);
        Assert.Equal(40, tooLarge.RemainingBytes);

        ShareAuthorizationResult retried = ledger.Authorize(Request(grant, tooLargeId, requestedBytes: 40),
            grantee.Id, membership.State);
        Assert.True(retried.IsAllowed);
        Assert.Equal(0, retried.RemainingAuthorizations);
        Assert.Equal(0, retried.RemainingBytes);

        ShareAuthorizationResult countExhausted = ledger.Authorize(Request(grant, ShareRequestId.New(), requestedBytes: 0),
            grantee.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.QuotaExhausted, countExhausted.Status);
        Assert.Equal(0, countExhausted.RemainingAuthorizations);
        Assert.Equal(0, countExhausted.RemainingBytes);

        ShareGrant zeroQuota = NewGrant(membership, grantee, ShareResourceId.New(), SharePermissions.Read, 0, 0);
        Assert.Equal(ShareGrantRegistrationStatus.Registered, ledger.Register(zeroQuota, membership.State));
        ShareAuthorizationResult zeroDenied = ledger.Authorize(Request(zeroQuota, ShareRequestId.New(), requestedBytes: 0),
            grantee.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.QuotaExhausted, zeroDenied.Status);
    }

    [Fact]
    public void Authorization_window_is_start_inclusive_and_expiry_exclusive()
    {
        using var membership = new TestMembership();
        var clock = new ManualTimeProvider(T0);
        var ledger = new ShareGrantLedger(clock);
        IdentityKeyPair grantee = membership.NewMember(MembershipPermissions.UseSharedResources, "Grantee");
        DateTimeOffset issuedAt = T0.AddMinutes(5);
        DateTimeOffset expiresAt = T0.AddMinutes(15);
        ShareGrant grant = NewGrant(membership, grantee, ShareResourceId.New(),
            issuedAt: issuedAt, expiresAt: expiresAt);
        Assert.Equal(ShareGrantRegistrationStatus.Registered, ledger.Register(grant, membership.State));

        ShareAuthorizationResult early = ledger.Authorize(Request(grant, ShareRequestId.New()), grantee.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.NotYetValid, early.Status);
        Assert.Equal(10, early.RemainingAuthorizations);
        Assert.Equal(1000, early.RemainingBytes);

        clock.Set(issuedAt);
        ShareAuthorizationResult start = ledger.Authorize(Request(grant, ShareRequestId.New()), grantee.Id, membership.State);
        Assert.True(start.IsAllowed);
        Assert.Equal(9, start.RemainingAuthorizations);

        clock.Set(expiresAt);
        ShareAuthorizationResult expired = ledger.Authorize(Request(grant, ShareRequestId.New()), grantee.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.Expired, expired.Status);
        Assert.Equal(9, expired.RemainingAuthorizations);

        clock.Set(expiresAt.AddTicks(-1));
        ShareAuthorizationResult lastMoment = ledger.Authorize(Request(grant, ShareRequestId.New()), grantee.Id, membership.State);
        Assert.True(lastMoment.IsAllowed);
        Assert.Equal(8, lastMoment.RemainingAuthorizations);
    }

    [Fact]
    public void Revocation_first_wins_requires_manager_and_is_permanent()
    {
        using var membership = new TestMembership();
        using var otherMembership = new TestMembership();
        var clock = new ManualTimeProvider(T0);
        var ledger = new ShareGrantLedger(clock);
        IdentityKeyPair manager = membership.NewMember(MembershipPermissions.ManageShares | MembershipPermissions.UseSharedResources, "Manager");
        IdentityKeyPair grantee = membership.NewMember(MembershipPermissions.UseSharedResources, "Grantee");
        ShareGrant grant = NewGrant(membership, grantee, ShareResourceId.New(), grantor: manager);
        Assert.Equal(ShareGrantRegistrationStatus.Registered, ledger.Register(grant, membership.State));

        ShareGrantRevocation byGrantee = ShareGrantRevocation.Create(grantee, membership.Id, grant.Id, T0.AddMinutes(1));
        Assert.Equal(ShareGrantRevocationStatus.RevokerNotAuthorized, ledger.Revoke(byGrantee, membership.State));
        Assert.True(ledger.Authorize(Request(grant, ShareRequestId.New()), grantee.Id, membership.State).IsAllowed);

        ShareGrantRevocation first = ShareGrantRevocation.Create(membership.Founder, membership.Id, grant.Id, T0.AddMinutes(2));
        Assert.Equal(ShareGrantRevocationStatus.Revoked, ledger.Revoke(first, membership.State));
        ShareGrantRevocation later = ShareGrantRevocation.Create(manager, membership.Id, grant.Id, T0.AddMinutes(3));
        Assert.Equal(ShareGrantRevocationStatus.AlreadyRevoked, ledger.Revoke(later, membership.State));

        ShareAuthorizationResult revoked = ledger.Authorize(Request(grant, ShareRequestId.New()), grantee.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.Revoked, revoked.Status);
        Assert.Equal(9, revoked.RemainingAuthorizations);

        clock.Set(grant.ExpiresAt.AddHours(1));
        Assert.Equal(ShareAuthorizationStatus.Revoked,
            ledger.Authorize(Request(grant, ShareRequestId.New()), grantee.Id, membership.State).Status);

        byte[] tampered = first.Encode();
        tampered[^1] ^= 0x01;
        Assert.Equal(ShareGrantRevocationStatus.InvalidSignature,
            ledger.Revoke(ShareGrantRevocation.Decode(tampered), membership.State));
        Assert.Equal(ShareGrantRevocationStatus.MembershipMismatch,
            ledger.Revoke(ShareGrantRevocation.Create(membership.Founder, membership.Id, grant.Id, T0.AddMinutes(4)),
                otherMembership.State));

        ShareGrantRevocation unknownGrant = ShareGrantRevocation.Create(membership.Founder, membership.Id, NewRecordId(), T0.AddMinutes(4));
        Assert.Equal(ShareGrantRevocationStatus.GrantNotFound, ledger.Revoke(unknownGrant, membership.State));
    }

    [Fact]
    public void Current_membership_authority_and_grantee_permissions_are_rechecked_on_access()
    {
        using var membership = new TestMembership();
        var ledger = new ShareGrantLedger(new ManualTimeProvider(T0));
        IdentityKeyPair manager = membership.NewMember(MembershipPermissions.ManageShares | MembershipPermissions.UseSharedResources, "Manager");
        IdentityKeyPair grantee = membership.NewMember(MembershipPermissions.UseSharedResources, "Grantee");
        ShareGrant grant = NewGrant(membership, grantee, ShareResourceId.New(), grantor: manager);
        Assert.Equal(ShareGrantRegistrationStatus.Registered, ledger.Register(grant, membership.State));

        ShareAuthorizationResult first = ledger.Authorize(Request(grant, ShareRequestId.New()), grantee.Id, membership.State);
        Assert.True(first.IsAllowed);
        Assert.Equal(9, first.RemainingAuthorizations);

        membership.Append(MembershipRecord.CreateUpdate(membership.Founder, membership.Id, membership.Log.NextLamport,
            manager.Id, MembershipPermissions.UseSharedResources, "Manager"));
        ShareAuthorizationResult withoutManageShares = ledger.Authorize(Request(grant, ShareRequestId.New()), grantee.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.GrantorNotAuthorized, withoutManageShares.Status);
        Assert.Equal(9, withoutManageShares.RemainingAuthorizations);

        membership.Append(MembershipRecord.CreateUpdate(membership.Founder, membership.Id, membership.Log.NextLamport,
            manager.Id, MembershipPermissions.ManageShares | MembershipPermissions.UseSharedResources, "Manager"));
        ShareAuthorizationResult restoredManager = ledger.Authorize(Request(grant, ShareRequestId.New()), grantee.Id, membership.State);
        Assert.True(restoredManager.IsAllowed);
        Assert.Equal(8, restoredManager.RemainingAuthorizations);

        membership.Append(MembershipRecord.CreateUpdate(membership.Founder, membership.Id, membership.Log.NextLamport,
            grantee.Id, MembershipPermissions.ManageInvitations, "Grantee"));
        ShareAuthorizationResult withoutUse = ledger.Authorize(Request(grant, ShareRequestId.New()), grantee.Id, membership.State);
        Assert.Equal(ShareAuthorizationStatus.GranteeNotAuthorized, withoutUse.Status);
        Assert.Equal(8, withoutUse.RemainingAuthorizations);
    }

    [Fact]
    public async Task Concurrent_authorization_stops_exactly_at_the_quota()
    {
        using var membership = new TestMembership();
        var ledger = new ShareGrantLedger(new ManualTimeProvider(T0));
        IdentityKeyPair grantee = membership.NewMember(MembershipPermissions.UseSharedResources, "Grantee");
        ShareGrant grant = NewGrant(membership, grantee, ShareResourceId.New(), SharePermissions.Read, 5, 1000);
        Assert.Equal(ShareGrantRegistrationStatus.Registered, ledger.Register(grant, membership.State));
        MembershipState state = membership.State;

        const int attempts = 64;
        Task<ShareAuthorizationResult>[] tasks = Enumerable.Range(0, attempts)
            .Select(_ => Task.Run(() =>
            {
                var request = new ShareAccessRequest(grant.Id, SharePermissions.Read, 10, ShareRequestId.New());
                return ledger.Authorize(request, grantee.Id, state);
            }))
            .ToArray();
        ShareAuthorizationResult[] results = await Task.WhenAll(tasks);

        Assert.Equal(5, results.Count(result => result.IsAllowed));
        Assert.Equal(attempts - 5, results.Count(result => result.Status == ShareAuthorizationStatus.QuotaExhausted));
        Assert.Equal([0L, 1L, 2L, 3L, 4L],
            results.Where(result => result.IsAllowed).Select(result => result.RemainingAuthorizations).Order().ToArray());
        Assert.All(results.Where(result => result.IsAllowed),
            result => Assert.Equal(950 + (result.RemainingAuthorizations * 10), result.RemainingBytes));
    }

    [Fact]
    public async Task Concurrent_retries_of_the_same_request_are_authorized_once()
    {
        using var membership = new TestMembership();
        var ledger = new ShareGrantLedger(new ManualTimeProvider(T0));
        IdentityKeyPair grantee = membership.NewMember(MembershipPermissions.UseSharedResources, "Grantee");
        ShareGrant grant = NewGrant(membership, grantee, ShareResourceId.New(), SharePermissions.Read, 10, 1000);
        Assert.Equal(ShareGrantRegistrationStatus.Registered, ledger.Register(grant, membership.State));
        MembershipState state = membership.State;
        var request = new ShareAccessRequest(grant.Id, SharePermissions.Read, 100, ShareRequestId.New());

        const int attempts = 32;
        Task<ShareAuthorizationResult>[] tasks = Enumerable.Range(0, attempts)
            .Select(_ => Task.Run(() => ledger.Authorize(request, grantee.Id, state)))
            .ToArray();
        ShareAuthorizationResult[] results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(result => result.IsAllowed));
        Assert.Equal(attempts - 1, results.Count(result => result.Status == ShareAuthorizationStatus.Replayed));
        ShareAuthorizationResult allowed = Assert.Single(results, result => result.IsAllowed);
        Assert.Equal(9, allowed.RemainingAuthorizations);
        Assert.Equal(900, allowed.RemainingBytes);
        Assert.Equal(ShareAuthorizationStatus.Replayed, ledger.Authorize(request, grantee.Id, state).Status);
    }
}
