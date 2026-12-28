using TsubasaSharp.V1.Identity;

namespace TsubasaSharp.V1.Relay.Tests;

public sealed class RelayShareGrantAuthorizerTests
{
    [Fact]
    public async Task Allowed_request_is_charged_once_and_replay_or_quota_is_denied()
    {
        using var fixture = new RelayShareGrantFixture(maxAuthorizations: 1);
        RelayShareGrantAuthorizer authorizer = fixture.CreateAuthorizer();
        RelayAuthorizationContext context = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, fixture.Principal);

        RelayAuthorizationDecision allowed = await authorizer.AuthorizeAsync(context, CancellationToken.None);
        Assert.True(allowed.IsAllowed);
        Assert.Null(allowed.ShareStatus);

        RelayAuthorizationDecision replay = await authorizer.AuthorizeAsync(context, CancellationToken.None);
        Assert.False(replay.IsAllowed);
        Assert.Equal(ShareAuthorizationStatus.Replayed, replay.ShareStatus);

        RelayAuthorizationContext fresh = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, fixture.Principal);
        RelayAuthorizationDecision quota = await authorizer.AuthorizeAsync(fresh, CancellationToken.None);
        Assert.False(quota.IsAllowed);
        Assert.Equal(ShareAuthorizationStatus.QuotaExhausted, quota.ShareStatus);
    }

    [Fact]
    public async Task Insufficient_byte_quota_is_denied_without_authorizing_another_request()
    {
        using var fixture = new RelayShareGrantFixture(maxAuthorizations: 4, maxBytes: 5);
        RelayShareGrantAuthorizer authorizer = fixture.CreateAuthorizer(requestedBytes: 6);
        RelayAuthorizationContext tooLarge = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, fixture.Principal);
        RelayAuthorizationDecision denied = await authorizer.AuthorizeAsync(tooLarge, CancellationToken.None);
        Assert.False(denied.IsAllowed);
        Assert.Equal(ShareAuthorizationStatus.QuotaExhausted, denied.ShareStatus);

        RelayAuthorizationContext withinBudget = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, fixture.Principal);
        RelayAuthorizationDecision smallAuthorizer = await fixture.CreateAuthorizer(requestedBytes: 5)
            .AuthorizeAsync(withinBudget, CancellationToken.None);
        Assert.True(smallAuthorizer.IsAllowed);
    }

    [Fact]
    public async Task Unknown_route_permission_overflow_wrong_member_and_missing_state_all_fail_closed()
    {
        using var fixture = new RelayShareGrantFixture(grantPermissions: SharePermissions.Read);
        RelayAuthorizationContext wrongRoute = RelayTestOps.CreateAuthorizationContext(RelayRouteId.New(), fixture.Principal);
        RelayAuthorizationDecision noBinding = await fixture.CreateAuthorizer(SharePermissions.Read)
            .AuthorizeAsync(wrongRoute, CancellationToken.None);
        Assert.False(noBinding.IsAllowed);
        Assert.Null(noBinding.ShareStatus);

        RelayAuthorizationContext overreach = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, fixture.Principal);
        RelayAuthorizationDecision permissionDenied = await fixture.CreateAuthorizer(SharePermissions.Write)
            .AuthorizeAsync(overreach, CancellationToken.None);
        Assert.False(permissionDenied.IsAllowed);
        Assert.Equal(ShareAuthorizationStatus.PermissionDenied, permissionDenied.ShareStatus);

        IdentityKeyPair other = fixture.Membership.NewMember(MembershipPermissions.UseSharedResources, "Other");
        var otherPrincipal = new RelayAuthenticatedPrincipal(other.Id, fixture.Membership.Id);
        RelayAuthorizationContext wrongMember = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, otherPrincipal);
        RelayAuthorizationDecision notGrantee = await fixture.CreateAuthorizer(SharePermissions.Read)
            .AuthorizeAsync(wrongMember, CancellationToken.None);
        Assert.False(notGrantee.IsAllowed);
        Assert.Equal(ShareAuthorizationStatus.GranteeNotAuthorized, notGrantee.ShareStatus);

        var binding = new RelayShareGrantBinding(fixture.RouteId, fixture.Grant.Id, SharePermissions.Read, 64);
        var noState = new RelayShareGrantAuthorizer(fixture.Ledger, new[] { binding }, () => null);
        RelayAuthorizationContext valid = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, fixture.Principal);
        RelayAuthorizationDecision unavailable = await noState.AuthorizeAsync(valid, CancellationToken.None);
        Assert.False(unavailable.IsAllowed);

        var stateThrows = new RelayShareGrantAuthorizer(fixture.Ledger, new[] { binding },
            () => throw new InvalidOperationException("Synthetic state source failure."));
        RelayAuthorizationContext validAgain = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, fixture.Principal);
        RelayAuthorizationDecision failed = await stateThrows.AuthorizeAsync(validAgain, CancellationToken.None);
        Assert.False(failed.IsAllowed);

        RelayAuthenticatedPrincipal foreignMembership = new(fixture.Grantee.Id, MembershipId.New());
        RelayAuthorizationContext mismatched = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, foreignMembership);
        RelayAuthorizationDecision mismatch = await fixture.CreateAuthorizer(SharePermissions.Read)
            .AuthorizeAsync(mismatched, CancellationToken.None);
        Assert.False(mismatch.IsAllowed);
        Assert.Equal(ShareAuthorizationStatus.MembershipMismatch, mismatch.ShareStatus);

        RelayAuthorizationContext allowedContext = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, fixture.Principal);
        RelayAuthorizationDecision allowed = await fixture.CreateAuthorizer(SharePermissions.Read)
            .AuthorizeAsync(allowedContext, CancellationToken.None);
        Assert.True(allowed.IsAllowed);
    }

    [Fact]
    public async Task Expiry_share_revocation_are_checked_and_member_revocation_removes_grantee_authority()
    {
        using (var fixture = new RelayShareGrantFixture(grantPermissions: SharePermissions.Read))
        {
            RelayAuthorizationContext beforeExpiry = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, fixture.Principal);
            Assert.True((await fixture.CreateAuthorizer(SharePermissions.Read).AuthorizeAsync(beforeExpiry, CancellationToken.None)).IsAllowed);
            fixture.Clock.Advance(TimeSpan.FromHours(2));
            RelayAuthorizationContext afterExpiry = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, fixture.Principal);
            RelayAuthorizationDecision expired = await fixture.CreateAuthorizer(SharePermissions.Read)
                .AuthorizeAsync(afterExpiry, CancellationToken.None);
            Assert.False(expired.IsAllowed);
            Assert.Equal(ShareAuthorizationStatus.Expired, expired.ShareStatus);
        }

        using (var fixture = new RelayShareGrantFixture(grantPermissions: SharePermissions.Read))
        {
            ShareGrantRevocation revocation = ShareGrantRevocation.Create(
                fixture.Membership.Founder, fixture.Membership.Id, fixture.Grant.Id, fixture.Clock.GetUtcNow());
            Assert.Equal(ShareGrantRevocationStatus.Revoked, fixture.Ledger.Revoke(revocation, fixture.Membership.State));
            RelayAuthorizationContext context = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, fixture.Principal);
            RelayAuthorizationDecision revoked = await fixture.CreateAuthorizer(SharePermissions.Read)
                .AuthorizeAsync(context, CancellationToken.None);
            Assert.False(revoked.IsAllowed);
            Assert.Equal(ShareAuthorizationStatus.Revoked, revoked.ShareStatus);
        }

        using (var fixture = new RelayShareGrantFixture(grantPermissions: SharePermissions.Read))
        {
            fixture.Membership.RevokeMember(fixture.Grantee.Id);
            RelayAuthorizationContext context = RelayTestOps.CreateAuthorizationContext(fixture.RouteId, fixture.Principal);
            RelayAuthorizationDecision revokedMember = await fixture.CreateAuthorizer(SharePermissions.Read)
                .AuthorizeAsync(context, CancellationToken.None);
            Assert.False(revokedMember.IsAllowed);
            Assert.Equal(ShareAuthorizationStatus.GranteeNotAuthorized, revokedMember.ShareStatus);
        }
    }

    [Fact]
    public void Binding_and_authorizer_reject_invalid_or_duplicate_configuration()
    {
        using var fixture = new RelayShareGrantFixture();
        Assert.ThrowsAny<ArgumentException>(() => new RelayShareGrantBinding(default, fixture.Grant.Id, SharePermissions.Read, 1));
        Assert.ThrowsAny<ArgumentException>(() => new RelayShareGrantBinding(fixture.RouteId, default, SharePermissions.Read, 1));
        Assert.ThrowsAny<ArgumentException>(() => new RelayShareGrantBinding(fixture.RouteId, fixture.Grant.Id, SharePermissions.None, 1));
        Assert.ThrowsAny<ArgumentException>(() => new RelayShareGrantBinding(fixture.RouteId, fixture.Grant.Id, (SharePermissions)0x100, 1));
        Assert.ThrowsAny<ArgumentException>(() => new RelayShareGrantBinding(fixture.RouteId, fixture.Grant.Id, SharePermissions.Read, -1));

        var one = new RelayShareGrantBinding(fixture.RouteId, fixture.Grant.Id, SharePermissions.Read, 1);
        var two = new RelayShareGrantBinding(fixture.RouteId, fixture.Grant.Id, SharePermissions.Read, 2);
        Assert.Throws<ArgumentException>(() => new RelayShareGrantAuthorizer(fixture.Ledger, new[] { one, two },
            () => fixture.Membership.State));
    }
}