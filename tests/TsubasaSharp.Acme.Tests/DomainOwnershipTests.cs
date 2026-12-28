using Xunit;

namespace TsubasaSharp.Acme.Tests;

public sealed class DomainOwnershipTests
{
    [Fact]
    public void Registry_ConflictsWithMatchingWildcardChild_ButNotApexOrDeeperName()
    {
        AcmeDomainOwnershipRegistry registry = new();
        using IDisposable lease = registry.Register("manual", ["example.com"]);

        Assert.True(registry.TryGetOwner("EXAMPLE.COM", out string? owner));
        Assert.Equal("manual", owner);

        // A wildcard for the apex does not overlap the apex itself: SNI example.com never matches *.example.com.
        Assert.True(registry.TryClaim("acme", ["*.example.com"], out string? conflict, out string? existing));
        Assert.Null(conflict);
        Assert.Null(existing);
        registry.Claim("acme", ["*.example.com"]); // idempotent for the same owner

        // A wildcard overlaps exactly the direct children below its base, in either claim order.
        Assert.False(registry.TryClaim("manual", ["www.example.com"], out conflict, out existing));
        Assert.Equal("www.example.com", conflict);
        Assert.Equal("acme", existing);
        Assert.False(registry.TryClaim("manual", ["api.example.com"], out conflict, out existing));
        Assert.Equal("api.example.com", conflict);
        Assert.Equal("acme", existing);
        Assert.True(registry.TryClaim("manual", ["a.www.example.com"], out conflict, out existing));
        Assert.Null(conflict);
        registry.Release("manual", ["a.www.example.com"]);

        Assert.False(registry.TryClaim("other", ["*.example.com"], out conflict, out existing));
        Assert.Equal("*.example.com", conflict);
        Assert.Equal("acme", existing);
        Assert.False(registry.TryClaim("other", ["www.example.com"], out conflict, out existing));
        Assert.Equal("www.example.com", conflict);
        Assert.Equal("acme", existing);
        Assert.True(registry.TryClaim("other", ["sub.api.example.com"], out conflict, out existing));
        Assert.Null(conflict);
        registry.Release("other", ["sub.api.example.com"]);

        Assert.True(registry.TryClaim("other", ["unrelated.example.org"], out _, out _));
    }

    [Fact]
    public void Registry_ClaimIsAllOrNothing_AndRegistrationReleaseOnlyRemovesItsOwnDomains()
    {
        AcmeDomainOwnershipRegistry registry = new();
        using IDisposable first = registry.Register("manual", ["example.com"]);

        Assert.Throws<AcmeDomainOwnershipConflictException>(() => registry.Claim("acme", ["new.example.com", "example.com"]));
        Assert.False(registry.TryGetOwner("new.example.com", out _));
        Assert.True(registry.IsOwnedBy("manual", ["example.com"]));

        registry.Claim("acme", ["new.example.com", "example.org"]);
        registry.Release("acme", ["new.example.com"]);
        Assert.False(registry.TryGetOwner("new.example.com", out _));
        Assert.True(registry.IsOwnedBy("acme", ["example.org"]));

        first.Dispose();
        first.Dispose();
        Assert.False(registry.TryGetOwner("example.com", out _));
        Assert.True(registry.IsOwnedBy("acme", ["example.org"]));
        Assert.Throws<InvalidOperationException>(() => registry.AssertOwnedBy("manual", ["example.com"]));
        Assert.Throws<InvalidOperationException>(() => registry.AssertOwnedBy("acme", ["example.com"]));
    }

    [Fact]
    public void Registry_RejectsUnnormalizedOrUnboundedOwnerIds()
    {
        AcmeDomainOwnershipRegistry registry = new();
        Assert.Throws<ArgumentException>(() => registry.Claim(" ", ["example.com"]));
        Assert.Throws<ArgumentException>(() => registry.Claim(new string('a', 129), ["example.com"]));
        Assert.Throws<ArgumentException>(() => registry.Claim("bad\nname", ["example.com"]));
        Assert.Throws<ArgumentException>(() => registry.Claim("manual", ["not a domain"]));
    }

    [Fact]
    public async Task Manager_RefusesDomainOwnedByAnotherManager_WithoutContactingCaOrReplacingCertificate()
    {
        using AcmeHarness harness = new();
        AcmeDomainOwnershipRegistry registry = new();
        registry.Claim("manual", ["example.com"]);
        AcmeCertificateManager ownedByAcme = new(
            harness.Client,
            Phase2TestSupport.Registration,
            harness.Solvers,
            harness.Holder,
            trustedRoots: harness.Server.CreateTrustRoots(),
            logger: harness.Logger,
            timeProvider: harness.Clock,
            ownershipRegistry: registry,
            ownershipOwnerId: "acme");
        int newOrdersBefore = harness.Server.NewOrderRequests;

        AcmeObtainResult refused = await ownedByAcme.ObtainAsync(["example.com"], [AcmeChallengeType.Http01]);

        Assert.False(refused.Succeeded);
        Assert.NotNull(refused.Failure);
        Assert.Equal(AcmeOperationStage.Planning, refused.Failure!.Stage);
        Assert.Equal("domain_ownership_conflict", refused.Failure.Code);
        Assert.False(refused.Failure.Retryable);
        Assert.Equal(newOrdersBefore, harness.Server.NewOrderRequests);
        Assert.Null(harness.Holder.Current);
        Assert.Equal(0, harness.Holder.Generation);

        registry.Release("manual", ["example.com"]);
        AcmeObtainResult noOwner = await ownedByAcme.ObtainAsync(["example.com"], [AcmeChallengeType.Http01]);
        Assert.False(noOwner.Succeeded);
        Assert.Equal("domain_ownership_conflict", noOwner.Failure!.Code);
        Assert.Equal(newOrdersBefore, harness.Server.NewOrderRequests);

        registry.Claim("acme", ["example.com"]);
        AcmeObtainResult allowed = await ownedByAcme.ObtainAsync(["example.com"], [AcmeChallengeType.Http01]);
        Assert.True(allowed.Succeeded, allowed.Failure is null ? "" : allowed.Failure.Code);
        Assert.Equal(1, harness.Holder.Generation);

        AcmeCertificateManager conflicting = new(
            harness.Client,
            Phase2TestSupport.Registration,
            harness.Solvers,
            harness.Holder,
            trustedRoots: harness.Server.CreateTrustRoots(),
            logger: harness.Logger,
            timeProvider: harness.Clock,
            ownershipRegistry: registry,
            ownershipOwnerId: "manual");
        AcmeObtainResult refusedRenewal = await conflicting.ObtainAsync(["example.com"], [AcmeChallengeType.Http01]);
        Assert.False(refusedRenewal.Succeeded);
        Assert.Equal("domain_ownership_conflict", refusedRenewal.Failure!.Code);
        Assert.Equal(1, harness.Holder.Generation);
    }

    [Fact]
    public void Manager_OwnershipArgumentsMustBeSuppliedTogether()
    {
        using AcmeHarness harness = new();
        AcmeDomainOwnershipRegistry registry = new();
        Assert.Throws<ArgumentException>(() => new AcmeCertificateManager(
            harness.Client,
            Phase2TestSupport.Registration,
            harness.Solvers,
            harness.Holder,
            trustedRoots: harness.Server.CreateTrustRoots(),
            logger: harness.Logger,
            timeProvider: harness.Clock,
            ownershipRegistry: registry));
        Assert.Throws<ArgumentException>(() => new AcmeCertificateManager(
            harness.Client,
            Phase2TestSupport.Registration,
            harness.Solvers,
            harness.Holder,
            trustedRoots: harness.Server.CreateTrustRoots(),
            logger: harness.Logger,
            timeProvider: harness.Clock,
            ownershipOwnerId: "acme"));
    }
}
