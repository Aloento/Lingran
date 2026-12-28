using TsubasaSharp.V1.Identity;

namespace TsubasaSharp.V1.Relay.Tests;

internal sealed class ManualTimeProvider : TimeProvider
{
    private long _utcTicks;

    public ManualTimeProvider(DateTimeOffset start) => _utcTicks = start.UtcTicks;

    public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _utcTicks), TimeSpan.Zero);

    public void Advance(TimeSpan delta) => Interlocked.Add(ref _utcTicks, delta.Ticks);

    public void Set(DateTimeOffset value) => Interlocked.Exchange(ref _utcTicks, value.UtcTicks);
}

internal sealed class TestMembership : IDisposable
{
    private readonly List<IdentityKeyPair> _keys = [];

    public TestMembership(string founderName = "Founder")
    {
        Founder = Own(IdentityKeyPair.Create());
        Id = MembershipId.New();
        Log = MembershipLog.Create(MembershipRecord.CreateGenesis(Founder, Id, founderName));
    }

    public MembershipId Id { get; }
    public IdentityKeyPair Founder { get; }
    public MembershipLog Log { get; set; }
    public MembershipState State => Log.State;

    public IdentityKeyPair Own(IdentityKeyPair key)
    {
        _keys.Add(key);
        return key;
    }

    public IdentityKeyPair NewMember(MembershipPermissions permissions, string name)
    {
        IdentityKeyPair member = Own(IdentityKeyPair.Create());
        Log = Log.Add(MembershipRecord.CreateAdd(Founder, Id, Log.NextLamport, member.Id, member.PublicKey, permissions, name));
        return member;
    }

    public void RevokeMember(IdentityId subject)
    {
        Log = Log.Add(MembershipRecord.CreateRevoke(Founder, Id, Log.NextLamport, subject));
    }

    public void Dispose()
    {
        foreach (IdentityKeyPair key in _keys) key.Dispose();
    }
}

/// <summary>
/// Synthetic identities only. The real ShareGrantLedger performs signatures, authority, expiry,
/// revocation, replay and quota checks exactly as in production.
/// </summary>
internal sealed class RelayShareGrantFixture : IDisposable
{
    public static DateTimeOffset T0 => new(2026, 1, 15, 12, 0, 0, TimeSpan.Zero);

    public RelayShareGrantFixture(
        SharePermissions grantPermissions = SharePermissions.Read | SharePermissions.Write,
        long maxAuthorizations = 8,
        long maxBytes = 4096,
        TimeSpan? lifetime = null)
    {
        Membership = new TestMembership();
        Clock = new ManualTimeProvider(T0);
        RouteId = RelayRouteId.New();
        Grantee = Membership.NewMember(MembershipPermissions.UseSharedResources, "Grantee");
        Ledger = new ShareGrantLedger(Clock);
        Grant = ShareGrant.Create(
            Membership.Founder,
            Membership.Id,
            ShareResourceId.New(),
            Grantee.Id,
            grantPermissions,
            new ShareQuota(maxAuthorizations, maxBytes),
            T0,
            T0.Add(lifetime ?? TimeSpan.FromHours(1)));
        ShareGrantRegistrationStatus registration = Ledger.Register(Grant, Membership.State);
        if (registration != ShareGrantRegistrationStatus.Registered)
        {
            throw new InvalidOperationException($"Synthetic share grant did not register: {registration}.");
        }
    }

    public TestMembership Membership { get; }
    public ManualTimeProvider Clock { get; }
    public RelayRouteId RouteId { get; }
    public IdentityKeyPair Grantee { get; }
    public ShareGrantLedger Ledger { get; }
    public ShareGrant Grant { get; }
    public RelayAuthenticatedPrincipal Principal => new(Grantee.Id, Membership.Id);

    public RelayShareGrantAuthorizer CreateAuthorizer(
        SharePermissions permissions = SharePermissions.Read | SharePermissions.Write,
        long requestedBytes = 64)
    {
        var binding = new RelayShareGrantBinding(RouteId, Grant.Id, permissions, requestedBytes);
        return new RelayShareGrantAuthorizer(Ledger, new[] { binding }, () => Membership.State);
    }

    public void Dispose() => Membership.Dispose();
}