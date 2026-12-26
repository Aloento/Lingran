using TsubasaSharp.Telemetry.Management;
using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

public sealed class ClientAccountingRegistryTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    private sealed class MutableClock : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; }

        public override DateTimeOffset GetUtcNow() => UtcNow;
    }

    private static ClientDescriptor Client(string name, string revision = "v1") => new() { Name = name, Revision = revision };

    [Fact]
    public void EmptyRegistryHasNoUsersOrFlows()
    {
        var registry = new ClientAccountingRegistry();
        Assert.Empty(registry.Users());
        Assert.Empty(registry.Flows());
        Assert.Equal(0, registry.CutFlows("anyone"));
    }

    [Fact]
    public void LiveSessionsCountImmediatelyAndFoldIntoTheClientOnClose()
    {
        var clock = new MutableClock { UtcNow = T0 };
        var registry = new ClientAccountingRegistry([Client("alice")], clock);
        SessionLease first = registry.OpenSession("alice");
        SessionLease second = registry.OpenSession("alice");
        first.AddFromClient(100);
        first.AddToClient(40);
        second.AddBytes(5, 7);

        UserStat alice = Assert.Single(registry.Users());
        Assert.Equal("alice", alice.Name);
        Assert.Equal(2, alice.Sessions);
        Assert.Equal(0, alice.Flows);
        Assert.Equal(105UL, alice.BytesFromClient);
        Assert.Equal(47UL, alice.BytesToClient);
        Assert.Equal(T0, alice.Since);

        first.Dispose();
        first.Dispose();
        first.AddFromClient(1000);
        Assert.True(first.IsClosed);
        Assert.False(second.IsClosed);
        alice = Assert.Single(registry.Users());
        Assert.Equal(1, alice.Sessions);
        Assert.Equal(105UL, alice.BytesFromClient);
        Assert.Equal(47UL, alice.BytesToClient);

        second.Dispose();
        alice = Assert.Single(registry.Users());
        Assert.Equal(0, alice.Sessions);
        Assert.Equal(105UL, alice.BytesFromClient);
        Assert.Equal(47UL, alice.BytesToClient);
        Assert.Equal(T0, alice.Since);
    }

    [Fact]
    public void UsersAreSortedByNameAndKeepSeparateTotals()
    {
        var clock = new MutableClock { UtcNow = T0 };
        var registry = new ClientAccountingRegistry([Client("zeta"), Client("Alpha"), Client(""), Client("alpha")], clock);
        SessionLease shared = registry.OpenSession("");
        shared.AddFromClient(1);
        SessionLease zeta = registry.OpenSession("zeta");
        zeta.AddToClient(2);
        registry.OpenSession("alpha");

        IReadOnlyList<UserStat> users = registry.Users();
        Assert.Equal(new[] { "", "Alpha", "alpha", "zeta" }, users.Select(user => user.Name));
        Assert.Equal(1UL, users[0].BytesFromClient);
        Assert.Equal(0UL, users[1].BytesFromClient);
        Assert.Equal(0UL, users[2].BytesFromClient);
        Assert.Equal(2UL, users[3].BytesToClient);
        Assert.Equal(1, users[2].Sessions);
        Assert.Equal(T0, users[3].Since);
    }

    [Fact]
    public void FlowsAreListedOldestFirstWithTheirOwnCountersAndCanBeCut()
    {
        var clock = new MutableClock { UtcNow = T0 };
        var registry = new ClientAccountingRegistry([Client("bob")], clock);
        FlowLease first = registry.OpenFlow("bob", "tcp", "198.51.100.10:443");
        clock.UtcNow = T0.AddSeconds(1);
        FlowLease second = registry.OpenFlow("bob", "udp", "[2001:db8::1]:53");
        first.AddBytes(11, 22);
        second.AddFromClient(3);

        IReadOnlyList<FlowStat> flows = registry.Flows();
        Assert.Equal(2, flows.Count);
        Assert.Equal("bob", flows[0].User);
        Assert.Equal("tcp", flows[0].Kind);
        Assert.Equal("198.51.100.10:443", flows[0].To);
        Assert.Equal(11UL, flows[0].BytesFromClient);
        Assert.Equal(22UL, flows[0].BytesToClient);
        Assert.Equal(T0, flows[0].Opened);
        Assert.Equal("udp", flows[1].Kind);
        Assert.Equal("[2001:db8::1]:53", flows[1].To);
        Assert.Equal(3UL, flows[1].BytesFromClient);
        Assert.Equal(T0.AddSeconds(1), flows[1].Opened);

        UserStat bob = Assert.Single(registry.Users());
        Assert.Equal(2, bob.Flows);
        Assert.Equal(0, bob.Sessions);
        Assert.Equal(0UL, bob.BytesFromClient);
        Assert.Equal(0, registry.CutFlows("nobody"));
        Assert.Equal(2, registry.CutFlows("bob"));
        Assert.True(first.IsClosed);
        Assert.True(second.IsClosed);
        first.AddFromClient(100);
        Assert.Empty(registry.Flows());
        Assert.Equal(0, Assert.Single(registry.Users()).Flows);
        Assert.Equal(0, registry.CutFlows("bob"));
    }

    [Fact]
    public void FlowLeaseDisposeRemovesOnlyThatFlow()
    {
        var registry = new ClientAccountingRegistry([Client("bob")]);
        FlowLease first = registry.OpenFlow("bob", "tcp", "198.51.100.10:443");
        FlowLease second = registry.OpenFlow("bob", "udp", "198.51.100.11:53");
        first.Dispose();
        first.Dispose();
        first.AddToClient(50);
        FlowStat remaining = Assert.Single(registry.Flows());
        Assert.Equal("udp", remaining.Kind);
        Assert.True(first.IsClosed);
        Assert.False(second.IsClosed);
        Assert.Equal(1, Assert.Single(registry.Users()).Flows);
        second.Dispose();
        Assert.Empty(registry.Flows());
    }

    [Fact]
    public void ReloadWithTheSameRevisionLeavesSessionsFlowsCountersAndStartTimeUntouched()
    {
        var clock = new MutableClock { UtcNow = T0 };
        var registry = new ClientAccountingRegistry([Client("alice"), Client("bob")], clock);
        SessionLease aliceSession = registry.OpenSession("alice");
        aliceSession.AddFromClient(1);
        FlowLease aliceFlow = registry.OpenFlow("alice", "udp", "192.0.2.1:53");
        clock.UtcNow = T0.AddHours(1);

        ClientReloadResult result = registry.Reload([Client("bob"), Client("alice")]);

        Assert.Empty(result.Added);
        Assert.Empty(result.Changed);
        Assert.Empty(result.Removed);
        Assert.Equal(0, result.SessionsClosed);
        Assert.Empty(result.Final);
        Assert.False(aliceSession.IsClosed);
        Assert.False(aliceFlow.IsClosed);
        UserStat alice = registry.Users()[0];
        Assert.Equal("alice", alice.Name);
        Assert.Equal(1, alice.Sessions);
        Assert.Equal(1, alice.Flows);
        Assert.Equal(1UL, alice.BytesFromClient);
        Assert.Equal(T0, alice.Since);
        aliceSession.AddFromClient(2);
        Assert.Equal(3UL, registry.Users()[0].BytesFromClient);
    }

    [Fact]
    public void ChangedClientsKeepCountersAndStartTimeButLoseSessionsAndFlows()
    {
        var clock = new MutableClock { UtcNow = T0 };
        var registry = new ClientAccountingRegistry([Client("alice"), Client("bob")], clock);
        SessionLease aliceSession = registry.OpenSession("alice");
        aliceSession.AddBytes(10, 20);
        SessionLease bobSession = registry.OpenSession("bob");
        bobSession.AddFromClient(5);
        FlowLease bobFlow = registry.OpenFlow("bob", "tcp", "203.0.113.1:80");
        bobFlow.AddToClient(7);
        aliceSession.Dispose();

        clock.UtcNow = T0.AddMinutes(5);
        ClientReloadResult result = registry.Reload([Client("bob", "v2"), Client("zed")]);

        Assert.Equal(new[] { "zed" }, result.Added);
        Assert.Equal(new[] { "bob" }, result.Changed);
        Assert.Equal(new[] { "alice" }, result.Removed);
        Assert.Equal(1, result.SessionsClosed);
        FinalUserStat final = Assert.Single(result.Final);
        Assert.Equal("alice", final.Name);
        Assert.Equal(10UL, final.BytesFromClient);
        Assert.Equal(20UL, final.BytesToClient);
        Assert.True(bobSession.IsClosed);
        Assert.True(bobFlow.IsClosed);
        bobSession.AddFromClient(1000);
        bobFlow.AddToClient(1000);

        IReadOnlyList<UserStat> users = registry.Users();
        Assert.Equal(2, users.Count);
        UserStat bob = users[0];
        Assert.Equal("bob", bob.Name);
        Assert.Equal(0, bob.Sessions);
        Assert.Equal(0, bob.Flows);
        Assert.Equal(5UL, bob.BytesFromClient);
        Assert.Equal(0UL, bob.BytesToClient);
        Assert.Equal(T0, bob.Since);
        Assert.Equal("zed", users[1].Name);
        Assert.Equal(T0.AddMinutes(5), users[1].Since);
        Assert.Empty(registry.Flows());

        SessionLease bobAgain = registry.OpenSession("bob");
        bobAgain.AddToClient(8);
        bob = registry.Users()[0];
        Assert.Equal(1, bob.Sessions);
        Assert.Equal(8UL, bob.BytesToClient);
        SessionLease zedSession = registry.OpenSession("zed");
        zedSession.AddFromClient(1);
        Assert.Equal(1UL, registry.Users()[1].BytesFromClient);
    }

    [Fact]
    public void RemovedClientsFoldLiveSessionBytesIntoTheFinalCountersAndResultsAreSorted()
    {
        var clock = new MutableClock { UtcNow = T0 };
        var registry = new ClientAccountingRegistry([Client("zeta"), Client("alpha"), Client("", "shared"), Client("keep")], clock);
        SessionLease zetaLive = registry.OpenSession("zeta");
        zetaLive.AddFromClient(4);
        SessionLease alphaLive = registry.OpenSession("alpha");
        alphaLive.AddToClient(6);
        SessionLease sharedLive = registry.OpenSession("");
        sharedLive.AddFromClient(1);

        clock.UtcNow = T0.AddHours(2);
        ClientReloadResult result = registry.Reload([Client("keep"), Client("beta", "new"), Client("aardvark", "new")]);

        Assert.Equal(new[] { "aardvark", "beta" }, result.Added);
        Assert.Empty(result.Changed);
        Assert.Equal(new[] { "", "alpha", "zeta" }, result.Removed);
        Assert.Equal(3, result.SessionsClosed);
        Assert.Equal(new[] { "", "alpha", "zeta" }, result.Final.Select(item => item.Name));
        Assert.Equal(1UL, result.Final[0].BytesFromClient);
        Assert.Equal(0UL, result.Final[0].BytesToClient);
        Assert.Equal(0UL, result.Final[1].BytesFromClient);
        Assert.Equal(6UL, result.Final[1].BytesToClient);
        Assert.Equal(4UL, result.Final[2].BytesFromClient);
        Assert.Equal(0UL, result.Final[2].BytesToClient);
        Assert.True(zetaLive.IsClosed);
        Assert.True(alphaLive.IsClosed);
        Assert.True(sharedLive.IsClosed);
        Assert.Equal(new[] { "aardvark", "beta", "keep" }, registry.Users().Select(user => user.Name));
        Assert.All(registry.Users(), user => Assert.Equal(0, user.Sessions));
        Assert.Equal(T0.AddHours(2), registry.Users()[0].Since);
        Assert.Equal(T0, registry.Users()[2].Since);
    }

    [Fact]
    public void InvalidReloadLeavesExistingStateUntouched()
    {
        var registry = new ClientAccountingRegistry([Client("alice")]);
        SessionLease lease = registry.OpenSession("alice");
        lease.AddFromClient(9);

        Assert.Throws<ArgumentException>(() => registry.Reload([Client("alice"), Client("alice", "v2")]));
        Assert.Throws<ArgumentException>(() => registry.Reload([Client("bad\nname")]));
        Assert.Throws<ArgumentException>(() => registry.Reload([Client(new string('n', 257))]));
        Assert.Throws<ArgumentException>(() => registry.Reload([Client("ok", new string('r', 1025))]));
        Assert.Throws<ArgumentException>(() => registry.Reload([Client("ok", "bad\trev")]));
        Assert.Throws<ArgumentNullException>(() => registry.Reload(null!));

        UserStat user = Assert.Single(registry.Users());
        Assert.Equal("alice", user.Name);
        Assert.False(lease.IsClosed);
        Assert.Equal(9UL, user.BytesFromClient);
        Assert.Equal(1, user.Sessions);
    }

    [Fact]
    public void OpeningAgainstAnUnknownClientOrWithBadArgumentsFails()
    {
        var registry = new ClientAccountingRegistry([Client("alice")]);
        Assert.Throws<KeyNotFoundException>(() => registry.OpenSession("nobody"));
        Assert.Throws<KeyNotFoundException>(() => registry.OpenFlow("nobody", "tcp", "192.0.2.1:80"));
        Assert.Throws<ArgumentException>(() => registry.OpenFlow("alice", "sctp", "192.0.2.1:80"));
        Assert.Throws<ArgumentException>(() => registry.OpenFlow("alice", "TCP", "192.0.2.1:80"));
        Assert.Throws<ArgumentException>(() => registry.OpenFlow("alice", "tcp", ""));
        Assert.Throws<ArgumentException>(() => registry.OpenFlow("alice", "tcp", new string('x', 513)));
        Assert.Throws<ArgumentException>(() => registry.OpenFlow("alice", "tcp", "host\nname"));
        Assert.Empty(registry.Flows());
    }

    [Fact]
    public void UsersAndFlowsReturnDetachedSnapshots()
    {
        var registry = new ClientAccountingRegistry([Client("alice")]);
        SessionLease session = registry.OpenSession("alice");
        UserStat before = Assert.Single(registry.Users());
        session.AddFromClient(42);
        Assert.Equal(0UL, before.BytesFromClient);
        Assert.Equal(42UL, Assert.Single(registry.Users()).BytesFromClient);
    }
}
