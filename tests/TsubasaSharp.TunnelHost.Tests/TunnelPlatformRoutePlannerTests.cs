using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Client.Core.Tunneling;
using Xunit;

namespace TsubasaSharp.TunnelHost.Tests;

public sealed class TunnelPlatformRoutePlannerTests
{
    private static string[] Strings(TunnelPlatformRequest request, bool bypass = false)
    {
        TunnelPlatformRoutePlan plan = TunnelPlatformRoutePlanner.Create(request);
        return (bypass ? plan.BypassRoutes : plan.TunnelRoutes).Select(static route => route.ToString()).ToArray();
    }

    [Fact]
    public void Empty_route_list_keeps_legacy_full_tunnel_defaults()
    {
        TunnelPlatformRequest v4 = TestPlatformRequests.Create();
        TunnelPlatformRoutePlan plan = TunnelPlatformRoutePlanner.Create(v4);
        Assert.True(plan.IsFullTunnel);
        Assert.Equal(["0.0.0.0/1", "128.0.0.0/1"], plan.TunnelRoutes.Select(static r => r.ToString()));
        Assert.Equal(["192.0.2.53/32", "203.0.113.10/32"], plan.BypassRoutes.Select(static r => r.ToString()));

        TunnelPlatformRequest v6 = TestPlatformRequests.CreateIpv6();
        Assert.Equal(["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"], Strings(v6));

        TunnelPlatformRequest blocked = v6 with { BlockIpv6 = true };
        Assert.Equal(["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"], Strings(blocked));
    }

    [Fact]
    public void Explicit_routes_only_install_listed_prefixes_and_defaults_expand_to_halves()
    {
        TunnelPlatformRequest baseRequest = TestPlatformRequests.CreateIpv6();
        TunnelPlatformRequest split = baseRequest with
        {
            Routes = [TunnelCidr.Parse("10.0.0.0/8"), TunnelCidr.Parse("2001:db8:10::/48")],
        };
        TunnelPlatformRoutePlan plan = TunnelPlatformRoutePlanner.Create(split);
        Assert.False(plan.IsFullTunnel);
        Assert.Equal(["10.0.0.0/8", "2001:db8:10::/48"], plan.TunnelRoutes.Select(static r => r.ToString()));

        TunnelPlatformRequest defaults = baseRequest with
        {
            Routes = [TunnelCidr.Parse("0.0.0.0/0"), TunnelCidr.Parse("::/0")],
        };
        Assert.Equal(["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"], Strings(defaults));

        TunnelPlatformRequest v4Only = defaults with
        {
            Routes = [TunnelCidr.Parse("0.0.0.0/0")],
            EnableIpv6 = true,
        };
        Assert.Equal(["0.0.0.0/1", "128.0.0.0/1"], Strings(v4Only));
    }

    [Fact]
    public void Connected_prefixes_are_not_duplicated_and_bypass_host_routes_win()
    {
        TunnelPlatformRequest request = TestPlatformRequests.Create() with
        {
            Routes =
            [
                TunnelCidr.Parse("10.111.222.0/30"),
                TunnelCidr.Parse("10.0.0.0/8"),
                TunnelCidr.Parse("192.0.2.53/32"),
            ],
        };
        Assert.Equal(["10.0.0.0/8"], Strings(request));
        Assert.Contains("192.0.2.53/32", Strings(request, bypass: true));
    }

    [Fact]
    public void Blocked_ipv6_drops_requested_ipv6_routes_and_installs_block_halves()
    {
        TunnelPlatformRequest request = TestPlatformRequests.CreateIpv6() with
        {
            BlockIpv6 = true,
            Routes = [TunnelCidr.Parse("10.0.0.0/8"), TunnelCidr.Parse("2001:db8:10::/48")],
        };
        Assert.Equal(["10.0.0.0/8", "::/1", "8000::/1"], Strings(request));
    }

    [Fact]
    public void Host_options_reject_invalid_route_lists_and_journal_round_trips_routes()
    {
        var options = new RawIpTunnelHostOptions
        {
            Ipv6Policy = TunnelIpv6Policy.Off,
            Routes = [TunnelCidr.Parse("2001:db8::/32")],
        };
        Assert.Throws<ArgumentException>(() => options.Validate());
        Assert.Throws<ArgumentException>(() => new RawIpTunnelHostOptions { Routes = null! }.Validate());
        Assert.Throws<ArgumentException>(() => new RawIpTunnelHostOptions
        {
            Routes = Enumerable.Repeat(TunnelCidr.Parse("10.0.0.0/8"), 257).ToArray(),
        }.Validate());

        using var temp = new TempFolder();
        var store = new TunnelJournalStore(temp.JournalPath);
        var request = TestPlatformRequests.Create() with
        {
            Routes = [TunnelCidr.Parse("10.0.0.0/8"), TunnelCidr.Parse("172.16.0.0/12")],
        };
        store.Write(TestJournals.Create(request, "fake-platform"));
        TunnelJournal? read = store.Read();
        Assert.NotNull(read);
        Assert.Equal(["10.0.0.0/8", "172.16.0.0/12"], read!.Request.Routes.Select(static r => r.ToString()));
        store.Delete();
    }
}
