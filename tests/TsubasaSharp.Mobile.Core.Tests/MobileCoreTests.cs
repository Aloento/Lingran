using System.Net;
using System.Net.Sockets;
using TsubasaSharp.L3;
using TsubasaSharp.Mobile.Core.L3;
using TsubasaSharp.Mobile.Core.Tun;
using Xunit;

namespace TsubasaSharp.Mobile.Core.Tests;

public sealed class VpnTunnelOfferTests
{
    [Fact]
    public void Default_offer_is_valid()
    {
        VpnTunnelOffer offer = new VpnTunnelOffer { Ipv4Address = IPAddress.Parse("10.250.0.1") }.Validate();
        Assert.Equal(VpnAddressFamily.IPv4, offer.FamilyMask);
        Assert.Equal(1500, offer.Mtu);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1279)]
    [InlineData(1501)]
    public void Mtu_outside_the_l3_offer_range_is_rejected(int mtu) =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelOffer { Ipv4Address = IPAddress.Parse("10.250.0.1"), Mtu = mtu }.Validate());

    [Fact]
    public void Offer_without_ipv4_is_rejected() =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelOffer { FamilyMask = VpnAddressFamily.IPv6, Ipv4Address = IPAddress.Parse("10.250.0.1") }.Validate());

    [Fact]
    public void Ipv6_family_without_an_ipv6_address_is_rejected() =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelOffer { FamilyMask = VpnAddressFamily.IPv4 | VpnAddressFamily.IPv6, Ipv4Address = IPAddress.Parse("10.250.0.1") }.Validate());

    [Fact]
    public void Loopback_ipv4_address_is_rejected() =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelOffer { Ipv4Address = IPAddress.Loopback }.Validate());

    [Fact]
    public void Ipv4_address_in_the_ipv6_slot_is_rejected() =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelOffer { FamilyMask = VpnAddressFamily.IPv4 | VpnAddressFamily.IPv6, Ipv4Address = IPAddress.Parse("10.250.0.1"), Ipv6Address = IPAddress.Parse("10.250.0.2") }.Validate());
}

public sealed class VpnTunnelPlanTests
{
    [Fact]
    public void Default_plan_is_valid_and_captures_ipv6_as_fail_closed_blackhole()
    {
        VpnTunnelPlan plan = VpnTunnelPlan.Default.Validate();

        Assert.Equal("Tsubasa Sharp", plan.SessionName);
        Assert.Equal(1500, plan.Mtu);
        Assert.True(plan.CaptureIpv6);
        Assert.False(plan.Ipv6Offered);
        Assert.Equal(AddressFamily.InterNetwork, plan.TunnelIPv4Address.AddressFamily);
        Assert.Equal(AddressFamily.InterNetworkV6, plan.TunnelIPv6Address.AddressFamily);
        Assert.Equal(AddressFamily.InterNetwork, plan.DnsServer.AddressFamily);
        Assert.Equal(30, plan.IPv4PrefixLength);
        Assert.Equal(64, plan.IPv6PrefixLength);
        Assert.Equal(IPAddress.Parse("10.250.0.2"), plan.DnsServer);
    }

    [Fact]
    public void Plan_uses_the_offered_mtu_addresses_and_dns_from_the_same_slash30()
    {
        var offer = new VpnTunnelOffer
        {
            FamilyMask = VpnAddressFamily.IPv4 | VpnAddressFamily.IPv6,
            Mtu = 1400,
            Ipv4Address = IPAddress.Parse("10.77.3.6"),
            Ipv6Address = IPAddress.Parse("fd00:1:2::5"),
        };

        VpnTunnelPlan plan = VpnTunnelPlan.Create(offer, "Custom");

        Assert.Equal("Custom", plan.SessionName);
        Assert.Equal(1400, plan.Mtu);
        Assert.Equal(IPAddress.Parse("10.77.3.6"), plan.TunnelIPv4Address);
        Assert.Equal(IPAddress.Parse("10.77.3.5"), plan.DnsServer);
        Assert.Equal(IPAddress.Parse("fd00:1:2::5"), plan.TunnelIPv6Address);
        Assert.True(plan.Ipv6Offered);
    }

    [Theory]
    [InlineData("10.250.0.0")]
    [InlineData("10.250.0.3")]
    public void Plan_rejects_an_offer_address_that_is_not_a_usable_slash30_host(string address) =>
        Assert.Throws<ArgumentException>(() => VpnTunnelPlan.Create(new VpnTunnelOffer { Ipv4Address = IPAddress.Parse(address) }));

    [Theory]
    [InlineData(0)]
    [InlineData(1279)]
    [InlineData(1501)]
    public void Mtu_outside_the_valid_range_is_rejected(int mtu) =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { Mtu = mtu }.Validate());

    [Fact]
    public void Empty_session_name_is_rejected() =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { SessionName = " " }.Validate());

    [Fact]
    public void Loopback_tunnel_address_is_rejected() =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { TunnelIPv4Address = IPAddress.Loopback }.Validate());

    [Fact]
    public void Dns_server_outside_the_tunnel_prefix_is_rejected() =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { DnsServer = IPAddress.Parse("10.251.0.2") }.Validate());

    [Fact]
    public void Ipv4_address_in_the_ipv6_slot_is_rejected() =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { TunnelIPv6Address = IPAddress.Parse("10.250.0.1") }.Validate());

    [Theory]
    [InlineData(0)]
    [InlineData(33)]
    public void Ipv4_prefix_outside_the_valid_range_is_rejected(int prefix) =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { IPv4PrefixLength = prefix }.Validate());
}

public sealed class UnavailableL3TunClientTests
{
    [Fact]
    public void Status_is_explicitly_unavailable()
    {
        IL3TunClient client = UnavailableL3TunClient.Instance;

        Assert.Equal(L3TunClientState.Unavailable, client.Status.State);
        Assert.Contains("ts1-quic-l3/1", client.Status.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Start_fails_closed_without_invoking_the_establish_callback()
    {
        IL3TunClient client = UnavailableL3TunClient.Instance;
        int callbackCalls = 0;
        ValueTask<IL3TunDevice> Callback(VpnTunnelOffer offer, CancellationToken cancellationToken)
        {
            callbackCalls++;
            throw new InvalidOperationException("The unavailable client must not ask the platform to establish a TUN device.");
        }

        L3TunClientUnavailableException error = await Assert.ThrowsAsync<L3TunClientUnavailableException>(
            async () => await client.StartAsync(Callback));

        Assert.Contains("ts1-quic-l3/1", error.Message, StringComparison.Ordinal);
        Assert.Equal(0, callbackCalls);
        Assert.Equal(L3TunClientState.Unavailable, client.Status.State);
    }

    [Fact]
    public async Task Stop_and_dispose_are_idempotent_and_do_not_change_status()
    {
        IL3TunClient client = UnavailableL3TunClient.Instance;

        await client.StopAsync();
        await client.StopAsync();
        await client.DisposeAsync();

        Assert.Equal(L3TunClientState.Unavailable, client.Status.State);
    }

    [Fact]
    public async Task Start_rejects_a_null_callback()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await UnavailableL3TunClient.Instance.StartAsync(null!));
    }
}
