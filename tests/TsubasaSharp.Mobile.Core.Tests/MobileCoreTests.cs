using System.Net;
using System.Net.Sockets;
using TsubasaSharp.L3;
using TsubasaSharp.Mobile.Core.Tun;
using Xunit;

namespace TsubasaSharp.Mobile.Core.Tests;

internal static class MobileTestData
{
    public static L3LeaseSnapshot Lease(
        byte familyMask = L3AddressFamilies.IPv4,
        int mtu = 1500,
        string ipv4 = "192.0.2.39",
        string ipv6 = "::",
        ulong leaseId = 7,
        L3LeaseState state = L3LeaseState.Reserved) =>
        new(leaseId, state, familyMask, checked((ushort)mtu), 60, IPAddress.Parse(ipv4), IPAddress.Parse(ipv6), TimeSpan.Zero, TimeSpan.FromSeconds(60));
}

public sealed class VpnTunnelPlanTests
{
    [Fact]
    public void Default_plan_is_valid_and_captures_ipv6_as_fail_closed_blackhole()
    {
        VpnTunnelPlan plan = new VpnTunnelPlan().Validate();

        Assert.Equal("Tsubasa Sharp", plan.SessionName);
        Assert.Equal(1500, plan.Mtu);
        Assert.True(plan.CaptureIpv6);
        Assert.False(plan.Ipv6Offered);
        Assert.Equal(AddressFamily.InterNetwork, plan.TunnelIPv4Address.AddressFamily);
        Assert.Equal(AddressFamily.InterNetworkV6, plan.TunnelIPv6Address.AddressFamily);
        Assert.Equal(32, plan.IPv4PrefixLength);
        Assert.Equal(128, plan.IPv6PrefixLength);
        Assert.Equal(IPAddress.Parse("192.0.2.53"), plan.DnsServer);
    }

    [Fact]
    public void Plan_from_real_lease_accepts_an_arbitrary_pool_address_not_limited_to_slash30()
    {
        // 192.0.2.39 is the broadcast address of its /30, so the old /30 derivation rejected it.
        L3LeaseSnapshot lease = MobileTestData.Lease(mtu: 1400, ipv4: "192.0.2.39");

        VpnTunnelPlan plan = VpnTunnelPlan.Create(lease, "Custom");

        Assert.Equal("Custom", plan.SessionName);
        Assert.Equal(1400, plan.Mtu);
        Assert.Equal(IPAddress.Parse("192.0.2.39"), plan.TunnelIPv4Address);
        Assert.Equal(32, plan.IPv4PrefixLength);
        Assert.Equal(128, plan.IPv6PrefixLength);
        Assert.Equal(IPAddress.Parse("192.0.2.53"), plan.DnsServer);
        Assert.False(plan.Ipv6Offered);
        Assert.Equal(AddressFamily.InterNetworkV6, plan.TunnelIPv6Address.AddressFamily);
        Assert.False(IPAddress.IsLoopback(plan.TunnelIPv6Address));
    }

    [Fact]
    public void Plan_uses_offered_mtu_ipv4_and_ipv6_when_both_families_are_offered()
    {
        L3LeaseSnapshot lease = MobileTestData.Lease(
            familyMask: L3AddressFamilies.All,
            mtu: 1400,
            ipv4: "192.0.2.37",
            ipv6: "2001:db8::5");

        VpnTunnelPlan plan = VpnTunnelPlan.Create(lease);

        Assert.Equal(1400, plan.Mtu);
        Assert.Equal(IPAddress.Parse("192.0.2.37"), plan.TunnelIPv4Address);
        Assert.Equal(IPAddress.Parse("2001:db8::5"), plan.TunnelIPv6Address);
        Assert.True(plan.Ipv6Offered);
    }

    [Fact]
    public void Plan_rejects_ipv6_only_lease_before_confirm()
    {
        L3LeaseSnapshot lease = MobileTestData.Lease(
            familyMask: L3AddressFamilies.IPv6,
            ipv4: "0.0.0.0",
            ipv6: "2001:db8::5");

        Assert.Throws<ArgumentException>(() => VpnTunnelPlan.Create(lease));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    public void Plan_rejects_invalid_family_mask(byte familyMask)
    {
        L3LeaseSnapshot lease = MobileTestData.Lease(familyMask: familyMask);
        Assert.Throws<ArgumentException>(() => VpnTunnelPlan.Create(lease));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1279)]
    [InlineData(1501)]
    public void Plan_rejects_mtu_outside_the_valid_range(int mtu)
    {
        L3LeaseSnapshot lease = MobileTestData.Lease(mtu: mtu);
        Assert.Throws<ArgumentException>(() => VpnTunnelPlan.Create(lease));
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("0.0.0.0")]
    [InlineData("255.255.255.255")]
    [InlineData("224.0.0.1")]
    [InlineData("2001:db8::1")]
    public void Plan_rejects_unusable_ipv4_lease_address(string address)
    {
        L3LeaseSnapshot lease = MobileTestData.Lease(ipv4: address);
        Assert.Throws<ArgumentException>(() => VpnTunnelPlan.Create(lease));
    }

    [Theory]
    [InlineData("::")]
    [InlineData("::1")]
    [InlineData("192.0.2.5")]
    public void Plan_rejects_ipv6_family_without_usable_ipv6_address(string address)
    {
        L3LeaseSnapshot lease = MobileTestData.Lease(
            familyMask: L3AddressFamilies.All,
            ipv6: address);
        Assert.Throws<ArgumentException>(() => VpnTunnelPlan.Create(lease));
    }

    [Fact]
    public void Plan_ignores_ipv6_address_when_ipv6_was_not_offered()
    {
        L3LeaseSnapshot lease = MobileTestData.Lease(ipv6: "2001:db8::5");
        VpnTunnelPlan plan = VpnTunnelPlan.Create(lease);

        Assert.False(plan.Ipv6Offered);
        Assert.NotEqual(IPAddress.Parse("2001:db8::5"), plan.TunnelIPv6Address);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1279)]
    [InlineData(1501)]
    public void Validate_rejects_mtu_outside_the_valid_range(int mtu) =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { Mtu = mtu }.Validate());

    [Fact]
    public void Validate_rejects_empty_session_name() =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { SessionName = " " }.Validate());

    [Fact]
    public void Validate_rejects_loopback_tunnel_ipv4_address() =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { TunnelIPv4Address = IPAddress.Loopback }.Validate());

    [Fact]
    public void Validate_rejects_ipv4_address_in_ipv6_slot() =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { TunnelIPv6Address = IPAddress.Parse("192.0.2.1") }.Validate());

    [Fact]
    public void Validate_rejects_loopback_ipv6_address() =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { TunnelIPv6Address = IPAddress.IPv6Loopback }.Validate());

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("0.0.0.0")]
    [InlineData("2001:db8::53")]
    [InlineData("192.0.2.2")]
    public void Validate_rejects_unusable_or_local_dns_placeholder(string address) =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { DnsServer = IPAddress.Parse(address) }.Validate());

    [Theory]
    [InlineData(0)]
    [InlineData(33)]
    public void Ipv4_prefix_outside_the_valid_range_is_rejected(int prefix) =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { IPv4PrefixLength = prefix }.Validate());

    [Theory]
    [InlineData(0)]
    [InlineData(129)]
    public void Ipv6_prefix_outside_the_valid_range_is_rejected(int prefix) =>
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { IPv6PrefixLength = prefix }.Validate());
}

public sealed class DeferredTunDeviceTests
{
    [Fact]
    public async Task Unbound_device_fails_closed_for_packets_and_exposes_pending_metadata()
    {
        var device = new DeferredTunDevice();

        Assert.Equal("tun-pending", device.Name);
        Assert.Equal(0, device.Mtu);
        Assert.False(device.IsBound);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await device.ReadPacketAsync(new byte[4]));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await device.WritePacketAsync(new byte[] { 1 }));
    }

    [Fact]
    public async Task Bind_delegates_metadata_and_packet_io_to_the_real_device()
    {
        var inner = new FakeTunDevice { Name = "tun0", Mtu = 1400 };
        inner.Inbound.Enqueue(new byte[] { 0x45, 1, 2, 3 });
        var device = new DeferredTunDevice();

        device.Bind(inner);

        Assert.True(device.IsBound);
        Assert.Equal("tun0", device.Name);
        Assert.Equal(1400, device.Mtu);
        byte[] buffer = new byte[16];
        int read = await device.ReadPacketAsync(buffer);
        Assert.Equal(4, read);
        Assert.Equal(new byte[] { 0x45, 1, 2, 3 }, buffer[..read]);
        await device.WritePacketAsync(new byte[] { 9, 8, 7 });
        Assert.Equal(new byte[] { 9, 8, 7 }, Assert.Single(inner.Written));
    }

    [Fact]
    public void Bind_is_single_use_and_rejects_null()
    {
        var device = new DeferredTunDevice();
        Assert.Throws<ArgumentNullException>(() => device.Bind(null!));
        device.Bind(new FakeTunDevice());
        Assert.Throws<InvalidOperationException>(() => device.Bind(new FakeTunDevice()));
    }

    [Fact]
    public async Task Dispose_is_idempotent_and_disposes_the_bound_device_once()
    {
        var inner = new FakeTunDevice();
        var device = new DeferredTunDevice();
        device.Bind(inner);

        await device.DisposeAsync();
        await device.DisposeAsync();

        Assert.True(device.IsDisposed);
        Assert.Equal(1, inner.DisposeCount);
        Assert.Throws<ObjectDisposedException>(() => device.Bind(new FakeTunDevice()));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await device.ReadPacketAsync(new byte[4]));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await device.WritePacketAsync(new byte[] { 1 }));
    }
}
