using System.Buffers.Binary;
using System.Net;

namespace Lingran.L3.Tests;

public sealed class PmtuSignalTests
{
    private const int LeaseId = 7;
    private const string LeaseV4 = "100.64.10.2";
    private const string LeaseV6 = "fd00:10::2";
    private const string RemoteV4 = "8.8.8.8";
    private const string RemoteV6 = "2606:4700:4700::1111";

    private static L3LeaseOptions LeaseOptions() => L3LeaseOptions.CreateDefault();

    private static L3LeaseSnapshot Lease(
        ushort mtu = L3Protocol.MinMtu,
        byte familyMask = L3AddressFamilies.All,
        string v4 = LeaseV4,
        string v6 = LeaseV6) => new(
            LeaseId,
            L3LeaseState.Active,
            familyMask,
            mtu,
            L3Protocol.DefaultTtlSeconds,
            IPAddress.Parse(v4),
            IPAddress.Parse(v6),
            TimeSpan.Zero,
            TimeSpan.FromMinutes(5));

    private static byte[] Tcp(int length = 20, int dataOffsetWords = 5)
    {
        byte[] tcp = new byte[length];
        for (int i = 0; i < tcp.Length; i++) tcp[i] = (byte)((i * 17 + 3) & 0xFF);
        if (tcp.Length > 12) tcp[12] = (byte)((dataOffsetWords & 0x0F) << 4);
        if (tcp.Length >= 20)
        {
            BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(0, 2), 44321);
            BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(2, 2), 443);
        }
        return tcp;
    }

    private static byte[] Udp(int length)
    {
        byte[] udp = new byte[length];
        for (int i = 0; i < udp.Length; i++) udp[i] = (byte)((i * 13 + 5) & 0xFF);
        if (udp.Length >= 8)
        {
            BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(0, 2), 5353);
            BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2, 2), 443);
            BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4, 2), checked((ushort)udp.Length));
        }
        return udp;
    }

    private static byte[] Ipv4Tcp(int length = 1500, int tcpLength = 1480, string source = RemoteV4, ushort flagsAndOffset = 0x4000)
        => TestPackets.Ipv4(length, source, LeaseV4, 6, flagsAndOffset: flagsAndOffset, payload: Tcp(tcpLength));

    private static byte[] Ipv4Udp(int length = 1500, string source = RemoteV4)
        => TestPackets.Ipv4(length, source, LeaseV4, 17, flagsAndOffset: 0x4000, payload: Udp(length - 20));

    private static byte[] Ipv6Tcp(int length = 1500, string source = RemoteV6)
        => TestPackets.Ipv6(length, source, LeaseV6, 6, payload: Tcp(length - 40));

    private static byte[] Ipv6Udp(int length = 1500, string source = RemoteV6)
        => TestPackets.Ipv6(length, source, LeaseV6, 17, payload: Udp(length - 40));

    private static byte[] Ipv4Icmp(int length = 1500, byte type = 8, string source = RemoteV4)
    {
        byte[] icmp = new byte[length - 20];
        for (int i = 0; i < icmp.Length; i++) icmp[i] = (byte)((i * 7 + 1) & 0xFF);
        icmp[0] = type;
        icmp[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4, 2), 0x1234);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6, 2), 1);
        return TestPackets.Ipv4(length, source, LeaseV4, 1, flagsAndOffset: 0x4000, payload: icmp);
    }

    private static byte[] Ipv6Icmp(int length = 1500, byte type = 128, string source = RemoteV6)
    {
        byte[] icmp = new byte[length - 40];
        for (int i = 0; i < icmp.Length; i++) icmp[i] = (byte)((i * 7 + 1) & 0xFF);
        icmp[0] = type;
        icmp[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4, 2), 0x1234);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6, 2), 1);
        return TestPackets.Ipv6(length, source, LeaseV6, 58, payload: icmp);
    }

    private static ushort Fold(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        for (int i = 0; i + 1 < bytes.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(i, 2));
        if ((bytes.Length & 1) != 0) sum += (uint)bytes[^1] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static void AssertIpv4Checksum(ReadOnlySpan<byte> header)
    {
        Assert.Equal((ushort)0, Fold(header));
    }

    private static void AssertIpv6IcmpChecksum(byte[] packet)
    {
        byte[] pseudo = new byte[40 + packet.Length - 40];
        packet.AsSpan(8, 32).CopyTo(pseudo);
        BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(32, 4), checked((uint)(packet.Length - 40)));
        pseudo[39] = 58;
        packet.AsSpan(40).CopyTo(pseudo.AsSpan(40));
        Assert.Equal((ushort)0, Fold(pseudo));
    }

    [Fact]
    public void Ipv4_tcp_oversized_builds_fragmentation_needed_with_truncated_quote_and_next_hop_mtu()
    {
        byte[] original = Ipv4Tcp();
        Assert.True(L3PmtuSignal.TryBuild(original, Lease(1280), LeaseOptions(), out byte[]? error));
        Assert.NotNull(error);
        Assert.Equal(576, error!.Length);
        Assert.Equal(0x45, error[0]);
        Assert.Equal(576, BinaryPrimitives.ReadUInt16BigEndian(error.AsSpan(2, 2)));
        Assert.Equal(64, error[8]);
        Assert.Equal(1, error[9]);
        Assert.Equal(IPAddress.Parse(LeaseV4), new IPAddress(error.AsSpan(12, 4)));
        Assert.Equal(IPAddress.Parse(RemoteV4), new IPAddress(error.AsSpan(16, 4)));
        AssertIpv4Checksum(error.AsSpan(0, 20));
        Assert.Equal(3, error[20]);
        Assert.Equal(4, error[21]);
        Assert.Equal((ushort)0, Fold(error.AsSpan(20)));
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(error.AsSpan(24, 2)));
        Assert.Equal(1280, BinaryPrimitives.ReadUInt16BigEndian(error.AsSpan(26, 2)));
        Assert.True(error.AsSpan(28).SequenceEqual(original.AsSpan(0, 548)));

        Assert.True(L3PmtuSignal.TryBuild(original, Lease(1400), LeaseOptions(), out byte[]? error1400));
        Assert.Equal(576, error1400!.Length);
        Assert.Equal(1400, BinaryPrimitives.ReadUInt16BigEndian(error1400.AsSpan(26, 2)));
        Assert.Equal((ushort)0, Fold(error1400.AsSpan(20)));
    }

    [Fact]
    public void Ipv4_udp_and_echo_are_eligible_but_short_quotes_keep_exact_original_bytes()
    {
        byte[] udp = Ipv4Udp(1500);
        Assert.True(L3PmtuSignal.TryBuild(udp, Lease(1280), LeaseOptions(), out byte[]? error));
        Assert.Equal(576, error!.Length);
        Assert.True(error.AsSpan(28).SequenceEqual(udp.AsSpan(0, 548)));
        Assert.Equal((ushort)0, Fold(error.AsSpan(20)));

        byte[] echoRequest = Ipv4Icmp(1500, 8);
        Assert.True(L3PmtuSignal.TryBuild(echoRequest, Lease(1280), LeaseOptions(), out byte[]? requestError));
        Assert.Equal(576, requestError!.Length);
        Assert.True(requestError.AsSpan(28).SequenceEqual(echoRequest.AsSpan(0, 548)));

        byte[] echoReply = Ipv4Icmp(1400, 0);
        Assert.True(L3PmtuSignal.TryBuild(echoReply, Lease(1280), LeaseOptions(), out byte[]? replyError));
        Assert.Equal(576, replyError!.Length);
        Assert.Equal(548, replyError.Length - 28);
        Assert.Equal((ushort)0, Fold(replyError.AsSpan(20)));
        Assert.Equal(1280, BinaryPrimitives.ReadUInt16BigEndian(replyError.AsSpan(26, 2)));
    }

    [Fact]
    public void Ipv6_tcp_oversized_builds_packet_too_big_with_pseudo_header_checksum()
    {
        byte[] original = Ipv6Tcp();
        Assert.True(L3PmtuSignal.TryBuild(original, Lease(1280), LeaseOptions(), out byte[]? error));
        Assert.NotNull(error);
        Assert.Equal(1280, error!.Length);
        Assert.Equal(0x60, error[0]);
        Assert.Equal(1280 - 40, BinaryPrimitives.ReadUInt16BigEndian(error.AsSpan(4, 2)));
        Assert.Equal(58, error[6]);
        Assert.Equal(64, error[7]);
        Assert.Equal(IPAddress.Parse(LeaseV6), new IPAddress(error.AsSpan(8, 16)));
        Assert.Equal(IPAddress.Parse(RemoteV6), new IPAddress(error.AsSpan(24, 16)));
        Assert.Equal(2, error[40]);
        Assert.Equal(0, error[41]);
        Assert.Equal((uint)1280, BinaryPrimitives.ReadUInt32BigEndian(error.AsSpan(44, 4)));
        Assert.True(error.AsSpan(48).SequenceEqual(original.AsSpan(0, 1232)));
        AssertIpv6IcmpChecksum(error);

        Assert.True(L3PmtuSignal.TryBuild(original, Lease(1400), LeaseOptions(), out byte[]? error1400));
        Assert.Equal(1280, error1400!.Length);
        Assert.Equal((uint)1400, BinaryPrimitives.ReadUInt32BigEndian(error1400.AsSpan(44, 4)));
        AssertIpv6IcmpChecksum(error1400);
    }

    [Fact]
    public void Ipv6_udp_and_icmpv6_echo_are_eligible()
    {
        foreach (byte[] original in new[] { Ipv6Udp(1500), Ipv6Icmp(1500, 128), Ipv6Icmp(1400, 129) })
        {
            Assert.True(L3PmtuSignal.TryBuild(original, Lease(1280), LeaseOptions(), out byte[]? error));
            int expectedLength = 48 + Math.Min(original.Length, 1232);
            Assert.Equal(expectedLength, error!.Length);
            Assert.True(error.AsSpan(48).SequenceEqual(original.AsSpan(0, expectedLength - 48)));
            Assert.Equal((uint)1280, BinaryPrimitives.ReadUInt32BigEndian(error.AsSpan(44, 4)));
            AssertIpv6IcmpChecksum(error);
            Assert.Equal(2, error[40]);
            Assert.Equal(0, error[41]);
        }
    }

    [Fact]
    public void Packet_not_exceeding_lease_mtu_or_beyond_protocol_max_mtu_is_not_signaled()
    {
        Assert.False(L3PmtuSignal.TryBuild(Ipv4Tcp(1280, 1260), Lease(1280), LeaseOptions(), out byte[]? error));
        Assert.Null(error);
        Assert.False(L3PmtuSignal.TryBuild(Ipv4Tcp(1280, 1260), Lease(1400), LeaseOptions(), out error));
        Assert.False(L3PmtuSignal.TryBuild(Ipv6Tcp(1280), Lease(1280), LeaseOptions(), out error));
        byte[] oversized = Ipv4Tcp(1501, 1481);
        Assert.False(L3PmtuSignal.TryBuild(oversized, Lease(1280), LeaseOptions(), out error));
        Assert.Null(error);
    }

    [Fact]
    public void Wrong_family_disabled_family_foreign_destination_and_bad_checksum_are_rejected()
    {
        byte[] v4 = Ipv4Tcp();
        Assert.False(L3PmtuSignal.TryBuild(v4, Lease(1280, L3AddressFamilies.IPv6), LeaseOptions(), out _));
        Assert.False(L3PmtuSignal.TryBuild(v4, Lease(1280, L3AddressFamilies.IPv4, v4: "100.64.10.3"), LeaseOptions(), out _));
        byte[] badChecksum = Ipv4Tcp();
        badChecksum[10] ^= 0xFF;
        Assert.False(L3PmtuSignal.TryBuild(badChecksum, Lease(1280), LeaseOptions(), out _));
        byte[] v6 = Ipv6Tcp();
        Assert.False(L3PmtuSignal.TryBuild(v6, Lease(1280, L3AddressFamilies.IPv4), LeaseOptions(), out _));
        Assert.False(L3PmtuSignal.TryBuild(v6, Lease(1280, L3AddressFamilies.IPv6, v6: "fd00:10::3"), LeaseOptions(), out _));
        byte[] zeroLease = Ipv4Tcp();
        Assert.False(L3PmtuSignal.TryBuild(zeroLease, Lease(1280, v4: "0.0.0.0"), LeaseOptions(), out _));
    }

    [Fact]
    public void Fragments_spoofed_or_special_sources_and_in_pool_sources_are_rejected()
    {
        byte[] fragmented = Ipv4Tcp(flagsAndOffset: 0x2000);
        Assert.False(L3PmtuSignal.TryBuild(fragmented, Lease(1280), LeaseOptions(), out _));
        byte[] offsetFragment = Ipv4Tcp(flagsAndOffset: 0x0001);
        Assert.False(L3PmtuSignal.TryBuild(offsetFragment, Lease(1280), LeaseOptions(), out _));
        // IPv4 header ID changes do not matter; the destination remains the lease address.
        Assert.False(L3PmtuSignal.TryBuild(Ipv4Tcp(source: LeaseV4), Lease(1280), LeaseOptions(), out _));
        Assert.False(L3PmtuSignal.TryBuild(Ipv4Tcp(source: "100.64.10.9"), Lease(1280), LeaseOptions(), out _));
        Assert.False(L3PmtuSignal.TryBuild(Ipv4Tcp(source: "10.0.0.1"), Lease(1280), LeaseOptions(), out _));
        Assert.False(L3PmtuSignal.TryBuild(Ipv4Tcp(source: "192.168.1.1"), Lease(1280), LeaseOptions(), out _));
        Assert.False(L3PmtuSignal.TryBuild(Ipv6Tcp(source: LeaseV6), Lease(1280), LeaseOptions(), out _));
        Assert.False(L3PmtuSignal.TryBuild(Ipv6Tcp(source: "fd00:10::9"), Lease(1280), LeaseOptions(), out _));
        Assert.False(L3PmtuSignal.TryBuild(Ipv6Tcp(source: "fe80::1"), Lease(1280), LeaseOptions(), out _));
    }

    [Fact]
    public void Igmp_unknown_protocols_icmp_errors_and_malformed_or_extension_headers_are_rejected()
    {
        byte[] igmp = TestPackets.Ipv4(1500, RemoteV4, LeaseV4, 2, flagsAndOffset: 0x4000, payload: Enumerable.Repeat((byte)0x16, 1480).ToArray());
        Assert.False(L3PmtuSignal.TryBuild(igmp, Lease(1280), LeaseOptions(), out _));
        byte[] unknownV4 = TestPackets.Ipv4(1500, RemoteV4, LeaseV4, 47, flagsAndOffset: 0x4000, payload: new byte[1480]);
        Assert.False(L3PmtuSignal.TryBuild(unknownV4, Lease(1280), LeaseOptions(), out _));
        Assert.False(L3PmtuSignal.TryBuild(Ipv4Icmp(1500, 3), Lease(1280), LeaseOptions(), out _)); // ICMP error, not echo
        Assert.False(L3PmtuSignal.TryBuild(Ipv4Icmp(1500, 11), Lease(1280), LeaseOptions(), out _));
        byte[] badTcpOffset = TestPackets.Ipv4(1500, RemoteV4, LeaseV4, 6, flagsAndOffset: 0x4000, payload: Tcp(1480, dataOffsetWords: 4));
        Assert.False(L3PmtuSignal.TryBuild(badTcpOffset, Lease(1280), LeaseOptions(), out _));
        byte[] badUdp = Udp(1480);
        BinaryPrimitives.WriteUInt16BigEndian(badUdp.AsSpan(4, 2), 1479);
        Assert.False(L3PmtuSignal.TryBuild(TestPackets.Ipv4(1500, RemoteV4, LeaseV4, 17, flagsAndOffset: 0x4000, payload: badUdp), Lease(1280), LeaseOptions(), out _));
        Assert.False(L3PmtuSignal.TryBuild(Ipv6Icmp(1500, 1), Lease(1280), LeaseOptions(), out _)); // ICMPv6 error
        byte[] extHeader = TestPackets.Ipv6(1500, RemoteV6, LeaseV6, 0, payload: new byte[1460]);
        Assert.False(L3PmtuSignal.TryBuild(extHeader, Lease(1280), LeaseOptions(), out _));
        byte[] unknownV6 = TestPackets.Ipv6(1500, RemoteV6, LeaseV6, 50, payload: new byte[1460]);
        Assert.False(L3PmtuSignal.TryBuild(unknownV6, Lease(1280), LeaseOptions(), out _));
        byte[] truncatedV6 = new byte[1500];
        Ipv6Tcp(1500).AsSpan(0, 1300).CopyTo(truncatedV6);
        BinaryPrimitives.WriteUInt16BigEndian(truncatedV6.AsSpan(4, 2), 1460);
        Assert.False(L3PmtuSignal.TryBuild(truncatedV6.AsSpan(0, 1300), Lease(1280), LeaseOptions(), out _));
    }

    [Fact]
    public void Rate_limiter_allows_burst_then_refills_per_lease_and_resets_on_remove()
    {
        var limiter = new L3PmtuRateLimiter(maxTrackedLeases: 4);
        for (int i = 0; i < L3PmtuRateLimiter.DefaultBurstCapacity; i++)
            Assert.True(limiter.TryConsume(1, TimeSpan.Zero));
        Assert.False(limiter.TryConsume(1, TimeSpan.Zero));
        for (int i = 0; i < L3PmtuRateLimiter.DefaultBurstCapacity; i++)
            Assert.True(limiter.TryConsume(2, TimeSpan.Zero));
        Assert.False(limiter.TryConsume(2, TimeSpan.Zero));
        Assert.True(limiter.TryConsume(1, TimeSpan.FromMilliseconds(125)));
        Assert.False(limiter.TryConsume(1, TimeSpan.FromMilliseconds(125)));
        Assert.True(limiter.TryConsume(1, TimeSpan.FromSeconds(5))); // clamped to burst again
        Assert.Equal(2, limiter.TrackedLeaseCount);
        limiter.Remove(1);
        Assert.Equal(1, limiter.TrackedLeaseCount);
        Assert.True(limiter.TryConsume(1, TimeSpan.FromSeconds(5)));
        Assert.Equal(8, CountBurst(limiter, 3, TimeSpan.FromSeconds(5)));
        limiter.Remove(999);
        Assert.Equal(3, limiter.TrackedLeaseCount);
    }

    private static int CountBurst(L3PmtuRateLimiter limiter, ulong leaseId, TimeSpan now)
    {
        int allowed = 0;
        while (limiter.TryConsume(leaseId, now)) allowed++;
        return allowed;
    }

    [Fact]
    public void Rate_limiter_state_is_bounded_by_lru_eviction_and_idle_pruning()
    {
        var limiter = new L3PmtuRateLimiter(maxTrackedLeases: 2);
        Assert.True(limiter.TryConsume(1, TimeSpan.Zero));
        Assert.True(limiter.TryConsume(2, TimeSpan.FromSeconds(1)));
        Assert.True(limiter.TryConsume(3, TimeSpan.FromSeconds(2)));
        Assert.Equal(2, limiter.TrackedLeaseCount);
        // Lease 1 was least recently used and evicted; it starts with a full fresh burst again.
        Assert.True(limiter.TryConsume(1, TimeSpan.FromSeconds(2)));
        Assert.Equal(2, limiter.TrackedLeaseCount);

        var idle = new L3PmtuRateLimiter(maxTrackedLeases: 4);
        Assert.True(idle.TryConsume(10, TimeSpan.Zero));
        Assert.True(idle.TryConsume(11, TimeSpan.FromSeconds(1)));
        Assert.Equal(2, idle.TrackedLeaseCount);
        Assert.True(idle.TryConsume(12, TimeSpan.FromSeconds(121)));
        Assert.Equal(2, idle.TrackedLeaseCount); // 10 pruned (>120s), 11 kept (120s exactly is not > timeout)
        Assert.True(idle.TryConsume(13, TimeSpan.FromSeconds(122)));
        Assert.Equal(2, idle.TrackedLeaseCount); // 11 pruned now (>120s)
    }

    [Fact]
    public void Rate_limiter_constructor_and_time_inputs_are_validated()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new L3PmtuRateLimiter(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new L3PmtuRateLimiter(L3Protocol.MaxSessionsLimit + 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new L3PmtuRateLimiter(1, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new L3PmtuRateLimiter(1, 1, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new L3PmtuRateLimiter(1, 1, double.NaN));
        var limiter = new L3PmtuRateLimiter(1);
        Assert.Throws<ArgumentOutOfRangeException>(() => limiter.TryConsume(1, TimeSpan.FromMilliseconds(-1)));
    }
}
