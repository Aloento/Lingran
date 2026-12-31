using System.Buffers.Binary;
using System.Net;
using System.Threading.Channels;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.L3.Hosts.Tests;

public sealed class MacOsPmtuFallbackUnitTests
{
    private static readonly IPAddress Target = IPAddress.Parse("1.1.1.1");
    private static readonly IPAddress LocalHostAddress = IPAddress.Parse("8.8.8.8");
    private static readonly IPAddress OtherTarget = IPAddress.Parse("9.9.9.9");
    private const int EgressMtu = 1280;

    private sealed class ManualTimeProvider : TimeProvider
    {
        private long _timestamp;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _timestamp;
        public void Advance(TimeSpan elapsed) => _timestamp += elapsed.Ticks;
    }

    private sealed class FakeInnerTun : IL3TunDevice
    {
        internal readonly List<byte[]> Writes = [];
        internal readonly Channel<byte[]> Reads = Channel.CreateUnbounded<byte[]>();
        internal bool Disposed;
        public string Name => "utun42";
        public int Mtu { get; init; } = 1500;
        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        {
            Writes.Add(packet.ToArray());
            return ValueTask.CompletedTask;
        }
        public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            byte[] packet = await Reads.Reader.ReadAsync(cancellationToken);
            packet.CopyTo(buffer);
            return packet.Length;
        }
        public ValueTask DisposeAsync() { Disposed = true; return ValueTask.CompletedTask; }
    }

    private static L3LeaseOptions Options(int maxSessions = 32) => L3LeaseOptions.CreateDefault(L3AddressFamilies.All, maxSessions);

    private static IPAddress Lease(L3LeaseOptions options, byte host)
    {
        byte[] bytes = options.Ipv4Pool!.Network.GetAddressBytes();
        bytes[^1] = host;
        return new IPAddress(bytes);
    }

    private static L3PolicyTable AllowAll(params IPAddress[] targets)
    {
        List<L3PolicyRule> rules = [];
        foreach (IPAddress target in targets)
        {
            L3IpPrefix prefix = new(target, 32);
            rules.Add(new L3PolicyRule(prefix, L3TransportProtocols.Tcp, L3PortRange.Any));
            rules.Add(new L3PolicyRule(prefix, L3TransportProtocols.Udp, L3PortRange.Any));
            rules.Add(new L3PolicyRule(prefix, L3TransportProtocols.Icmp));
        }
        return L3PolicyTable.Create(rules);
    }

    private static byte[] Ipv4(IPAddress source, IPAddress destination, byte protocol, ReadOnlySpan<byte> payload, bool df = true, byte ttl = 64, int optionBytes = 0)
    {
        int headerLength = 20 + optionBytes;
        byte[] packet = new byte[headerLength + payload.Length];
        packet[0] = (byte)(0x40 | (headerLength / 4));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), checked((ushort)packet.Length));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 0x1234);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), (ushort)(df ? 0x4000 : 0));
        packet[8] = ttl;
        packet[9] = protocol;
        source.TryWriteBytes(packet.AsSpan(12, 4), out _);
        destination.TryWriteBytes(packet.AsSpan(16, 4), out _);
        for (int i = 20; i < headerLength - 1; i++) packet[i] = 1;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), Checksum(packet.AsSpan(0, headerLength)));
        payload.CopyTo(packet.AsSpan(headerLength));
        return packet;
    }

    private static byte[] UdpPacket(IPAddress source, IPAddress destination, ushort sourcePort = 40901, ushort destinationPort = 33434, int dataLength = 1400, bool df = true, int optionBytes = 0)
    {
        byte[] udp = new byte[8 + dataLength];
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(0, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4, 2), checked((ushort)udp.Length));
        for (int i = 8; i < udp.Length; i++) udp[i] = (byte)(i * 13 + 5);
        return Ipv4(source, destination, 17, udp, df, 64, optionBytes);
    }

    private static byte[] TcpPacket(IPAddress source, IPAddress destination, ushort sourcePort = 40700, ushort destinationPort = 443, int dataLength = 1400, byte dataOffset = 5)
    {
        byte[] tcp = new byte[20 + dataLength];
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(0, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(4, 4), 0x11223344);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(8, 4), 0x55667788);
        tcp[12] = (byte)(dataOffset << 4);
        tcp[13] = 0x18;
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(14, 2), 64240);
        for (int i = 20; i < tcp.Length; i++) tcp[i] = (byte)(i * 7 + 3);
        return Ipv4(source, destination, 6, tcp);
    }

    private static byte[] IcmpEchoPacket(IPAddress source, IPAddress destination, byte type = 8, int dataLength = 1400)
    {
        byte[] icmp = new byte[8 + dataLength];
        icmp[0] = type;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4, 2), 0x1234);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6, 2), 1);
        for (int i = 8; i < icmp.Length; i++) icmp[i] = (byte)(i * 17 + 9);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), Checksum(icmp));
        return Ipv4(source, destination, 1, icmp);
    }

    private static ushort Checksum(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        for (int i = 0; i + 1 < bytes.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(i, 2));
        if ((bytes.Length & 1) != 0) sum += (uint)bytes[^1] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static async Task<byte[]> ReadAsync(IL3TunDevice tun, int timeoutMs = 1500)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        byte[] buffer = new byte[1500];
        int read = await tun.ReadPacketAsync(buffer, cts.Token);
        return buffer[..read];
    }

    private static async Task AssertNoReadAsync(IL3TunDevice tun, int timeoutMs = 200)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        byte[] buffer = new byte[1500];
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await tun.ReadPacketAsync(buffer, cts.Token));
    }

    private static void AssertFragNeeded(byte[] response, byte[] original, IPAddress gateway, IPAddress lease, int mtu)
    {
        Assert.True(response.Length >= 20 + 8 + 20);
        Assert.Equal(4, response[0] >> 4);
        Assert.Equal(20, (response[0] & 0x0F) * 4);
        Assert.Equal(response.Length, BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(2, 2)));
        Assert.Equal(1, response[9]);
        Assert.Equal(gateway, new IPAddress(response.AsSpan(12, 4)));
        Assert.Equal(lease, new IPAddress(response.AsSpan(16, 4)));
        Assert.Equal(0, Checksum(response.AsSpan(0, 20)));
        byte[] icmp = response[20..];
        Assert.Equal(3, icmp[0]);
        Assert.Equal(4, icmp[1]);
        Assert.Equal(mtu, BinaryPrimitives.ReadUInt16BigEndian(icmp.AsSpan(6, 2)));
        Assert.Equal(0, Checksum(icmp));
        Assert.Equal(8 + (original[0] & 0x0F) * 4 + 8, icmp.Length);
        Assert.Equal(original[..((original[0] & 0x0F) * 4 + 8)], icmp[8..]);
    }

    [Fact]
    public void Builder_produces_rfc792_frag_needed_with_valid_checksums_actual_mtu_and_original_header_quote()
    {
        L3LeaseOptions options = Options();
        IPAddress gateway = options.Ipv4Gateway!;
        IPAddress lease = Lease(options, 2);
        byte[] original = UdpPacket(lease, Target, optionBytes: 4);
        byte[] response = L3MacOsPmtuPacket.BuildIpv4FragmentationNeeded(original, gateway, lease, EgressMtu);
        AssertFragNeeded(response, original, gateway, lease, EgressMtu);
        Assert.Equal(60, response.Length); // 20 outer IP + 8 ICMP + (24 IPv4 header with options + 8 payload bytes)
        Assert.Equal(24, (response[28] & 0x0F) * 4);
        Assert.Throws<ArgumentOutOfRangeException>(() => L3MacOsPmtuPacket.BuildIpv4FragmentationNeeded(original, gateway, lease, 575));
        Assert.Throws<ArgumentException>(() => L3MacOsPmtuPacket.BuildIpv4FragmentationNeeded(original.AsSpan(0, 12), gateway, lease, EgressMtu));
    }

    [Fact]
    public async Task Wrapper_intercepts_oversized_df_udp_tcp_icmp_returns_type3_code4_and_never_writes_them_to_kernel_tun()
    {
        L3LeaseOptions options = Options();
        IPAddress lease = Lease(options, 2);
        IPAddress gateway = options.Ipv4Gateway!;
        FakeInnerTun inner = new();
        await using var wrapper = new L3MacOsPmtuFallbackTunDevice(inner, options, AllowAll(Target), EgressMtu);
        byte[][] packets = [UdpPacket(lease, Target), TcpPacket(lease, Target), IcmpEchoPacket(lease, Target)];
        foreach (byte[] original in packets)
        {
            await wrapper.WritePacketAsync(original);
            Assert.Empty(inner.Writes);
            byte[] response = await ReadAsync(wrapper);
            AssertFragNeeded(response, original, gateway, lease, EgressMtu);
        }
        Assert.Equal(3, wrapper.GeneratedCount);
        Assert.Equal(0, wrapper.DeniedDroppedCount);
    }

    [Fact]
    public async Task Wrapper_passes_non_df_non_oversized_ipv6_malformed_fragments_and_non_lease_sources_unchanged()
    {
        L3LeaseOptions options = Options();
        IPAddress lease = Lease(options, 2);
        FakeInnerTun inner = new();
        await using var wrapper = new L3MacOsPmtuFallbackTunDevice(inner, options, AllowAll(Target), EgressMtu);
        byte[] nonDf = UdpPacket(lease, Target, df: false);
        byte[] small = UdpPacket(lease, Target, dataLength: 1200);
        byte[] ipv6 = BuildIpv6(lease, Target);
        byte[] malformed = UdpPacket(lease, Target);
        malformed[0] = 0x44; // bad IHL/truncated header: passes through to existing kernel validation
        byte[] fragment = UdpPacket(lease, Target);
        BinaryPrimitives.WriteUInt16BigEndian(fragment.AsSpan(6, 2), 0x6001); // DF + MF + nonzero offset: not a valid DF datagram
        byte[] foreignSource = UdpPacket(Target, Target);
        byte[] networkSource = UdpPacket(Lease(options, 0), Target);
        byte[] gatewaySource = UdpPacket(options.Ipv4Gateway!, Target);
        byte[][] passThrough = [nonDf, small, ipv6, malformed, fragment, foreignSource, networkSource, gatewaySource];
        foreach (byte[] packet in passThrough)
        {
            inner.Writes.Clear();
            await wrapper.WritePacketAsync(packet);
            Assert.Single(inner.Writes);
            Assert.Equal(packet, inner.Writes[0]);
        }
        Assert.Equal(0, wrapper.GeneratedCount);
        Assert.Equal(0, wrapper.DeniedDroppedCount);
        Assert.Equal(0, wrapper.TrackedLeaseCount);
    }

    private static byte[] BuildIpv6(IPAddress source, IPAddress destination)
    {
        byte[] packet = new byte[40 + 8 + 1400];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 8 + 1400);
        packet[6] = 17;
        packet[7] = 64;
        source.TryWriteBytes(packet.AsSpan(8, 16), out _);
        destination.TryWriteBytes(packet.AsSpan(24, 16), out _);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(42, 2), 33434);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(44, 2), 8 + 1400);
        return packet;
    }

    [Fact]
    public async Task Wrapper_drops_disallowed_oversized_df_without_icmp_or_forwarding_to_kernel_tun()
    {
        L3LeaseOptions options = Options();
        IPAddress lease = Lease(options, 2);
        L3PolicyTable policy = L3PolicyTable.Create([
            new L3PolicyRule(new L3IpPrefix(Target, 32), L3TransportProtocols.Tcp, new L3PortRange(443, 443)),
            new L3PolicyRule(new L3IpPrefix(Target, 32), L3TransportProtocols.Udp, new L3PortRange(33434, 33434)),
            new L3PolicyRule(new L3IpPrefix(Target, 32), L3TransportProtocols.Icmp),
            new L3PolicyRule(new L3IpPrefix(LocalHostAddress, 32), L3TransportProtocols.Tcp, L3PortRange.Any),
            new L3PolicyRule(new L3IpPrefix(LocalHostAddress, 32), L3TransportProtocols.Udp, L3PortRange.Any),
            new L3PolicyRule(new L3IpPrefix(LocalHostAddress, 32), L3TransportProtocols.Icmp),
        ]);
        FakeInnerTun inner = new();
        await using var wrapper = new L3MacOsPmtuFallbackTunDevice(inner, options, policy, EgressMtu, [LocalHostAddress]);
        byte[] malformedTcp = TcpPacket(lease, Target, dataOffset: 4);
        byte[][] denied = [
            UdpPacket(lease, Target, destinationPort: 33435),
            TcpPacket(lease, Target, destinationPort: 80),
            UdpPacket(lease, OtherTarget),
            UdpPacket(lease, LocalHostAddress, destinationPort: 33434),
            UdpPacket(lease, Lease(options, 3), destinationPort: 33434),
            IcmpEchoPacket(lease, Target, type: 0),
            Ipv4(lease, Target, 47, new byte[1400]),
            malformedTcp,
        ];
        foreach (byte[] packet in denied)
        {
            await wrapper.WritePacketAsync(packet);
            Assert.Empty(inner.Writes);
            await AssertNoReadAsync(wrapper, 120);
        }
        Assert.Equal(denied.Length, wrapper.DeniedDroppedCount);
        Assert.Equal(0, wrapper.GeneratedCount);
        Assert.Equal(0, wrapper.TrackedLeaseCount);
        // A permitted oversized packet still produces exactly one valid response after the denials.
        byte[] allowed = UdpPacket(lease, Target, destinationPort: 33434);
        await wrapper.WritePacketAsync(allowed);
        Assert.Empty(inner.Writes);
        AssertFragNeeded(await ReadAsync(wrapper), allowed, options.Ipv4Gateway!, lease, EgressMtu);
        Assert.Equal(1, wrapper.GeneratedCount);
    }

    [Fact]
    public async Task Wrapper_rate_limits_per_lease_refills_and_bounds_pending_queue_and_tracked_state()
    {
        L3LeaseOptions options = Options(maxSessions: 2);
        IPAddress lease2 = Lease(options, 2);
        IPAddress lease3 = Lease(options, 3);
        IPAddress lease4 = Lease(options, 4);
        ManualTimeProvider time = new();
        FakeInnerTun inner = new();
        await using var wrapper = new L3MacOsPmtuFallbackTunDevice(inner, options, AllowAll(Target), EgressMtu, null, time);
        byte[] packet = UdpPacket(lease2, Target);
        for (int i = 0; i < 20; i++) await wrapper.WritePacketAsync(packet);
        Assert.Equal(16, wrapper.GeneratedCount);
        Assert.Equal(4, wrapper.RateLimitedCount);
        Assert.Equal(16, wrapper.PendingSyntheticCount);
        Assert.Equal(1, wrapper.TrackedLeaseCount);
        for (int i = 0; i < 16; i++) Assert.Equal(3, (await ReadAsync(wrapper))[20]);
        Assert.Equal(0, wrapper.PendingSyntheticCount);
        time.Advance(TimeSpan.FromMilliseconds(130));
        await wrapper.WritePacketAsync(packet);
        Assert.Equal(17, wrapper.GeneratedCount);
        await wrapper.WritePacketAsync(packet);
        Assert.Equal(17, wrapper.GeneratedCount);
        Assert.Equal(5, wrapper.RateLimitedCount);
        Assert.Equal(3, (await ReadAsync(wrapper))[20]);
        // Another lease has an independent token bucket and remains within the tracked-lease bound.
        await wrapper.WritePacketAsync(UdpPacket(lease3, Target));
        await wrapper.WritePacketAsync(UdpPacket(lease4, Target));
        Assert.Equal(2, wrapper.TrackedLeaseCount);
        await wrapper.WritePacketAsync(UdpPacket(lease2, Target)); // lease2 was least-recently-used and was evicted
        Assert.Equal(2, wrapper.TrackedLeaseCount);
        // Per-lease pending cap: refill tokens while never reading; additional responses are queue-dropped.
        await using var freshInner = new FakeInnerTun();
        await using var pendingWrapper = new L3MacOsPmtuFallbackTunDevice(freshInner, options, AllowAll(Target), EgressMtu, null, time);
        for (int i = 0; i < 16; i++) await pendingWrapper.WritePacketAsync(packet);
        Assert.Equal(16, pendingWrapper.PendingSyntheticCount);
        time.Advance(TimeSpan.FromSeconds(10));
        for (int i = 0; i < 4; i++) await pendingWrapper.WritePacketAsync(packet);
        Assert.Equal(16, pendingWrapper.GeneratedCount);
        Assert.Equal(16, pendingWrapper.PendingSyntheticCount);
        Assert.Equal(4, pendingWrapper.QueueDroppedCount);
        // Cleanup/expiry: queued responses for a cleared or expired lease are never delivered.
        await using var cleanupInner = new FakeInnerTun();
        await using var cleanupWrapper = new L3MacOsPmtuFallbackTunDevice(cleanupInner, options, AllowAll(Target), EgressMtu, null, time);
        await cleanupWrapper.WritePacketAsync(packet);
        await cleanupWrapper.WritePacketAsync(UdpPacket(lease3, Target));
        cleanupWrapper.ClearLease(lease3);
        Assert.Equal(1, cleanupWrapper.TrackedLeaseCount);
        byte[] delivered = await ReadAsync(cleanupWrapper);
        Assert.Equal(lease2, new IPAddress(delivered.AsSpan(16, 4)));
        time.Advance(TimeSpan.FromSeconds(6));
        await cleanupWrapper.WritePacketAsync(packet); // fresh response B
        byte[] delivered2 = await ReadAsync(cleanupWrapper); // stale lease3 message is dropped, then B is delivered
        Assert.Equal(lease2, new IPAddress(delivered2.AsSpan(16, 4)));
        Assert.Equal(1, cleanupWrapper.StaleDroppedCount);
        await cleanupWrapper.WritePacketAsync(packet); // fresh response C
        time.Advance(TimeSpan.FromSeconds(6));
        await AssertNoReadAsync(cleanupWrapper, 150); // expired C is dropped and the reader keeps waiting
        Assert.Equal(2, cleanupWrapper.StaleDroppedCount);
    }

    [Fact]
    public async Task Wrapper_is_non_owning_and_dispose_rejects_later_io()
    {
        L3LeaseOptions options = Options();
        IPAddress lease = Lease(options, 2);
        FakeInnerTun inner = new();
        var wrapper = new L3MacOsPmtuFallbackTunDevice(inner, options, AllowAll(Target), EgressMtu);
        await wrapper.WritePacketAsync(UdpPacket(lease, Target));
        await wrapper.DisposeAsync();
        await Assert.ThrowsAnyAsync<ObjectDisposedException>(async () => await wrapper.WritePacketAsync(UdpPacket(lease, Target)));
        await Assert.ThrowsAnyAsync<ObjectDisposedException>(async () => await ReadAsync(wrapper));
        Assert.False(inner.Disposed); // non-owning adapter never closes the backend-owned TUN
        Assert.Empty(inner.Writes);
    }
}