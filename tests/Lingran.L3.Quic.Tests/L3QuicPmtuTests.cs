using System.Buffers.Binary;
using System.Net;

namespace Lingran.L3.Quic.Tests;

[Collection(L3QuicCollection.Name)]
public sealed class L3QuicPmtuTests
{
    private static byte[] TcpPayload(int length)
    {
        byte[] tcp = new byte[length];
        for (int i = 0; i < tcp.Length; i++) tcp[i] = (byte)((i * 17 + 3) & 0xFF);
        if (tcp.Length >= 20)
        {
            BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(0, 2), 44321);
            BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(2, 2), 443);
            tcp[12] = 0x50;
        }
        return tcp;
    }

    private static byte[] UdpPayload(int length)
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

    private static byte[] IcmpPayload(int length, byte type)
    {
        byte[] icmp = new byte[length];
        for (int i = 0; i < icmp.Length; i++) icmp[i] = (byte)((i * 7 + 1) & 0xFF);
        if (icmp.Length >= 8)
        {
            icmp[0] = type;
            icmp[1] = 0;
        }
        return icmp;
    }

    private static byte[] OversizedIpv4Tcp(string leaseV4, string source = L3TestPackets.PublicV4)
        => L3TestPackets.Ipv4(source, leaseV4, 6, TcpPayload(1480));

    private static byte[] OversizedIpv6Tcp(string leaseV6, string source = L3TestPackets.PublicV6)
        => L3TestPackets.Ipv6(source, leaseV6, 6, TcpPayload(1460));

    private static byte[] OversizedIpv6Udp(string leaseV6)
        => L3TestPackets.Ipv6(L3TestPackets.PublicV6, leaseV6, 17, UdpPayload(1460));

    private static ushort Fold(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        int i = 0;
        for (; i + 1 < bytes.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(i, 2));
        if (i < bytes.Length) sum += (uint)bytes[i] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static void AssertIpv4Signal(byte[] signal, string leaseV4, string senderV4, int expectedMtu, byte[] original)
    {
        Assert.Equal(576, signal.Length);
        Assert.Equal(0x45, signal[0]);
        Assert.Equal(576, BinaryPrimitives.ReadUInt16BigEndian(signal.AsSpan(2, 2)));
        Assert.Equal(64, signal[8]);
        Assert.Equal(1, signal[9]);
        Assert.Equal(IPAddress.Parse(leaseV4), new IPAddress(signal.AsSpan(12, 4)));
        Assert.Equal(IPAddress.Parse(senderV4), new IPAddress(signal.AsSpan(16, 4)));
        Assert.Equal(0, Fold(signal.AsSpan(0, 20)));
        Assert.Equal(3, signal[20]);
        Assert.Equal(4, signal[21]);
        Assert.Equal(0, Fold(signal.AsSpan(20)));
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(signal.AsSpan(24, 2)));
        Assert.Equal(expectedMtu, BinaryPrimitives.ReadUInt16BigEndian(signal.AsSpan(26, 2)));
        int quoteLength = Math.Min(original.Length, 548);
        Assert.Equal(28 + quoteLength, signal.Length);
        Assert.True(signal.AsSpan(28).SequenceEqual(original.AsSpan(0, quoteLength)));
    }

    private static void AssertIpv6Signal(byte[] signal, string leaseV6, string senderV6, int expectedMtu, byte[] original)
    {
        Assert.Equal(1280, signal.Length);
        Assert.Equal(0x60, signal[0]);
        Assert.Equal(1280 - 40, BinaryPrimitives.ReadUInt16BigEndian(signal.AsSpan(4, 2)));
        Assert.Equal(58, signal[6]);
        Assert.Equal(64, signal[7]);
        Assert.Equal(IPAddress.Parse(leaseV6), new IPAddress(signal.AsSpan(8, 16)));
        Assert.Equal(IPAddress.Parse(senderV6), new IPAddress(signal.AsSpan(24, 16)));
        Assert.Equal(2, signal[40]);
        Assert.Equal(0, signal[41]);
        Assert.Equal((uint)expectedMtu, BinaryPrimitives.ReadUInt32BigEndian(signal.AsSpan(44, 4)));
        int quoteLength = Math.Min(original.Length, 1232);
        Assert.Equal(48 + quoteLength, signal.Length);
        Assert.True(signal.AsSpan(48).SequenceEqual(original.AsSpan(0, quoteLength)));
        byte[] pseudo = new byte[40 + signal.Length - 40];
        signal.AsSpan(8, 32).CopyTo(pseudo);
        BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(32, 4), checked((uint)(signal.Length - 40)));
        pseudo[39] = 58;
        signal.AsSpan(40).CopyTo(pseudo.AsSpan(40));
        Assert.Equal(0, Fold(pseudo));
    }

    [L3QuicFact]
    public async Task Oversized_ipv4_and_ipv6_downstream_packets_synthesize_sender_directed_pmtu_signals()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var clock = new L3ManualClock(DateTimeOffset.UtcNow.AddMinutes(-1));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { Clock = clock }, cancellationToken: timeout.Token);
        var (session, clientTun) = await harness.ConnectAsync(requestedMtu: 1280, cancellationToken: timeout.Token);
        await using (session)
        await using (clientTun)
        {
            L3LeaseSnapshot lease = session.Lease!.Value;
            Assert.Equal((ushort)1280, lease.Mtu);
            string leaseV4 = lease.Ipv4Address!.ToString();
            string leaseV6 = lease.Ipv6Address!.ToString();

            byte[] original4 = OversizedIpv4Tcp(leaseV4);
            Assert.Equal(1500, original4.Length);
            Assert.True(harness.Server.Tun.EnqueueInbound(original4));
            byte[] signal4 = await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, TimeSpan.FromSeconds(5), timeout.Token);
            AssertIpv4Signal(signal4, leaseV4, L3TestPackets.PublicV4, 1280, original4);

            byte[] original6 = OversizedIpv6Udp(leaseV6);
            Assert.Equal(1500, original6.Length);
            Assert.True(harness.Server.Tun.EnqueueInbound(original6));
            byte[] signal6 = await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, TimeSpan.FromSeconds(5), timeout.Token);
            AssertIpv6Signal(signal6, leaseV6, L3TestPackets.PublicV6, 1280, original6);

            // A packet at exactly the lease MTU still follows the normal QUIC path to the client TUN.
            byte[] atLimit = L3TestPackets.Ipv4(L3TestPackets.PublicV4, leaseV4, 17, UdpPayload(1260));
            Assert.Equal(1280, atLimit.Length);
            Assert.True(harness.Server.Tun.EnqueueInbound(atLimit));
            byte[] forwarded = await L3TestPackets.ReadWithTimeoutAsync(clientTun, TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal(atLimit, forwarded);

            Assert.True(await L3TestPackets.WaitUntilAsync(() =>
                harness.Server.Statistics.PacketsToClients == 1 && harness.Server.Statistics.PmtuSignalsGenerated == 2,
                TimeSpan.FromSeconds(5), timeout.Token));
            L3QuicServerStatistics stats = harness.Server.Statistics;
            Assert.Equal(2, stats.OversizedPacketsDropped);
            Assert.Equal(2, stats.PmtuSignalsGenerated);
            Assert.Equal(0, stats.PmtuSignalsSkipped);
            Assert.Equal(0, stats.PmtuSignalsRateLimited);
            Assert.Equal(0, stats.PmtuSignalsQueueDropped);
            Assert.Equal(0, stats.PacketsToTun);
            Assert.Equal(0, stats.TunWriteFailures);
            // The synthetic errors were injected into the gateway TUN only; the client TUN never receives them or
            // the oversized original packets.
            Assert.False(clientTun.TryReadOutbound(out _));
            Assert.False(harness.Server.Tun.TryReadOutbound(out _));
            await session.CloseAsync(timeout.Token);
        }
    }

    [L3QuicFact]
    public async Task Ineligible_oversized_packets_are_dropped_without_signal_or_forwarding()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var clock = new L3ManualClock(DateTimeOffset.UtcNow.AddMinutes(-1));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { Clock = clock }, cancellationToken: timeout.Token);
        var (session, clientTun) = await harness.ConnectAsync(requestedMtu: 1280, cancellationToken: timeout.Token);
        await using (session)
        await using (clientTun)
        {
            L3LeaseSnapshot lease = session.Lease!.Value;
            string leaseV4 = lease.Ipv4Address!.ToString();
            string leaseV6 = lease.Ipv6Address!.ToString();
            byte[][] ineligible =
            [
                L3TestPackets.Ipv4(L3TestPackets.PublicV4, leaseV4, 2, new byte[1480]), // IGMP
                L3TestPackets.Ipv4(L3TestPackets.PublicV4, leaseV4, 47, new byte[1480]), // unknown IPv4 protocol
                L3TestPackets.Ipv4(L3TestPackets.PublicV4, leaseV4, 1, IcmpPayload(1480, 3)), // IPv4 ICMP error, not echo
                L3TestPackets.Ipv4("100.64.10.9", leaseV4, 6, TcpPayload(1480)), // in-pool spoofed source
                L3TestPackets.Ipv6(L3TestPackets.PublicV6, leaseV6, 0, new byte[1460]), // IPv6 extension header
                L3TestPackets.Ipv6(L3TestPackets.PublicV6, leaseV6, 50, new byte[1460]), // unknown IPv6 next header
                L3TestPackets.Ipv6(L3TestPackets.PublicV6, leaseV6, 58, IcmpPayload(1460, 1)), // ICMPv6 error
                L3TestPackets.Ipv6("fd00:10::9", leaseV6, 6, TcpPayload(1460)), // in-pool spoofed source
            ];
            foreach (byte[] packet in ineligible)
            {
                Assert.Equal(1500, packet.Length);
                Assert.True(harness.Server.Tun.EnqueueInbound(packet));
            }
            Assert.True(await L3TestPackets.WaitUntilAsync(() =>
                harness.Server.Statistics.OversizedPacketsDropped == ineligible.Length,
                TimeSpan.FromSeconds(5), timeout.Token));
            Assert.True(await L3TestPackets.WaitUntilAsync(() =>
                harness.Server.Statistics.PmtuSignalsSkipped == ineligible.Length,
                TimeSpan.FromSeconds(5), timeout.Token));
            await Task.Delay(100, timeout.Token);
            L3QuicServerStatistics stats = harness.Server.Statistics;
            Assert.Equal(0, stats.PmtuSignalsGenerated);
            Assert.Equal(0, stats.PmtuSignalsRateLimited);
            Assert.Equal(0, stats.PmtuSignalsQueueDropped);
            Assert.Equal(0, stats.InvalidPacketsDropped);
            Assert.Equal(0, stats.PacketsToClients);
            Assert.False(clientTun.TryReadOutbound(out _));
            Assert.False(harness.Server.Tun.TryReadOutbound(out _));
            await session.CloseAsync(timeout.Token);
        }
    }

    [L3QuicFact]
    public async Task Pmtu_rate_limit_burst_is_per_lease_and_refills_on_manual_clock()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var clock = new L3ManualClock(DateTimeOffset.UtcNow.AddMinutes(-1));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { Clock = clock }, cancellationToken: timeout.Token);
        var (sessionA, tunA) = await harness.ConnectAsync(requestedMtu: 1280, cancellationToken: timeout.Token);
        var (sessionB, tunB) = await harness.ConnectAsync(requestedMtu: 1400, cancellationToken: timeout.Token);
        await using (sessionA)
        await using (tunA)
        await using (sessionB)
        await using (tunB)
        {
            string leaseA = sessionA.Lease!.Value.Ipv4Address!.ToString();
            string leaseB = sessionB.Lease!.Value.Ipv6Address!.ToString();
            byte[] packetA = OversizedIpv4Tcp(leaseA);
            byte[] packetB = OversizedIpv6Tcp(leaseB);

            // Burst capacity is 8 per lease: the 9th oversized packet for A is rate-limited.
            for (int i = 0; i < 9; i++) Assert.True(harness.Server.Tun.EnqueueInbound(packetA));
            Assert.True(await L3TestPackets.WaitUntilAsync(() =>
                harness.Server.Statistics.OversizedPacketsDropped == 9
                && harness.Server.Statistics.PmtuSignalsGenerated == 8
                && harness.Server.Statistics.PmtuSignalsRateLimited == 1,
                TimeSpan.FromSeconds(5), timeout.Token));
            for (int i = 0; i < 8; i++)
            {
                byte[] signal = await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, TimeSpan.FromSeconds(5), timeout.Token);
                AssertIpv4Signal(signal, leaseA, L3TestPackets.PublicV4, 1280, packetA);
            }

            // Lease B has an independent bucket: its first signal is allowed while A is exhausted.
            Assert.True(harness.Server.Tun.EnqueueInbound(packetB));
            Assert.True(await L3TestPackets.WaitUntilAsync(() =>
                harness.Server.Statistics.PmtuSignalsGenerated == 9, TimeSpan.FromSeconds(5), timeout.Token));
            byte[] signalB = await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, TimeSpan.FromSeconds(5), timeout.Token);
            AssertIpv6Signal(signalB, leaseB, L3TestPackets.PublicV6, 1400, packetB);

            // 125 ms refills exactly one token at the default 8/s rate.
            clock.Advance(TimeSpan.FromMilliseconds(125));
            Assert.True(harness.Server.Tun.EnqueueInbound(packetA));
            Assert.True(await L3TestPackets.WaitUntilAsync(() =>
                harness.Server.Statistics.PmtuSignalsGenerated == 10, TimeSpan.FromSeconds(5), timeout.Token));
            byte[] refilled = await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, TimeSpan.FromSeconds(5), timeout.Token);
            AssertIpv4Signal(refilled, leaseA, L3TestPackets.PublicV4, 1280, packetA);

            // The next two immediate packets are still rate-limited and produce no TUN write.
            Assert.True(harness.Server.Tun.EnqueueInbound(packetA));
            Assert.True(harness.Server.Tun.EnqueueInbound(packetA));
            Assert.True(await L3TestPackets.WaitUntilAsync(() =>
                harness.Server.Statistics.OversizedPacketsDropped == 13
                && harness.Server.Statistics.PmtuSignalsRateLimited == 3,
                TimeSpan.FromSeconds(5), timeout.Token));
            await Task.Delay(100, timeout.Token);
            Assert.Equal(10, harness.Server.Statistics.PmtuSignalsGenerated);
            Assert.False(harness.Server.Tun.TryReadOutbound(out _));
            Assert.False(tunA.TryReadOutbound(out _));
            Assert.False(tunB.TryReadOutbound(out _));
            await sessionA.CloseAsync(timeout.Token);
            await sessionB.CloseAsync(timeout.Token);
        }
    }

    [L3QuicFact]
    public async Task Concurrent_leases_keep_independent_mtu_and_cleanup_removes_rate_state()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var clock = new L3ManualClock(DateTimeOffset.UtcNow.AddMinutes(-1));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { Clock = clock }, cancellationToken: timeout.Token);
        var (session1500, tun1500) = await harness.ConnectAsync(requestedMtu: 1500, cancellationToken: timeout.Token);
        var (session1280, tun1280) = await harness.ConnectAsync(requestedMtu: 1280, cancellationToken: timeout.Token);
        var (session1400, tun1400) = await harness.ConnectAsync(requestedMtu: 1400, cancellationToken: timeout.Token);
        await using (session1500)
        await using (tun1500)
        await using (session1280)
        await using (tun1280)
        await using (session1400)
        await using (tun1400)
        {
            Assert.Equal(0, harness.Server.PmtuTrackedLeaseCount);
            string lease1500 = session1500.Lease!.Value.Ipv4Address!.ToString();
            string lease1280 = session1280.Lease!.Value.Ipv4Address!.ToString();
            string lease1400 = session1400.Lease!.Value.Ipv4Address!.ToString();
            byte[] original1500 = OversizedIpv4Tcp(lease1500);
            byte[] original1280 = OversizedIpv4Tcp(lease1280);
            byte[] original1400 = OversizedIpv4Tcp(lease1400);
            Assert.True(harness.Server.Tun.EnqueueInbound(original1500));
            Assert.True(harness.Server.Tun.EnqueueInbound(original1280));
            Assert.True(harness.Server.Tun.EnqueueInbound(original1400));

            byte[] forwarded = await L3TestPackets.ReadWithTimeoutAsync(tun1500, TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal(original1500, forwarded);
            Assert.True(await L3TestPackets.WaitUntilAsync(() =>
                harness.Server.Statistics.PmtuSignalsGenerated == 2 && harness.Server.Statistics.PmtuSignalsRateLimited == 0,
                TimeSpan.FromSeconds(5), timeout.Token));
            var signals = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            for (int i = 0; i < 2; i++)
            {
                byte[] signal = await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, TimeSpan.FromSeconds(5), timeout.Token);
                Assert.Equal(576, signal.Length);
                string source = new IPAddress(signal.AsSpan(12, 4)).ToString();
                signals[source] = signal;
            }
            Assert.Equal(2, signals.Count);
            Assert.Contains(lease1280, signals.Keys);
            Assert.Contains(lease1400, signals.Keys);
            Assert.DoesNotContain(lease1500, signals.Keys);
            AssertIpv4Signal(signals[lease1280], lease1280, L3TestPackets.PublicV4, 1280, original1280);
            AssertIpv4Signal(signals[lease1400], lease1400, L3TestPackets.PublicV4, 1400, original1400);
            await Task.Delay(100, timeout.Token);
            L3QuicServerStatistics stats = harness.Server.Statistics;
            Assert.Equal(3, stats.PacketsFromTun);
            Assert.Equal(2, stats.PmtuSignalsGenerated);
            Assert.Equal(2, stats.OversizedPacketsDropped);
            Assert.False(tun1280.TryReadOutbound(out _));
            Assert.False(tun1400.TryReadOutbound(out _));
            Assert.Equal(2, harness.Server.PmtuTrackedLeaseCount);

            await session1280.CloseAsync(timeout.Token);
            Assert.True(await L3TestPackets.WaitUntilAsync(() =>
                harness.Server.LeaseCount == 2 && harness.Server.ActiveLeaseCount == 2 && harness.Server.PmtuTrackedLeaseCount == 1,
                TimeSpan.FromSeconds(5), timeout.Token));
            await session1400.CloseAsync(timeout.Token);
            Assert.True(await L3TestPackets.WaitUntilAsync(() =>
                harness.Server.LeaseCount == 1 && harness.Server.PmtuTrackedLeaseCount == 0,
                TimeSpan.FromSeconds(5), timeout.Token));
            await session1500.CloseAsync(timeout.Token);
            Assert.True(await L3TestPackets.WaitUntilAsync(() =>
                harness.Server.LeaseCount == 0 && harness.Server.ActiveLeaseCount == 0 && harness.Server.PmtuTrackedLeaseCount == 0,
                TimeSpan.FromSeconds(5), timeout.Token));
        }
    }

    [L3QuicFact]
    public async Task Pmtu_signal_queue_is_bounded_when_gateway_tun_write_is_blocked()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var clock = new L3ManualClock(DateTimeOffset.UtcNow.AddMinutes(-1));
        var blockingTun = new BlockingWriteInboundTun();
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec
        {
            Clock = clock,
            TunFactory = () => blockingTun,
            ShutdownTimeout = TimeSpan.FromSeconds(2),
        }, cancellationToken: timeout.Token);
        var (sessionA, tunA) = await harness.ConnectAsync(requestedMtu: 1280, cancellationToken: timeout.Token);
        var (sessionB, tunB) = await harness.ConnectAsync(requestedMtu: 1400, cancellationToken: timeout.Token);
        await using (sessionA)
        await using (tunA)
        await using (sessionB)
        await using (tunB)
        {
            string leaseA = sessionA.Lease!.Value.Ipv4Address!.ToString();
            string leaseB = sessionB.Lease!.Value.Ipv6Address!.ToString();
            byte[] packetA = OversizedIpv4Tcp(leaseA);
            byte[] packetB = OversizedIpv6Tcp(leaseB);
            const int cycles = 5;
            for (int cycle = 0; cycle < cycles; cycle++)
            {
                for (int i = 0; i < 8; i++) Assert.True(blockingTun.EnqueueInbound(packetA));
                for (int i = 0; i < 8; i++) Assert.True(blockingTun.EnqueueInbound(packetB));
                int expectedOversized = 16 * (cycle + 1);
                Assert.True(await L3TestPackets.WaitUntilAsync(() =>
                    harness.Server.Statistics.OversizedPacketsDropped == expectedOversized
                    && harness.Server.Statistics.PmtuSignalsGenerated + harness.Server.Statistics.PmtuSignalsQueueDropped == expectedOversized,
                    TimeSpan.FromSeconds(5), timeout.Token));
                if (cycle == 0) await blockingTun.WriteEntered.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
                else Assert.Equal(1, blockingTun.WriteCalls);
                clock.Advance(TimeSpan.FromSeconds(1));
            }
            const int accepted = 1 + L3QuicServer.PmtuSignalQueueCapacity;
            L3QuicServerStatistics stats = harness.Server.Statistics;
            Assert.Equal(cycles * 16, stats.OversizedPacketsDropped);
            Assert.Equal(accepted, stats.PmtuSignalsGenerated);
            Assert.Equal(cycles * 16 - accepted, stats.PmtuSignalsQueueDropped);
            Assert.Equal(0, stats.PmtuSignalsSkipped);
            Assert.Equal(0, stats.PmtuSignalsRateLimited);
            Assert.Equal(0, stats.TunWriteFailures);
            Assert.Equal(1, blockingTun.WriteCalls);
            Assert.Equal(0, blockingTun.Delivered);

            blockingTun.ReleaseFirstWrite();
            Assert.True(await L3TestPackets.WaitUntilAsync(() => blockingTun.Delivered == accepted, TimeSpan.FromSeconds(5), timeout.Token));
            Assert.Equal(accepted, blockingTun.WriteCalls);
            byte[][] written = blockingTun.WrittenPackets;
            Assert.Equal(accepted, written.Length);
            Assert.Equal(33, written.Count(packet => packet.Length == 576));
            Assert.Equal(32, written.Count(packet => packet.Length == 1280));
            await Task.Delay(100, timeout.Token);
            Assert.Equal(accepted, blockingTun.WriteCalls);
            Assert.Equal(accepted, harness.Server.Statistics.PmtuSignalsGenerated);
            await sessionA.CloseAsync(timeout.Token);
            await sessionB.CloseAsync(timeout.Token);
        }
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }

    /// <summary>Supports injected server-TUN reads while holding the first TUN write open to fill the bounded PMTU queue.</summary>
    private sealed class BlockingWriteInboundTun : IL3TunDevice
    {
        private readonly L3MemoryTun _inbound = new("pmtu-inbound", L3Protocol.DefaultMtu);
        private readonly BlockingWriteTun _writer = new();
        public string Name => _inbound.Name;
        public int Mtu => _inbound.Mtu;
        public Task WriteEntered => _writer.WriteEntered;
        public int WriteCalls => _writer.WriteCalls;
        public int Delivered => _writer.Delivered;
        public byte[][] WrittenPackets => _writer.WrittenPackets;
        public bool EnqueueInbound(ReadOnlySpan<byte> packet) => _inbound.EnqueueInbound(packet);
        public void ReleaseFirstWrite() => _writer.ReleaseFirstWrite();
        public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inbound.ReadPacketAsync(buffer, cancellationToken);
        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) =>
            _writer.WritePacketAsync(packet, cancellationToken);
        public async ValueTask DisposeAsync()
        {
            await _writer.DisposeAsync().ConfigureAwait(false);
            await _inbound.DisposeAsync().ConfigureAwait(false);
        }
    }
}
