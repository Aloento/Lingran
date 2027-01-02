using System.Diagnostics;
using System.Net;
using Meziantou.Framework.MsQuic;
using Lingran.Auth;

namespace Lingran.L3.Quic.Tests;

[Collection(L3QuicCollection.Name)]
public sealed class L3QuicLoopbackTests
{
    private static readonly TimeSpan IoTimeout = TimeSpan.FromSeconds(5);

    [L3QuicFact]
    public async Task Ipv4_and_ipv6_echo_l4_and_icmp_errors_roundtrip_byte_identically()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        var (session, tun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (session)
        await using (tun)
        {
            L3LeaseSnapshot lease = session.Lease!.Value;
            string clientV4 = lease.Ipv4Address.ToString();
            string clientV6 = lease.Ipv6Address.ToString();
            Assert.Equal("100.64.10.2", clientV4);
            Assert.Equal("fd00:10::2", clientV6);

            // ICMPv4 echo request -> server TUN; echo reply -> client TUN.
            byte[] v4Echo = L3TestPackets.Ipv4IcmpEcho(clientV4, L3TestPackets.PublicV4, 56, 0x1111, 1);
            Assert.True(tun.EnqueueInbound(v4Echo));
            Assert.Equal(v4Echo, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));
            byte[] v4EchoReply = L3TestPackets.Ipv4IcmpEcho(L3TestPackets.PublicV4, clientV4, 56, 0x1111, 1, reply: true);
            Assert.True(harness.Server.Tun.EnqueueInbound(v4EchoReply));
            Assert.Equal(v4EchoReply, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));

            // ICMPv6 echo request -> server TUN; echo reply -> client TUN.
            byte[] v6Echo = L3TestPackets.Ipv6IcmpEcho(clientV6, L3TestPackets.PublicV6, 56, 0x2222, 2);
            Assert.True(tun.EnqueueInbound(v6Echo));
            Assert.Equal(v6Echo, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));
            byte[] v6EchoReply = L3TestPackets.Ipv6IcmpEcho(L3TestPackets.PublicV6, clientV6, 56, 0x2222, 2, reply: true);
            Assert.True(harness.Server.Tun.EnqueueInbound(v6EchoReply));
            Assert.Equal(v6EchoReply, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));

            // 1500-byte IPv4 packet (1472-byte ICMP payload) and its external reply.
            byte[] v4Large = L3TestPackets.Ipv4IcmpEcho(clientV4, L3TestPackets.PublicV4, 1472, 0x3333, 3);
            Assert.Equal(1500, v4Large.Length);
            Assert.True(tun.EnqueueInbound(v4Large));
            Assert.Equal(v4Large, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));
            byte[] v4LargeReply = L3TestPackets.Ipv4IcmpEcho(L3TestPackets.PublicV4, clientV4, 1472, 0x3333, 3, reply: true);
            Assert.True(harness.Server.Tun.EnqueueInbound(v4LargeReply));
            Assert.Equal(v4LargeReply, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));

            // IPv6 packet at the 1500-byte IPv4-equivalent size (payload 1452 + 8 ICMPv6 + 40 IPv6).
            byte[] v6Large = L3TestPackets.Ipv6IcmpEcho(clientV6, L3TestPackets.PublicV6, 1452, 0x4444, 4);
            Assert.Equal(1500, v6Large.Length);
            Assert.True(tun.EnqueueInbound(v6Large));
            Assert.Equal(v6Large, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));
            byte[] v6LargeReply = L3TestPackets.Ipv6IcmpEcho(L3TestPackets.PublicV6, clientV6, 1452, 0x4444, 4, reply: true);
            Assert.True(harness.Server.Tun.EnqueueInbound(v6LargeReply));
            Assert.Equal(v6LargeReply, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));

            // TCP-like bytes inside IPv4 and UDP-like bytes inside IPv6 are opaque to QUIC-L3/1.
            byte[] tcpPayload = [0x00, 0x50, 0x01, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x20, 0x00, 0x12, 0x34, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
            byte[] tcpRequest = L3TestPackets.Ipv4Tcp(clientV4, L3TestPackets.PublicV4, tcpPayload);
            Assert.True(tun.EnqueueInbound(tcpRequest));
            Assert.Equal(tcpRequest, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));
            byte[] tcpReply = L3TestPackets.Ipv4Tcp(L3TestPackets.PublicV4, clientV4, [0x01, 0xBB, 0x00, 0x50, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x50, 0x12, 0x20, 0x00, 0x12, 0x34, 0x00, 0x00, 0xCA, 0xFE, 0xBA, 0xBE, 0x04, 0x05]);
            Assert.True(harness.Server.Tun.EnqueueInbound(tcpReply));
            Assert.Equal(tcpReply, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));

            byte[] udpRequest = L3TestPackets.Ipv6Udp(clientV6, L3TestPackets.PublicV6, [0x04, 0xD2, 0x00, 0x35, 0x00, 0x10, 0x00, 0x00, 0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
            Assert.True(tun.EnqueueInbound(udpRequest));
            Assert.Equal(udpRequest, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));
            byte[] udpReply = L3TestPackets.Ipv6Udp(L3TestPackets.PublicV6, clientV6, [0x00, 0x35, 0x04, 0xD2, 0x00, 0x10, 0x00, 0x00, 0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
            Assert.True(harness.Server.Tun.EnqueueInbound(udpReply));
            Assert.Equal(udpReply, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));

            // ICMP error packets (Time Exceeded / Unreachable / Packet Too Big) stay opaque and are delivered with their quoted packets.
            byte[] v4TimeExceeded = L3TestPackets.Ipv4IcmpError(L3TestPackets.PublicV4, clientV4, 11, 0, v4Echo.AsSpan(0, 28));
            Assert.True(harness.Server.Tun.EnqueueInbound(v4TimeExceeded));
            Assert.Equal(v4TimeExceeded, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));
            byte[] v4Unreachable = L3TestPackets.Ipv4IcmpError(L3TestPackets.PublicV4, clientV4, 3, 3, v4Echo.AsSpan(0, 28));
            Assert.True(harness.Server.Tun.EnqueueInbound(v4Unreachable));
            Assert.Equal(v4Unreachable, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));
            byte[] v6PacketTooBig = L3TestPackets.Ipv6IcmpError(L3TestPackets.PublicV6, clientV6, 2, 0, v6Echo.AsSpan(0, 48));
            Assert.True(harness.Server.Tun.EnqueueInbound(v6PacketTooBig));
            Assert.Equal(v6PacketTooBig, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));

            // A peer observes a delivered packet before the sender's pump resumes and updates its statistics: the
            // server increments PacketsToClients after SendDatagramAsync completes, and the client increments
            // PacketsToTun after WritePacketAsync completes. Poll for the monotonic counters to settle instead of
            // sampling immediately after the test TUN read returns.
            Assert.True(await L3TestPackets.WaitUntilAsync(
                () => harness.Server.Statistics.PacketsFromClients == 6
                    && session.Statistics.PacketsSent == 6
                    && harness.Server.Statistics.PacketsToClients == 9
                    && session.Statistics.PacketsToTun == 9
                    && session.Statistics.DatagramsSent >= 6,
                TimeSpan.FromSeconds(5), timeout.Token),
                $"packet statistics did not settle after all replies were read. Server: {harness.Server.Statistics}; Client: {session.Statistics}.");
            Assert.Equal(6, harness.Server.Statistics.PacketsFromClients);
            Assert.Equal(6, session.Statistics.PacketsSent);
            Assert.Equal(9, harness.Server.Statistics.PacketsToClients);
            Assert.Equal(9, session.Statistics.PacketsToTun);
            Assert.True(session.Statistics.DatagramsSent >= 6);

            await session.CloseAsync(timeout.Token);
        }
    }

    [L3QuicFact]
    public async Task Client_renews_within_ttl_and_keeps_data_flowing_then_cleans_up()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        L3LeaseOptions leaseOptions = L3LeaseOptions.CreateDefault() with { TtlSeconds = 3 };
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { LeaseOptions = leaseOptions }, cancellationToken: timeout.Token);
        var (session, tun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (session)
        await using (tun)
        {
            ulong leaseId = session.Lease!.Value.LeaseId;
            await Task.Delay(TimeSpan.FromMilliseconds(3800), timeout.Token);
            Assert.Equal(L3QuicClientState.Active, session.State);
            Assert.Equal(leaseId, session.Lease!.Value.LeaseId);
            Assert.True(session.Statistics.Renewals >= 1, "client should have sent at least one RENEW before TTL/3 elapsed");
            Assert.True(session.Statistics.Renewed >= 1, "server should have answered with RENEWED");
            Assert.True(harness.Server.Statistics.Renewals >= 1);
            Assert.Equal(1, harness.Server.ActiveLeaseCount);

            byte[] echo = L3TestPackets.Ipv4IcmpEcho(session.Lease!.Value.Ipv4Address.ToString(), L3TestPackets.PublicV4, 32);
            Assert.True(tun.EnqueueInbound(echo));
            Assert.Equal(echo, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));

            await session.CloseAsync(timeout.Token);
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.ActiveLeaseCount == 0 && harness.Server.LeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
        }
    }

    [L3QuicFact]
    public async Task Eight_concurrent_sessions_are_isolated_fail_the_ninth_and_clean_up_within_ten_seconds()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        var clients = new List<(L3QuicClientSession Session, L3MemoryTun Tun, L3LeaseSnapshot Lease)>();
        try
        {
            for (int i = 0; i < 8; i++)
            {
                var (session, tun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
                clients.Add((session, tun, session.Lease!.Value));
            }
            Assert.Equal(8, clients.Select(c => c.Lease.Ipv4Address).Distinct().Count());
            Assert.Equal(8, clients.Select(c => c.Lease.Ipv6Address).Distinct().Count());
            Assert.Equal(8, harness.Server.ActiveLeaseCount);

            for (int i = 0; i < 8; i++)
            {
                byte[] request = L3TestPackets.Ipv4IcmpEcho(clients[i].Lease.Ipv4Address.ToString(), L3TestPackets.PublicV4, 56, (ushort)(0x1000 + i), (ushort)i);
                Assert.True(clients[i].Tun.EnqueueInbound(request));
            }
            var expectedBySource = new Dictionary<string, byte[]>();
            for (int i = 0; i < 8; i++)
            {
                expectedBySource[clients[i].Lease.Ipv4Address.ToString()] = L3TestPackets.Ipv4IcmpEcho(clients[i].Lease.Ipv4Address.ToString(), L3TestPackets.PublicV4, 56, (ushort)(0x1000 + i), (ushort)i);
            }
            for (int i = 0; i < 8; i++)
            {
                byte[] packet = await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token);
                string source = new IPAddress(packet.AsSpan(12, 4)).ToString();
                Assert.Equal(expectedBySource[source], packet);
            }

            for (int i = 0; i < 8; i++)
            {
                byte[] reply = L3TestPackets.Ipv4IcmpEcho(L3TestPackets.PublicV4, clients[i].Lease.Ipv4Address.ToString(), 56, (ushort)(0x1000 + i), (ushort)i, reply: true);
                Assert.True(harness.Server.Tun.EnqueueInbound(reply));
            }
            for (int i = 0; i < 8; i++)
            {
                byte[] packet = await L3TestPackets.ReadWithTimeoutAsync(clients[i].Tun, IoTimeout, timeout.Token);
                Assert.Equal(clients[i].Lease.Ipv4Address, new IPAddress(packet.AsSpan(16, 4)));
                Assert.Equal((ushort)(0x1000 + i), (ushort)((packet[24] << 8) | packet[25]));
                Assert.False(clients[i].Tun.TryReadOutbound(out _));
            }

            L3QuicException ninth = await Assert.ThrowsAsync<L3QuicException>(() => harness.ConnectAsync(cancellationToken: timeout.Token));
            Assert.Equal(L3QuicFailureKind.CapacityExceeded, ninth.Kind);
            Assert.Equal(L3CloseCodes.CapacityExceeded, ninth.CloseCode);
            Assert.Equal(8, harness.Server.ActiveLeaseCount);

            // The ninth attempt must not have disturbed any existing session.
            byte[] stillWorks = L3TestPackets.Ipv4IcmpEcho(clients[0].Lease.Ipv4Address.ToString(), L3TestPackets.PublicV4, 16, 0x7777, 9);
            Assert.True(clients[0].Tun.EnqueueInbound(stillWorks));
            Assert.Equal(stillWorks, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));

            var stopwatch = Stopwatch.StartNew();
            await Task.WhenAll(clients.Select(c => c.Session.CloseAsync(timeout.Token).AsTask()));
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.ActiveLeaseCount == 0 && harness.Server.LeaseCount == 0 && harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(10), timeout.Token), "server did not clean up all eight sessions within 10 s");
            stopwatch.Stop();
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(10), "cleanup took longer than 10 s: " + stopwatch.Elapsed);
        }
        finally
        {
            foreach ((L3QuicClientSession session, L3MemoryTun tun, _) in clients)
            {
                await session.DisposeAsync();
                await tun.DisposeAsync();
            }
        }

        // After flush, the same pool addresses are reusable by a fresh session.
        var (reused, reusedTun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (reused)
        await using (reusedTun)
        {
            Assert.Equal(IPAddress.Parse("100.64.10.2"), reused.Lease!.Value.Ipv4Address);
            await reused.CloseAsync(timeout.Token);
        }
    }

    [L3QuicFact]
    public async Task Pool_capacity_exhaustion_returns_capacity_exceeded_and_keeps_existing_session_alive()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        L3LeaseOptions small = new()
        {
            EnabledFamilies = L3AddressFamilies.IPv4,
            Ipv4Pool = new L3IpPrefix(IPAddress.Parse("100.64.20.0"), 30),
            Ipv4Gateway = IPAddress.Parse("100.64.20.1"),
            Ipv6Pool = null,
            Ipv6Gateway = null,
            MaxSessions = 1,
            Mtu = 1500,
            TtlSeconds = 60,
            ReservationTimeout = TimeSpan.FromSeconds(10),
        };
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { LeaseOptions = small, MaxConcurrentConnections = 4 }, cancellationToken: timeout.Token);
        var (first, firstTun) = await harness.ConnectAsync(offeredFamilies: L3AddressFamilies.IPv4, cancellationToken: timeout.Token);
        await using (first)
        await using (firstTun)
        {
            Assert.Equal(IPAddress.Parse("100.64.20.2"), first.Lease!.Value.Ipv4Address);
            Assert.Equal(IPAddress.IPv6Any, first.Lease.Value.Ipv6Address);
            L3QuicException second = await Assert.ThrowsAsync<L3QuicException>(() => harness.ConnectAsync(offeredFamilies: L3AddressFamilies.IPv4, cancellationToken: timeout.Token));
            Assert.Equal(L3QuicFailureKind.CapacityExceeded, second.Kind);
            Assert.Equal(L3CloseCodes.CapacityExceeded, second.CloseCode);
            Assert.Equal(1, harness.Server.ActiveLeaseCount);

            byte[] echo = L3TestPackets.Ipv4IcmpEcho("100.64.20.2", L3TestPackets.PublicV4, 32);
            Assert.True(firstTun.EnqueueInbound(echo));
            Assert.Equal(echo, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));
            await first.CloseAsync(timeout.Token);
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.ActiveLeaseCount == 0 && harness.Server.LeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
        }

        var (reused, reusedTun) = await harness.ConnectAsync(offeredFamilies: L3AddressFamilies.IPv4, cancellationToken: timeout.Token);
        await using (reused)
        await using (reusedTun)
        {
            Assert.Equal(IPAddress.Parse("100.64.20.2"), reused.Lease!.Value.Ipv4Address);
            await reused.CloseAsync(timeout.Token);
        }
    }

    [L3QuicFact]
    public async Task Revoked_and_rotated_tokens_fail_on_renew_within_ttl_and_rotation_succeeds_for_new_session()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        L3LeaseOptions leaseOptions = L3LeaseOptions.CreateDefault() with { TtlSeconds = 3 };
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { LeaseOptions = leaseOptions }, cancellationToken: timeout.Token);

        var (first, firstTun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (first)
        await using (firstTun)
        {
            var rotated = await harness.Tokens.RotateAsync(harness.Issued.TokenId, TimeSpan.FromHours(1), timeout.Token);
            Assert.True(rotated.Succeeded);
            using IssuedBearerToken successor = rotated.Issued!;
            var stopwatch = Stopwatch.StartNew();
            L3QuicTermination termination = await first.Closed.WaitAsync(TimeSpan.FromSeconds(6), timeout.Token);
            stopwatch.Stop();
            Assert.Equal(L3CloseCodes.AuthenticationRejected, termination.CloseCode);
            Assert.Equal(L3QuicFailureKind.AuthenticationRejected, termination.Kind);
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(3.8), "rotation should take effect at the next RENEW (TTL=3 s), elapsed " + stopwatch.Elapsed);
            Assert.True(await L3TestPackets.WaitUntilAsync(() => first.Statistics.Renewals >= 1, TimeSpan.FromSeconds(5), timeout.Token),
                "first session did not record the RENEW that triggered authentication rejection. Client: " + first.Statistics + ".");

            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.ActiveLeaseCount == 0 && harness.Server.LeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));

            // The successor credential is usable for a fresh session.
            string newToken = successor.RevealSecret();
            var (second, secondTun) = await harness.ConnectAsync(token: newToken, cancellationToken: timeout.Token);
            await using (second)
            await using (secondTun)
            {
                Assert.Equal(L3QuicClientState.Active, second.State);
                Assert.True(await harness.Tokens.RevokeAsync(successor.TokenId, timeout.Token));
                L3QuicTermination revoked = await second.Closed.WaitAsync(TimeSpan.FromSeconds(6), timeout.Token);
                Assert.Equal(L3CloseCodes.AuthenticationRejected, revoked.CloseCode);
                Assert.Equal(L3QuicFailureKind.AuthenticationRejected, revoked.Kind);
                Assert.True(await L3TestPackets.WaitUntilAsync(() => second.Statistics.Renewals >= 1, TimeSpan.FromSeconds(5), timeout.Token),
                    "second session did not record the RENEW that triggered authentication rejection. Client: " + second.Statistics + ".");
            }
        }
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.ActiveLeaseCount == 0 && harness.Server.LeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }

    [L3QuicFact]
    public async Task Every_rejected_renewal_is_counted_when_revocation_closes_the_session()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var clock = new L3ManualClock(DateTimeOffset.UtcNow);
        L3LeaseOptions leaseOptions = L3LeaseOptions.CreateDefault() with { TtlSeconds = 1 };
        TimeSpan renewalInterval = TimeSpan.FromSeconds(Math.Max(0.05, leaseOptions.TtlSeconds / 3.0));
        TaskCompletionSource<bool>? renewalTimerScheduled = null;
        TaskCompletionSource<bool>? releaseRenewalTimer = null;
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec
        {
            LeaseOptions = leaseOptions,
            Clock = clock,
            AfterRenewDelayScheduled = async () =>
            {
                TaskCompletionSource<bool> scheduled = Volatile.Read(ref renewalTimerScheduled)
                    ?? throw new InvalidOperationException("The renewal timer fired before the test armed its gate.");
                TaskCompletionSource<bool> release = Volatile.Read(ref releaseRenewalTimer)
                    ?? throw new InvalidOperationException("The renewal timer fired before the test armed its gate.");
                scheduled.TrySetResult(true);
                await release.Task.ConfigureAwait(false);
            },
        }, cancellationToken: timeout.Token);
        for (int cycle = 0; cycle < 6; cycle++)
        {
            var scheduled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            Volatile.Write(ref renewalTimerScheduled, scheduled);
            Volatile.Write(ref releaseRenewalTimer, release);
            using IssuedBearerToken issued = await harness.Tokens.IssueAsync("l3-renewal-revoked-" + cycle, TimeSpan.FromHours(1), timeout.Token);
            var (session, tun) = await harness.ConnectAsync(token: issued.RevealSecret(), cancellationToken: timeout.Token);
            await using (session)
            await using (tun)
            {
                try
                {
                    // The manual clock cannot reach the 1 s lease expiry while a loaded CI host delays this test:
                    // waiting only for the renewal timer's registration is independent of wall-clock scheduling.
                    await scheduled.Task.WaitAsync(TimeSpan.FromSeconds(6), timeout.Token);
                    Assert.True(await harness.Tokens.RevokeAsync(issued.TokenId, timeout.Token));
                    // Make the registered renewal timer due while the clock is still strictly before lease expiry,
                    // then release the pump: it must submit RENEW and receive the revocation rejection, not 0x1101.
                    clock.Advance(renewalInterval);
                    release.TrySetResult(true);
                    L3QuicTermination revoked = await session.Closed.WaitAsync(TimeSpan.FromSeconds(6), timeout.Token);
                    Assert.Equal(L3CloseCodes.AuthenticationRejected, revoked.CloseCode);
                    Assert.Equal(L3QuicFailureKind.AuthenticationRejected, revoked.Kind);
                    // No polling here: the client must have accounted for the RENEW before the server could reject it.
                    Assert.True(session.Statistics.Renewals >= 1, $"cycle {cycle}: rejected renewal was not counted. Client: {session.Statistics}.");
                }
                finally
                {
                    release.TrySetResult(true);
                }
            }
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.ActiveLeaseCount == 0 && harness.Server.LeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token),
                $"cycle {cycle}: revoked lease was not released. Server: {harness.Server.Statistics}.");
        }
    }

    [L3QuicFact]
    public async Task Revocation_rejects_delayed_renewal_before_manual_clock_reaches_lease_expiry()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var clock = new L3ManualClock(DateTimeOffset.UtcNow);
        L3LeaseOptions leaseOptions = L3LeaseOptions.CreateDefault() with { TtlSeconds = 1 };
        var renewalTimerScheduled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseRenewalTimer = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec
        {
            LeaseOptions = leaseOptions,
            Clock = clock,
            AfterRenewDelayScheduled = async () =>
            {
                renewalTimerScheduled.TrySetResult(true);
                await releaseRenewalTimer.Task.ConfigureAwait(false);
            },
        }, cancellationToken: timeout.Token);
        using IssuedBearerToken issued = await harness.Tokens.IssueAsync("l3-renewal-ttl-regression", TimeSpan.FromHours(1), timeout.Token);
        var (session, tun) = await harness.ConnectAsync(token: issued.RevealSecret(), cancellationToken: timeout.Token);
        DateTimeOffset leaseStartedUtc = clock.GetUtcNow();
        await using (session)
        await using (tun)
        {
            try
            {
                // Reproduces the CI failure premise without real-time expiry: the renewal timer is scheduled, the
                // test may stall arbitrarily before touching the manual clock, and the token is revoked first.
                await renewalTimerScheduled.Task.WaitAsync(TimeSpan.FromSeconds(6), timeout.Token);
                Assert.True(await harness.Tokens.RevokeAsync(issued.TokenId, timeout.Token));
                clock.Advance(TimeSpan.FromSeconds(leaseOptions.TtlSeconds / 3.0));
                Assert.True(clock.GetUtcNow() - leaseStartedUtc < TimeSpan.FromSeconds(leaseOptions.TtlSeconds), "The controlled renewal must be due before lease expiry.");
                releaseRenewalTimer.TrySetResult(true);
                L3QuicTermination revoked = await session.Closed.WaitAsync(TimeSpan.FromSeconds(6), timeout.Token);
                Assert.Equal(L3CloseCodes.AuthenticationRejected, revoked.CloseCode);
                Assert.Equal(L3QuicFailureKind.AuthenticationRejected, revoked.Kind);
                Assert.Equal(1, session.Statistics.Renewals);
            }
            finally
            {
                releaseRenewalTimer.TrySetResult(true);
            }
        }
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.ActiveLeaseCount == 0 && harness.Server.LeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token),
            "revoked lease was not released. Server: " + harness.Server.Statistics + ".");
    }

    [L3QuicFact]
    public async Task Rejected_renewal_is_counted_before_send_completion_or_close_can_race_it()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var renewSubmitted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseRenew = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        L3LeaseOptions leaseOptions = L3LeaseOptions.CreateDefault() with { TtlSeconds = 1 };
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec
        {
            LeaseOptions = leaseOptions,
            AfterRenewWriteSubmitted = async () =>
            {
                renewSubmitted.TrySetResult(true);
                await releaseRenew.Task.ConfigureAwait(false);
            },
        }, cancellationToken: timeout.Token);
        using IssuedBearerToken issued = await harness.Tokens.IssueAsync("l3-renewal-accounting-barrier", TimeSpan.FromHours(1), timeout.Token);
        var (session, tun) = await harness.ConnectAsync(token: issued.RevealSecret(), cancellationToken: timeout.Token);
        await using (session)
        await using (tun)
        {
            try
            {
                Assert.True(await harness.Tokens.RevokeAsync(issued.TokenId, timeout.Token));
                await renewSubmitted.Task.WaitAsync(TimeSpan.FromSeconds(6), timeout.Token);
                L3QuicTermination revoked = await session.Closed.WaitAsync(TimeSpan.FromSeconds(6), timeout.Token);
                Assert.Equal(L3CloseCodes.AuthenticationRejected, revoked.CloseCode);
                Assert.Equal(L3QuicFailureKind.AuthenticationRejected, revoked.Kind);

                // The renewal pump is parked in the barrier after submitting the RENEW and before awaiting its send
                // completion. The server has already processed that RENEW and closed the session, so the counter must
                // have been published before the frame was submitted; this read must not depend on the blocked pump.
                Assert.Equal(1, session.Statistics.Renewals);
            }
            finally
            {
                releaseRenew.TrySetResult(true);
            }
        }
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.ActiveLeaseCount == 0 && harness.Server.LeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }

    [L3QuicFact]
    public async Task Injected_clock_ttl_expiry_closes_0x1101_and_releases_lease()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var clock = new L3ManualClock();
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { Clock = clock }, cancellationToken: timeout.Token);
        await using RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
        (MsQuicStream admission, MsQuicStream control, L3Offer offer) = await raw.HandshakeAsync(harness.Token, cancellationToken: timeout.Token);
        using (admission)
        using (control)
        {
            Assert.Equal(1, harness.Server.ActiveLeaseCount);
            clock.Advance(TimeSpan.FromSeconds(61));
            MsQuicException closed = await raw.WaitClosedAsync(TimeSpan.FromSeconds(3), timeout.Token);
            Assert.Equal((long)L3CloseCodes.LeaseExpired, closed.ApplicationErrorCode);
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.ActiveLeaseCount == 0 && harness.Server.LeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
            Assert.False(offer.LeaseId == 0);
        }
    }

    [L3QuicFact]
    public async Task Abrupt_peer_disconnect_releases_lease_without_bye()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
        (MsQuicStream admission, MsQuicStream control, L3Offer offer) = await raw.HandshakeAsync(harness.Token, cancellationToken: timeout.Token);
        Assert.Equal(1, harness.Server.ActiveLeaseCount);
        admission.Dispose();
        control.Dispose();
        await raw.DisposeAsync();
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.ActiveLeaseCount == 0 && harness.Server.LeaseCount == 0 && harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(10), timeout.Token));
        Assert.True(offer.LeaseId == 1);
    }

    [L3QuicFact]
    public async Task Standard_h3_alpn_is_negotiated_while_legacy_ts1_alpn_is_rejected()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        Assert.Equal("h3", L3Protocol.Alpn);
        Assert.DoesNotContain("ts1-", L3Protocol.Alpn, StringComparison.Ordinal);
        await using (RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: timeout.Token))
        {
            Assert.Equal("h3", raw.NegotiatedAlpn);
            Assert.DoesNotContain("ts1-", raw.NegotiatedAlpn, StringComparison.Ordinal);
        }
        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        attempt.CancelAfter(TimeSpan.FromSeconds(5));
        Exception? failure = await Record.ExceptionAsync(() => harness.ConnectRawAsync(alpn: "ts1-quic-l3/1", cancellationToken: attempt.Token));
        Assert.IsType<MsQuicException>(failure);
        Assert.Equal(0, harness.Server.LeaseCount);
    }
}
