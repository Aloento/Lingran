using System.Diagnostics;
using System.Net;
using Meziantou.Framework.MsQuic;

namespace Lingran.L3.Quic.Tests;

[Collection(L3QuicCollection.Name)]
public sealed class L3QuicLifecycleTests
{
    private static readonly TimeSpan IoTimeout = TimeSpan.FromSeconds(20);

    [L3QuicFact]
    public async Task Missing_confirm_times_out_cancels_reservation_and_closes_0x1102()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { OfferToConfirmTimeout = TimeSpan.FromMilliseconds(500) }, cancellationToken: timeout.Token);
        await using RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
        MsQuicStream admission = await raw.AdmitAsync(harness.Token, timeout.Token);
        MsQuicStream control = await raw.OpenControlAsync(timeout.Token);
        using (admission)
        using (control)
        {
            await RawL3Client.WriteControlAsync(control, new L3Hello(L3AddressFamilies.All, 1500), timeout.Token);
            L3Offer offer = Assert.IsType<L3Offer>(await RawL3Client.ReadControlAsync(control, timeout.Token));
            Assert.True(offer.LeaseId >= 1);
            Assert.Equal(1, harness.Server.ReservedLeaseCount);
            Assert.Equal(0, harness.Server.ActiveLeaseCount);
            MsQuicException closed = await raw.WaitClosedAsync(TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal((long)L3CloseCodes.TunnelUnavailable, closed.ApplicationErrorCode);
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0 && harness.Server.ReservedLeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
        }
    }

    [L3QuicFact]
    public async Task Third_bidirectional_or_client_unidirectional_stream_is_refused_by_stream_limits_and_releases_lease()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        await using (RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: timeout.Token))
        {
            (MsQuicStream admission, MsQuicStream control, L3Offer offer) = await raw.HandshakeAsync(harness.Token, cancellationToken: timeout.Token);
            using (admission)
            using (control)
            {
                // QUIC transport limits (2 bidi / 0 uni) reject a third stream at open time; the server watcher
                // remains as defense in depth for any wrong-ID stream a nonconforming peer manages to open.
                Exception? thirdBidi = await Record.ExceptionAsync(async () =>
                {
                    MsQuicStream third = await raw.Connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, waitUntilAvailable: false, timeout.Token);
                    await third.DisposeAsync();
                });
                Assert.Equal(MsQuicError.StreamLimitReached, Assert.IsType<MsQuicException>(thirdBidi).Error);

                Exception? thirdUni = await Record.ExceptionAsync(async () =>
                {
                    MsQuicStream uni = await raw.Connection.OpenOutboundStreamAsync(MsQuicStreamType.Unidirectional, waitUntilAvailable: false, timeout.Token);
                    await uni.DisposeAsync();
                });
                Assert.Equal(MsQuicError.StreamLimitReached, Assert.IsType<MsQuicException>(thirdUni).Error);

                // Refusing extra streams leaves the established session usable and cleanly releasable.
                await RawL3Client.WriteControlAsync(control, new L3Bye(offer.LeaseId, 0), timeout.Token);
                MsQuicException closed = await raw.WaitClosedAsync(TimeSpan.FromSeconds(5), timeout.Token);
                Assert.Equal((long)L3CloseCodes.ClientShutdown, closed.ApplicationErrorCode);
            }
        }
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0 && harness.Server.ActiveLeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }

    [L3QuicFact]
    public async Task Pre_admission_datagram_is_dropped_and_control_before_admission_creates_no_lease()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        await using RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
        byte[] packet = L3TestPackets.Ipv4IcmpEcho("100.64.10.2", L3TestPackets.PublicV4, 32);
        byte[] datagram = L3DatagramCodec.Encode(L3DatagramHeader.Create(1, 0, (ushort)packet.Length, false), packet);
        await raw.Connection.SendDatagramAsync(datagram, timeout.Token);
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.PreAdmissionDatagramsDropped >= 1, TimeSpan.FromSeconds(5), timeout.Token));

        MsQuicStream first = await raw.OpenBidiAsync(timeout.Token);
        MsQuicStream second = await raw.OpenBidiAsync(timeout.Token);
        using (first)
        using (second)
        {
            Assert.Equal(0, first.Id);
            Assert.Equal(4, second.Id);
            await RawL3Client.WriteControlAsync(second, new L3Hello(L3AddressFamilies.All, 1500), timeout.Token);
            using var shortWait = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            shortWait.CancelAfter(TimeSpan.FromMilliseconds(400));
            Exception? read = await Record.ExceptionAsync(async () => await RawL3Client.ReadControlAsync(second, shortWait.Token));
            Assert.NotNull(read);
        }
        Assert.Equal(0, harness.Server.LeaseCount);
        Assert.Equal(0, harness.Server.ActiveLeaseCount);
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
        Assert.Equal(0, harness.Server.Statistics.PacketsToTun);
        Assert.False(harness.Server.Tun.TryReadOutbound(out _));
    }

    [L3QuicFact]
    public async Task Admission_timeout_at_ten_seconds_closes_0x1001()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { AuthenticationTimeout = TimeSpan.FromSeconds(10) }, cancellationToken: timeout.Token);
        await using RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
        MsQuicStream admission = await raw.OpenBidiAsync(timeout.Token);
        Stopwatch stopwatch = Stopwatch.StartNew();
        using (admission)
        {
            MsQuicException closed = await raw.WaitClosedAsync(TimeSpan.FromSeconds(14), timeout.Token);
            stopwatch.Stop();
            Assert.Equal((long)L3CloseCodes.AuthenticationRejected, closed.ApplicationErrorCode);
            Assert.InRange(stopwatch.Elapsed.TotalSeconds, 8.5, 14.0);
        }
        Assert.Equal(0, harness.Server.LeaseCount);
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
    }

    [L3QuicFact]
    public async Task Server_shutdown_closes_active_sessions_with_0x1004_and_releases_leases()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        var (session, tun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (session)
        await using (tun)
        {
            Assert.Equal(L3QuicClientState.Active, session.State);
            await harness.Server.DisposeAsync();
            L3QuicTermination termination = await session.Closed.WaitAsync(TimeSpan.FromSeconds(6), timeout.Token);
            Assert.Equal(L3CloseCodes.ServerShutdown, termination.CloseCode);
            Assert.Equal(L3QuicFailureKind.ServerShutdown, termination.Kind);
            Assert.NotEqual(L3QuicClientState.Active, session.State);
            Assert.Equal(0, harness.Server.LeaseCount);
            Assert.Equal(0, harness.Server.ActiveLeaseCount);
            Assert.Equal(0, harness.Server.Statistics.ActiveConnections);
        }
    }

    [L3QuicFact]
    public async Task Mtu_cap_1400_roundtrips_exact_size_and_rejects_1401_byte_packet()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        L3LeaseOptions capped = L3LeaseOptions.CreateDefault() with { Mtu = 1400 };
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { LeaseOptions = capped }, cancellationToken: timeout.Token);
        var (session, tun) = await harness.ConnectAsync(requestedMtu: 1400, cancellationToken: timeout.Token);
        await using (session)
        await using (tun)
        {
            L3LeaseSnapshot lease = session.Lease!.Value;
            Assert.Equal(1400, lease.Mtu);
            string clientV4 = lease.Ipv4Address.ToString();
            byte[] exact = L3TestPackets.Ipv4IcmpEcho(clientV4, L3TestPackets.PublicV4, 1372, 0x4141, 1);
            Assert.Equal(1400, exact.Length);
            Assert.True(tun.EnqueueInbound(exact));
            Assert.Equal(exact, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));

            // A packet one byte above the negotiated MTU is rejected by the TUN contract and by protocol validation.
            byte[] oversize = L3TestPackets.Ipv4IcmpEcho(clientV4, L3TestPackets.PublicV4, 1373, 0x4242, 2);
            Assert.Equal(1401, oversize.Length);
            Assert.Throws<ArgumentException>(() => tun.EnqueueInbound(oversize));
            Assert.Throws<ArgumentException>(() => harness.Server.Tun.EnqueueInbound(oversize));
            Assert.False(L3QuicPacketValidation.TryValidate(oversize, lease, requireSourceIsLease: true, requireDestinationIsLease: false, out _, out L3IpPacketError oversizeError));
            Assert.Equal(L3IpPacketError.TooLarge, oversizeError);
            Assert.Equal(0, session.Statistics.InvalidPacketsDropped);
            Assert.False(harness.Server.Tun.TryReadOutbound(out _));
            Assert.Equal(1, harness.Server.Statistics.PacketsFromClients);

            byte[] reply = L3TestPackets.Ipv4IcmpEcho(L3TestPackets.PublicV4, clientV4, 1372, 0x4141, 1, reply: true);
            Assert.Equal(1400, reply.Length);
            Assert.True(harness.Server.Tun.EnqueueInbound(reply));
            Assert.Equal(reply, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));
            await session.CloseAsync(timeout.Token);
        }
    }

    [L3QuicFact]
    public async Task Ipv6_only_lease_at_mtu_1280_roundtrips_ipv6_and_refuses_ipv4()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        L3LeaseOptions capped = L3LeaseOptions.CreateDefault() with { Mtu = 1280 };
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { LeaseOptions = capped }, cancellationToken: timeout.Token);
        var (session, tun) = await harness.ConnectAsync(offeredFamilies: L3AddressFamilies.IPv6, requestedMtu: 1280, cancellationToken: timeout.Token);
        await using (session)
        await using (tun)
        {
            L3LeaseSnapshot lease = session.Lease!.Value;
            Assert.Equal(L3AddressFamilies.IPv6, lease.FamilyMask);
            Assert.Equal(1280, lease.Mtu);
            Assert.Equal(IPAddress.Any, lease.Ipv4Address);
            string clientV6 = lease.Ipv6Address.ToString();
            Assert.StartsWith("fd00:10::", clientV6, StringComparison.Ordinal);

            byte[] request = L3TestPackets.Ipv6IcmpEcho(clientV6, L3TestPackets.PublicV6, 1232, 0x6161, 8);
            Assert.Equal(1280, request.Length);
            Assert.True(tun.EnqueueInbound(request));
            Assert.Equal(request, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));
            byte[] reply = L3TestPackets.Ipv6IcmpEcho(L3TestPackets.PublicV6, clientV6, 1232, 0x6161, 8, reply: true);
            Assert.True(harness.Server.Tun.EnqueueInbound(reply));
            Assert.Equal(reply, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));
            Assert.False(tun.TryReadOutbound(out _));

            byte[] ipv4 = L3TestPackets.Ipv4IcmpEcho("100.64.10.2", L3TestPackets.PublicV4, 32);
            Assert.True(tun.EnqueueInbound(ipv4));
            Assert.True(await L3TestPackets.WaitUntilAsync(() => session.Statistics.InvalidPacketsDropped == 1, TimeSpan.FromSeconds(5), timeout.Token));
            Assert.False(tun.TryReadOutbound(out _));
            Assert.Equal(1, harness.Server.Statistics.PacketsFromClients);
            await session.CloseAsync(timeout.Token);
        }
    }

    [L3QuicFact]
    public async Task Repeated_connect_traffic_close_cycles_leave_no_active_sessions_or_leases()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(180));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        const int WarmupCycles = 2;
        const int MeasuredCycles = 12;
        const int TotalCycles = WarmupCycles + MeasuredCycles;
        int handlesBefore = 0;
        int threadsBefore = 0;
        for (int i = 0; i < TotalCycles; i++)
        {
            var (session, tun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
            await using (session)
            await using (tun)
            {
                try
                {
                    string v6 = session.Lease!.Value.Ipv6Address.ToString();
                    byte[] request = L3TestPackets.Ipv6IcmpEcho(v6, L3TestPackets.PublicV6, 56, (ushort)(0x7000 + i), (ushort)i);
                    Assert.True(tun.EnqueueInbound(request), $"cycle {i}: client TUN rejected the request packet");
                    Assert.Equal(request, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));
                    byte[] reply = L3TestPackets.Ipv6IcmpEcho(L3TestPackets.PublicV6, v6, 56, (ushort)(0x7000 + i), (ushort)i, reply: true);
                    Assert.True(harness.Server.Tun.EnqueueInbound(reply), $"cycle {i}: server TUN rejected the reply packet");
                    Assert.Equal(reply, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));
                    // The client has the reply, but the server increments its outbound counters after
                    // SendDatagramAsync completes. If the client closes immediately, teardown can
                    // cancel that continuation after delivery and leave the counters one short.
                    // Let the server observe the completed send before closing so exact counters are stable.
                    Assert.True(await L3TestPackets.WaitUntilAsync(
                        () => harness.Server.Statistics.PacketsToClients >= i + 1 && harness.Server.Statistics.DatagramsSent >= i + 1,
                        TimeSpan.FromSeconds(5), timeout.Token),
                        $"cycle {i}: server outbound counters did not account for the delivered reply. Server: {harness.Server.Statistics}.");
                    await session.CloseAsync(timeout.Token);
                }
                catch (OperationCanceledException exception)
                {
                    throw new TimeoutException($"cycle {i} (of {TotalCycles}) stalled before completing bidirectional traffic/close. Server: {harness.Server.Statistics}; Client: {session.Statistics}; Lease: {session.Lease}.", exception);
                }
            }
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.ActiveLeaseCount == 0 && harness.Server.LeaseCount == 0 && harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(5), timeout.Token), "cycle " + i + " leaked a session or lease");
            if (i == WarmupCycles - 1)
            {
                // Warm up MsQuic's lazily-created pools and the runtime thread pool before measuring handles.
                GC.Collect();
                GC.WaitForPendingFinalizers();
                GC.Collect();
                handlesBefore = Process.GetCurrentProcess().HandleCount;
                threadsBefore = Process.GetCurrentProcess().Threads.Count;
            }
        }
        Assert.True(await L3TestPackets.WaitUntilAsync(() =>
        {
            L3QuicServerStatistics current = harness.Server.Statistics;
            return current.CompletedSessions >= TotalCycles && current.ActiveConnections == 0 &&
                   current.PacketsFromTun == TotalCycles && current.PacketsToTun == TotalCycles &&
                   current.PacketsFromClients == TotalCycles && current.PacketsToClients == TotalCycles &&
                   harness.Server.ActiveLeaseCount == 0 && harness.Server.LeaseCount == 0;
        }, TimeSpan.FromSeconds(5), timeout.Token), $"final statistics did not settle after {TotalCycles} cycles. Server: {harness.Server.Statistics}; server TUN pending inbound={harness.Server.Tun.PendingInbound} outbound={harness.Server.Tun.PendingOutbound}; leases={harness.Server.ActiveLeaseCount}/{harness.Server.LeaseCount}.");
        L3QuicServerStatistics stats = harness.Server.Statistics;
        Assert.True(stats.CompletedSessions >= TotalCycles, "completed sessions: " + stats.CompletedSessions);
        Assert.Equal(0, stats.ActiveConnections);
        Assert.Equal(TotalCycles, stats.PacketsFromTun);
        Assert.Equal(TotalCycles, stats.PacketsToTun);
        Assert.Equal(TotalCycles, stats.PacketsFromClients);
        Assert.Equal(TotalCycles, stats.PacketsToClients);
        Assert.Equal(0, harness.Server.Tun.PendingInbound);
        Assert.Equal(0, harness.Server.Tun.PendingOutbound);
        for (int i = 0; i < 3; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
        int handlesAfter = Process.GetCurrentProcess().HandleCount;
        int threadsAfter = Process.GetCurrentProcess().Threads.Count;
        Assert.True(handlesAfter - handlesBefore <= 128, $"Process handle count grew from {handlesBefore} to {handlesAfter} across {MeasuredCycles} measured connect/close cycles after {WarmupCycles} warmup; threads {threadsBefore} to {threadsAfter}.");
    }


    [L3QuicFact]
    public async Task First_datagram_after_confirmed_is_forwarded_before_confirmation_handler_returns()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var confirmedWritten = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseConfirmHandler = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec
        {
            AfterConfirmedWritten = async () =>
            {
                confirmedWritten.TrySetResult();
                await releaseConfirmHandler.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
            },
        }, cancellationToken: timeout.Token);
        try
        {
            Task<(L3QuicClientSession Session, L3MemoryTun Tun)> connecting = harness.ConnectAsync(cancellationToken: timeout.Token);
            await confirmedWritten.Task.WaitAsync(timeout.Token);
            var (session, tun) = await connecting.WaitAsync(timeout.Token);
            await using (session)
            await using (tun)
            {
                string v6 = session.Lease!.Value.Ipv6Address.ToString();
                byte[] request = L3TestPackets.Ipv6IcmpEcho(v6, L3TestPackets.PublicV6, 56, 0x7100, 1);
                Assert.True(tun.EnqueueInbound(request), "client TUN rejected the request packet");
                // This read only succeeds if the server accepted the first post-CONFIRMED datagram
                // while the confirmation writer is still parked inside the test barrier.
                byte[] forwarded = await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, TimeSpan.FromSeconds(5), timeout.Token);
                Assert.Equal(request, forwarded);
                Assert.Equal(0, harness.Server.Statistics.EarlyDatagramsDropped);
                releaseConfirmHandler.TrySetResult();
                byte[] reply = L3TestPackets.Ipv6IcmpEcho(L3TestPackets.PublicV6, v6, 56, 0x7100, 1, reply: true);
                Assert.True(harness.Server.Tun.EnqueueInbound(reply), "server TUN rejected the reply packet");
                Assert.Equal(reply, await L3TestPackets.ReadWithTimeoutAsync(tun, IoTimeout, timeout.Token));
                Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.PacketsToClients == 1, TimeSpan.FromSeconds(5), timeout.Token));
                await session.CloseAsync(timeout.Token);
            }
        }
        finally
        {
            releaseConfirmHandler.TrySetResult();
        }
    }

    [L3QuicFact]
    public async Task Host_configuration_hook_runs_after_offer_before_confirm_and_failure_aborts_activation()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        L3LeaseSnapshot? offered = null;
        await using (var session = new L3QuicClientSession(
            harness.ClientOptions(),
            tun: null,
            beforeConfirm: (lease, _) =>
            {
                offered = lease;
                Assert.Equal(L3LeaseState.Reserved, lease.State);
                Assert.Equal(1, harness.Server.ReservedLeaseCount);
                Assert.Equal(0, harness.Server.ActiveLeaseCount);
                return ValueTask.CompletedTask;
            }))
        {
            L3LeaseSnapshot active = await session.StartAsync(timeout.Token);
            Assert.True(offered.HasValue);
            Assert.Equal(L3LeaseState.Reserved, offered!.Value.State);
            Assert.Equal(L3LeaseState.Active, active.State);
            Assert.Equal(active.LeaseId, offered.Value.LeaseId);
            Assert.Equal(active.Ipv4Address, offered.Value.Ipv4Address);
            Assert.Equal(active.Ipv6Address, offered.Value.Ipv6Address);
            Assert.Equal(active.Mtu, offered.Value.Mtu);
            Assert.Equal(1, harness.Server.ActiveLeaseCount);
            await session.CloseAsync(timeout.Token);
        }
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0 && harness.Server.ActiveLeaseCount == 0 && harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(5), timeout.Token));

        L3QuicException failure = await Assert.ThrowsAsync<L3QuicException>(async () =>
        {
            await using var failing = new L3QuicClientSession(
                harness.ClientOptions(),
                tun: null,
                beforeConfirm: (_, _) => throw new InvalidOperationException("TUN setup failed"));
            await failing.StartAsync(timeout.Token);
        });
        Assert.Equal(L3QuicFailureKind.TunnelUnavailable, failure.Kind);
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0 && harness.Server.ActiveLeaseCount == 0 && harness.Server.ReservedLeaseCount == 0 && harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(5), timeout.Token));
        Assert.False(harness.Server.Tun.TryReadOutbound(out _));
        Assert.Equal(0, harness.Server.Statistics.PacketsToTun);
    }

    [L3QuicFact]
    public async Task Requested_mtu_is_honored_by_offer_and_packet_channel_api_works_without_tun()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        L3QuicClientOptions options = harness.ClientOptions(requestedMtu: 1280);
        Assert.Equal(1280, options.RequestedMtu);
        await using var session = new L3QuicClientSession(options, tun: null);
        L3LeaseSnapshot lease = await session.StartAsync(timeout.Token);
        Assert.Equal(1280, lease.Mtu);
        Assert.Equal(L3QuicClientState.Active, session.State);
        string clientV4 = lease.Ipv4Address.ToString();

        // The deployment maximum is 1500, but the accepted OFFER is the requested 1280-byte MTU.
        byte[] request = L3TestPackets.Ipv4IcmpEcho(clientV4, L3TestPackets.PublicV4, 1252, 0x5A5A, 1);
        Assert.Equal(1280, request.Length);
        Assert.True(session.TrySendIpPacket(request));
        Assert.Equal(request, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, IoTimeout, timeout.Token));

        byte[] oversized = L3TestPackets.Ipv4IcmpEcho(clientV4, L3TestPackets.PublicV4, 1253, 0x5B5B, 2);
        Assert.Equal(1281, oversized.Length);
        Assert.False(session.TrySendIpPacket(oversized));
        Assert.Equal(1, session.Statistics.InvalidPacketsDropped);

        byte[] reply = L3TestPackets.Ipv4IcmpEcho(L3TestPackets.PublicV4, clientV4, 1252, 0x5A5A, 1, reply: true);
        Assert.Equal(1280, reply.Length);
        Assert.True(harness.Server.Tun.EnqueueInbound(reply));
        byte[] received = await session.ReceivedPackets.ReadAsync(timeout.Token);
        Assert.Equal(reply, received);
        // Delivery unblocks Receipt before the send/dispatch pumps update their post-await counters.
        Assert.True(await L3TestPackets.WaitUntilAsync(
            () => session.Statistics.PacketsSent == 1 && session.Statistics.PacketsReceived == 1,
            TimeSpan.FromSeconds(5), timeout.Token),
            $"packet statistics did not settle after the roundtrip. Server: {harness.Server.Statistics}; Client: {session.Statistics}.");
        Assert.Equal(1, session.Statistics.PacketsSent);
        Assert.Equal(1, session.Statistics.PacketsReceived);
        await session.CloseAsync(timeout.Token);
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0 && harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }
}
