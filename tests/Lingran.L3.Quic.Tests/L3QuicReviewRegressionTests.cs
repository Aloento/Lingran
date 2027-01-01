using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Meziantou.Framework.MsQuic;

namespace Lingran.L3.Quic.Tests;

[Collection(L3QuicCollection.Name)]
public sealed class L3QuicReviewRegressionTests
{
    [Fact]
    public void Datagram_policy_requires_negotiated_send_and_minimum_send_size()
    {
        Assert.False(L3QuicDatagramPolicy.IsUsable(isDatagramSendEnabled: false, maxDatagramSendSize: 65536));
        Assert.False(L3QuicDatagramPolicy.IsUsable(isDatagramSendEnabled: true, maxDatagramSendSize: 0));
        Assert.False(L3QuicDatagramPolicy.IsUsable(isDatagramSendEnabled: true, maxDatagramSendSize: 511));
        Assert.True(L3QuicDatagramPolicy.IsUsable(isDatagramSendEnabled: true, maxDatagramSendSize: 512));
        Assert.True(L3QuicDatagramPolicy.IsUsable(isDatagramSendEnabled: true, maxDatagramSendSize: 1400));
    }

    [L3QuicFact]
    public async Task Client_rejects_offer_above_requested_mtu_before_beforeConfirm()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using SyntheticCertificate certificates = SyntheticCertificate.Create("l3.test");
        await using RawL3Peer peer = await RawL3Peer.StartAsync(certificates, enableDatagrams: true, completeHandshake: true, offerMtu: L3Protocol.DefaultMtu, cancellationToken: timeout.Token);
        int hookCalls = 0;
        L3QuicClientOptions options = ClientOptions(certificates, peer.EndPoint, requestedMtu: 1280);
        await using var session = new L3QuicClientSession(options, tun: null, beforeConfirm: (_, _) =>
        {
            Interlocked.Increment(ref hookCalls);
            return ValueTask.CompletedTask;
        });
        L3QuicException exception = await Assert.ThrowsAsync<L3QuicException>(() => session.StartAsync(timeout.Token));
        Assert.Equal(L3QuicFailureKind.ProtocolViolation, exception.Kind);
        Assert.Contains("requested maximum", exception.Message, StringComparison.Ordinal);
        Assert.Equal(0, hookCalls);
        Assert.Null(session.Lease);
        Assert.NotEqual(L3QuicClientState.Active, session.State);
        Assert.True(await L3TestPackets.WaitUntilAsync(() => peer.AdmissionRequests == 1, TimeSpan.FromSeconds(5), timeout.Token));
        Assert.Equal(1, peer.AcceptedConnections);
    }

    [L3QuicFact]
    public async Task Client_rejects_datagram_disabled_peer_before_beforeConfirm_or_any_admission_stream()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using SyntheticCertificate certificates = SyntheticCertificate.Create("l3.test");
        await using RawL3Peer peer = await RawL3Peer.StartAsync(certificates, enableDatagrams: false, completeHandshake: false, cancellationToken: timeout.Token);
        int hookCalls = 0;
        await using var session = new L3QuicClientSession(ClientOptions(certificates, peer.EndPoint), tun: null, beforeConfirm: (_, _) =>
        {
            Interlocked.Increment(ref hookCalls);
            return ValueTask.CompletedTask;
        });
        L3QuicException exception = await Assert.ThrowsAsync<L3QuicException>(() => session.StartAsync(timeout.Token));
        Assert.Equal(L3QuicFailureKind.TunnelUnavailable, exception.Kind);
        Assert.Equal((ushort?)L3CloseCodes.TunnelUnavailable, exception.CloseCode);
        Assert.Equal(0, hookCalls);
        Assert.Null(session.Lease);
        Assert.NotEqual(L3QuicClientState.Active, session.State);
        Assert.True(await L3TestPackets.WaitUntilAsync(() => peer.AcceptedConnections == 1, TimeSpan.FromSeconds(5), timeout.Token));
        Assert.Equal(0, peer.AdmissionRequests);
        L3QuicTermination termination = await session.Closed.WaitAsync(timeout.Token);
        Assert.Equal(L3QuicFailureKind.TunnelUnavailable, termination.Kind);
        Assert.Equal(L3CloseCodes.TunnelUnavailable, termination.CloseCode);
    }

    [L3QuicFact]
    public async Task Client_faults_with_0x1101_when_peer_withholds_renewed_beyond_lease_expiry()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using SyntheticCertificate certificates = SyntheticCertificate.Create("l3.test");
        await using RawL3Peer peer = await RawL3Peer.StartAsync(certificates, enableDatagrams: true, completeHandshake: true, ttlSeconds: 1, withholdRenewed: true, cancellationToken: timeout.Token);
        await using var session = new L3QuicClientSession(ClientOptions(certificates, peer.EndPoint));
        L3LeaseSnapshot lease = await session.StartAsync(timeout.Token);
        Assert.Equal((ushort)1, lease.TtlSeconds);
        L3QuicTermination termination = await session.Closed.WaitAsync(TimeSpan.FromSeconds(6), timeout.Token);
        Assert.Equal(L3QuicFailureKind.LeaseExpired, termination.Kind);
        Assert.Equal(L3CloseCodes.LeaseExpired, termination.CloseCode);
        Assert.Equal(L3QuicClientState.Faulted, session.State);
        Assert.False(session.TrySendIpPacket(L3TestPackets.Ipv4IcmpEcho("100.64.10.2", L3TestPackets.PublicV4, 16)));
        MsQuicException peerClose = await peer.ClientClosed.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
        Assert.Equal((long)L3CloseCodes.LeaseExpired, peerClose.ApplicationErrorCode);
        Assert.True(peer.RenewalsReceived >= 1);
    }

    [L3QuicFact]
    public async Task Client_faults_and_closes_0x1003_on_server_error_frame_instead_of_staying_active()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using SyntheticCertificate certificates = SyntheticCertificate.Create("l3.test");
        await using RawL3Peer peer = await RawL3Peer.StartAsync(certificates, enableDatagrams: true, completeHandshake: true, ttlSeconds: 60, sendErrorAfterConfirmed: 0x1207, cancellationToken: timeout.Token);
        await using var session = new L3QuicClientSession(ClientOptions(certificates, peer.EndPoint), tun: null);
        _ = await session.StartAsync(timeout.Token);
        L3QuicTermination termination = await session.Closed.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
        Assert.Equal(L3QuicFailureKind.ProtocolViolation, termination.Kind);
        Assert.Equal(L3CloseCodes.ProtocolViolation, termination.CloseCode);
        Assert.Equal((ushort)0x1207, termination.ErrorCode);
        Assert.Equal((ushort)0x1207, session.LastErrorCode);
        Assert.Equal(L3QuicClientState.Faulted, session.State);
        MsQuicException peerClose = await peer.ClientClosed.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
        Assert.Equal((long)L3CloseCodes.ProtocolViolation, peerClose.ApplicationErrorCode);
    }

    [L3QuicFact]
    public async Task Client_received_packets_channel_is_bounded_and_drops_excess_when_tun_is_null()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        const int capacity = 4;
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { PerSessionQueueCapacity = capacity, ShutdownTimeout = TimeSpan.FromSeconds(1) }, cancellationToken: timeout.Token);
        await using var session = new L3QuicClientSession(harness.ClientOptions(), tun: null);
        L3LeaseSnapshot lease = await session.StartAsync(timeout.Token);
        string clientV4 = lease.Ipv4Address!.ToString();
        int sent = 0;
        for (int round = 0; round < 30 && session.Statistics.QueueDropped == 0; round++)
        {
            while (sent < 600 && harness.Server.Tun.PendingInbound < 64)
            {
                byte[] reply = L3TestPackets.Ipv4IcmpEcho(L3TestPackets.PublicV4, clientV4, 32, sequence: unchecked((ushort)(sent + 1)), reply: true);
                if (!harness.Server.Tun.EnqueueInbound(reply)) break;
                sent++;
            }
            await L3TestPackets.WaitUntilAsync(() => harness.Server.Tun.PendingInbound == 0, TimeSpan.FromSeconds(2), timeout.Token);
        }
        Assert.True(sent > capacity);
        Assert.True(await L3TestPackets.WaitUntilAsync(() => session.Statistics.QueueDropped >= 1, TimeSpan.FromSeconds(8), timeout.Token));
        int queued = 0;
        while (session.ReceivedPackets.TryRead(out _)) queued++;
        Assert.InRange(queued, 1, capacity);
        Assert.Equal(L3QuicClientState.Active, session.State);
        await session.CloseAsync(timeout.Token);
    }

    [L3QuicFact]
    public async Task Blocked_server_tun_write_quarantines_lease_and_no_write_survives_cleanup()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var blockingTun = new BlockingWriteTun();
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec
        {
            TunFactory = () => blockingTun,
            ShutdownTimeout = TimeSpan.FromMilliseconds(500),
            PerSessionQueueCapacity = 16,
        }, cancellationToken: timeout.Token);
        var (session, clientTun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (session)
        await using (clientTun)
        {
            string clientV4 = session.Lease!.Value.Ipv4Address!.ToString();
            Assert.True(clientTun.EnqueueInbound(L3TestPackets.Ipv4IcmpEcho(clientV4, L3TestPackets.PublicV4, 32)));
            await blockingTun.WriteEntered.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal(1, blockingTun.WriteCalls);
            Assert.Equal(0, blockingTun.Delivered);
            await session.CloseAsync(timeout.Token);
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.GetLeaseSnapshots().Any(static lease => lease.State == L3LeaseState.Quarantined), TimeSpan.FromSeconds(5), timeout.Token));
            Assert.Equal(0, harness.Server.ActiveLeaseCount);
            Assert.Equal(1, harness.Server.LeaseCount);
            L3LeaseSnapshot quarantined = Assert.Single(harness.Server.GetLeaseSnapshots());
            Assert.Equal(L3LeaseState.Quarantined, quarantined.State);
            Assert.Equal(0, blockingTun.Delivered);
            blockingTun.ReleaseFirstWrite();
            Assert.True(await L3TestPackets.WaitUntilAsync(() => blockingTun.Delivered == 1, TimeSpan.FromSeconds(5), timeout.Token));
            await Task.Delay(200, timeout.Token);
            Assert.Equal(1, blockingTun.WriteCalls);
            Assert.Equal(1, blockingTun.Delivered);
            Assert.Equal(L3LeaseState.Quarantined, Assert.Single(harness.Server.GetLeaseSnapshots()).State);
        }
    }

    [L3QuicFact]
    public async Task Server_snapshots_include_an_active_lease_beyond_sixty_four_without_stale_cleanup()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        int issued = 0;
        for (int i = 0; i < 65; i++)
        {
            await using RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
            (MsQuicStream admission, MsQuicStream control, L3Offer offer) = await raw.HandshakeAsync(harness.Token, cancellationToken: timeout.Token);
            issued = checked((int)offer.LeaseId);
            using (admission)
            using (control)
            {
                await RawL3Client.WriteControlAsync(control, new L3Bye(offer.LeaseId, 0), timeout.Token);
                MsQuicException closed = await raw.WaitClosedAsync(TimeSpan.FromSeconds(5), timeout.Token);
                Assert.Equal((long)L3CloseCodes.ClientShutdown, closed.ApplicationErrorCode);
            }
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0 && harness.Server.ActiveLeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
        }
        Assert.Equal(65, issued);
        await using RawL3Client active = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
        (MsQuicStream activeAdmission, MsQuicStream activeControl, L3Offer activeOffer) = await active.HandshakeAsync(harness.Token, cancellationToken: timeout.Token);
        using (activeAdmission)
        using (activeControl)
        {
            Assert.True(activeOffer.LeaseId > 64);
            IReadOnlyList<L3LeaseSnapshot> snapshots = harness.Server.GetLeaseSnapshots();
            L3LeaseSnapshot snapshot = Assert.Single(snapshots);
            Assert.Equal(activeOffer.LeaseId, snapshot.LeaseId);
            Assert.Equal(L3LeaseState.Active, snapshot.State);
            Assert.Equal(1, harness.Server.ActiveLeaseCount);
            await RawL3Client.WriteControlAsync(activeControl, new L3Bye(activeOffer.LeaseId, 0), timeout.Token);
            MsQuicException closed = await active.WaitClosedAsync(TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal((long)L3CloseCodes.ClientShutdown, closed.ApplicationErrorCode);
        }
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }

    [L3QuicFact]
    public async Task Server_tun_writer_alternates_fairly_between_two_backlogged_sessions()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var tun = new GatedRecordingTun();
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec
        {
            TunFactory = () => tun,
            ShutdownTimeout = TimeSpan.FromSeconds(1),
            PerSessionQueueCapacity = 32,
        }, cancellationToken: timeout.Token);
        var (sessionA, tunA) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        var (sessionB, tunB) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (sessionA)
        await using (tunA)
        await using (sessionB)
        await using (tunB)
        {
            string addressA = sessionA.Lease!.Value.Ipv4Address!.ToString();
            string addressB = sessionB.Lease!.Value.Ipv4Address!.ToString();
            for (int i = 0; i < 6; i++)
                Assert.True(tunA.EnqueueInbound(L3TestPackets.Ipv4IcmpEcho(addressA, L3TestPackets.PublicV4, 100, sequence: (ushort)(i + 1))));
            await tun.WriteEntered.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.PacketsFromClients == 6, TimeSpan.FromSeconds(5), timeout.Token));
            await Task.Delay(80, timeout.Token);
            for (int i = 0; i < 6; i++)
                Assert.True(tunB.EnqueueInbound(L3TestPackets.Ipv4IcmpEcho(addressB, L3TestPackets.PublicV4, 100, sequence: (ushort)(i + 1))));
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.PacketsFromClients == 12, TimeSpan.FromSeconds(5), timeout.Token));
            await Task.Delay(80, timeout.Token);
            Assert.Equal(1, tun.WriteCalls);
            tun.ReleaseFirstWrite();
            Assert.True(await L3TestPackets.WaitUntilAsync(() => tun.WrittenPackets.Length >= 10, TimeSpan.FromSeconds(5), timeout.Token));
            byte[][] written = tun.WrittenPackets;
            string[] owners = written.Select(SourceAddressV4).ToArray();
            Assert.Equal(addressA, owners[0]);
            // After the blocked first write, the single writer must alternate sessions without starvation.
            for (int i = 2; i < 9; i++) Assert.NotEqual(owners[i - 1], owners[i]);
            Assert.Contains(addressA, owners);
            Assert.Contains(addressB, owners);
            await sessionA.CloseAsync(timeout.Token);
            await sessionB.CloseAsync(timeout.Token);
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
        }
    }

    [L3QuicFact]
    public async Task Server_per_session_tun_byte_budget_drops_excess_and_releases_after_drain()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var blockingTun = new BlockingWriteTun();
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec
        {
            TunFactory = () => blockingTun,
            ShutdownTimeout = TimeSpan.FromSeconds(1),
            PerSessionQueueCapacity = 64,
            // The burst intentionally exceeds the default 32-datagram MsQuic receive queue while the writer is
            // blocked. Raise only this transport intake bound so all 40 packets reach the server's own queue and
            // the test measures the per-session TUN byte budget rather than transport-level datagram drops.
            ReceivedDatagramQueueCapacity = 128,
            TunWriteQueueCapacity = 64,
            TunWriteByteBudget = 1536,
        }, cancellationToken: timeout.Token);
        var (session, clientTun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (session)
        await using (clientTun)
        {
            string clientV4 = session.Lease!.Value.Ipv4Address!.ToString();
            for (int i = 0; i < 40; i++)
                Assert.True(clientTun.EnqueueInbound(L3TestPackets.Ipv4IcmpEcho(clientV4, L3TestPackets.PublicV4, 100, sequence: (ushort)(i + 1))));
            await blockingTun.WriteEntered.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
            // Wait until all 40 datagrams have traversed the server's receive/reassembly/queue path while the first
            // TUN write is still blocked. Previously the test released the writer as soon as the first drop was
            // observed; on slower runners the remaining client datagrams then arrived during drain and were admitted
            // into the freshly freed budget (21 delivered vs the assumed burst cap), which is backpressure working
            // correctly rather than a leak. Synchronizing on the complete burst tests the actual invariant.
            Assert.True(await L3TestPackets.WaitUntilAsync(
                () => harness.Server.Statistics.PacketsFromClients == 40 && harness.Server.Statistics.QueueDropped >= 1,
                TimeSpan.FromSeconds(10), timeout.Token),
                "server did not finish receiving the 40-packet blocked burst. Server: " + harness.Server.Statistics + ".");
            await Task.Delay(50, timeout.Token);
            Assert.Equal(1, blockingTun.WriteCalls);
            Assert.Equal(0, blockingTun.Delivered);
            blockingTun.ReleaseFirstWrite();
            Assert.True(await L3TestPackets.WaitUntilAsync(
                () => blockingTun.Delivered >= 10 && blockingTun.Delivered + harness.Server.Statistics.QueueDropped == 40,
                TimeSpan.FromSeconds(5), timeout.Token),
                "blocked burst did not settle. Server: " + harness.Server.Statistics + ".");
            int accepted = blockingTun.Delivered;
            int dropped = (int)harness.Server.Statistics.QueueDropped;
            Assert.InRange(accepted, 10, 20);
            Assert.Equal(40, accepted + dropped);
            // After the writer drains, the per-session byte budget is released: a new batch is fully admitted.
            for (int i = 0; i < 8; i++)
                Assert.True(clientTun.EnqueueInbound(L3TestPackets.Ipv4IcmpEcho(clientV4, L3TestPackets.PublicV4, 100, sequence: (ushort)(100 + i))));
            Assert.True(await L3TestPackets.WaitUntilAsync(
                () => blockingTun.Delivered == accepted + 8 && harness.Server.Statistics.PacketsFromClients == 48,
                TimeSpan.FromSeconds(5), timeout.Token),
                "post-drain batch was not admitted. Server: " + harness.Server.Statistics + ".");
            Assert.Equal(dropped, harness.Server.Statistics.QueueDropped);
            await session.CloseAsync(timeout.Token);
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0 && harness.Server.ActiveLeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
        }
    }

    [L3QuicFact]
    public async Task Delivery_can_be_observed_before_sender_statistics_settle_and_polling_waits()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        var memory = new L3MemoryTun("gated-client-tun", L3Protocol.DefaultMtu);
        await using var gated = new GatedAfterWriteTun(memory);
        await using var session = new L3QuicClientSession(harness.ClientOptions(), gated);
        L3LeaseSnapshot lease = await session.StartAsync(timeout.Token);
        string clientV6 = lease.Ipv6Address!.ToString();
        byte[] reply = L3TestPackets.Ipv6IcmpEcho(L3TestPackets.PublicV6, clientV6, 56, 0x7A7A, 1, reply: true);
        Assert.True(harness.Server.Tun.EnqueueInbound(reply));

        byte[] delivered = await L3TestPackets.ReadWithTimeoutAsync(memory, TimeSpan.FromSeconds(5), timeout.Token);
        Assert.Equal(reply, delivered);
        await gated.WriteObserved.WaitAsync(timeout.Token);
        // The packet is already visible to the peer TUN reader, but WritePacketAsync has not completed, so the
        // client dispatch pump has not yet incremented PacketsToTun. This is the deterministic window that made
        // immediate assertions after a TUN read flaky on loaded CI runners.
        Assert.Equal(0, session.Statistics.PacketsToTun);
        Task<bool> settled = L3TestPackets.WaitUntilAsync(() => session.Statistics.PacketsToTun == 1, TimeSpan.FromSeconds(5), timeout.Token);
        await Task.Delay(50, timeout.Token);
        Assert.False(settled.IsCompleted, "the statistics wait must not finish while the TUN write is still in flight");
        gated.ReleaseWrite();
        Assert.True(await settled, $"client PacketsToTun did not settle. Client: {session.Statistics}.");
        Assert.Equal(1, session.Statistics.PacketsToTun);
        await session.CloseAsync(timeout.Token);
    }

    [L3QuicFact]
    public async Task Server_lease_cleaner_failure_quarantines_lease_and_blocks_address_reuse()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var cleaner = new RecordingLeaseCleaner { Result = false };
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { LeaseCleaner = cleaner, TunFactory = () => new L3MemoryTun() }, cancellationToken: timeout.Token);
        await using var session = new L3QuicClientSession(harness.ClientOptions(), tun: null);
        L3LeaseSnapshot lease = await session.StartAsync(timeout.Token);
        Assert.Equal("100.64.10.2", lease.Ipv4Address!.ToString());
        await session.CloseAsync(timeout.Token);
        Assert.True(await L3TestPackets.WaitUntilAsync(() => cleaner.Calls >= 1 && harness.Server.GetLeaseSnapshots().Any(s => s.LeaseId == lease.LeaseId && s.State == L3LeaseState.Quarantined), TimeSpan.FromSeconds(5), timeout.Token));
        L3LeaseSnapshot cleaned = Assert.Single(cleaner.Snapshots);
        Assert.Equal(lease.LeaseId, cleaned.LeaseId);
        Assert.Equal("100.64.10.2", cleaned.Ipv4Address!.ToString());
        Assert.Equal("fd00:10::2", cleaned.Ipv6Address!.ToString());

        await using var second = new L3QuicClientSession(harness.ClientOptions(), tun: null);
        L3LeaseSnapshot secondLease = await second.StartAsync(timeout.Token);
        Assert.Equal("100.64.10.3", secondLease.Ipv4Address!.ToString());
        Assert.NotEqual(lease.LeaseId, secondLease.LeaseId);
        Assert.Contains(harness.Server.GetLeaseSnapshots(), s => s.LeaseId == lease.LeaseId && s.State == L3LeaseState.Quarantined);
        await second.CloseAsync(timeout.Token);
    }

    [L3QuicFact]
    public async Task Server_lease_cleaner_success_releases_address_for_reuse()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var cleaner = new RecordingLeaseCleaner { Result = true };
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { LeaseCleaner = cleaner, TunFactory = () => new L3MemoryTun() }, cancellationToken: timeout.Token);
        await using var session = new L3QuicClientSession(harness.ClientOptions(), tun: null);
        L3LeaseSnapshot lease = await session.StartAsync(timeout.Token);
        Assert.Equal("100.64.10.2", lease.Ipv4Address!.ToString());
        await session.CloseAsync(timeout.Token);
        Assert.True(await L3TestPackets.WaitUntilAsync(() => cleaner.Calls >= 1 && !harness.Server.GetLeaseSnapshots().Any(s => s.LeaseId == lease.LeaseId), TimeSpan.FromSeconds(5), timeout.Token));
        Assert.Single(cleaner.Snapshots);

        await using var second = new L3QuicClientSession(harness.ClientOptions(), tun: null);
        L3LeaseSnapshot secondLease = await second.StartAsync(timeout.Token);
        Assert.NotEqual(lease.LeaseId, secondLease.LeaseId);
        Assert.Equal("100.64.10.2", secondLease.Ipv4Address!.ToString());
        await second.CloseAsync(timeout.Token);
    }

    private static string SourceAddressV4(byte[] packet) => string.Join('.', packet[12..16]);

    private static L3QuicClientOptions ClientOptions(SyntheticCertificate certificates, IPEndPoint endpoint, ushort requestedMtu = L3Protocol.DefaultMtu) => new()
    {
        RemoteEndPoint = endpoint,
        ServerName = certificates.Hostname,
        TrustRoots = [certificates.Root],
        BearerToken = new string('A', 43),
        RequestedMtu = requestedMtu,
        HandshakeTimeout = TimeSpan.FromSeconds(5),
        AuthenticationTimeout = TimeSpan.FromSeconds(5),
        ControlTimeout = TimeSpan.FromSeconds(5),
        ShutdownTimeout = TimeSpan.FromSeconds(2),
        IdleTimeout = TimeSpan.FromSeconds(30),
        PerSessionQueueCapacity = 8,
    };
}

internal class BlockingWriteTun : IL3TunDevice
{
    private readonly TaskCompletionSource _writeEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _releaseFirstWrite = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly ConcurrentQueue<byte[]> _written = new();
    private int _writeCalls;
    private int _delivered;

    public string Name => "blocking-tun";
    public int Mtu => L3Protocol.DefaultMtu;
    public Task WriteEntered => _writeEntered.Task;
    public int WriteCalls => Volatile.Read(ref _writeCalls);
    public int Delivered => Volatile.Read(ref _delivered);
    public byte[][] WrittenPackets => _written.ToArray();

    public void ReleaseFirstWrite() => _releaseFirstWrite.TrySetResult();

    public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        return 0;
    }

    public async ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        int call = Interlocked.Increment(ref _writeCalls);
        if (call == 1)
        {
            _writeEntered.TrySetResult();
            await _releaseFirstWrite.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        _written.Enqueue(packet.ToArray());
        Interlocked.Increment(ref _delivered);
    }

    public ValueTask DisposeAsync()
    {
        _releaseFirstWrite.TrySetResult();
        return ValueTask.CompletedTask;
    }
}

internal sealed class GatedRecordingTun : BlockingWriteTun
{
}

/// <summary>Delivers a packet to its inner memory TUN, then holds WritePacketAsync open until released.</summary>
internal sealed class GatedAfterWriteTun : IL3TunDevice
{
    private readonly IL3TunDevice _inner;
    private readonly TaskCompletionSource _writeObserved = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _releaseWrite = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _gated;

    public GatedAfterWriteTun(IL3TunDevice inner) => _inner = inner;

    public string Name => _inner.Name;
    public int Mtu => _inner.Mtu;
    public Task WriteObserved => _writeObserved.Task;
    public void ReleaseWrite() => _releaseWrite.TrySetResult();

    public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        _inner.ReadPacketAsync(buffer, cancellationToken);

    public async ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        await _inner.WritePacketAsync(packet, cancellationToken).ConfigureAwait(false);
        if (Interlocked.Increment(ref _gated) == 1)
        {
            _writeObserved.TrySetResult();
            await _releaseWrite.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        _releaseWrite.TrySetResult();
        await _inner.DisposeAsync().ConfigureAwait(false);
    }
}
internal sealed class RecordingLeaseCleaner : IL3LeaseCleaner
{
    public bool Result { get; init; }
    public int Calls => Snapshots.Count;
    public ConcurrentQueue<L3LeaseSnapshot> Snapshots { get; } = new();
    public ValueTask<bool> ClearLeaseAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken = default)
    {
        Snapshots.Enqueue(lease);
        return ValueTask.FromResult(Result);
    }
}
