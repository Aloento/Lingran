using System.Net;
using System.Text;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.MsQuic.Hosting;

namespace TsubasaSharp.L3.Quic.Tests;

[Collection(L3QuicCollection.Name)]
public sealed class L3QuicNegativeTests
{
    [L3QuicFact]
    public async Task Untrusted_root_and_wrong_hostname_are_rejected_by_strict_tls()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        using SyntheticCertificate otherCa = SyntheticCertificate.Create(L3ServerHarness.Hostname, "Other Unrelated Root");

        await using (var wrongRoot = new L3QuicClientSession(harness.ClientOptions(trustRoots: [otherCa.Root])))
        {
            L3QuicException error = await Assert.ThrowsAsync<L3QuicException>(() => wrongRoot.StartAsync(timeout.Token));
            Assert.Equal(L3QuicFailureKind.Security, error.Kind);
            Assert.NotEqual(L3QuicClientState.Active, wrongRoot.State);
        }
        await using (var wrongName = new L3QuicClientSession(harness.ClientOptions(serverName: "wrong.l3.test")))
        {
            L3QuicException error = await Assert.ThrowsAsync<L3QuicException>(() => wrongName.StartAsync(timeout.Token));
            Assert.Equal(L3QuicFailureKind.Security, error.Kind);
            Assert.NotEqual(L3QuicClientState.Active, wrongName.State);
        }
        Assert.Equal(0, harness.Server.ActiveLeaseCount);
        Assert.Equal(0, harness.Server.LeaseCount);
    }

    [L3QuicFact]
    public async Task Wrong_alpn_never_reaches_admission_and_leases_stay_empty()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        attempt.CancelAfter(TimeSpan.FromSeconds(5));
        Exception? failure = await Record.ExceptionAsync(() => harness.ConnectRawAsync(alpn: "ts1-quic-l3/2", cancellationToken: attempt.Token));
        Assert.NotNull(failure);
        Assert.IsType<MsQuicException>(failure);
        Assert.Equal(0, harness.Server.ActiveLeaseCount);
        Assert.Equal(0, harness.Server.LeaseCount);
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
    }

    [L3QuicFact]
    public async Task Wrong_malformed_and_expired_tokens_are_rejected_at_admission_without_a_lease()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);

        string valid = harness.Token;
        char[] mutated = valid.ToCharArray();
        mutated[0] = mutated[0] == 'A' ? 'B' : 'A';
        string wrongToken = new(mutated);
        await AssertAdmissionRejectedAsync(harness, wrongToken, timeout.Token);

        using IssuedBearerToken shortLived = await harness.Tokens.IssueAsync("l3-expired", TimeSpan.FromMilliseconds(200), timeout.Token);
        await Task.Delay(TimeSpan.FromMilliseconds(650), timeout.Token);
        await AssertAdmissionRejectedAsync(harness, shortLived.RevealSecret(), timeout.Token);
        Assert.Equal(0, harness.Server.ActiveLeaseCount);
        Assert.Equal(0, harness.Server.LeaseCount);
        Assert.True(harness.Server.Statistics.RejectedConnections >= 2);
    }

    [L3QuicFact]
    public async Task Malformed_ts1q_admission_preamble_closes_0x1003_without_a_lease()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        await using RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
        MsQuicStream admission = await raw.OpenBidiAsync(timeout.Token);
        using (admission)
        {
            // TS1Q v1 header with a 3-byte non-canonical token body.
            await admission.WriteAsync(new byte[] { 0x54, 0x53, 0x31, 0x51, 0x01, 0x00, 0x00, 0x03, (byte)'b', (byte)'a', (byte)'d' }, completeWrites: false, timeout.Token);
            MsQuicException closed = await raw.WaitClosedAsync(TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal((long)L3CloseCodes.ProtocolViolation, closed.ApplicationErrorCode);
        }
        Assert.Equal(0, harness.Server.ActiveLeaseCount);
        Assert.Equal(0, harness.Server.LeaseCount);
    }

    [L3QuicFact]
    public async Task Raw_admission_rejection_writes_rejected_and_closes_0x1001()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        var otherStore = new InMemoryBearerTokenStore();
        var otherTokens = new BearerTokenService(otherStore);
        using IssuedBearerToken unknown = await otherTokens.IssueAsync("other-device", TimeSpan.FromHours(1), timeout.Token);
        await using RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
        MsQuicStream admission = await raw.OpenBidiAsync(timeout.Token);
        using (admission)
        {
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, unknown.RevealSecret(), timeout.Token);
            byte response = await MsQuicHostProtocol.ReadAdmissionResponseAsync(admission, timeout.Token);
            Assert.Equal(MsQuicHostProtocol.Rejected, response);
            MsQuicException closed = await raw.WaitClosedAsync(TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal((long)L3CloseCodes.AuthenticationRejected, closed.ApplicationErrorCode);
        }
        Assert.Equal(0, harness.Server.ActiveLeaseCount);
    }

    [L3QuicFact]
    public async Task Rotated_or_revoked_token_is_rejected_for_new_connections()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        var rotated = await harness.Tokens.RotateAsync(harness.Issued.TokenId, TimeSpan.FromHours(1), timeout.Token);
        Assert.True(rotated.Succeeded);
        using IssuedBearerToken successor = rotated.Issued!;

        // Replay of the retired credential must fail at admission.
        await AssertAdmissionRejectedAsync(harness, harness.Token, timeout.Token);
        Assert.True(await harness.Tokens.RevokeAsync(successor.TokenId, timeout.Token));
        await AssertAdmissionRejectedAsync(harness, successor.RevealSecret(), timeout.Token);
        Assert.Equal(0, harness.Server.LeaseCount);
    }

    [L3QuicFact]
    public async Task Family_unavailable_returns_error_0x1205_then_closes_0x1102()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        L3LeaseOptions ipv4Only = L3LeaseOptions.CreateDefault(L3AddressFamilies.IPv4);
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { LeaseOptions = ipv4Only }, cancellationToken: timeout.Token);
        await using var session = new L3QuicClientSession(harness.ClientOptions(offeredFamilies: L3AddressFamilies.IPv6));
        L3QuicException error = await Assert.ThrowsAsync<L3QuicException>(() => session.StartAsync(timeout.Token));
        Assert.Equal(L3QuicFailureKind.TunnelUnavailable, error.Kind);
        Assert.Equal(L3ErrorCodes.FamilyUnavailable, error.ErrorCode);
        Assert.Equal(L3ErrorCodes.FamilyUnavailable, session.LastErrorCode);
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0 && harness.Server.ActiveLeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }

    [L3QuicFact]
    public async Task Mtu_rejected_returns_error_0x1204_then_closes_0x1102()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        L3LeaseOptions smaller = L3LeaseOptions.CreateDefault() with { Mtu = 1400 };
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { LeaseOptions = smaller }, cancellationToken: timeout.Token);
        await using RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
        MsQuicStream admission = await raw.AdmitAsync(harness.Token, timeout.Token);
        MsQuicStream control = await raw.OpenControlAsync(timeout.Token);
        using (admission)
        using (control)
        {
            await RawL3Client.WriteControlAsync(control, new L3Hello(L3AddressFamilies.All, 1500), timeout.Token);
            L3Error error = Assert.IsType<L3Error>(await RawL3Client.ReadControlAsync(control, timeout.Token));
            Assert.Equal(L3ErrorCodes.MtuRejected, error.ErrorCode);
            MsQuicException closed = await raw.WaitClosedAsync(TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal((long)L3CloseCodes.TunnelUnavailable, closed.ApplicationErrorCode);
        }
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }

    [L3QuicFact]
    public async Task Raw_pool_exhaustion_closes_0x1002_without_an_error_frame()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        L3LeaseOptions small = new()
        {
            EnabledFamilies = L3AddressFamilies.IPv4,
            Ipv4Pool = new L3IpPrefix(IPAddress.Parse("100.64.21.0"), 30),
            Ipv4Gateway = IPAddress.Parse("100.64.21.1"),
            Ipv6Pool = null,
            Ipv6Gateway = null,
            MaxSessions = 1,
            Mtu = 1500,
            TtlSeconds = 60,
            ReservationTimeout = TimeSpan.FromSeconds(10),
        };
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { LeaseOptions = small, MaxConcurrentConnections = 4 }, cancellationToken: timeout.Token);
        await using RawL3Client first = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
        (MsQuicStream firstAdmission, MsQuicStream firstControl, L3Offer offer) = await first.HandshakeAsync(harness.Token, L3AddressFamilies.IPv4, 1500, timeout.Token);
        using (firstAdmission)
        using (firstControl)
        {
            Assert.Equal(1, harness.Server.ActiveLeaseCount);
            await using RawL3Client second = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
            MsQuicStream secondAdmission = await second.AdmitAsync(harness.Token, timeout.Token);
            MsQuicStream secondControl = await second.OpenControlAsync(timeout.Token);
            using (secondAdmission)
            using (secondControl)
            {
                await RawL3Client.WriteControlAsync(secondControl, new L3Hello(L3AddressFamilies.IPv4, 1500), timeout.Token);
                MsQuicException closed = await second.WaitClosedAsync(TimeSpan.FromSeconds(5), timeout.Token);
                Assert.Equal((long)L3CloseCodes.CapacityExceeded, closed.ApplicationErrorCode);
                using var noFrame = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
                noFrame.CancelAfter(TimeSpan.FromMilliseconds(500));
                Exception? read = await Record.ExceptionAsync(async () => await RawL3Client.ReadControlAsync(secondControl, noFrame.Token));
                Assert.NotNull(read);
            }
            Assert.Equal(1, harness.Server.ActiveLeaseCount);
            Assert.Equal(1, harness.Server.LeaseCount);
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.CompletedSessions >= 1, TimeSpan.FromSeconds(3), timeout.Token));
            Assert.True(offer.LeaseId == 1);
        }
    }

    [L3QuicFact]
    public async Task Server_connection_slot_capacity_rejects_excess_connections_with_0x1002()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(new L3ServerSpec { MaxConcurrentConnections = 1 }, cancellationToken: timeout.Token);
        var (session, tun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (session)
        await using (tun)
        {
            await using RawL3Client excess = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
            Exception? admissionFailure = await Record.ExceptionAsync(() => excess.AdmitAsync(harness.Token, timeout.Token));
            Assert.NotNull(admissionFailure);
            MsQuicException closed = await excess.WaitClosedAsync(TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal((long)L3CloseCodes.CapacityExceeded, closed.ApplicationErrorCode);
            Assert.Equal(L3QuicClientState.Active, session.State);

            byte[] echo = L3TestPackets.Ipv4IcmpEcho(session.Lease!.Value.Ipv4Address.ToString(), L3TestPackets.PublicV4, 32);
            Assert.True(tun.EnqueueInbound(echo));
            Assert.Equal(echo, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, TimeSpan.FromSeconds(5), timeout.Token));
            await session.CloseAsync(timeout.Token);
        }
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0 && harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }

    [L3QuicFact]
    public async Task Unknown_malformed_oversized_and_replayed_control_frames_close_0x1003()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);

        await AssertBadControlAsync(harness, [0x01, 0x7F, 0x00, 0x00], timeout.Token); // unknown type 0x7F
        await AssertBadControlAsync(harness, [0x02, 0x01, 0x00, 0x03, 0x03, 0x05, 0xDC], timeout.Token); // unsupported version 2
        await AssertBadControlAsync(harness, [0x01, 0x01, 0x00, 0x41], timeout.Token); // declared HELLO length 65 > 64
        await AssertBadControlAsync(harness, [0x01, 0x01, 0x00, 0x03, 0x00, 0x05, 0xDC], timeout.Token); // invalid HELLO family mask 0
        await AssertBadControlAsync(harness, [0x01, 0x01, 0x00, 0x03, 0x03, 0x03, 0xE8], timeout.Token); // invalid HELLO MTU 1000
        await AssertBadControlAsync(harness, [0x01, 0x08, 0x00, 0x02, 0x12, 0x01], timeout.Token); // client->server ERROR is illegal

        // Semantically illegal frames on an established lease.
        await AssertBadActiveControlAsync(harness, control => RawL3Client.WriteControlAsync(control, new L3Confirm(1), timeout.Token), timeout.Token);
        await AssertBadActiveControlAsync(harness, control => RawL3Client.WriteControlAsync(control, new L3Hello(L3AddressFamilies.All, 1500), timeout.Token), timeout.Token);
        await AssertBadActiveControlAsync(harness, control => RawL3Client.WriteControlAsync(control, new L3Renew(99), timeout.Token), timeout.Token);
        await AssertBadActiveControlAsync(harness, control => RawL3Client.WriteControlAsync(control, new L3Bye(99, 1), timeout.Token), timeout.Token);
        await AssertBadActiveControlAsync(harness, control => RawL3Client.WriteControlAsync(control, new L3Offer(1, 60, 3, 1500, IPAddress.Parse("100.64.10.2"), IPAddress.Parse("fd00:10::2")), timeout.Token), timeout.Token);

        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.LeaseCount == 0 && harness.Server.ActiveLeaseCount == 0 && harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }

    [L3QuicFact]
    public async Task Server_closes_datagram_disabled_peer_with_0x1102_before_admission_or_lease()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        await using RawL3Client raw = await harness.ConnectRawAsync(enableDatagrams: false, cancellationToken: timeout.Token);
        // The server must reject immediately after ALPN: no stream accept, admission, OFFER or lease reservation.
        MsQuicException closed = await raw.WaitClosedAsync(TimeSpan.FromSeconds(5), timeout.Token);
        Assert.Equal((long)L3CloseCodes.TunnelUnavailable, closed.ApplicationErrorCode);
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.RejectedConnections >= 1, TimeSpan.FromSeconds(5), timeout.Token));
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
        Assert.Equal(0, harness.Server.Statistics.AuthenticationFailures);
        Assert.Equal(0, harness.Server.LeaseCount);
        Assert.Equal(0, harness.Server.ReservedLeaseCount);
        Assert.Equal(0, harness.Server.ActiveLeaseCount);
        Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }

    [L3QuicFact]
    public async Task Server_rejects_spoofed_sources_policy_denials_and_pool_destinations_without_tun_delivery()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        var (session, tun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (session)
        await using (tun)
        {
            string clientV4 = session.Lease!.Value.Ipv4Address.ToString();
            byte[] spoofed = L3TestPackets.Ipv4IcmpEcho("8.8.4.4", L3TestPackets.PublicV4, 32);
            byte[] denied = L3TestPackets.Ipv4IcmpEcho(clientV4, "1.1.1.1", 32);
            byte[] loopback = L3TestPackets.Ipv4IcmpEcho(clientV4, "127.0.0.1", 32);
            byte[] poolPeer = L3TestPackets.Ipv4IcmpEcho(clientV4, "100.64.10.3", 32);
            byte[] metadata = L3TestPackets.Ipv4IcmpEcho(clientV4, "169.254.169.254", 32);
            Assert.True(tun.EnqueueInbound(spoofed));
            Assert.True(tun.EnqueueInbound(denied));
            Assert.True(tun.EnqueueInbound(loopback));
            Assert.True(tun.EnqueueInbound(poolPeer));
            Assert.True(tun.EnqueueInbound(metadata));
            // The client TUN path refuses the spoofed source before it reaches the wire.
            Assert.True(await L3TestPackets.WaitUntilAsync(() => session.Statistics.InvalidPacketsDropped == 1, TimeSpan.FromSeconds(5), timeout.Token));
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.PacketsFromClients == 4 && harness.Server.Statistics.PolicyDenied == 4, TimeSpan.FromSeconds(5), timeout.Token));
            Assert.Equal(0, harness.Server.Statistics.InvalidPacketsDropped);
            Assert.False(harness.Server.Tun.TryReadOutbound(out _));
            Assert.Equal(0, harness.Server.Statistics.PacketsToTun);

            byte[] valid = L3TestPackets.Ipv4IcmpEcho(clientV4, L3TestPackets.PublicV4, 32);
            Assert.True(tun.EnqueueInbound(valid));
            Assert.Equal(valid, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, TimeSpan.FromSeconds(5), timeout.Token));
            await session.CloseAsync(timeout.Token);
        }
    }

    [L3QuicFact]
    public async Task Server_drops_spoofed_source_and_policy_denied_datagrams_from_wire()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        await using RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: timeout.Token);
        (MsQuicStream admission, MsQuicStream control, L3Offer offer) = await raw.HandshakeAsync(harness.Token, cancellationToken: timeout.Token);
        using (admission)
        using (control)
        {
            string clientV4 = offer.Ipv4Address.ToString();
            byte[] spoofed = L3TestPackets.Ipv4IcmpEcho("8.8.4.4", L3TestPackets.PublicV4, 32);
            byte[] denied = L3TestPackets.Ipv4IcmpEcho(clientV4, "1.1.1.1", 32);
            byte[] valid = L3TestPackets.Ipv4IcmpEcho(clientV4, L3TestPackets.PublicV4, 32);
            await raw.Connection.SendDatagramAsync(L3DatagramCodec.Encode(L3DatagramHeader.Create(1, 0, (ushort)spoofed.Length, false), spoofed), timeout.Token);
            await raw.Connection.SendDatagramAsync(L3DatagramCodec.Encode(L3DatagramHeader.Create(2, 0, (ushort)denied.Length, false), denied), timeout.Token);
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.PacketsFromClients == 2 && harness.Server.Statistics.InvalidPacketsDropped == 1 && harness.Server.Statistics.PolicyDenied == 1, TimeSpan.FromSeconds(5), timeout.Token));
            Assert.Equal(0, harness.Server.Statistics.PacketsToTun);
            Assert.False(harness.Server.Tun.TryReadOutbound(out _));

            await raw.Connection.SendDatagramAsync(L3DatagramCodec.Encode(L3DatagramHeader.Create(3, 0, (ushort)valid.Length, false), valid), timeout.Token);
            Assert.Equal(valid, await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, TimeSpan.FromSeconds(5), timeout.Token));
            Assert.Equal(3, harness.Server.Statistics.PacketsFromClients);
        }
    }

    [L3QuicFact]
    public async Task Server_tun_return_path_validates_sources_and_targets_only_the_owning_lease()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        var (first, firstTun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        var (second, secondTun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (first)
        await using (second)
        await using (firstTun)
        await using (secondTun)
        {
            string firstV4 = first.Lease!.Value.Ipv4Address.ToString();
            string secondV4 = second.Lease!.Value.Ipv4Address.ToString();
            Assert.NotEqual(firstV4, secondV4);

            byte[] returnToSecond = L3TestPackets.Ipv4IcmpEcho(L3TestPackets.PublicV4, secondV4, 32, 0x5555, 5, reply: true);
            Assert.True(harness.Server.Tun.EnqueueInbound(returnToSecond));
            Assert.Equal(returnToSecond, await L3TestPackets.ReadWithTimeoutAsync(secondTun, TimeSpan.FromSeconds(5), timeout.Token));
            await Task.Delay(TimeSpan.FromMilliseconds(100), timeout.Token);
            Assert.False(firstTun.TryReadOutbound(out _));

            byte[] unknownLease = L3TestPackets.Ipv4IcmpEcho(L3TestPackets.PublicV4, "100.64.10.99", 32, reply: true);
            byte[] spoofedReturn = L3TestPackets.Ipv4IcmpEcho(secondV4, firstV4, 32, 0x6666, 6, reply: true);
            byte[] loopbackSource = L3TestPackets.Ipv4IcmpEcho("127.0.0.1", firstV4, 32, reply: true);
            byte[] v6SpecialSource = L3TestPackets.Ipv6IcmpEcho("fe80::1", first.Lease!.Value.Ipv6Address.ToString(), 32, reply: true);
            byte[] v6SpoofFromPool = L3TestPackets.Ipv6IcmpEcho(second.Lease!.Value.Ipv6Address.ToString(), first.Lease!.Value.Ipv6Address.ToString(), 32, reply: true);
            Assert.True(harness.Server.Tun.EnqueueInbound(unknownLease));
            Assert.True(harness.Server.Tun.EnqueueInbound(spoofedReturn));
            Assert.True(harness.Server.Tun.EnqueueInbound(loopbackSource));
            Assert.True(harness.Server.Tun.EnqueueInbound(v6SpecialSource));
            Assert.True(harness.Server.Tun.EnqueueInbound(v6SpoofFromPool));
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.UnknownLeaseDropped == 1 && harness.Server.Statistics.ReturnInvalidDropped == 4, TimeSpan.FromSeconds(5), timeout.Token));
            await Task.Delay(TimeSpan.FromMilliseconds(100), timeout.Token);
            Assert.False(firstTun.TryReadOutbound(out _));
            Assert.False(secondTun.TryReadOutbound(out _));
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.PacketsToClients == 1, TimeSpan.FromSeconds(5), timeout.Token),
                $"server outbound counter did not settle. Server: {harness.Server.Statistics}.");
            Assert.Equal(1, harness.Server.Statistics.PacketsToClients);

            await first.CloseAsync(timeout.Token);
        }
    }

    [L3QuicFact]
    public async Task Server_tun_return_path_accepts_only_valid_gateway_fragmentation_needed_for_the_owning_lease()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        var (first, firstTun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        var (second, secondTun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (first)
        await using (second)
        await using (firstTun)
        await using (secondTun)
        {
            string firstV4 = first.Lease!.Value.Ipv4Address.ToString();
            string secondV4 = second.Lease!.Value.Ipv4Address.ToString();
            string gateway = L3LeaseOptions.CreateDefault().Ipv4Gateway!.ToString();
            byte[] udp = [0x30, 0x39, 0x82, 0x9A, 0x00, 0x1C, 0x00, 0x00];
            byte[] quoted = L3TestPackets.Ipv4(firstV4, L3TestPackets.PublicV4, 17, udp);
            byte[] valid = L3TestPackets.Ipv4IcmpError(gateway, firstV4, 3, 4, quoted, nextHopMtu: 1280);
            Assert.True(harness.Server.Tun.EnqueueInbound(valid));
            Assert.Equal(valid, await L3TestPackets.ReadWithTimeoutAsync(firstTun, TimeSpan.FromSeconds(5), timeout.Token));
            // The packet is writable to the client TUN before the outbound pump records it as delivered.
            // Wait for the server counter to settle so the baseline cannot be captured as zero.
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.PacketsToClients == 1, TimeSpan.FromSeconds(5), timeout.Token),
                $"server outbound counter did not settle. Server: {harness.Server.Statistics}.");
            long deliveredBefore = harness.Server.Statistics.PacketsToClients;
            Assert.Equal(1, deliveredBefore);
            byte[] badChecksum = (byte[])valid.Clone();
            badChecksum[^1] ^= 0x01;
            byte[] wrongCode = L3TestPackets.Ipv4IcmpError(gateway, firstV4, 3, 3, quoted, nextHopMtu: 1280);
            byte[] wrongQuoteSource = L3TestPackets.Ipv4IcmpError(gateway, firstV4, 3, 4, L3TestPackets.Ipv4(secondV4, L3TestPackets.PublicV4, 17, udp), nextHopMtu: 1280);
            byte[] echoFromGateway = L3TestPackets.Ipv4IcmpEcho(gateway, firstV4, 32, reply: true);
            byte[] mtuTooLarge = L3TestPackets.Ipv4IcmpError(gateway, firstV4, 3, 4, quoted, nextHopMtu: 9000);
            byte[] spoofedPoolSource = L3TestPackets.Ipv4IcmpError(secondV4, firstV4, 3, 4, quoted, nextHopMtu: 1280);
            byte[][] invalid = [badChecksum, wrongCode, wrongQuoteSource, echoFromGateway, mtuTooLarge, spoofedPoolSource];
            foreach (byte[] packet in invalid) Assert.True(harness.Server.Tun.EnqueueInbound(packet));
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.ReturnInvalidDropped == invalid.Length, TimeSpan.FromSeconds(5), timeout.Token));
            Assert.True(await L3TestPackets.WaitUntilAsync(() => harness.Server.Statistics.PacketsToClients == deliveredBefore, TimeSpan.FromSeconds(5), timeout.Token),
                $"server outbound counter changed while rejecting returns. Server: {harness.Server.Statistics}.");
            await Task.Delay(TimeSpan.FromMilliseconds(100), timeout.Token);
            Assert.False(firstTun.TryReadOutbound(out _));
            Assert.False(secondTun.TryReadOutbound(out _));
            Assert.Equal(deliveredBefore, harness.Server.Statistics.PacketsToClients);
            await first.CloseAsync(timeout.Token);
        }
    }
    private static async Task AssertAdmissionRejectedAsync(L3ServerHarness harness, string token, CancellationToken cancellationToken)
    {
        await using var session = new L3QuicClientSession(harness.ClientOptions(token: token));
        L3QuicException error = await Assert.ThrowsAsync<L3QuicException>(() => session.StartAsync(cancellationToken));
        Assert.Equal(L3QuicFailureKind.AuthenticationRejected, error.Kind);
        Assert.Equal(L3CloseCodes.AuthenticationRejected, error.CloseCode);
        Assert.NotEqual(L3QuicClientState.Active, session.State);
    }

    private static async Task AssertBadControlAsync(L3ServerHarness harness, byte[] frame, CancellationToken cancellationToken)
    {
        await using RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: cancellationToken);
        (MsQuicStream admission, MsQuicStream control, _) = await raw.HandshakeAsync(harness.Token, cancellationToken: cancellationToken);
        using (admission)
        using (control)
        {
            await control.WriteAsync(frame, completeWrites: false, cancellationToken);
            MsQuicException closed = await raw.WaitClosedAsync(TimeSpan.FromSeconds(5), cancellationToken);
            Assert.Equal((long)L3CloseCodes.ProtocolViolation, closed.ApplicationErrorCode);
        }
    }

    private static async Task AssertBadActiveControlAsync(L3ServerHarness harness, Func<MsQuicStream, Task> writeBadFrame, CancellationToken cancellationToken)
    {
        await using RawL3Client raw = await harness.ConnectRawAsync(cancellationToken: cancellationToken);
        (MsQuicStream admission, MsQuicStream control, _) = await raw.HandshakeAsync(harness.Token, cancellationToken: cancellationToken);
        using (admission)
        using (control)
        {
            await writeBadFrame(control);
            MsQuicException closed = await raw.WaitClosedAsync(TimeSpan.FromSeconds(5), cancellationToken);
            Assert.Equal((long)L3CloseCodes.ProtocolViolation, closed.ApplicationErrorCode);
        }
    }
}
