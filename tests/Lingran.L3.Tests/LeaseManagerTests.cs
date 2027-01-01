using System.Net;

namespace Lingran.L3.Tests;

public sealed class LeaseManagerTests
{
    private static readonly TimeSpan S = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan Ms = TimeSpan.FromMilliseconds(1);

    private static L3IpPrefix Prefix(string cidr)
    {
        int slash = cidr.IndexOf('/');
        return new L3IpPrefix(IPAddress.Parse(cidr[..slash]), int.Parse(cidr[(slash + 1)..], System.Globalization.CultureInfo.InvariantCulture));
    }

    private static L3LeaseOptions SmallOptions(byte families = L3AddressFamilies.IPv4, int maxSessions = 1)
    {
        return new L3LeaseOptions
        {
            EnabledFamilies = families,
            Ipv4Pool = Prefix("10.0.0.0/30"),
            Ipv4Gateway = IPAddress.Parse("10.0.0.1"),
            Ipv6Pool = Prefix("fd00::/126"),
            Ipv6Gateway = IPAddress.Parse("fd00::1"),
            MaxSessions = maxSessions,
            Mtu = 1500,
            TtlSeconds = 60,
            ReservationTimeout = TimeSpan.FromSeconds(10),
        };
    }

    private static bool Reserve(L3LeaseManager manager, byte families, TimeSpan now, out L3LeaseSnapshot offer)
    {
        Assert.True(manager.TryReserve(families, 1500, now, out L3LeaseSnapshot? snapshot, out L3LeaseError error), error.ToString());
        Assert.Equal(L3LeaseError.None, error);
        offer = snapshot!.Value;
        return true;
    }

    private static void Activate(L3LeaseManager manager, L3LeaseSnapshot offer, TimeSpan now)
    {
        Assert.True(manager.TryConfirm(offer.LeaseId, now, out L3LeaseSnapshot? confirmed, out L3LeaseError error), error.ToString());
        Assert.Equal(L3LeaseError.None, error);
        Assert.Equal(L3LeaseState.Active, confirmed!.Value.State);
    }

    [Fact]
    public void Dual_stack_reserve_confirm_renew_roundtrip_and_offer_codec()
    {
        L3LeaseManager manager = new(L3LeaseOptions.CreateDefault());
        Assert.True(manager.TryReserve(3, 1500, Ms * 0, out L3LeaseSnapshot? offer, out L3LeaseError error));
        Assert.Equal(L3LeaseError.None, error);
        Assert.NotNull(offer);
        L3LeaseSnapshot first = offer!.Value;
        Assert.Equal((ulong)1, first.LeaseId);
        Assert.Equal(L3LeaseState.Reserved, first.State);
        Assert.Equal(3, first.FamilyMask);
        Assert.Equal(1500, first.Mtu);
        Assert.Equal(60, first.TtlSeconds);
        Assert.Equal(IPAddress.Parse("100.64.10.2"), first.Ipv4Address);
        Assert.Equal(IPAddress.Parse("fd00:10::2"), first.Ipv6Address);
        Assert.Equal(Ms * 0, first.CreatedAt);
        Assert.Equal(TimeSpan.FromSeconds(10), first.ExpiresAt);
        Assert.Equal(1, manager.ReservedCount);
        Assert.Equal(0, manager.ActiveCount);
        Assert.Equal(1, manager.SessionCount);
        Assert.Equal(1, manager.LeaseCount);

        L3Offer controlOffer = new(first.LeaseId, first.TtlSeconds, first.FamilyMask, first.Mtu, first.Ipv4Address, first.Ipv6Address);
        byte[] encoded = L3ControlCodec.Encode(controlOffer);
        Assert.Equal("010200220000000000000001003c030005dc64400a02fd000010000000000000000000000002", TestHex.Text(encoded));
        Assert.True(L3ControlCodec.TryDecode(encoded, out L3ControlMessage? decoded, out L3ProtocolError codecError));
        Assert.Equal(L3ProtocolError.None, codecError);
        Assert.Equal(controlOffer, decoded);

        Reserve(manager, 3, Ms * 10, out L3LeaseSnapshot second);
        Assert.Equal((ulong)2, second.LeaseId);
        Assert.Equal(IPAddress.Parse("100.64.10.3"), second.Ipv4Address);
        Assert.Equal(IPAddress.Parse("fd00:10::3"), second.Ipv6Address);

        Assert.True(manager.TryConfirm(1, S * 5, out L3LeaseSnapshot? confirmed, out error));
        Assert.Equal(L3LeaseError.None, error);
        Assert.Equal(L3LeaseState.Active, confirmed!.Value.State);
        Assert.Equal(TimeSpan.FromSeconds(65), confirmed.Value.ExpiresAt);
        Assert.Equal(1, manager.ActiveCount);
        Assert.Equal(1, manager.ReservedCount);
        Assert.False(manager.TryConfirm(1, S * 6, out _, out L3LeaseError stateError));
        Assert.Equal(L3LeaseError.InvalidState, stateError);
        Assert.False(manager.TryRenew(2, S * 6, out _, out L3LeaseError reservedRenew));
        Assert.Equal(L3LeaseError.InvalidState, reservedRenew);

        Assert.True(manager.TryRenew(1, TimeSpan.FromSeconds(61), out L3LeaseSnapshot? renewed, out error));
        Assert.Equal(L3LeaseError.None, error);
        Assert.Equal(TimeSpan.FromSeconds(121), renewed!.Value.ExpiresAt);
        Assert.Equal(L3LeaseState.Active, renewed.Value.State);
        Assert.True(manager.TryFindActiveByAddress(IPAddress.Parse("100.64.10.2"), out ulong activeId));
        Assert.Equal((ulong)1, activeId);
        Assert.True(manager.TryFindActiveByAddress(IPAddress.Parse("fd00:10::2"), out activeId));
        Assert.Equal((ulong)1, activeId);
        Assert.False(manager.TryFindActiveByAddress(IPAddress.Parse("100.64.10.3"), out _));
        Assert.False(manager.TryFindActiveByAddress(IPAddress.Parse("100.64.10.254"), out _));
        Assert.True(manager.TryGetLease(2, out L3LeaseSnapshot? stillReserved));
        Assert.Equal(L3LeaseState.Reserved, stillReserved!.Value.State);
    }

    [Fact]
    public void Family_selection_mtu_uniformity_and_capacity()
    {
        L3LeaseManager manager = new(L3LeaseOptions.CreateDefault());
        Reserve(manager, 1, Ms * 0, out L3LeaseSnapshot onlyV4);
        Assert.Equal(1, onlyV4.FamilyMask);
        Assert.Equal(IPAddress.Parse("100.64.10.2"), onlyV4.Ipv4Address);
        Assert.Equal(IPAddress.IPv6Any, onlyV4.Ipv6Address);
        L3Offer offerV4 = new(onlyV4.LeaseId, onlyV4.TtlSeconds, onlyV4.FamilyMask, onlyV4.Mtu, onlyV4.Ipv4Address, onlyV4.Ipv6Address);
        Assert.Equal(offerV4, L3ControlCodec.TryDecode(L3ControlCodec.Encode(offerV4), out L3ControlMessage? decodedV4, out _) ? decodedV4 : null);

        L3LeaseOptions v4OnlyOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.IPv4, 2);
        L3LeaseManager v4Only = new(v4OnlyOptions);
        Reserve(v4Only, 1, Ms * 0, out _);
        Assert.False(v4Only.TryReserve(2, 1500, Ms * 0, out L3LeaseSnapshot? rejected, out L3LeaseError familyError));
        Assert.Null(rejected);
        Assert.Equal(L3LeaseError.FamilyUnavailable, familyError);
        Assert.Equal(L3CloseCodes.TunnelUnavailable, familyError.ToCloseCode());
        Assert.Equal(L3ErrorCodes.FamilyUnavailable, familyError.ToErrorMessageCode());
        foreach (byte mask in new byte[] { 0, 3, 4, 0x80 })
        {
            Assert.False(v4Only.TryReserve(mask, 1500, Ms * 0, out _, out L3LeaseError error), mask.ToString());
            Assert.Equal(L3LeaseError.FamilyUnavailable, error);
        }

        L3LeaseOptions mtu1400Options = L3LeaseOptions.CreateDefault() with { Mtu = 1400 };
        L3LeaseManager mtu1400 = new(mtu1400Options);
        Assert.False(mtu1400.TryReserve(1, 1279, Ms * 0, out _, out L3LeaseError lowMtu));
        Assert.Equal(L3LeaseError.MtuRejected, lowMtu);
        Assert.Equal(L3CloseCodes.TunnelUnavailable, lowMtu.ToCloseCode());
        Assert.Equal(L3ErrorCodes.MtuRejected, lowMtu.ToErrorMessageCode());
        Assert.False(mtu1400.TryReserve(1, 1401, Ms * 0, out _, out L3LeaseError highMtu));
        Assert.Equal(L3LeaseError.MtuRejected, highMtu);
        Assert.True(mtu1400.TryReserve(1, 1280, Ms * 0, out L3LeaseSnapshot? acceptedLow, out L3LeaseError none));
        Assert.Equal(L3LeaseError.None, none);
        Assert.Equal(1280, acceptedLow!.Value.Mtu);
        Assert.True(mtu1400.TryConfirm(acceptedLow.Value.LeaseId, Ms * 1, out L3LeaseSnapshot? confirmedLow, out _));
        Assert.Equal(1280, confirmedLow!.Value.Mtu);
        Assert.True(mtu1400.TryReserve(1, 1400, Ms * 0, out L3LeaseSnapshot? acceptedHigh, out _));
        Assert.Equal(1400, acceptedHigh!.Value.Mtu);
        L3LeaseManager default1500 = new(L3LeaseOptions.CreateDefault());
        Assert.True(default1500.TryReserve(1, 1400, Ms * 0, out L3LeaseSnapshot? acceptedBelowMaximum, out _));
        Assert.Equal(1400, acceptedBelowMaximum!.Value.Mtu);
        Assert.True(default1500.TryReserve(1, 1500, Ms * 0, out L3LeaseSnapshot? acceptedMaximum, out _));
        Assert.Equal(1500, acceptedMaximum!.Value.Mtu);
        Assert.False(mtu1400.TryReserve(1, 1401, Ms * 0, out _, out _));
        Assert.False(mtu1400.TryReserve(1, 0, Ms * 0, out _, out L3LeaseError zeroMtu));
        Assert.Equal(L3LeaseError.MtuRejected, zeroMtu);

        L3LeaseManager two = new(L3LeaseOptions.CreateDefault(maxSessions: 2));
        Reserve(two, 3, Ms * 0, out L3LeaseSnapshot a);
        Reserve(two, 3, Ms * 0, out L3LeaseSnapshot b);
        Assert.False(two.TryReserve(3, 1500, Ms * 0, out L3LeaseSnapshot? third, out L3LeaseError capacity));
        Assert.Null(third);
        Assert.Equal(L3LeaseError.CapacityExceeded, capacity);
        Assert.Equal(L3CloseCodes.CapacityExceeded, capacity.ToCloseCode());
        Assert.Equal((ushort)0, capacity.ToErrorMessageCode());
        Assert.True(two.TryCancelReservation(a.LeaseId, out _));
        Reserve(two, 3, Ms * 1, out L3LeaseSnapshot c);
        Assert.Equal((ulong)3, c.LeaseId);
        Assert.Equal(a.Ipv4Address, c.Ipv4Address);
        Assert.Equal(a.Ipv6Address, c.Ipv6Address);
        Assert.NotEqual(b.LeaseId, c.LeaseId);
    }

    [Fact]
    public void Reservation_timeout_cancel_and_collect_expired()
    {
        L3LeaseManager manager = new(L3LeaseOptions.CreateDefault());
        Reserve(manager, 1, TimeSpan.Zero, out L3LeaseSnapshot r1);
        Reserve(manager, 1, S, out L3LeaseSnapshot r2);
        Reserve(manager, 1, S, out L3LeaseSnapshot r3);
        Activate(manager, r3, S);
        L3LeaseExpiryResult before = manager.CollectExpired(TimeSpan.FromMilliseconds(9999));
        Assert.Empty(before.ReservationExpired);
        Assert.Empty(before.ActiveExpired);
        L3LeaseExpiryResult atTen = manager.CollectExpired(TimeSpan.FromSeconds(10));
        Assert.Equal(new ulong[] { r1.LeaseId }, atTen.ReservationExpired.ToArray());
        Assert.Empty(atTen.ActiveExpired);
        Assert.False(manager.TryGetLease(r1.LeaseId, out _));
        Assert.Equal(2, manager.LeaseCount);
        Assert.False(manager.TryConfirm(r1.LeaseId, TimeSpan.FromSeconds(10), out _, out L3LeaseError gone));
        Assert.Equal(L3LeaseError.LeaseNotFound, gone);

        Assert.True(manager.TryCancelReservation(r2.LeaseId, out L3LeaseError cancelError));
        Assert.Equal(L3LeaseError.None, cancelError);
        Assert.False(manager.TryCancelReservation(r2.LeaseId, out L3LeaseError cancelAgain));
        Assert.Equal(L3LeaseError.LeaseNotFound, cancelAgain);
        Assert.False(manager.TryCancelReservation(r3.LeaseId, out L3LeaseError cancelActive));
        Assert.Equal(L3LeaseError.InvalidState, cancelActive);
        Assert.Equal(1, manager.LeaseCount);

        Reserve(manager, 1, TimeSpan.FromSeconds(20), out L3LeaseSnapshot r4);
        Assert.Equal(TimeSpan.FromSeconds(30), r4.ExpiresAt);
        Assert.False(manager.TryConfirm(r4.LeaseId, TimeSpan.FromSeconds(30), out _, out L3LeaseError expired));
        Assert.Equal(L3LeaseError.ReservationExpired, expired);
        Assert.Equal(L3CloseCodes.TunnelUnavailable, expired.ToCloseCode());
        Assert.False(manager.TryGetLease(r4.LeaseId, out _));

        Reserve(manager, 1, TimeSpan.FromSeconds(40), out L3LeaseSnapshot r5);
        Assert.True(manager.TryConfirm(r5.LeaseId, TimeSpan.FromMilliseconds(49999), out L3LeaseSnapshot? confirmed, out L3LeaseError ok));
        Assert.Equal(L3LeaseError.None, ok);
        Assert.Equal(L3LeaseState.Active, confirmed!.Value.State);
    }

    [Fact]
    public void Active_expiry_moves_to_revoking_and_address_requires_cleanup_before_reuse()
    {
        L3LeaseManager manager = new(SmallOptions(L3AddressFamilies.IPv4, 1));
        Reserve(manager, 1, TimeSpan.Zero, out L3LeaseSnapshot lease);
        Assert.Equal(IPAddress.Parse("10.0.0.2"), lease.Ipv4Address);
        Activate(manager, lease, TimeSpan.Zero);
        L3LeaseExpiryResult expired = manager.CollectExpired(TimeSpan.FromSeconds(60));
        Assert.Equal(new ulong[] { lease.LeaseId }, expired.ActiveExpired.ToArray());
        // The first call already moved the lease to REVOKING; a second call must not report it again.
        Assert.Empty(manager.CollectExpired(TimeSpan.FromSeconds(60)).ActiveExpired);
        Assert.Equal(L3LeaseState.Revoking, manager.TryGetLease(lease.LeaseId, out L3LeaseSnapshot? revoking) ? revoking!.Value.State : L3LeaseState.Active);
        Assert.Equal(0, manager.ActiveCount);
        Assert.False(manager.TryFindActiveByAddress(lease.Ipv4Address, out _));
        Assert.False(manager.TryReserve(1, 1500, TimeSpan.FromSeconds(60), out _, out L3LeaseError capacity));
        Assert.Equal(L3LeaseError.CapacityExceeded, capacity);
        Assert.True(manager.TryBeginFlush(lease.LeaseId, out L3LeaseError flushError));
        Assert.Equal(L3LeaseError.None, flushError);
        Assert.False(manager.TryReserve(1, 1500, TimeSpan.FromSeconds(60), out _, out L3LeaseError stillFlushing));
        Assert.Equal(L3LeaseError.CapacityExceeded, stillFlushing);
        Assert.True(manager.TryCompleteFlush(lease.LeaseId, cleanupSucceeded: false, out L3LeaseError quarantineError));
        Assert.Equal(L3LeaseError.None, quarantineError);
        Assert.Equal(1, manager.QuarantinedCount);
        Assert.Equal(0, manager.SessionCount);
        Assert.Equal(1, manager.LeaseCount);
        Assert.False(manager.TryReserve(1, 1500, TimeSpan.FromSeconds(61), out _, out L3LeaseError exhausted));
        Assert.Equal(L3LeaseError.AddressPoolExhausted, exhausted);
        Assert.Equal((ushort)0, exhausted.ToErrorMessageCode());
        Assert.Equal(L3CloseCodes.CapacityExceeded, exhausted.ToCloseCode());
        Assert.False(manager.TryClearQuarantine(999, out L3LeaseError notFound));
        Assert.Equal(L3LeaseError.LeaseNotFound, notFound);
        Assert.True(manager.TryClearQuarantine(lease.LeaseId, out L3LeaseError clearError));
        Assert.Equal(L3LeaseError.None, clearError);
        Reserve(manager, 1, TimeSpan.FromSeconds(62), out L3LeaseSnapshot reused);
        Assert.Equal((ulong)2, reused.LeaseId);
        Assert.Equal(lease.Ipv4Address, reused.Ipv4Address);
    }

    [Fact]
    public void Active_expiry_via_renew_and_successful_release_reuses_address()
    {
        L3LeaseManager manager = new(SmallOptions(L3AddressFamilies.IPv4, 1));
        Reserve(manager, 1, TimeSpan.Zero, out L3LeaseSnapshot lease);
        Activate(manager, lease, TimeSpan.Zero);
        Assert.False(manager.TryRenew(lease.LeaseId, TimeSpan.FromSeconds(60), out L3LeaseSnapshot? renewed, out L3LeaseError expired));
        Assert.Null(renewed);
        Assert.Equal(L3LeaseError.LeaseExpired, expired);
        Assert.Equal(L3CloseCodes.LeaseExpired, expired.ToCloseCode());
        Assert.Equal(L3LeaseState.Revoking, manager.TryGetLease(lease.LeaseId, out L3LeaseSnapshot? revoking) ? revoking!.Value.State : L3LeaseState.Active);
        Assert.False(manager.TryRenew(lease.LeaseId, TimeSpan.FromSeconds(61), out _, out L3LeaseError invalid));
        Assert.Equal(L3LeaseError.InvalidState, invalid);
        Assert.True(manager.TryBeginFlush(lease.LeaseId, out _));
        Assert.True(manager.TryCompleteFlush(lease.LeaseId, cleanupSucceeded: true, out _));
        Assert.False(manager.TryGetLease(lease.LeaseId, out _));
        Assert.Equal(0, manager.LeaseCount);
        Reserve(manager, 1, TimeSpan.FromSeconds(62), out L3LeaseSnapshot reused);
        Assert.Equal((ulong)2, reused.LeaseId);
        Assert.Equal(lease.Ipv4Address, reused.Ipv4Address);

        Activate(manager, reused, TimeSpan.FromSeconds(62));
        Assert.True(manager.TryBeginRevoke(reused.LeaseId, out L3LeaseError revokeError));
        Assert.Equal(L3LeaseError.None, revokeError);
        Assert.Equal(L3LeaseState.Revoking, manager.TryGetLease(reused.LeaseId, out L3LeaseSnapshot? explicitRevoke) ? explicitRevoke!.Value.State : L3LeaseState.Active);
        Assert.True(manager.TryBeginFlush(reused.LeaseId, out _));
        Assert.True(manager.TryCompleteFlush(reused.LeaseId, cleanupSucceeded: true, out _));
        Reserve(manager, 1, TimeSpan.FromSeconds(63), out L3LeaseSnapshot third);
        Assert.Equal(reused.Ipv4Address, third.Ipv4Address);
    }

    [Fact]
    public void Invalid_state_transitions_and_missing_leases_are_rejected()
    {
        L3LeaseManager manager = new(L3LeaseOptions.CreateDefault());
        Reserve(manager, 1, Ms * 0, out L3LeaseSnapshot reserved);
        Assert.False(manager.TryBeginRevoke(reserved.LeaseId, out L3LeaseError e), "revoke reserved");
        Assert.Equal(L3LeaseError.InvalidState, e);
        Assert.False(manager.TryBeginFlush(reserved.LeaseId, out e), "flush reserved");
        Assert.Equal(L3LeaseError.InvalidState, e);
        Assert.False(manager.TryCompleteFlush(reserved.LeaseId, true, out e), "complete reserved");
        Assert.Equal(L3LeaseError.InvalidState, e);
        Assert.False(manager.TryClearQuarantine(reserved.LeaseId, out e), "clear quarantine reserved");
        Assert.Equal(L3LeaseError.InvalidState, e);
        Assert.False(manager.TryRenew(reserved.LeaseId, Ms * 0, out _, out e), "renew reserved");
        Assert.Equal(L3LeaseError.InvalidState, e);
        Assert.True(manager.TryCancelReservation(reserved.LeaseId, out _));
        Assert.False(manager.TryGetLease(reserved.LeaseId, out _));
        Assert.False(manager.TryConfirm(reserved.LeaseId, Ms * 0, out _, out e));
        Assert.Equal(L3LeaseError.LeaseNotFound, e);
        Assert.False(manager.TryRenew(999, Ms * 0, out _, out e));
        Assert.Equal(L3LeaseError.LeaseNotFound, e);
        Assert.False(manager.TryBeginRevoke(999, out e));
        Assert.Equal(L3LeaseError.LeaseNotFound, e);
        Assert.False(manager.TryBeginFlush(999, out e));
        Assert.Equal(L3LeaseError.LeaseNotFound, e);
        Assert.False(manager.TryCompleteFlush(999, true, out e));
        Assert.Equal(L3LeaseError.LeaseNotFound, e);
        Assert.False(manager.TryClearQuarantine(999, out e));
        Assert.Equal(L3LeaseError.LeaseNotFound, e);
        Assert.False(manager.TryCancelReservation(999, out e));
        Assert.Equal(L3LeaseError.LeaseNotFound, e);
        Assert.False(manager.TryConfirm(999, Ms * 0, out _, out e));
        Assert.Equal(L3LeaseError.LeaseNotFound, e);

        Reserve(manager, 1, Ms * 0, out L3LeaseSnapshot active);
        Activate(manager, active, Ms * 0);
        Assert.False(manager.TryCancelReservation(active.LeaseId, out e), "cancel active");
        Assert.Equal(L3LeaseError.InvalidState, e);
        Assert.False(manager.TryBeginFlush(active.LeaseId, out e), "flush active");
        Assert.Equal(L3LeaseError.InvalidState, e);
        Assert.True(manager.TryBeginRevoke(active.LeaseId, out _));
        Assert.False(manager.TryBeginRevoke(active.LeaseId, out e), "revoke revoking");
        Assert.Equal(L3LeaseError.InvalidState, e);
        Assert.False(manager.TryRenew(active.LeaseId, Ms * 0, out _, out e), "renew revoking");
        Assert.Equal(L3LeaseError.InvalidState, e);
        Assert.True(manager.TryBeginFlush(active.LeaseId, out _));
        Assert.False(manager.TryBeginFlush(active.LeaseId, out e), "flush flushing");
        Assert.Equal(L3LeaseError.InvalidState, e);
        Assert.False(manager.TryBeginRevoke(active.LeaseId, out e), "revoke flushing");
        Assert.Equal(L3LeaseError.InvalidState, e);
        Assert.True(manager.TryCompleteFlush(active.LeaseId, true, out _));
        Assert.False(manager.TryCompleteFlush(active.LeaseId, true, out e), "complete free");
        Assert.Equal(L3LeaseError.LeaseNotFound, e);
    }

    [Fact]
    public void Ttl_extremes_and_negative_time_inputs()
    {
        L3LeaseManager maxTtl = new(L3LeaseOptions.CreateDefault() with { TtlSeconds = 300 });
        Reserve(maxTtl, 1, TimeSpan.Zero, out L3LeaseSnapshot offer);
        Assert.Equal(300, offer.TtlSeconds);
        Activate(maxTtl, offer, TimeSpan.Zero);
        Assert.False(maxTtl.TryRenew(offer.LeaseId, TimeSpan.FromSeconds(300), out _, out L3LeaseError expired));
        Assert.Equal(L3LeaseError.LeaseExpired, expired);

        L3LeaseManager minTtl = new(L3LeaseOptions.CreateDefault() with { TtlSeconds = 1 });
        Reserve(minTtl, 1, TimeSpan.Zero, out L3LeaseSnapshot shortOffer);
        Assert.Equal(1, shortOffer.TtlSeconds);
        Activate(minTtl, shortOffer, TimeSpan.Zero);
        Assert.True(minTtl.TryRenew(shortOffer.LeaseId, Ms * 999, out L3LeaseSnapshot? stillValid, out L3LeaseError none));
        Assert.Equal(L3LeaseError.None, none);
        Assert.Equal(TimeSpan.FromMilliseconds(1999), stillValid!.Value.ExpiresAt);

        L3LeaseManager manager = new(L3LeaseOptions.CreateDefault());
        Assert.Throws<ArgumentOutOfRangeException>(() => manager.TryReserve(1, 1500, Ms * -1, out _, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => manager.TryConfirm(1, Ms * -1, out _, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => manager.TryRenew(1, Ms * -1, out _, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => manager.CollectExpired(Ms * -1));
    }

    [Fact]
    public void Configuration_validation_fails_closed()
    {
        L3LeaseOptions[] invalid =
        [
            L3LeaseOptions.CreateDefault() with { EnabledFamilies = 0 },
            L3LeaseOptions.CreateDefault() with { EnabledFamilies = 0x04 },
            L3LeaseOptions.CreateDefault() with { MaxSessions = 0 },
            L3LeaseOptions.CreateDefault() with { MaxSessions = 33 },
            L3LeaseOptions.CreateDefault() with { Mtu = 1279 },
            L3LeaseOptions.CreateDefault() with { Mtu = 1501 },
            L3LeaseOptions.CreateDefault() with { TtlSeconds = 0 },
            L3LeaseOptions.CreateDefault() with { TtlSeconds = 301 },
            L3LeaseOptions.CreateDefault() with { ReservationTimeout = TimeSpan.Zero },
            L3LeaseOptions.CreateDefault() with { ReservationTimeout = TimeSpan.FromSeconds(9) },
            L3LeaseOptions.CreateDefault() with { ReservationTimeout = TimeSpan.FromSeconds(11) },
            L3LeaseOptions.CreateDefault() with { ReservationTimeout = TimeSpan.FromSeconds(301) },
            L3LeaseOptions.CreateDefault() with { Ipv4Pool = null },
            L3LeaseOptions.CreateDefault() with { Ipv4Gateway = null },
            L3LeaseOptions.CreateDefault() with { Ipv4Gateway = IPAddress.Parse("fd00::1") },
            L3LeaseOptions.CreateDefault() with { Ipv4Gateway = IPAddress.Parse("100.64.11.1") },
            L3LeaseOptions.CreateDefault() with { Ipv4Gateway = IPAddress.Parse("100.64.10.0") },
            L3LeaseOptions.CreateDefault() with { Ipv4Gateway = IPAddress.Parse("100.64.10.255") },
            L3LeaseOptions.CreateDefault() with { Ipv4Pool = Prefix("100.64.11.0/24"), Ipv4Gateway = IPAddress.Parse("100.64.10.1") },
            L3LeaseOptions.CreateDefault() with { Ipv4Pool = Prefix("100.64.10.0/31"), Ipv4Gateway = IPAddress.Parse("100.64.10.1") },
            L3LeaseOptions.CreateDefault() with { Ipv4Pool = Prefix("224.0.0.0/8"), Ipv4Gateway = IPAddress.Parse("224.0.0.1") },
            SmallOptions(L3AddressFamilies.IPv4, 2),
            L3LeaseOptions.CreateDefault() with { Ipv6Pool = null },
            L3LeaseOptions.CreateDefault() with { Ipv6Gateway = null },
            L3LeaseOptions.CreateDefault() with { Ipv6Gateway = IPAddress.Parse("100.64.10.1") },
            L3LeaseOptions.CreateDefault() with { Ipv6Gateway = IPAddress.Parse("fd00:11::1") },
            L3LeaseOptions.CreateDefault() with { Ipv6Gateway = IPAddress.Parse("fd00:10::") },
            L3LeaseOptions.CreateDefault() with { Ipv6Pool = Prefix("fd00:10::/127") },
            L3LeaseOptions.CreateDefault() with { Ipv6Pool = Prefix("fd00::/15"), Ipv6Gateway = IPAddress.Parse("fd00:10::1") },
            L3LeaseOptions.CreateDefault() with { Ipv6Pool = Prefix("ff00::/16"), Ipv6Gateway = IPAddress.Parse("ff00::1") },
            SmallOptions(L3AddressFamilies.All, 2) with { MaxSessions = 3 },
        ];
        foreach (L3LeaseOptions options in invalid)
        {
            Assert.ThrowsAny<ArgumentException>(() => new L3LeaseManager(options));
        }

        // Disabled family pools are not validated or required.
        L3LeaseOptions v4OnlyNoV6 = L3LeaseOptions.CreateDefault(L3AddressFamilies.IPv4, 1) with { Ipv6Pool = null, Ipv6Gateway = null };
        L3LeaseManager v4OnlyManager = new(v4OnlyNoV6);
        Reserve(v4OnlyManager, 1, Ms * 0, out _);
        L3LeaseOptions v6OnlyNoV4 = L3LeaseOptions.CreateDefault(L3AddressFamilies.IPv6, 1) with { Ipv4Pool = null, Ipv4Gateway = null };
        L3LeaseManager v6OnlyManager = new(v6OnlyNoV4);
        Reserve(v6OnlyManager, 2, Ms * 0, out L3LeaseSnapshot v6Only);
        Assert.Equal(IPAddress.Any, v6Only.Ipv4Address);
        Assert.Equal(IPAddress.Parse("fd00:10::2"), v6Only.Ipv6Address);
        Assert.Throws<ArgumentNullException>(() => new L3LeaseManager(null!));
    }

    [Fact]
    public void Error_codes_map_to_stable_close_and_error_values()
    {
        (L3LeaseError Error, ushort Close, ushort ErrorCode)[] mappings =
        [
            (L3LeaseError.None, 0, 0),
            (L3LeaseError.LeaseNotFound, 0, L3ErrorCodes.LeaseNotFound),
            (L3LeaseError.InvalidState, 0, L3ErrorCodes.LeaseStateInvalid),
            (L3LeaseError.AddressPoolExhausted, L3CloseCodes.CapacityExceeded, 0),
            (L3LeaseError.MtuRejected, L3CloseCodes.TunnelUnavailable, L3ErrorCodes.MtuRejected),
            (L3LeaseError.FamilyUnavailable, L3CloseCodes.TunnelUnavailable, L3ErrorCodes.FamilyUnavailable),
            (L3LeaseError.CapacityExceeded, L3CloseCodes.CapacityExceeded, 0),
            (L3LeaseError.LeaseIdExhausted, L3CloseCodes.CapacityExceeded, 0),
            (L3LeaseError.LeaseExpired, L3CloseCodes.LeaseExpired, 0),
            (L3LeaseError.ReservationExpired, L3CloseCodes.TunnelUnavailable, 0),
        ];
        foreach ((L3LeaseError error, ushort close, ushort code) in mappings)
        {
            Assert.Equal(close, error.ToCloseCode());
            Assert.Equal(code, error.ToErrorMessageCode());
            if (code != 0)
            {
                Assert.True(L3ErrorCodes.IsKnown(code));
                L3Error frame = new(code);
                Assert.Equal(frame, L3ControlCodec.TryDecode(L3ControlCodec.Encode(frame), out L3ControlMessage? decoded, out _) ? decoded : null);
            }
        }
    }

    [Fact]
    public void GetLeaseSnapshots_enumerates_active_and_reserved_leases_beyond_id_sixty_four()
    {
        var options = new L3LeaseOptions
        {
            EnabledFamilies = L3AddressFamilies.IPv4,
            Ipv4Pool = Prefix("10.10.0.0/24"),
            Ipv4Gateway = IPAddress.Parse("10.10.0.1"),
            Ipv6Pool = null,
            Ipv6Gateway = null,
            MaxSessions = 2,
            Mtu = 1500,
            TtlSeconds = 60,
            ReservationTimeout = TimeSpan.FromSeconds(10),
        };
        L3LeaseManager manager = new(options);
        for (ulong expectedId = 1; expectedId <= 70; expectedId++)
        {
            Reserve(manager, L3AddressFamilies.IPv4, TimeSpan.Zero, out L3LeaseSnapshot offer);
            Assert.Equal(expectedId, offer.LeaseId);
            Activate(manager, offer, TimeSpan.Zero);
            Assert.True(manager.TryBeginRevoke(offer.LeaseId, out _));
            Assert.True(manager.TryBeginFlush(offer.LeaseId, out _));
            Assert.True(manager.TryCompleteFlush(offer.LeaseId, cleanupSucceeded: true, out _));
        }
        Reserve(manager, L3AddressFamilies.IPv4, TimeSpan.Zero, out L3LeaseSnapshot lease71);
        Activate(manager, lease71, TimeSpan.Zero);
        Reserve(manager, L3AddressFamilies.IPv4, TimeSpan.Zero, out L3LeaseSnapshot lease72);
        Assert.Equal(71UL, lease71.LeaseId);
        Assert.Equal(72UL, lease72.LeaseId);

        IReadOnlyList<L3LeaseSnapshot> snapshots = manager.GetLeaseSnapshots();
        Assert.Equal(new ulong[] { 71, 72 }, snapshots.Select(static snapshot => snapshot.LeaseId).ToArray());
        Assert.Equal(L3LeaseState.Active, snapshots[0].State);
        Assert.Equal(lease71.Ipv4Address, snapshots[0].Ipv4Address);
        Assert.Equal(L3LeaseState.Reserved, snapshots[1].State);
        Assert.Equal(lease72.Ipv4Address, snapshots[1].Ipv4Address);
    }
}
