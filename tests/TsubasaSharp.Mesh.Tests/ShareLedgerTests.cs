using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.Mesh.Tests;

public class ShareLedgerTests
{
    private static readonly MeshShareTarget Port8096 = MeshShareTarget.ForPort(8096);
    private static readonly MeshShareTarget DnsUdp53 = MeshShareTarget.ForPort(53, MeshShareTransport.Udp);
    private static readonly MeshShareTarget NasWeb = MeshShareTarget.ForAddress(Fixtures.Addr(192, 168, 1, 20), 80);

    private static byte[] Secret(byte fill)
    {
        var secret = new byte[MeshFormat.SecretSize];
        Array.Fill(secret, fill);
        return secret;
    }

    private static string EncodeSharePayload(byte version, byte[] secret, byte[] grantBytes)
    {
        var writer = new MeshWriter(1 + secret.Length + grantBytes.Length);
        writer.U8(version);
        writer.Bytes(secret);
        writer.Bytes(grantBytes);
        return MeshTokenText.Encode(MeshFormat.ShareTokenPrefix, writer.ToArray());
    }

    [Fact]
    public void ShareGrant_TargetValidation_Lifetime_Relays_AndStrictDecode()
    {
        using var owner = Fixtures.Owner(0x41);
        using var grantor = Fixtures.Node(0x42);
        using var guest = MeshShareKeys.DeriveGuestIdentity(Secret(0xB1));
        var relay1 = Fixtures.Node(0x43).NodeId;
        var relay2 = Fixtures.Node(0x44).NodeId;

        foreach (var target in new[] { Port8096, DnsUdp53, NasWeb, MeshShareTarget.ForExit() })
        {
            var grant = Fixtures.ShareGrant(owner, grantor, guest, target, serial: 1000, expires: 4600,
                relays: new[] { relay1, relay2 }, extensions: new byte[] { 0xCA, 0xFE });
            Assert.True(MeshShareGrantCodec.VerifySignature(grant));
            byte[] encoded = MeshShareGrantCodec.Encode(grant);
            var decoded = MeshShareGrantCodec.Decode(encoded);
            Assert.Equal(encoded, MeshShareGrantCodec.Encode(decoded));
            Assert.Equal(grant.Id(), decoded.Id());
            Assert.Equal(target, decoded.Target);
            Assert.Equal(grant.Relays, decoded.Relays);
            Assert.Equal(grant.Extensions, decoded.Extensions);
            Assert.Equal(grant.GuestNodeId, decoded.GuestNodeId);
            Assert.Equal(grant.GrantorNodeId, decoded.GrantorNodeId);
            Assert.True(MeshShareGrantCodec.VerifySignature(decoded));
        }

        void InvalidTarget(MeshShareTarget target) =>
            Assert.Throws<ArgumentException>(() => Fixtures.ShareGrant(owner, grantor, guest, target));
        InvalidTarget(MeshShareTarget.ForPort(0));
        InvalidTarget(MeshShareTarget.ForPort(80, MeshShareTransport.None));
        InvalidTarget(MeshShareTarget.ForAddress(MeshAddress.Empty, 80));
        InvalidTarget(MeshShareTarget.ForAddress(Fixtures.Addr(10, 0, 0, 1), 0));
        InvalidTarget(MeshShareTarget.ForExit() with { Port = 1 });
        InvalidTarget(MeshShareTarget.ForExit() with { Transport = MeshShareTransport.Tcp });
        InvalidTarget(MeshShareTarget.ForPort(80) with { Address = Fixtures.Addr(1, 2, 3, 4) });
        Assert.Throws<ArgumentException>(() => new MeshAddress(new byte[8]));

        Assert.Throws<ArgumentException>(() => Fixtures.ShareGrant(owner, grantor, guest, Port8096, serial: 1000, expires: 1000));
        Assert.Throws<ArgumentException>(() => Fixtures.ShareGrant(owner, grantor, guest, Port8096, serial: 1000, expires: 1000 + 86_401));
        Assert.Equal(86_400u, Fixtures.ShareGrant(owner, grantor, guest, Port8096, serial: 0, expires: 86_400).ExpiresAt);
        Assert.Throws<ArgumentException>(() => Fixtures.ShareGrant(owner, grantor, guest, Port8096, relays: new[] { relay1, relay2, Fixtures.Node(0x45).NodeId }));
        Assert.Throws<ArgumentException>(() => Fixtures.ShareGrant(owner, grantor, guest, Port8096, relays: new[] { relay1, relay1 }));
        Assert.Throws<ArgumentException>(() => Fixtures.ShareGrant(owner, grantor, guest, Port8096, relays: new[] { NodeId.Zero }));

        var good = Fixtures.ShareGrant(owner, grantor, guest, Port8096, extensions: new byte[] { 1, 2, 3 });
        byte[] bytes = MeshShareGrantCodec.Encode(good);
        Assert.True(MeshShareGrantCodec.TryDecode(bytes[..^1], out var shortGrant));
        Assert.False(MeshShareGrantCodec.VerifySignature(shortGrant!));
        Assert.Throws<MeshFormatException>(() => MeshShareGrantCodec.Decode(bytes[..^70]));
        Assert.Throws<MeshFormatException>(() => MeshShareGrantCodec.Decode(bytes[..100]));
        byte[] wrongVersion = bytes.ToArray();
        wrongVersion[0] = 2;
        Assert.False(MeshShareGrantCodec.TryDecode(wrongVersion, out _));
        byte[] tamperedExtension = bytes.ToArray();
        tamperedExtension[^65] ^= 0x01;
        Assert.True(MeshShareGrantCodec.TryDecode(tamperedExtension, out var tamperedGrant));
        Assert.False(MeshShareGrantCodec.VerifySignature(tamperedGrant!));
        Assert.False(MeshShareGrantCodec.VerifySignature(good with { Target = DnsUdp53 }));
        Assert.False(MeshShareGrantCodec.VerifySignature(good with { GuestNodeId = Fixtures.Node(0x49).NodeId }));
        using var otherOwner = Fixtures.Owner(0x49);
        using var otherGrantor = Fixtures.Node(0x48);
        Assert.Throws<ArgumentException>(() => MeshShareGrantCodec.Sign(good, grantor, otherOwner.PublicKey));
        Assert.Throws<ArgumentException>(() => MeshShareGrantCodec.Sign(good with { Signature = [] }, otherGrantor, owner.PublicKey));
    }

    [Fact]
    public void ShareLedger_AddsValidGrantsOnly_DescribesOnlyOwnUsableGrants()
    {
        using var owner = Fixtures.Owner(0x51);
        using var otherOwner = Fixtures.Owner(0x52);
        using var grantor1 = Fixtures.Node(0x53);
        using var grantor2 = Fixtures.Node(0x54);
        using var guestA = MeshShareKeys.DeriveGuestIdentity(Secret(0xA1));
        using var guestB = MeshShareKeys.DeriveGuestIdentity(Secret(0xA2));
        var portRelay = Fixtures.Node(0x55).NodeId;

        var port = Fixtures.ShareGrant(owner, grantor1, guestA, Port8096, serial: 1000, expires: 4600, relays: new[] { portRelay }, extensions: [7]);
        var exit = Fixtures.ShareGrant(owner, grantor2, guestA, MeshShareTarget.ForExit(), serial: 1000, expires: 4600);
        var udp = Fixtures.ShareGrant(owner, grantor1, guestB, DnsUdp53, serial: 1000, expires: 4600);
        var future = Fixtures.ShareGrant(owner, grantor1, guestA, DnsUdp53, serial: 2000, expires: 4600);
        var expired = Fixtures.ShareGrant(owner, grantor1, guestA, Port8096, serial: 100, expires: 200);
        var foreignOwner = Fixtures.ShareGrant(otherOwner, grantor1, guestA, Port8096, serial: 1000, expires: 4600);
        var forged = port with { GuestNodeId = guestB.NodeId };

        var ledger = new MeshShareLedger(owner.PublicKey);
        Assert.True(ledger.TryAddGrant(port));
        Assert.True(ledger.TryAddGrant(exit));
        Assert.True(ledger.TryAddGrant(udp));
        Assert.True(ledger.TryAddGrant(future));
        Assert.True(ledger.TryAddGrant(expired));
        Assert.True(ledger.TryAddGrant(port));
        Assert.False(ledger.TryAddGrant(forged));
        Assert.False(ledger.TryAddGrant(foreignOwner));
        Assert.False(ledger.TryAddGrant(null!));
        Assert.Equal(5, ledger.GrantCount);
        Assert.Equal(owner.PublicKey, ledger.OwnerPublicKey);

        string portId = MeshShareGrantCodec.Id(port);
        string exitId = MeshShareGrantCodec.Id(exit);
        string udpId = MeshShareGrantCodec.Id(udp);
        string futureId = MeshShareGrantCodec.Id(future);
        string expiredId = MeshShareGrantCodec.Id(expired);
        Assert.Equal(MeshShareGrantState.Active, ledger.GetState(portId, 1500));
        Assert.Equal(MeshShareGrantState.Active, ledger.GetState(portId.ToUpperInvariant(), 1500));
        Assert.Equal(MeshShareGrantState.Pending, ledger.GetState(futureId, 1500));
        Assert.Equal(MeshShareGrantState.Pending, ledger.GetState(portId, 999));
        Assert.Equal(MeshShareGrantState.Active, ledger.GetState(portId, 1000));
        Assert.Equal(MeshShareGrantState.Active, ledger.GetState(portId, 4599));
        Assert.Equal(MeshShareGrantState.Expired, ledger.GetState(portId, 4600));
        Assert.Equal(MeshShareGrantState.Expired, ledger.GetState(expiredId, 1500));
        Assert.Equal(MeshShareGrantState.Unknown, ledger.GetState(new string('0', 64), 1500));
        Assert.Equal(MeshShareGrantState.Unknown, ledger.GetState(null!, 1500));

        var described = ledger.DescribeForGuest(guestA.NodeId, 1500);
        Assert.Equal(2, described.Count);
        Assert.Equal(described.Select(d => d.GrantId).OrderBy(x => x, StringComparer.Ordinal), described.Select(d => d.GrantId));
        Assert.Contains(described, d => d.GrantId == portId && d.SignedBy == grantor1.NodeId && d.Target == Port8096 && d.Relays.SequenceEqual(new[] { portRelay }));
        Assert.Contains(described, d => d.GrantId == exitId && d.SignedBy == grantor2.NodeId && d.Target == MeshShareTarget.ForExit() && d.Relays.Count == 0);
        Assert.DoesNotContain(described, d => d.GrantId == udpId);
        Assert.Equal(3, ledger.DescribeForGuest(guestA.NodeId, 2500).Count);
        Assert.DoesNotContain(ledger.DescribeForGuest(guestA.NodeId, 2500), d => d.GrantId == expiredId);
        var bDesc = ledger.DescribeForGuest(guestB.NodeId, 1500);
        Assert.Single(bDesc);
        Assert.Equal(udpId, bDesc[0].GrantId);
        Assert.Empty(ledger.DescribeForGuest(Fixtures.Node(0x59).NodeId, 1500));
        Assert.Empty(ledger.DescribeForGuest(guestA.NodeId, 4600));
    }

    [Fact]
    public void ShareLedger_Redeem_IsOneUse_AndHonoursTimeWindowWithoutLeakingToWrongGuest()
    {
        using var owner = Fixtures.Owner(0x61);
        using var grantor = Fixtures.Node(0x62);
        using var guest = MeshShareKeys.DeriveGuestIdentity(Secret(0xC1));
        using var stranger = MeshShareKeys.DeriveGuestIdentity(Secret(0xC2));
        var relay1 = Fixtures.Node(0x63).NodeId;
        var relay2 = Fixtures.Node(0x64).NodeId;
        var grant = Fixtures.ShareGrant(owner, grantor, guest, DnsUdp53, serial: 1000, expires: 2000, relays: new[] { relay1, relay2 }, extensions: [1]);
        var other = Fixtures.ShareGrant(owner, grantor, guest, Port8096, serial: 1000, expires: 2000);
        var ledger = new MeshShareLedger(owner.PublicKey);
        Assert.True(ledger.TryAddGrant(grant));
        Assert.True(ledger.TryAddGrant(other));
        string id = MeshShareGrantCodec.Id(grant);
        string otherId = MeshShareGrantCodec.Id(other);

        var pending = ledger.Redeem(id, guest.NodeId, 999);
        Assert.False(pending.Success);
        Assert.Equal(MeshShareFailure.NotYetValid, pending.Failure);
        Assert.Null(pending.Target);
        Assert.Empty(pending.Relays);
        Assert.Null(pending.Grant);
        Assert.Equal(id, pending.GrantId);
        Assert.Equal(MeshShareGrantState.Active, ledger.GetState(id, 1000));
        var expiredAttempt = ledger.Redeem(id, guest.NodeId, 2000);
        Assert.False(expiredAttempt.Success);
        Assert.Equal(MeshShareFailure.Expired, expiredAttempt.Failure);
        Assert.Null(expiredAttempt.Target);
        Assert.Equal(MeshShareGrantState.Expired, ledger.GetState(id, 2000));

        var wrong = ledger.Redeem(id, stranger.NodeId, 1500);
        Assert.False(wrong.Success);
        Assert.Equal(MeshShareFailure.NotForGuest, wrong.Failure);
        Assert.Null(wrong.Target);
        Assert.Null(wrong.Grant);
        Assert.Empty(wrong.Relays);
        Assert.Equal(id, wrong.GrantId);
        Assert.Equal(MeshShareGrantState.Active, ledger.GetState(id, 1500));

        var ok = ledger.Redeem(id, guest.NodeId, 1500);
        Assert.True(ok.Success);
        Assert.Equal(MeshShareFailure.None, ok.Failure);
        Assert.Equal(id, ok.GrantId);
        Assert.Equal(guest.NodeId, ok.GuestNodeId);
        Assert.Equal(DnsUdp53, ok.Target);
        Assert.Equal(new[] { relay1, relay2 }, ok.Relays);
        Assert.Equal(grantor.NodeId, ok.SignedBy);
        Assert.Same(grant, ok.Grant);
        Assert.Equal(MeshShareGrantState.Consumed, ledger.GetState(id, 1500));
        Assert.Equal(MeshShareGrantState.Consumed, ledger.GetState(id.ToUpperInvariant(), 2500));
        var again = ledger.Redeem(id, guest.NodeId, 1600);
        Assert.False(again.Success);
        Assert.Equal(MeshShareFailure.AlreadyUsed, again.Failure);
        Assert.Null(again.Target);
        Assert.Null(again.Grant);
        Assert.Empty(again.Relays);
        Assert.Equal(MeshShareFailure.NotForGuest, ledger.Redeem(id, stranger.NodeId, 1600).Failure);

        Assert.Equal(MeshShareGrantState.Active, ledger.GetState(otherId, 1999));
        var otherOk = ledger.Redeem(otherId, guest.NodeId, 1999);
        Assert.True(otherOk.Success);
        Assert.Equal(Port8096, otherOk.Target);
        Assert.Empty(otherOk.Relays);
        Assert.Equal(MeshShareFailure.UnknownGrant, ledger.Redeem(new string('0', 64), guest.NodeId, 1500).Failure);
        Assert.Equal(MeshShareFailure.UnknownGrant, ledger.Redeem(null!, guest.NodeId, 1500).Failure);
        Assert.Empty(ledger.DescribeForGuest(guest.NodeId, 1500));
    }

    [Fact]
    public void ShareRevocation_RoundTrips_SignatureChecks_AndAppliesBeforeOrAfterGrantOrConsumption()
    {
        using var owner = Fixtures.Owner(0x71);
        using var otherOwner = Fixtures.Owner(0x79);
        using var grantor = Fixtures.Node(0x72);
        using var outsider = Fixtures.Node(0x73);
        using var guest = MeshShareKeys.DeriveGuestIdentity(Secret(0xD1));
        var grant1 = Fixtures.ShareGrant(owner, grantor, guest, Port8096, serial: 1000, expires: 2000);
        var grant2 = Fixtures.ShareGrant(owner, grantor, guest, MeshShareTarget.ForExit(), serial: 1000, expires: 2000);
        string id1 = MeshShareGrantCodec.Id(grant1);
        string id2 = MeshShareGrantCodec.Id(grant2);

        var revocation = MeshShareRevocationCodec.SignForGrant(grant1, grantor, owner.PublicKey, 7);
        Assert.True(MeshShareRevocationCodec.VerifySignature(revocation));
        Assert.False(MeshShareRevocationCodec.VerifySignature(revocation with { Serial = 8 }));
        Assert.False(MeshShareRevocationCodec.VerifySignature(revocation with { GrantId = MeshShareGrantCodec.IdBytes(grant2) }));
        byte[] wire = MeshShareRevocationCodec.Encode(revocation);
        Assert.Equal(165, wire.Length);
        var decoded = MeshShareRevocationCodec.Decode(wire);
        Assert.Equal(revocation.GrantId, decoded.GrantId);
        Assert.Equal(7u, decoded.Serial);
        Assert.Equal(grantor.NodeId, decoded.GrantorNodeId);
        Assert.Equal(grantor.Ed25519PublicKey, decoded.GrantorEd25519PublicKey);
        Assert.Equal(owner.PublicKey, decoded.OwnerPublicKey);
        Assert.Equal(wire, MeshShareRevocationCodec.Encode(decoded));
        Assert.True(MeshShareRevocationCodec.VerifySignature(decoded));
        byte[] badVersion = wire.ToArray();
        badVersion[0] = 2;
        Assert.Throws<MeshFormatException>(() => MeshShareRevocationCodec.Decode(badVersion));
        Assert.Throws<MeshFormatException>(() => MeshShareRevocationCodec.Decode(wire[..^1]));
        Assert.Throws<MeshFormatException>(() => MeshShareRevocationCodec.Decode(wire.Concat(new byte[] { 0 }).ToArray()));
        byte[] tampered = wire.ToArray();
        tampered[^1] ^= 0x80;
        Assert.False(MeshShareRevocationCodec.VerifySignature(MeshShareRevocationCodec.Decode(tampered)));
        Assert.Throws<ArgumentException>(() => MeshShareRevocationCodec.SignForGrant(grant1, outsider, owner.PublicKey, 8));
        Assert.Throws<ArgumentException>(() => MeshShareRevocationCodec.Sign(new MeshShareRevocation { OwnerPublicKey = otherOwner.PublicKey, GrantId = MeshShareGrantCodec.IdBytes(grant1), Serial = 8 }, grantor, owner.PublicKey));

        var ledger = new MeshShareLedger(owner.PublicKey);
        Assert.True(ledger.ApplyRevocation(revocation));
        Assert.Equal(0, ledger.GrantCount);
        Assert.True(ledger.TryAddGrant(grant1));
        Assert.True(ledger.TryAddGrant(grant2));
        Assert.Equal(MeshShareGrantState.Revoked, ledger.GetState(id1, 1500));
        Assert.Equal(MeshShareGrantState.Revoked, ledger.GetState(id1, 2500));
        Assert.Equal(MeshShareGrantState.Active, ledger.GetState(id2, 1500));
        var revoked = ledger.Redeem(id1, guest.NodeId, 1500);
        Assert.False(revoked.Success);
        Assert.Equal(MeshShareFailure.Revoked, revoked.Failure);
        Assert.Null(revoked.Target);
        Assert.Null(revoked.Grant);
        Assert.Equal(MeshShareFailure.NotForGuest, ledger.Redeem(id1, outsider.NodeId, 1500).Failure);
        var desc = ledger.DescribeForGuest(guest.NodeId, 1500);
        Assert.Single(desc);
        Assert.Equal(id2, desc[0].GrantId);

        var forgedByOutsider = MeshShareRevocationCodec.Sign(new MeshShareRevocation { GrantId = MeshShareGrantCodec.IdBytes(grant2), Serial = 1 }, outsider, owner.PublicKey);
        var ledger2 = new MeshShareLedger(owner.PublicKey);
        Assert.True(ledger2.ApplyRevocation(forgedByOutsider));
        Assert.True(ledger2.TryAddGrant(grant2));
        Assert.Equal(MeshShareGrantState.Active, ledger2.GetState(id2, 1500));
        var ledgerForeign = new MeshShareLedger(otherOwner.PublicKey);
        Assert.False(ledgerForeign.ApplyRevocation(revocation));
        Assert.False(ledger2.ApplyRevocation(revocation with { OwnerPublicKey = otherOwner.PublicKey }));

        var ledger3 = new MeshShareLedger(owner.PublicKey);
        Assert.True(ledger3.TryAddGrant(grant2));
        Assert.True(ledger3.Redeem(id2, guest.NodeId, 1500).Success);
        Assert.Equal(MeshShareGrantState.Consumed, ledger3.GetState(id2, 1500));
        Assert.True(ledger3.ApplyRevocation(MeshShareRevocationCodec.SignForGrant(grant2, grantor, owner.PublicKey, 2)));
        Assert.Equal(MeshShareGrantState.Revoked, ledger3.GetState(id2, 1500));
        Assert.Equal(MeshShareFailure.Revoked, ledger3.Redeem(id2, guest.NodeId, 1600).Failure);
        Assert.Equal(MeshShareFailure.Revoked, ledger3.Redeem(id2, guest.NodeId, 2000).Failure);
        Assert.Equal(MeshShareFailure.NotForGuest, ledger3.Redeem(id2, outsider.NodeId, 1600).Failure);
        Assert.Empty(ledger3.DescribeForGuest(guest.NodeId, 1600));
    }

    [Fact]
    public void ShareLine_BindsSecretToGuest_AndRoundTripsThroughLedger()
    {
        using var owner = Fixtures.Owner(0x81);
        using var grantor = Fixtures.Node(0x82);
        byte[] secret = Secret(0xE1);
        using var guest = MeshShareKeys.DeriveGuestIdentity(secret);
        byte[] expectedSeed = SHA256.HashData(Encoding.ASCII.GetBytes("tsubasa share 1|").Concat(secret).ToArray());
        Assert.Equal(expectedSeed, MeshShareKeys.DeriveGuestSeed(secret));
        using var expectedGuest = MeshNodeIdentity.FromSeed(expectedSeed);
        Assert.Equal(expectedGuest.NodeId, guest.NodeId);
        Assert.Equal(expectedGuest.Ed25519PublicKey, guest.Ed25519PublicKey);
        Assert.Equal(expectedGuest.X25519PublicKey, guest.X25519PublicKey);

        var grant = Fixtures.ShareGrant(owner, grantor, guest, NasWeb, serial: 1000, expires: 4600,
            relays: new[] { Fixtures.Node(0x83).NodeId }, extensions: [0xAB, 0xCD]);
        var line = MeshShareLine.Create(grant, secret);
        string text = line.EncodeLine();
        Assert.StartsWith("tsubasa-share:", text, StringComparison.Ordinal);
        Assert.Equal(secret, line.Secret);
        Assert.Equal(grant.Id(), line.Grant.Id());
        Assert.Equal(guest.NodeId, line.GuestNodeId);
        byte[] firstClone = line.Secret;
        firstClone[0] ^= 0xFF;
        Assert.Equal(secret, line.Secret);

        var parsed = MeshShareLine.ParseLine(text);
        Assert.Equal(text, parsed.EncodeLine());
        Assert.Equal(secret, parsed.Secret);
        Assert.Equal(grant.Id(), parsed.Grant.Id());
        Assert.Equal(NasWeb, parsed.Grant.Target);
        Assert.Equal(grant.Relays, parsed.Grant.Relays);
        Assert.Equal(grant.Extensions, parsed.Grant.Extensions);
        Assert.True(MeshShareGrantCodec.VerifySignature(parsed.Grant));

        Assert.DoesNotContain("tsubasa-share:", line.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(secret), line.ToString(), StringComparison.Ordinal);
        string payload = text["tsubasa-share:".Length..];
        var redacted = MeshLogRedaction.Token(text);
        Assert.Equal("tsubasa-share:<redacted>", redacted);
        Assert.DoesNotContain(payload, redacted, StringComparison.Ordinal);
        string desc = MeshLogRedaction.Describe(parsed);
        Assert.DoesNotContain(Convert.ToHexString(secret), desc, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(payload, desc, StringComparison.Ordinal);

        byte[] wrongSecret = Secret(0xE2);
        Assert.Throws<ArgumentException>(() => MeshShareLine.Create(grant, wrongSecret));
        Assert.Throws<ArgumentException>(() => MeshShareLine.Create(grant, new byte[15]));
        Assert.Throws<ArgumentException>(() => MeshShareLine.Create(grant with { Target = DnsUdp53 }, secret));
        byte[] grantBytes = MeshShareGrantCodec.Encode(grant);

        string wrongSecretLine = EncodeSharePayload(1, wrongSecret, grantBytes);
        Assert.Throws<FormatException>(() => MeshShareLine.ParseLine(wrongSecretLine));
        Assert.False(MeshShareLine.TryParseLine(wrongSecretLine, out var bad));
        Assert.Null(bad);
        string wrongVersion = EncodeSharePayload(2, secret, grantBytes);
        Assert.Throws<FormatException>(() => MeshShareLine.ParseLine(wrongVersion));
        Assert.Throws<FormatException>(() => MeshShareLine.ParseLine("tsubasa-join:" + payload));
        Assert.Throws<FormatException>(() => MeshShareLine.ParseLine("tsubasa-share:not base64!"));
        Assert.Throws<FormatException>(() => MeshShareLine.ParseLine("tsubasa-share:"));
        byte[] tamperedGrant = grantBytes.ToArray();
        tamperedGrant[^1] ^= 0x01;
        string tamperedLine = EncodeSharePayload(1, secret, tamperedGrant);
        Assert.Throws<FormatException>(() => MeshShareLine.ParseLine(tamperedLine));
        string truncatedLine = EncodeSharePayload(1, secret, grantBytes[..^70]);
        Assert.Throws<FormatException>(() => MeshShareLine.ParseLine(truncatedLine));
        Assert.Throws<FormatException>(() => MeshShareLine.ParseLine(EncodeSharePayload(1, secret, grantBytes.Concat(new byte[] { 0 }).ToArray())));

        // a parsed line feeds a ledger: pending and consumed/active behave per the grant time window
        var ledger = new MeshShareLedger(owner.PublicKey);
        Assert.True(ledger.TryAddGrant(parsed.Grant));
        Assert.Equal(MeshShareFailure.NotYetValid, ledger.Redeem(parsed.Grant.Id(), parsed.GuestNodeId, 999).Failure);
        var redeemed = ledger.Redeem(parsed.Grant.Id(), parsed.GuestNodeId, 1500);
        Assert.True(redeemed.Success);
        Assert.Equal(NasWeb, redeemed.Target);
        Assert.Equal(MeshShareFailure.AlreadyUsed, ledger.Redeem(parsed.Grant.Id(), parsed.GuestNodeId, 1600).Failure);
    }
}
