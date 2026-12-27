using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.Mesh.Tests;

/// <summary>KAT and roundtrip tests derived from PROTOCOL.md section 10 of tag v313.05.</summary>
public class WireFormatTests
{
    private sealed class Bytes
    {
        private readonly List<byte> _bytes = new();
        public Bytes U8(byte value) { _bytes.Add(value); return this; }
        public Bytes U16(ushort value) { _bytes.Add((byte)(value >> 8)); _bytes.Add((byte)value); return this; }
        public Bytes U32(uint value) { _bytes.Add((byte)(value >> 24)); _bytes.Add((byte)(value >> 16)); _bytes.Add((byte)(value >> 8)); _bytes.Add((byte)value); return this; }
        public Bytes Raw(ReadOnlySpan<byte> value) { foreach (byte b in value) _bytes.Add(b); return this; }
        public Bytes LenBytes(string value) { byte[] utf8 = Encoding.UTF8.GetBytes(value); U8((byte)utf8.Length); Raw(utf8); return this; }
        public byte[] ToArray() => _bytes.ToArray();
    }

    private static byte[] DecodeBase64Url(string body)
    {
        string padded = body.Replace('-', '+').Replace('_', '/') + new string('=', (4 - (body.Length % 4)) % 4);
        return Convert.FromBase64String(padded);
    }

    [Fact]
    public void Certificate_KnownAnswerLayout_MatchesPublicProtocolByteForByte()
    {
        using var owner = Fixtures.Owner(0x11);
        using var node = Fixtures.Node(0x22);
        using var other = Fixtures.Node(0x33);
        byte[] ownerPublic = owner.PublicKey;
        byte[] ed = node.Ed25519PublicKey;
        byte[] x = node.X25519PublicKey;
        var rights = MeshRights.Relay | MeshRights.Open | MeshRights.Admit;

        var unsigned = new MeshCertificate
        {
            Rank = 2,
            Serial = 0x01020304,
            Rights = rights,
            Ed25519PublicKey = ed,
            X25519PublicKey = x,
            By = NodeId.Zero,
            Name = "alpha",
            Behind = [new MeshBehindNetwork(Fixtures.Addr(10, 0, 0, 0), 8)],
            Reached = [new MeshReachedAddress(Fixtures.Addr(192, 0, 2, 7), 8080)],
            Allow = [new MeshAllowedAccess(other.NodeId, "https")],
            Extensions = [0xCA, 0xFE],
        };
        var cert = MeshCertificateCodec.SignWithOwner(unsigned, owner);

        byte[] expectedBody = new Bytes()
            .U8(1)                         // kind
            .U32(2)                        // rank, big-endian
            .U32(0x01020304)               // serial, big-endian
            .U16((ushort)rights)           // rights, big-endian u16
            .Raw(ed)
            .Raw(x)
            .Raw(new byte[8])              // by = owner = eight zero bytes
            .LenBytes("alpha")
            .U8(1).U8(4).Raw(new byte[] { 10, 0, 0, 0 }).U8(8)      // behind: address(length|bytes) | bits
            .U8(1).U8(4).Raw(new byte[] { 192, 0, 2, 7 }).U16(8080) // reached: address(length|bytes) | port
            .U8(1).Raw(other.NodeId.ToArray()).LenBytes("https") // allow: node | what
            .Raw(new byte[] { 0xCA, 0xFE }) // unknown later-version extension, signed and passed on
            .ToArray();
        Assert.Equal(expectedBody, MeshCertificateCodec.EncodeBodyForSigning(cert));

        byte[] message = MeshCertificateCodec.Encode(cert);
        Assert.Equal(expectedBody, message[..^64]);
        Assert.Equal(64, cert.Signature.Length);
        Assert.True(MeshSigning.Verify("tsubasa node certificate 1|"u8, ownerPublic, expectedBody, message[^64..], ownerPublic));
        Assert.Equal(NodeId.FromEd25519PublicKey(ed), cert.Node);
        Assert.Equal(node.NodeId, cert.Node);

        uint check = BinaryPrimitives.ReadUInt32BigEndian(SHA256.HashData(message));
        Assert.Equal(check, MeshCertificateCodec.ComputeCheck(cert));
        Assert.Equal(check, MeshSigning.Check(message));

        var decoded = MeshCertificateCodec.Decode(message);
        Assert.Equal(message, MeshCertificateCodec.Encode(decoded));
        Assert.Equal(2u, decoded.Rank);
        Assert.Equal(0x01020304u, decoded.Serial);
        Assert.Equal(rights, decoded.Rights);
        Assert.Equal(ed, decoded.Ed25519PublicKey);
        Assert.Equal(x, decoded.X25519PublicKey);
        Assert.Equal(NodeId.Zero, decoded.By);
        Assert.Equal("alpha", decoded.Name);
        Assert.Single(decoded.Behind);
        Assert.Equal(8, decoded.Behind[0].Bits);
        Assert.Equal(new byte[] { 10, 0, 0, 0 }, decoded.Behind[0].Address.ToArray());
        Assert.Single(decoded.Reached);
        Assert.Equal(8080, decoded.Reached[0].Port);
        Assert.Equal(new byte[] { 192, 0, 2, 7 }, decoded.Reached[0].Address.ToArray());
        Assert.Single(decoded.Allow);
        Assert.Equal(other.NodeId, decoded.Allow[0].Node);
        Assert.Equal("https", decoded.Allow[0].What);
        Assert.Equal(new byte[] { 0xCA, 0xFE }, decoded.Extensions);
        Assert.True(MeshCertificateCodec.VerifyOwnerSignature(decoded, ownerPublic));

        // A flipped extension has a valid shape and is preserved, but the signature is over it.
        byte[] tampered = (byte[])message.Clone();
        int extensionIndex = expectedBody.Length - 1;
        tampered[extensionIndex] ^= 0x01;
        var tamperedCert = MeshCertificateCodec.Decode(tampered);
        Assert.Equal(new byte[] { 0xCA, 0xFF }, tamperedCert.Extensions);
        Assert.False(MeshCertificateCodec.VerifyOwnerSignature(tamperedCert, ownerPublic));
        Assert.Equal(tampered, MeshCertificateCodec.Encode(tamperedCert));

        // Extra bytes before the signature are accepted as extension and break verification.
        byte[] extended = new byte[message.Length + 1];
        message[..^64].CopyTo(extended, 0);
        extended[expectedBody.Length] = 0x55;
        message[^64..].CopyTo(extended, expectedBody.Length + 1);
        var extendedCert = MeshCertificateCodec.Decode(extended);
        Assert.Equal(new byte[] { 0xCA, 0xFE, 0x55 }, extendedCert.Extensions);
        Assert.False(MeshCertificateCodec.VerifyOwnerSignature(extendedCert, ownerPublic));

        var truncatedByOne = MeshCertificateCodec.Decode(message[..^1]);
        Assert.False(MeshCertificateCodec.VerifyOwnerSignature(truncatedByOne, ownerPublic));
        Assert.Throws<MeshFormatException>(() => MeshCertificateCodec.Decode(message[..100]));
        byte[] wrongKind = (byte[])message.Clone();
        wrongKind[0] = 2;
        Assert.Throws<MeshFormatException>(() => MeshCertificateCodec.Decode(wrongKind));
    }

    [Fact]
    public void Record_KnownAnswerLayout_MatchesPublicProtocolByteForByte()
    {
        using var owner = Fixtures.Owner(0x44);
        using var node = Fixtures.Node(0x55);
        using var peer = Fixtures.Node(0x66);
        byte[] ownerPublic = owner.PublicKey;
        var unsigned = new MeshRecord
        {
            Node = node.NodeId,
            Version = 0x0A0B0C0D,
            Endpoints = [new MeshRecordEndpoint(Fixtures.Addr(203, 0, 113, 9), 0x1234, 0x02)],
            Neighbors = [new MeshRecordNeighbor(peer.NodeId, 0x0102, 0x7F, 0x55, 0x01)],
            Wanted = [peer.NodeId],
            Runs = [0x10, 0x20, 0x30],
            Extensions = [0x09, 0x08],
        };
        var record = MeshRecordCodec.Sign(unsigned, node, ownerPublic);
        byte[] expectedBody = new Bytes()
            .U8(2)
            .Raw(node.NodeId.ToArray())
            .U32(0x0A0B0C0D)
            .U8(1).U8(4).Raw(new byte[] { 203, 0, 113, 9 }).U16(0x1234).U8(0x02)
            .U8(1).Raw(peer.NodeId.ToArray()).U16(0x0102).U8(0x7F).U8(0x55).U8(0x01)
            .U8(1).Raw(peer.NodeId.ToArray())
            .U8(3).Raw(new byte[] { 0x10, 0x20, 0x30 })
            .Raw(new byte[] { 0x09, 0x08 })
            .ToArray();
        Assert.Equal(expectedBody, MeshRecordCodec.EncodeBodyForSigning(record));

        byte[] message = MeshRecordCodec.Encode(record);
        Assert.Equal(expectedBody, message[..^64]);
        Assert.True(MeshSigning.Verify("tsubasa node record 1|"u8, ownerPublic, expectedBody, message[^64..], node.Ed25519PublicKey));
        Assert.Equal(BinaryPrimitives.ReadUInt32BigEndian(SHA256.HashData(message)), MeshRecordCodec.ComputeCheck(record));

        var decoded = MeshRecordCodec.Decode(message);
        Assert.Equal(message, MeshRecordCodec.Encode(decoded));
        Assert.Equal(node.NodeId, decoded.Node);
        Assert.Equal(0x0A0B0C0Du, decoded.Version);
        Assert.Equal(0x02, decoded.Endpoints[0].Seen);
        Assert.Equal(0x1234, decoded.Endpoints[0].Port);
        Assert.Equal(new byte[] { 203, 0, 113, 9 }, decoded.Endpoints[0].Address.ToArray());
        Assert.Equal(0x0102, decoded.Neighbors[0].RoundTrip);
        Assert.Equal(0x7F, decoded.Neighbors[0].Loss);
        Assert.Equal(0x55, decoded.Neighbors[0].Rate);
        Assert.Equal(0x01, decoded.Neighbors[0].Via);
        Assert.Equal([peer.NodeId], decoded.Wanted);
        Assert.Equal(new byte[] { 0x10, 0x20, 0x30 }, decoded.Runs);
        Assert.Equal(new byte[] { 0x09, 0x08 }, decoded.Extensions);
        Assert.True(MeshRecordCodec.VerifySignature(decoded, node.Ed25519PublicKey, ownerPublic));

        // Extension bytes stay before the signature and remain signed.
        byte[] extended = new byte[message.Length + 1];
        message[..^64].CopyTo(extended, 0);
        extended[expectedBody.Length] = 0x77;
        message[^64..].CopyTo(extended, expectedBody.Length + 1);
        var extendedRecord = MeshRecordCodec.Decode(extended);
        Assert.Equal(new byte[] { 0x09, 0x08, 0x77 }, extendedRecord.Extensions);
        Assert.False(MeshRecordCodec.VerifySignature(extendedRecord, node.Ed25519PublicKey, ownerPublic));
        Assert.Equal(extended, MeshRecordCodec.Encode(extendedRecord));

        var truncatedByOne = MeshRecordCodec.Decode(message[..^1]);
        Assert.False(MeshRecordCodec.VerifySignature(truncatedByOne, node.Ed25519PublicKey, ownerPublic));
        Assert.Throws<MeshFormatException>(() => MeshRecordCodec.Decode(message[..50]));
        byte[] wrongKind = (byte[])message.Clone();
        wrongKind[0] = 3;
        Assert.Throws<MeshFormatException>(() => MeshRecordCodec.Decode(wrongKind));
    }

    [Fact]
    public void List_KnownAnswerLayout_DigestAndValidation()
    {
        using var owner = Fixtures.Owner(0x12);
        using var node = Fixtures.Node(0x23);
        using var peer = Fixtures.Node(0x34);
        var cert = Fixtures.OwnerCert(owner, node, 1, 5, MeshRights.All, "a");
        var record = Fixtures.Record(peer, owner, version: 3);
        var entries = new List<MeshListEntry> { MeshListCodec.EntryFor(cert), MeshListCodec.EntryFor(record) };
        entries.Sort(static (x, y) => x.Key.CompareTo(y.Key));
        Assert.Equal(2, entries.Count);
        Assert.True(entries[0].Key < entries[1].Key);
        Assert.Equal(entries[0].Number, entries[0].By == NodeId.AllOnes ? 3u : 5u);

        var list = new MeshList { First = entries[0].Key, Last = entries[^1].Key, Entries = entries };
        var expected = new Bytes().U8(3).Raw(list.First.ToArray()).Raw(list.Last.ToArray()).U8(2);
        foreach (var entry in entries) expected.Raw(entry.Node.ToArray()).Raw(entry.By.ToArray()).U32(entry.Number).U32(entry.Check);
        byte[] bytes = MeshListCodec.Encode(list);
        Assert.Equal(expected.ToArray(), bytes);

        var decoded = MeshListCodec.Decode(bytes);
        Assert.Equal(list.First, decoded.First);
        Assert.Equal(list.Last, decoded.Last);
        Assert.Equal(entries.ToArray(), decoded.Entries.ToArray());

        Span<byte> rawEntries = stackalloc byte[entries.Count * MeshListEntry.WireSize];
        for (int i = 0; i < entries.Count; i++) entries[i].WriteTo(rawEntries[(i * MeshListEntry.WireSize)..]);
        byte[] digest = MeshHeldDigest.Compute(entries);
        Assert.Equal(8, digest.Length);
        Assert.Equal(SHA256.HashData(rawEntries)[..8], digest);
        Assert.Equal(digest, MeshHeldDigest.Compute(entries.AsEnumerable().Reverse()));

        // Entry numbers are the signed message's serial/version and check.
        Assert.Equal(3u, entries.Single(e => e.By == NodeId.AllOnes).Number);
        Assert.Equal(MeshCertificateCodec.ComputeCheck(cert), MeshListCodec.EntryFor(cert).Check);
        Assert.Equal(MeshRecordCodec.ComputeCheck(record), MeshListCodec.EntryFor(record).Check);

        // Sorted list: swapping two entries is rejected.
        byte[] swapped = (byte[])bytes.Clone();
        byte[] firstEntry = bytes[34..58];
        byte[] secondEntry = bytes[58..82];
        firstEntry.CopyTo(swapped, 58);
        secondEntry.CopyTo(swapped, 34);
        Assert.Throws<MeshFormatException>(() => MeshListCodec.Decode(swapped));
        Assert.Throws<MeshFormatException>(() => MeshListCodec.Decode(bytes[..^1]));
        Assert.Throws<MeshFormatException>(() => MeshListCodec.Decode(bytes.Concat(new byte[] { 0 }).ToArray()));
        byte[] badCount = (byte[])bytes.Clone();
        badCount[34] = 1;
        Assert.Throws<MeshFormatException>(() => MeshListCodec.Decode(badCount));
        Assert.Throws<ArgumentException>(() => MeshListCodec.Encode(new MeshList { First = entries[1].Key, Last = entries[0].Key, Entries = entries }));
        Assert.Throws<ArgumentException>(() => MeshListCodec.Encode(new MeshList { First = entries[0].Key, Last = entries[1].Key, Entries = new[] { entries[1], entries[0] } }));

        // Empty list is representable (First = Last = zero) and digests to SHA-256 of no entries.
        var empty = new MeshList();
        var emptyBytes = MeshListCodec.Encode(empty);
        Assert.Equal(34, emptyBytes.Length);
        Assert.Empty(MeshListCodec.Decode(emptyBytes).Entries);
        Assert.Equal(SHA256.HashData([])[..8], MeshHeldDigest.Compute([]));

        var duplicateKeyEntries = new[]
        {
            new MeshListEntry(entries[0].Node, entries[0].By, 1, 1),
            new MeshListEntry(entries[0].Node, entries[0].By, 2, 2),
        };
        Assert.Throws<ArgumentException>(() => MeshHeldDigest.Compute(duplicateKeyEntries));
    }

    [Fact]
    public void InvitationLine_EnvelopeAndBinaryFields_RoundTrip()
    {
        using var owner = Fixtures.Owner(0x71);
        using var inviter = Fixtures.Node(0x70);
        byte[] secret = Enumerable.Range(0, 16).Select(i => (byte)(0xA0 + i)).ToArray();
        using var signerIdentity = MeshInvitation.DeriveNodeIdentity(secret);
        var invitation = new MeshInvitation
        {
            OwnerPublicKey = owner.PublicKey,
            Secret = secret,
            Rank = 0x01020304,
            Nodes =
            [
                new MeshInvitationNode { Node = inviter.NodeId, X25519PublicKey = inviter.X25519PublicKey, Address = Fixtures.Addr(192, 0, 2, 1), Port = 443 },
                new MeshInvitationNode { Node = inviter.NodeId, X25519PublicKey = inviter.X25519PublicKey, Address = MeshAddress.Empty, Port = 0 },
            ],
        };
        string line = invitation.EncodeLine();
        Assert.StartsWith("tsubasa-join:", line);
        Assert.DoesNotContain('=', line);
        byte[] payload = DecodeBase64Url(line["tsubasa-join:".Length..]);
        byte[] expected = new Bytes()
            .U8(1) // TsubasaSharp invitation envelope version (MeshFormat.InvitationLineVersion)
            .Raw(owner.PublicKey)
            .Raw(secret)
            .U32(0x01020304)
            .U8(2)
            .Raw(inviter.NodeId.ToArray()).Raw(inviter.X25519PublicKey).U8(4).Raw(new byte[] { 192, 0, 2, 1 }).U16(443)
            .Raw(inviter.NodeId.ToArray()).Raw(inviter.X25519PublicKey).U8(0).U16(0)
            .ToArray();
        Assert.Equal(expected, payload);

        var parsed = MeshInvitation.ParseLine(line);
        Assert.Equal(invitation.OwnerPublicKey, parsed.OwnerPublicKey);
        Assert.Equal(secret, parsed.Secret);
        Assert.Equal(invitation.Rank, parsed.Rank);
        Assert.Equal(2, parsed.Nodes.Count);
        Assert.Equal(inviter.NodeId, parsed.Nodes[0].Node);
        Assert.Equal(inviter.X25519PublicKey, parsed.Nodes[0].X25519PublicKey);
        Assert.Equal(new byte[] { 192, 0, 2, 1 }, parsed.Nodes[0].Address.ToArray());
        Assert.Equal(443, parsed.Nodes[0].Port);
        Assert.True(parsed.Nodes[1].IsSignerEntry);
        Assert.Equal(invitation.InvitationId, signerIdentity.NodeId);
        Assert.True(MeshInvitation.TryParseLine(line, out var tryParsed));
        Assert.NotNull(tryParsed);

        string secretHex = Convert.ToHexString(secret);
        Assert.DoesNotContain(secretHex, invitation.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(secretHex, MeshLogRedaction.Describe(invitation), StringComparison.OrdinalIgnoreCase);
        Assert.Equal("tsubasa-join:<redacted>", MeshLogRedaction.Token(line));
        Assert.Throws<FormatException>(() => MeshInvitation.ParseLine("tsubasa-share:AAAA"));
        Assert.Throws<FormatException>(() => MeshInvitation.ParseLine("tsubasa-join:not base64!"));
        Assert.False(MeshInvitation.TryParseLine("bad", out _));
    }

    [Fact]
    public void ShareGrantAndLine_KnownAnswerLayouts_RoundTripAndVerify()
    {
        using var owner = Fixtures.Owner(0x81);
        using var grantor = Fixtures.Node(0x82);
        using var relay1 = Fixtures.Node(0x84);
        using var relay2 = Fixtures.Node(0x85);
        byte[] secret = Enumerable.Range(0, 16).Select(i => (byte)(0xB0 + i)).ToArray();
        using var guest = MeshShareKeys.DeriveGuestIdentity(secret);

        var target = MeshShareTarget.ForAddress(Fixtures.Addr(10, 1, 2, 3), 8080, MeshShareTransport.Udp);
        var unsigned = new MeshShareGrant
        {
            GuestNodeId = guest.NodeId,
            Serial = 0x01020304,
            ExpiresAt = 0x01020304 + 3600,
            Target = target,
            Relays = [relay1.NodeId, relay2.NodeId],
            Extensions = [0xAB, 0xCD],
        };
        var grant = MeshShareGrantCodec.Sign(unsigned, grantor, owner.PublicKey);
        byte[] ownerPublic = owner.PublicKey;
        Assert.Equal(ownerPublic, grant.OwnerPublicKey);
        Assert.Equal(grantor.Ed25519PublicKey, grant.GrantorEd25519PublicKey);
        Assert.Equal(grantor.NodeId, grant.GrantorNodeId);

        byte[] expectedBody = new Bytes()
            .U8(1)
            .Raw(ownerPublic)
            .Raw(grantor.Ed25519PublicKey)
            .Raw(guest.NodeId.ToArray())
            .U32(0x01020304)
            .U32(0x01020304 + 3600)
            .U8((byte)MeshShareTargetKind.AddressPort)
            .U8((byte)MeshShareTransport.Udp)
            .U8(4).Raw(new byte[] { 10, 1, 2, 3 })
            .U16(8080)
            .U8(2).Raw(relay1.NodeId.ToArray()).Raw(relay2.NodeId.ToArray())
            .Raw(new byte[] { 0xAB, 0xCD })
            .ToArray();
        Assert.Equal(expectedBody, MeshShareGrantCodec.EncodeBodyForSigning(grant));
        byte[] grantBytes = MeshShareGrantCodec.Encode(grant);
        Assert.Equal(expectedBody, grantBytes[..^64]);
        Assert.True(MeshSigning.Verify("tsubasa node share 1|"u8, ownerPublic, expectedBody, grantBytes[^64..], grantor.Ed25519PublicKey));
        Assert.True(MeshShareGrantCodec.VerifySignature(grant));
        Assert.Equal(Convert.ToHexString(SHA256.HashData(grantBytes)).ToLowerInvariant(), MeshShareGrantCodec.Id(grant));

        var decodedGrant = MeshShareGrantCodec.Decode(grantBytes);
        Assert.Equal(grantBytes, MeshShareGrantCodec.Encode(decodedGrant));
        Assert.Equal(MeshShareTargetKind.AddressPort, decodedGrant.Target.Kind);
        Assert.Equal(MeshShareTransport.Udp, decodedGrant.Target.Transport);
        Assert.Equal(8080, decodedGrant.Target.Port);
        Assert.Equal(new byte[] { 10, 1, 2, 3 }, decodedGrant.Target.Address.ToArray());
        Assert.Equal([relay1.NodeId, relay2.NodeId], decodedGrant.Relays);
        Assert.Equal(new byte[] { 0xAB, 0xCD }, decodedGrant.Extensions);
        Assert.True(MeshShareGrantCodec.VerifySignature(decodedGrant));
        Assert.False(MeshShareGrantCodec.VerifySignature(decodedGrant with { Serial = 0x01020305 }));
        Assert.False(MeshShareGrantCodec.VerifySignature(decodedGrant with { Extensions = [0xAB, 0xCE] }));

        var shareLine = MeshShareLine.Create(grant, secret);
        string line = shareLine.EncodeLine();
        Assert.StartsWith("tsubasa-share:", line);
        byte[] payload = DecodeBase64Url(line["tsubasa-share:".Length..]);
        byte[] expectedPayload = new Bytes().U8(1).Raw(secret).Raw(grantBytes).ToArray();
        Assert.Equal(expectedPayload, payload);

        var parsed = MeshShareLine.ParseLine(line);
        Assert.Equal(secret, parsed.Secret);
        Assert.Equal(guest.NodeId, parsed.GuestNodeId);
        Assert.Equal(grantBytes, MeshShareGrantCodec.Encode(parsed.Grant));
        Assert.True(MeshShareLine.TryParseLine(line, out var tryParsed));
        Assert.NotNull(tryParsed);
        string secretHex = Convert.ToHexString(secret);
        Assert.DoesNotContain(secretHex, shareLine.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(secretHex, grant.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal("tsubasa-share:<redacted>", MeshLogRedaction.Token(line));
        Assert.Throws<FormatException>(() => MeshShareLine.ParseLine("tsubasa-join:AAAA"));
        Assert.Throws<FormatException>(() => MeshShareLine.ParseLine("tsubasa-share:AAAA"));

        // The share secret derives the guest identity as SHA-256("tsubasa share 1|" || secret).
        byte[] seedInput = new byte["tsubasa share 1|"u8.Length + secret.Length];
        "tsubasa share 1|"u8.CopyTo(seedInput);
        secret.CopyTo(seedInput.AsSpan("tsubasa share 1|"u8.Length));
        Assert.Equal(SHA256.HashData(seedInput), MeshShareKeys.DeriveGuestSeed(secret));
        Assert.Equal(NodeId.FromEd25519PublicKey(guest.Ed25519PublicKey), guest.NodeId);
        Assert.Throws<ArgumentException>(() => MeshShareLine.Create(grant, new byte[15]));
    }
}
