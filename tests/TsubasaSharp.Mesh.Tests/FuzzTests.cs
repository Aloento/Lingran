namespace TsubasaSharp.Mesh.Tests;

public class FuzzTests
{
    private static byte[] RandomBytes(Random rng, int length)
    {
        var bytes = new byte[length];
        rng.NextBytes(bytes);
        return bytes;
    }

    private static byte[] Mutate(Random rng, byte[] source)
    {
        byte[] copy = source.ToArray();
        int edits = rng.Next(1, 4);
        for (int i = 0; i < edits; i++)
        {
            int index = rng.Next(copy.Length);
            copy[index] ^= (byte)(1 << rng.Next(8));
        }
        return copy;
    }

    [Fact]
    public void RandomAndMutatedBytes_NeverEscapeAsUnexpectedExceptions_AndDecodedFormsRoundTrip()
    {
        using var owner = Fixtures.Owner(0x61);
        using var node = Fixtures.Node(0x62);
        using var other = Fixtures.Node(0x63);
        byte[] certBytes = MeshCertificateCodec.Encode(Fixtures.OwnerCert(owner, node, serial: 7, name: "fuzz"));
        byte[] recordBytes = MeshRecordCodec.Encode(Fixtures.Record(node, owner, version: 9, endpoints: new[] { new MeshRecordEndpoint(Fixtures.Addr(192, 0, 2, 1), 443, 1) }));
        byte[] validMapBytes = MeshFileStore.SerializeMap(MakeMap(owner, node));
        byte[] emptyMapBytes = MeshFileStore.SerializeMap(new MeshMap());
        byte[] revocationBytes = MeshShareRevocationCodec.Encode(MeshShareRevocationCodec.SignForGrant(
            Fixtures.ShareGrant(owner, node, other, MeshShareTarget.ForPort(8080)), node, owner.PublicKey, 1));

        void CheckCertificate(byte[] bytes)
        {
            if (MeshCertificateCodec.TryDecode(bytes, out var cert))
            {
                Assert.NotNull(cert);
                byte[] canonical = MeshCertificateCodec.Encode(cert);
                var decodedAgain = MeshCertificateCodec.Decode(canonical);
                Assert.Equal(canonical, MeshCertificateCodec.Encode(decodedAgain));
                _ = MeshCertificateCodec.VerifyOwnerSignature(cert, owner.PublicKey);
                _ = MeshCertificateCodec.VerifyNodeSignature(cert, node.Ed25519PublicKey, owner.PublicKey);
            }
        }

        void CheckRecord(byte[] bytes)
        {
            if (MeshRecordCodec.TryDecode(bytes, out var record))
            {
                Assert.NotNull(record);
                byte[] canonical = MeshRecordCodec.Encode(record);
                var decodedAgain = MeshRecordCodec.Decode(canonical);
                Assert.Equal(canonical, MeshRecordCodec.Encode(decodedAgain));
                _ = MeshRecordCodec.VerifySignature(record, node.Ed25519PublicKey, owner.PublicKey);
            }
        }

        void CheckList(byte[] bytes)
        {
            if (MeshListCodec.TryDecode(bytes, out var list))
            {
                Assert.NotNull(list);
                Assert.Equal(bytes.Length, 34 + 24 * list.Entries.Count);
                Assert.Equal(list.Entries.Count, list.Entries.Select(entry => entry.Key).Distinct().Count());
                MeshListCodec.Encode(list);
                _ = MeshHeldDigest.Compute(list.Entries);
            }
        }

        void CheckGrant(byte[] bytes)
        {
            if (MeshShareGrantCodec.TryDecode(bytes, out var grant))
            {
                Assert.NotNull(grant);
                byte[] canonical = MeshShareGrantCodec.Encode(grant);
                var decodedAgain = MeshShareGrantCodec.Decode(canonical);
                Assert.Equal(canonical, MeshShareGrantCodec.Encode(decodedAgain));
                _ = MeshShareGrantCodec.VerifySignature(grant);
            }
        }

        void CheckMap(byte[] bytes)
        {
            var exception = Record.Exception(() => MeshFileStore.DeserializeMap(bytes));
            Assert.True(exception is null or InvalidDataException, exception?.ToString());
            if (exception is null)
            {
                MeshMap map = MeshFileStore.DeserializeMap(bytes);
                MeshMap reparsed = MeshFileStore.DeserializeMap(MeshFileStore.SerializeMap(map));
                Assert.Equal(map.Entries, reparsed.Entries);
                Assert.Equal(map.Entries.Count, map.Entries.Select(entry => entry.Key).Distinct().Count());
                _ = map.AnswerList(new MeshMap().CreateList());
            }
        }

        void CheckRevocation(byte[] bytes)
        {
            var exception = Record.Exception(() => MeshShareRevocationCodec.Decode(bytes));
            Assert.True(exception is null or MeshFormatException, exception?.ToString());
        }

        var rng = new Random(0x5EED1234);
        for (int i = 0; i < 500; i++)
        {
            byte[] random = RandomBytes(rng, rng.Next(0, 320));
            CheckCertificate(random);
            CheckRecord(random);
            CheckList(random);
            CheckGrant(random);
            CheckMap(random);
            CheckRevocation(random);
        }

        // valid prefixes with random tails exercise the extension-bearing decoders
        for (int i = 0; i < 300; i++)
        {
            byte[] tail = RandomBytes(rng, rng.Next(0, 96));
            CheckCertificate(certBytes.Concat(tail).ToArray());
            CheckRecord(recordBytes.Concat(tail).ToArray());
            CheckList(emptyMapBytes.Concat(tail).ToArray());
            CheckMap(validMapBytes.Concat(tail).ToArray());
        }

        for (int i = 0; i < 600; i++)
        {
            CheckCertificate(Mutate(rng, certBytes));
            CheckRecord(Mutate(rng, recordBytes));
            CheckList(Mutate(rng, MeshListCodec.Encode(new MeshMap().CreateList())));
            CheckGrant(Mutate(rng, MeshShareGrantCodec.Encode(Fixtures.ShareGrant(owner, node, other, MeshShareTarget.ForPort(443)))));
            CheckMap(Mutate(rng, validMapBytes));
            CheckMap(Mutate(rng, emptyMapBytes));
            CheckRevocation(Mutate(rng, revocationBytes));
            CheckCertificate(certBytes[..rng.Next(certBytes.Length)]);
            CheckRecord(recordBytes[..rng.Next(recordBytes.Length)]);
        }
    }

    private static MeshMap MakeMap(MeshOwnerKeyPair owner, MeshNodeIdentity node)
    {
        var map = new MeshMap();
        map.AddCertificate(Fixtures.OwnerCert(owner, node, serial: 2));
        map.AddRecord(Fixtures.Record(node, owner, version: 3));
        return map;
    }

    [Fact]
    public void MutatedInvitationAndShareLines_OnlySucceedForSignatureValidContent()
    {
        using var owner = Fixtures.Owner(0x71);
        using var inviter = Fixtures.Node(0x72);
        using var guest = Fixtures.Node(0x73);
        string invitationLine = Fixtures.Invitation(owner, rank: 2, secretFill: 0x33, node: inviter).EncodeLine();
        byte[] secret = new byte[16];
        Array.Fill(secret, (byte)0x44);
        using var shareGuest = MeshShareKeys.DeriveGuestIdentity(secret);
        var grant = Fixtures.ShareGrant(owner, inviter, shareGuest, MeshShareTarget.ForPort(8080));
        string shareLine = MeshShareLine.Create(grant, secret).EncodeLine();
        using var otherGuest = MeshShareKeys.DeriveGuestIdentity(new byte[16]);
        var otherGrant = Fixtures.ShareGrant(owner, inviter, otherGuest, MeshShareTarget.ForExit());
        string otherShareLine = MeshShareLine.Create(otherGrant, new byte[16]).EncodeLine();

        var rng = new Random(0xF00D);
        const string Base64UrlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

        void CheckInvitation(string text)
        {
            if (MeshInvitation.TryParseLine(text, out var invitation))
            {
                Assert.NotNull(invitation);
                Assert.Equal(16, invitation.Secret.Length);
                string roundTrip = invitation.EncodeLine();
                Assert.True(MeshInvitation.TryParseLine(roundTrip, out var again));
                Assert.Equal(roundTrip, again!.EncodeLine());
            }
        }

        void CheckShare(string text)
        {
            if (MeshShareLine.TryParseLine(text, out var shareLine))
            {
                Assert.NotNull(shareLine);
                Assert.True(MeshShareGrantCodec.VerifySignature(shareLine.Grant));
                Assert.Equal(shareLine.GuestNodeId, shareLine.Grant.GuestNodeId);
                string roundTrip = shareLine.EncodeLine();
                Assert.Equal(text.Trim(), roundTrip);
                using var identity = MeshShareKeys.DeriveGuestIdentity(shareLine.Secret);
                Assert.Equal(shareLine.GuestNodeId, identity.NodeId);
            }
        }

        CheckInvitation(invitationLine);
        CheckShare(shareLine);
        CheckShare(otherShareLine);
        for (int i = 0; i < 1000; i++)
        {
            string inv = MutateLine(rng, invitationLine, Base64UrlAlphabet);
            string share = MutateLine(rng, shareLine, Base64UrlAlphabet);
            CheckInvitation(inv);
            CheckShare(share);
            string cutInv = invitationLine[..rng.Next(invitationLine.Length + 1)];
            string cutShare = shareLine[..rng.Next(shareLine.Length + 1)];
            CheckInvitation(cutInv);
            CheckShare(cutShare);
            CheckInvitation(shareLine[(shareLine.IndexOf(':') + 1)..].Replace('_', '-').Replace('-', '_'));
            CheckShare(invitationLine.Replace("tsubasa-join:", "tsubasa-share:", StringComparison.Ordinal));
        }

        // swapping the secret between two valid share lines must never parse as valid
        string shareBody = shareLine["tsubasa-share:".Length..];
        string otherBody = otherShareLine["tsubasa-share:".Length..];
        byte[] sharePayload = MeshTokenText.Decode(shareLine, MeshFormat.ShareTokenPrefix);
        byte[] otherPayload = MeshTokenText.Decode(otherShareLine, MeshFormat.ShareTokenPrefix);
        var mixed = new MeshWriter(sharePayload.Length);
        mixed.U8(1);
        mixed.Bytes(otherPayload.AsSpan(1, 16));
        mixed.Bytes(sharePayload.AsSpan(17));
        string mixedLine = MeshTokenText.Encode(MeshFormat.ShareTokenPrefix, mixed.ToArray());
        Assert.False(MeshShareLine.TryParseLine(mixedLine, out _));
        Assert.NotEqual(shareBody, otherBody);
    }

    private static string MutateLine(Random rng, string line, string alphabet)
    {
        int colon = line.IndexOf(':');
        int prefixLength = colon + 1;
        if (line.Length <= prefixLength) return line + "A";
        char[] chars = line.ToCharArray();
        int index = rng.Next(prefixLength, chars.Length);
        chars[index] = alphabet[rng.Next(alphabet.Length)];
        return new string(chars);
    }

    [Fact]
    public void RandomReducerInputs_AreSkippedOrHandledDeterministically()
    {
        using var owner = Fixtures.Owner(0x77);
        using var a = Fixtures.Node(0x78);
        using var b = Fixtures.Node(0x79);
        var rng = new Random(0xC0FFEE);
        for (int i = 0; i < 150; i++)
        {
            var certs = new List<byte[]>();
            var records = new List<byte[]>();
            int count = rng.Next(0, 8);
            for (int j = 0; j < count; j++)
            {
                int kind = rng.Next(4);
                if (kind == 0) certs.Add(RandomBytes(rng, rng.Next(0, 400)));
                else if (kind == 1) certs.Add(Mutate(rng, MeshCertificateCodec.Encode(Fixtures.OwnerCert(owner, rng.Next(2) == 0 ? a : b, serial: (uint)rng.Next(1, 20)))));
                else if (kind == 2) records.Add(RandomBytes(rng, rng.Next(0, 400)));
                else records.Add(Mutate(rng, MeshRecordCodec.Encode(Fixtures.Record(rng.Next(2) == 0 ? a : b, owner, version: (uint)rng.Next(1, 20)))));
            }

            MeshReducerResult result = MeshReducer.ReduceMessages(owner.PublicKey, certs, records, 1_000_000);
            Assert.NotNull(result.HeldDigest);
            Assert.Equal(8, result.HeldDigest.Length);
            Assert.Equal(result.HeldDigest, MeshHeldDigest.Compute(result.HeldEntries));
            Assert.Equal(result.HeldDigest, MeshHeldDigest.Compute(result.HeldList.Entries));
            Assert.Equal(result.HeldEntries, result.HeldList.Entries);
            Assert.Equal(result.KeptCertificates.Count + result.KeptRecords.Count, result.HeldEntries.Count);
            Assert.Equal(result.Members.Count, result.MemberList.Count);
            Assert.Equal(result.Members.Count, result.MemberList.Select(member => member.NodeId).Distinct().Count());
            Assert.True(result.Members.ContainsKey(NodeId.FromEd25519PublicKey(owner.PublicKey)));
            foreach (var member in result.MemberList)
            {
                Assert.NotEqual(NodeId.Zero, member.NodeId);
                if (member.IsOwner)
                {
                    Assert.Equal(0u, member.Rank);
                    Assert.Equal(MeshRights.All, member.Rights);
                }
            }

            // same input in reverse order yields the same held state
            certs.Reverse();
            records.Reverse();
            MeshReducerResult again = MeshReducer.ReduceMessages(owner.PublicKey, certs, records, 1_000_000);
            Assert.Equal(result.HeldDigest, again.HeldDigest);
            Assert.Equal(result.HeldEntries, again.HeldEntries);
            Assert.Equal(result.MemberList.Select(member => member.NodeId), again.MemberList.Select(member => member.NodeId));
            Assert.Equal(result.KeptCertificates.Count, again.KeptCertificates.Count);
            Assert.Equal(result.KeptRecords.Count, again.KeptRecords.Count);
        }
    }
}
