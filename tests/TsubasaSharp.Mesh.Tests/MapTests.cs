using System.Security.Cryptography;

namespace TsubasaSharp.Mesh.Tests;

public class MapTests
{
    [Fact]
    public void Map_HoldsHighestVersionPerKey_AcceptsRawMessages_MergesAndClones()
    {
        using var owner = Fixtures.Owner(0x21);
        using var a = Fixtures.Node(0x22);
        using var b = Fixtures.Node(0x23);
        using var d = Fixtures.Node(0x24);
        var map = new MeshMap();
        Assert.Equal(0, map.Count);
        Assert.Empty(map.Entries);
        Assert.Empty(map.Certificates);
        Assert.Empty(map.Records);
        Assert.Empty(map.CreateList().Entries);
        Assert.Equal(default, map.CreateList().First);

        var ownerA1 = Fixtures.OwnerCert(owner, a, serial: 1, rights: MeshRights.All);
        var ownerA2 = Fixtures.OwnerCert(owner, a, serial: 2, rights: MeshRights.Relay);
        Assert.True(map.AddCertificate(ownerA1));
        Assert.True(map.AddCertificate(ownerA2));
        Assert.False(map.AddCertificate(ownerA1));
        Assert.False(map.AddCertificate(ownerA2));
        Assert.Equal(1, map.Count);
        Assert.Equal(1, map.CertificateCount);
        Assert.Equal(0, map.RecordCount);
        Assert.True(map.TryGetCertificate(a.NodeId, NodeId.Zero, out var held));
        Assert.Equal(2u, held!.Serial);
        Assert.False(map.TryGetCertificate(a.NodeId, b.NodeId, out var absent));
        Assert.Null(absent);

        var aD1 = Fixtures.NodeCert(a, owner, d, rank: 3, serial: 1, rights: MeshRights.Relay | MeshRights.Open);
        var aD2 = Fixtures.NodeCert(a, owner, d, rank: 3, serial: 2, rights: MeshRights.Relay | MeshRights.Open | MeshRights.Admit);
        var bD = Fixtures.NodeCert(b, owner, d, rank: 3, serial: 1, rights: MeshRights.Relay);
        Assert.True(map.AddCertificate(aD1));
        Assert.True(map.AddCertificate(aD2));
        Assert.True(map.AddCertificate(bD));
        Assert.Equal(3, map.CertificateCount);
        Assert.True(map.TryGetCertificate(d.NodeId, a.NodeId, out var heldD));
        Assert.Equal(2u, heldD!.Serial);
        Assert.True(map.TryGetCertificate(d.NodeId, b.NodeId, out var heldDB));
        Assert.Equal(1u, heldDB!.Serial);

        var rA1 = Fixtures.Record(a, owner, version: 1);
        var rA2 = Fixtures.Record(a, owner, version: 3);
        var rA0 = Fixtures.Record(a, owner, version: 2);
        Assert.True(map.AddRecord(rA1));
        Assert.True(map.AddRecord(rA2));
        Assert.False(map.AddRecord(rA0));
        Assert.False(map.AddRecord(rA2));
        Assert.True(map.TryGetRecord(a.NodeId, out var heldR));
        Assert.Equal(3u, heldR!.Version);
        Assert.False(map.TryGetRecord(d.NodeId, out var absentR));
        Assert.Null(absentR);
        Assert.Equal(1, map.RecordCount);
        Assert.Equal(4, map.Count);

        var rB = Fixtures.Record(b, owner, version: 1);
        Assert.True(map.AddMessage(MeshRecordCodec.Encode(rB)));
        Assert.True(map.TryGetRecord(b.NodeId, out var heldB));
        Assert.Equal(b.NodeId, heldB!.Node);
        var ownerB1 = Fixtures.OwnerCert(owner, b, serial: 1);
        Assert.True(map.AddMessage(MeshCertificateCodec.Encode(ownerB1)));
        Assert.False(map.AddMessage(MeshCertificateCodec.Encode(ownerB1)));
        Assert.Throws<MeshFormatException>(() => map.AddMessage(MeshListCodec.Encode(map.CreateList())));
        Assert.Throws<MeshFormatException>(() => map.AddMessage(ReadOnlySpan<byte>.Empty));
        Assert.Throws<MeshFormatException>(() => map.AddMessage(new byte[] { 0x7F }));

        var entries = map.Entries;
        Assert.Equal(entries.OrderBy(e => e.Key).Select(e => e.Key), entries.Select(e => e.Key));
        for (int i = 1; i < entries.Count; i++) Assert.True(entries[i - 1].Key < entries[i].Key);

        var clone = map.Clone();
        Assert.Equal(map.Count, clone.Count);
        var rB9 = Fixtures.Record(b, owner, version: 9);
        Assert.True(clone.AddRecord(rB9));
        Assert.True(clone.TryGetRecord(b.NodeId, out var cloneR));
        Assert.Equal(9u, cloneR!.Version);
        Assert.True(map.TryGetRecord(b.NodeId, out var originalR));
        Assert.Equal(1u, originalR!.Version);

        using var c = Fixtures.Node(0x25);
        var other = new MeshMap();
        Assert.True(other.AddCertificate(Fixtures.OwnerCert(owner, c, serial: 1)));
        Assert.True(other.AddRecord(Fixtures.Record(c, owner, version: 4)));
        map.Merge(other);
        Assert.True(map.TryGetRecord(c.NodeId, out var heldC));
        Assert.Equal(4u, heldC!.Version);
        map.Merge(map);
        map.Merge(other);
        Assert.Equal(8, map.Count);
        Assert.Throws<ArgumentNullException>(() => map.Merge(null!));
    }

    private static MeshRecord DummyRecord(int i)
    {
        byte[] hash = SHA256.HashData(BitConverter.GetBytes(i));
        return new MeshRecord { Node = NodeId.FromBytes(hash.AsSpan(0, 8)), Version = 1, Runs = [], Signature = new byte[64] };
    }

    [Fact]
    public void Map_CreateList_Allows255Entries_Refuses256_AndMatchesHeldListFromReducer()
    {
        var maxMap = new MeshMap();
        for (int i = 0; i < 255; i++) Assert.True(maxMap.AddRecord(DummyRecord(i)));
        var maxList = maxMap.CreateList();
        Assert.Equal(255, maxList.Entries.Count);
        Assert.Equal(maxList.Entries[0].Key, maxList.First);
        Assert.Equal(maxList.Entries[^1].Key, maxList.Last);
        Assert.Equal(255, maxList.Entries.Select(e => e.Key).Distinct().Count());
        Assert.Equal(34 + 255 * 24, MeshListCodec.Encode(maxList).Length);

        var overMap = maxMap.Clone();
        Assert.True(overMap.AddRecord(DummyRecord(255)));
        Assert.Equal(256, overMap.Count);
        Assert.Throws<InvalidOperationException>(() => overMap.CreateList());
        Assert.Equal(256, overMap.Entries.Count);

        using var owner = Fixtures.Owner(0x31);
        using var a = Fixtures.Node(0x32);
        using var d = Fixtures.Node(0x33);
        var certs = new[]
        {
            Fixtures.OwnerCert(owner, a, serial: 1),
            Fixtures.NodeCert(a, owner, d, rank: 2, serial: 1, rights: MeshRights.Relay),
        };
        var records = new[] { Fixtures.Record(a, owner, version: 2), Fixtures.Record(d, owner, version: 1) };
        var result = MeshReducer.Reduce(owner.PublicKey, certs, records, nowSeconds: 100);
        var map = MeshMap.FromReducerResult(result);
        Assert.Equal(result.KeptCertificates.Count + result.KeptRecords.Count, map.Count);
        Assert.Equal(result.HeldEntries, map.Entries);
        Assert.Equal(result.HeldDigest, map.ComputeHeldDigest());
        Assert.Equal(result.HeldDigest, MeshHeldDigest.Compute(map.Entries));
        Assert.Equal(MeshListCodec.Encode(result.HeldList), MeshListCodec.Encode(map.CreateList()));
        var list = map.CreateList();
        Assert.Equal(map.Entries[0].Key, list.First);
        Assert.Equal(map.Entries[^1].Key, list.Last);
        Assert.Equal(result.HeldEntries, list.Entries);

        var rebuilt = new MeshMap();
        foreach (var cert in result.KeptCertificates) Assert.True(rebuilt.AddMessage(MeshCertificateCodec.Encode(cert)));
        foreach (var rec in result.KeptRecords) Assert.True(rebuilt.AddMessage(MeshRecordCodec.Encode(rec)));
        Assert.Equal(map.Entries, rebuilt.Entries);
        Assert.Equal(map.ComputeHeldDigest(), rebuilt.ComputeHeldDigest());
    }

    [Fact]
    public void Map_AnswerList_SendsMissingAndHigher_ExceptInvitationSignedEntryMayGoLater()
    {
        using var owner = Fixtures.Owner(0x31);
        using var a = Fixtures.Node(0x32);
        using var d = Fixtures.Node(0x33);
        var ownerA5 = Fixtures.OwnerCert(owner, a, serial: 5, rights: MeshRights.All);
        var aD3 = Fixtures.NodeCert(a, owner, d, rank: 3, serial: 3, rights: MeshRights.Relay | MeshRights.Open);
        var recA7 = Fixtures.Record(a, owner, version: 7);
        var full = new MeshMap();
        Assert.True(full.AddCertificate(ownerA5));
        Assert.True(full.AddCertificate(aD3));
        Assert.True(full.AddRecord(recA7));

        var equal = full.AnswerList(full.CreateList());
        Assert.True(equal.IsEmpty);
        Assert.Equal(0, equal.Count);
        Assert.Empty(equal.Certificates);
        Assert.Empty(equal.Records);

        var certsOnly = new MeshMap();
        certsOnly.AddCertificate(ownerA5);
        certsOnly.AddCertificate(aD3);
        var missingRecord = full.AnswerList(certsOnly.CreateList());
        Assert.False(missingRecord.IsEmpty);
        Assert.Empty(missingRecord.Certificates);
        Assert.Single(missingRecord.Records);
        Assert.Equal(recA7.Version, missingRecord.Records[0].Version);
        var missingMap = missingRecord.ToMap();
        Assert.Single(missingMap.Entries);
        Assert.Equal(0, missingMap.CertificateCount);
        Assert.Equal(1, missingMap.RecordCount);

        var older = new MeshMap();
        older.AddCertificate(Fixtures.OwnerCert(owner, a, serial: 4, rights: MeshRights.All));
        older.AddCertificate(aD3);
        older.AddRecord(recA7);
        var newerAnswer = full.AnswerList(older.CreateList());
        Assert.Single(newerAnswer.Certificates);
        Assert.Equal(5u, newerAnswer.Certificates[0].Serial);
        Assert.Empty(newerAnswer.Records);

        var newer = new MeshMap();
        newer.AddCertificate(Fixtures.OwnerCert(owner, a, serial: 9, rights: MeshRights.All));
        newer.AddCertificate(aD3);
        newer.AddRecord(recA7);
        Assert.True(full.AnswerList(newer.CreateList()).IsEmpty);

        var newerRecord = new MeshMap();
        newerRecord.AddCertificate(ownerA5);
        newerRecord.AddCertificate(aD3);
        newerRecord.AddRecord(Fixtures.Record(a, owner, version: 9));
        Assert.True(full.AnswerList(newerRecord.CreateList()).IsEmpty);

        var secret = new byte[16];
        Array.Fill(secret, (byte)0x77);
        NodeId invitationId = MeshInvitation.InvitationIdOf(secret);
        using var invitationIdentity = MeshInvitation.DeriveNodeIdentity(secret);
        using var x = Fixtures.Node(0x35);
        var invitationCert = MeshCertificateCodec.SignWithOwner(new MeshCertificate
        {
            Rank = 2,
            Serial = 10,
            Rights = MeshRights.Invitation | MeshRights.Open,
            Ed25519PublicKey = invitationIdentity.Ed25519PublicKey,
            X25519PublicKey = invitationIdentity.X25519PublicKey,
            By = NodeId.Zero,
        }, owner);
        var join40 = MeshCertificateCodec.SignWithNode(Fixtures.BlankCert(x, rank: 3, serial: 40, rights: MeshRights.None, by: invitationId), invitationIdentity, owner.PublicKey);
        var join45 = MeshCertificateCodec.SignWithNode(Fixtures.BlankCert(x, rank: 3, serial: 45, rights: MeshRights.None, by: invitationId), invitationIdentity, owner.PublicKey);
        Assert.True(invitationCert.IsInvitation);
        Assert.Equal(invitationId, invitationCert.Node);

        var inviteMap = new MeshMap();
        Assert.True(inviteMap.AddCertificate(invitationCert));
        Assert.True(inviteMap.AddCertificate(join40));
        var inviteNewerMap = new MeshMap();
        Assert.True(inviteNewerMap.AddCertificate(invitationCert));
        Assert.True(inviteNewerMap.AddCertificate(join45));
        var invAnswer = inviteMap.AnswerList(inviteNewerMap.CreateList());
        Assert.Single(invAnswer.Certificates);
        Assert.Equal(40u, invAnswer.Certificates[0].Serial);
        Assert.Equal(invitationId, invAnswer.Certificates[0].By);
        Assert.Empty(invAnswer.Records);

        var emptyRemote = new MeshMap();
        var bothAnswer = inviteMap.AnswerList(emptyRemote.CreateList());
        Assert.Equal(2, bothAnswer.Certificates.Count);
        Assert.Equal(invitationId, bothAnswer.Certificates[0].Node);
        Assert.Equal(NodeId.Zero, bothAnswer.Certificates[0].By);
        Assert.Equal(join40.Node, bothAnswer.Certificates[1].Node);
        Assert.Equal(invitationId, bothAnswer.Certificates[1].By);

        var ordinaryNewer = new MeshMap();
        ordinaryNewer.AddCertificate(ownerA5);
        ordinaryNewer.AddCertificate(Fixtures.NodeCert(a, owner, d, rank: 3, serial: 5, rights: MeshRights.Relay));
        ordinaryNewer.AddRecord(recA7);
        Assert.True(full.AnswerList(ordinaryNewer.CreateList()).IsEmpty);

        Assert.Throws<ArgumentNullException>(() => full.AnswerList(null!));
        var unsorted = new MeshList { Entries = new[] { full.Entries[1], full.Entries[0] } };
        Assert.Throws<ArgumentException>(() => full.AnswerList(unsorted));
        var duplicated = new MeshList { Entries = new[] { full.Entries[0], full.Entries[0] } };
        Assert.Throws<ArgumentException>(() => full.AnswerList(duplicated));
    }

    [Fact]
    public void Map_OrderSignerFirst_PlacesSignerCertificatesBeforeWhatTheySigned_AndToleratesCycles()
    {
        using var owner = Fixtures.Owner(0x41);
        using var a = Fixtures.Node(0x42);
        using var b = Fixtures.Node(0x43);
        using var c = Fixtures.Node(0x44);
        var ownerA = Fixtures.OwnerCert(owner, a);
        var aB = Fixtures.NodeCert(a, owner, b, rank: 2, serial: 1, rights: MeshRights.Relay);
        var bC = Fixtures.NodeCert(b, owner, c, rank: 3, serial: 1, rights: MeshRights.Relay);
        IReadOnlyList<MeshCertificate> ordered = MeshMap.OrderSignerFirst(new[] { bC, aB, ownerA });
        Assert.Equal(3, ordered.Count);
        Assert.Equal(ownerA.Node, ordered[0].Node);
        Assert.Equal(ownerA.By, ordered[0].By);
        Assert.Equal(aB.Node, ordered[1].Node);
        Assert.Equal(aB.By, ordered[1].By);
        Assert.Equal(bC.Node, ordered[2].Node);
        Assert.Equal(bC.By, ordered[2].By);

        var aD = Fixtures.NodeCert(a, owner, Fixtures.Node(0x45), rank: 2, serial: 2, rights: MeshRights.Relay);
        ordered = MeshMap.OrderSignerFirst(new[] { bC, aB, aD, ownerA });
        Assert.Equal(4, ordered.Count);
        List<MeshCertificate> orderedList = ordered.ToList();
        int posOwner = orderedList.FindIndex(cert => cert.Node == ownerA.Node && cert.By == ownerA.By);
        int posA = orderedList.FindIndex(cert => cert.Node == aB.Node && cert.By == aB.By);
        int posB = orderedList.FindIndex(cert => cert.Node == bC.Node && cert.By == bC.By);
        int posD = orderedList.FindIndex(cert => cert.Node == aD.Node && cert.By == aD.By);
        Assert.Equal(0, posOwner);
        Assert.True(posA < posB);
        Assert.True(posD > posOwner);
        Assert.True(posA > posOwner);

        var self = Fixtures.BlankCert(a, rank: 1, serial: 9, rights: MeshRights.All, by: a.NodeId);
        ordered = MeshMap.OrderSignerFirst(new[] { self, ownerA });
        Assert.Equal(2, ordered.Count);
        Assert.Equal(ownerA.Node, ordered[0].Node);
        Assert.Equal(NodeId.Zero, ordered[0].By);
        Assert.Equal(self.Node, ordered[1].Node);
        Assert.Equal(a.NodeId, ordered[1].By);

        var xY = Fixtures.BlankCert(b, rank: 2, serial: 1, rights: MeshRights.Relay, by: a.NodeId);
        var yX = Fixtures.BlankCert(a, rank: 2, serial: 1, rights: MeshRights.Relay, by: b.NodeId);
        ordered = MeshMap.OrderSignerFirst(new[] { xY, yX });
        Assert.Equal(2, ordered.Count);
        Assert.Contains(ordered, cert => cert.Node == b.NodeId && cert.By == a.NodeId);
        Assert.Contains(ordered, cert => cert.Node == a.NodeId && cert.By == b.NodeId);

        Assert.Empty(MeshMap.OrderSignerFirst(Array.Empty<MeshCertificate>()));
        Assert.Single(MeshMap.OrderSignerFirst(new[] { ownerA, ownerA }));
        Assert.Throws<ArgumentNullException>(() => MeshMap.OrderSignerFirst(null!));
        Assert.Throws<ArgumentNullException>(() => MeshMap.OrderSignerFirst(new MeshCertificate[] { null! }));

        Assert.Equal(0, MeshMap.CompareVersion(1, 2, 1, 2));
        Assert.True(MeshMap.CompareVersion(2, 0, 1, uint.MaxValue) > 0);
        Assert.True(MeshMap.CompareVersion(1, 3, 1, 2) > 0);
        Assert.True(MeshMap.CompareVersion(1, 2, 1, 3) < 0);
    }
}
