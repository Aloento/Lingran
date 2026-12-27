using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.Mesh.Tests;

public class ReducerTests
{
    private static string Hex(byte[] bytes) => Convert.ToHexString(bytes);

    private static string Snapshot(MeshReducerResult r)
    {
        var sb = new StringBuilder();
        sb.Append("owner=").Append(Hex(r.OwnerPublicKey)).Append('\n');
        foreach (var m in r.MemberList)
        {
            sb.Append("M|").Append(m.NodeId).Append('|').Append(m.Rank).Append('|').Append((int)m.Rights).Append('|').Append(m.Name).Append('|').Append(m.DeclaredName)
                .Append('|').Append(m.IsOwner).Append('|').Append(m.IsInvitationDerived).Append('|').Append(m.InvitationId).Append('|').Append(m.Serial).Append('|').Append(m.HeldBy)
                .Append('|').Append(m.HoldingCertificate is null ? "-" : Hex(MeshCertificateCodec.Encode(m.HoldingCertificate)))
                .Append('|').Append(m.SelfCertificate is null ? "-" : Hex(MeshCertificateCodec.Encode(m.SelfCertificate))).Append('\n');
        }
        foreach (var i in r.Invitations)
        {
            sb.Append("I|").Append(i.InvitationId).Append('|').Append(i.Rank).Append('|').Append((int)i.Rights).Append('|').Append(i.Expired).Append('|').Append(i.Consumed).Append('|').Append(i.Revoked)
                .Append('|').Append(i.JoinedNodeId).Append('|').Append(i.JoinCertificate is null ? "-" : Hex(MeshCertificateCodec.Encode(i.JoinCertificate))).Append('\n');
        }
        foreach (var c in r.KeptCertificates) sb.Append("C|").Append(Hex(MeshCertificateCodec.Encode(c))).Append('\n');
        foreach (var rec in r.KeptRecords) sb.Append("R|").Append(Hex(MeshRecordCodec.Encode(rec))).Append('\n');
        sb.Append("D|").Append(Hex(r.HeldDigest)).Append('\n');
        sb.Append("L|").Append(Hex(MeshListCodec.Encode(r.HeldList)));
        return sb.ToString();
    }

    private static IEnumerable<T[]> Permutations<T>(T[] items)
    {
        if (items.Length <= 1)
        {
            yield return items;
            yield break;
        }
        for (int i = 0; i < items.Length; i++)
        {
            var rest = items.Where((_, j) => j != i).ToArray();
            foreach (var tail in Permutations(rest))
            {
                var result = new T[items.Length];
                result[0] = items[i];
                Array.Copy(tail, 0, result, 1, tail.Length);
                yield return result;
            }
        }
    }

    [Fact]
    public void OwnerOnly_Reduce_ReturnsJustTheOwner_AndTheEmptyDigest()
    {
        using var owner = Fixtures.Owner(0x01);
        var result = MeshReducer.Reduce(owner.PublicKey, [], [], Fixtures.AtInvitation);

        var member = Assert.Single(result.MemberList);
        Assert.True(member.IsOwner);
        Assert.Equal(NodeId.FromEd25519PublicKey(owner.PublicKey), member.NodeId);
        Assert.Equal(0u, member.Rank);
        Assert.Equal(MeshRights.All, member.Rights);
        Assert.Equal(string.Empty, member.Name);
        Assert.Equal(owner.PublicKey, member.Ed25519PublicKey);
        Assert.Empty(result.KeptCertificates);
        Assert.Empty(result.KeptRecords);
        Assert.Empty(result.Invitations);
        Assert.Empty(result.HeldEntries);
        Assert.Equal(SHA256.HashData([])[..8], result.HeldDigest);
        Assert.Empty(MeshListCodec.Decode(MeshListCodec.Encode(result.HeldList)).Entries);
        Assert.True(result.TryGetMember(member.NodeId, out var lookedUp));
        Assert.Same(member, lookedUp);
        Assert.False(result.TryGetMember(NodeId.FromBytes(new byte[8]), out _));
        Assert.Equal(owner.PublicKey, result.OwnerPublicKey);
    }

    [Fact]
    public void OwnerCertificate_Admits_AndRightsAreAttenuatedByTheSigner()
    {
        using var owner = Fixtures.Owner(0x10);
        using var signer = Fixtures.Node(0x11);
        using var child = Fixtures.Node(0x12);
        using var other = Fixtures.Node(0x13);
        var signerCert = Fixtures.OwnerCert(owner, signer, rank: 1, serial: 10, rights: MeshRights.Admit | MeshRights.Open | MeshRights.Manage, name: "signer");
        var unsigned = Fixtures.BlankCert(child, 2, 20, MeshRights.All, "child", signer.NodeId) with
        {
            Behind = [new MeshBehindNetwork(Fixtures.Addr(10, 0, 0, 0), 8)],
            Reached = [new MeshReachedAddress(Fixtures.Addr(192, 0, 2, 20), 443)],
            Allow = [new MeshAllowedAccess(other.NodeId, "https")],
        };
        var childCert = MeshCertificateCodec.SignWithNode(unsigned, signer, owner.PublicKey);
        var result = MeshReducer.Reduce(owner.PublicKey, [signerCert, childCert], [], Fixtures.AtInvitation);

        Assert.Equal(3, result.MemberList.Count);
        Assert.True(result.TryGetMember(child.NodeId, out var member));
        Assert.NotNull(member);
        Assert.Equal(2u, member!.Rank);
        Assert.Equal((MeshRights.Relay | MeshRights.Exit | MeshRights.Open | MeshRights.Admit | MeshRights.Manage), member.Rights);
        Assert.False((member.Rights & MeshRights.Leave) != 0);
        Assert.Equal(20u, member.Serial);
        Assert.Equal(signer.NodeId, member.HeldBy);
        Assert.Equal("child", member.Name);
        Assert.Equal(child.NodeId, member.HoldingCertificate!.Node);
        Assert.Equal(childCert.Signature, member.HoldingCertificate.Signature);
        Assert.Single(member.Behind);
        Assert.Equal(8, member.Behind[0].Bits);
        Assert.Single(member.Reached);
        Assert.Equal(443, member.Reached[0].Port);
        var allowed = Assert.Single(member.Allow);
        Assert.Equal(other.NodeId, allowed.Node);
        Assert.Equal("https", allowed.What);
        Assert.Equal(new[] { MeshListCodec.EntryFor(signerCert), MeshListCodec.EntryFor(childCert) }, result.KeptCertificates.Select(MeshListCodec.EntryFor).ToArray());

        using var closedSigner = Fixtures.Node(0x14);
        using var closedChild = Fixtures.Node(0x15);
        var closedSignerCert = Fixtures.OwnerCert(owner, closedSigner, rank: 1, serial: 1, rights: MeshRights.Admit | MeshRights.Manage, name: "closed");
        var closedUnsigned = Fixtures.BlankCert(closedChild, 2, 1, MeshRights.All, "closed-child", closedSigner.NodeId) with
        {
            Allow = [new MeshAllowedAccess(other.NodeId, "https")],
        };
        var closedChildCert = MeshCertificateCodec.SignWithNode(closedUnsigned, closedSigner, owner.PublicKey);
        var closed = MeshReducer.Reduce(owner.PublicKey, [closedSignerCert, closedChildCert], [], Fixtures.AtInvitation);
        Assert.True(closed.TryGetMember(closedChild.NodeId, out var closedMember));
        Assert.NotNull(closedMember);
        Assert.Equal((MeshRights.Relay | MeshRights.Exit | MeshRights.Admit | MeshRights.Manage), closedMember!.Rights);
        Assert.Empty(closedMember.Allow);
    }

    [Fact]
    public void SelfCertificates_SpeakOnlyNameAndReached_AndOnlyWhenLater()
    {
        using var owner = Fixtures.Owner(0x20);
        using var node = Fixtures.Node(0x21);
        using var other = Fixtures.Node(0x22);
        var firstReached = new[] { new MeshReachedAddress(Fixtures.Addr(192, 0, 2, 10), 1000) };
        var secondReached = new[] { new MeshReachedAddress(Fixtures.Addr(192, 0, 2, 20), 2000) };
        var holdingUnsigned = Fixtures.BlankCert(node, 1, 10, MeshRights.Relay | MeshRights.Open | MeshRights.Admit | MeshRights.Manage, "held", NodeId.Zero) with
        {
            Behind = [new MeshBehindNetwork(Fixtures.Addr(10, 0, 0, 0), 8)],
            Reached = firstReached,
            Allow = [new MeshAllowedAccess(other.NodeId, "https")],
        };
        var holding = MeshCertificateCodec.SignWithOwner(holdingUnsigned, owner);
        var earlySelf = Fixtures.SelfCert(node, owner, rank: 1, serial: 9, name: "early", reached: secondReached);
        var early = MeshReducer.Reduce(owner.PublicKey, [holding, earlySelf], [], Fixtures.AtInvitation);
        Assert.True(early.TryGetMember(node.NodeId, out var earlyMember));
        Assert.NotNull(earlyMember);
        Assert.Equal("held", earlyMember!.Name);
        Assert.Equal(firstReached, earlyMember.Reached);
        Assert.Null(earlyMember.SelfCertificate);
        Assert.DoesNotContain(early.KeptCertificates, c => c.By == node.NodeId);

        var lateUnsigned = Fixtures.BlankCert(node, 9, 11, MeshRights.All, "new-name", node.NodeId) with
        {
            Behind = [new MeshBehindNetwork(Fixtures.Addr(172, 16, 0, 0), 12)],
            Reached = secondReached,
            Allow = [new MeshAllowedAccess(other.NodeId, "ssh")],
        };
        var lateSelf = MeshCertificateCodec.SignWithNode(lateUnsigned, node, owner.PublicKey);
        var late = MeshReducer.Reduce(owner.PublicKey, [lateSelf, holding, earlySelf, lateSelf], [], Fixtures.AtInvitation);
        Assert.True(late.TryGetMember(node.NodeId, out var lateMember));
        Assert.NotNull(lateMember);
        Assert.Equal("new-name", lateMember!.Name);
        Assert.Equal(secondReached, lateMember.Reached);
        Assert.Equal(holdingUnsigned.Behind, lateMember.Behind);
        Assert.Equal(holdingUnsigned.Allow, lateMember.Allow);
        Assert.Equal(MeshRights.Relay | MeshRights.Open | MeshRights.Admit | MeshRights.Manage, lateMember.Rights);
        Assert.False((lateMember.Rights & MeshRights.Leave) != 0);
        Assert.Equal(1u, lateMember.Rank);
        Assert.Equal(10u, lateMember.Serial);
        Assert.Equal(holding.Signature, lateMember.HoldingCertificate!.Signature);
        Assert.NotNull(lateMember.SelfCertificate);
        Assert.Equal(lateSelf.Signature, lateMember.SelfCertificate.Signature);
        Assert.Equal(new[] { MeshListCodec.EntryFor(holding), MeshListCodec.EntryFor(lateSelf) }, late.KeptCertificates.Select(MeshListCodec.EntryFor).ToArray());

        // The owner is a node too: a self-signed owner certificate gives the owner a name and reached list,
        // but never changes rank 0 or the owner's all rights.
        using var selfOwner = Fixtures.Owner(0x30);
        using var ownerAsNode = Fixtures.Node(0x30);
        Assert.Equal(NodeId.FromEd25519PublicKey(selfOwner.PublicKey), ownerAsNode.NodeId);
        var ownerSelf = Fixtures.SelfCert(ownerAsNode, selfOwner, rank: 5, serial: 1, name: "home", reached: firstReached);
        var ownerResult = MeshReducer.Reduce(selfOwner.PublicKey, [ownerSelf], [], Fixtures.AtInvitation);
        var ownerMember = Assert.Single(ownerResult.MemberList);
        Assert.True(ownerMember.IsOwner);
        Assert.Equal(0u, ownerMember.Rank);
        Assert.Equal(MeshRights.All, ownerMember.Rights);
        Assert.Equal("home", ownerMember.Name);
        Assert.Equal(firstReached, ownerMember.Reached);
        Assert.Equal(ownerSelf.Signature, ownerMember.SelfCertificate!.Signature);
        Assert.Single(ownerResult.KeptCertificates);
        Assert.Equal(Hex(MeshListCodec.EntryFor(ownerSelf).Key.ToArray()), Hex(ownerResult.HeldEntries[0].Key.ToArray()));
    }

    [Fact]
    public void RankLadder_UsesLowestCountingRank_LatestCountingCertificateHolds_SignerMustBeLowerAndAdmit()
    {
        using var owner = Fixtures.Owner(0x31);
        using var a = Fixtures.Node(0x32);
        using var b = Fixtures.Node(0x33);
        using var c = Fixtures.Node(0x34);
        using var d = Fixtures.Node(0x35);
        using var g = Fixtures.Node(0x36);
        using var h = Fixtures.Node(0x37);
        using var admitless = Fixtures.Node(0x38);
        using var x = Fixtures.Node(0x39);
        using var y = Fixtures.Node(0x3A);

        var certA = Fixtures.OwnerCert(owner, a, rank: 2, serial: 1, rights: MeshRights.All, name: "a");
        var certB1 = Fixtures.NodeCert(a, owner, b, rank: 3, serial: 1, rights: MeshRights.All, name: "b");
        var certB2 = Fixtures.NodeCert(a, owner, b, rank: 4, serial: 2, rights: MeshRights.Open | MeshRights.Admit, name: "b");
        var certC1 = Fixtures.NodeCert(b, owner, c, rank: 4, serial: 1, rights: MeshRights.All, name: "c");
        var certC2BadRank = Fixtures.NodeCert(b, owner, c, rank: 3, serial: 2, rights: MeshRights.All, name: "c");
        var certDBadRank = Fixtures.NodeCert(c, owner, d, rank: 3, serial: 1, rights: MeshRights.All, name: "d");
        var certG1 = Fixtures.OwnerCert(owner, g, rank: 1, serial: 5, rights: MeshRights.Relay, name: "g");
        var certG2BadSigner = Fixtures.NodeCert(a, owner, g, rank: 3, serial: 99, rights: MeshRights.All, name: "g");
        var certH1 = Fixtures.OwnerCert(owner, h, rank: 5, serial: 10, rights: MeshRights.Manage, name: "h");
        var certH2 = Fixtures.NodeCert(a, owner, h, rank: 3, serial: 2, rights: MeshRights.Relay, name: "h");
        var certAdmitless = Fixtures.OwnerCert(owner, admitless, rank: 1, serial: 1, rights: MeshRights.Open | MeshRights.Manage | MeshRights.Relay, name: "admitless");
        var certXBadSigner = Fixtures.NodeCert(admitless, owner, x, rank: 2, serial: 1, rights: MeshRights.All, name: "x");
        var certYEqualRank = Fixtures.NodeCert(a, owner, y, rank: 2, serial: 1, rights: MeshRights.All, name: "y");

        MeshCertificate[] all = [certA, certB1, certB2, certC1, certC2BadRank, certDBadRank, certG1, certG2BadSigner, certH1, certH2, certAdmitless, certXBadSigner, certYEqualRank];
        var result = MeshReducer.Reduce(owner.PublicKey, all, [], Fixtures.AtInvitation);
        NodeId[] present = result.MemberList.Select(m => m.NodeId).OrderBy(id => id).ToArray();
        NodeId[] expectedPresent = new[] { NodeId.FromEd25519PublicKey(owner.PublicKey), a.NodeId, b.NodeId, c.NodeId, g.NodeId, h.NodeId, admitless.NodeId }.OrderBy(id => id).ToArray();
        Assert.Equal(expectedPresent, present);

        Assert.True(result.TryGetMember(b.NodeId, out var memberB));
        Assert.NotNull(memberB);
        Assert.Equal(3u, memberB!.Rank);
        Assert.Equal((MeshRights.Open | MeshRights.Admit), memberB!.Rights);
        Assert.Equal(2u, memberB.Serial);
        Assert.Equal(2u, memberB.HoldingCertificate!.Serial);
        Assert.Equal(a.NodeId, memberB.HeldBy);

        Assert.True(result.TryGetMember(c.NodeId, out var memberC));
        Assert.NotNull(memberC);
        Assert.Equal(4u, memberC!.Rank);
        Assert.Equal(1u, memberC.Serial);
        Assert.Equal((MeshRights.Relay | MeshRights.Exit | MeshRights.Open | MeshRights.Admit), memberC.Rights);

        Assert.True(result.TryGetMember(g.NodeId, out var memberG));
        Assert.NotNull(memberG);
        Assert.Equal(1u, memberG!.Rank);
        Assert.Equal(MeshRights.Relay, memberG.Rights);
        Assert.Equal(5u, memberG.Serial);
        Assert.Equal(NodeId.Zero, memberG.HeldBy);

        Assert.True(result.TryGetMember(h.NodeId, out var memberH));
        Assert.NotNull(memberH);
        Assert.Equal(3u, memberH!.Rank);
        Assert.Equal(10u, memberH.Serial);
        Assert.Equal(MeshRights.Manage, memberH.Rights);
        Assert.Equal(NodeId.Zero, memberH.HeldBy);
        Assert.Equal(5u, memberH.HoldingCertificate!.Rank);

        Assert.Equal(0u, result.Members[NodeId.FromEd25519PublicKey(owner.PublicKey)].Rank);
        Assert.DoesNotContain(d.NodeId, present);
        Assert.DoesNotContain(x.NodeId, present);
        Assert.DoesNotContain(y.NodeId, present);
        Assert.DoesNotContain(result.KeptCertificates, cc => cc.Node == d.NodeId || cc.Node == x.NodeId || cc.Node == y.NodeId);
    }

    [Fact]
    public void Removal_CascadesToCertificatesSignedOnlyByRemovedNode_AndIsOrderIndependent()
    {
        using var owner = Fixtures.Owner(0x40);
        using var a = Fixtures.Node(0x41);
        using var b = Fixtures.Node(0x42);
        using var c = Fixtures.Node(0x43);
        using var d = Fixtures.Node(0x44);

        var certA = Fixtures.OwnerCert(owner, a, rank: 1, serial: 1, rights: MeshRights.All, name: "a");
        var certB = Fixtures.NodeCert(a, owner, b, rank: 2, serial: 1, rights: MeshRights.All, name: "b");
        var certC = Fixtures.NodeCert(a, owner, c, rank: 2, serial: 2, rights: MeshRights.All, name: "c");
        var certD = Fixtures.NodeCert(b, owner, d, rank: 3, serial: 1, rights: MeshRights.All, name: "d");
        var goneB = Fixtures.OwnerCert(owner, b, rank: 1, serial: 2, rights: MeshRights.Gone, name: "b");
        MeshCertificate[] certs = [certA, certB, certC, certD, goneB];

        var beforeRemoval = MeshReducer.Reduce(owner.PublicKey, [certA, certB, certC, certD], [], Fixtures.AtInvitation);
        Assert.True(beforeRemoval.TryGetMember(d.NodeId, out var beforeD));
        Assert.NotNull(beforeD);
        Assert.Equal(3u, beforeD!.Rank);

        var recA = Fixtures.Record(a, owner, version: 3);
        var recB = Fixtures.Record(b, owner, version: 5);
        var recC = Fixtures.Record(c, owner, version: 2);
        var recD = Fixtures.Record(d, owner, version: 1);
        MeshRecord[] records = [recA, recB, recC, recD];

        var result = MeshReducer.Reduce(owner.PublicKey, certs, records, Fixtures.AtInvitation);
        NodeId[] expectedNodes = new[] { NodeId.FromEd25519PublicKey(owner.PublicKey), a.NodeId, c.NodeId }.OrderBy(id => id).ToArray();
        Assert.Equal(expectedNodes, result.MemberList.Select(m => m.NodeId).OrderBy(id => id).ToArray());
        Assert.False(result.TryGetMember(b.NodeId, out _));
        Assert.False(result.TryGetMember(d.NodeId, out _));

        // The removal (bit 15) certificate is the holding certificate of b and stays in the held map;
        // certificates b signed for itself/d and every record of b or d vanish.
        var keptEncodings = result.KeptCertificates.Select(MeshCertificateCodec.Encode).Select(Convert.ToHexString).ToList();
        Assert.Contains(Convert.ToHexString(MeshCertificateCodec.Encode(certA)), keptEncodings);
        Assert.Contains(Convert.ToHexString(MeshCertificateCodec.Encode(certC)), keptEncodings);
        Assert.Contains(Convert.ToHexString(MeshCertificateCodec.Encode(goneB)), keptEncodings);
        Assert.DoesNotContain(Convert.ToHexString(MeshCertificateCodec.Encode(certB)), keptEncodings);
        Assert.DoesNotContain(Convert.ToHexString(MeshCertificateCodec.Encode(certD)), keptEncodings);
        Assert.Equal(3, result.KeptCertificates.Count);
        Assert.Equal(new[] { recA.Version, recC.Version }.OrderBy(v => v).ToArray(), result.KeptRecords.Select(r => r.Version).OrderBy(v => v).ToArray());
        Assert.Equal(5, result.HeldEntries.Count);
        Assert.Equal(result.KeptCertificates.Count + result.KeptRecords.Count, result.HeldEntries.Count);
        for (int i = 1; i < result.HeldEntries.Count; i++) Assert.True(result.HeldEntries[i - 1].Key < result.HeldEntries[i].Key);
        for (int i = 1; i < result.KeptRecords.Count; i++) Assert.True(result.KeptRecords[i - 1].Node < result.KeptRecords[i].Node);

        // Every ordering of the certificates, with the records forward, backward or duplicated, reduces
        // to exactly the same members, kept messages, held list and digest.
        string expected = Snapshot(result);
        int permutations = 0;
        foreach (var permutation in Permutations(certs))
        {
            permutations++;
            Assert.Equal(expected, Snapshot(MeshReducer.Reduce(owner.PublicKey, permutation, records, Fixtures.AtInvitation)));
            Assert.Equal(expected, Snapshot(MeshReducer.Reduce(owner.PublicKey, permutation.Concat(permutation).ToArray(), records.Reverse().Concat(records).ToArray(), Fixtures.AtInvitation)));
        }
        Assert.Equal(120, permutations);
    }

    [Fact]
    public void Records_AreKeptOnlyForMembers_HighestVersionHolds_AndStaleSelfNeedsHigherVersion()
    {
        using var owner = Fixtures.Owner(0x50);
        using var a = Fixtures.Node(0x51);
        using var b = Fixtures.Node(0x52);
        using var stranger = Fixtures.Node(0x53);
        var certA = Fixtures.OwnerCert(owner, a, rank: 1, serial: 1, rights: MeshRights.All, name: "a");

        var recA3 = Fixtures.Record(a, owner, version: 3);
        var recA5 = Fixtures.Record(a, owner, version: 5,
            endpoints: [new MeshRecordEndpoint(Fixtures.Addr(203, 0, 113, 1), 9000, 0)],
            neighbors: [new MeshRecordNeighbor(b.NodeId, 100, 5, 50, 0)],
            wanted: [b.NodeId],
            runs: [9, 8, 7],
            extensions: [1, 2, 3]);
        var recA9Tampered = Fixtures.Record(a, owner, version: 9) with { Runs = [0xEE] };
        var recA7WrongKey = Fixtures.Record(a, owner, version: 7) with { Endpoints = [new MeshRecordEndpoint(Fixtures.Addr(198, 51, 100, 1), 1, 0)] };
        var recB10 = Fixtures.Record(b, owner, version: 10);
        var recStranger100 = Fixtures.Record(stranger, owner, version: 100);

        MeshRecord[] records = [recA3, recB10, recA5, recA9Tampered, recA7WrongKey, recStranger100, recA5];
        var result = MeshReducer.Reduce(owner.PublicKey, [certA], records, Fixtures.AtInvitation);
        var kept = Assert.Single(result.KeptRecords);
        Assert.Equal(5u, kept.Version);
        Assert.Equal(a.NodeId, kept.Node);
        Assert.Equal(new byte[] { 9, 8, 7 }, kept.Runs);
        Assert.Equal(new byte[] { 1, 2, 3 }, kept.Extensions);
        Assert.Single(kept.Endpoints);
        Assert.Equal(9000, kept.Endpoints[0].Port);
        Assert.Single(kept.Neighbors);
        Assert.Equal(100, kept.Neighbors[0].RoundTrip);
        Assert.Equal(new[] { b.NodeId }, kept.Wanted);
        Assert.Equal(new[] { MeshListCodec.EntryFor(certA), MeshListCodec.EntryFor(kept) }, result.HeldEntries.ToArray());
        Assert.Equal(2, result.HeldEntries.Count);
        Assert.Single(result.KeptCertificates);

        // A record from a non-member is dropped even if its self-signature is valid.
        Assert.DoesNotContain(result.KeptRecords, r => r.Node == b.NodeId || r.Node == stranger.NodeId);

        // Once b belongs its record is kept too, ordered by node ID.
        var certB = Fixtures.OwnerCert(owner, b, rank: 2, serial: 1, rights: MeshRights.All, name: "b");
        var withB = MeshReducer.Reduce(owner.PublicKey, [certA, certB], records, Fixtures.AtInvitation);
        Assert.Equal(2, withB.KeptRecords.Count);
        Assert.Equal(new[] { 5u, 10u }, withB.KeptRecords.Select(r => r.Version).ToArray());
        Assert.True(withB.KeptRecords[0].Node < withB.KeptRecords[1].Node);

        // The node's own version rule: a later seen record forces one with a higher version yet.
        Assert.Equal(6u, MeshRecordVersion.NextIfStale(a.NodeId, 4, [recA3, recA5, recB10]));
        Assert.Equal(5u, MeshRecordVersion.NextIfStale(a.NodeId, 5, [recA3, recA5, recB10]));
        Assert.Equal(10u, MeshRecordVersion.NextIfStale(a.NodeId, 10, [recA3, recA5, recB10]));
        Assert.Equal(11u, MeshRecordVersion.NextIfStale(b.NodeId, 1, [recA5, recB10]));
        Assert.Equal(3u, MeshRecordVersion.NextIfStale(stranger.NodeId, 3, [recA5, recB10]));
        Assert.Equal(3u, MeshRecordVersion.NextIfStale(a.NodeId, 3, null));
        Assert.Equal(5u, MeshRecordVersion.NextAfter(4));
        Assert.Throws<InvalidOperationException>(() => MeshRecordVersion.NextAfter(uint.MaxValue));
        var recA1 = Fixtures.Record(a, owner, version: 1);
        Assert.Equal(1u, MeshRecordVersion.NextIfStale(a.NodeId, 1, [recA1]));
        using var maxNode = Fixtures.Node(0x54);
        var recMax = Fixtures.Record(maxNode, owner, version: uint.MaxValue);
        Assert.Throws<InvalidOperationException>(() => MeshRecordVersion.NextIfStale(maxNode.NodeId, 10, [recMax]));
    }

    [Fact]
    public void ReduceMessages_SkipsMalformedInput_AndMatchesTypedReduce()
    {
        using var owner = Fixtures.Owner(0x60);
        using var a = Fixtures.Node(0x61);
        var certA = Fixtures.OwnerCert(owner, a, rank: 1, serial: 3, rights: MeshRights.All, name: "a");
        var recA = Fixtures.Record(a, owner, version: 2);
        var typed = MeshReducer.Reduce(owner.PublicKey, [certA], [recA], Fixtures.AtInvitation);
        byte[] certMessage = MeshCertificateCodec.Encode(certA);
        byte[] recMessage = MeshRecordCodec.Encode(recA);
        var fromMessages = MeshReducer.ReduceMessages(owner.PublicKey,
            [certMessage, certMessage, certMessage[..^1], [0xFF, 0x00], []],
            [recMessage, recMessage, recMessage[..^3], [0x02], []],
            Fixtures.AtInvitation);
        Assert.Equal(Snapshot(typed), Snapshot(fromMessages));
        var empty = MeshReducer.ReduceMessages(owner.PublicKey, null, null, Fixtures.AtInvitation);
        Assert.Single(empty.MemberList);
        Assert.True(empty.MemberList[0].IsOwner);

        // Decoded messages carrying a flipped signature byte are skipped, not trusted.
        byte[] forged = (byte[])certMessage.Clone();
        forged[^1] ^= 0x80;
        var fromForged = MeshReducer.ReduceMessages(owner.PublicKey, [forged], [], Fixtures.AtInvitation);
        Assert.Single(fromForged.MemberList);
        Assert.True(fromForged.MemberList[0].IsOwner);
    }

    [Fact]
    public void HeldList_CoversEverythingKept_AndDigestMatchesSha256OfSortedRawEntries()
    {
        using var owner = Fixtures.Owner(0x70);
        using var a = Fixtures.Node(0x71);
        using var b = Fixtures.Node(0x72);
        var certA = Fixtures.OwnerCert(owner, a, rank: 1, serial: 7, rights: MeshRights.All, name: "alpha");
        var certB = Fixtures.OwnerCert(owner, b, rank: 1, serial: 3, rights: MeshRights.Manage, name: "beta");
        var recA = Fixtures.Record(a, owner, version: 4);
        var recB = Fixtures.Record(b, owner, version: 8);
        var result = MeshReducer.Reduce(owner.PublicKey, [certB, certA], [recB, recA], Fixtures.AtInvitation);

        Assert.Equal(4, result.HeldEntries.Count);
        Assert.Equal(result.HeldEntries[0].Key, result.HeldList.First);
        Assert.Equal(result.HeldEntries[^1].Key, result.HeldList.Last);
        Assert.Equal(result.HeldEntries.ToArray(), result.HeldList.Entries.ToArray());
        var encodedList = MeshListCodec.Encode(result.HeldList);
        Assert.Equal(encodedList, MeshListCodec.Encode(MeshListCodec.Decode(encodedList)));
        Assert.Equal(34 + 24 * 4, encodedList.Length);
        byte[] raw = new byte[24 * 4];
        for (int i = 0; i < 4; i++) result.HeldEntries[i].WriteTo(raw.AsSpan(i * 24, 24));
        Assert.Equal(SHA256.HashData(raw)[..8], result.HeldDigest);
        Assert.Equal(result.HeldDigest, MeshHeldDigest.Compute(result.HeldEntries));
        Assert.Equal(result.HeldDigest, result.HeldList.Entries.Count == 0 ? new byte[8] : MeshHeldDigest.Compute(result.HeldList.Entries));

        // Time and unrelated records do not change the held list for a regular membership.
        var later = MeshReducer.Reduce(owner.PublicKey, [certA, certB], [recA, recB], Fixtures.AtInvitation + 10_000_000);
        Assert.Equal(result.HeldDigest, later.HeldDigest);
        Assert.Equal(new[] { MeshListCodec.EntryFor(certA), MeshListCodec.EntryFor(certB), MeshListCodec.EntryFor(recA), MeshListCodec.EntryFor(recB) }.Select(e => e.Key).OrderBy(k => k), result.HeldEntries.Select(e => e.Key));
        Assert.Equal(result.HeldEntries.Count, result.KeptCertificates.Count + result.KeptRecords.Count);
    }
}
