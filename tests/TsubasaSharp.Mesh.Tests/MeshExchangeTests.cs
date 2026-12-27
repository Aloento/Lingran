namespace TsubasaSharp.Mesh.Tests;

public class MeshExchangeTests
{
    private static byte[] CopyDigest(MeshMap map) => map.ComputeHeldDigest();

    [Fact]
    public void EqualHeldDigest_StoresBaseline_AndSendsNothing()
    {
        MeshOwnerKeyPair owner = Fixtures.Owner();
        MeshNodeIdentity node = Fixtures.Node(2);
        var map = new MeshMap();
        map.AddCertificate(Fixtures.OwnerCert(owner, node, name: "a"));
        map.AddRecord(Fixtures.Record(node, owner, 1));
        var state = new MeshExchangeState(map);
        Assert.False(state.HasBaseline);

        MeshExchangeResult result = state.OnPeerHeld(new MeshHeldDeclaration(1, map.ComputeHeldDigest(), 0x1234));
        Assert.True(result.DigestsAgree);
        Assert.Equal(MeshExchangeMessageKind.None, result.Kind);
        Assert.False(result.HasMessages);
        Assert.Null(result.EncodeMapFrame());
        Assert.True(state.HasBaseline);
        Assert.Equal(2, state.BaselineCount);

        // The baseline is a snapshot: later changes to the local map do not alter it.
        map.AddRecord(Fixtures.Record(node, owner, 2));
        Assert.Equal(2, state.BaselineCount);
    }

    [Fact]
    public void DivergedBeforeAgreement_SendsList_ThenListAnswerMakesDigestsAgree()
    {
        MeshOwnerKeyPair owner = Fixtures.Owner();
        MeshNodeIdentity node = Fixtures.Node(2);
        var local = new MeshMap();
        local.AddCertificate(Fixtures.OwnerCert(owner, node, name: "a"));
        local.AddRecord(Fixtures.Record(node, owner, 1));
        var peer = new MeshMap();
        peer.AddCertificate(Fixtures.OwnerCert(owner, node, name: "a"));
        peer.AddRecord(Fixtures.Record(node, owner, 2));
        byte[] localDigest = CopyDigest(local);
        byte[] peerDigest = CopyDigest(peer);
        Assert.NotEqual(localDigest, peerDigest);

        var localState = new MeshExchangeState(local);
        var peerState = new MeshExchangeState(peer);
        MeshExchangeResult localFirst = localState.OnPeerHeld(new MeshHeldDeclaration(1, peerDigest, 0));
        MeshExchangeResult peerFirst = peerState.OnPeerHeld(new MeshHeldDeclaration(1, localDigest, 0));
        Assert.Equal(MeshExchangeMessageKind.List, localFirst.Kind);
        Assert.Equal(MeshExchangeMessageKind.List, peerFirst.Kind);
        Assert.False(localFirst.DigestsAgree);
        Assert.Single(localFirst.Messages);
        Assert.Single(peerFirst.Messages);

        MeshList localListMessage = MeshListCodec.Decode(Assert.Single(localFirst.Messages));
        MeshList peerListMessage = MeshListCodec.Decode(Assert.Single(peerFirst.Messages));
        Assert.Equal(2, localListMessage.Entries.Count);
        byte[] frame = localFirst.EncodeMapFrame()!;
        MeshMapFrame parsedFrame = MeshMapFrameCodec.Decode(frame);
        Assert.Equal(localFirst.Messages[0], Assert.Single(parsedFrame.Messages));

        // The peer answers the local list with the one newer record the local end lacks.
        MeshExchangeResult answer = peerState.OnPeerList(localListMessage);
        Assert.Equal(MeshExchangeMessageKind.Changes, answer.Kind);
        Assert.Single(answer.Messages);
        MeshRecord newer = MeshRecordCodec.Decode(answer.Messages[0]);
        Assert.Equal((uint)2, newer.Version);
        Assert.True(local.AddMessage(answer.Messages[0]));
        Assert.Equal(peerDigest, CopyDigest(local));

        // After local has taken the newer record, its answer to the peer's older list is empty.
        Assert.Equal(MeshExchangeMessageKind.None, localState.OnPeerList(peerListMessage).Kind);
        Assert.False(localState.OnPeerList(peerListMessage).HasMessages);

        // Equal held declarations then establish the incremental baseline on both ends.
        Assert.True(peerState.OnPeerHeld(new MeshHeldDeclaration(2, CopyDigest(local), 0x55)).DigestsAgree);
        Assert.True(localState.OnPeerHeld(new MeshHeldDeclaration(2, CopyDigest(peer), 0x55)).DigestsAgree);
        Assert.True(peerState.HasBaseline);
        Assert.True(localState.HasBaseline);
        Assert.Equal(2, peerState.BaselineCount);
    }

    [Fact]
    public void AfterAgreement_SendsOnlyEntriesChangedSinceBaseline_SignerBeforeSigned()
    {
        MeshOwnerKeyPair owner = Fixtures.Owner();
        MeshNodeIdentity a = Fixtures.Node(2);
        MeshNodeIdentity b = Fixtures.Node(3);
        MeshNodeIdentity c = Fixtures.Node(4);
        var local = new MeshMap();
        local.AddCertificate(Fixtures.OwnerCert(owner, a, name: "a"));
        local.AddRecord(Fixtures.Record(a, owner, 1));
        byte[] baselineDigest = CopyDigest(local);
        var state = new MeshExchangeState(local);
        Assert.True(state.OnPeerHeld(new MeshHeldDeclaration(1, baselineDigest, 0x11)).DigestsAgree);

        // Both new certificates and a newer record arrive after the baseline snapshot.
        local.AddCertificate(Fixtures.NodeCert(a, owner, b, rank: 2, serial: 10, rights: MeshRights.All, name: "b"));
        local.AddCertificate(Fixtures.NodeCert(b, owner, c, rank: 3, serial: 11, rights: MeshRights.All, name: "c"));
        local.AddRecord(Fixtures.Record(a, owner, 2));

        MeshExchangeResult result = state.OnPeerHeld(new MeshHeldDeclaration(2, baselineDigest, 0x12));
        Assert.False(result.DigestsAgree);
        Assert.Equal(MeshExchangeMessageKind.Changes, result.Kind);
        Assert.Equal(3, result.Messages.Count);
        MeshCertificate first = MeshCertificateCodec.Decode(result.Messages[0]);
        MeshCertificate second = MeshCertificateCodec.Decode(result.Messages[1]);
        MeshRecord record = MeshRecordCodec.Decode(result.Messages[2]);
        Assert.Equal(b.NodeId, first.Node);
        Assert.Equal(a.NodeId, first.By);
        Assert.Equal(c.NodeId, second.Node);
        Assert.Equal(first.Node, second.By);
        Assert.Equal(a.NodeId, record.Node);
        Assert.Equal((uint)2, record.Version);
        MeshMapFrameCodec.Decode(result.EncodeMapFrame()!);

        // Applying the changes to the baseline map reproduces the local map's held digest.
        MeshMap peer = new MeshMap();
        peer.AddCertificate(Fixtures.OwnerCert(owner, a, name: "a"));
        peer.AddRecord(Fixtures.Record(a, owner, 1));
        foreach (byte[] message in result.Messages) Assert.True(peer.AddMessage(message));
        Assert.Equal(CopyDigest(local), CopyDigest(peer));

        // Until the peer declares the new digest, the same baseline still yields the same changes.
        MeshExchangeResult repeated = state.OnPeerHeld(new MeshHeldDeclaration(2, baselineDigest, 0x12));
        Assert.Equal(result.Messages, repeated.Messages);
        Assert.True(state.OnPeerHeld(new MeshHeldDeclaration(2, CopyDigest(peer), 0x12)).DigestsAgree);
        Assert.Equal(4, state.BaselineCount);

        // A peer that diverges while the local map has not changed since the baseline gets nothing.
        MeshExchangeResult nothing = state.OnPeerHeld(new MeshHeldDeclaration(3, baselineDigest, 0x12));
        Assert.Equal(MeshExchangeMessageKind.None, nothing.Kind);
        Assert.False(nothing.DigestsAgree);
        Assert.False(nothing.HasMessages);
        Assert.Null(nothing.EncodeMapFrame());
    }

    [Fact]
    public void ResetBaseline_ReturnsToFullList_AfterChanges()
    {
        MeshOwnerKeyPair owner = Fixtures.Owner();
        MeshNodeIdentity node = Fixtures.Node(2);
        var map = new MeshMap();
        map.AddCertificate(Fixtures.OwnerCert(owner, node, name: "a"));
        map.AddRecord(Fixtures.Record(node, owner, 1));
        byte[] oldDigest = CopyDigest(map);
        var state = new MeshExchangeState(map);
        Assert.True(state.OnPeerHeld(new MeshHeldDeclaration(1, oldDigest, 0)).DigestsAgree);
        map.AddRecord(Fixtures.Record(node, owner, 2));
        Assert.Equal(MeshExchangeMessageKind.Changes, state.OnPeerHeld(new MeshHeldDeclaration(2, oldDigest, 0)).Kind);

        state.ResetBaseline();
        Assert.False(state.HasBaseline);
        MeshExchangeResult result = state.OnPeerHeld(new MeshHeldDeclaration(3, oldDigest, 0));
        Assert.Equal(MeshExchangeMessageKind.List, result.Kind);
        MeshList list = MeshListCodec.Decode(Assert.Single(result.Messages));
        Assert.Equal(2, list.Entries.Count);
        Assert.Equal((uint)2, list.Entries.Single(entry => entry.By == NodeId.AllOnes).Number);
    }

    [Fact]
    public void NullArgumentsAndInvalidPeerList_AreRejected()
    {
        var state = new MeshExchangeState(new MeshMap());
        Assert.Throws<ArgumentNullException>(() => new MeshExchangeState(null!));
        Assert.Throws<ArgumentNullException>(() => state.OnPeerHeld(null!));
        Assert.Throws<ArgumentNullException>(() => state.OnPeerList(null!));
        MeshList unsorted = new MeshList
        {
            First = MeshListKey.FromBytes(new byte[16]),
            Last = MeshListKey.FromBytes(Enumerable.Repeat((byte)0xFF, 16).ToArray()),
            Entries = new[]
            {
                new MeshListEntry(NodeId.FromBytes(new byte[] { 2, 0, 0, 0, 0, 0, 0, 0 }), NodeId.AllOnes, 1, 1),
                new MeshListEntry(NodeId.FromBytes(new byte[] { 1, 0, 0, 0, 0, 0, 0, 0 }), NodeId.AllOnes, 1, 1),
            },
        };
        Assert.Throws<ArgumentException>(() => state.OnPeerList(unsorted));
    }
}
