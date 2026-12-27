using System.Buffers.Binary;
using System.Text;

namespace TsubasaSharp.Mesh.Tests;

public sealed class ShareFileTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "tsubasa-mesh-sharefile-tests", Guid.NewGuid().ToString("N"));

    public ShareFileTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private string PathIn(string name) => Path.Combine(_root, name);

    private static byte[] Container(IReadOnlyList<byte[]> grants, IReadOnlyList<byte[]> revocations)
    {
        using var stream = new MemoryStream();
        stream.Write(Encoding.ASCII.GetBytes("TSBSHR01"));
        stream.WriteByte(1);
        WriteList(stream, grants);
        WriteList(stream, revocations);
        return stream.ToArray();
    }

    private static void WriteList(Stream stream, IReadOnlyList<byte[]> items)
    {
        Span<byte> raw = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(raw, (uint)items.Count);
        stream.Write(raw);
        foreach (byte[] item in items)
        {
            BinaryPrimitives.WriteUInt32BigEndian(raw, (uint)item.Length);
            stream.Write(raw);
            stream.Write(item);
        }
    }

    [Fact]
    public void SaveLoad_RoundTrips_Sorts_Dedupes_IsDeterministic_AndOwnerOnly()
    {
        using MeshOwnerKeyPair owner = Fixtures.Owner(0x51);
        using MeshNodeIdentity grantor = Fixtures.Node(0x52);
        using MeshNodeIdentity guest = Fixtures.Node(0x53);
        using MeshNodeIdentity relay = Fixtures.Node(0x54);
        MeshShareGrant g1 = Fixtures.ShareGrant(owner, grantor, guest, MeshShareTarget.ForPort(443), serial: 1000, expires: 2000);
        MeshShareGrant g2 = Fixtures.ShareGrant(owner, grantor, guest, MeshShareTarget.ForExit(), serial: 2000, expires: 2600, relays: [relay.NodeId]);
        MeshShareRevocation rev1 = MeshShareRevocationCodec.SignForGrant(g1, grantor, owner.PublicKey, 1100);
        MeshShareRevocation rev2 = MeshShareRevocationCodec.SignForGrant(g1, grantor, owner.PublicKey, 1200);

        string stateDir = PathIn("state");
        Assert.Empty(MeshShareFile.Load(stateDir).Grants);
        Assert.Empty(MeshShareFile.Load(stateDir).Revocations);

        byte[] bytesA = MeshShareFile.Serialize(new[] { g1, g2, g1 }, new[] { rev1, rev2, rev1 });
        byte[] bytesB = MeshShareFile.Serialize(new[] { g2, g1 }, new[] { rev2, rev1 });
        Assert.Equal(bytesA, bytesB);
        Assert.True(bytesA.Length > 17);
        Assert.Equal("TSBSHR01", Encoding.ASCII.GetString(bytesA, 0, 8));
        Assert.Equal(1, bytesA[8]);
        Assert.Equal(2u, BinaryPrimitives.ReadUInt32BigEndian(bytesA.AsSpan(9, 4)));
        Assert.Equal(1u, BinaryPrimitives.ReadUInt32BigEndian(bytesA.AsSpan(bytesA.Length - 165 - 8, 4)));

        MeshShareFileContent loaded = MeshShareFile.Deserialize(bytesA);
        Assert.Equal(2, loaded.Grants.Count);
        string[] expectedIds = new[] { g1.Id(), g2.Id() }.OrderBy(id => id, StringComparer.Ordinal).ToArray();
        Assert.Equal(expectedIds, loaded.Grants.Select(grant => grant.Id()).ToArray());
        MeshShareRevocation storedRevocation = Assert.Single(loaded.Revocations);
        Assert.Equal(1200u, storedRevocation.Serial);
        Assert.Equal(rev2.GrantIdHex, storedRevocation.GrantIdHex);

        byte[] saved = MeshShareFile.Save(stateDir, new[] { g2, g1 }, new[] { rev1, rev2 });
        Assert.Equal(bytesA, saved);
        string sharesPath = Path.Combine(stateDir, MeshShareFile.FileName);
        Assert.Equal(bytesA, File.ReadAllBytes(sharesPath));
        Assert.True(MeshFileStore.IsOwnerOnlyFile(sharesPath));
        MeshShareFileContent reloaded = MeshShareFile.Load(stateDir);
        Assert.Equal(2, reloaded.Grants.Count);
        Assert.Single(reloaded.Revocations);

        string emptyDir = PathIn("empty");
        byte[] empty = MeshShareFile.Save(emptyDir, Array.Empty<MeshShareGrant>(), Array.Empty<MeshShareRevocation>());
        Assert.Equal(17, empty.Length);
        MeshShareFileContent emptyLoaded = MeshShareFile.Deserialize(empty);
        Assert.Empty(emptyLoaded.Grants);
        Assert.Empty(emptyLoaded.Revocations);
        Assert.Empty(MeshShareFile.Load(emptyDir).Grants);

        Assert.Throws<ArgumentException>(() => { MeshShareFile.Load(" "); });
        Assert.Throws<ArgumentException>(() => { MeshShareFile.Load(null!); });
        Assert.Throws<ArgumentNullException>(() => { MeshShareFile.Serialize(null!, Array.Empty<MeshShareRevocation>()); });
        Assert.Throws<ArgumentNullException>(() => { MeshShareFile.Serialize(Array.Empty<MeshShareGrant>(), null!); });
        Assert.Throws<ArgumentNullException>(() => { MeshShareFile.Serialize(new MeshShareGrant[] { null! }, Array.Empty<MeshShareRevocation>()); });
        Assert.Throws<ArgumentNullException>(() => { MeshShareFile.Serialize(new[] { g1 }, new MeshShareRevocation[] { null! }); });
        Assert.Throws<ArgumentNullException>(() => { MeshShareFile.Save(null!, Array.Empty<MeshShareGrant>(), Array.Empty<MeshShareRevocation>()); });
    }

    [Fact]
    public void InvalidContainers_AndForgedEntries_AreRejected_WhileForgedSavesLeaveNoFile()
    {
        using MeshOwnerKeyPair owner = Fixtures.Owner(0x61);
        using MeshNodeIdentity grantor = Fixtures.Node(0x62);
        using MeshNodeIdentity guest = Fixtures.Node(0x63);
        MeshShareGrant grant = Fixtures.ShareGrant(owner, grantor, guest, MeshShareTarget.ForPort(8443));
        MeshShareRevocation revocation = MeshShareRevocationCodec.SignForGrant(grant, grantor, owner.PublicKey, 1500);
        byte[] good = MeshShareFile.Serialize(new[] { grant }, new[] { revocation });

        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(good.AsSpan(0, good.Length - 1)); });
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(good.AsSpan(0, 12)); });
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(ReadOnlySpan<byte>.Empty); });
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17 }); });

        byte[] trailing = new byte[good.Length + 1];
        good.CopyTo(trailing, 0);
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(trailing); });
        byte[] badMagic = good.ToArray();
        badMagic[0] ^= 0xFF;
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(badMagic); });
        byte[] badVersion = good.ToArray();
        badVersion[8] = 2;
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(badVersion); });
        byte[] hugeGrantCount = good.ToArray();
        BinaryPrimitives.WriteUInt32BigEndian(hugeGrantCount.AsSpan(9, 4), 0xFFFFFFFF);
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(hugeGrantCount); });
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(new byte[] { (byte)'T', (byte)'S', (byte)'B', (byte)'S', (byte)'H', (byte)'R', (byte)'0', (byte)'1', 1, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF }); });
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(Container(new[] { new byte[] { 1, 2, 3 } }, Array.Empty<byte[]>())); });
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(Container(new[] { Array.Empty<byte>() }, Array.Empty<byte[]>())); });
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(Container(Array.Empty<byte[]>(), new[] { new byte[] { 4, 5 } })); });

        byte[] tamperedGrant = good.ToArray();
        uint grantLength = BinaryPrimitives.ReadUInt32BigEndian(tamperedGrant.AsSpan(13, 4));
        tamperedGrant[17 + (int)grantLength - 1] ^= 0x01;
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(tamperedGrant); });

        MeshShareGrant forgedGrant = grant with { Extensions = new byte[] { 9 } };
        Assert.Throws<ArgumentException>(() => { MeshShareFile.Serialize(new[] { forgedGrant }, new[] { revocation }); });
        MeshShareGrant unsignedGrant = grant with { Signature = Array.Empty<byte>() };
        Assert.Throws<ArgumentException>(() => { MeshShareFile.Serialize(new[] { unsignedGrant }, new[] { revocation }); });
        MeshShareRevocation forgedRevocation = revocation with { Serial = revocation.Serial + 1 };
        Assert.Throws<ArgumentException>(() => { MeshShareFile.Serialize(new[] { grant }, new[] { forgedRevocation }); });
        MeshShareRevocation unsignedRevocation = revocation with { Signature = Array.Empty<byte>() };
        Assert.Throws<ArgumentException>(() => { MeshShareFile.Serialize(new[] { grant }, new[] { unsignedRevocation }); });

        byte[] forgedGrantContainer = Container(new[] { MeshShareGrantCodec.Encode(forgedGrant) }, new[] { MeshShareRevocationCodec.Encode(revocation) });
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(forgedGrantContainer); });
        byte[] forgedRevocationContainer = Container(new[] { MeshShareGrantCodec.Encode(grant) }, new[] { MeshShareRevocationCodec.Encode(forgedRevocation) });
        Assert.Throws<InvalidDataException>(() => { MeshShareFile.Deserialize(forgedRevocationContainer); });

        string rejectDir = PathIn("reject-save");
        Assert.Throws<ArgumentException>(() => { MeshShareFile.Save(rejectDir, new[] { forgedGrant }, Array.Empty<MeshShareRevocation>()); });
        Assert.False(File.Exists(Path.Combine(rejectDir, MeshShareFile.FileName)));
        Assert.Throws<ArgumentException>(() => { MeshShareFile.Save(rejectDir, new[] { grant }, new[] { forgedRevocation }); });
        Assert.False(File.Exists(Path.Combine(rejectDir, MeshShareFile.FileName)));
    }
}
