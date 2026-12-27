using System.Buffers.Binary;
using System.Text;

namespace TsubasaSharp.Mesh.Tests;

public class FileStoreTests : IDisposable
{
    private readonly string _root;

    public FileStoreTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "tsubasa-mesh-tests", Guid.NewGuid().ToString("N"));
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
        }
        catch
        {
            // best-effort test cleanup
        }
    }

    private string Dir(string name) => Path.Combine(_root, name);

    private static byte[] Header(byte version, uint certCount, uint recordCount)
    {
        var writer = new MeshWriter(17);
        writer.Bytes("TSBMAP01"u8);
        writer.U8(version);
        writer.U32(certCount);
        writer.U32(recordCount);
        return writer.ToArray();
    }

    [Fact]
    public void FileStore_RoundTripsOwnerNodeAndMap_WithOwnerOnlyPermissionsAndAtomicReplacement()
    {
        string dir = Dir("state");
        Assert.False(Directory.Exists(dir));
        using var owner = Fixtures.Owner(0x13);
        MeshFileStore.SaveOwner(dir, owner);
        Assert.True(Directory.Exists(dir));
        string ownerPath = Path.Combine(dir, MeshFileStore.OwnerTokenFileName);
        Assert.True(File.Exists(ownerPath));
        Assert.StartsWith("tsubasa-owner:", File.ReadAllText(ownerPath), StringComparison.Ordinal);
        Assert.True(MeshFileStore.IsOwnerOnlyFile(ownerPath));
        if (OperatingSystem.IsWindows())
        {
            Assert.Null(MeshFileStore.GetUnixMode(ownerPath));
        }
        else
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, MeshFileStore.GetUnixMode(ownerPath));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, MeshFileStore.GetUnixMode(dir));
        }

        using (MeshOwnerKeyPair loadedOwner = MeshFileStore.LoadOwner(dir))
        {
            Assert.Equal(owner.PublicKey, loadedOwner.PublicKey);
            Assert.Equal(MeshOwnerToken.Encode(owner), MeshOwnerToken.Encode(loadedOwner));
        }

        MeshFileStore.SaveOwner(dir, owner);
        Assert.True(MeshFileStore.IsOwnerOnlyFile(ownerPath));

        using var node = Fixtures.Node(0x23);
        MeshFileStore.SaveNode(dir, node);
        string seedPath = Path.Combine(dir, MeshFileStore.NodeSeedFileName);
        Assert.Equal(Fixtures.Seed(0x23), File.ReadAllBytes(seedPath));
        Assert.True(MeshFileStore.IsOwnerOnlyFile(seedPath));
        if (!OperatingSystem.IsWindows()) Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, MeshFileStore.GetUnixMode(seedPath));
        using (MeshNodeIdentity loadedNode = MeshFileStore.LoadNode(dir))
        {
            Assert.Equal(node.NodeId, loadedNode.NodeId);
            Assert.Equal(node.Ed25519PublicKey, loadedNode.Ed25519PublicKey);
            Assert.Equal(node.X25519PublicKey, loadedNode.X25519PublicKey);
            byte[] message = Encoding.UTF8.GetBytes("mesh node seed roundtrip");
            Assert.Equal(node.Sign(message), loadedNode.Sign(message));
        }

        using var a = Fixtures.Node(0x24);
        var map = new MeshMap();
        Assert.True(map.AddCertificate(Fixtures.OwnerCert(owner, node, serial: 2)));
        Assert.True(map.AddCertificate(Fixtures.NodeCert(node, owner, a, rank: 2, serial: 1, rights: MeshRights.Relay | MeshRights.Open)));
        Assert.True(map.AddRecord(Fixtures.Record(node, owner, version: 3)));
        byte[] container = MeshFileStore.SaveMap(dir, map);
        string mapPath = Path.Combine(dir, MeshFileStore.MapFileName);
        Assert.Equal(container, File.ReadAllBytes(mapPath));
        Assert.Equal("TSBMAP01"u8.ToArray(), container[..8]);
        Assert.Equal(MeshFileStore.MapFileVersion, container[8]);
        Assert.True(MeshFileStore.IsOwnerOnlyFile(mapPath));
        if (!OperatingSystem.IsWindows()) Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, MeshFileStore.GetUnixMode(mapPath));
        MeshMap loadedMap = MeshFileStore.LoadMap(dir);
        Assert.Equal(map.Count, loadedMap.Count);
        Assert.Equal(map.Entries, loadedMap.Entries);
        Assert.Equal(map.ComputeHeldDigest(), loadedMap.ComputeHeldDigest());
        Assert.Equal(MeshListCodec.Encode(map.CreateList()), MeshListCodec.Encode(loadedMap.CreateList()));
        Assert.Equal(container, MeshFileStore.SerializeMap(loadedMap));

        Assert.True(map.AddRecord(Fixtures.Record(a, owner, version: 1)));
        MeshFileStore.SaveMap(dir, map);
        Assert.Equal(4, MeshFileStore.LoadMap(dir).Count);
        Assert.True(MeshFileStore.IsOwnerOnlyFile(mapPath));
        Assert.True(MeshFileStore.IsOwnerOnlyFile(seedPath));
        string[] names = Directory.GetFiles(dir).Select(path => Path.GetFileName(path)!).OrderBy(name => name, StringComparer.Ordinal).ToArray();
        Assert.Equal(new[] { "map.bin", "node.seed", "owner.token" }, names);
        Assert.DoesNotContain(Directory.EnumerateFileSystemEntries(dir), path => path.Contains(".tmp", StringComparison.Ordinal));

        string fresh = Dir("fresh");
        MeshFileStore.EnsurePrivateDirectory(fresh);
        Assert.Equal(0, MeshFileStore.LoadMap(fresh).Count);
        Assert.False(File.Exists(Path.Combine(fresh, MeshFileStore.MapFileName)));
        Assert.Throws<FileNotFoundException>(() => MeshFileStore.LoadOwner(fresh));
        Assert.Throws<FileNotFoundException>(() => MeshFileStore.LoadNode(fresh));
    }

    [Fact]
    public void FileStore_RejectsMalformedOversizedAndTrailingState()
    {
        string dir = Dir("bad");
        MeshFileStore.EnsurePrivateDirectory(dir);
        MeshFileStore.EnsurePrivateDirectory(dir);
        Assert.Throws<ArgumentException>(() => MeshFileStore.EnsurePrivateDirectory("  "));
        Assert.Throws<ArgumentException>(() => MeshFileStore.LoadOwner(" "));
        Assert.Throws<ArgumentException>(() => MeshFileStore.SaveNode("", Fixtures.Node(0x40)));
        Assert.Throws<ArgumentNullException>(() => MeshFileStore.SaveOwner(dir, null!));
        Assert.Throws<ArgumentNullException>(() => MeshFileStore.SaveNode(dir, null!));
        Assert.Throws<ArgumentNullException>(() => MeshFileStore.SaveMap(dir, null!));
        Assert.Throws<ArgumentNullException>(() => MeshFileStore.SerializeMap(null!));

        string ownerPath = Path.Combine(dir, MeshFileStore.OwnerTokenFileName);
        File.WriteAllText(ownerPath, "not a token\n");
        Assert.Throws<InvalidDataException>(() => MeshFileStore.LoadOwner(dir));
        File.WriteAllText(ownerPath, string.Empty);
        Assert.Throws<InvalidDataException>(() => MeshFileStore.LoadOwner(dir));
        File.WriteAllBytes(ownerPath, Enumerable.Repeat((byte)'A', MeshFileStore.MaxOwnerTokenFileBytes + 1).ToArray());
        Assert.Throws<InvalidDataException>(() => MeshFileStore.LoadOwner(dir));
        using (var owner = Fixtures.Owner(0x31))
        {
            string token = MeshOwnerToken.Encode(owner);
            File.WriteAllText(ownerPath, token + "\n\n");
            using (MeshOwnerKeyPair loaded = MeshFileStore.LoadOwner(dir))
            {
                Assert.Equal(owner.PublicKey, loaded.PublicKey);
            }
            File.WriteAllText(ownerPath, token[..^2]);
            Assert.Throws<InvalidDataException>(() => MeshFileStore.LoadOwner(dir));
        }

        string seedPath = Path.Combine(dir, MeshFileStore.NodeSeedFileName);
        File.WriteAllBytes(seedPath, new byte[31]);
        Assert.Throws<InvalidDataException>(() => MeshFileStore.LoadNode(dir));
        File.WriteAllBytes(seedPath, new byte[33]);
        Assert.Throws<InvalidDataException>(() => MeshFileStore.LoadNode(dir));
        byte[] seed = Fixtures.Seed(0x44);
        File.WriteAllBytes(seedPath, seed);
        using (MeshNodeIdentity loadedNode = MeshFileStore.LoadNode(dir))
        {
            Assert.Equal(Fixtures.Node(0x44).NodeId, loadedNode.NodeId);
        }

        string mapPath = Path.Combine(dir, MeshFileStore.MapFileName);
        byte[] validEmpty = MeshFileStore.SerializeMap(new MeshMap());
        Assert.Equal(17, validEmpty.Length);
        Assert.Equal(Header(1, 0, 0), validEmpty);
        Assert.Equal(0, MeshFileStore.DeserializeMap(validEmpty).Count);

        void Bad(byte[] bytes)
        {
            File.WriteAllBytes(mapPath, bytes);
            Assert.Throws<InvalidDataException>(() => MeshFileStore.LoadMap(dir));
            Assert.Throws<InvalidDataException>(() => MeshFileStore.DeserializeMap(bytes));
        }

        Bad([]);
        Bad("TSBMAP01"u8.ToArray());
        byte[] wrongMagic = validEmpty.ToArray();
        wrongMagic[0] = (byte)'X';
        Bad(wrongMagic);
        byte[] wrongVersion = validEmpty.ToArray();
        wrongVersion[8] = 2;
        Bad(wrongVersion);
        Bad(validEmpty.Concat(new byte[] { 0 }).ToArray());
        byte[] hugeCertCount = validEmpty.ToArray();
        BinaryPrimitives.WriteUInt32BigEndian(hugeCertCount.AsSpan(9, 4), uint.MaxValue);
        Bad(hugeCertCount);
        byte[] hugeRecCount = validEmpty.ToArray();
        BinaryPrimitives.WriteUInt32BigEndian(hugeRecCount.AsSpan(13, 4), uint.MaxValue);
        Bad(hugeRecCount);

        var badCert = new MeshWriter(64);
        badCert.Bytes("TSBMAP01"u8);
        badCert.U8(1);
        badCert.U32(1);
        badCert.U32(5);
        badCert.Bytes(new byte[] { 1, 2, 3, 4, 5 });
        badCert.U32(0);
        Bad(badCert.ToArray());

        var badRec = new MeshWriter(64);
        badRec.Bytes("TSBMAP01"u8);
        badRec.U8(1);
        badRec.U32(0);
        badRec.U32(1);
        badRec.U32(5);
        badRec.Bytes(new byte[] { 2, 3, 4, 5, 6 });
        Bad(badRec.ToArray());

        var giantLength = new MeshWriter(32);
        giantLength.Bytes("TSBMAP01"u8);
        giantLength.U8(1);
        giantLength.U32(1);
        giantLength.U32(uint.MaxValue);
        giantLength.Bytes(new byte[4]);
        giantLength.U32(0);
        Bad(giantLength.ToArray());

        var zeroLength = new MeshWriter(32);
        zeroLength.Bytes("TSBMAP01"u8);
        zeroLength.U8(1);
        zeroLength.U32(1);
        zeroLength.U32(0);
        zeroLength.U32(0);
        Bad(zeroLength.ToArray());

        using var validOwner = Fixtures.Owner(0x42);
        using var validNode = Fixtures.Node(0x43);
        byte[] certBytes = MeshCertificateCodec.Encode(Fixtures.OwnerCert(validOwner, validNode, serial: 1));
        var duplicate = new MeshWriter(17 + 8 + certBytes.Length * 2);
        duplicate.Bytes("TSBMAP01"u8);
        duplicate.U8(1);
        duplicate.U32(2);
        duplicate.U32((uint)certBytes.Length);
        duplicate.Bytes(certBytes);
        duplicate.U32((uint)certBytes.Length);
        duplicate.Bytes(certBytes);
        duplicate.U32(0);
        MeshMap decoded = MeshFileStore.DeserializeMap(duplicate.ToArray());
        Assert.Equal(1, decoded.Count);
        Assert.Equal(1u, decoded.Certificates[0].Serial);
    }
}
