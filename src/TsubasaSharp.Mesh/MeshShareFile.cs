using System.Buffers.Binary;
using System.Security.Cryptography;

namespace TsubasaSharp.Mesh;

/// <summary>Contents of the owner-only share-grant store (<c>shares.bin</c>). No share-line secrets are stored.</summary>
public sealed record MeshShareFileContent(
    IReadOnlyList<MeshShareGrant> Grants,
    IReadOnlyList<MeshShareRevocation> Revocations);

/// <summary>
/// Owner-only persistence for issued share grants and their revocations. This container is
/// TsubasaSharp-defined (version 1, all integers big-endian):
/// <code>
/// "TSBSHR01" (8 ASCII bytes) | version u8 = 1
/// | grantCount u32 | grantCount x (length u32 | signed grant bytes)
/// | revocationCount u32 | revocationCount x (length u32 | signed revocation bytes)
/// </code>
/// Entries are written sorted (grants by grant id; revocations by grant id and grantor)
/// and every entry's signature is checked on save and load. The file never contains
/// the bearer share-line secret, so it cannot be used to reconstruct a share line.
/// </summary>
public static class MeshShareFile
{
    public const string FileName = "shares.bin";
    public const byte Version = 1;
    public const int MaxFileBytes = 64 * 1024 * 1024;
    private static ReadOnlySpan<byte> Magic => "TSBSHR01"u8;

    /// <summary>Loads <c>shares.bin</c>; a missing file is an empty store. Strict about malformed data.</summary>
    public static MeshShareFileContent Load(string directory)
    {
        if (string.IsNullOrWhiteSpace(directory)) throw new ArgumentException("a state directory is required", nameof(directory));
        string path = Path.Combine(Path.GetFullPath(directory), FileName);
        if (!File.Exists(path)) return new MeshShareFileContent([], []);
        return Deserialize(MeshFileStore.ReadFileBounded(path, MaxFileBytes));
    }

    /// <summary>Atomically saves the owner-only <c>shares.bin</c>. Returns the container bytes.</summary>
    public static byte[] Save(string directory, IEnumerable<MeshShareGrant> grants, IEnumerable<MeshShareRevocation> revocations)
    {
        ArgumentNullException.ThrowIfNull(directory);
        ArgumentNullException.ThrowIfNull(grants);
        ArgumentNullException.ThrowIfNull(revocations);
        MeshFileStore.EnsurePrivateDirectory(directory);
        byte[] bytes = Serialize(grants, revocations);
        MeshFileStore.WriteOwnerOnlyFile(Path.Combine(Path.GetFullPath(directory), FileName), bytes);
        return bytes;
    }

    public static byte[] Serialize(IEnumerable<MeshShareGrant> grants, IEnumerable<MeshShareRevocation> revocations)
    {
        ArgumentNullException.ThrowIfNull(grants);
        ArgumentNullException.ThrowIfNull(revocations);
        var grantsById = new SortedDictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (MeshShareGrant grant in grants)
        {
            ArgumentNullException.ThrowIfNull(grant);
            if (!MeshShareGrantCodec.VerifySignature(grant))
                throw new ArgumentException("a share grant must have a valid signature before it is stored", nameof(grants));
            byte[] encoded = MeshShareGrantCodec.Encode(grant);
            string id = MeshShareGrantCodec.Id(grant);
            if (!grantsById.TryGetValue(id, out byte[]? existing)) grantsById.Add(id, encoded);
            else if (!existing.AsSpan().SequenceEqual(encoded))
                throw new InvalidOperationException("two different share grants use the same grant id");
        }

        var revocationsByKey = new SortedDictionary<string, MeshShareRevocation>(StringComparer.Ordinal);
        foreach (MeshShareRevocation revocation in revocations)
        {
            ArgumentNullException.ThrowIfNull(revocation);
            if (!MeshShareRevocationCodec.VerifySignature(revocation))
                throw new ArgumentException("a share revocation must have a valid signature before it is stored", nameof(revocations));
            string key = revocation.GrantIdHex + ":" + revocation.GrantorNodeId;
            if (!revocationsByKey.TryGetValue(key, out MeshShareRevocation? existing))
            {
                revocationsByKey.Add(key, revocation);
                continue;
            }
            if (revocation.Serial < existing.Serial) continue;
            if (revocation.Serial == existing.Serial &&
                !MeshShareRevocationCodec.Encode(revocation).AsSpan().SequenceEqual(MeshShareRevocationCodec.Encode(existing)))
                throw new InvalidOperationException("two different share revocations use the same serial");
            revocationsByKey[key] = revocation;
        }

        using var stream = new MemoryStream();
        stream.Write(Magic);
        stream.WriteByte(Version);
        WriteBlock(stream, grantsById.Values);
        WriteBlock(stream, revocationsByKey.Values.Select(MeshShareRevocationCodec.Encode));
        return stream.ToArray();
    }

    public static MeshShareFileContent Deserialize(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 8 + 1 + 4 + 4) throw new InvalidDataException("mesh share file is truncated");
        if (!bytes[..8].SequenceEqual(Magic)) throw new InvalidDataException("not a TsubasaSharp mesh share file");
        if (bytes[8] != Version) throw new InvalidDataException("unsupported mesh share file version");
        int offset = 9;
        var grantsById = new SortedDictionary<string, MeshShareGrant>(StringComparer.Ordinal);
        var revocationsByKey = new SortedDictionary<string, MeshShareRevocation>(StringComparer.Ordinal);

        uint grantCount = ReadCount(bytes, ref offset, "grant");
        for (uint i = 0; i < grantCount; i++)
        {
            ReadOnlySpan<byte> message = ReadMessage(bytes, ref offset);
            MeshShareGrant grant;
            try { grant = MeshShareGrantCodec.Decode(message); }
            catch (MeshFormatException ex) { throw new InvalidDataException("mesh share file contains an invalid grant", ex); }
            if (!MeshShareGrantCodec.VerifySignature(grant))
                throw new InvalidDataException("mesh share file contains a grant with an invalid signature");
            string id = MeshShareGrantCodec.Id(grant);
            if (grantsById.TryGetValue(id, out MeshShareGrant? existing) &&
                !MeshShareGrantCodec.Encode(existing).AsSpan().SequenceEqual(MeshShareGrantCodec.Encode(grant)))
                throw new InvalidDataException("mesh share file contains conflicting duplicate grant ids");
            grantsById[id] = grant;
        }

        uint revocationCount = ReadCount(bytes, ref offset, "revocation");
        for (uint i = 0; i < revocationCount; i++)
        {
            ReadOnlySpan<byte> message = ReadMessage(bytes, ref offset);
            MeshShareRevocation revocation;
            try { revocation = MeshShareRevocationCodec.Decode(message); }
            catch (MeshFormatException ex) { throw new InvalidDataException("mesh share file contains an invalid revocation", ex); }
            if (!MeshShareRevocationCodec.VerifySignature(revocation))
                throw new InvalidDataException("mesh share file contains a revocation with an invalid signature");
            string key = revocation.GrantIdHex + ":" + revocation.GrantorNodeId;
            if (!revocationsByKey.TryGetValue(key, out MeshShareRevocation? existing) || revocation.Serial > existing.Serial)
                revocationsByKey[key] = revocation;
            else if (revocation.Serial == existing.Serial &&
                     !MeshShareRevocationCodec.Encode(revocation).AsSpan().SequenceEqual(MeshShareRevocationCodec.Encode(existing)))
                throw new InvalidDataException("mesh share file contains conflicting revocations");
        }

        if (offset != bytes.Length) throw new InvalidDataException("mesh share file has trailing bytes");
        return new MeshShareFileContent(grantsById.Values.ToArray(), revocationsByKey.Values.ToArray());
    }

    private static void WriteBlock(Stream stream, IEnumerable<byte[]> messages)
    {
        byte[][] list = messages.ToArray();
        Span<byte> raw = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(raw, (uint)list.Length);
        stream.Write(raw);
        foreach (byte[] message in list)
        {
            if (message.Length <= 0 || message.Length > MeshFormat.MaxMessageBytes)
                throw new InvalidOperationException("a share store message exceeds the size limit");
            BinaryPrimitives.WriteUInt32BigEndian(raw, (uint)message.Length);
            stream.Write(raw);
            stream.Write(message);
        }
    }

    private static uint ReadCount(ReadOnlySpan<byte> bytes, ref int offset, string what)
    {
        if (bytes.Length - offset < 4) throw new InvalidDataException("mesh share file is truncated");
        uint count = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(offset, 4));
        offset += 4;
        if (count > (uint)((bytes.Length - offset) / 4))
            throw new InvalidDataException($"mesh share file {what} count exceeds the file bounds");
        return count;
    }

    private static ReadOnlySpan<byte> ReadMessage(ReadOnlySpan<byte> bytes, ref int offset)
    {
        if (bytes.Length - offset < 4) throw new InvalidDataException("mesh share file is truncated");
        uint length = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(offset, 4));
        offset += 4;
        if (length == 0 || length > MeshFormat.MaxMessageBytes || length > (uint)(bytes.Length - offset))
            throw new InvalidDataException("mesh share file contains a message length outside the file bounds");
        ReadOnlySpan<byte> message = bytes.Slice(offset, (int)length);
        offset += (int)length;
        return message;
    }
}
