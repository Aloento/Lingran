using System.Security.Cryptography;

namespace TsubasaSharp.Mesh;

/// <summary>One 24-byte entry of a kind-3 list: node[8] | by[8] | number u32 | check u32.</summary>
public readonly record struct MeshListEntry(NodeId Node, NodeId By, uint Number, uint Check)
{
    public const int WireSize = 24;
    public MeshListKey Key => new(Node, By);

    public static MeshListEntry ForRecord(NodeId node, uint version, uint check) => new(node, NodeId.AllOnes, version, check);
    public static MeshListEntry ForCertificate(NodeId node, NodeId by, uint serial, uint check) => new(node, by, serial, check);

    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < WireSize) throw new ArgumentException("destination is shorter than 24 bytes", nameof(destination));
        Node.WriteTo(destination);
        By.WriteTo(destination[8..]);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(destination[16..], Number);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(destination[20..], Check);
    }

    public static MeshListEntry ReadFrom(ReadOnlySpan<byte> source)
    {
        if (source.Length < WireSize) throw new MeshFormatException("truncated list entry");
        return new MeshListEntry(
            NodeId.FromBytes(source[..8]),
            NodeId.FromBytes(source[8..16]),
            System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(source[16..]),
            System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(source[20..]));
    }
}

/// <summary>
/// A kind-3 held-list message. Entries are strictly ascending by the 16-byte (node||by)
/// key and lie within First..Last inclusive. For certificates Number is the serial and
/// By its signer; for records By is eight 0xFF bytes and Number is the record version.
/// </summary>
public sealed record MeshList
{
    public const byte Kind = MeshFormat.ListKind;
    public MeshListKey First { get; init; }
    public MeshListKey Last { get; init; }
    public IReadOnlyList<MeshListEntry> Entries { get; init; } = [];
}

/// <summary>Binary codec for kind-3 lists and helpers shared by the map implementation.</summary>
public static class MeshListCodec
{
    public static byte[] Encode(MeshList list)
    {
        ArgumentNullException.ThrowIfNull(list);
        var entries = list.Entries ?? [];
        ValidateRange(list.First, list.Last, entries);
        var writer = new MeshWriter(64);
        writer.U8(MeshList.Kind);
        writer.Bytes(list.First.ToArray());
        writer.Bytes(list.Last.ToArray());
        writer.U8((byte)entries.Count);
        Span<byte> raw = stackalloc byte[MeshListEntry.WireSize];
        foreach (var entry in entries)
        {
            entry.WriteTo(raw);
            writer.Bytes(raw);
        }
        return writer.ToArray();
    }

    public static MeshList Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > MeshFormat.MaxMessageBytes) throw new MeshFormatException("message exceeds the format limit");
        if (bytes.Length < 1 + 16 + 16 + 1) throw new MeshFormatException("list is too short");
        var reader = new MeshReader(bytes);
        if (reader.U8() != MeshList.Kind) throw new MeshFormatException("not a version-1 list");
        MeshListKey first = MeshListKey.FromBytes(reader.Bytes(16));
        MeshListKey last = MeshListKey.FromBytes(reader.Bytes(16));
        int count = reader.U8();
        if (reader.Remaining != count * MeshListEntry.WireSize) throw new MeshFormatException("list length does not match its entry count");
        var entries = new List<MeshListEntry>(count);
        for (int i = 0; i < count; i++) entries.Add(MeshListEntry.ReadFrom(reader.Bytes(MeshListEntry.WireSize)));
        ValidateRange(first, last, entries, throwFormat: true);
        return new MeshList { First = first, Last = last, Entries = entries };
    }

    public static bool TryDecode(ReadOnlySpan<byte> bytes, out MeshList? list)
    {
        try
        {
            list = Decode(bytes);
            return true;
        }
        catch (MeshFormatException)
        {
            list = null;
            return false;
        }
    }

    private static void ValidateRange(MeshListKey first, MeshListKey last, IReadOnlyList<MeshListEntry> entries, bool throwFormat = false)
    {
        void Fail(string message)
        {
            if (throwFormat) throw new MeshFormatException(message);
            throw new ArgumentException(message);
        }
        if (first > last) Fail("list First must not follow Last");
        if (entries.Count > MeshFormat.MaxCollectionCount) Fail("list holds at most 255 entries");
        MeshListKey previous = default;
        for (int i = 0; i < entries.Count; i++)
        {
            MeshListKey key = entries[i].Key;
            if (i > 0 && key <= previous) Fail("list entries must be strictly ascending by node||by");
            if (key < first || key > last) Fail("list entry lies outside First..Last");
            previous = key;
        }
    }

    /// <summary>The entry a list would carry for this signed certificate.</summary>
    public static MeshListEntry EntryFor(MeshCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        byte[] message = MeshCertificateCodec.Encode(certificate);
        return MeshListEntry.ForCertificate(certificate.Node, certificate.By, certificate.Serial, MeshSigning.Check(message));
    }

    /// <summary>The entry a list would carry for this signed record.</summary>
    public static MeshListEntry EntryFor(MeshRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        byte[] message = MeshRecordCodec.Encode(record);
        return MeshListEntry.ForRecord(record.Node, record.Version, MeshSigning.Check(message));
    }
}

/// <summary>
/// TsubasaSharp held digest v1: the first 8 bytes of SHA-256 over the concatenated
/// 24-byte list entries in ascending key order. The public docs only say 'first 8 bytes
/// of SHA-256 of the entries a list would have'; the exact framing is ours.
/// </summary>
public static class MeshHeldDigest
{
    public const int Size = 8;

    public static byte[] Compute(IEnumerable<MeshListEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var sorted = new SortedDictionary<MeshListKey, MeshListEntry>();
        foreach (var entry in entries)
        {
            if (sorted.ContainsKey(entry.Key)) throw new ArgumentException("duplicate list keys");
            sorted.Add(entry.Key, entry);
        }
        if (sorted.Count > MeshFormat.MaxCollectionCount) throw new ArgumentException("a list holds at most 255 entries");
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> raw = stackalloc byte[MeshListEntry.WireSize];
        foreach (var entry in sorted.Values)
        {
            entry.WriteTo(raw);
            hash.AppendData(raw);
        }
        byte[] digest = hash.GetHashAndReset();
        return digest[..Size];
    }
}

/// <summary>Internal validation helpers shared by the wire codecs.</summary>
internal static class MeshCodecChecks
{
    public static void Key(byte[]? key, string name)
    {
        if (key is null || key.Length != MeshFormat.KeySize) throw new ArgumentException(name + " must be 32 bytes", name);
    }

    public static void Count(int count)
    {
        if (count < 0 || count > MeshFormat.MaxCollectionCount) throw new ArgumentException("a u8 count must be between 0 and 255");
    }

    public static void NotNull(object? value, string name)
    {
        if (value is null) throw new ArgumentException(name + " must not contain null");
    }

    public static byte[] Text(string? text, string name)
    {
        if (text is null) throw new ArgumentException(name + " must not be null", name);
        byte[] bytes = MeshText.Encode(text);
        if (bytes.Length > MeshFormat.MaxCollectionCount) throw new ArgumentException(name + " must be at most 255 UTF-8 bytes", name);
        return bytes;
    }

    public static void Address(MeshAddress? address)
    {
        if (address is null || address.Length == 0) throw new ArgumentException("an address in this field must be 4 or 16 bytes");
    }

    public static void Signature(byte[]? signature)
    {
        if (signature is null || signature.Length != MeshFormat.SignatureSize) throw new ArgumentException("a signature is 64 bytes");
    }
}
