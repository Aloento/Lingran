using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.Mesh;

/// <summary>An 8-byte node identifier: the first 8 bytes of SHA-256 of the node's Ed25519 public key.</summary>
public readonly struct NodeId : IEquatable<NodeId>, IComparable<NodeId>
{
    private readonly uint _hi;
    private readonly uint _lo;

    public static readonly NodeId Zero = default;
    public static readonly NodeId AllOnes = new(0xFFFF_FFFFu, 0xFFFF_FFFFu);

    private NodeId(uint hi, uint lo)
    {
        _hi = hi;
        _lo = lo;
    }

    public bool IsZero => _hi == 0 && _lo == 0;

    public static NodeId FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != MeshFormat.NodeIdSize)
            throw new ArgumentException("a node ID is 8 bytes", nameof(bytes));
        return new(BinaryPrimitives.ReadUInt32BigEndian(bytes), BinaryPrimitives.ReadUInt32BigEndian(bytes[4..]));
    }

    public static NodeId FromEd25519PublicKey(ReadOnlySpan<byte> ed25519PublicKey)
    {
        if (ed25519PublicKey.Length != MeshFormat.KeySize)
            throw new ArgumentException("an Ed25519 public key is 32 bytes", nameof(ed25519PublicKey));
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(ed25519PublicKey, hash);
        return FromBytes(hash[..MeshFormat.NodeIdSize]);
    }

    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < MeshFormat.NodeIdSize)
            throw new ArgumentException("destination is shorter than 8 bytes", nameof(destination));
        BinaryPrimitives.WriteUInt32BigEndian(destination, _hi);
        BinaryPrimitives.WriteUInt32BigEndian(destination[4..], _lo);
    }

    public byte[] ToArray()
    {
        var bytes = new byte[MeshFormat.NodeIdSize];
        WriteTo(bytes);
        return bytes;
    }

    public int CompareTo(NodeId other)
    {
        int c = _hi.CompareTo(other._hi);
        return c != 0 ? c : _lo.CompareTo(other._lo);
    }

    public bool Equals(NodeId other) => _hi == other._hi && _lo == other._lo;
    public override bool Equals(object? obj) => obj is NodeId other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(_hi, _lo);
    public override string ToString() => Convert.ToHexString(ToArray()).ToLowerInvariant();

    public static bool operator ==(NodeId left, NodeId right) => left.Equals(right);
    public static bool operator !=(NodeId left, NodeId right) => !left.Equals(right);
    public static bool operator <(NodeId left, NodeId right) => left.CompareTo(right) < 0;
    public static bool operator >(NodeId left, NodeId right) => left.CompareTo(right) > 0;
    public static bool operator <=(NodeId left, NodeId right) => left.CompareTo(right) <= 0;
    public static bool operator >=(NodeId left, NodeId right) => left.CompareTo(right) >= 0;
}

/// <summary>The 16-byte ordering key of a list entry: node[8] then by[8].</summary>
public readonly struct MeshListKey : IEquatable<MeshListKey>, IComparable<MeshListKey>
{
    public NodeId Node { get; }
    public NodeId By { get; }

    public MeshListKey(NodeId node, NodeId by)
    {
        Node = node;
        By = by;
    }

    /// <summary>The signer slot of a record: eight bytes of 0xFF.</summary>
    public static MeshListKey ForRecord(NodeId node) => new(node, NodeId.AllOnes);
    public static MeshListKey ForCertificate(NodeId node, NodeId by) => new(node, by);

    public int CompareTo(MeshListKey other)
    {
        int c = Node.CompareTo(other.Node);
        return c != 0 ? c : By.CompareTo(other.By);
    }

    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < 16) throw new ArgumentException("destination is shorter than 16 bytes", nameof(destination));
        Node.WriteTo(destination);
        By.WriteTo(destination[8..]);
    }

    public byte[] ToArray()
    {
        var bytes = new byte[16];
        WriteTo(bytes);
        return bytes;
    }

    public static MeshListKey FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 16) throw new ArgumentException("a list key is 16 bytes", nameof(bytes));
        return new(NodeId.FromBytes(bytes[..8]), NodeId.FromBytes(bytes[8..16]));
    }

    public bool Equals(MeshListKey other) => Node.Equals(other.Node) && By.Equals(other.By);
    public override bool Equals(object? obj) => obj is MeshListKey other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(Node, By);
    public override string ToString() => Node + "/" + By;

    public static bool operator ==(MeshListKey left, MeshListKey right) => left.Equals(right);
    public static bool operator !=(MeshListKey left, MeshListKey right) => !left.Equals(right);
    public static bool operator <(MeshListKey left, MeshListKey right) => left.CompareTo(right) < 0;
    public static bool operator >(MeshListKey left, MeshListKey right) => left.CompareTo(right) > 0;
    public static bool operator <=(MeshListKey left, MeshListKey right) => left.CompareTo(right) <= 0;
    public static bool operator >=(MeshListKey left, MeshListKey right) => left.CompareTo(right) >= 0;
}

/// <summary>Rights bits of a v1 certificate (PROTOCOL.md section 10).</summary>
[Flags]
public enum MeshRights : ushort
{
    None = 0,
    /// <summary>bit 0: carry the others' sessions to one another.</summary>
    Relay = 1 << 0,
    /// <summary>bit 1: take the others' traffic out.</summary>
    Exit = 1 << 1,
    /// <summary>bit 2: have what is on the others and behind them.</summary>
    Open = 1 << 2,
    /// <summary>bit 3: go out by those that have bit 1.</summary>
    Leave = 1 << 3,
    /// <summary>bit 4: see to the others' tsubasa.</summary>
    Manage = 1 << 4,
    /// <summary>bit 5: sign for nodes that come after it.</summary>
    Admit = 1 << 5,
    /// <summary>the last four rights (open, leave, manage, admit).</summary>
    Own = Open | Leave | Manage | Admit,
    /// <summary>the first three bits (relay, exit, open).</summary>
    Server = Relay | Exit | Open,
    /// <summary>all six ordinary permission bits.</summary>
    All = Relay | Exit | Open | Leave | Manage | Admit,
    /// <summary>bit 14: it is no node but an invitation.</summary>
    Invitation = 1 << 14,
    /// <summary>bit 15: it belongs no longer; the other bits mean nothing.</summary>
    Gone = 1 << 15,
}

public static class MeshRightsExtensions
{
    public const MeshRights OrdinaryMask = MeshRights.Relay | MeshRights.Exit | MeshRights.Open | MeshRights.Leave | MeshRights.Manage | MeshRights.Admit;
    public const MeshRights UnconditionallyGrantable = MeshRights.Relay | MeshRights.Exit;

    /// <summary>
    /// Rights a certificate grants after attenuation by its signer: a signer can never
    /// give what it does not have, except for bits 0 and 1 (relay, exit).
    /// </summary>
    public static MeshRights Attenuate(MeshRights certificateRights, MeshRights signerRights)
    {
        MeshRights ordinary = certificateRights & OrdinaryMask;
        return (ordinary & UnconditionallyGrantable) | (ordinary & signerRights & OrdinaryMask);
    }

    public static bool Has(this MeshRights rights, MeshRights bit) => (rights & bit) == bit;
}

/// <summary>A 4-byte IPv4 or 16-byte IPv6 address; invitations may additionally carry an empty address.</summary>
public sealed class MeshAddress : IEquatable<MeshAddress>
{
    private readonly byte[] _bytes;

    public static MeshAddress Empty { get; } = new(ReadOnlySpan<byte>.Empty, allowEmpty: true);

    public MeshAddress(ReadOnlySpan<byte> bytes, bool allowEmpty = false)
    {
        if (!(bytes.Length == 0 && allowEmpty) && bytes.Length != MeshFormat.AddressV4Size && bytes.Length != MeshFormat.AddressV6Size)
            throw new ArgumentException("an address is 4 or 16 bytes" + (allowEmpty ? " (or 0 where allowed)" : ""), nameof(bytes));
        _bytes = bytes.ToArray();
    }

    public int Length => _bytes.Length;
    public bool IsEmpty => _bytes.Length == 0;
    public ReadOnlySpan<byte> Span => _bytes;
    public byte[] ToArray() => (byte[])_bytes.Clone();

    public static MeshAddress FromIPAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return new MeshAddress(address.GetAddressBytes());
    }

    public IPAddress? ToIPAddress()
    {
        if (_bytes.Length != 4 && _bytes.Length != 16) return null;
        return new IPAddress(_bytes);
    }

    public override string ToString() => ToIPAddress()?.ToString() ?? "";

    public bool Equals(MeshAddress? other) => other is not null && _bytes.AsSpan().SequenceEqual(other._bytes);
    public override bool Equals(object? obj) => obj is MeshAddress other && Equals(other);
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(_bytes);
        return hash.ToHashCode();
    }
}

public sealed record MeshBehindNetwork(MeshAddress Address, byte Bits);
public sealed record MeshReachedAddress(MeshAddress Address, ushort Port);
public sealed record MeshAllowedAccess(NodeId Node, string What);
public sealed record MeshRecordEndpoint(MeshAddress Address, ushort Port, byte Seen);
public sealed record MeshRecordNeighbor(NodeId Node, ushort RoundTrip, byte Loss, byte Rate, byte Via);

/// <summary>Strict UTF-8 used for names and 'what' strings so decode/encode always round-trips.</summary>
internal static class MeshText
{
    public static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    public static string Decode(ReadOnlySpan<byte> bytes)
    {
        try
        {
            return StrictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException ex)
        {
            throw new MeshFormatException("text field is not valid UTF-8", ex);
        }
    }
    public static byte[] Encode(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return StrictUtf8.GetBytes(text);
    }
}
