using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using TsubasaSharp.Crypto;

namespace TsubasaSharp.Mesh;

/// <summary>The network owner's Ed25519 key pair. Its public half is the network's name.</summary>
public sealed class MeshOwnerKeyPair : IDisposable
{
    private readonly byte[] _seed = new byte[MeshFormat.KeySize];
    private readonly byte[] _publicKey = new byte[MeshFormat.KeySize];
    private bool _disposed;

    private MeshOwnerKeyPair(ReadOnlySpan<byte> seed)
    {
        if (seed.Length != MeshFormat.KeySize) throw new ArgumentException("an Ed25519 seed is 32 bytes", nameof(seed));
        seed.CopyTo(_seed);
        PublicKeyOf(_seed).CopyTo(_publicKey);
    }

    public static MeshOwnerKeyPair Generate()
    {
        var seed = RandomNumberGenerator.GetBytes(MeshFormat.KeySize);
        try { return FromSeed(seed); }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    public static MeshOwnerKeyPair FromSeed(ReadOnlySpan<byte> seed) => new(seed);

    public byte[] PublicKey
    {
        get { ThrowIfDisposed(); return (byte[])_publicKey.Clone(); }
    }

    internal ReadOnlySpan<byte> PublicKeySpan
    {
        get { ThrowIfDisposed(); return _publicKey; }
    }

    internal ReadOnlySpan<byte> SeedSpan
    {
        get { ThrowIfDisposed(); return _seed; }
    }

    /// <summary>Signs arbitrary bytes with the owner Ed25519 key.</summary>
    public byte[] Sign(ReadOnlySpan<byte> message)
    {
        ThrowIfDisposed();
        return MeshSigning.SignRaw(message, _seed);
    }

    public void Dispose()
    {
        if (_disposed) return;
        CryptographicOperations.ZeroMemory(_seed);
        _disposed = true;
    }

    private void ThrowIfDisposed()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(MeshOwnerKeyPair));
    }

    private static byte[] PublicKeyOf(ReadOnlySpan<byte> seed)
    {
        var seedCopy = seed.ToArray();
        try
        {
            var privateKey = new Ed25519PrivateKeyParameters(seedCopy, 0);
            return privateKey.GeneratePublicKey().GetEncoded();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seedCopy);
        }
    }

    public override string ToString() => "MeshOwnerKeyPair(" + Convert.ToHexString(_publicKey).ToLowerInvariant() + ")";
}

/// <summary>
/// A node's Ed25519 signing key pair and X25519 key pair. From a 32-byte seed the
/// Ed25519 private key uses the standard RFC 8032 seed and the X25519 private key is
/// the same 32 seed bytes (X25519 clamps internally). The public document says an
/// invitation's keys are 'those of a node with the seed' but does not spell out that
/// derivation; it is part of the TsubasaSharp v1 interpretation.
/// </summary>
public sealed class MeshNodeIdentity : IDisposable
{
    private readonly byte[] _seed = new byte[MeshFormat.KeySize];
    private readonly byte[] _ed25519PublicKey = new byte[MeshFormat.KeySize];
    private readonly byte[] _x25519PublicKey = new byte[MeshFormat.KeySize];
    private bool _disposed;

    private MeshNodeIdentity(ReadOnlySpan<byte> seed)
    {
        if (seed.Length != MeshFormat.KeySize) throw new ArgumentException("a node seed is 32 bytes", nameof(seed));
        seed.CopyTo(_seed);

        var seedCopy = seed.ToArray();
        try
        {
            var ed = new Ed25519PrivateKeyParameters(seedCopy, 0);
            ed.GeneratePublicKey().GetEncoded().CopyTo(_ed25519PublicKey, 0);
            var x = new X25519PrivateKeyParameters(seedCopy, 0);
            x.GeneratePublicKey().GetEncoded().CopyTo(_x25519PublicKey, 0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seedCopy);
        }

        NodeId = NodeId.FromEd25519PublicKey(_ed25519PublicKey);
    }

    public static MeshNodeIdentity Generate()
    {
        var seed = RandomNumberGenerator.GetBytes(MeshFormat.KeySize);
        try { return FromSeed(seed); }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    public static MeshNodeIdentity FromSeed(ReadOnlySpan<byte> seed) => new(seed);

    public NodeId NodeId { get; }

    public byte[] Ed25519PublicKey
    {
        get { ThrowIfDisposed(); return (byte[])_ed25519PublicKey.Clone(); }
    }

    public byte[] X25519PublicKey
    {
        get { ThrowIfDisposed(); return (byte[])_x25519PublicKey.Clone(); }
    }

    internal ReadOnlySpan<byte> Ed25519PublicKeySpan
    {
        get { ThrowIfDisposed(); return _ed25519PublicKey; }
    }

    internal ReadOnlySpan<byte> X25519PublicKeySpan
    {
        get { ThrowIfDisposed(); return _x25519PublicKey; }
    }

    internal ReadOnlySpan<byte> SeedSpan
    {
        get { ThrowIfDisposed(); return _seed; }
    }

    /// <summary>Signs arbitrary bytes with this node's Ed25519 key.</summary>
    public byte[] Sign(ReadOnlySpan<byte> message)
    {
        ThrowIfDisposed();
        return MeshSigning.SignRaw(message, _seed);
    }

    /// <summary>Raw X25519 shared secret with a peer's X25519 public key.</summary>
    public byte[] DeriveX25519SharedSecret(ReadOnlySpan<byte> peerX25519PublicKey)
    {
        ThrowIfDisposed();
        if (peerX25519PublicKey.Length != MeshFormat.KeySize) throw new ArgumentException("an X25519 public key is 32 bytes", nameof(peerX25519PublicKey));
        return X25519Agreement.DeriveSharedSecret(_seed, peerX25519PublicKey);
    }

    /// <summary>The node-to-node PSK of PROTOCOL.md section 10 for this identity and a peer.</summary>
    public byte[] DerivePairPsk(ReadOnlySpan<byte> ownerPublicKey, NodeId peerNodeId, ReadOnlySpan<byte> peerX25519PublicKey)
    {
        ThrowIfDisposed();
        return MeshNodePairKeys.DerivePsk(ownerPublicKey, _seed, NodeId, peerX25519PublicKey, peerNodeId);
    }

    public void Dispose()
    {
        if (_disposed) return;
        CryptographicOperations.ZeroMemory(_seed);
        _disposed = true;
    }

    private void ThrowIfDisposed()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(MeshNodeIdentity));
    }

    public override string ToString() => "MeshNodeIdentity(" + NodeId + ")";
}

/// <summary>Node-to-node pre-shared key derivation of PROTOCOL.md section 10.</summary>
public static class MeshNodePairKeys
{
    /// <summary>
    /// psk = HKDF-Expand(HKDF-Extract(salt = owner public key, ikm = X25519(priv, peerPub)),
    ///                   "tsubasa node pair 1|" || lower ID || higher ID), 32 bytes.
    /// IDs are compared as unsigned bytes.
    /// </summary>
    public static byte[] DerivePsk(
        ReadOnlySpan<byte> ownerPublicKey,
        ReadOnlySpan<byte> myX25519PrivateKey,
        NodeId myNodeId,
        ReadOnlySpan<byte> peerX25519PublicKey,
        NodeId peerNodeId)
    {
        if (ownerPublicKey.Length != MeshFormat.KeySize) throw new ArgumentException("the owner public key is 32 bytes", nameof(ownerPublicKey));
        if (myX25519PrivateKey.Length != MeshFormat.KeySize) throw new ArgumentException("an X25519 private key is 32 bytes", nameof(myX25519PrivateKey));
        if (peerX25519PublicKey.Length != MeshFormat.KeySize) throw new ArgumentException("an X25519 public key is 32 bytes", nameof(peerX25519PublicKey));

        byte[] shared = X25519Agreement.DeriveSharedSecret(myX25519PrivateKey, peerX25519PublicKey);
        byte[]? prk = null;
        try
        {
            prk = HKDF.Extract(HashAlgorithmName.SHA256, shared, ownerPublicKey.ToArray());
            return DeriveFromPrk(prk, myNodeId, peerNodeId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            if (prk is not null) CryptographicOperations.ZeroMemory(prk);
        }
    }

    /// <summary>Expands a pair PSK from an already extracted HKDF-SHA256 PRK (useful for KAT checks).</summary>
    public static byte[] DeriveFromPrk(ReadOnlySpan<byte> prk, NodeId myNodeId, NodeId peerNodeId)
    {
        if (prk.Length != 32) throw new ArgumentException("an HKDF-SHA256 PRK is 32 bytes", nameof(prk));
        NodeId lower = myNodeId <= peerNodeId ? myNodeId : peerNodeId;
        NodeId higher = myNodeId <= peerNodeId ? peerNodeId : myNodeId;
        Span<byte> info = stackalloc byte[MeshFormat.NodePairLabel.Length + MeshFormat.NodeIdSize * 2];
        MeshFormat.NodePairLabel.CopyTo(info);
        lower.WriteTo(info[MeshFormat.NodePairLabel.Length..]);
        higher.WriteTo(info[(MeshFormat.NodePairLabel.Length + MeshFormat.NodeIdSize)..]);
        return HKDF.Expand(HashAlgorithmName.SHA256, prk.ToArray(), 32, info.ToArray());
    }
}
