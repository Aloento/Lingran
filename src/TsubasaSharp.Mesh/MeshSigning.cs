using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace TsubasaSharp.Mesh;

/// <summary>Ed25519 signing and check primitives for mesh messages.</summary>
public static class MeshSigning
{
    public static ReadOnlySpan<byte> CertificateLabel => "tsubasa node certificate 1|"u8;
    public static ReadOnlySpan<byte> RecordLabel => "tsubasa node record 1|"u8;
    /// <summary>Label of the TsubasaSharp share-grant body; the public docs do not define one.</summary>
    public static ReadOnlySpan<byte> ShareGrantLabel => "tsubasa node share 1|"u8;
    /// <summary>Label of the TsubasaSharp share-grant revocation body; the public docs do not define one.</summary>
    public static ReadOnlySpan<byte> ShareRevocationLabel => "tsubasa node share revoke 1|"u8;

    /// <summary>Signs label || owner public key || body with a 32-byte Ed25519 seed.</summary>
    public static byte[] Sign(ReadOnlySpan<byte> label, ReadOnlySpan<byte> ownerPublicKey, ReadOnlySpan<byte> body, ReadOnlySpan<byte> ed25519Seed)
    {
        if (ownerPublicKey.Length != MeshFormat.KeySize) throw new ArgumentException("the owner public key is 32 bytes", nameof(ownerPublicKey));
        if (ed25519Seed.Length != MeshFormat.KeySize) throw new ArgumentException("an Ed25519 seed is 32 bytes", nameof(ed25519Seed));
        var input = new byte[label.Length + ownerPublicKey.Length + body.Length];
        label.CopyTo(input);
        ownerPublicKey.CopyTo(input.AsSpan(label.Length));
        body.CopyTo(input.AsSpan(label.Length + ownerPublicKey.Length));
        try
        {
            return SignRaw(input, ed25519Seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    /// <summary>Verifies a signature made over label || owner public key || body.</summary>
    public static bool Verify(ReadOnlySpan<byte> label, ReadOnlySpan<byte> ownerPublicKey, ReadOnlySpan<byte> body, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> ed25519PublicKey)
    {
        if (ownerPublicKey.Length != MeshFormat.KeySize || ed25519PublicKey.Length != MeshFormat.KeySize || signature.Length != MeshFormat.SignatureSize)
            return false;
        var input = new byte[label.Length + ownerPublicKey.Length + body.Length];
        label.CopyTo(input);
        ownerPublicKey.CopyTo(input.AsSpan(label.Length));
        body.CopyTo(input.AsSpan(label.Length + ownerPublicKey.Length));
        try
        {
            return VerifyRaw(input, signature, ed25519PublicKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    internal static byte[] SignRaw(ReadOnlySpan<byte> message, ReadOnlySpan<byte> ed25519Seed)
    {
        if (ed25519Seed.Length != MeshFormat.KeySize) throw new ArgumentException("an Ed25519 seed is 32 bytes", nameof(ed25519Seed));
        var seedCopy = ed25519Seed.ToArray();
        try
        {
            var signer = new Ed25519Signer();
            signer.Init(true, new Ed25519PrivateKeyParameters(seedCopy, 0));
            var messageCopy = message.ToArray();
            try
            {
                signer.BlockUpdate(messageCopy, 0, messageCopy.Length);
                return signer.GenerateSignature();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(messageCopy);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seedCopy);
        }
    }

    internal static bool VerifyRaw(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> ed25519PublicKey)
    {
        if (signature.Length != MeshFormat.SignatureSize || ed25519PublicKey.Length != MeshFormat.KeySize) return false;
        try
        {
            var verifier = new Ed25519Signer();
            verifier.Init(false, new Ed25519PublicKeyParameters(ed25519PublicKey.ToArray(), 0));
            var messageCopy = message.ToArray();
            try
            {
                verifier.BlockUpdate(messageCopy, 0, messageCopy.Length);
                return verifier.VerifySignature(signature.ToArray());
            }
            finally
            {
                CryptographicOperations.ZeroMemory(messageCopy);
            }
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>First four bytes of SHA-256 of the whole message, read as a big-endian u32.</summary>
    public static uint Check(ReadOnlySpan<byte> wholeMessage)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(wholeMessage, hash);
        return System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(hash);
    }

    public static byte[] Sha256(ReadOnlySpan<byte> data) => SHA256.HashData(data);
}
