using System.Security.Cryptography;

namespace TsubasaSharp.V1.Identity;

/// <summary>
/// A disposable NIST P-256 key pair. Signatures use ECDSA with SHA-256 and the IEEE P1363 fixed-field
/// concatenation format (r || s, 64 bytes). The class performs no key generation ceremony, storage or
/// protection by itself; use <see cref="IIdentityKeyStore"/> and <see cref="IKeyProtector"/> for that.
/// </summary>
public sealed class IdentityKeyPair : IDisposable
{
    /// <summary>The signature length in bytes for a P-256 ECDSA signature in P1363 format.</summary>
    public const int SignatureLength = 64;

    private const string P256Oid = "1.2.840.10045.3.1.7";

    private readonly object _sync = new();
    private ECDsa? _key;

    private IdentityKeyPair(ECDsa key, IdentityPublicKey publicKey, IdentityId id)
    {
        _key = key;
        PublicKey = publicKey;
        Id = id;
    }

    /// <summary>The identity identifier derived from <see cref="PublicKey"/>.</summary>
    public IdentityId Id { get; }

    /// <summary>The public half of this P-256 key pair.</summary>
    public IdentityPublicKey PublicKey { get; }

    /// <summary>Creates a new random P-256 key pair using the platform cryptographic provider.</summary>
    public static IdentityKeyPair Create()
    {
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return FromKey(key);
    }

    /// <summary>Signs <paramref name="data"/> with ECDSA/SHA-256 and returns the 64-byte P1363 signature.</summary>
    /// <param name="data">The bytes to sign.</param>
    /// <exception cref="ObjectDisposedException">The key pair has been disposed.</exception>
    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        lock (_sync)
        {
            ECDsa key = _key ?? throw new ObjectDisposedException(nameof(IdentityKeyPair));
            return key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
    }

    /// <summary>Exports the private key in standard PKCS#8 form. The caller owns and should zero the returned bytes.</summary>
    /// <exception cref="ObjectDisposedException">The key pair has been disposed.</exception>
    public byte[] ExportPkcs8()
    {
        lock (_sync)
        {
            ECDsa key = _key ?? throw new ObjectDisposedException(nameof(IdentityKeyPair));
            return key.ExportPkcs8PrivateKey();
        }
    }

    /// <summary>Imports a PKCS#8 private key and accepts only NIST P-256 keys.</summary>
    /// <param name="pkcs8">The encoded PKCS#8 private key.</param>
    /// <exception cref="IdentityFormatException">The input is not a single valid P-256 PKCS#8 private key.</exception>
    public static IdentityKeyPair ImportPkcs8(ReadOnlySpan<byte> pkcs8)
    {
        if (pkcs8.IsEmpty || pkcs8.Length > 16 * 1024)
        {
            throw new IdentityFormatException("A PKCS#8 private key must be non-empty and at most 16 KiB.");
        }

        ECDsa? key = null;
        try
        {
            key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(pkcs8, out int bytesRead);
            if (bytesRead != pkcs8.Length)
            {
                throw new IdentityFormatException("The PKCS#8 private key has trailing bytes.");
            }

            IdentityKeyPair result = FromKey(key);
            key = null; // Ownership has moved to the returned key pair.
            return result;
        }
        catch (CryptographicException exception)
        {
            throw new IdentityFormatException("The input is not a valid P-256 PKCS#8 private key.", exception);
        }
        finally
        {
            key?.Dispose();
        }
    }

    private static IdentityKeyPair FromKey(ECDsa key)
    {
        bool ownsKey = true;
        try
        {
            ECParameters parameters = key.ExportParameters(includePrivateParameters: true);
            if (!parameters.Curve.IsNamed || parameters.Curve.Oid?.Value != P256Oid
                || parameters.Q.X is null || parameters.Q.Y is null
                || parameters.Q.X.Length != 32 || parameters.Q.Y.Length != 32)
            {
                throw new IdentityFormatException("Only NIST P-256 private keys are supported.");
            }

            byte[] point = new byte[IdentityPublicKey.EncodedLength];
            point[0] = 0x04;
            parameters.Q.X.CopyTo(point, 1);
            parameters.Q.Y.CopyTo(point, 33);
            IdentityPublicKey publicKey = IdentityPublicKey.FromPoint(point);
            IdentityId id = IdentityId.FromPublicKey(publicKey);
            ownsKey = false;
            return new IdentityKeyPair(key, publicKey, id);
        }
        finally
        {
            if (ownsKey)
            {
                key.Dispose();
            }
        }
    }

    /// <summary>Disposes the platform key handle. The immutable public key and identifier remain readable. Safe to call repeatedly.</summary>
    public void Dispose()
    {
        lock (_sync)
        {
            _key?.Dispose();
            _key = null;
        }
    }
}
