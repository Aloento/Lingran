using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.Acme;

/// <summary>
/// An ACME account key using ECDSA P-256 / ES256 (RFC 7518). The private key stays in memory;
/// this prototype deliberately has no file logging, no serialization into logs and no implicit
/// persistence. Callers that need persistence must put the PKCS#8 bytes in a secret store.
/// </summary>
public sealed class AcmeAccountKey : IDisposable
{
    private readonly ECDsa _key;
    private readonly byte[] _x;
    private readonly byte[] _y;

    private AcmeAccountKey(ECDsa key, byte[] x, byte[] y)
    {
        _key = key;
        _x = x;
        _y = y;
        Thumbprint = Base64Url.Sha256Thumbprint(CanonicalJwkJson);
    }

    /// <summary>JWK thumbprint (RFC 7638) over the canonical P-256 member set crv, kty, x, y.</summary>
    public string Thumbprint { get; }

    public string CanonicalJwkJson => $"{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{Base64Url.Encode(_x)}\",\"y\":\"{Base64Url.Encode(_y)}\"}}";

    public static AcmeAccountKey Generate()
    {
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            ECParameters parameters = key.ExportParameters(includePrivateParameters: false);
            return new AcmeAccountKey(key, parameters.Q.X ?? throw new CryptographicException("The generated key has no X coordinate."), parameters.Q.Y ?? throw new CryptographicException("The generated key has no Y coordinate."));
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>Rehydrates an account key from PKCS#8 bytes supplied by a secret store.</summary>
    public static AcmeAccountKey ImportPkcs8(ReadOnlySpan<byte> pkcs8)
    {
        ECDsa key = ECDsa.Create();
        try
        {
            key.ImportPkcs8PrivateKey(pkcs8, out int bytesRead);
            if (bytesRead != pkcs8.Length)
            {
                throw new CryptographicException("The PKCS#8 payload has trailing data.");
            }

            ECParameters parameters = key.ExportParameters(includePrivateParameters: false);
            if (parameters.Q.X is null || parameters.Q.Y is null)
            {
                throw new CryptographicException("The imported key has no public point.");
            }

            return new AcmeAccountKey(key, parameters.Q.X, parameters.Q.Y);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Exports PKCS#8 bytes for an OS secret store or other protected persistence. The caller
    /// owns the returned buffer and must not log or commit it.
    /// </summary>
    public byte[] ExportPkcs8() => _key.ExportPkcs8PrivateKey();

    /// <summary>Signs with ES256 and returns the IEEE P1363 fixed-field concatenation (r || s, 64 bytes).</summary>
    public byte[] SignEs256(ReadOnlySpan<byte> data)
    {
        return _key.SignData(data.ToArray(), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    public bool VerifyEs256(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        return _key.VerifyData(data.ToArray(), signature.ToArray(), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    public override string ToString() => $"AcmeAccountKey(alg=ES256, thumbprint={Thumbprint}, privateKey=redacted)";

    public void Dispose() => _key.Dispose();
}
