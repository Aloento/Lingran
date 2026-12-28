using System.Security.Cryptography;

namespace TsubasaSharp.V1.Identity;

/// <summary>Well-known key-protection scheme names.</summary>
public static class KeyProtectionSchemes
{
    /// <summary>
    /// Raw PKCS#8 bytes stored without cryptographic wrapping. The only protection is the owner-only file ACL
    /// (or the memory boundary of an in-memory store). It is the only scheme available without a protector.
    /// </summary>
    public const string None = "none";

    internal static void Validate(string? scheme, bool allowNone)
    {
        if (scheme is null || scheme.Length is 0 or > 64)
        {
            throw new ArgumentException("A key-protection scheme must be a stable lowercase ASCII name of 1 to 64 characters.", nameof(scheme));
        }

        char first = scheme[0];
        if (first is not (>= 'a' and <= 'z') && first is not (>= '0' and <= '9'))
        {
            throw new ArgumentException("A key-protection scheme must start with a lowercase ASCII letter or digit.", nameof(scheme));
        }

        foreach (char character in scheme)
        {
            bool allowed = character is >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '.' or '_';
            if (!allowed)
            {
                throw new ArgumentException("A key-protection scheme must contain only lowercase ASCII letters, digits, hyphen, dot or underscore.", nameof(scheme));
            }
        }

        if (!allowNone && scheme == KeyProtectionSchemes.None)
        {
            throw new ArgumentException("The reserved none scheme cannot be used as a cryptographic protector.", nameof(scheme));
        }
    }
}

/// <summary>
/// Host-supplied protection for the serialized PKCS#8 bytes of an identity key. A protector may wrap the bytes
/// with an OS secret store or an authenticated-encryption key. It must authenticate the associated data and
/// reject modified, truncated or relocated values with a <see cref="CryptographicException"/>. This library
/// ships no OS secret-store implementation. The scheme name is stored with each record and supplied in the
/// associated data so a record cannot be silently downgraded to another scheme.
/// </summary>
public interface IKeyProtector
{
    /// <summary>The stable lowercase scheme name written to the record and bound into the associated data.</summary>
    string Scheme { get; }

    /// <summary>Protects PKCS#8 bytes; the associated data must be authenticated by the implementation.</summary>
    /// <param name="plaintext">The PKCS#8 private-key bytes.</param>
    /// <param name="associatedData">Context binding the record identifier and scheme; not encrypted but authenticated.</param>
    /// <param name="cancellationToken">Cancellation for the operation.</param>
    ValueTask<byte[]> ProtectAsync(ReadOnlyMemory<byte> plaintext, ReadOnlyMemory<byte> associatedData, CancellationToken cancellationToken = default);

    /// <summary>Authenticates and recovers PKCS#8 bytes; must throw when the data or associated data was changed.</summary>
    /// <param name="protectedData">Previously produced protected bytes.</param>
    /// <param name="associatedData">The same context supplied to <see cref="ProtectAsync"/>.</param>
    /// <param name="cancellationToken">Cancellation for the operation.</param>
    ValueTask<byte[]> UnprotectAsync(ReadOnlyMemory<byte> protectedData, ReadOnlyMemory<byte> associatedData, CancellationToken cancellationToken = default);
}

/// <summary>The persistence boundary for identity private keys. Implementations never expose raw key bytes to callers; callers receive disposable key pairs.</summary>
public interface IIdentityKeyStore
{
    /// <summary>Saves or atomically replaces the private key for the key pair's identifier. Zeroize any exported temporary buffers after use.</summary>
    ValueTask SaveAsync(IdentityKeyPair keyPair, CancellationToken cancellationToken = default);

    /// <summary>Loads a fresh disposable private key, or returns null when no key exists for the identifier.</summary>
    ValueTask<IdentityKeyPair?> FindAsync(IdentityId id, CancellationToken cancellationToken = default);

    /// <summary>Deletes a stored private key and returns true only when one existed.</summary>
    ValueTask<bool> DeleteAsync(IdentityId id, CancellationToken cancellationToken = default);

    /// <summary>Lists stored key identifiers in stable order without loading private key material.</summary>
    ValueTask<IReadOnlyList<IdentityId>> ListAsync(CancellationToken cancellationToken = default);
}

internal static class IdentityKeyRecordContext
{
    public static byte[] AssociatedData(IdentityId id, string scheme)
    {
        var writer = new CanonicalWriter();
        writer.WriteDomain("TsubasaSharp.V1.Identity/key-record/1");
        writer.WriteFixed(id.CopyBytes());
        writer.WriteString(scheme);
        return writer.ToArray();
    }

    public static string ResolveScheme(IKeyProtector? protector)
    {
        if (protector is null)
        {
            return KeyProtectionSchemes.None;
        }

        string scheme = protector.Scheme;
        KeyProtectionSchemes.Validate(scheme, allowNone: false);
        return scheme;
    }
}
