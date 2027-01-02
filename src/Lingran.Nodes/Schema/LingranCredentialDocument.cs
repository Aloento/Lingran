using System.Collections.ObjectModel;

namespace Lingran.Nodes;

/// <summary>An owned, immutable list of credentials parsed from or prepared for explicit credential export.</summary>
public sealed class LingranCredentialDocument : IDisposable
{
    private readonly ReadOnlyCollection<LingranCredential> _credentials;
    private int _disposed;

    /// <summary>Creates a credential document; it takes ownership of every supplied credential.</summary>
    public LingranCredentialDocument(IEnumerable<LingranCredential> credentials)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        var list = new List<LingranCredential>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (LingranCredential? credential in credentials)
        {
            if (credential is null) throw new LingranFormatException("null_item", "$.credentials");
            if (!ids.Add(credential.Id)) throw new LingranFormatException("duplicate_credential_id", "$.credentials");
            if (list.Count >= LingranLimits.MaxCredentials) throw new LingranFormatException("too_many_credentials", "$.credentials");
            list.Add(credential);
        }

        _credentials = Array.AsReadOnly(list.ToArray());
    }

    /// <summary>Owned credentials in document order.</summary>
    public IReadOnlyList<LingranCredential> Credentials => _credentials;

    /// <summary>Number of credentials.</summary>
    public int Count => _credentials.Count;

    /// <summary>Zeroes and disposes every owned credential. Safe to call more than once.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        foreach (LingranCredential credential in _credentials) credential.Dispose();
    }

    /// <inheritdoc />
    public override string ToString() => $"LingranCredentialDocument {{ CredentialCount = {Count} }}";
}
