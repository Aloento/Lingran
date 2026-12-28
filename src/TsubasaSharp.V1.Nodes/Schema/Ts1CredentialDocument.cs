using System.Collections.ObjectModel;

namespace TsubasaSharp.V1.Nodes;

/// <summary>An owned, immutable list of credentials parsed from or prepared for explicit credential export.</summary>
public sealed class Ts1CredentialDocument : IDisposable
{
    private readonly ReadOnlyCollection<Ts1Credential> _credentials;
    private int _disposed;

    /// <summary>Creates a credential document; it takes ownership of every supplied credential.</summary>
    public Ts1CredentialDocument(IEnumerable<Ts1Credential> credentials)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        var list = new List<Ts1Credential>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (Ts1Credential? credential in credentials)
        {
            if (credential is null) throw new Ts1FormatException("null_item", "$.credentials");
            if (!ids.Add(credential.Id)) throw new Ts1FormatException("duplicate_credential_id", "$.credentials");
            if (list.Count >= Ts1Limits.MaxCredentials) throw new Ts1FormatException("too_many_credentials", "$.credentials");
            list.Add(credential);
        }

        _credentials = Array.AsReadOnly(list.ToArray());
    }

    /// <summary>Owned credentials in document order.</summary>
    public IReadOnlyList<Ts1Credential> Credentials => _credentials;

    /// <summary>Number of credentials.</summary>
    public int Count => _credentials.Count;

    /// <summary>Zeroes and disposes every owned credential. Safe to call more than once.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        foreach (Ts1Credential credential in _credentials) credential.Dispose();
    }

    /// <inheritdoc />
    public override string ToString() => $"Ts1CredentialDocument {{ CredentialCount = {Count} }}";
}
