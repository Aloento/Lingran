using System.Collections.ObjectModel;
using System.Text.Json.Serialization;

namespace Lingran.Nodes;

/// <summary>A parsed Lingran configuration: validated nodes plus optional owned credentials. Importing never mutates runtime state.</summary>
public sealed class LingranConfigDocument : IDisposable
{
    private readonly ReadOnlyCollection<LingranCredential> _credentials;
    private int _disposed;

    /// <summary>Creates a configuration; it takes ownership of every supplied credential.</summary>
    public LingranConfigDocument(LingranNodeManifest manifest, IEnumerable<LingranCredential>? credentials = null)
    {
        Manifest = manifest ?? throw new ArgumentNullException(nameof(manifest));
        var list = new List<LingranCredential>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        if (credentials is not null)
        {
            foreach (LingranCredential? credential in credentials)
            {
                if (credential is null) throw new LingranFormatException("null_item", "$.credentials");
                if (!ids.Add(credential.Id)) throw new LingranFormatException("duplicate_credential_id", "$.credentials");
                if (list.Count >= LingranLimits.MaxCredentials) throw new LingranFormatException("too_many_credentials", "$.credentials");
                list.Add(credential);
            }
        }

        _credentials = Array.AsReadOnly(list.ToArray());
    }

    /// <summary>The validated node manifest.</summary>
    public LingranNodeManifest Manifest { get; }

    /// <summary>Owned credentials that were explicitly present in the imported document or share payload.</summary>
    public IReadOnlyList<LingranCredential> Credentials => _credentials;

    /// <summary>Whether the document carries any secret material.</summary>
    [JsonIgnore]
    public bool HasCredentials => _credentials.Count > 0;

    /// <summary>Zeroes and disposes every owned credential. Safe to call more than once.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        foreach (LingranCredential credential in _credentials) credential.Dispose();
    }

    /// <inheritdoc />
    public override string ToString() =>
        $"LingranConfigDocument {{ NodeCount = {Manifest.Count}, CredentialCount = {_credentials.Count} }}";
}
