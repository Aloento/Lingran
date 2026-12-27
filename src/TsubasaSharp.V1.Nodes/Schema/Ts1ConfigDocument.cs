using System.Collections.ObjectModel;
using System.Text.Json.Serialization;

namespace TsubasaSharp.V1.Nodes;

/// <summary>A parsed TS1 configuration: validated nodes plus optional owned credentials. Importing never mutates runtime state.</summary>
public sealed class Ts1ConfigDocument : IDisposable
{
    private readonly ReadOnlyCollection<Ts1Credential> _credentials;
    private int _disposed;

    /// <summary>Creates a configuration; it takes ownership of every supplied credential.</summary>
    public Ts1ConfigDocument(Ts1NodeManifest manifest, IEnumerable<Ts1Credential>? credentials = null)
    {
        Manifest = manifest ?? throw new ArgumentNullException(nameof(manifest));
        var list = new List<Ts1Credential>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        if (credentials is not null)
        {
            foreach (Ts1Credential? credential in credentials)
            {
                if (credential is null) throw new Ts1FormatException("null_item", "$.credentials");
                if (!ids.Add(credential.Id)) throw new Ts1FormatException("duplicate_credential_id", "$.credentials");
                if (list.Count >= Ts1Limits.MaxCredentials) throw new Ts1FormatException("too_many_credentials", "$.credentials");
                list.Add(credential);
            }
        }

        _credentials = Array.AsReadOnly(list.ToArray());
    }

    /// <summary>The validated node manifest.</summary>
    public Ts1NodeManifest Manifest { get; }

    /// <summary>Owned credentials that were explicitly present in the imported document or share payload.</summary>
    public IReadOnlyList<Ts1Credential> Credentials => _credentials;

    /// <summary>Whether the document carries any secret material.</summary>
    [JsonIgnore]
    public bool HasCredentials => _credentials.Count > 0;

    /// <summary>Zeroes and disposes every owned credential. Safe to call more than once.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        foreach (Ts1Credential credential in _credentials) credential.Dispose();
    }

    /// <inheritdoc />
    public override string ToString() =>
        $"Ts1ConfigDocument {{ NodeCount = {Manifest.Count}, CredentialCount = {_credentials.Count} }}";
}
