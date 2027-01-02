using System.Text.Json.Serialization;

namespace Lingran.Nodes;

/// <summary>Explicit, process-local credential storage used by a host's authentication gate. Nothing here is persisted.</summary>
public sealed class InMemoryCredentialStore : IDisposable
{
    private readonly object _gate = new();
    private readonly Dictionary<string, LingranCredential> _credentials = new(StringComparer.Ordinal);
    private bool _disposed;

    /// <summary>Number of stored credentials.</summary>
    [JsonIgnore]
    public int Count
    {
        get
        {
            lock (_gate)
            {
                ThrowIfDisposed();
                return _credentials.Count;
            }
        }
    }

    /// <summary>Adds a credential or atomically replaces the one with the same identifier, zeroing the old token.</summary>
    public void Set(LingranCredential credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        lock (_gate)
        {
            ThrowIfDisposed();
            _credentials.TryGetValue(credential.Id, out LingranCredential? previous);
            if (ReferenceEquals(previous, credential)) return;
            _credentials[credential.Id] = credential;
            previous?.Dispose();
        }
    }

    /// <summary>Removes and disposes a credential.</summary>
    public bool Remove(string credentialId)
    {
        ArgumentNullException.ThrowIfNull(credentialId);
        lock (_gate)
        {
            ThrowIfDisposed();
            if (!_credentials.Remove(credentialId, out LingranCredential? removed)) return false;
            removed.Dispose();
            return true;
        }
    }

    /// <summary>Returns an owned clone of the token when present; the caller must dispose it.</summary>
    public bool TryResolveToken(string credentialId, out Secret? token)
    {
        ArgumentNullException.ThrowIfNull(credentialId);
        lock (_gate)
        {
            ThrowIfDisposed();
            if (_credentials.TryGetValue(credentialId, out LingranCredential? credential) && !credential.IsDisposed)
            {
                token = credential.CloneToken();
                return true;
            }
        }

        token = null;
        return false;
    }

    /// <summary>Removes and disposes every credential.</summary>
    public void Clear()
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            foreach (LingranCredential credential in _credentials.Values) credential.Dispose();
            _credentials.Clear();
        }
    }

    /// <summary>Disposes every credential and prevents further use. Safe to call more than once.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            foreach (LingranCredential credential in _credentials.Values) credential.Dispose();
            _credentials.Clear();
        }
    }

    private void ThrowIfDisposed()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(InMemoryCredentialStore));
    }
}
