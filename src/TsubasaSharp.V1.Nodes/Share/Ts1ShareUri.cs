using System.Text;
using System.Text.Json.Serialization;

namespace TsubasaSharp.V1.Nodes;

/// <summary>An owned TS1 share URI. It is treated as secret material; <see cref="ToString"/> is redacted.</summary>
public sealed class Ts1ShareUri : IDisposable
{
    private Secret? _uri;

    internal Ts1ShareUri(string uri, bool containsCredentials)
    {
        _uri = new Secret(Encoding.UTF8.GetBytes(uri));
        ContainsCredentials = containsCredentials;
    }

    /// <summary>Whether the encoded payload carries one or more credentials.</summary>
    [JsonIgnore]
    public bool ContainsCredentials { get; }

    /// <summary>Whether the URI has been disposed and its bytes zeroed.</summary>
    [JsonIgnore]
    public bool IsDisposed => Volatile.Read(ref _uri) is null;

    /// <summary>Reveals the URI for explicit user-directed sharing or QR rendering only.</summary>
    public string RevealUri() => (Volatile.Read(ref _uri) ?? throw new ObjectDisposedException(nameof(Ts1ShareUri))).RevealString();

    /// <summary>Returns an owned clone of the full URI; the caller must dispose it.</summary>
    public Secret CloneUri() => (Volatile.Read(ref _uri) ?? throw new ObjectDisposedException(nameof(Ts1ShareUri))).Clone();

    /// <summary>Zeroes the URI. Safe to call more than once.</summary>
    public void Dispose()
    {
        Secret? uri = Interlocked.Exchange(ref _uri, null);
        uri?.Dispose();
    }

    /// <inheritdoc />
    public override string ToString() => "Ts1ShareUri([redacted])";
}
