using System.Net;

namespace TsubasaSharp.V1.Dns;

/// <summary>Where a bootstrap address list came from.</summary>
public enum DnsBootstrapSource
{
    LiteralAddress,
    ConfiguredAddress,
    AuthenticatedSystemResolver,
    EncryptedSuccessCache,
}

/// <summary>An ordered list of addresses for one endpoint name, together with the trust source that produced it.</summary>
public sealed record DnsBootstrapResult(IReadOnlyList<IPAddress> Addresses, DnsBootstrapSource Source);

/// <summary>A bootstrap lookup had no trusted source, or the selected trusted source failed.</summary>
public sealed class DnsBootstrapException : Exception
{
    public DnsBootstrapException(string message, Exception? innerException = null)
        : base(message, innerException) { }
}

/// <summary>
/// Caller-supplied system resolver. The caller is responsible for using an authenticated resolution path;
/// the library does not invoke the operating system resolver on its own.
/// </summary>
public delegate ValueTask<IReadOnlyList<IPAddress>> DnsSystemBootstrapResolver(string host, CancellationToken cancellationToken);

/// <summary>
/// Resolves DoH/DoT server names without a silent plaintext DNS fallback. The sources are consulted in this order:
/// IP literal, user-configured addresses, an unexpired encrypted-success cache entry, then an explicitly supplied
/// authenticated system resolver. A selected source that fails ends the lookup; it never falls through to a lower
/// trust source. An empty source is skipped. When no source is available the lookup throws <see cref="DnsBootstrapException"/>.
/// </summary>
public sealed class DnsBootstrapResolver
{
    private readonly object _gate = new();
    private readonly Dictionary<string, List<IPAddress>> _configured = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, CacheEntry> _encryptedCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly DnsSystemBootstrapResolver? _systemResolver;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _encryptedCacheTtl;
    private long _systemResolverCalls;

    public DnsBootstrapResolver(
        TimeSpan? encryptedCacheTtl = null,
        TimeProvider? timeProvider = null,
        DnsSystemBootstrapResolver? systemResolver = null)
    {
        TimeSpan ttl = encryptedCacheTtl ?? TimeSpan.FromMinutes(10);
        if (ttl <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(encryptedCacheTtl), "The encrypted-success cache TTL must be positive.");
        }

        _encryptedCacheTtl = ttl;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _systemResolver = systemResolver;
    }

    /// <summary>Lifetime of an encrypted-success cache entry.</summary>
    public TimeSpan EncryptedCacheTtl => _encryptedCacheTtl;

    /// <summary>Number of invocations of the explicitly supplied system resolver (diagnostic counter).</summary>
    public long SystemResolverCallCount => Interlocked.Read(ref _systemResolverCalls);

    /// <summary>Whether an explicitly supplied system resolver can be consulted.</summary>
    public bool HasAuthenticatedSystemResolver => _systemResolver is not null;

    /// <summary>Number of currently stored encrypted-success entries, including expired entries not yet swept.</summary>
    public int EncryptedCacheCount
    {
        get
        {
            lock (_gate)
            {
                return _encryptedCache.Count;
            }
        }
    }

    /// <summary>Adds a user-configured trusted IP for a server name. Host names are compared case-insensitively.</summary>
    public void AddConfiguredAddress(string host, IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        string key = NormalizeHost(host);
        lock (_gate)
        {
            if (!_configured.TryGetValue(key, out List<IPAddress>? list))
            {
                list = [];
                _configured.Add(key, list);
            }

            if (!list.Contains(address))
            {
                list.Add(address);
            }
        }
    }

    /// <summary>Adds several user-configured trusted IPs for a server name, preserving order.</summary>
    public void AddConfiguredAddresses(string host, IEnumerable<IPAddress> addresses)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        bool any = false;
        foreach (IPAddress address in addresses)
        {
            any = true;
            AddConfiguredAddress(host, address);
        }

        if (!any)
        {
            _ = NormalizeHost(host);
        }
    }

    /// <summary>
    /// Records that an IP was authenticated for <paramref name="host"/> by a successful encrypted TLS session.
    /// Only encrypted transports should call this, and only after certificate validation succeeded.
    /// </summary>
    public void RecordEncryptedSuccess(string host, IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        string key = NormalizeHost(host);
        DateTimeOffset expiresAt = _timeProvider.GetUtcNow() + _encryptedCacheTtl;
        lock (_gate)
        {
            _encryptedCache[key] = new CacheEntry(address, expiresAt);
        }
    }

    /// <summary>Removes the encrypted-success cache entry for a host.</summary>
    public bool InvalidateEncryptedCache(string host)
    {
        string key = NormalizeHost(host);
        lock (_gate)
        {
            return _encryptedCache.Remove(key);
        }
    }

    public void ClearEncryptedCache()
    {
        lock (_gate)
        {
            _encryptedCache.Clear();
        }
    }

    /// <summary>Resolves the server name through trusted sources only.</summary>
    public async ValueTask<DnsBootstrapResult> ResolveAsync(string host, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string trimmed = host is null ? string.Empty : host.Trim();
        if (trimmed.Length == 0)
        {
            throw new DnsBootstrapException("A server name is required for bootstrap.");
        }

        if (TryParseIPAddress(trimmed, out IPAddress? literal))
        {
            return new DnsBootstrapResult([literal], DnsBootstrapSource.LiteralAddress);
        }

        string key = NormalizeHost(trimmed);
        IPAddress[]? configured = null;
        CacheEntry? cached = null;
        lock (_gate)
        {
            if (_configured.TryGetValue(key, out List<IPAddress>? list) && list.Count > 0)
            {
                configured = [.. list];
            }

            if (_encryptedCache.TryGetValue(key, out CacheEntry? entry))
            {
                if (_timeProvider.GetUtcNow() < entry.ExpiresAt)
                {
                    cached = entry;
                }
                else
                {
                    _encryptedCache.Remove(key);
                }
            }
        }

        if (configured is not null)
        {
            return new DnsBootstrapResult(configured, DnsBootstrapSource.ConfiguredAddress);
        }

        if (cached is not null)
        {
            return new DnsBootstrapResult([cached.Address], DnsBootstrapSource.EncryptedSuccessCache);
        }

        DnsSystemBootstrapResolver? resolver = _systemResolver;
        if (resolver is not null)
        {
            Interlocked.Increment(ref _systemResolverCalls);
            IReadOnlyList<IPAddress>? addresses;
            try
            {
                addresses = await resolver(key, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new DnsBootstrapException($"The authenticated system resolver failed for '{key}'. No lower-trust source is used.", ex);
            }

            if (addresses is null || addresses.Count == 0)
            {
                throw new DnsBootstrapException($"The authenticated system resolver returned no addresses for '{key}'. No lower-trust source is used.");
            }

            IPAddress[] normalized = new IPAddress[addresses.Count];
            for (int i = 0; i < addresses.Count; i++)
            {
                normalized[i] = addresses[i] ?? throw new DnsBootstrapException($"The authenticated system resolver returned a null address for '{key}'.");
            }

            return new DnsBootstrapResult(normalized, DnsBootstrapSource.AuthenticatedSystemResolver);
        }

        throw new DnsBootstrapException(
            $"No trusted bootstrap source is available for '{key}'. Configure a trusted IP, supply an authenticated system resolver, or warm the encrypted-success cache. Plaintext DNS is never used automatically.");
    }

    private static bool TryParseIPAddress(string text, out IPAddress address)
    {
        if (text.Length > 2 && text[0] == '[' && text[^1] == ']')
        {
            text = text[1..^1];
        }

        return IPAddress.TryParse(text, out address!);
    }

    private static string NormalizeHost(string host)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        string trimmed = host.Trim();
        if (trimmed.Length > 2 && trimmed[0] == '[' && trimmed[^1] == ']')
        {
            trimmed = trimmed[1..^1];
        }

        if (IPAddress.TryParse(trimmed, out _))
        {
            return trimmed;
        }

        string key = trimmed.TrimEnd('.').ToLowerInvariant();
        if (key.Length == 0 || key.Length > 253)
        {
            throw new ArgumentException("The server name is empty or too long.", nameof(host));
        }

        foreach (char c in key)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c) || c is '/' or '\\' or ':' or '@')
            {
                throw new ArgumentException("The server name contains characters that are not valid in a DNS host name.", nameof(host));
            }
        }

        return key;
    }

    private sealed record CacheEntry(IPAddress Address, DateTimeOffset ExpiresAt);
}
