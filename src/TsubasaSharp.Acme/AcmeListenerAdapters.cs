using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Acme;

/// <summary>
/// Read-only view of the HTTP-01 challenge responses currently provisioned. Bind this to a
/// web server (for example a small Kestrel middleware) that answers GET requests on the well-known
/// path. The registry only treats an entry as active between provisioning and disposal, so a
/// stale token is never served after validation ends or is abandoned.
/// </summary>
public interface IHttp01ChallengeSource
{
    /// <summary>
    /// Looks up the response for a request. Only GET requests whose path is exactly
    /// '/.well-known/acme-challenge/{token}' are answered. The lookup ignores query strings,
    /// so callers should pass the decoded request path without the query.
    /// </summary>
    bool TryGetResponse(string method, string path, [NotNullWhen(true)] out Http01ChallengeResponse? response);
}

/// <summary>
/// Read-only view of TLS-ALPN-01 validation certificates keyed by SNI server name. The caller
/// (an ALPN-aware TLS listener) owns the handshake and must present the returned certificate only
/// when the negotiated ALPN protocol is 'acme-tls/1'. The returned certificate is borrowed from
/// the registry and must not be disposed by the caller.
/// </summary>
public interface ITlsAlpn01CertificateSource
{
    /// <summary>
    /// Returns the validation certificate for the given SNI name (normalized: lowercase ASCII,
    /// no trailing dot). The certificate remains owned by the registry and is kept alive until
    /// the registry is disposed, even after its provisioning handle is released.
    /// </summary>
    bool TryGetValidationCertificate(string serverName, [NotNullWhen(true)] out X509Certificate2? certificate);
}

/// <summary>
/// Thread-safe in-memory registry of short-lived challenge artifacts. Solvers register entries
/// while an authorization is in progress and unregister them after validation. Entries also
/// expire (authorization expiry, capped by the entry lifetime) so a lost provisioning handle
/// cannot leave a token or certificate answerable forever.
/// <para>
/// This type is intentionally transport-agnostic: it is the glue between ACME challenge solvers
/// and a web server. It performs no networking and is safe to enable while no order is active
/// (all lookups return false).
/// </para>
/// </summary>
public sealed class AcmeChallengeRegistry : IHttp01ChallengeSource, ITlsAlpn01CertificateSource, IDisposable
{
    public static readonly TimeSpan DefaultEntryLifetime = TimeSpan.FromHours(1);

    private readonly ConcurrentDictionary<string, Http01Entry> _http = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, TlsAlpn01Entry> _tls = new(StringComparer.Ordinal);
    private readonly object _gate = new();
    private readonly List<X509Certificate2> _retired = new();
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _entryLifetime;
    private bool _disposed;

    public AcmeChallengeRegistry(TimeProvider? timeProvider = null, TimeSpan? entryLifetime = null)
    {
        if (entryLifetime is { } lifetime && (lifetime <= TimeSpan.Zero || lifetime > TimeSpan.FromDays(7)))
        {
            throw new ArgumentOutOfRangeException(nameof(entryLifetime), "entryLifetime must be positive and at most 7 days.");
        }

        _timeProvider = timeProvider ?? TimeProvider.System;
        _entryLifetime = entryLifetime ?? DefaultEntryLifetime;
    }

    /// <summary>Upper bound for how long any registered entry is considered active.</summary>
    public TimeSpan EntryLifetime => _entryLifetime;

    public int ActiveHttp01Count => _http.Count;

    public int ActiveTlsAlpn01Count => _tls.Count;

    /// <summary>
    /// Registers the HTTP-01 key authorization for a token. Dispose the returned handle after
    /// validation (or when abandoning the challenge) to stop serving the response.
    /// </summary>
    public IDisposable AddHttp01(string token, string keyAuthorization, DateTimeOffset? expiresAt = null)
    {
        Http01ChallengeResponse response = Http01ChallengeResponse.Create(token, keyAuthorization);
        lock (_gate)
        {
            ThrowIfDisposed();
            Http01Entry entry = new(response, ComputeExpiry(expiresAt));
            _http[token] = entry;
            return new Registration(() => RemoveHttp01(token, entry));
        }
    }

    /// <summary>
    /// Creates and registers a TLS-ALPN-01 validation certificate for a non-wildcard identifier.
    /// Dispose the returned handle after validation to stop offering the certificate for new
    /// handshakes. The certificate object itself is kept alive until this registry is disposed
    /// so an in-flight handshake can finish.
    /// </summary>
    public IDisposable AddTlsAlpn01(string identifier, string keyAuthorization, DateTimeOffset? expiresAt = null)
    {
        string normalized = AcmeDnsNames.Normalize(identifier);
        lock (_gate)
        {
            ThrowIfDisposed();
            X509Certificate2 certificate = AcmeTlsAlpn01.CreateValidationCertificate(normalized, keyAuthorization);
            TlsAlpn01Entry entry = new(normalized, certificate, ComputeExpiry(expiresAt));
            if (_tls.TryGetValue(normalized, out TlsAlpn01Entry? replaced))
            {
                // Keep the replaced certificate alive: a TLS handshake may still be using it.
                _retired.Add(replaced.Certificate);
            }

            _tls[normalized] = entry;
            return new Registration(() => RemoveTlsAlpn01(entry));
        }
    }

    public bool TryGetResponse(string method, string path, [NotNullWhen(true)] out Http01ChallengeResponse? response)
    {
        response = null;
        if (!string.Equals(method, "GET", StringComparison.Ordinal))
        {
            return false;
        }

        if (path is null || !path.StartsWith(Http01ChallengeResponse.WellKnownPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        string token = path.Substring(Http01ChallengeResponse.WellKnownPrefix.Length);
        if (token.Length == 0 || token.Length > 256 || token.Contains('/'))
        {
            return false;
        }

        if (!_http.TryGetValue(token, out Http01Entry? entry))
        {
            return false;
        }

        if (IsExpired(entry.ExpiresAt))
        {
            RemoveHttp01(token, entry);
            return false;
        }

        if (!string.Equals(entry.Response.Path, path, StringComparison.Ordinal))
        {
            return false;
        }

        response = entry.Response;
        return true;
    }

    public bool TryGetValidationCertificate(string serverName, [NotNullWhen(true)] out X509Certificate2? certificate)
    {
        certificate = null;
        if (string.IsNullOrWhiteSpace(serverName))
        {
            return false;
        }

        string normalized;
        try
        {
            normalized = AcmeDnsNames.Normalize(serverName);
        }
        catch (ArgumentException)
        {
            return false;
        }

        if (!_tls.TryGetValue(normalized, out TlsAlpn01Entry? entry))
        {
            return false;
        }

        if (IsExpired(entry.ExpiresAt))
        {
            RemoveTlsAlpn01(entry);
            return false;
        }

        certificate = entry.Certificate;
        return true;
    }

    /// <summary>Clears all active entries and disposes every validation certificate it ever created.</summary>
    public void Dispose()
    {
        List<X509Certificate2> certificates;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            certificates = new List<X509Certificate2>(_retired);
            _retired.Clear();
            foreach (TlsAlpn01Entry entry in _tls.Values)
            {
                certificates.Add(entry.Certificate);
            }

            _tls.Clear();
            _http.Clear();
        }

        foreach (X509Certificate2 certificate in certificates)
        {
            certificate.Dispose();
        }
    }

    private void RemoveHttp01(string token, Http01Entry entry)
    {
        lock (_gate)
        {
            if (_http.TryGetValue(token, out Http01Entry? current) && ReferenceEquals(current, entry))
            {
                _http.TryRemove(token, out _);
            }
        }
    }

    private void RemoveTlsAlpn01(TlsAlpn01Entry entry)
    {
        lock (_gate)
        {
            if (_tls.TryGetValue(entry.Identifier, out TlsAlpn01Entry? current) && ReferenceEquals(current, entry))
            {
                _tls.TryRemove(entry.Identifier, out _);
            }

            if (_disposed)
            {
                entry.Certificate.Dispose();
            }
            else if (!_retired.Contains(entry.Certificate))
            {
                _retired.Add(entry.Certificate);
            }
        }
    }

    private DateTimeOffset ComputeExpiry(DateTimeOffset? expiresAt)
    {
        DateTimeOffset cap = _timeProvider.GetUtcNow() + _entryLifetime;
        return expiresAt is { } requested && requested < cap ? requested : cap;
    }

    private bool IsExpired(DateTimeOffset expiresAt) => _timeProvider.GetUtcNow() >= expiresAt;

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    private sealed record Http01Entry(Http01ChallengeResponse Response, DateTimeOffset ExpiresAt);

    private sealed record TlsAlpn01Entry(string Identifier, X509Certificate2 Certificate, DateTimeOffset ExpiresAt);

    private sealed class Registration : IDisposable
    {
        private Action? _dispose;

        public Registration(Action dispose)
        {
            _dispose = dispose;
        }

        public void Dispose() => Interlocked.Exchange(ref _dispose, null)?.Invoke();
    }
}

/// <summary>Serves HTTP-01 responses from an <see cref="AcmeChallengeRegistry"/> while one authorization is in flight.</summary>
public sealed class Http01RegistryChallengeSolver : IAcmeChallengeSolver
{
    private readonly AcmeChallengeRegistry _registry;

    public Http01RegistryChallengeSolver(AcmeChallengeRegistry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        _registry = registry;
    }

    public bool CanSolve(AcmeChallengeType challengeType, bool wildcard) =>
        challengeType == AcmeChallengeType.Http01 && !wildcard;

    public ValueTask<IAcmeChallengeProvisioning> ProvisionAsync(AcmeChallengeProvisioningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        if (!CanSolve(context.Challenge.Type, context.IsWildcard))
        {
            throw new NotSupportedException("The HTTP-01 registry solver only serves non-wildcard HTTP-01 challenges.");
        }

        IDisposable registration = _registry.AddHttp01(context.Challenge.Token, context.KeyAuthorization, context.Authorization.Expires);
        return ValueTask.FromResult<IAcmeChallengeProvisioning>(new RegistryChallengeProvisioning(registration, "HTTP-01 response registered"));
    }
}

/// <summary>Serves TLS-ALPN-01 validation certificates from an <see cref="AcmeChallengeRegistry"/> while one authorization is in flight.</summary>
public sealed class TlsAlpn01RegistryChallengeSolver : IAcmeChallengeSolver
{
    private readonly AcmeChallengeRegistry _registry;

    public TlsAlpn01RegistryChallengeSolver(AcmeChallengeRegistry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        _registry = registry;
    }

    public bool CanSolve(AcmeChallengeType challengeType, bool wildcard) =>
        challengeType == AcmeChallengeType.TlsAlpn01 && !wildcard;

    public ValueTask<IAcmeChallengeProvisioning> ProvisionAsync(AcmeChallengeProvisioningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        if (!CanSolve(context.Challenge.Type, context.IsWildcard))
        {
            throw new NotSupportedException("The TLS-ALPN-01 registry solver only serves non-wildcard TLS-ALPN-01 challenges.");
        }

        IDisposable registration = _registry.AddTlsAlpn01(context.BaseDomain, context.KeyAuthorization, context.Authorization.Expires);
        return ValueTask.FromResult<IAcmeChallengeProvisioning>(new RegistryChallengeProvisioning(registration, "TLS-ALPN-01 validation certificate registered"));
    }
}

internal sealed class RegistryChallengeProvisioning : IAcmeChallengeProvisioning
{
    private IDisposable? _registration;

    public RegistryChallengeProvisioning(IDisposable registration, string description)
    {
        _registration = registration;
        Description = description;
    }

    public string Description { get; }

    public ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _registration, null)?.Dispose();
        return ValueTask.CompletedTask;
    }
}
