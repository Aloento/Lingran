using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Lingran.FastTcp.Appearance;

/// <summary>Outcome of a bootstrap token issuance attempt.</summary>
public enum FakeTcpBootstrapTokenIssueStatus
{
    /// <summary>A fresh token was issued.</summary>
    Issued,
    /// <summary>The client or rate-limit table exceeded its limit.</summary>
    RateLimited,
    /// <summary>The outstanding token capacity is full.</summary>
    CapacityFull,
}

/// <summary>Outcome of a bootstrap token redemption attempt.</summary>
public enum FakeTcpBootstrapTokenRedeemStatus
{
    /// <summary>The token was valid and consumed.</summary>
    Redeemed,
    /// <summary>The token is malformed or unknown.</summary>
    Invalid,
    /// <summary>The token lifetime elapsed.</summary>
    Expired,
    /// <summary>The token is bound to a different client IP address.</summary>
    WrongClientAddress,
    /// <summary>The token is bound to a different target port.</summary>
    WrongTargetPort,
    /// <summary>The token was already redeemed inside its validity window.</summary>
    Replayed,
}

/// <summary>Opaque one-time bootstrap capability handed to an authenticated client.</summary>
public sealed record FakeTcpBootstrapTokenTicket(string Token, DateTimeOffset ExpiresAt, IPAddress ClientAddress, int TargetPort);

/// <summary>Result of a bootstrap token issuance attempt.</summary>
public sealed record FakeTcpBootstrapTokenIssueResult(
    FakeTcpBootstrapTokenIssueStatus Status, FakeTcpBootstrapTokenTicket? Ticket = null, TimeSpan? RetryAfter = null);

/// <summary>Limits for bootstrap token issuance and retention.</summary>
public sealed class FakeTcpBootstrapTokenOptions
{
    /// <summary>Token lifetime; short lived by default (1..300 seconds).</summary>
    public TimeSpan Lifetime { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>Fixed per-client-IP issuance window (1..3600 seconds).</summary>
    public TimeSpan RateLimitWindow { get; init; } = TimeSpan.FromMinutes(1);
    /// <summary>Maximum issuances per client IP in one window.</summary>
    public int MaxTokensPerClientPerWindow { get; init; } = 8;
    /// <summary>Maximum simultaneously outstanding unredeemed tokens.</summary>
    public int MaxOutstandingTokens { get; init; } = 4096;
    /// <summary>Maximum tracked client IP rate-limit buckets.</summary>
    public int MaxRateLimitEntries { get; init; } = 4096;

    internal void Validate()
    {
        if (Lifetime < TimeSpan.FromSeconds(1) || Lifetime > TimeSpan.FromSeconds(300))
            throw new ArgumentOutOfRangeException(nameof(Lifetime), "Lifetime must be between 1 and 300 seconds.");
        if (RateLimitWindow < TimeSpan.FromSeconds(1) || RateLimitWindow > TimeSpan.FromHours(1))
            throw new ArgumentOutOfRangeException(nameof(RateLimitWindow), "RateLimitWindow must be between 1 second and 1 hour.");
        if (MaxTokensPerClientPerWindow is < 1 or > 100000)
            throw new ArgumentOutOfRangeException(nameof(MaxTokensPerClientPerWindow));
        if (MaxOutstandingTokens is < 1 or > 10000000)
            throw new ArgumentOutOfRangeException(nameof(MaxOutstandingTokens));
        if (MaxRateLimitEntries is < 1 or > 10000000)
            throw new ArgumentOutOfRangeException(nameof(MaxRateLimitEntries));
    }
}

/// <summary>
/// Issues and redeems short-lived opaque FastTCP bootstrap tokens. Tokens are 256-bit random secrets shown once;
/// only a keyed digest is kept in memory. Each token is bound to the client IP address and target port observed at
/// issuance, expires after a bounded lifetime, and can be redeemed only once inside its validity window. Issuance is
/// rate-limited per client IP and globally bounded. Redemption failures are reported only through the local status
/// enum; callers must use a single uniform rejection toward remote clients.
/// </summary>
public sealed class FakeTcpBootstrapTokenAuthority
{
    private const int TokenBytes = 32;
    private const int EncodedTokenLength = 43;
    private readonly byte[] _key;
    private readonly FakeTcpBootstrapTokenOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly object _gate = new();
    private readonly Dictionary<string, TokenEntry> _tokens = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _redeemed = new(StringComparer.Ordinal);
    private readonly Dictionary<IPAddress, RateEntry> _rates = new();
    private sealed record TokenEntry(IPAddress ClientAddress, int TargetPort, long ExpiresAtUtcTicks);
    private struct RateEntry { public long WindowStartUtcTicks; public int Count; }

    /// <summary>Initializes a token authority with a secret key of at least 16 bytes.</summary>
    public FakeTcpBootstrapTokenAuthority(byte[] key, FakeTcpBootstrapTokenOptions? options = null, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length < 16) throw new ArgumentException("Key must be at least 16 bytes.", nameof(key));
        _key = key.ToArray();
        _options = options ?? new FakeTcpBootstrapTokenOptions();
        _options.Validate();
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Number of unredeemed, unexpired tokens.</summary>
    public int OutstandingTokenCount { get { lock (_gate) return _tokens.Count; } }
    /// <summary>Number of redeemed digests retained to reject replays until expiry.</summary>
    public int RedeemedTokenCount { get { lock (_gate) return _redeemed.Count; } }

    /// <summary>Issues a short-lived token bound to the client address and target port.</summary>
    public FakeTcpBootstrapTokenIssueResult Issue(IPAddress clientAddress, int targetPort)
    {
        ArgumentNullException.ThrowIfNull(clientAddress);
        if (targetPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(targetPort));
        clientAddress = Normalize(clientAddress);
        long now = _timeProvider.GetUtcNow().UtcTicks;
        lock (_gate)
        {
            PruneLocked(now);
            if (_tokens.Count >= _options.MaxOutstandingTokens)
                return new FakeTcpBootstrapTokenIssueResult(FakeTcpBootstrapTokenIssueStatus.CapacityFull);
            if (!_rates.TryGetValue(clientAddress, out RateEntry rate) || now - rate.WindowStartUtcTicks >= _options.RateLimitWindow.Ticks)
            {
                if (_rates.Count >= _options.MaxRateLimitEntries && !_rates.ContainsKey(clientAddress))
                {
                    PruneRateLimitLocked(now);
                    if (_rates.Count >= _options.MaxRateLimitEntries)
                        return new FakeTcpBootstrapTokenIssueResult(FakeTcpBootstrapTokenIssueStatus.RateLimited, RetryAfter: _options.RateLimitWindow);
                }
                rate = new RateEntry { WindowStartUtcTicks = now, Count = 0 };
            }
            if (rate.Count >= _options.MaxTokensPerClientPerWindow)
            {
                long retryTicks = Math.Max(0, rate.WindowStartUtcTicks + _options.RateLimitWindow.Ticks - now);
                return new FakeTcpBootstrapTokenIssueResult(FakeTcpBootstrapTokenIssueStatus.RateLimited, RetryAfter: TimeSpan.FromTicks(retryTicks));
            }
            rate.Count++;
            _rates[clientAddress] = rate;

            byte[] raw = RandomNumberGenerator.GetBytes(TokenBytes);
            string token = Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            raw.AsSpan().Clear();
            long expiresTicks = now + _options.Lifetime.Ticks;
            _tokens.Add(Digest(token), new TokenEntry(clientAddress, targetPort, expiresTicks));
            return new FakeTcpBootstrapTokenIssueResult(FakeTcpBootstrapTokenIssueStatus.Issued,
                new FakeTcpBootstrapTokenTicket(token, new DateTimeOffset(expiresTicks, TimeSpan.Zero), clientAddress, targetPort));
        }
    }

    /// <summary>Attempts to redeem a token once for the given client address and target port.</summary>
    public FakeTcpBootstrapTokenRedeemStatus Redeem(string? token, IPAddress clientAddress, int targetPort)
    {
        ArgumentNullException.ThrowIfNull(clientAddress);
        if (targetPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(targetPort));
        if (string.IsNullOrEmpty(token) || token.Length != EncodedTokenLength) return FakeTcpBootstrapTokenRedeemStatus.Invalid;
        clientAddress = Normalize(clientAddress);
        long now = _timeProvider.GetUtcNow().UtcTicks;
        string digest = Digest(token);
        lock (_gate)
        {
            if (_redeemed.ContainsKey(digest)) return FakeTcpBootstrapTokenRedeemStatus.Replayed;
            if (!_tokens.TryGetValue(digest, out TokenEntry? entry))
            {
                PruneLocked(now);
                return FakeTcpBootstrapTokenRedeemStatus.Invalid;
            }
            if (now >= entry.ExpiresAtUtcTicks)
            {
                _tokens.Remove(digest);
                PruneLocked(now);
                return FakeTcpBootstrapTokenRedeemStatus.Expired;
            }
            // A token presented from the wrong binding is not consumed; the legitimate client can still redeem it.
            if (!entry.ClientAddress.Equals(clientAddress)) return FakeTcpBootstrapTokenRedeemStatus.WrongClientAddress;
            if (entry.TargetPort != targetPort) return FakeTcpBootstrapTokenRedeemStatus.WrongTargetPort;
            _tokens.Remove(digest);
            _redeemed.Add(digest, entry.ExpiresAtUtcTicks);
            return FakeTcpBootstrapTokenRedeemStatus.Redeemed;
        }
    }

    private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private string Digest(string token)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(token);
        try
        {
            byte[] mac = HMACSHA256.HashData(_key, bytes);
            return Convert.ToHexString(mac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private void PruneLocked(long now)
    {
        List<string>? expired = null;
        foreach (KeyValuePair<string, TokenEntry> item in _tokens)
            if (now >= item.Value.ExpiresAtUtcTicks) (expired ??= []).Add(item.Key);
        if (expired is not null) foreach (string key in expired) _tokens.Remove(key);
        List<string>? redeemed = null;
        foreach (KeyValuePair<string, long> item in _redeemed)
            if (now >= item.Value) (redeemed ??= []).Add(item.Key);
        if (redeemed is not null) foreach (string key in redeemed) _redeemed.Remove(key);
    }

    private void PruneRateLimitLocked(long now)
    {
        List<IPAddress>? expired = null;
        foreach (KeyValuePair<IPAddress, RateEntry> item in _rates)
            if (now - item.Value.WindowStartUtcTicks >= _options.RateLimitWindow.Ticks) (expired ??= []).Add(item.Key);
        if (expired is not null) foreach (IPAddress key in expired) _rates.Remove(key);
    }
}
