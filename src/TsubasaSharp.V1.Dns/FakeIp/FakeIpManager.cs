using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.V1.Dns;

/// <summary>Reason a Fake-IP lease could not be created.</summary>
public enum FakeIpAllocationFailure
{
    Ipv6Disabled,
    SessionLimitExceeded,
    GlobalLimitExceeded,
    AddressSpaceExhausted,
}

/// <summary>An explicit Fake-IP allocation refusal; no address is returned on failure.</summary>
public sealed class FakeIpAllocationException : InvalidOperationException
{
    public FakeIpAllocationException(FakeIpAllocationFailure reason, string message) : base(message) => Reason = reason;

    public FakeIpAllocationFailure Reason { get; }
}

public enum FakeIpLookupStatus
{
    Found,
    Unmapped,
    Expired,
    SessionMismatch,
}

/// <summary>Outcome of a reverse lookup. A lease is included for Found, Expired, and SessionMismatch for diagnostics.</summary>
public sealed record FakeIpLookupResult(FakeIpLookupStatus Status, FakeIpLease? Lease)
{
    public bool IsFound => Status == FakeIpLookupStatus.Found;
}

public enum FakeIpAddressKind
{
    RealAddress,
    VirtualMapped,
    VirtualUnmapped,
    VirtualExpired,
    VirtualOtherSession,
}

/// <summary>A synthetic address lease. Leases live only in this manager instance and are never persisted.</summary>
public sealed record FakeIpLease(
    IPAddress Address,
    string SessionId,
    DnsName Domain,
    DnsRecordType RecordType,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt);

/// <summary>Fake-IP ranges, lease lifetime, and hard resource caps.</summary>
public sealed class FakeIpOptions
{
    private static readonly IpPrefix[] ProtectedRanges =
    [
        IpPrefix.Parse("0.0.0.0/8"),
        IpPrefix.Parse("10.0.0.0/8"),
        IpPrefix.Parse("100.64.0.0/10"),
        IpPrefix.Parse("127.0.0.0/8"),
        IpPrefix.Parse("169.254.0.0/16"),
        IpPrefix.Parse("172.16.0.0/12"),
        IpPrefix.Parse("192.168.0.0/16"),
        IpPrefix.Parse("224.0.0.0/4"),
        IpPrefix.Parse("240.0.0.0/4"),
        IpPrefix.Parse("::/96"),
        IpPrefix.Parse("::ffff:0:0/96"),
        IpPrefix.Parse("64:ff9b::/96"),
        IpPrefix.Parse("fc00::/7"),
        IpPrefix.Parse("fe80::/10"),
        IpPrefix.Parse("ff00::/8"),
    ];

    public IpPrefix IPv4Prefix { get; init; } = IpPrefix.DefaultFakeIpv4;

    /// <summary>Null explicitly disables IPv6 Fake-IP allocation and reverse mappings.</summary>
    public IpPrefix? IPv6Prefix { get; init; }

    public TimeSpan LeaseTtl { get; init; } = TimeSpan.FromMinutes(5);

    public int MaxLeases { get; init; } = 4096;

    public int MaxLeasesPerSession { get; init; } = 512;

    public int MaxAllocationAttempts { get; init; } = 4096;

    public TimeProvider? TimeProvider { get; init; }

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(IPv4Prefix);
        if (IPv4Prefix.AddressFamily != AddressFamily.InterNetwork || IPv4Prefix.PrefixLength is < 8 or > 30)
        {
            throw new ArgumentException("The Fake-IPv4 prefix must be an IPv4 network with a /8 through /30 length.");
        }

        if (IPv6Prefix is not null && (IPv6Prefix.AddressFamily != AddressFamily.InterNetworkV6 || IPv6Prefix.PrefixLength is < 16 or > 126))
        {
            throw new ArgumentException("The optional Fake-IPv6 prefix must be an IPv6 network with a /16 through /126 length, or null to disable IPv6.");
        }

        foreach (IpPrefix reserved in ProtectedRanges)
        {
            if (IPv4Prefix.Overlaps(reserved) || (IPv6Prefix is not null && IPv6Prefix.Overlaps(reserved)))
            {
                throw new ArgumentException($"Fake-IP prefix overlaps the protected real network {reserved}.");
            }
        }

        if (LeaseTtl <= TimeSpan.Zero || LeaseTtl > TimeSpan.FromDays(3650))
        {
            throw new ArgumentOutOfRangeException(nameof(LeaseTtl), "LeaseTtl must be positive and at most 3650 days.");
        }

        if (MaxLeases < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxLeases));
        }

        if (MaxLeasesPerSession < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxLeasesPerSession));
        }

        if (MaxAllocationAttempts < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxAllocationAttempts));
        }
    }
}

/// <summary>
/// Thread-safe in-memory Fake-IP lease manager. Forward mappings are unique per session/domain/family;
/// every live lease owns one globally unique address, and reverse lookups require the bound session.
/// Subnet membership alone never grants a mapping: addresses in the virtual prefixes stay fail-closed after
/// expiration, release, clear, or process restart.
/// </summary>
public sealed class FakeIpManager
{
    public const int MaxSessionIdLength = 256;

    private readonly record struct ForwardKey(string SessionId, string Domain, DnsRecordType RecordType);

    private sealed record PrefixSpace(IpPrefix Prefix, UInt128 UsableCount, UInt128 MaxOffset);

    private readonly object _gate = new();
    private readonly FakeIpOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly IpPrefix? _ipv6Prefix;
    private readonly PrefixSpace _ipv4Space;
    private readonly PrefixSpace? _ipv6Space;
    private readonly Dictionary<IPAddress, FakeIpLease> _leasesByAddress = new();
    private readonly Dictionary<ForwardKey, FakeIpLease> _leasesByForward = new();

    public FakeIpManager(FakeIpOptions? options = null)
    {
        options ??= new FakeIpOptions();
        options.Validate();
        _options = options;
        _timeProvider = options.TimeProvider ?? TimeProvider.System;
        _ipv6Prefix = options.IPv6Prefix;
        int hostBits = 32 - options.IPv4Prefix.PrefixLength;
        UInt128 total = UInt128.One << hostBits;
        _ipv4Space = new PrefixSpace(options.IPv4Prefix, total - 2, total - 2);
        if (_ipv6Prefix is not null)
        {
            int v6HostBits = 128 - _ipv6Prefix.PrefixLength;
            UInt128 v6Total = UInt128.One << v6HostBits;
            _ipv6Space = new PrefixSpace(_ipv6Prefix, v6Total - 1, v6Total - 1);
        }
    }

    public FakeIpOptions Options => _options;

    public bool IsIpv6Enabled => _ipv6Prefix is not null;

    public int Count
    {
        get { lock (_gate) { return _leasesByAddress.Count; } }
    }

    /// <summary>True for every address inside a configured virtual prefix, whether or not a live lease exists.</summary>
    public bool IsVirtualAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        IPAddress normalized = IpPrefix.Normalize(address);
        return _options.IPv4Prefix.Contains(normalized) || (_ipv6Prefix?.Contains(normalized) ?? false);
    }

    /// <summary>Returns the current forward lease if it exists and has not expired.</summary>
    public bool TryGetForward(string sessionId, DnsName domain, DnsRecordType recordType, out FakeIpLease? lease)
    {
        ValidateSession(sessionId, nameof(sessionId));
        ArgumentNullException.ThrowIfNull(domain);
        ValidateAddressRecord(domain, recordType);
        ForwardKey key = new(sessionId, domain.ToCanonicalString(), recordType);
        lock (_gate)
        {
            if (_leasesByForward.TryGetValue(key, out FakeIpLease? existing))
            {
                if (existing.ExpiresAt > _timeProvider.GetUtcNow())
                {
                    lease = existing;
                    return true;
                }

                RemoveLeaseLocked(existing);
            }
            lease = null;
            return false;
        }
    }

    /// <summary>
    /// Return the existing live forward lease or allocate a fresh address. Re-querying does not extend
    /// its fixed expiry; after expiry a new address is allocated. IPv6 is refused when no prefix is configured.
    /// </summary>
    public FakeIpLease GetOrCreate(string sessionId, DnsName domain, DnsRecordType recordType)
    {
        ValidateSession(sessionId, nameof(sessionId));
        ArgumentNullException.ThrowIfNull(domain);
        ValidateAddressRecord(domain, recordType);
        if (recordType == DnsRecordType.AAAA && _ipv6Prefix is null)
        {
            throw new FakeIpAllocationException(FakeIpAllocationFailure.Ipv6Disabled, "Fake-IPv6 is disabled because no IPv6 prefix is configured.");
        }

        string canonical = domain.ToCanonicalString();
        ForwardKey key = new(sessionId, canonical, recordType);
        lock (_gate)
        {
            DateTimeOffset now = _timeProvider.GetUtcNow();
            SweepExpiredLocked(now);
            if (_leasesByForward.TryGetValue(key, out FakeIpLease? existing))
            {
                return existing;
            }

            int sessionLeases = 0;
            foreach (FakeIpLease item in _leasesByAddress.Values)
            {
                if (string.Equals(item.SessionId, sessionId, StringComparison.Ordinal))
                {
                    sessionLeases++;
                }
            }
            if (sessionLeases >= _options.MaxLeasesPerSession)
            {
                throw new FakeIpAllocationException(FakeIpAllocationFailure.SessionLimitExceeded, "The per-session Fake-IP lease limit has been reached.");
            }
            if (_leasesByAddress.Count >= _options.MaxLeases)
            {
                throw new FakeIpAllocationException(FakeIpAllocationFailure.GlobalLimitExceeded, "The global Fake-IP lease limit has been reached.");
            }

            PrefixSpace space = recordType == DnsRecordType.A ? _ipv4Space : _ipv6Space!;
            byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(sessionId + "\n" + canonical + "\n" + (recordType == DnsRecordType.A ? "A" : "AAAA")));
            UInt128 hashValue = 0;
            for (int i = 0; i < 16; i++)
            {
                hashValue = (hashValue << 8) | digest[i];
            }
            UInt128 start = 1 + hashValue % space.UsableCount;
            UInt128 offset = start;
            int budget = space.UsableCount < (UInt128)_options.MaxAllocationAttempts
                ? (int)space.UsableCount
                : _options.MaxAllocationAttempts;
            for (int attempt = 0; attempt < budget; attempt++)
            {
                IPAddress candidate = OffsetToAddress(space.Prefix, offset);
                if (!_leasesByAddress.ContainsKey(candidate))
                {
                    return AddLeaseLocked(key, candidate, sessionId, domain, recordType, now);
                }

                offset = offset == space.MaxOffset ? 1 : offset + 1;
            }

            // A large /15 or /48 should not fail just because a deterministic probe run was occupied.
            // Additional randomized probes keep conflict handling bounded while searching more of the pool.
            for (int attempt = 0; attempt < budget; attempt++)
            {
                byte[] salt = RandomNumberGenerator.GetBytes(16);
                UInt128 random = 0;
                for (int i = 0; i < salt.Length; i++)
                {
                    random = (random << 8) | salt[i];
                }
                IPAddress candidate = OffsetToAddress(space.Prefix, 1 + random % space.UsableCount);
                if (!_leasesByAddress.ContainsKey(candidate))
                {
                    return AddLeaseLocked(key, candidate, sessionId, domain, recordType, now);
                }
            }

            throw new FakeIpAllocationException(FakeIpAllocationFailure.AddressSpaceExhausted, "No free virtual address was found within the allocation attempt budget.");
        }
    }

    /// <summary>Administrative reverse lookup without a session filter; returns the session-bound lease.</summary>
    public FakeIpLookupResult Lookup(IPAddress address) => Lookup(address, sessionId: null);

    /// <summary>Reverse lookup optionally constrained to the supplied session. Expired leases are never returned as Found.</summary>
    public FakeIpLookupResult Lookup(IPAddress address, string? sessionId)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (sessionId is not null)
        {
            ValidateSession(sessionId, nameof(sessionId));
        }

        IPAddress normalized = IpPrefix.Normalize(address);
        lock (_gate)
        {
            if (!_leasesByAddress.TryGetValue(normalized, out FakeIpLease? lease))
            {
                return new FakeIpLookupResult(FakeIpLookupStatus.Unmapped, null);
            }

            if (lease.ExpiresAt <= _timeProvider.GetUtcNow())
            {
                RemoveLeaseLocked(lease);
                return new FakeIpLookupResult(FakeIpLookupStatus.Expired, lease);
            }

            if (sessionId is not null && !string.Equals(lease.SessionId, sessionId, StringComparison.Ordinal))
            {
                return new FakeIpLookupResult(FakeIpLookupStatus.SessionMismatch, lease);
            }

            return new FakeIpLookupResult(FakeIpLookupStatus.Found, lease);
        }
    }

    public bool TryReverse(IPAddress address, out FakeIpLease? lease)
    {
        FakeIpLookupResult result = Lookup(address);
        lease = result.IsFound ? result.Lease : null;
        return result.IsFound;
    }

    public bool TryReverse(IPAddress address, string sessionId, out FakeIpLease? lease)
    {
        FakeIpLookupResult result = Lookup(address, sessionId);
        lease = result.IsFound ? result.Lease : null;
        return result.IsFound;
    }

    /// <summary>Classifies a real address, or a virtual address by its lease state for the given session.</summary>
    public FakeIpAddressKind Classify(IPAddress address, string? sessionId = null)
    {
        if (!IsVirtualAddress(address))
        {
            return FakeIpAddressKind.RealAddress;
        }

        FakeIpLookupResult result = Lookup(address, sessionId);
        return result.Status switch
        {
            FakeIpLookupStatus.Found => FakeIpAddressKind.VirtualMapped,
            FakeIpLookupStatus.Unmapped => FakeIpAddressKind.VirtualUnmapped,
            FakeIpLookupStatus.Expired => FakeIpAddressKind.VirtualExpired,
            FakeIpLookupStatus.SessionMismatch => FakeIpAddressKind.VirtualOtherSession,
            _ => FakeIpAddressKind.VirtualUnmapped,
        };
    }

    /// <summary>Remaining lifetime, clamped to zero. Does not renew a lease.</summary>
    public TimeSpan GetRemainingTtl(FakeIpLease lease)
    {
        ArgumentNullException.ThrowIfNull(lease);
        TimeSpan remaining = lease.ExpiresAt - _timeProvider.GetUtcNow();
        return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
    }

    public bool Release(string sessionId, DnsName domain, DnsRecordType recordType)
    {
        ValidateSession(sessionId, nameof(sessionId));
        ArgumentNullException.ThrowIfNull(domain);
        if (recordType is not (DnsRecordType.A or DnsRecordType.AAAA))
        {
            throw new ArgumentException("Fake-IP leases exist only for A and AAAA.", nameof(recordType));
        }

        ForwardKey key = new(sessionId, domain.ToCanonicalString(), recordType);
        lock (_gate)
        {
            if (!_leasesByForward.TryGetValue(key, out FakeIpLease? lease))
            {
                return false;
            }

            bool live = lease.ExpiresAt > _timeProvider.GetUtcNow();
            RemoveLeaseLocked(lease);
            return live;
        }
    }

    public bool Release(IPAddress address, string sessionId)
    {
        ArgumentNullException.ThrowIfNull(address);
        ValidateSession(sessionId, nameof(sessionId));
        IPAddress normalized = IpPrefix.Normalize(address);
        lock (_gate)
        {
            if (!_leasesByAddress.TryGetValue(normalized, out FakeIpLease? lease))
            {
                return false;
            }

            if (!string.Equals(lease.SessionId, sessionId, StringComparison.Ordinal))
            {
                return false;
            }

            bool live = lease.ExpiresAt > _timeProvider.GetUtcNow();
            RemoveLeaseLocked(lease);
            return live;
        }
    }

    /// <summary>Release every live or expired lease owned by one session. Returns the number removed.</summary>
    public int ReleaseSession(string sessionId)
    {
        ValidateSession(sessionId, nameof(sessionId));
        lock (_gate)
        {
            List<FakeIpLease> owned = _leasesByAddress.Values
                .Where(lease => string.Equals(lease.SessionId, sessionId, StringComparison.Ordinal))
                .ToList();
            foreach (FakeIpLease lease in owned)
            {
                RemoveLeaseLocked(lease);
            }
            return owned.Count;
        }
    }

    public int SweepExpired()
    {
        lock (_gate)
        {
            return SweepExpiredLocked(_timeProvider.GetUtcNow());
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _leasesByAddress.Clear();
            _leasesByForward.Clear();
        }
    }

    private FakeIpLease AddLeaseLocked(
        ForwardKey key, IPAddress address, string sessionId, DnsName domain, DnsRecordType recordType, DateTimeOffset now)
    {
        FakeIpLease lease = new(address, sessionId, domain, recordType, now, now + _options.LeaseTtl);
        _leasesByAddress.Add(address, lease);
        _leasesByForward.Add(key, lease);
        return lease;
    }

    private void RemoveLeaseLocked(FakeIpLease lease)
    {
        if (_leasesByAddress.TryGetValue(lease.Address, out FakeIpLease? current) && ReferenceEquals(current, lease))
        {
            _leasesByAddress.Remove(lease.Address);
        }
        ForwardKey key = new(lease.SessionId, lease.Domain.ToCanonicalString(), lease.RecordType);
        if (_leasesByForward.TryGetValue(key, out FakeIpLease? forward) && ReferenceEquals(forward, lease))
        {
            _leasesByForward.Remove(key);
        }
    }

    private int SweepExpiredLocked(DateTimeOffset now)
    {
        List<FakeIpLease>? expired = null;
        foreach (FakeIpLease lease in _leasesByAddress.Values)
        {
            if (lease.ExpiresAt <= now)
            {
                (expired ??= []).Add(lease);
            }
        }
        if (expired is null)
        {
            return 0;
        }
        foreach (FakeIpLease lease in expired)
        {
            RemoveLeaseLocked(lease);
        }
        return expired.Count;
    }

    private static IPAddress OffsetToAddress(IpPrefix prefix, UInt128 offset)
    {
        byte[] bytes = prefix.NetworkAddress.GetAddressBytes();
        for (int i = bytes.Length - 1; i >= 0; i--)
        {
            bytes[i] |= (byte)(offset & 0xff);
            offset >>= 8;
        }
        return new IPAddress(bytes);
    }

    private static void ValidateSession(string sessionId, string parameterName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId, parameterName);
        if (sessionId.Length > MaxSessionIdLength)
        {
            throw new ArgumentException($"Session id cannot exceed {MaxSessionIdLength} characters.", parameterName);
        }
    }

    private static void ValidateAddressRecord(DnsName domain, DnsRecordType recordType)
    {
        if (domain.IsRoot)
        {
            throw new ArgumentException("A Fake-IP lease requires a non-root domain.", nameof(domain));
        }
        if (recordType is not (DnsRecordType.A or DnsRecordType.AAAA))
        {
            throw new ArgumentException("Fake-IP leases exist only for A and AAAA.", nameof(recordType));
        }
    }
}
