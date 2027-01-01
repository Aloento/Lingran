using System.Net;
using System.Net.Sockets;

namespace Lingran.L3;

public enum L3LeaseState
{
    Reserved,
    Active,
    Revoking,
    Flushing,
    Quarantined,
}

public enum L3LeaseError
{
    None,
    LeaseNotFound,
    InvalidState,
    ReservationExpired,
    LeaseExpired,
    CapacityExceeded,
    AddressPoolExhausted,
    MtuRejected,
    FamilyUnavailable,
    LeaseIdExhausted,
}

public static class L3LeaseErrorExtensions
{
    /// <summary>Connection close code for errors that terminate the QUIC connection; zero means ERROR frame only.</summary>
    public static ushort ToCloseCode(this L3LeaseError error)
    {
        return error switch
        {
            L3LeaseError.LeaseExpired => L3CloseCodes.LeaseExpired,
            L3LeaseError.AddressPoolExhausted => L3CloseCodes.CapacityExceeded,
            L3LeaseError.ReservationExpired => L3CloseCodes.TunnelUnavailable,
            L3LeaseError.FamilyUnavailable => L3CloseCodes.TunnelUnavailable,
            L3LeaseError.MtuRejected => L3CloseCodes.TunnelUnavailable,
            L3LeaseError.CapacityExceeded => L3CloseCodes.CapacityExceeded,
            L3LeaseError.LeaseIdExhausted => L3CloseCodes.CapacityExceeded,
            _ => 0,
        };
    }

    /// <summary>ERROR-frame errorCode for lease/configuration failures; zero when the close code carries the failure.</summary>
    public static ushort ToErrorMessageCode(this L3LeaseError error)
    {
        return error switch
        {
            L3LeaseError.LeaseNotFound => L3ErrorCodes.LeaseNotFound,
            L3LeaseError.InvalidState => L3ErrorCodes.LeaseStateInvalid,
            L3LeaseError.MtuRejected => L3ErrorCodes.MtuRejected,
            L3LeaseError.FamilyUnavailable => L3ErrorCodes.FamilyUnavailable,
            _ => 0,
        };
    }
}

public sealed record L3LeaseOptions
{
    public byte EnabledFamilies { get; init; } = L3AddressFamilies.All;
    public L3IpPrefix? Ipv4Pool { get; init; }
    public IPAddress? Ipv4Gateway { get; init; }
    public L3IpPrefix? Ipv6Pool { get; init; }
    public IPAddress? Ipv6Gateway { get; init; }
    public int MaxSessions { get; init; } = L3Protocol.DefaultMaxSessions;
    public ushort Mtu { get; init; } = L3Protocol.DefaultMtu;
    public ushort TtlSeconds { get; init; } = L3Protocol.DefaultTtlSeconds;
    public TimeSpan ReservationTimeout { get; init; } = L3Protocol.DefaultReservationTimeout;

    public static L3LeaseOptions CreateDefault(byte enabledFamilies = L3AddressFamilies.All, int maxSessions = L3Protocol.DefaultMaxSessions)
    {
        return new L3LeaseOptions
        {
            EnabledFamilies = enabledFamilies,
            Ipv4Pool = new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24),
            Ipv4Gateway = IPAddress.Parse("100.64.10.1"),
            Ipv6Pool = new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64),
            Ipv6Gateway = IPAddress.Parse("fd00:10::1"),
            MaxSessions = maxSessions,
        };
    }
}

public readonly record struct L3LeaseSnapshot(
    ulong LeaseId,
    L3LeaseState State,
    byte FamilyMask,
    ushort Mtu,
    ushort TtlSeconds,
    IPAddress Ipv4Address,
    IPAddress Ipv6Address,
    TimeSpan CreatedAt,
    TimeSpan ExpiresAt);

public sealed class L3LeaseExpiryResult
{
    internal L3LeaseExpiryResult(ulong[] reservations, ulong[] active)
    {
        ReservationExpired = Array.AsReadOnly(reservations);
        ActiveExpired = Array.AsReadOnly(active);
    }

    /// <summary>Unconfirmed reservations that were released directly to FREE.</summary>
    public IReadOnlyList<ulong> ReservationExpired { get; }

    /// <summary>Active leases moved to REVOKING; the caller must still flush conntrack and publish an address before reuse.</summary>
    public IReadOnlyList<ulong> ActiveExpired { get; }
}

/// <summary>
/// Single-threaded lease/address-pool state machine: FREE -> RESERVED -> ACTIVE -> REVOKING -> FLUSHING -> FREE or
/// QUARANTINED. It has no QUIC/TUN dependency. The owner must call CollectExpired and must only call
/// TryCompleteFlush(cleanupSucceeded: true) after the gateway has actually removed conntrack state.
/// </summary>
public sealed class L3LeaseManager
{
    private readonly L3LeaseOptions _options;
    private readonly List<Lease> _leases = [];
    private readonly uint _v4Network;
    private readonly uint _v4Last;
    private readonly uint _v4Gateway;
    private readonly UInt128 _v6Network;
    private readonly UInt128 _v6Last;
    private readonly UInt128 _v6Gateway;
    private ulong _nextLeaseId;

    public L3LeaseManager(L3LeaseOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!L3AddressFamilies.IsValidMask(options.EnabledFamilies))
        {
            throw new ArgumentException("EnabledFamilies must be a non-empty subset of IPv4|IPv6.", nameof(options));
        }

        if (options.MaxSessions < 1 || options.MaxSessions > L3Protocol.MaxSessionsLimit)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxSessions must be in 1..32.");
        }

        if (options.Mtu < L3Protocol.MinMtu || options.Mtu > L3Protocol.MaxMtu)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Mtu must be in 1280..1500.");
        }

        if (options.TtlSeconds < 1 || options.TtlSeconds > L3Protocol.MaxTtlSeconds)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "TtlSeconds must be in 1..300.");
        }

        if (options.ReservationTimeout != TimeSpan.FromSeconds(10))
        {
            throw new ArgumentOutOfRangeException(nameof(options), "ReservationTimeout is the fixed 10-second handshake budget.");
        }

        _options = options;
        if (L3AddressFamilies.Contains(options.EnabledFamilies, L3AddressFamilies.IPv4))
        {
            ValidateV4Pool(options);
            _v4Network = L3IpAddressMath.ToUInt32(options.Ipv4Pool!.Network);
            uint mask = L3IpAddressMath.MaskV4(options.Ipv4Pool.PrefixLength);
            _v4Last = _v4Network | ~mask;
            _v4Gateway = L3IpAddressMath.ToUInt32(options.Ipv4Gateway!);
            ulong total = 1UL << (32 - options.Ipv4Pool.PrefixLength);
            ulong allocatable = total - 3; // network + broadcast + gateway are reserved
            if (allocatable < (ulong)options.MaxSessions)
            {
                throw new ArgumentException("IPv4 pool has fewer allocatable addresses than MaxSessions.", nameof(options));
            }
        }

        if (L3AddressFamilies.Contains(options.EnabledFamilies, L3AddressFamilies.IPv6))
        {
            ValidateV6Pool(options);
            _v6Network = L3IpAddressMath.ToUInt128(options.Ipv6Pool!.Network);
            UInt128 mask = L3IpAddressMath.MaskV6(options.Ipv6Pool.PrefixLength);
            _v6Last = _v6Network | ~mask;
            _v6Gateway = L3IpAddressMath.ToUInt128(options.Ipv6Gateway!);
            UInt128 total = UInt128.One << (128 - options.Ipv6Pool.PrefixLength);
            UInt128 allocatable = total - 2; // network/subnet-router-anycast (host 0) + gateway are reserved
            if (allocatable < (UInt128)options.MaxSessions)
            {
                throw new ArgumentException("IPv6 pool has fewer allocatable addresses than MaxSessions.", nameof(options));
            }
        }
    }

    /// <summary>All leases including quarantined address holders.</summary>
    public int LeaseCount => _leases.Count;

    /// <summary>Concurrent session slots: Reserved, Active, Revoking and Flushing, excluding quarantined address holders.</summary>
    public int SessionCount
    {
        get
        {
            int count = 0;
            foreach (Lease lease in _leases)
            {
                if (lease.State != L3LeaseState.Quarantined)
                {
                    count++;
                }
            }

            return count;
        }
    }

    public int ReservedCount => CountState(L3LeaseState.Reserved);

    public int ActiveCount => CountState(L3LeaseState.Active);

    public int QuarantinedCount => CountState(L3LeaseState.Quarantined);

    public bool TryReserve(
        byte offeredFamilies,
        ushort requestedMtu,
        TimeSpan now,
        out L3LeaseSnapshot? offer,
        out L3LeaseError error)
    {
        RequireTime(now);
        offer = null;
        error = L3LeaseError.None;
        if (!L3AddressFamilies.IsValidMask(offeredFamilies) || (offeredFamilies & ~_options.EnabledFamilies) != 0)
        {
            error = L3LeaseError.FamilyUnavailable;
            return false;
        }

        if (requestedMtu < L3Protocol.MinMtu || requestedMtu > _options.Mtu)
        {
            error = L3LeaseError.MtuRejected;
            return false;
        }

        if (CountSessions() >= _options.MaxSessions)
        {
            error = L3LeaseError.CapacityExceeded;
            return false;
        }

        IPAddress? ipv4 = null;
        IPAddress? ipv6 = null;
        if (L3AddressFamilies.Contains(offeredFamilies, L3AddressFamilies.IPv4) && !TryAllocateV4(out ipv4))
        {
            error = L3LeaseError.AddressPoolExhausted;
            return false;
        }

        if (L3AddressFamilies.Contains(offeredFamilies, L3AddressFamilies.IPv6) && !TryAllocateV6(out ipv6))
        {
            error = L3LeaseError.AddressPoolExhausted;
            return false;
        }

        if (_nextLeaseId == ulong.MaxValue)
        {
            error = L3LeaseError.LeaseIdExhausted;
            return false;
        }

        _nextLeaseId++;
        Lease lease = new()
        {
            LeaseId = _nextLeaseId,
            State = L3LeaseState.Reserved,
            FamilyMask = offeredFamilies,
            // The requested MTU was validated against [MinMtu, options.Mtu]; the OFFER must never exceed the request
            // (clients bind their TUN to the accepted OFFER MTU), so the deployment Mtu is the upper bound, not the offer.
            Mtu = requestedMtu,
            TtlSeconds = _options.TtlSeconds,
            Ipv4Address = ipv4,
            Ipv6Address = ipv6,
            CreatedAt = now,
            ExpiresAt = now + _options.ReservationTimeout,
        };
        _leases.Add(lease);
        offer = Snapshot(lease);
        return true;
    }

    public bool TryConfirm(ulong leaseId, TimeSpan now, out L3LeaseSnapshot? lease, out L3LeaseError error)
    {
        RequireTime(now);
        lease = null;
        Lease? record = Find(leaseId);
        if (record is null)
        {
            error = L3LeaseError.LeaseNotFound;
            return false;
        }

        if (record.State != L3LeaseState.Reserved)
        {
            error = L3LeaseError.InvalidState;
            return false;
        }

        if (now >= record.ExpiresAt)
        {
            _leases.Remove(record);
            error = L3LeaseError.ReservationExpired;
            return false;
        }

        record.State = L3LeaseState.Active;
        record.ExpiresAt = now + TimeSpan.FromSeconds(record.TtlSeconds);
        lease = Snapshot(record);
        error = L3LeaseError.None;
        return true;
    }

    public bool TryRenew(ulong leaseId, TimeSpan now, out L3LeaseSnapshot? lease, out L3LeaseError error)
    {
        RequireTime(now);
        lease = null;
        Lease? record = Find(leaseId);
        if (record is null)
        {
            error = L3LeaseError.LeaseNotFound;
            return false;
        }

        if (record.State != L3LeaseState.Active)
        {
            error = L3LeaseError.InvalidState;
            return false;
        }

        if (now >= record.ExpiresAt)
        {
            record.State = L3LeaseState.Revoking;
            error = L3LeaseError.LeaseExpired;
            return false;
        }

        record.ExpiresAt = now + TimeSpan.FromSeconds(record.TtlSeconds);
        lease = Snapshot(record);
        error = L3LeaseError.None;
        return true;
    }

    public bool TryCancelReservation(ulong leaseId, out L3LeaseError error)
    {
        Lease? record = Find(leaseId);
        if (record is null)
        {
            error = L3LeaseError.LeaseNotFound;
            return false;
        }

        if (record.State != L3LeaseState.Reserved)
        {
            error = L3LeaseError.InvalidState;
            return false;
        }

        _leases.Remove(record);
        error = L3LeaseError.None;
        return true;
    }

    public bool TryBeginRevoke(ulong leaseId, out L3LeaseError error)
    {
        Lease? record = Find(leaseId);
        if (record is null)
        {
            error = L3LeaseError.LeaseNotFound;
            return false;
        }

        if (record.State != L3LeaseState.Active)
        {
            error = L3LeaseError.InvalidState;
            return false;
        }

        record.State = L3LeaseState.Revoking;
        error = L3LeaseError.None;
        return true;
    }

    public bool TryBeginFlush(ulong leaseId, out L3LeaseError error)
    {
        Lease? record = Find(leaseId);
        if (record is null)
        {
            error = L3LeaseError.LeaseNotFound;
            return false;
        }

        if (record.State != L3LeaseState.Revoking)
        {
            error = L3LeaseError.InvalidState;
            return false;
        }

        record.State = L3LeaseState.Flushing;
        error = L3LeaseError.None;
        return true;
    }

    public bool TryCompleteFlush(ulong leaseId, bool cleanupSucceeded, out L3LeaseError error)
    {
        Lease? record = Find(leaseId);
        if (record is null)
        {
            error = L3LeaseError.LeaseNotFound;
            return false;
        }

        if (record.State != L3LeaseState.Flushing)
        {
            error = L3LeaseError.InvalidState;
            return false;
        }

        if (cleanupSucceeded)
        {
            _leases.Remove(record);
        }
        else
        {
            record.State = L3LeaseState.Quarantined;
        }

        error = L3LeaseError.None;
        return true;
    }

    /// <summary>Administrator-only recovery after the remaining conntrack state was independently verified clean.</summary>
    public bool TryClearQuarantine(ulong leaseId, out L3LeaseError error)
    {
        Lease? record = Find(leaseId);
        if (record is null)
        {
            error = L3LeaseError.LeaseNotFound;
            return false;
        }

        if (record.State != L3LeaseState.Quarantined)
        {
            error = L3LeaseError.InvalidState;
            return false;
        }

        _leases.Remove(record);
        error = L3LeaseError.None;
        return true;
    }

    /// <summary>
    /// Transitions expired ACTIVE leases to REVOKING (never directly to FREE) and releases expired unconfirmed
    /// reservations directly. The caller must run the conntrack revocation pipeline for each ActiveExpired id.
    /// </summary>
    public L3LeaseExpiryResult CollectExpired(TimeSpan now)
    {
        RequireTime(now);
        List<ulong> reservations = [];
        List<ulong> active = [];
        for (int i = 0; i < _leases.Count; i++)
        {
            Lease lease = _leases[i];
            if (lease.State == L3LeaseState.Reserved && now >= lease.ExpiresAt)
            {
                _leases.RemoveAt(i);
                reservations.Add(lease.LeaseId);
                i--;
            }
            else if (lease.State == L3LeaseState.Active && now >= lease.ExpiresAt)
            {
                lease.State = L3LeaseState.Revoking;
                active.Add(lease.LeaseId);
            }
        }

        return new L3LeaseExpiryResult([.. reservations], [.. active]);
    }

    public bool TryGetLease(ulong leaseId, out L3LeaseSnapshot? lease)
    {
        Lease? record = Find(leaseId);
        lease = record is null ? null : Snapshot(record);
        return record is not null;
    }

    /// <summary>Returns every currently known lease (including Reserved and Quarantined), ordered by monotonically increasing lease ID.</summary>
    public IReadOnlyList<L3LeaseSnapshot> GetLeaseSnapshots()
    {
        L3LeaseSnapshot[] snapshots = new L3LeaseSnapshot[_leases.Count];
        for (int i = 0; i < _leases.Count; i++)
        {
            snapshots[i] = Snapshot(_leases[i]);
        }
        Array.Sort(snapshots, static (left, right) => left.LeaseId.CompareTo(right.LeaseId));
        return snapshots;
    }

    public bool TryFindActiveByAddress(IPAddress address, out ulong leaseId)
    {
        ArgumentNullException.ThrowIfNull(address);
        foreach (Lease lease in _leases)
        {
            if (lease.State != L3LeaseState.Active)
            {
                continue;
            }

            if ((lease.Ipv4Address is not null && lease.Ipv4Address.Equals(address))
                || (lease.Ipv6Address is not null && lease.Ipv6Address.Equals(address)))
            {
                leaseId = lease.LeaseId;
                return true;
            }
        }

        leaseId = 0;
        return false;
    }

    private int CountSessions() => SessionCount;

    private int CountState(L3LeaseState state)
    {
        int count = 0;
        foreach (Lease lease in _leases)
        {
            if (lease.State == state)
            {
                count++;
            }
        }

        return count;
    }

    private Lease? Find(ulong leaseId)
    {
        foreach (Lease lease in _leases)
        {
            if (lease.LeaseId == leaseId)
            {
                return lease;
            }
        }

        return null;
    }

    private bool TryAllocateV4(out IPAddress? address)
    {
        for (ulong candidate = (ulong)_v4Network + 1; candidate < _v4Last; candidate++)
        {
            uint value = (uint)candidate;
            if (value == _v4Gateway || IsV4Used(value))
            {
                continue;
            }

            address = L3IpAddressMath.FromUInt32(value);
            return true;
        }

        address = null;
        return false;
    }

    private bool TryAllocateV6(out IPAddress? address)
    {
        UInt128 candidate = _v6Network + 1;
        while (true)
        {
            if (candidate != _v6Gateway && !IsV6Used(candidate))
            {
                address = L3IpAddressMath.FromUInt128(candidate);
                return true;
            }

            if (candidate == _v6Last)
            {
                break;
            }

            candidate++;
        }

        address = null;
        return false;
    }

    private bool IsV4Used(uint value)
    {
        foreach (Lease lease in _leases)
        {
            if (lease.Ipv4Address is not null && L3IpAddressMath.ToUInt32(lease.Ipv4Address) == value)
            {
                return true;
            }
        }

        return false;
    }

    private bool IsV6Used(UInt128 value)
    {
        foreach (Lease lease in _leases)
        {
            if (lease.Ipv6Address is not null && L3IpAddressMath.ToUInt128(lease.Ipv6Address) == value)
            {
                return true;
            }
        }

        return false;
    }

    private static L3LeaseSnapshot Snapshot(Lease lease)
    {
        return new L3LeaseSnapshot(
            lease.LeaseId,
            lease.State,
            lease.FamilyMask,
            lease.Mtu,
            lease.TtlSeconds,
            lease.Ipv4Address ?? IPAddress.Any,
            lease.Ipv6Address ?? IPAddress.IPv6Any,
            lease.CreatedAt,
            lease.ExpiresAt);
    }

    private static void RequireTime(TimeSpan now)
    {
        if (now < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(now));
        }
    }

    private static void ValidateV4Pool(L3LeaseOptions options)
    {
        if (options.Ipv4Pool is null || options.Ipv4Gateway is null)
        {
            throw new ArgumentException("IPv4 pool and gateway are required when IPv4 is enabled.", nameof(options));
        }

        L3IpPrefix pool = options.Ipv4Pool;
        if (pool.Network.AddressFamily != AddressFamily.InterNetwork || pool.PrefixLength < 1 || pool.PrefixLength > 30)
        {
            throw new ArgumentException("IPv4 pool must be an IPv4 prefix in /1../30.", nameof(options));
        }

        if (options.Ipv4Gateway.AddressFamily != AddressFamily.InterNetwork || !pool.Contains(options.Ipv4Gateway))
        {
            throw new ArgumentException("IPv4 gateway must be inside the IPv4 pool.", nameof(options));
        }

        uint network = L3IpAddressMath.ToUInt32(pool.Network);
        uint broadcast = network | ~L3IpAddressMath.MaskV4(pool.PrefixLength);
        uint gateway = L3IpAddressMath.ToUInt32(options.Ipv4Gateway);
        if (gateway == network || gateway == broadcast
            || !L3IpPacket.IsUnicast(pool.Network) || !L3IpPacket.IsUnicast(options.Ipv4Gateway)
            || !L3IpPacket.IsUnicast(L3IpAddressMath.FromUInt32(broadcast)))
        {
            throw new ArgumentException("IPv4 pool and gateway must use unicast addresses; network, broadcast, and gateway must be distinct.", nameof(options));
        }
    }

    private static void ValidateV6Pool(L3LeaseOptions options)
    {
        if (options.Ipv6Pool is null || options.Ipv6Gateway is null)
        {
            throw new ArgumentException("IPv6 pool and gateway are required when IPv6 is enabled.", nameof(options));
        }

        L3IpPrefix pool = options.Ipv6Pool;
        if (pool.Network.AddressFamily != AddressFamily.InterNetworkV6 || pool.PrefixLength < 16 || pool.PrefixLength > 127)
        {
            throw new ArgumentException("IPv6 pool must be an IPv6 prefix in /16../127.", nameof(options));
        }

        if (options.Ipv6Gateway.AddressFamily != AddressFamily.InterNetworkV6 || !pool.Contains(options.Ipv6Gateway))
        {
            throw new ArgumentException("IPv6 gateway must be inside the IPv6 pool.", nameof(options));
        }

        if (L3IpAddressMath.ToUInt128(options.Ipv6Gateway) == L3IpAddressMath.ToUInt128(pool.Network)
            || !L3IpPacket.IsUnicast(pool.Network) || !L3IpPacket.IsUnicast(options.Ipv6Gateway))
        {
            throw new ArgumentException("IPv6 pool and gateway must use unicast addresses and the gateway must not be the subnet-router anycast address.", nameof(options));
        }
    }

    private sealed class Lease
    {
        public ulong LeaseId { get; init; }
        public L3LeaseState State { get; set; }
        public byte FamilyMask { get; init; }
        public ushort Mtu { get; init; }
        public ushort TtlSeconds { get; init; }
        public IPAddress? Ipv4Address { get; init; }
        public IPAddress? Ipv6Address { get; init; }
        public TimeSpan CreatedAt { get; init; }
        public TimeSpan ExpiresAt { get; set; }
    }
}
