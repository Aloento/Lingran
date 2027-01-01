using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Lingran.L3;

/// <summary>
/// Builds the single standards-conformant PMTU signal for an oversized downstream packet that cannot be
/// forwarded to a lease whose TUN MTU is smaller than the gateway TUN: IPv4 Destination Unreachable /
/// Fragmentation Needed and DF Set (RFC 792 type 3 code 4) or ICMPv6 Packet Too Big (RFC 4443 type 2 code 0).
/// The error is addressed to the original packet's source (the reverse destination), uses the lease address as
/// its pre-NAT source so the gateway's normal lease->egress firewall/NAT path translates it to the external
/// address, sets the next-hop MTU to the lease MTU, and quotes the invoking packet truncated so the error does
/// not exceed the IPv4 minimum MTU (576 bytes) or the IPv6 minimum MTU (1280 bytes).
/// Only complete, valid, unfragmented IP packets with a direct TCP, UDP or ICMP(v6) echo upper layer are eligible;
/// ICMP error messages, IGMP, unknown or extension-header next protocols and malformed transport headers produce no
/// signal (avoiding ICMP error cascades and unsupported transport quotes).
/// </summary>
public static class L3PmtuSignal
{
    public const int Ipv4MaxErrorLength = 576;
    public const int Ipv6MaxErrorLength = 1280;
    public const int IcmpHeaderLength = 8;

    /// <summary>
    /// Attempts to build a PMTU signal for one downstream packet that was read from the gateway TUN for the given
    /// active lease and exceeds the lease MTU. Returns false when no standard signal may be generated.
    /// </summary>
    public static bool TryBuild(
        ReadOnlySpan<byte> originalPacket,
        in L3LeaseSnapshot lease,
        L3LeaseOptions leaseOptions,
        out byte[]? errorPacket)
    {
        ArgumentNullException.ThrowIfNull(leaseOptions);
        errorPacket = null;
        if (originalPacket.IsEmpty || originalPacket.Length > L3Protocol.MaxMtu || originalPacket.Length <= lease.Mtu)
        {
            return false;
        }

        byte version = (byte)(originalPacket[0] >> 4);
        if (version is not (4 or 6)) return false;
        byte family = version == 4 ? L3AddressFamilies.IPv4 : L3AddressFamilies.IPv6;
        if (!L3AddressFamilies.Contains(lease.FamilyMask, family)) return false;
        IPAddress? leaseAddress = version == 4 ? lease.Ipv4Address : lease.Ipv6Address;
        if (leaseAddress is null || leaseAddress.AddressFamily != (version == 4 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6))
        {
            return false;
        }
        if (leaseAddress.Equals(IPAddress.Any) || leaseAddress.Equals(IPAddress.IPv6Any)) return false;

        var context = new L3IpValidationContext(
            L3Protocol.MaxMtu,
            lease.FamilyMask,
            RequiredSource: null,
            RequiredDestination: leaseAddress);
        if (!L3IpPacket.TryValidate(originalPacket, context, out L3IpPacketInfo info, out _))
        {
            return false;
        }
        if (info.Version != version || info.TotalLength != originalPacket.Length) return false;
        if (info.IsFragment) return false;
        if (info.Source.Equals(leaseAddress)) return false;
        if (L3SpecialAddresses.IsSpecial(info.Source) || IsInLeasePool(info.Source, leaseOptions)) return false;

        int l4 = info.HeaderLength;
        ReadOnlySpan<byte> transport = originalPacket[l4..];
        if (version == 4)
        {
            switch (info.NextHeader)
            {
                case 6:
                    if (!TcpHeaderPlausible(transport)) return false;
                    break;
                case 17:
                    if (!UdpHeaderPlausible(transport)) return false;
                    break;
                case 1:
                    if (transport.Length < IcmpHeaderLength || (transport[0] != 0 && transport[0] != 8)) return false;
                    break;
                default:
                    return false;
            }
            errorPacket = BuildIpv4(originalPacket, leaseAddress, info.Source, lease.Mtu);
            return true;
        }

        switch (info.NextHeader)
        {
            case 6:
                if (!TcpHeaderPlausible(transport)) return false;
                break;
            case 17:
                if (!UdpHeaderPlausible(transport)) return false;
                break;
            case 58:
                if (transport.Length < IcmpHeaderLength || (transport[0] != 128 && transport[0] != 129)) return false;
                break;
            default:
                return false;
        }
        errorPacket = BuildIpv6(originalPacket, leaseAddress, info.Source, lease.Mtu);
        return true;
    }

    private static byte[] BuildIpv4(ReadOnlySpan<byte> original, IPAddress leaseAddress, IPAddress originalSource, int leaseMtu)
    {
        int quoteLength = Math.Min(original.Length, Ipv4MaxErrorLength - 20 - IcmpHeaderLength);
        int totalLength = 20 + IcmpHeaderLength + quoteLength;
        byte[] packet = new byte[totalLength];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), checked((ushort)totalLength));
        packet[8] = 64;
        packet[9] = 1; // ICMP
        leaseAddress.TryWriteBytes(packet.AsSpan(12, 4), out _);
        originalSource.TryWriteBytes(packet.AsSpan(16, 4), out _);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), L3IpPacket.ComputeIpv4HeaderChecksum(packet.AsSpan(0, 20)));

        Span<byte> icmp = packet.AsSpan(20);
        icmp[0] = 3; // Destination Unreachable
        icmp[1] = 4; // Fragmentation Needed and DF Set
        BinaryPrimitives.WriteUInt16BigEndian(icmp.Slice(6, 2), checked((ushort)leaseMtu));
        original[..quoteLength].CopyTo(icmp[IcmpHeaderLength..]);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.Slice(2, 2), ComputeChecksum(icmp));
        return packet;
    }

    private static byte[] BuildIpv6(ReadOnlySpan<byte> original, IPAddress leaseAddress, IPAddress originalSource, int leaseMtu)
    {
        int quoteLength = Math.Min(original.Length, Ipv6MaxErrorLength - 40 - IcmpHeaderLength);
        int payloadLength = IcmpHeaderLength + quoteLength;
        byte[] packet = new byte[40 + payloadLength];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), checked((ushort)payloadLength));
        packet[6] = 58; // ICMPv6
        packet[7] = 64;
        leaseAddress.TryWriteBytes(packet.AsSpan(8, 16), out _);
        originalSource.TryWriteBytes(packet.AsSpan(24, 16), out _);

        Span<byte> icmp = packet.AsSpan(40);
        icmp[0] = 2; // Packet Too Big
        icmp[1] = 0;
        BinaryPrimitives.WriteUInt32BigEndian(icmp.Slice(4, 4), checked((uint)leaseMtu));
        original[..quoteLength].CopyTo(icmp[IcmpHeaderLength..]);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.Slice(2, 2), ComputeIpv6Checksum(packet.AsSpan(8, 16), packet.AsSpan(24, 16), 58, icmp));
        return packet;
    }

    private static bool TcpHeaderPlausible(ReadOnlySpan<byte> transport)
    {
        if (transport.Length < 20) return false;
        int headerLength = (transport[12] >> 4) * 4;
        return headerLength >= 20 && headerLength <= transport.Length;
    }

    private static bool UdpHeaderPlausible(ReadOnlySpan<byte> transport)
    {
        if (transport.Length < 8) return false;
        int udpLength = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(4, 2));
        return udpLength >= 8 && udpLength == transport.Length;
    }

    private static bool IsInLeasePool(IPAddress address, L3LeaseOptions options)
    {
        return (options.Ipv4Pool is not null && options.Ipv4Pool.Contains(address))
            || (options.Ipv6Pool is not null && options.Ipv6Pool.Contains(address));
    }

    private static ushort ComputeChecksum(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        for (int i = 0; i + 1 < bytes.Length; i += 2)
            sum += BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(i, 2));
        if ((bytes.Length & 1) != 0) sum += (uint)bytes[^1] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static ushort ComputeIpv6Checksum(ReadOnlySpan<byte> source, ReadOnlySpan<byte> destination, byte nextHeader, ReadOnlySpan<byte> payload)
    {
        uint sum = 0;
        AddWords(ref sum, source);
        AddWords(ref sum, destination);
        uint length = checked((uint)payload.Length);
        sum += length >> 16;
        sum += length & 0xFFFF;
        sum += nextHeader;
        AddWords(ref sum, payload);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static void AddWords(ref uint sum, ReadOnlySpan<byte> bytes)
    {
        for (int i = 0; i + 1 < bytes.Length; i += 2)
            sum += BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(i, 2));
        if ((bytes.Length & 1) != 0) sum += (uint)bytes[^1] << 8;
    }
}

/// <summary>
/// Bounded per-lease token bucket for synthesized PMTU signals: burst 8, refill 8 per second, at most the
/// configured number of tracked leases (equal to the lease manager's MaxSessions), idle state pruned after
/// 120 seconds, and least-recently-used eviction if the bound is reached. The owning server calls Remove when a
/// lease finishes cleanup so a reused address/lease id cannot inherit throttling state.
/// </summary>
public sealed class L3PmtuRateLimiter
{
    public const int DefaultBurstCapacity = 8;
    public const double DefaultRefillPerSecond = 8.0;
    public static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(120);

    private sealed class Bucket
    {
        internal double Tokens;
        internal TimeSpan LastRefill;
        internal TimeSpan LastUsed;
    }

    private readonly object _gate = new();
    private readonly Dictionary<ulong, Bucket> _buckets = [];
    private readonly int _maxTracked;
    private readonly int _burst;
    private readonly double _refillPerSecond;

    public L3PmtuRateLimiter(int maxTrackedLeases, int burstCapacity = DefaultBurstCapacity, double refillPerSecond = DefaultRefillPerSecond)
    {
        if (maxTrackedLeases < 1 || maxTrackedLeases > L3Protocol.MaxSessionsLimit)
            throw new ArgumentOutOfRangeException(nameof(maxTrackedLeases), "Tracked leases must be in 1..32.");
        if (burstCapacity < 1 || burstCapacity > 1024)
            throw new ArgumentOutOfRangeException(nameof(burstCapacity), "Burst capacity must be in 1..1024.");
        if (!(refillPerSecond > 0) || double.IsInfinity(refillPerSecond))
            throw new ArgumentOutOfRangeException(nameof(refillPerSecond), "Refill rate must be finite and positive.");
        _maxTracked = maxTrackedLeases;
        _burst = burstCapacity;
        _refillPerSecond = refillPerSecond;
    }

    public int TrackedLeaseCount { get { lock (_gate) return _buckets.Count; } }

    public bool TryConsume(ulong leaseId, TimeSpan now)
    {
        if (now < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(now));
        lock (_gate)
        {
            PruneLocked(now);
            if (!_buckets.TryGetValue(leaseId, out Bucket? bucket))
            {
                if (_buckets.Count >= _maxTracked)
                {
                    ulong oldestId = 0;
                    TimeSpan oldest = TimeSpan.MaxValue;
                    bool found = false;
                    foreach (KeyValuePair<ulong, Bucket> pair in _buckets)
                    {
                        if (!found || pair.Value.LastUsed < oldest)
                        {
                            oldest = pair.Value.LastUsed;
                            oldestId = pair.Key;
                            found = true;
                        }
                    }
                    if (found) _buckets.Remove(oldestId);
                }
                bucket = new Bucket { Tokens = _burst, LastRefill = now, LastUsed = now };
                _buckets.Add(leaseId, bucket);
            }
            double elapsed = Math.Max(0, (now - bucket.LastRefill).TotalSeconds);
            bucket.Tokens = Math.Min(_burst, bucket.Tokens + elapsed * _refillPerSecond);
            bucket.LastRefill = now;
            bucket.LastUsed = now;
            if (bucket.Tokens < 1.0) return false;
            bucket.Tokens -= 1.0;
            return true;
        }
    }

    public void Remove(ulong leaseId)
    {
        lock (_gate) _buckets.Remove(leaseId);
    }

    private void PruneLocked(TimeSpan now)
    {
        List<ulong>? expired = null;
        foreach (KeyValuePair<ulong, Bucket> pair in _buckets)
        {
            if (now - pair.Value.LastUsed > IdleTimeout) (expired ??= []).Add(pair.Key);
        }
        if (expired is null) return;
        foreach (ulong id in expired) _buckets.Remove(id);
    }
}
