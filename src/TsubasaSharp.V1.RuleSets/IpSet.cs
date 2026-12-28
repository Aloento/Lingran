using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.RuleSets;

internal static class IpParsing
{
    private const ulong MappedPrefix = 0xFFFFUL << 32;
    private const ulong MappedLast = MappedPrefix | 0xFFFF_FFFFUL;

    public static bool IsV6(IPAddress address) => address.AddressFamily == AddressFamily.InterNetworkV6;

    public static IPAddress NormalizeAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }

        if (address.AddressFamily != AddressFamily.InterNetwork && address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException("Only IPv4 and IPv6 addresses are supported.", nameof(address));
        }

        return address;
    }

    public static UInt128 ToValue(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out int written) || (written != 4 && written != 16))
        {
            throw new ArgumentException("Invalid IP address.", nameof(address));
        }

        UInt128 value = UInt128.Zero;
        for (int i = 0; i < written; i++)
        {
            value = (value << 8) | bytes[i];
        }

        return value;
    }

    public static UInt128 ReadBytes(ReadOnlySpan<byte> bytes)
    {
        UInt128 value = UInt128.Zero;
        for (int i = 0; i < bytes.Length; i++)
        {
            value = (value << 8) | bytes[i];
        }

        return value;
    }

    public static IpRange PrefixRange(bool isV6, UInt128 address, byte prefixBits)
    {
        int width = isV6 ? 128 : 32;
        if (prefixBits > width)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.InvalidCidr, $"CIDR prefix /{prefixBits} is invalid for IPv{(isV6 ? 6 : 4)}.");
        }

        UInt128 mask = NetworkMask(width, prefixBits);
        UInt128 start = address & mask;
        UInt128 widthMask = width == 128 ? UInt128.MaxValue : (UInt128.One << width) - 1;
        UInt128 hostMask = ~mask & widthMask;
        UInt128 end = start | hostMask;

        if (isV6 && prefixBits >= 96 && start <= MappedLast && start >= MappedPrefix && end <= MappedLast)
        {
            return new IpRange(false, start & 0xFFFF_FFFFUL, end & 0xFFFF_FFFFUL);
        }

        return new IpRange(isV6, start, end);
    }

    public static IpRange Range(bool isV6, UInt128 from, UInt128 to)
    {
        if (isV6 && from >= MappedPrefix && to <= MappedLast && from <= to)
        {
            return new IpRange(false, from & 0xFFFF_FFFFUL, to & 0xFFFF_FFFFUL);
        }

        return new IpRange(isV6, from, to);
    }

    private static UInt128 NetworkMask(int width, int bits)
    {
        UInt128 widthMask = width == 128 ? UInt128.MaxValue : (UInt128.One << width) - 1;
        if (bits == 0)
        {
            return UInt128.Zero;
        }

        if (bits == width)
        {
            return widthMask;
        }

        return (widthMask << (width - bits)) & widthMask;
    }
}

internal readonly record struct IpRange(bool IsV6, UInt128 Start, UInt128 End);

/// <summary>Immutable sorted, disjoint, merged IP range set with canonical IPv4-mapped handling.</summary>
internal sealed class IpRangeSet
{
    public static readonly IpRangeSet Empty = new([], []);

    private readonly IpRange[] _v4;
    private readonly IpRange[] _v6;

    private IpRangeSet(IpRange[] v4, IpRange[] v6)
    {
        _v4 = v4;
        _v6 = v6;
    }

    public int Count => _v4.Length + _v6.Length;

    public static IpRangeSet FromRanges(List<IpRange> ranges)
    {
        if (ranges.Count == 0)
        {
            return Empty;
        }

        List<IpRange> v4 = new();
        List<IpRange> v6 = new();
        foreach (IpRange range in ranges)
        {
            (range.IsV6 ? v6 : v4).Add(range);
        }

        return new IpRangeSet(Merge(v4), Merge(v6));
    }

    private static IpRange[] Merge(List<IpRange> list)
    {
        if (list.Count == 0)
        {
            return [];
        }

        list.Sort(static (a, b) =>
        {
            int c = a.Start.CompareTo(b.Start);
            return c != 0 ? c : a.End.CompareTo(b.End);
        });
        List<IpRange> merged = new(list.Count);
        IpRange current = list[0];
        for (int i = 1; i < list.Count; i++)
        {
            IpRange next = list[i];
            bool adjacent = current.End == UInt128.MaxValue || next.Start <= current.End + UInt128.One;
            if (adjacent)
            {
                if (next.End > current.End)
                {
                    current = current with { End = next.End };
                }
            }
            else
            {
                merged.Add(current);
                current = next;
            }
        }

        merged.Add(current);
        return merged.ToArray();
    }

    public bool Contains(IPAddress address)
    {
        IPAddress normalized = IpParsing.NormalizeAddress(address);
        bool isV6 = IpParsing.IsV6(normalized);
        IpRange[] ranges = isV6 ? _v6 : _v4;
        if (ranges.Length == 0)
        {
            return false;
        }

        UInt128 value = IpParsing.ToValue(normalized);
        int lo = 0;
        int hi = ranges.Length - 1;
        while (lo <= hi)
        {
            int mid = lo + ((hi - lo) >> 1);
            IpRange range = ranges[mid];
            if (value < range.Start)
            {
                hi = mid - 1;
            }
            else if (value > range.End)
            {
                lo = mid + 1;
            }
            else
            {
                return true;
            }
        }

        return false;
    }
}
