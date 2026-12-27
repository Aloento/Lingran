using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using System.Numerics;

namespace TsubasaSharp.V1.SplitTun.Addressing;

/// <summary>Prefix-set arithmetic. All results are canonical, coalesced prefix lists (IPv4 first).</summary>
public static class IpPrefixMath
{
    private readonly record struct Range(BigInteger Start, BigInteger End);

    public static BigInteger Count(IpPrefix prefix)
    {
        return BigInteger.One << prefix.HostBitLength;
    }

    public static BigInteger CountUnion(IEnumerable<IpPrefix> prefixes)
    {
        ArgumentNullException.ThrowIfNull(prefixes);
        BigInteger total = BigInteger.Zero;
        foreach (AddressFamily family in Families)
        {
            foreach (Range range in MergeRanges(prefixes, family))
            {
                total += range.End - range.Start + BigInteger.One;
            }
        }
        return total;
    }

    public static ImmutableArray<IpPrefix> Coalesce(IEnumerable<IpPrefix> prefixes)
    {
        ArgumentNullException.ThrowIfNull(prefixes);
        List<IpPrefix> source = Materialize(prefixes);
        ImmutableArray<IpPrefix>.Builder builder = ImmutableArray.CreateBuilder<IpPrefix>();
        foreach (AddressFamily family in Families)
        {
            AddRangesAsPrefixes(builder, family, MergeRanges(source, family));
        }
        return builder.ToImmutable();
    }

    public static ImmutableArray<IpPrefix> Intersect(IEnumerable<IpPrefix> left, IEnumerable<IpPrefix> right)
    {
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);
        List<IpPrefix> leftList = Materialize(left);
        List<IpPrefix> rightList = Materialize(right);
        ImmutableArray<IpPrefix>.Builder builder = ImmutableArray.CreateBuilder<IpPrefix>();
        foreach (AddressFamily family in Families)
        {
            List<Range> a = MergeRanges(leftList, family);
            List<Range> b = MergeRanges(rightList, family);
            int i = 0;
            int j = 0;
            List<Range> result = [];
            while (i < a.Count && j < b.Count)
            {
                BigInteger start = BigInteger.Max(a[i].Start, b[j].Start);
                BigInteger end = BigInteger.Min(a[i].End, b[j].End);
                if (start <= end)
                {
                    result.Add(new Range(start, end));
                }
                if (a[i].End < b[j].End)
                {
                    i++;
                }
                else
                {
                    j++;
                }
            }
            AddRangesAsPrefixes(builder, family, result);
        }
        return builder.ToImmutable();
    }

    public static ImmutableArray<IpPrefix> Subtract(IEnumerable<IpPrefix> prefixes, IEnumerable<IpPrefix> exclusions)
    {
        ArgumentNullException.ThrowIfNull(prefixes);
        ArgumentNullException.ThrowIfNull(exclusions);
        List<IpPrefix> source = Materialize(prefixes);
        List<IpPrefix> excluded = Materialize(exclusions);
        ImmutableArray<IpPrefix>.Builder builder = ImmutableArray.CreateBuilder<IpPrefix>();
        foreach (AddressFamily family in Families)
        {
            List<Range> left = MergeRanges(source, family);
            List<Range> right = MergeRanges(excluded, family);
            List<Range> result = [];
            int exclusionIndex = 0;
            foreach (Range range in left)
            {
                BigInteger cursor = range.Start;
                while (exclusionIndex < right.Count && right[exclusionIndex].End < cursor)
                {
                    exclusionIndex++;
                }
                int scan = exclusionIndex;
                while (scan < right.Count && right[scan].Start <= range.End)
                {
                    Range exclusion = right[scan];
                    if (exclusion.Start > cursor)
                    {
                        result.Add(new Range(cursor, BigInteger.Min(range.End, exclusion.Start - BigInteger.One)));
                    }
                    if (exclusion.End >= range.End)
                    {
                        cursor = range.End + BigInteger.One;
                        break;
                    }
                    cursor = BigInteger.Max(cursor, exclusion.End + BigInteger.One);
                    scan++;
                }
                if (cursor <= range.End)
                {
                    result.Add(new Range(cursor, range.End));
                }
            }
            AddRangesAsPrefixes(builder, family, result);
        }
        return builder.ToImmutable();
    }

    private static readonly AddressFamily[] Families = [AddressFamily.InterNetwork, AddressFamily.InterNetworkV6];

    private static List<IpPrefix> Materialize(IEnumerable<IpPrefix> prefixes)
    {
        List<IpPrefix> result = [];
        foreach (IpPrefix prefix in prefixes)
        {
            if (prefix.Network is null || (prefix.Family != AddressFamily.InterNetwork && prefix.Family != AddressFamily.InterNetworkV6))
            {
                throw new ArgumentException("A prefix in the sequence is not initialized.", nameof(prefixes));
            }
            result.Add(prefix);
        }
        return result;
    }

    private static List<Range> MergeRanges(IEnumerable<IpPrefix> prefixes, AddressFamily family)
    {
        List<Range> ranges = [];
        foreach (IpPrefix prefix in prefixes)
        {
            if (prefix.Family != family)
            {
                continue;
            }
            BigInteger start = ToNumber(prefix.Network.GetAddressBytes());
            BigInteger end = start + (BigInteger.One << prefix.HostBitLength) - BigInteger.One;
            ranges.Add(new Range(start, end));
        }
        ranges.Sort(static (x, y) =>
        {
            int comparison = x.Start.CompareTo(y.Start);
            return comparison != 0 ? comparison : x.End.CompareTo(y.End);
        });
        List<Range> merged = [];
        foreach (Range range in ranges)
        {
            if (merged.Count == 0)
            {
                merged.Add(range);
                continue;
            }
            Range last = merged[^1];
            if (range.Start <= last.End + BigInteger.One)
            {
                merged[^1] = new Range(last.Start, BigInteger.Max(last.End, range.End));
            }
            else
            {
                merged.Add(range);
            }
        }
        return merged;
    }

    private static void AddRangesAsPrefixes(ImmutableArray<IpPrefix>.Builder builder, AddressFamily family, List<Range> ranges)
    {
        int bitLength = family == AddressFamily.InterNetwork ? 32 : 128;
        foreach (Range range in ranges)
        {
            BigInteger cursor = range.Start;
            while (cursor <= range.End)
            {
                int alignment = cursor.IsZero ? bitLength : TrailingZeroBits(cursor);
                long remainingBitLength = (range.End - cursor + BigInteger.One).GetBitLength();
                int hostBits = (int)Math.Min(alignment, remainingBitLength - 1);
                int prefixLength = bitLength - hostBits;
                builder.Add(new IpPrefix(ToAddress(cursor, family), prefixLength));
                cursor += BigInteger.One << hostBits;
            }
        }
    }

    private static int TrailingZeroBits(BigInteger value)
    {
        int count = 0;
        while (!value.IsZero && value.IsEven)
        {
            value >>= 1;
            count++;
        }
        return count;
    }

    private static BigInteger ToNumber(byte[] bytes)
    {
        return new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
    }

    private static IPAddress ToAddress(BigInteger value, AddressFamily family)
    {
        int length = family == AddressFamily.InterNetwork ? 4 : 16;
        byte[] raw = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (raw.Length > length)
        {
            throw new InvalidOperationException("Prefix arithmetic overflowed the address family.");
        }
        byte[] bytes = new byte[length];
        raw.CopyTo(bytes, length - raw.Length);
        return new IPAddress(bytes);
    }

}
