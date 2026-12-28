using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.RuleSets.Tool.V5;

/// <summary>Normalizes CIDR strings to the canonical sorted, merged inclusive interval set.</summary>
internal static class IpCidrSetEncoder
{
    public static byte[] Encode(IEnumerable<string> values)
    {
        var input = values.ToArray();
        if (input.Length == 0)
        {
            throw new RuleFormatException("ip_cidr requires at least one value");
        }

        var parsed = new List<Range>(input.Length);
        foreach (var value in input)
        {
            if (!CidrSyntax.IsValid(value))
            {
                throw new RuleFormatException("invalid IPv4 or IPv6 CIDR value '" + value + "'");
            }

            parsed.Add(Parse(value));
        }

        parsed.Sort(static (left, right) =>
        {
            var family = left.Family.CompareTo(right.Family);
            if (family != 0)
            {
                return family;
            }

            var start = left.Start.CompareTo(right.Start);
            return start != 0 ? start : left.End.CompareTo(right.End);
        });

        var merged = new List<Range>();
        foreach (var range in parsed)
        {
            if (merged.Count == 0 || merged[^1].Family != range.Family ||
                (range.Start > merged[^1].End &&
                 (merged[^1].End == MaxFor(range.Family) || range.Start != merged[^1].End + 1)))
            {
                merged.Add(range);
                continue;
            }

            var previous = merged[^1];
            if (range.End > previous.End)
            {
                previous.End = range.End;
                merged[^1] = previous;
            }
        }

        var writer = new SrsByteWriter();
        writer.WriteByte(1); // IpRangeSet wire version, not a file version
        writer.WriteUInt64BigEndian((ulong)merged.Count);
        foreach (var range in merged)
        {
            WriteEndpoint(writer, range.Start, range.Family == 4 ? 4 : 16);
            WriteEndpoint(writer, range.End, range.Family == 4 ? 4 : 16);
        }

        return writer.ToArray();
    }

    private static Range Parse(string value)
    {
        var slash = value.IndexOf('/');
        var prefix = int.Parse(value.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture);
        if (!IPAddress.TryParse(value.AsSpan(0, slash), out var address))
        {
            throw new RuleFormatException("invalid CIDR address '" + value + "'");
        }

        var bytes = address.GetAddressBytes();
        var family = bytes.Length == 4 ? 4 : 16;
        if (family == 16 && prefix >= 96 && IsMapped(bytes))
        {
            bytes = bytes[12..16];
            family = 4;
            prefix -= 96;
        }

        var bits = family == 4 ? 32 : 128;
        var fullMask = family == 4 ? ((UInt128)uint.MaxValue) : UInt128.MaxValue;
        var hostMask = prefix == bits ? (UInt128)0 : (fullMask >> prefix);
        var addressValue = ParseBigEndian(bytes);
        var start = addressValue & (fullMask ^ hostMask);
        return new Range
        {
            Family = family,
            Start = start,
            End = start | hostMask,
        };
    }

    private static bool IsMapped(byte[] address)
    {
        for (var index = 0; index < 10; index++)
        {
            if (address[index] != 0)
            {
                return false;
            }
        }

        return address[10] == 0xff && address[11] == 0xff;
    }

    private static UInt128 MaxFor(int family) => family == 4 ? uint.MaxValue : UInt128.MaxValue;

    private static UInt128 ParseBigEndian(byte[] bytes)
    {
        UInt128 result = 0;
        foreach (var value in bytes)
        {
            result = (result << 8) | value;
        }

        return result;
    }

    private static void WriteEndpoint(SrsByteWriter writer, UInt128 value, int length)
    {
        writer.WriteVarUInt((ulong)length);
        for (var shift = (length - 1) * 8; shift >= 0; shift -= 8)
        {
            writer.WriteByte((byte)(value >> shift));
        }
    }

    private struct Range
    {
        public int Family;
        public UInt128 Start;
        public UInt128 End;
    }
}
