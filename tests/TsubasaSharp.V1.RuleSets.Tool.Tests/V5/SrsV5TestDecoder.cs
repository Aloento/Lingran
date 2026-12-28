using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using TsubasaSharp.V1.RuleSets.Documents;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests.V5;

internal sealed record DecodedSrsV5(int RuleCount, IReadOnlyList<DecodedRuleV5> Rules);

internal sealed record DecodedRuleV5(IReadOnlyList<DecodedConditionV5> Groups, bool Invert);

internal sealed record DecodedConditionV5(
    RuleConditionKind Kind,
    IReadOnlyList<string> Values,
    IReadOnlyList<DecodedIpRange>? Ranges = null);

internal sealed record DecodedIpRange(int Family, byte[] From, byte[] To);

/// <summary>
/// Test-only reader written separately from the producer. It decodes terminals back to values
/// and enforces the canonical succinct, string-list, interval-set and varint invariants.
/// </summary>
internal static class SrsV5TestDecoder
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static byte[] RawPayload(byte[] file)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (file.Length < 6 || file[0] != (byte)'S' || file[1] != (byte)'R' || file[2] != (byte)'S' || file[3] != 5)
        {
            throw new InvalidDataException("not an SRS v5 file");
        }

        using var source = new MemoryStream(file, 4, file.Length - 4, writable: false);
        using var zlib = new ZLibStream(source, CompressionMode.Decompress);
        using var expanded = new MemoryStream();
        zlib.CopyTo(expanded);
        return expanded.ToArray();
    }

    public static DecodedSrsV5 Decode(byte[] file)
    {
        var raw = RawPayload(file);
        var cursor = new Cursor(raw);
        var ruleCount = cursor.ReadCount("rule count");
        if (ruleCount == 0) throw new InvalidDataException("no rules");
        var rules = new List<DecodedRuleV5>(ruleCount);
        for (var i = 0; i < ruleCount; i++) rules.Add(ReadRule(cursor));
        if (!cursor.AtEnd) throw new InvalidDataException("bytes remain after the last rule");
        return new DecodedSrsV5(ruleCount, rules);
    }

    private static DecodedRuleV5 ReadRule(Cursor cursor)
    {
        if (cursor.ReadByte() != 0) throw new InvalidDataException("test decoder only accepts default rules");
        var groups = new List<DecodedConditionV5>();
        var previousTag = -1;
        while (true)
        {
            var tag = cursor.ReadByte();
            if (tag == 0xff) break;
            if (tag <= previousTag) throw new InvalidDataException("item tags are not strictly ascending");
            previousTag = tag;
            switch (tag)
            {
                case 2: groups.AddRange(ReadDomainMatcher(cursor)); break;
                case 3: groups.Add(new DecodedConditionV5(RuleConditionKind.DomainKeyword, ReadStrings(cursor))); break;
                case 4: groups.Add(new DecodedConditionV5(RuleConditionKind.DomainRegex, ReadStrings(cursor))); break;
                case 6: groups.Add(new DecodedConditionV5(RuleConditionKind.IpCidr, [], ReadIpRanges(cursor))); break;
                default: throw new InvalidDataException("unexpected item tag " + tag);
            }
        }

        var invert = cursor.ReadByte();
        if (invert > 1) throw new InvalidDataException("invert is not a boolean byte");
        if (groups.Count == 0) throw new InvalidDataException("default rule has no items");
        return new DecodedRuleV5(groups, invert != 0);
    }

    private static IReadOnlyList<DecodedConditionV5> ReadDomainMatcher(Cursor cursor)
    {
        if (cursor.ReadByte() != 0) throw new InvalidDataException("unknown matcher discriminator");
        var leaves = ReadWords(cursor);
        var labelBitmap = ReadWords(cursor);
        var labelsLength = cursor.ReadCount("labels length");
        var labels = cursor.ReadBytes(labelsLength);
        var nodes = checked(labelsLength + 1);
        if (leaves.Length != (nodes + 63) / 64) throw new InvalidDataException("noncanonical leaf word count");
        var labelBits = checked(2 * nodes - 1);
        if (labelBitmap.Length != (labelBits + 63) / 64) throw new InvalidDataException("noncanonical label word count");
        CheckPadding(leaves, nodes, "leaf");
        CheckPadding(labelBitmap, labelBits, "label");

        var parents = new int[nodes];
        Array.Fill(parents, -1);
        var edges = new byte[nodes];
        var labelIndex = 0;
        var bitIndex = 0;
        var nextNode = 1;
        for (var current = 0; current < nodes; current++)
        {
            while (true)
            {
                if (bitIndex >= labelBits) throw new InvalidDataException("truncated unary label bitmap");
                var endsChildren = ((labelBitmap[bitIndex / 64] >> (bitIndex % 64)) & 1) != 0;
                bitIndex++;
                if (endsChildren) break;
                if (nextNode >= nodes || labelIndex >= labels.Length) throw new InvalidDataException("invalid offspring count");
                parents[nextNode] = current;
                edges[nextNode] = labels[labelIndex++];
                nextNode++;
            }
        }

        if (nextNode != nodes || labelIndex != labels.Length || bitIndex != labelBits)
            throw new InvalidDataException("trie BFS stream was not consumed exactly");

        var exact = new List<string>();
        var suffix = new List<string>();
        for (var node = 0; node < nodes; node++)
        {
            if (((leaves[node / 64] >> (node % 64)) & 1) == 0) continue;
            var reversed = new List<byte>();
            for (var walk = node; walk > 0; walk = parents[walk])
            {
                if (parents[walk] < 0) throw new InvalidDataException("broken trie parent link");
                reversed.Add(edges[walk]);
            }
            reversed.Reverse(); // collected leaf-to-root; restore the encoded root-to-leaf key bytes

            var marker = reversed[^1];
            if (marker is 0x0a or 0x0d)
            {
                reversed.RemoveAt(reversed.Count - 1);
                var text = ReverseDomainBytes(reversed);
                if (marker == 0x0d && !text.StartsWith('.'))
                    throw new InvalidDataException("dot-led suffix marker lacks its dot");
                suffix.Add(text);
            }
            else
            {
                // An unmarked terminal is the whole reversed key; its last edge is data, not a marker.
                exact.Add(ReverseDomainBytes(reversed));
            }
        }

        var result = new List<DecodedConditionV5>();
        if (exact.Count != 0) result.Add(new DecodedConditionV5(RuleConditionKind.Domain, exact));
        if (suffix.Count != 0) result.Add(new DecodedConditionV5(RuleConditionKind.DomainSuffix, suffix));
        return result;
    }

    private static string ReverseDomainBytes(List<byte> reversed)
    {
        var chars = new char[reversed.Count];
        for (var i = 0; i < chars.Length; i++)
        {
            var value = reversed[reversed.Count - 1 - i];
            if (value > 0x7f) throw new InvalidDataException("domain trie contains non-ASCII bytes");
            chars[i] = (char)value;
        }
        return new string(chars);
    }

    private static ulong[] ReadWords(Cursor cursor)
    {
        var count = cursor.ReadCount("word count");
        var result = new ulong[count];
        for (var i = 0; i < count; i++) result[i] = BinaryPrimitives.ReadUInt64BigEndian(cursor.ReadBytes(8));
        return result;
    }

    private static void CheckPadding(ulong[] words, int usedBits, string description)
    {
        for (var bit = usedBits; bit < words.Length * 64; bit++)
            if (((words[bit / 64] >> (bit % 64)) & 1) != 0) throw new InvalidDataException(description + " bitmap has nonzero padding");
    }

    private static IReadOnlyList<string> ReadStrings(Cursor cursor)
    {
        var count = cursor.ReadCount("string count");
        var result = new List<string>(count);
        for (var i = 0; i < count; i++)
        {
            var length = cursor.ReadCount("string length");
            if (length == 0) throw new InvalidDataException("empty string-list value");
            try { result.Add(StrictUtf8.GetString(cursor.ReadBytes(length))); }
            catch (DecoderFallbackException exception) { throw new InvalidDataException("invalid UTF-8 string", exception); }
        }
        return result;
    }

    private static IReadOnlyList<DecodedIpRange> ReadIpRanges(Cursor cursor)
    {
        if (cursor.ReadByte() != 1) throw new InvalidDataException("unexpected IP range-set version");
        var count = BinaryPrimitives.ReadUInt64BigEndian(cursor.ReadBytes(8));
        if (count == 0 || count > 1_000_000) throw new InvalidDataException("invalid IP range count");
        var result = new List<DecodedIpRange>((int)count);
        var previousFamily = 0;
        byte[]? previousTo = null;
        for (ulong i = 0; i < count; i++)
        {
            var family = cursor.ReadCount("range family");
            if (family is not (4 or 16) || family < previousFamily) throw new InvalidDataException("range families are not sorted");
            var from = cursor.ReadBytes(family);
            if (cursor.ReadCount("range family") != family) throw new InvalidDataException("endpoint widths differ");
            var to = cursor.ReadBytes(family);
            if (Compare(from, to) > 0) throw new InvalidDataException("reversed IP interval");
            if (previousFamily == family)
            {
                if (Compare(previousTo!, from) >= 0) throw new InvalidDataException("overlapping or unsorted IP intervals");
                var adjacent = (byte[])previousTo!.Clone();
                var carry = true;
                for (var b = adjacent.Length - 1; b >= 0 && carry; b--)
                {
                    adjacent[b]++;
                    carry = adjacent[b] == 0;
                }
                if (!carry && adjacent.AsSpan().SequenceEqual(from)) throw new InvalidDataException("adjacent intervals were not merged");
            }
            result.Add(new DecodedIpRange(family, from, to));
            previousFamily = family;
            previousTo = to;
        }
        return result;
    }

    private static int Compare(byte[] left, byte[] right)
    {
        if (left.Length != right.Length) throw new InvalidDataException("family width mismatch");
        return left.AsSpan().SequenceCompareTo(right);
    }

    private sealed class Cursor
    {
        private readonly byte[] bytes;
        private int position;

        public Cursor(byte[] bytes) { this.bytes = bytes; }
        public bool AtEnd => position == bytes.Length;

        public byte ReadByte()
        {
            if (position >= bytes.Length) throw new InvalidDataException("unexpected end of raw stream");
            return bytes[position++];
        }

        public byte[] ReadBytes(int count)
        {
            if (count < 0 || count > bytes.Length - position) throw new InvalidDataException("invalid byte count");
            var result = bytes.AsSpan(position, count).ToArray();
            position += count;
            return result;
        }

        public int ReadCount(string what)
        {
            var value = ReadVarUInt();
            if (value > int.MaxValue) throw new InvalidDataException(what + " exceeds this reader's limit");
            return (int)value;
        }

        public ulong ReadVarUInt()
        {
            ulong value = 0;
            for (var index = 0; index < 10; index++)
            {
                var next = ReadByte();
                if (index == 9 && next > 1) throw new InvalidDataException("varint overflow");
                value |= (ulong)(next & 0x7f) << (7 * index);
                if ((next & 0x80) == 0)
                {
                    if (index != 0 && next == 0) throw new InvalidDataException("overlong varint");
                    return value;
                }
            }
            throw new InvalidDataException("varint is too long");
        }
    }
}
