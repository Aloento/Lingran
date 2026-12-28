using System.Globalization;
using TsubasaSharp.V1.RuleSets.Documents;

namespace TsubasaSharp.V1.RuleSets.Tool.V5;

/// <summary>
/// Encodes the five source domain/IP conditions into the ordinary default-rule wire items.
/// Wildcard-looking characters in source domain values are literal trie bytes; this encoder
/// neither expands nor discards them. Matching interpretation is documented by the consumer.
/// </summary>
internal static class DomainMatcherEncoder
{
    private const byte DomainKeywordItem = 3;
    private const byte DomainRegexItem = 4;

    public static byte[] Encode(IEnumerable<RuleCondition> conditions)
    {
        var ordered = conditions.OrderBy(static condition => condition.Kind).ToArray();
        var suffixesWithoutDot = new HashSet<string>(StringComparer.Ordinal);
        foreach (var condition in ordered)
        {
            if (condition.Kind is not (RuleConditionKind.Domain or RuleConditionKind.DomainSuffix))
            {
                continue;
            }

            foreach (var value in condition.Values)
            {
                ValidateDomainText(value, condition.Kind.ToString());
                if (condition.Kind == RuleConditionKind.DomainSuffix && !value.StartsWith('.'))
                {
                    suffixesWithoutDot.Add(value);
                }
            }
        }

        var keys = new List<byte[]>();
        foreach (var condition in ordered)
        {
            switch (condition.Kind)
            {
                case RuleConditionKind.Domain:
                    foreach (var value in condition.Values)
                    {
                        // Canonical producer output omits an exact root when a non-dot-led suffix
                        // has identical text: suffix-any already covers that apex. Do not remove
                        // other exact names that are merely subdomains of a suffix. A dot-led
                        // strict suffix does not cover the apex and therefore is not in this set.
                        if (!suffixesWithoutDot.Contains(value))
                        {
                            keys.Add(ReverseAscii(value));
                        }
                    }

                    break;
                case RuleConditionKind.DomainSuffix:
                    foreach (var value in condition.Values)
                    {
                        var reversed = ReverseAscii(value);
                        var key = new byte[reversed.Length + 1];
                        reversed.CopyTo(key, 0);

                        // v2+ compact suffix: one terminal marker. A source leading dot is significant
                        // and stays in the reversed key before the D0 marker (strict suffix semantics).
                        key[^1] = value.StartsWith('.') ? (byte)0x0d : (byte)0x0a;
                        keys.Add(key);
                    }

                    break;
            }
        }

        if (keys.Count == 0)
        {
            throw new RuleFormatException("rule has no domain or domain_suffix values for item 2");
        }

        return EncodeKeys(keys);
    }

    public static void WriteStringList(SrsByteWriter writer, byte itemTag, IEnumerable<string> values)
    {
        var list = values.ToArray();
        if (list.Length == 0)
        {
            throw new RuleFormatException("cannot encode an empty string list");
        }

        writer.WriteByte(itemTag);
        writer.WriteVarUInt((ulong)list.Length);
        foreach (var value in list)
        {
            if (string.IsNullOrWhiteSpace(value) || value.Contains('\0'))
            {
                throw new RuleFormatException("string-list value must not be empty, whitespace, or contain NUL");
            }

            var encoded = new SrsByteWriter();
            encoded.WriteUtf8(value);
            var bytes = encoded.ToArray();
            writer.WriteVarUInt((ulong)bytes.Length);
            writer.WriteBytes(bytes);
        }
    }

    private static byte[] EncodeKeys(IReadOnlyList<byte[]> keys)
    {
        var nodes = new List<Node> { new() { Parent = -1, FirstChild = -1, NextSibling = -1 } };
        foreach (var key in keys)
        {
            if (key.Length == 0)
            {
                throw new RuleFormatException("domain matcher key must not be empty");
            }

            var current = 0;
            foreach (var edge in key)
            {
                var child = FindChild(nodes, current, edge);
                if (child < 0)
                {
                    if (nodes.Count == int.MaxValue)
                    {
                        throw new RuleFormatException("domain matcher trie is too large");
                    }

                    child = nodes.Count;
                    var previous = nodes[current];
                    var newNode = new Node
                    {
                        Parent = current,
                        Edge = edge,
                        FirstChild = -1,
                        NextSibling = previous.FirstChild,
                    };
                    nodes.Add(newNode);
                    previous.FirstChild = child;
                    nodes[current] = previous;
                }

                current = child;
            }

            var terminal = nodes[current];
            terminal.Terminal = true;
            nodes[current] = terminal;
        }

        var nodeCount = nodes.Count;
        var leafWords = new ulong[(nodeCount + 63) / 64];
        var labelWords = new ulong[((2 * nodeCount) + 63) / 64];
        var labels = new List<byte>(nodeCount - 1);
        var queue = new int[nodeCount];
        queue[0] = 0;
        var head = 0;
        var tail = 1;
        var labelBit = 0;
        Span<int> children = stackalloc int[256];

        while (head < tail)
        {
            var current = queue[head];
            if (nodes[current].Terminal)
            {
                leafWords[head / 64] |= 1UL << (head % 64);
            }

            var childCount = 0;
            for (var candidate = nodes[current].FirstChild; candidate >= 0; candidate = nodes[candidate].NextSibling)
            {
                if (childCount == children.Length)
                {
                    throw new RuleFormatException("domain matcher trie has an impossible child count");
                }

                children[childCount++] = candidate;
            }

            for (var i = 1; i < childCount; i++)
            {
                var item = children[i];
                var j = i - 1;
                while (j >= 0 && nodes[children[j]].Edge > nodes[item].Edge)
                {
                    children[j + 1] = children[j];
                    j--;
                }

                children[j + 1] = item;
            }

            for (var i = 0; i < childCount; i++)
            {
                var child = children[i];
                labelWords[labelBit / 64] |= 0UL;
                labelBit++;
                labels.Add(nodes[child].Edge);
                queue[tail++] = child;
            }

            labelWords[labelBit / 64] |= 1UL << (labelBit % 64);
            labelBit++;
            head++;
        }

        if (tail != nodeCount || labels.Count != nodeCount - 1)
        {
            throw new InvalidOperationException("domain matcher trie BFS did not visit every node.");
        }

        var writer = new SrsByteWriter();
        writer.WriteByte(0); // ordinary domain matcher discriminator
        WriteWords(writer, leafWords);
        WriteWords(writer, labelWords);
        writer.WriteVarUInt((ulong)labels.Count);
        foreach (var label in labels)
        {
            writer.WriteByte(label);
        }

        return writer.ToArray();
    }

    private static int FindChild(List<Node> nodes, int parent, byte edge)
    {
        for (var child = nodes[parent].FirstChild; child >= 0; child = nodes[child].NextSibling)
        {
            if (nodes[child].Edge == edge)
            {
                return child;
            }
        }

        return -1;
    }

    private static byte[] ReverseAscii(string value)
    {
        var bytes = new byte[value.Length];
        for (var index = 0; index < value.Length; index++)
        {
            bytes[index] = (byte)value[value.Length - 1 - index];
        }

        return bytes;
    }

    private static void ValidateDomainText(string value, string conditionName)
    {
        if (string.IsNullOrEmpty(value))
        {
            throw new RuleFormatException(conditionName + " value must not be empty");
        }

        if (value[0] == '.' && value.Length == 1)
        {
            throw new RuleFormatException(conditionName + " value must not be a bare dot");
        }

        foreach (var character in value)
        {
            if (!((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') ||
                  character is '.' or '-' or '_' or '*'))
            {
                throw new RuleFormatException(
                    conditionName + " value contains a character outside lowercase ASCII domain bytes: '" +
                    value + "' (position " + value.IndexOf(character).ToString(CultureInfo.InvariantCulture) + ")");
            }
        }
    }

    private static void WriteWords(SrsByteWriter writer, ulong[] words)
    {
        writer.WriteVarUInt((ulong)words.Length);
        foreach (var word in words)
        {
            writer.WriteUInt64BigEndian(word);
        }
    }

    private struct Node
    {
        public int Parent;
        public int FirstChild;
        public int NextSibling;
        public byte Edge;
        public bool Terminal;
    }
}
