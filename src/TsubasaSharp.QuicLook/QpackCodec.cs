using System.Text;

namespace TsubasaSharp.QuicLook;

/// <summary>Minimal QPACK codec for static-table and literal fields with zero dynamic table capacity.</summary>
public static class QpackCodec
{
    private sealed class HuffmanTrie
    {
        private readonly List<int[]> _child = [new[] { -1, -1 }];
        private readonly List<int> _symbol = [-1];

        internal HuffmanTrie()
        {
            for (int symbol = 0; symbol < QpackTables.HuffmanCodes.Length; symbol++)
            {
                uint code = QpackTables.HuffmanCodes[symbol];
                int length = QpackTables.HuffmanLengths[symbol];
                int node = 0;
                for (int bit = length - 1; bit >= 0; bit--)
                {
                    int value = (int)((code >> bit) & 1u);
                    int next = _child[node][value];
                    if (next < 0)
                    {
                        next = _child.Count;
                        _child[node][value] = next;
                        _child.Add(new[] { -1, -1 });
                        _symbol.Add(-1);
                    }
                    node = next;
                }
                _symbol[node] = symbol;
            }
        }

        internal byte[] Decode(ReadOnlySpan<byte> data)
        {
            var output = new List<byte>(data.Length * 2);
            int node = 0;
            int bitsSinceSymbol = 0;
            bool allOnes = true;
            foreach (byte value in data)
            {
                for (int bit = 7; bit >= 0; bit--)
                {
                    int bitValue = (value >> bit) & 1;
                    int next = _child[node][bitValue];
                    if (next < 0) throw new QuicProtocolException("Invalid HPACK Huffman code in a QPACK string.");
                    node = next;
                    bitsSinceSymbol++;
                    allOnes &= bitValue == 1;
                    int symbol = _symbol[node];
                    if (symbol >= 0)
                    {
                        if (symbol == 256) throw new QuicProtocolException("HPACK Huffman EOS symbol is not allowed in a QPACK string.");
                        output.Add((byte)symbol);
                        node = 0;
                        bitsSinceSymbol = 0;
                        allOnes = true;
                    }
                }
            }
            if (node != 0 && !(bitsSinceSymbol <= 7 && allOnes)) throw new QuicProtocolException("Invalid HPACK Huffman padding in a QPACK string.");
            return output.ToArray();
        }
    }

    private static readonly HuffmanTrie Huffman = new();

    public static byte[] EncodeFieldSection(IReadOnlyList<KeyValuePair<string, string>> fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        var output = new List<byte>();
        WritePrefixedInteger(output, 0x00, 8, 0);
        WritePrefixedInteger(output, 0x00, 7, 0);
        foreach (var field in fields)
        {
            string name = field.Key.ToLowerInvariant();
            string value = field.Value;
            int exact = FindStatic(name, value);
            if (exact >= 0)
            {
                WritePrefixedInteger(output, 0xC0, 6, (ulong)exact);
                continue;
            }
            int nameIndex = FindStaticName(name);
            if (nameIndex >= 0)
            {
                WritePrefixedInteger(output, 0x50, 4, (ulong)nameIndex);
                WriteString(output, value);
                continue;
            }
            byte[] nameBytes = Encoding.ASCII.GetBytes(name);
            if (nameBytes.Length > 500) throw new ArgumentException("HTTP header name is too long.", nameof(fields));
            WritePrefixedInteger(output, 0x20, 3, (ulong)nameBytes.Length);
            output.AddRange(nameBytes);
            WriteString(output, value);
        }
        return output.ToArray();
    }

    public static List<KeyValuePair<string, string>> DecodeFieldSection(ReadOnlySpan<byte> fieldSection)
    {
        if (fieldSection.Length < 2) throw new QuicProtocolException("Truncated QPACK field section prefix.");
        int position = 0;
        ulong requiredInsertCount = ReadPrefixedInteger(fieldSection, ref position, 8);
        if (requiredInsertCount != 0) throw new QuicProtocolException("QPACK dynamic table references are not supported; server exceeded the zero dynamic table capacity.");
        if (position >= fieldSection.Length) throw new QuicProtocolException("Truncated QPACK field section prefix.");
        byte deltaByte = fieldSection[position++];
        bool deltaSign = (deltaByte & 0x80) != 0;
        ulong deltaBase = ReadPrefixedIntegerAfterFirstByte(deltaByte, 7, fieldSection, ref position);
        if (deltaSign || deltaBase != 0) throw new QuicProtocolException("QPACK dynamic base is not supported with a zero dynamic table capacity.");
        var fields = new List<KeyValuePair<string, string>>();
        while (position < fieldSection.Length)
        {
            byte first = fieldSection[position++];
            if ((first & 0x80) != 0)
            {
                bool isStatic = (first & 0x40) != 0;
                ulong index = ReadPrefixedIntegerAfterFirstByte(first, 6, fieldSection, ref position);
                if (!isStatic) throw new QuicProtocolException("QPACK dynamic indexed field line is not supported.");
                if (index >= (ulong)QpackTables.Static.Length) throw new QuicProtocolException("QPACK static table index is out of range.");
                fields.Add(new KeyValuePair<string, string>(QpackTables.Static[(int)index].Name, QpackTables.Static[(int)index].Value));
            }
            else if ((first & 0x40) != 0)
            {
                bool isStatic = (first & 0x10) != 0;
                ulong index = ReadPrefixedIntegerAfterFirstByte(first, 4, fieldSection, ref position);
                if (!isStatic) throw new QuicProtocolException("QPACK dynamic name reference is not supported.");
                if (index >= (ulong)QpackTables.Static.Length) throw new QuicProtocolException("QPACK static table name index is out of range.");
                string value = ReadString(fieldSection, ref position);
                fields.Add(new KeyValuePair<string, string>(QpackTables.Static[(int)index].Name, value));
            }
            else if ((first & 0x20) != 0)
            {
                bool huffman = (first & 0x08) != 0;
                ulong nameLength = ReadPrefixedIntegerAfterFirstByte(first, 3, fieldSection, ref position);
                if (nameLength > (ulong)(fieldSection.Length - position)) throw new QuicProtocolException("Truncated QPACK literal name.");
                byte[] nameBytes = fieldSection.Slice(position, (int)nameLength).ToArray();
                position += (int)nameLength;
                string name = Encoding.ASCII.GetString(huffman ? Huffman.Decode(nameBytes) : nameBytes);
                string value = ReadString(fieldSection, ref position);
                fields.Add(new KeyValuePair<string, string>(name, value));
            }
            else
            {
                throw new QuicProtocolException("QPACK dynamic post-base field line is not supported.");
            }
        }
        return fields;
    }

    private static int FindStatic(string name, string value)
    {
        for (int i = 0; i < QpackTables.Static.Length; i++)
        {
            if (string.Equals(QpackTables.Static[i].Name, name, StringComparison.Ordinal) && string.Equals(QpackTables.Static[i].Value, value, StringComparison.Ordinal)) return i;
        }
        return -1;
    }

    private static int FindStaticName(string name)
    {
        for (int i = 0; i < QpackTables.Static.Length; i++)
        {
            if (string.Equals(QpackTables.Static[i].Name, name, StringComparison.Ordinal)) return i;
        }
        return -1;
    }

    private static void WriteString(List<byte> output, string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        WritePrefixedInteger(output, 0x00, 7, (ulong)bytes.Length);
        output.AddRange(bytes);
    }

    private static string ReadString(ReadOnlySpan<byte> data, ref int position)
    {
        if (position >= data.Length) throw new QuicProtocolException("Truncated QPACK string.");
        byte first = data[position++];
        bool huffman = (first & 0x80) != 0;
        ulong length = ReadPrefixedIntegerAfterFirstByte(first, 7, data, ref position);
        if (length > (ulong)(data.Length - position)) throw new QuicProtocolException("Truncated QPACK string bytes.");
        byte[] bytes = data.Slice(position, (int)length).ToArray();
        position += (int)length;
        return Encoding.UTF8.GetString(huffman ? Huffman.Decode(bytes) : bytes);
    }

    private static void WritePrefixedInteger(List<byte> output, byte highBits, int prefixBits, ulong value)
    {
        int maxPrefix = (1 << prefixBits) - 1;
        if (value < (ulong)maxPrefix)
        {
            output.Add((byte)(highBits | (byte)value));
            return;
        }
        output.Add((byte)(highBits | maxPrefix));
        value -= (ulong)maxPrefix;
        while (value >= 128)
        {
            output.Add((byte)((value & 0x7f) | 0x80));
            value >>= 7;
        }
        output.Add((byte)value);
    }

    private static ulong ReadPrefixedInteger(ReadOnlySpan<byte> data, ref int position, int prefixBits)
    {
        if (position >= data.Length) throw new QuicProtocolException("Truncated QPACK prefixed integer.");
        byte first = data[position++];
        return ReadPrefixedIntegerAfterFirstByte(first, prefixBits, data, ref position);
    }

    private static ulong ReadPrefixedIntegerAfterFirstByte(byte first, int prefixBits, ReadOnlySpan<byte> data, ref int position)
    {
        int maxPrefix = (1 << prefixBits) - 1;
        ulong value = (ulong)(first & maxPrefix);
        if (value < (ulong)maxPrefix) return value;
        int shift = 0;
        while (true)
        {
            if (position >= data.Length) throw new QuicProtocolException("Truncated QPACK prefixed integer continuation.");
            byte next = data[position++];
            if (shift > 56) throw new QuicProtocolException("QPACK prefixed integer is too large.");
            value = checked(value + ((ulong)(next & 0x7f) << shift));
            if (value > (1UL << 62) - 1) throw new QuicProtocolException("QPACK prefixed integer exceeds 62 bits.");
            if ((next & 0x80) == 0) return value;
            shift += 7;
        }
    }
}
