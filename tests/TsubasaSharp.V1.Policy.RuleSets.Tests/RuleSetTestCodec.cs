using System.Buffers.Binary;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text;

namespace TsubasaSharp.V1.Policy.RuleSets.Tests;

/// <summary>
/// Independent, test-only SRS-v5 fixture encoder written from the wire layout notes in
/// independent format-notes vector file for the decoder. It deliberately shares no production
/// helper with the decoder.
/// </summary>
internal static class RuleSetTestCodec
{
    public static byte[] Cat(params byte[][] parts)
    {
        using MemoryStream stream = new();
        foreach (byte[] part in parts) stream.Write(part, 0, part.Length);
        return stream.ToArray();
    }

    public static byte[] Varint(ulong value)
    {
        List<byte> bytes = new();
        do
        {
            byte low = (byte)(value & 0x7F);
            value >>= 7;
            bytes.Add(value != 0 ? (byte)(low | 0x80) : low);
        }
        while (value != 0);
        return bytes.ToArray();
    }

    public static byte[] U8(int value) => [(byte)value];
    public static byte[] Bool(bool value) => [value ? (byte)1 : (byte)0];
    public static byte[] Str(string value)
    {
        byte[] utf8 = Encoding.UTF8.GetBytes(value);
        return Cat(Varint((ulong)utf8.Length), utf8);
    }

    public static byte[] StrList(params string[] values)
    {
        byte[][] parts = new byte[values.Length + 1][];
        parts[0] = Varint((ulong)values.Length);
        for (int i = 0; i < values.Length; i++) parts[i + 1] = Str(values[i]);
        return Cat(parts);
    }

    public static byte[] U16List(params ushort[] values)
    {
        byte[][] parts = new byte[values.Length + 1][];
        parts[0] = Varint((ulong)values.Length);
        for (int i = 0; i < values.Length; i++)
        {
            byte[] two = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(two, values[i]);
            parts[i + 1] = two;
        }
        return Cat(parts);
    }

    public static byte[] U64Be(ulong value)
    {
        byte[] bytes = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, value);
        return bytes;
    }

    private static byte[] Tagged(byte tag, byte[] payload) => Cat([tag], payload);

    public static byte[] QueryType(params ushort[] values) => Tagged(0, U16List(values));
    public static byte[] Network(params string[] values) => Tagged(1, StrList(values));
    public static byte[] DomainKeys(params byte[][] storedKeys) => Tagged(2, Matcher(storedKeys));
    public static byte[] DomainExact(params string[] domains) => DomainKeys(domains.Select(d => Encoding.ASCII.GetBytes(Reverse(d))).ToArray());
    public static byte[] DomainSuffix(params string[] domains) => DomainKeys(domains.Select(d => Encoding.ASCII.GetBytes(Reverse(d) + "\n")).ToArray());
    public static byte[] DomainStrictSuffix(params string[] domains) => DomainKeys(domains.Select(d => Encoding.ASCII.GetBytes(Reverse(d) + ".\r")).ToArray());
    public static byte[] DomainKeyword(params string[] values) => Tagged(3, StrList(values));
    public static byte[] DomainRegex(params string[] values) => Tagged(4, StrList(values));
    public static byte[] SourceIpCidr(params string[] ranges) => Tagged(5, IpSetFromCidrs(ranges));
    public static byte[] IpCidr(params string[] ranges) => Tagged(6, IpSetFromCidrs(ranges));
    public static byte[] SourcePort(params ushort[] values) => Tagged(7, U16List(values));
    public static byte[] SourcePortRange(params string[] values) => Tagged(8, StrList(values));
    public static byte[] Port(params ushort[] values) => Tagged(9, U16List(values));
    public static byte[] PortRange(params string[] values) => Tagged(10, StrList(values));
    public static byte[] ProcessName(params string[] values) => Tagged(11, StrList(values));
    public static byte[] ProcessPath(params string[] values) => Tagged(12, StrList(values));
    public static byte[] PackageName(params string[] values) => Tagged(13, StrList(values));
    public static byte[] WifiSsid(params string[] values) => Tagged(14, StrList(values));
    public static byte[] WifiBssid(params string[] values) => Tagged(15, StrList(values));
    public static byte[] AdGuard(params byte[][] storedKeys) => Tagged(16, Matcher(storedKeys));
    public static byte[] ProcessPathRegex(params string[] values) => Tagged(17, StrList(values));

    public static byte[] NetworkType(params byte[] values) => Tagged(18, Cat(Varint((ulong)values.Length), values));
    public static byte[] NetworkIsExpensive => [19];
    public static byte[] NetworkIsConstrained => [20];

    public static byte[] InterfaceAddresses(params (NetworkType Type, string[] Cidrs)[] entries)
        => Tagged(21, Cat(Varint((ulong)entries.Length), Cat(entries.Select(e => Cat(U8((int)e.Type), PrefixList(e.Cidrs))).ToArray())));

    public static byte[] DefaultInterfaceAddresses(params string[] cidrs) => Tagged(22, PrefixList(cidrs));
    public static byte[] PackageNameRegex(params string[] values) => Tagged(23, StrList(values));

    public static byte[] Default(params byte[][] items) => Cat([0], Cat(items), [0xFF, 0]);
    public static byte[] DefaultInverted(params byte[][] items) => Cat([0], Cat(items), [0xFF, 1]);
    public static byte[] LogicalAnd(params byte[][] children) => Logical(true, false, children);
    public static byte[] LogicalOr(params byte[][] children) => Logical(false, false, children);
    public static byte[] Logical(bool and, bool inverted, params byte[][] children)
        => Cat([1, and ? (byte)0 : (byte)1], Varint((ulong)children.Length), Cat(children), Bool(inverted));

    public static byte[] Raw(params byte[][] rules) => Cat(Varint((ulong)rules.Length), Cat(rules));

    public static byte[] Zlib(byte[] raw, CompressionLevel level = CompressionLevel.Optimal)
    {
        using MemoryStream output = new();
        using (ZLibStream zlib = new(output, level, leaveOpen: true)) zlib.Write(raw, 0, raw.Length);
        return output.ToArray();
    }

    public static byte[] FrameRaw(byte[] raw, byte version = 5, CompressionLevel level = CompressionLevel.Optimal)
        => Cat([(byte)'S', (byte)'R', (byte)'S', version], Zlib(raw, level));

    public static byte[] Frame(params byte[][] rules) => FrameRaw(Raw(rules));

    public static string Reverse(string value)
    {
        char[] chars = value.ToCharArray();
        Array.Reverse(chars);
        return new string(chars);
    }

    public static byte[] AdGuardStored(string domain, bool floating, byte terminal)
        => Cat((floating ? [0x08] : []), Encoding.ASCII.GetBytes(Reverse(domain)), terminal == 0 ? [] : [terminal]);

    private static byte[] Matcher(params byte[][] keys)
    {
        if (keys.Length == 0) return [0, 0, 0, 0];
        Node root = new();
        foreach (byte[] key in keys)
        {
            Node node = root;
            foreach (byte b in key)
            {
                if (!node.Children.TryGetValue(b, out Node? child))
                {
                    child = new Node();
                    node.Children.Add(b, child);
                }
                node = child;
            }
            node.Terminal = true;
        }

        List<Node> nodes = new() { root };
        List<ulong> leaves = new();
        List<ulong> labelBitmap = new();
        List<byte> labels = new();
        for (int index = 0; index < nodes.Count; index++)
        {
            Node node = nodes[index];
            if (node.Terminal) SetBit(leaves, index);
            foreach (KeyValuePair<byte, Node> child in node.Children.OrderBy(pair => pair.Key))
            {
                labels.Add(child.Key);
                nodes.Add(child.Value);
                SetBit(labelBitmap, labels.Count - 1 + labelBitmap.Count);
            }
        }

        // Rebuild the label bitmap without relying on bit-count arithmetic in the loop above.
        labelBitmap.Clear();
        labels.Clear();
        int bitPosition = 0;
        for (int index = 0; index < nodes.Count; index++)
        {
            foreach (KeyValuePair<byte, Node> child in nodes[index].Children.OrderBy(pair => pair.Key))
            {
                labels.Add(child.Key);
                bitPosition++;
            }
            SetBit(labelBitmap, bitPosition);
            bitPosition++;
        }

        // The tree was already flattened in BFS order by the first loop; children are re-read
        // from that same BFS list so label bytes are emitted in that exact node order.
        labels.Clear();
        labelBitmap.Clear();
        bitPosition = 0;
        for (int index = 0; index < nodes.Count; index++)
        {
            foreach (KeyValuePair<byte, Node> child in nodes[index].Children.OrderBy(pair => pair.Key))
            {
                labels.Add(child.Key);
                bitPosition++;
            }
            SetBit(labelBitmap, bitPosition);
            bitPosition++;
        }

        return Cat(
            [0],
            Varint((ulong)leaves.Count), Cat(leaves.Select(U64Be).ToArray()),
            Varint((ulong)labelBitmap.Count), Cat(labelBitmap.Select(U64Be).ToArray()),
            Varint((ulong)labels.Count), labels.ToArray());
    }

    private static void SetBit(List<ulong> words, int bit)
    {
        while (words.Count <= (bit >> 6)) words.Add(0);
        words[bit >> 6] |= 1UL << (bit & 63);
    }

    private sealed class Node
    {
        public Dictionary<byte, Node> Children { get; } = new();
        public bool Terminal { get; set; }
    }

    private static byte[] PrefixList(string[] cidrs) => Cat(Varint((ulong)cidrs.Length), Cat(cidrs.Select(Prefix).ToArray()));

    private static byte[] Prefix(string cidr)
    {
        (IPAddress network, int bits, _, _) = ParseCidr(cidr);
        byte[] address = network.GetAddressBytes();
        return Cat(Varint((ulong)address.Length), address, U8((byte)bits));
    }

    private static byte[] IpSetFromCidrs(string[] cidrs)
    {
        byte[][] ranges = new byte[cidrs.Length][];
        for (int i = 0; i < cidrs.Length; i++)
        {
            (_, _, IPAddress start, IPAddress end) = ParseCidr(cidrs[i]);
            byte[] from = start.GetAddressBytes();
            byte[] to = end.GetAddressBytes();
            ranges[i] = Cat(Varint((ulong)from.Length), from, Varint((ulong)to.Length), to);
        }
        return Cat([1], U64Be((ulong)cidrs.Length), Cat(ranges));
    }

    private static (IPAddress NetworkAddress, int Bits, IPAddress Start, IPAddress End) ParseCidr(string cidr)
    {
        string[] halves = cidr.Split('/');
        IPAddress address = IPAddress.Parse(halves[0]);
        int bits = halves.Length == 1 ? address.GetAddressBytes().Length * 8 : int.Parse(halves[1]);
        byte[] bytes = address.GetAddressBytes();
        int width = bytes.Length * 8;
        UInt128 value = 0;
        foreach (byte b in bytes) value = (value << 8) | b;
        UInt128 widthMask = width == 128 ? UInt128.MaxValue : (UInt128.One << width) - 1;
        UInt128 mask = bits == 0 ? UInt128.Zero : (widthMask << (width - bits)) & widthMask;
        UInt128 start = value & mask;
        UInt128 hostMask = widthMask & ~mask;
        UInt128 end = start | hostMask;
        return (FromValue(start, width), bits, FromValue(start, width), FromValue(end, width));
    }

    private static IPAddress FromValue(UInt128 value, int width)
    {
        byte[] bytes = new byte[width / 8];
        for (int i = bytes.Length - 1; i >= 0; i--)
        {
            bytes[i] = (byte)(value & 0xFF);
            value >>= 8;
        }
        return new IPAddress(bytes);
    }
}
