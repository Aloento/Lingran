using System.Text;

namespace TsubasaSharp.V1.Dns;

/// <summary>
/// A DNS domain name. Presentation case is preserved for display and re-encoding,
/// while equality, hashing and suffix checks are ASCII case-insensitive.
/// </summary>
public sealed class DnsName : IEquatable<DnsName>
{
    internal const int MaxWireLength = 255;
    internal const int MaxLabelLength = 63;

    private readonly byte[][] _labels;
    private readonly byte[] _canonicalWire;
    private readonly int _hashCode;
    private readonly string _display;
    private readonly string _canonicalDisplay;

    private DnsName(byte[][] labels)
    {
        _labels = labels;
        int total = 1;
        for (int i = 0; i < labels.Length; i++)
        {
            total += 1 + labels[i].Length;
        }

        if (total > MaxWireLength)
        {
            throw new ArgumentException("A DNS name cannot exceed 255 wire bytes.", nameof(labels));
        }

        _canonicalWire = new byte[total];
        int p = 0;
        foreach (byte[] label in labels)
        {
            _canonicalWire[p++] = (byte)label.Length;
            for (int j = 0; j < label.Length; j++)
            {
                _canonicalWire[p++] = AsciiLower(label[j]);
            }
        }

        _canonicalWire[p] = 0;

        unchecked
        {
            uint hash = 2166136261;
            foreach (byte b in _canonicalWire)
            {
                hash ^= b;
                hash *= 16777619;
            }

            _hashCode = (int)hash;
        }

        _display = BuildDisplay(labels, lower: false);
        _canonicalDisplay = BuildDisplay(labels, lower: true);
    }

    /// <summary>The root name, ".".</summary>
    public static DnsName Root { get; } = new([]);

    public bool IsRoot => _labels.Length == 0;

    public int LabelCount => _labels.Length;

    /// <summary>The name with the leftmost label removed, or the root for the root.</summary>
    public DnsName Parent => _labels.Length == 0 ? this : new DnsName(_labels[1..]);

    public static DnsName Parse(string presentation)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        if (!TryParse(presentation, out DnsName? name))
        {
            throw new FormatException($"Invalid DNS name '{presentation}'.");
        }

        return name!;
    }

    public static bool TryParse(string? presentation, out DnsName? name)
    {
        name = null;
        if (string.IsNullOrEmpty(presentation))
        {
            return false;
        }

        if (presentation == ".")
        {
            name = Root;
            return true;
        }

        var labels = new List<byte[]>();
        var current = new List<byte>(MaxLabelLength);
        int total = 1;
        int i = 0;
        while (i < presentation.Length)
        {
            char c = presentation[i];
            if (c == '.')
            {
                if (current.Count == 0 || !AddLabel(labels, current, ref total))
                {
                    return false;
                }

                current.Clear();
                i++;
                if (i == presentation.Length)
                {
                    break;
                }

                continue;
            }

            if (c == '\\')
            {
                i++;
                if (i >= presentation.Length)
                {
                    return false;
                }

                if (i + 2 < presentation.Length
                    && char.IsAsciiDigit(presentation[i])
                    && char.IsAsciiDigit(presentation[i + 1])
                    && char.IsAsciiDigit(presentation[i + 2]))
                {
                    int value = ((presentation[i] - '0') * 100)
                        + ((presentation[i + 1] - '0') * 10)
                        + (presentation[i + 2] - '0');
                    if (value > 255)
                    {
                        return false;
                    }

                    current.Add((byte)value);
                    i += 3;
                }
                else
                {
                    char escaped = presentation[i];
                    if (escaped > 0x7F)
                    {
                        return false;
                    }

                    current.Add((byte)escaped);
                    i++;
                }
            }
            else
            {
                if (c <= 0x20 || c >= 0x7F)
                {
                    // Control characters, spaces and non-ASCII bytes must be escaped in presentation form.
                    return false;
                }

                current.Add((byte)c);
                i++;
            }

            if (current.Count > MaxLabelLength)
            {
                return false;
            }
        }

        if (current.Count > 0)
        {
            if (!AddLabel(labels, current, ref total))
            {
                return false;
            }
        }
        else if (labels.Count == 0)
        {
            return false;
        }

        name = new DnsName([.. labels]);
        return true;
    }

    internal static DnsName FromLabels(IReadOnlyList<byte[]> labels)
    {
        var copy = new byte[labels.Count][];
        int total = 1;
        for (int i = 0; i < labels.Count; i++)
        {
            byte[] label = labels[i];
            if (label is null || label.Length == 0 || label.Length > MaxLabelLength)
            {
                throw new DnsFormatException("DNS label length must be between 1 and 63 bytes.");
            }

            total += 1 + label.Length;
            copy[i] = label.ToArray();
        }

        if (total > MaxWireLength)
        {
            throw new DnsFormatException("A DNS name cannot exceed 255 wire bytes.");
        }

        return new DnsName(copy);
    }

    public bool IsSubdomainOf(DnsName suffix)
    {
        ArgumentNullException.ThrowIfNull(suffix);
        if (suffix._labels.Length > _labels.Length)
        {
            return false;
        }

        int offset = _labels.Length - suffix._labels.Length;
        for (int i = 0; i < suffix._labels.Length; i++)
        {
            byte[] left = _labels[offset + i];
            byte[] right = suffix._labels[i];
            if (left.Length != right.Length)
            {
                return false;
            }

            for (int j = 0; j < left.Length; j++)
            {
                if (AsciiLower(left[j]) != AsciiLower(right[j]))
                {
                    return false;
                }
            }
        }

        return true;
    }

    public bool Equals(DnsName? other)
    {
        return other is not null
            && (ReferenceEquals(this, other) || _canonicalWire.AsSpan().SequenceEqual(other._canonicalWire));
    }

    public override bool Equals(object? obj)
    {
        return obj is DnsName other && Equals(other);
    }

    public override int GetHashCode() => _hashCode;

    public static bool operator ==(DnsName? left, DnsName? right)
    {
        return ReferenceEquals(left, right) || (left is not null && left.Equals(right));
    }

    public static bool operator !=(DnsName? left, DnsName? right) => !(left == right);

    /// <summary>Presentation form preserving the original label case.</summary>
    public override string ToString() => _display;

    /// <summary>Presentation form with ASCII letters lowercased.</summary>
    public string ToCanonicalString() => _canonicalDisplay;

    /// <summary>Uncompressed wire form preserving the original label case.</summary>
    internal byte[] EncodeWire()
    {
        var wire = new byte[_canonicalWire.Length];
        int p = 0;
        foreach (byte[] label in _labels)
        {
            wire[p++] = (byte)label.Length;
            label.CopyTo(wire, p);
            p += label.Length;
        }

        wire[p] = 0;
        return wire;
    }

    private static bool AddLabel(List<byte[]> labels, List<byte> current, ref int total)
    {
        if (current.Count == 0 || current.Count > MaxLabelLength)
        {
            return false;
        }

        int next = total + 1 + current.Count;
        if (next > MaxWireLength)
        {
            return false;
        }

        labels.Add([.. current]);
        total = next;
        return true;
    }

    private static byte AsciiLower(byte b)
    {
        return b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b + 32) : b;
    }

    private static string BuildDisplay(byte[][] labels, bool lower)
    {
        if (labels.Length == 0)
        {
            return ".";
        }

        var builder = new StringBuilder();
        for (int i = 0; i < labels.Length; i++)
        {
            if (i > 0)
            {
                builder.Append('.');
            }

            foreach (byte original in labels[i])
            {
                byte b = lower ? AsciiLower(original) : original;
                if (b == (byte)'.' || b == (byte)'\\')
                {
                    builder.Append('\\').Append((char)b);
                }
                else if (b < 0x21 || b > 0x7E)
                {
                    builder.Append('\\')
                        .Append((char)('0' + (b / 100)))
                        .Append((char)('0' + ((b / 10) % 10)))
                        .Append((char)('0' + (b % 10)));
                }
                else
                {
                    builder.Append((char)b);
                }
            }
        }

        return builder.ToString();
    }
}
