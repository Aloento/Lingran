using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Entry;

/// <summary>
/// An immutable source-address allow list. A listener applies it to every accepted TCP peer and a
/// UDP association applies it to every datagram source before parsing the datagram. IPv4-mapped
/// IPv6 addresses are reduced to IPv4 before matching. With no allow list configured the server
/// uses loopback only.
/// </summary>
public sealed class EntrySourceAcl
{
    private readonly IpRange[] _ranges;

    private EntrySourceAcl(IpRange[] ranges)
    {
        _ranges = ranges;
    }

    /// <summary>The loopback-only allow list (127.0.0.0/8 and ::1/128).</summary>
    public static EntrySourceAcl Loopback { get; } = new(
    [
        IpRange.Parse("127.0.0.0/8"),
        IpRange.Parse("::1/128"),
    ]);

    /// <summary>The number of configured network entries.</summary>
    public int Count => _ranges.Length;

    /// <summary>The canonical CIDR text of every entry, in configuration order.</summary>
    public IReadOnlyList<string> Networks => Array.ConvertAll(_ranges, static range => range.ToString());

    /// <summary>Creates an allow list from CIDR entries. An entry without a prefix matches one address only.</summary>
    /// <param name="networks">CIDR strings such as 127.0.0.0/8 or 2001:db8::/32.</param>
    /// <exception cref="ArgumentException">An entry is empty, duplicated, malformed, or has host bits set in its prefix.</exception>
    public static EntrySourceAcl Create(params string[] networks)
    {
        ArgumentNullException.ThrowIfNull(networks);
        return Create((IEnumerable<string>)networks);
    }

    /// <summary>Creates an allow list from CIDR entries. An entry without a prefix matches one address only.</summary>
    /// <param name="networks">CIDR strings such as 127.0.0.0/8 or 2001:db8::/32.</param>
    /// <exception cref="ArgumentException">An entry is empty, duplicated, malformed, or has host bits set in its prefix.</exception>
    public static EntrySourceAcl Create(IEnumerable<string> networks)
    {
        ArgumentNullException.ThrowIfNull(networks);
        var ranges = new List<IpRange>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string entry in networks)
        {
            if (string.IsNullOrWhiteSpace(entry))
                throw new ArgumentException("A source ACL entry cannot be empty.", nameof(networks));
            var range = IpRange.Parse(entry);
            if (!seen.Add(range.ToString()))
                throw new ArgumentException("A source ACL entry is duplicated.", nameof(networks));
            ranges.Add(range);
        }

        return new EntrySourceAcl([.. ranges]);
    }

    /// <summary>Returns true when the address matches any configured network.</summary>
    /// <param name="address">The source address to test.</param>
    public bool Allows(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        IPAddress normalized = Normalize(address);
        foreach (var range in _ranges)
        {
            if (range.Contains(normalized))
                return true;
        }

        return false;
    }

    /// <summary>Returns true for 127.0.0.0/8, ::1, and IPv4-mapped forms of those addresses.</summary>
    /// <param name="address">The address to classify without performing any lookup.</param>
    public static bool IsLoopback(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return IPAddress.IsLoopback(Normalize(address));
    }

    /// <summary>Reduces an IPv4-mapped IPv6 address to IPv4; other addresses are returned unchanged.</summary>
    /// <param name="address">The address to normalize.</param>
    public static IPAddress Normalize(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    private readonly record struct IpRange(AddressFamily Family, byte[] Network, int PrefixLength)
    {
        public static IpRange Parse(string text)
        {
            string trimmed = text.Trim();
            int slash = trimmed.IndexOf('/');
            string addressText = slash < 0 ? trimmed : trimmed[..slash];
            if (addressText.Length == 0)
                throw new ArgumentException("A source ACL entry has no address.", nameof(text));

            if (!IPAddress.TryParse(addressText, out IPAddress? address))
                throw new ArgumentException("A source ACL entry is not a valid IP address.", nameof(text));
            if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                throw new ArgumentException("A source ACL entry must be IPv4 or IPv6.", nameof(text));
            if (address.AddressFamily == AddressFamily.InterNetwork
                && !string.Equals(address.ToString(), addressText, StringComparison.Ordinal))
            {
                throw new ArgumentException("An IPv4 ACL entry must use plain dotted-quad notation.", nameof(text));
            }

            if (address.ToString().Contains('%'))
                throw new ArgumentException("A source ACL entry cannot carry an IPv6 scope identifier.", nameof(text));

            int bits = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            int prefix;
            if (slash < 0)
            {
                prefix = bits;
            }
            else
            {
                string prefixText = trimmed[(slash + 1)..];
                if (prefixText.Length == 0
                    || !int.TryParse(prefixText, NumberStyles.None, CultureInfo.InvariantCulture, out prefix)
                    || prefix < 0 || prefix > bits)
                {
                    throw new ArgumentException("A source ACL entry has an invalid prefix length.", nameof(text));
                }
            }

            if (address.IsIPv4MappedToIPv6)
            {
                if (prefix < 96)
                    throw new ArgumentException("An IPv4-mapped ACL range must have a prefix of at least /96.", nameof(text));
                address = address.MapToIPv4();
                prefix -= 96;
            }

            byte[] bytes = address.GetAddressBytes();
            int fullBytes = prefix / 8;
            int remainingBits = prefix % 8;
            if (remainingBits != 0)
                bytes[fullBytes] &= (byte)(0xFF << (8 - remainingBits));
            for (int i = fullBytes + (remainingBits != 0 ? 1 : 0); i < bytes.Length; i++)
                bytes[i] = 0;

            var network = new IPAddress(bytes);

            // Host bits are not silently masked: a mistyped ACL entry must be rejected.
            var originalBytes = address.GetAddressBytes();
            var maskedBytes = network.GetAddressBytes();
            if (!originalBytes.AsSpan().SequenceEqual(maskedBytes))
                throw new ArgumentException("A source ACL entry has host bits set outside its prefix.", nameof(text));

            return new IpRange(address.AddressFamily, bytes, prefix);
        }

        public bool Contains(IPAddress address)
        {
            if (address.AddressFamily != Family)
                return false;
            byte[] bytes = address.GetAddressBytes();
            int fullBytes = PrefixLength / 8;
            int remainingBits = PrefixLength % 8;
            for (int i = 0; i < fullBytes; i++)
            {
                if (bytes[i] != Network[i])
                    return false;
            }

            if (remainingBits != 0)
            {
                byte mask = (byte)(0xFF << (8 - remainingBits));
                if ((bytes[fullBytes] & mask) != (Network[fullBytes] & mask))
                    return false;
            }

            return true;
        }

        public override string ToString() => new IPAddress(Network) + "/" + PrefixLength.ToString(CultureInfo.InvariantCulture);
    }
}
