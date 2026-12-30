using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace TsubasaSharp.L3.Hosts;

internal sealed record L3MacAddress(IPAddress Address, int PrefixLength);
internal sealed record L3MacLinkInfo(string Name, int Mtu, bool IsUp, bool IsRunning, bool IsLoopback, IReadOnlyList<L3MacAddress> Addresses);
internal sealed record L3MacRouteInfo(string Destination, string Mask, string? Interface, string? Gateway);
internal sealed record L3MacRouteEntry(L3IpPrefix Prefix, string Interface);

/// <summary>Parsers for macOS ifconfig and route output used by the gateway preflight and readback verification.</summary>
internal static class L3MacOsSystemProbe
{
    private static readonly Regex HeaderRegex = new(@"^(\S+?): flags=[0-9a-fA-F]+<([^>]*)> mtu (\d+)\s*$", RegexOptions.CultureInvariant);
    private static readonly Regex InetRegex = new(@"^inet\s+(\S+)(?:\s+-->\s+\S+)?\s+netmask\s+(0x[0-9a-fA-F]+)", RegexOptions.CultureInvariant);
    private static readonly Regex Inet6Regex = new(@"^inet6\s+(\S+)(?:\s+prefixlen\s+(\d+))?", RegexOptions.CultureInvariant);

    internal static List<L3MacLinkInfo> ParseInterfaces(string output)
    {
        var result = new List<L3MacLinkInfo>();
        string? name = null;
        int mtu = 0;
        var flags = new HashSet<string>(StringComparer.Ordinal);
        var addresses = new List<L3MacAddress>();

        void Flush()
        {
            if (name is null) return;
            result.Add(new L3MacLinkInfo(
                name, mtu, flags.Contains("UP"), flags.Contains("RUNNING"), flags.Contains("LOOPBACK"), addresses.ToArray()));
        }

        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (line.Length == 0) continue;
            if (!char.IsWhiteSpace(line[0]))
            {
                Match header = HeaderRegex.Match(line);
                if (header.Success)
                {
                    Flush();
                    name = header.Groups[1].Value;
                    mtu = int.Parse(header.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture);
                    flags = new HashSet<string>(header.Groups[2].Value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), StringComparer.Ordinal);
                    addresses = [];
                }
                continue;
            }
            if (name is null) continue;
            string text = line.Trim();
            if (text.StartsWith("inet ", StringComparison.Ordinal))
            {
                Match match = InetRegex.Match(text);
                if (match.Success && IPAddress.TryParse(match.Groups[1].Value, out IPAddress? address)
                    && address.AddressFamily == AddressFamily.InterNetwork && TryParseV4Netmask(match.Groups[2].Value, out int length))
                    addresses.Add(new L3MacAddress(address, length));
            }
            else if (text.StartsWith("inet6 ", StringComparison.Ordinal))
            {
                Match match = Inet6Regex.Match(text);
                if (match.Success && match.Groups[2].Success
                    && IPAddress.TryParse(StripScope(match.Groups[1].Value), out IPAddress? address)
                    && address.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    int length = int.Parse(match.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture);
                    if (length is >= 0 and <= 128) addresses.Add(new L3MacAddress(address, length));
                }
            }
        }
        Flush();
        return result;
    }

    internal static L3MacLinkInfo? FindInterface(string output, string name) =>
        ParseInterfaces(output).FirstOrDefault(link => string.Equals(link.Name, name, StringComparison.Ordinal));

    internal static bool TryParseRouteGet(string output, out L3MacRouteInfo info)
    {
        info = new L3MacRouteInfo(string.Empty, string.Empty, null, null);
        string? destination = null;
        string? mask = null;
        string? iface = null;
        string? gateway = null;
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r').Trim();
            if (line.StartsWith("destination:", StringComparison.Ordinal)) destination = line["destination:".Length..].Trim();
            else if (line.StartsWith("mask:", StringComparison.Ordinal)) mask = line["mask:".Length..].Trim();
            else if (line.StartsWith("interface:", StringComparison.Ordinal)) iface = line["interface:".Length..].Trim();
            else if (line.StartsWith("gateway:", StringComparison.Ordinal)) gateway = line["gateway:".Length..].Trim();
        }
        // macOS route(8) prints a "mask:" line for network/default routes but omits it entirely for host
        // routes (for example "route -n get -inet6 2606:4700:4700::1111"). Destination is the only mandatory
        // field; exact pool/default checks still validate the mask they need.
        if (destination is null) return false;
        info = new L3MacRouteInfo(destination, mask ?? string.Empty, iface, gateway);
        return true;
    }

    internal static bool IsMissingRouteOutput(string output)
    {
        return output.Contains("not in table", StringComparison.OrdinalIgnoreCase)
            || output.Contains("Network is unreachable", StringComparison.OrdinalIgnoreCase)
            || output.Contains("No such file or directory", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsExactPoolRoute(L3MacRouteInfo info, L3IpPrefix pool)
    {
        return string.Equals(info.Destination, pool.Network.ToString(), StringComparison.Ordinal)
            && string.Equals(info.Mask, FormatMask(pool), StringComparison.Ordinal);
    }

    /// <summary>
    /// Parses the complete bounded routing table printed by macOS <c>netstat -rn -f inet|inet6</c>. macOS abbreviates
    /// IPv4 network destinations (for example <c>100.64.10/24</c> and <c>127</c>) and marks host routes with the H flag,
    /// so the prefix length is derived from the explicit /length, the H flag, or the classful octet count. Any
    /// unrecognised non-header line fails the parse so callers can fail closed rather than miss an overlapping route.
    /// </summary>
    internal static bool TryParseRoutingTable(string output, bool ipv6, out List<L3MacRouteEntry> routes)
    {
        routes = [];
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r').Trim();
            if (line.Length == 0 || line.Equals("Routing tables", StringComparison.Ordinal)
                || line.StartsWith("Internet", StringComparison.Ordinal)
                || line.StartsWith("Destination", StringComparison.Ordinal)) continue;
            string[] columns = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (columns.Length < 4) return false;
            string destination = columns[0];
            string flags = columns[2];
            string iface = columns[3];
            if (flags.Length == 0 || !flags.All(static c => char.IsAsciiLetterOrDigit(c) || c is '*' or '!')) return false;
            if (!TryParseRoutingTableDestination(destination, flags, ipv6, out L3IpPrefix? prefix)) return false;
            routes.Add(new L3MacRouteEntry(prefix, iface));
        }
        return routes.Count > 0;
    }

    private static bool TryParseRoutingTableDestination(string destination, string flags, bool ipv6, out L3IpPrefix prefix)
    {
        prefix = null!;
        int bits = ipv6 ? 128 : 32;
        if (destination.Equals("default", StringComparison.Ordinal))
        {
            prefix = new L3IpPrefix(ipv6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
            return true;
        }
        bool host = flags.Contains('H', StringComparison.Ordinal);
        int slash = destination.IndexOf('/');
        string addressText = slash >= 0 ? destination[..slash] : destination;
        int prefixLength;
        if (slash >= 0)
        {
            if (!int.TryParse(destination.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out prefixLength)
                || prefixLength < 0 || prefixLength > bits) return false;
            if (host && prefixLength != bits) return false;
        }
        else if (host)
        {
            prefixLength = bits;
        }
        else if (!ipv6)
        {
            int octets = addressText.Split('.').Length;
            if (octets is < 1 or > 4) return false;
            prefixLength = octets * 8;
        }
        else
        {
            prefixLength = bits;
        }

        if (!ipv6)
        {
            if (addressText.Contains(':', StringComparison.Ordinal)) return false;
            string[] parts = addressText.Split('.');
            if (parts.Length is < 1 or > 4) return false;
            byte[] octets = new byte[4];
            for (int i = 0; i < parts.Length; i++)
            {
                if (!byte.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out octets[i])) return false;
            }
            IPAddress address = MaskAddress(new IPAddress(octets), prefixLength);
            prefix = new L3IpPrefix(address, prefixLength);
            return true;
        }
        else
        {
            int scope = addressText.IndexOf('%');
            if (scope > 0) addressText = addressText[..scope];
            if (!IPAddress.TryParse(addressText, out IPAddress? address) || address.AddressFamily != AddressFamily.InterNetworkV6) return false;
            prefix = new L3IpPrefix(MaskAddress(address, prefixLength), prefixLength);
            return true;
        }
    }

    private static IPAddress MaskAddress(IPAddress address, int prefixLength)
    {
        byte[] bytes = address.GetAddressBytes();
        int full = prefixLength / 8;
        int remainder = prefixLength % 8;
        if (remainder > 0 && full < bytes.Length)
        {
            bytes[full] &= (byte)(0xFF << (8 - remainder));
            full++;
        }
        for (int i = full; i < bytes.Length; i++) bytes[i] = 0;
        return new IPAddress(bytes);
    }

    internal static string FormatMask(L3IpPrefix pool)
    {
        byte[] bytes = new byte[pool.Network.AddressFamily == AddressFamily.InterNetwork ? 4 : 16];
        int full = pool.PrefixLength / 8;
        int rem = pool.PrefixLength % 8;
        for (int i = 0; i < full; i++) bytes[i] = 0xFF;
        if (rem > 0) bytes[full] = (byte)(0xFF << (8 - rem));
        return new IPAddress(bytes).ToString();
    }

    internal static bool Overlaps(L3IpPrefix pool, IPAddress address, int prefixLength)
    {
        if (pool.Network.AddressFamily != address.AddressFamily) return false;
        byte[] left = pool.Network.GetAddressBytes();
        byte[] right = address.GetAddressBytes();
        int common = Math.Min(pool.PrefixLength, prefixLength);
        int full = common / 8;
        for (int i = 0; i < full; i++) if (left[i] != right[i]) return false;
        int rem = common % 8;
        if (rem == 0) return true;
        byte mask = (byte)(0xFF << (8 - rem));
        return (left[full] & mask) == (right[full] & mask);
    }

    internal static bool IsUsableEgressAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = address.GetAddressBytes();
            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.Broadcast) || IPAddress.IsLoopback(address) || b[0] >= 224) return false;
            if (b[0] == 169 && b[1] == 254) return false;
            return true;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.Equals(IPAddress.IPv6Any) || IPAddress.IsLoopback(address) || address.IsIPv6LinkLocal || address.IsIPv6Multicast) return false;
            return true;
        }
        return false;
    }

    private static string StripScope(string token)
    {
        int percent = token.IndexOf('%');
        return percent > 0 ? token[..percent] : token;
    }

    private static bool TryParseV4Netmask(string text, out int prefixLength)
    {
        prefixLength = 0;
        if (!text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            || !uint.TryParse(text.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint mask)) return false;
        int ones = 0;
        bool sawZero = false;
        for (int bit = 31; bit >= 0; bit--)
        {
            bool set = ((mask >> bit) & 1) != 0;
            if (set)
            {
                if (sawZero) return false;
                ones++;
            }
            else sawZero = true;
        }
        prefixLength = ones;
        return true;
    }
}
