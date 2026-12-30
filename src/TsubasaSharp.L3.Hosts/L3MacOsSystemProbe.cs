using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace TsubasaSharp.L3.Hosts;

internal sealed record L3MacAddress(IPAddress Address, int PrefixLength);
internal sealed record L3MacLinkInfo(string Name, int Mtu, bool IsUp, bool IsRunning, bool IsLoopback, IReadOnlyList<L3MacAddress> Addresses);
internal sealed record L3MacRouteInfo(string Destination, string Mask, string? Interface, string? Gateway);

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
        if (destination is null || mask is null) return false;
        info = new L3MacRouteInfo(destination, mask, iface, gateway);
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
