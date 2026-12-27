using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Client.Core.Tunneling;

namespace TsubasaSharp.TunnelHost;

internal static class TunnelHostValidation
{
    public static void ValidateInterfaceName(string? name, string paramName)
    {
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("InterfaceName must not be empty or whitespace.", paramName);
        if (name.Length > 15)
            throw new ArgumentException("InterfaceName is limited to 15 characters so it is valid on Linux, Windows and macOS.", paramName);
        for (int i = 0; i < name.Length; i++)
        {
            char c = name[i];
            bool alphaNumeric = c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9';
            bool punctuation = c is '_' or '.' or '-';
            if (!alphaNumeric && !(punctuation && i > 0))
                throw new ArgumentException("InterfaceName must start with an ASCII letter or digit and contain only ASCII letters, digits, '_', '.' or '-'.", paramName);
        }
    }

    public static void ValidateTunnelAddress(IPAddress? address, string paramName)
    {
        if (address is null || address.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("A non-null IPv4 tunnel address is required.", paramName);
        if (!IsUsableUnicast(address))
            throw new ArgumentException("TunnelAddress must be a usable IPv4 unicast address (not unspecified, loopback, multicast, link-local or broadcast).", paramName);
    }

    public static void ValidateIpv6TunnelAddress(IPAddress? address, string paramName)
    {
        if (address is null || address.AddressFamily != AddressFamily.InterNetworkV6)
            throw new ArgumentException("A non-null IPv6 tunnel address is required.", paramName);
        if (!IsUsableUnicast(address))
            throw new ArgumentException("Ipv6TunnelAddress must be a usable IPv6 unicast address (not unspecified, loopback, multicast, link-local, site-local or IPv4-mapped).", paramName);
    }

    public static void ValidateDnsServers(IReadOnlyList<IPAddress>? servers, string paramName)
    {
        if (servers is null || servers.Count == 0)
            throw new ArgumentException("At least one upstream IPv4 or IPv6 DNS server is required.", paramName);
        if (servers.Count > 8)
            throw new ArgumentException("At most 8 DNS servers are supported.", paramName);
        var seen = new HashSet<IPAddress>();
        foreach (IPAddress? server in servers)
        {
            if (server is null || server.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                throw new ArgumentException("Every DNS server must be a non-null IPv4 or IPv6 address.", paramName);
            if (!IsUsableUnicast(server))
                throw new ArgumentException("DNS servers must be usable IPv4 or IPv6 unicast addresses (not unspecified, loopback, multicast, link-local or broadcast).", paramName);
            if (!seen.Add(server))
                throw new ArgumentException("DNS servers must not contain duplicates.", paramName);
        }
    }

    public static void ValidateBypassAddresses(IReadOnlyList<IPAddress>? addresses, string paramName)
    {
        if (addresses is null)
            throw new ArgumentException("Bypass addresses must not be null.", paramName);
        if (addresses.Count > 64)
            throw new ArgumentException("At most 64 relay bypass addresses are supported.", paramName);
        var seen = new HashSet<IPAddress>();
        foreach (IPAddress? address in addresses)
        {
            if (address is null || address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                throw new ArgumentException("Every relay bypass address must be a non-null IPv4 or IPv6 address.", paramName);
            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.Broadcast)
                || address.IsIPv4MappedToIPv6 || IsMulticast(address))
                throw new ArgumentException("Relay bypass addresses must be unicast IPv4 or IPv6 addresses.", paramName);
            if (!seen.Add(address))
                throw new ArgumentException("Relay bypass addresses must not contain duplicates.", paramName);
        }
    }

    public static void ValidatePlatformRequest(TunnelPlatformRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!Enum.IsDefined(request.LinuxDnsBackend))
            throw new ArgumentOutOfRangeException(nameof(request.LinuxDnsBackend), request.LinuxDnsBackend, "Unknown Linux DNS backend.");
        ValidateInterfaceName(request.InterfaceName, nameof(request.InterfaceName));
        ValidateTunnelAddress(request.TunnelAddress, nameof(request.TunnelAddress));
        if (request.PrefixLength is < 1 or > 30)
            throw new ArgumentOutOfRangeException(nameof(request.PrefixLength), "PrefixLength must be in 1..30.");
        if (request.BlockIpv6 && !request.EnableIpv6)
            throw new ArgumentException("BlockIpv6 requires EnableIpv6=true so existing IPv6 state is captured and restored.", nameof(request));
        if (request.EnableIpv6)
        {
            ValidateIpv6TunnelAddress(request.Ipv6TunnelAddress, nameof(request.Ipv6TunnelAddress));
            if (request.Ipv6PrefixLength is < 1 or > 127)
                throw new ArgumentOutOfRangeException(nameof(request.Ipv6PrefixLength), request.Ipv6PrefixLength, "Ipv6PrefixLength must be in 1..127.");
        }
        else if (request.Ipv6TunnelAddress is not null || request.Ipv6PrefixLength != 0)
        {
            throw new ArgumentException("Ipv6TunnelAddress and Ipv6PrefixLength must be unset when EnableIpv6 is false.", nameof(request));
        }
        if (request.Mtu is < TunnelHostOptions.MinimumMtu or > TunnelHostOptions.MaximumMtu)
            throw new ArgumentOutOfRangeException(nameof(request.Mtu), "Mtu is out of range.");
        ValidateDnsServers(request.DnsServers, nameof(request.DnsServers));
        if (!request.EnableIpv6 && request.DnsServers.Any(static a => a.AddressFamily == AddressFamily.InterNetworkV6))
            throw new ArgumentException("IPv6 DNS servers require EnableIpv6=true.", nameof(request));
        if (request.BypassAddresses is null)
            throw new ArgumentException("BypassAddresses is required.", nameof(request));
        var seen = new HashSet<IPAddress>();
        foreach (IPAddress? address in request.BypassAddresses)
        {
            if (address is null || address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6) || !IsUsableUnicast(address) || IsLinkLocal(address))
                throw new ArgumentException("BypassAddresses must contain only usable, non-loopback IPv4 or IPv6 unicast addresses.", nameof(request));
            if (address.AddressFamily == AddressFamily.InterNetworkV6 && !request.EnableIpv6)
                throw new ArgumentException("IPv6 bypass addresses require EnableIpv6=true.", nameof(request));
            if (!seen.Add(address))
                throw new ArgumentException("BypassAddresses must not contain duplicates.", nameof(request));
        }
        if (request.Routes is null)
            throw new ArgumentException("Routes is required.", nameof(request));
        if (request.Routes.Count > 256)
            throw new ArgumentException("At most 256 tunnel routes are supported.", nameof(request));
        foreach (TunnelCidr route in request.Routes)
        {
            if (route.Address is null)
                throw new ArgumentException("Routes must not contain a prefix without a network address.", nameof(request));
            try
            {
                _ = TunnelCidr.Create(route.Address, route.PrefixLength);
            }
            catch (ArgumentException ex)
            {
                throw new ArgumentException("Routes must contain valid IPv4 or IPv6 CIDR prefixes: " + ex.Message, nameof(request), ex);
            }
            if (route.AddressFamily == AddressFamily.InterNetworkV6 && !request.EnableIpv6)
                throw new ArgumentException("IPv6 routes require EnableIpv6=true.", nameof(request));
        }
    }

    public static string ResolveJournalPath(string? configuredPath)
    {
        string candidate = configuredPath ?? TunnelJournalStore.GetDefaultPath();
        if (string.IsNullOrWhiteSpace(candidate) || candidate.Contains('\0'))
            throw new ArgumentException("JournalPath must be a non-empty path without NUL characters.", nameof(configuredPath));
        try
        {
            return Path.GetFullPath(candidate);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ArgumentException("JournalPath is not a valid file path.", nameof(configuredPath), ex);
        }
    }

    private static bool IsUsableUnicast(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        byte first = bytes[0];
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv4MappedToIPv6 || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.IPv6Loopback))
                return false;
            if (IsMulticast(address) || IsLinkLocal(address))
                return false;
            if (first == 0xfe && (bytes[1] & 0xc0) == 0xc0)
                return false; // fec0::/10 deprecated site-local range
            return first != 0;
        }
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.Broadcast) || IsMulticast(address))
            return false;
        if (IPAddress.IsLoopback(address) || IsLinkLocal(address))
            return false;
        return !(first == 0);
    }

    private static bool IsMulticast(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetworkV6 ? address.IsIPv6Multicast : address.GetAddressBytes()[0] is >= 224 and <= 239;

    private static bool IsLinkLocal(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return address.IsIPv6LinkLocal;
        byte[] bytes = address.GetAddressBytes();
        return bytes[0] == 169 && bytes[1] == 254;
    }
}
