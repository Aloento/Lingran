using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Http;

namespace TsubasaSharp.V1.Cover;

internal enum ManagementRequestRejection
{
    None,
    InvalidHost,
    InvalidOrigin,
}

/// <summary>
/// Browser boundary for the anonymous loopback management listener. It accepts only canonical
/// loopback authorities for the actually bound management port, and requires any Origin header
/// to name exactly the same loopback host and port. This is not authentication.
/// </summary>
internal static class ManagementRequestPolicy
{
    private const int DefaultHttpPort = 80;

    public static ManagementRequestRejection Validate(HttpContext context, int boundPort)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (boundPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(boundPort));

        var hostValues = context.Request.Headers.Host;
        if (hostValues.Count != 1 || !TryParseLoopbackAuthority(hostValues[0], boundPort, out var requestHost))
            return ManagementRequestRejection.InvalidHost;

        var originValues = context.Request.Headers.Origin;
        if (originValues.Count == 0) return ManagementRequestRejection.None;
        if (originValues.Count != 1 || !TryParseLoopbackOrigin(originValues[0], boundPort, out var originHost))
            return ManagementRequestRejection.InvalidOrigin;
        return string.Equals(requestHost, originHost, StringComparison.Ordinal)
            ? ManagementRequestRejection.None
            : ManagementRequestRejection.InvalidOrigin;
    }

    private static bool TryParseLoopbackOrigin(string? value, int boundPort, out string canonicalHost)
    {
        canonicalHost = string.Empty;
        if (value is null || value.Length is < 8 or > 255) return false;
        const string scheme = "http://";
        if (!value.StartsWith(scheme, StringComparison.OrdinalIgnoreCase)) return false;
        var authority = value[scheme.Length..];
        foreach (var character in authority)
        {
            // Origin is a serialized tuple: no userinfo, path, query, fragment or list separators.
            if (char.IsControl(character) || char.IsWhiteSpace(character) || character is '/' or '\\' or '?' or '#' or '@' or ',')
                return false;
        }
        return TryParseLoopbackAuthority(authority, boundPort, out canonicalHost);
    }

    private static bool TryParseLoopbackAuthority(string? value, int boundPort, out string canonicalHost)
    {
        canonicalHost = string.Empty;
        if (string.IsNullOrEmpty(value) || value.Length > 255) return false;
        foreach (var character in value)
        {
            if (char.IsControl(character) || char.IsWhiteSpace(character) || character is '/' or '\\' or '?' or '#' or '@' or ',' or ';')
                return false;
        }

        string host;
        int? explicitPort = null;
        if (value[0] == '[')
        {
            var close = value.IndexOf(']', StringComparison.Ordinal);
            if (close < 2) return false;
            host = value[1..close];
            var remainder = value[(close + 1)..];
            if (remainder.Length > 0)
            {
                if (remainder[0] != ':' || !TryParsePort(remainder[1..], out var port)) return false;
                explicitPort = port;
            }
            if (!IPAddress.TryParse(host, out var address)
                || address.AddressFamily != AddressFamily.InterNetworkV6
                || !address.Equals(IPAddress.IPv6Loopback))
                return false;
            canonicalHost = "[::1]";
        }
        else
        {
            var colon = value.IndexOf(':', StringComparison.Ordinal);
            if (colon >= 0)
            {
                if (value.IndexOf(':', colon + 1) >= 0) return false;
                host = value[..colon];
                if (!TryParsePort(value[(colon + 1)..], out var port)) return false;
                explicitPort = port;
            }
            else
            {
                host = value;
            }

            if (string.Equals(host, "127.0.0.1", StringComparison.Ordinal)) canonicalHost = "127.0.0.1";
            else if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)) canonicalHost = "localhost";
            else return false;
        }

        if ((explicitPort ?? DefaultHttpPort) != boundPort) return false;
        return true;
    }

    private static bool TryParsePort(string value, out int port)
    {
        port = 0;
        if (value.Length is 0 or > 5 || value[0] == '0') return false;
        foreach (var character in value)
        {
            if (character is < '0' or > '9') return false;
        }
        return int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out port)
            && port is >= 1 and <= 65535;
    }
}
