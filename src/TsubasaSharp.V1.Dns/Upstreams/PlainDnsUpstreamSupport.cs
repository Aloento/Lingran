using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Dns;

/// <summary>Shared wire and destination checks for explicit packet DNS upstreams.</summary>
internal static class PlainDnsUpstreamSupport
{
    private const int DnsHeaderLength = 12;

    public static void ValidateDestination(IPAddress address, int port)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            throw new ArgumentException("The upstream address must be IPv4 or IPv6.", nameof(address));
        }

        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) ||
            address.Equals(IPAddress.Broadcast) || address.IsIPv6Multicast || IsIPv4Multicast(address))
        {
            throw new ArgumentException(
                "The upstream address must be a unicast address, not unspecified, broadcast, or multicast.",
                nameof(address));
        }

        if (port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), port, "The upstream port must be in the range 1-65535.");
        }
    }

    public static byte[] EncodeQuery(DnsMessage query)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (!query.IsQuery || query.Questions.Count != 1)
        {
            throw new ArgumentException("A DNS upstream accepts one query with exactly one question.", nameof(query));
        }

        try
        {
            return DnsWireCodec.Encode(query);
        }
        catch (DnsFormatException ex)
        {
            throw new ArgumentException($"The DNS query cannot be encoded: {ex.Message}", nameof(query), ex);
        }
    }

    public static DnsMessage DecodeResponse(
        DnsMessage query,
        ReadOnlySpan<byte> wire,
        int maxResponseBytes,
        string transportName)
    {
        if (wire.Length < DnsHeaderLength)
        {
            throw new DnsUpstreamException(
                DnsUpstreamFailure.Protocol,
                $"The {transportName} server returned fewer bytes than a DNS header requires.");
        }

        if (wire.Length > maxResponseBytes)
        {
            throw new DnsUpstreamException(
                DnsUpstreamFailure.ResponseTooLarge,
                $"The {transportName} response exceeds the configured limit of {maxResponseBytes} bytes.");
        }

        DnsMessage response;
        try
        {
            response = DnsWireCodec.Decode(wire);
        }
        catch (DnsFormatException ex)
        {
            throw new DnsUpstreamException(
                DnsUpstreamFailure.Protocol,
                $"The {transportName} server returned a malformed DNS message.",
                ex);
        }

        DnsResponseValidator.Validate(query, response);
        return response;
    }

    public static bool IsTimeout(CancellationToken timeoutToken, CancellationToken callerToken) =>
        timeoutToken.IsCancellationRequested && !callerToken.IsCancellationRequested;

    private static bool IsIPv4Multicast(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[4];
        address.TryWriteBytes(bytes, out int written);
        return written == 4 && (bytes[0] & 0xF0) == 0xE0;
    }
}
