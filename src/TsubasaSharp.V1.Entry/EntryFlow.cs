using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.V1.Entry;

/// <summary>The local entry protocol that produced a neutral flow request.</summary>
public enum EntryProtocol
{
    /// <summary>SOCKS5 CONNECT (RFC 1928) targeting one TCP destination.</summary>
    Socks5Connect,
    /// <summary>SOCKS5 UDP ASSOCIATE (RFC 1928) datagrams, dispatched per destination.</summary>
    Socks5UdpAssociate,
    /// <summary>HTTP CONNECT (RFC 9110) targeting one TCP destination.</summary>
    HttpConnect,
}

/// <summary>Transport protocol requested by the client for the remote destination.</summary>
public enum EntryTransportProtocol
{
    /// <summary>Stream transport.</summary>
    Tcp,
    /// <summary>Datagram transport.</summary>
    Udp,
}

/// <summary>How the client named the destination.</summary>
public enum EntryTargetKind
{
    /// <summary>The client supplied a domain name. It is kept verbatim and is never resolved here.</summary>
    Domain,
    /// <summary>The client supplied a numeric IPv4 destination.</summary>
    IPv4,
    /// <summary>The client supplied a numeric IPv6 destination.</summary>
    IPv6,
}

/// <summary>
/// The destination exactly as the client named it. Domain names are preserved byte-for-byte
/// (including case and a trailing dot) and are never resolved or normalized by this library.
/// Numeric destinations carry both the parsed address and its canonical text form.
/// </summary>
public sealed record EntryDestination
{
    private EntryDestination(EntryTargetKind kind, string host, IPAddress? address, int port)
    {
        Kind = kind;
        Host = host;
        Address = address;
        Port = port;
    }

    /// <summary>Whether the destination is a domain, IPv4 literal, or IPv6 literal.</summary>
    public EntryTargetKind Kind { get; }

    /// <summary>The client-provided host text, or the canonical numeric address text for IP literals.</summary>
    public string Host { get; }

    /// <summary>The parsed numeric address for IP literals; null for domain destinations.</summary>
    public IPAddress? Address { get; }

    /// <summary>The remote destination port (1-65535).</summary>
    public int Port { get; }

    /// <summary>Creates a domain destination without performing any DNS lookup.</summary>
    /// <param name="host">Domain text exactly as supplied by the client.</param>
    /// <param name="port">Destination port.</param>
    public static EntryDestination FromDomain(string host, int port)
    {
        ArgumentNullException.ThrowIfNull(host);
        ValidatePort(port);
        if (host.Length == 0)
            throw new ArgumentException("A destination domain cannot be empty.", nameof(host));
        if (host.Contains('\0', StringComparison.Ordinal) || host.Any(char.IsControl))
            throw new ArgumentException("A destination domain cannot contain control characters.", nameof(host));
        if (Encoding.UTF8.GetByteCount(host) > 255)
            throw new ArgumentException("A destination domain cannot exceed 255 UTF-8 bytes.", nameof(host));
        return new EntryDestination(EntryTargetKind.Domain, host, null, port);
    }

    /// <summary>Creates a numeric destination from a parsed address.</summary>
    /// <param name="address">The destination address.</param>
    /// <param name="port">Destination port.</param>
    public static EntryDestination FromAddress(IPAddress address, int port)
    {
        ArgumentNullException.ThrowIfNull(address);
        ValidatePort(port);
        if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("Only IPv4 and IPv6 destinations are supported.", nameof(address));
        var kind = address.AddressFamily == AddressFamily.InterNetwork ? EntryTargetKind.IPv4 : EntryTargetKind.IPv6;
        return new EntryDestination(kind, address.ToString(), address, port);
    }

    /// <summary>Creates a destination from host text, treating only canonical IP literals as numeric.</summary>
    /// <param name="host">Host text without surrounding brackets.</param>
    /// <param name="port">Destination port.</param>
    public static EntryDestination FromHost(string host, int port)
    {
        ArgumentNullException.ThrowIfNull(host);
        ValidatePort(port);
        if (!host.Contains('[') && !host.Contains(']')
            && host.Contains(':', StringComparison.Ordinal)
            && IPAddress.TryParse(host, out IPAddress? address)
            && address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return FromAddress(address, port);
        }

        if (IPAddress.TryParse(host, out IPAddress? parsed)
            && parsed.AddressFamily == AddressFamily.InterNetwork
            && string.Equals(parsed.ToString(), host, StringComparison.Ordinal))
        {
            return FromAddress(parsed, port);
        }

        return FromDomain(host, port);
    }

    private static void ValidatePort(int port)
    {
        if (port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port), "A destination port must be between 1 and 65535.");
    }

    /// <inheritdoc />
    public override string ToString()
    {
        string host = Kind == EntryTargetKind.IPv6 ? "[" + Host + "]" : Host;
        return host + ":" + Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }
}
