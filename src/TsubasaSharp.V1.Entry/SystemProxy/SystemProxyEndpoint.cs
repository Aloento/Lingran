using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Entry.SystemProxy;

/// <summary>
/// The local loopback endpoint a system proxy plan points applications at. Only numeric loopback
/// addresses are accepted so a plan can never send system traffic to a remote or unresolved host.
/// </summary>
public sealed class SystemProxyEndpoint
{
    /// <summary>Creates an endpoint from a numeric loopback host string and a port.</summary>
    /// <param name="host">A numeric IPv4 or IPv6 loopback address.</param>
    /// <param name="port">The TCP port of the local entry listener.</param>
    public SystemProxyEndpoint(string host, int port)
        : this(ParseLoopbackHost(host), port)
    {
    }

    /// <summary>Creates an endpoint from a loopback address and a port.</summary>
    /// <param name="address">An IPv4 or IPv6 loopback address.</param>
    /// <param name="port">The TCP port of the local entry listener.</param>
    public SystemProxyEndpoint(IPAddress address, int port)
    {
        ArgumentNullException.ThrowIfNull(address);
        IPAddress normalized = EntrySourceAcl.Normalize(address);
        if (normalized.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            || !EntrySourceAcl.IsLoopback(normalized)
            || (normalized.AddressFamily == AddressFamily.InterNetworkV6 && normalized.ScopeId != 0))
        {
            throw new ArgumentException("A system proxy endpoint must be a numeric loopback address.", nameof(address));
        }

        if (port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port));

        Address = normalized;
        Host = normalized.ToString();
        Port = port;
        HostPort = normalized.AddressFamily == AddressFamily.InterNetworkV6
            ? "[" + Host + "]:" + port.ToString(System.Globalization.CultureInfo.InvariantCulture)
            : Host + ":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>The default 127.0.0.1:7890 mixed listener endpoint.</summary>
    public static SystemProxyEndpoint Default => new(IPAddress.Loopback, EntryServerOptions.DefaultMixedPort);

    /// <summary>The normalized loopback address.</summary>
    public IPAddress Address { get; }

    /// <summary>The canonical host text without IPv6 brackets.</summary>
    public string Host { get; }

    /// <summary>The local TCP port.</summary>
    public int Port { get; }

    /// <summary>The host and port in URI authority form (IPv6 literals are bracketed).</summary>
    public string HostPort { get; }

    /// <summary>An HTTP proxy URL for the mixed listener.</summary>
    public string HttpProxyUrl => "http://" + HostPort;

    /// <summary>A SOCKS5 proxy URL that requires remote name resolution by the SOCKS5 entry.</summary>
    public string Socks5ProxyUrl => "socks5h://" + HostPort;

    /// <inheritdoc />
    public override string ToString() => HostPort;

    private static IPAddress ParseLoopbackHost(string host)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        if (!IPAddress.TryParse(host, out IPAddress? parsed))
            throw new ArgumentException("The host must be a numeric loopback address.", nameof(host));
        return parsed;
    }
}
