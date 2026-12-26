using TsubasaSharp.Transport;

namespace TsubasaSharp.TunnelHost;

/// <summary>
/// Raw IPv4/IPv6 datagram transport consumed by <see cref="RawIpTunnelHost"/>. The seam keeps the
/// TUN data plane independent of a particular carrier, path selector or wire wrapper.
/// </summary>
public interface IRawIpTransport
{
    /// <summary>True while the underlying authenticated session can send and receive raw IP datagrams.</summary>
    bool IsEstablished { get; }

    /// <summary>Raised on a transport thread with each validated inner raw IPv4/IPv6 datagram.</summary>
    event Action<RawIpDatagram>? DatagramReceived;

    /// <summary>Sends one complete raw IPv4/IPv6 datagram to the peer.</summary>
    Task SendAsync(ReadOnlyMemory<byte> rawIp, CancellationToken cancellationToken = default);
}

/// <summary>Adapts one latest-only <see cref="UdpTransportClient"/> to <see cref="IRawIpTransport"/>.</summary>
public sealed class UdpTransportClientRawIpTransport : IRawIpTransport
{
    private readonly UdpTransportClient _client;

    public UdpTransportClientRawIpTransport(UdpTransportClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
    }

    /// <inheritdoc />
    public bool IsEstablished => _client.IsEstablished;

    /// <inheritdoc />
    public event Action<RawIpDatagram>? DatagramReceived
    {
        add => _client.DatagramReceived += value;
        remove => _client.DatagramReceived -= value;
    }

    /// <inheritdoc />
    public Task SendAsync(ReadOnlyMemory<byte> rawIp, CancellationToken cancellationToken = default) =>
        _client.SendAsync(rawIp, cancellationToken);
}
