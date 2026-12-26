using System.Net.Sockets;
using TsubasaSharp.Client.Core.Tunneling;

namespace TsubasaSharp.Client.Transport;

/// <summary>
/// Creates latest-only raw-IP tunnel clients backed by <see cref="TsubasaSharp.Transport.UdpTransportClient"/>.
/// The neutral inputs (derived PSK, resolved server endpoints, local host prefixes and TUN MTU) are mapped
/// onto the latest transport; wire framing, capabilities, FEC, HARQ, reordering and obfuscation stay on the
/// engine's upstream defaults and no legacy or private protocol path exists.
/// </summary>
public sealed class LatestRawIpTunnelClientFactory : IRawIpTunnelClientFactory
{
    private readonly Action<Socket>? _configureSocket;

    /// <summary>Creates a factory that uses the engine's UDP sockets unchanged.</summary>
    public LatestRawIpTunnelClientFactory()
    {
    }

    /// <summary>
    /// Creates a factory whose sessions invoke <paramref name="configureSocket"/> with each newly created UDP
    /// socket before it is bound and before any handshake or data traffic. Android uses this hook to protect the
    /// descriptor with VpnService; throwing from the callback aborts that connection attempt.
    /// </summary>
    public LatestRawIpTunnelClientFactory(Action<Socket>? configureSocket)
    {
        _configureSocket = configureSocket;
    }

    /// <inheritdoc />
    public IRawIpTunnelClient Create(RawIpTunnelClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new LatestRawIpTunnelClient(options, _configureSocket);
    }
}

