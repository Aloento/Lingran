using System.Net;
using Lingran.Entry;

namespace Lingran.Mobile.Core.Tun;

/// <summary>
/// Narrow seam between the platform-neutral TUN engine and the shared <c>ClientHost</c> TUN
/// dispatch contract. Implementations must forward to the selected client host; the engine never
/// opens a socket or falls back to a direct flow when a dispatch fails.
/// </summary>
public interface IClientHostTunDispatcher
{
    /// <summary>Opens a policy-selected TCP flow for one TUN packet flow.</summary>
    ValueTask<IEntryTcpFlow> DispatchTunTcpAsync(
        IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default);

    /// <summary>Opens a policy-selected IPv4 or IPv6 UDP flow for one TUN packet flow.</summary>
    ValueTask<IEntryUdpFlow> DispatchTunUdpAsync(
        IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default);

    /// <summary>Opens a policy-selected IPv4 or IPv6 ICMP echo flow for one TUN echo request.</summary>
    ValueTask<IEntryIcmpFlow> DispatchTunIcmpAsync(
        IPEndPoint source, IPAddress destination, CancellationToken cancellationToken = default);
}

/// <summary>
/// Adapter that exposes the shared <see cref="Lingran.ClientHost.ClientHost"/> TUN dispatch methods
/// through <see cref="IClientHostTunDispatcher"/>. It owns no policy, carrier, socket, DNS resolver
/// or fallback: every call is forwarded verbatim with the caller's endpoints and cancellation token.
/// </summary>
public sealed class ClientHostTunDispatcher : IClientHostTunDispatcher
{
    private readonly Lingran.ClientHost.ClientHost _clientHost;

    public ClientHostTunDispatcher(Lingran.ClientHost.ClientHost clientHost)
    {
        ArgumentNullException.ThrowIfNull(clientHost);
        _clientHost = clientHost;
    }

    /// <summary>The wrapped shared client host.</summary>
    public Lingran.ClientHost.ClientHost ClientHost => _clientHost;

    /// <inheritdoc />
    public ValueTask<IEntryTcpFlow> DispatchTunTcpAsync(
        IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default) =>
        _clientHost.DispatchTunTcpAsync(source, destination, cancellationToken);

    /// <inheritdoc />
    public ValueTask<IEntryUdpFlow> DispatchTunUdpAsync(
        IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default) =>
        _clientHost.DispatchTunUdpAsync(source, destination, cancellationToken);

    /// <inheritdoc />
    public ValueTask<IEntryIcmpFlow> DispatchTunIcmpAsync(
        IPEndPoint source, IPAddress destination, CancellationToken cancellationToken = default) =>
        _clientHost.DispatchTunIcmpAsync(source, destination, cancellationToken);
}
