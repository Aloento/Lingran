using System.Net;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore.Security;

namespace Lingran.FastTcp.Raw;

/// <summary>One authenticated raw-carrier session: TLS 1.3 + admission over a StreamCore session on appearance transport.</summary>
public sealed record FastTcpRawTlsClientSession(
    StreamCoreTlsSession Session, FastTcpAppearanceSessionTransport AppearanceTransport) : IAsyncDisposable
{
    public Stream Stream => Session.Stream;
    public IPEndPoint LocalEndPoint => AppearanceTransport.LocalEndPoint;
    public IPEndPoint RemoteEndPoint => AppearanceTransport.RemoteEndPoint;
    public ValueTask DisposeAsync() => Session.DisposeAsync();
}

/// <summary>One server-side authenticated raw-listener session.</summary>
public sealed record FastTcpRawTlsServerSession(
    StreamCoreTlsSession Session, FastTcpAppearanceSessionTransport AppearanceTransport,
    IPEndPoint RemoteEndPoint, IPEndPoint LocalEndPoint) : IAsyncDisposable
{
    public Stream Stream => Session.Stream;
    public ValueTask DisposeAsync() => Session.DisposeAsync();
}

/// <summary>
/// TLS 1.3/admission composition for raw FastTCP carriers. Lives in Lingran.StreamCore.Security so the FastTcp
/// appearance/raw layer does not depend on Auth or the TLS stack (Auth references FastTcp).
/// </summary>
public static class FastTcpRawTlsExtensions
{
    /// <summary>
    /// Opens an appearance transport and completes the StreamCore cookie handshake, TLS 1.3 authentication and StreamCore admission
    /// admission. When record look is enabled the caller must supply a ProtocolConfig sized through
    /// <see cref="FastTcpAppearanceClientOptions.CreateSessionProtocolConfig"/>; an oversized symbol budget is rejected
    /// before any SYN is emitted.
    /// </summary>
    public static async Task<FastTcpRawTlsClientSession> ConnectTlsAsync(this FastTcpRawCarrier carrier,
        StreamCoreTlsClientOptions tlsOptions, ushort localPort = 0, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        ArgumentNullException.ThrowIfNull(tlsOptions);
        if (carrier.Options.EnableTlsRecordLook)
        {
            if (tlsOptions.ProtocolConfig is null)
                throw new ArgumentException("StreamCoreTlsClientOptions.ProtocolConfig is required when the TLS record look is enabled; build it with CreateSessionProtocolConfig so it fits the MTU geometry.", nameof(tlsOptions));
            FastTcpStreamCoreGeometry.ValidateForRecordLook(tlsOptions.ProtocolConfig,
                carrier.Options.LocalAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6,
                carrier.Options.EnableTcpTimestamps, carrier.Options.MtuBytes);
        }
        FastTcpAppearanceSessionTransport transport = await carrier.ConnectAsync(localPort, cancellationToken).ConfigureAwait(false);
        StreamCoreTlsSession session;
        try
        {
            session = await StreamCoreTlsSecurity.CreateClientAsync(transport, tlsOptions, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            try { await transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            throw;
        }
        return new FastTcpRawTlsClientSession(session, transport);
    }

    /// <summary>
    /// Accepts the next StreamCore session and completes TLS 1.3 server authentication and StreamCore bearer admission.
    /// With TLS record look enabled the supplied ProtocolConfig is geometry-checked; a missing or oversized config is
    /// rejected before the transport is consumed. Ownership of accepted transports is transferred to the TLS session.
    /// </summary>
    public static async Task<FastTcpRawTlsServerSession> AcceptTlsAsync(this FastTcpRawListener listener,
        StreamCoreTlsServerOptions tlsOptions, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        ArgumentNullException.ThrowIfNull(tlsOptions);
        if (listener.Options.EnableTlsRecordLook)
        {
            if (tlsOptions.ProtocolConfig is null)
                throw new ArgumentException("StreamCoreTlsServerOptions.ProtocolConfig is required when the TLS record look is enabled; build it with CreateSessionProtocolConfig so it fits the MTU geometry.", nameof(tlsOptions));
            FastTcpStreamCoreGeometry.ValidateForRecordLook(tlsOptions.ProtocolConfig,
                listener.Options.ListenEndPoint.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6,
                listener.Options.EnableTcpTimestamps, listener.Options.MtuBytes);
        }
        FastTcpStreamCoreAcceptedSession accepted = await listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
        StreamCoreTlsSession session;
        try
        {
            session = await StreamCoreTlsSecurity.CreateServerAsync(accepted.Transport, accepted.Context, tlsOptions, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            try { await accepted.Transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            throw;
        }
        return new FastTcpRawTlsServerSession(session, accepted.Transport, accepted.RemoteEndPoint, accepted.LocalEndPoint);
    }
}
