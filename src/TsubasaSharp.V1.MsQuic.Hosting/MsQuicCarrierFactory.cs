using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Nodes;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.V1.MsQuic.Hosting;

/// <summary>
/// One-node direct MsQuic carrier factory owned by the client host composition. It resolves
/// the node endpoint at connect time, negotiates TLS 1.3 with strict root and hostname checks,
/// exchanges the bounded bearer admission preamble, and returns a framed QUIC stream carrier.
/// It never falls back to HTTP/2, HTTP/3, plaintext, or a different MsQuic runtime.
/// </summary>
public sealed class MsQuicCarrierFactory : ITs1CarrierFactory
{
    private readonly ClientHostNode _node;
    private readonly string _serverName;
    private readonly Ts1Credential _credential;
    private readonly X509Certificate2[] _trustRoots;
    private readonly MsQuicClientHostOptions _options;
    private readonly TimeProvider _timeProvider;

    internal MsQuicCarrierFactory(ClientHostNode node, string serverName, Ts1Credential credential, X509Certificate2[] trustRoots, MsQuicClientHostOptions options)
    {
        _node = node;
        _serverName = serverName;
        _credential = credential;
        _trustRoots = trustRoots;
        _options = options;
        _timeProvider = options.TimeProvider;
    }

    /// <summary>The node id this factory is bound to.</summary>
    public string NodeId => _node.Id;

    /// <inheritdoc />
    public Ts1CarrierKind Kind => Ts1CarrierKind.QuicNative;

    /// <inheritdoc />
    public ValueTask<bool> IsHealthyAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(!_credential.IsDisposed && !_credential.IsExpired(_timeProvider.GetUtcNow()));
    }

    /// <inheritdoc />
    public async ValueTask<ITs1CarrierConnection> ConnectAsync(Ts1CarrierConnectContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        MsQuicHostRuntime.EnsureSupported();

        string token;
        try
        {
            token = _credential.RevealToken();
        }
        catch (ObjectDisposedException exception)
        {
            throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.AuthenticationFailed, "The bound direct MsQuic client credential is no longer available.", exception);
        }

        IPAddress[] addresses;
        try
        {
            addresses = await ResolveAddressesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is SocketException or ArgumentException)
        {
            throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.Unavailable, "The direct MsQuic endpoint could not be resolved.", exception);
        }
        if (addresses.Length == 0)
            throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.Unavailable, "The direct MsQuic endpoint resolved to no usable address.");

        Ts1CarrierConnectException? lastFailure = null;
        foreach (IPAddress address in addresses)
        {
            try
            {
                return await ConnectAddressAsync(new IPEndPoint(address, _node.Endpoint.Port), token, cancellationToken).ConfigureAwait(false);
            }
            catch (Ts1CarrierConnectException exception) when (!exception.IsFatal)
            {
                lastFailure = exception;
            }
        }

        throw lastFailure ?? new Ts1CarrierConnectException(Ts1CarrierConnectFailure.Unavailable, "The direct MsQuic endpoint could not be reached.");
    }

    private async ValueTask<IPAddress[]> ResolveAddressesAsync(CancellationToken cancellationToken)
    {
        string host = _node.Endpoint.DnsSafeHost;
        if (IPAddress.TryParse(host, out IPAddress? literal)) return [literal];
        return await System.Net.Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<ITs1CarrierConnection> ConnectAddressAsync(IPEndPoint remote, string token, CancellationToken cancellationToken)
    {
        var validator = new MsQuicStrictCertificateValidator(_trustRoots, _serverName, _timeProvider);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.HandshakeTimeout);
        CancellationToken operationToken = timeout.Token;

        var clientOptions = new MsQuicClientConnectionOptions
        {
            RemoteEndPoint = remote,
            IdleTimeout = _options.IdleTimeout,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = _serverName,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [MsQuicHostProtocol.Alpn],
                RemoteCertificateValidationCallback = validator.Callback,
            },
        };

        MsQuicConnection? connection = null;
        MsQuicStream? stream = null;
        try
        {
            connection = await MsQuicConnection.ConnectAsync(clientOptions, operationToken).ConfigureAwait(false);
            if (!string.Equals(connection.NegotiatedApplicationProtocol.ToString(), MsQuicHostProtocol.AlpnText, StringComparison.Ordinal))
                throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.SecurityPolicy, "The direct MsQuic peer did not negotiate the required TS1 ALPN.");
            if (connection.RemoteCertificate is null || validator.Accepted == 0)
                throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.SecurityPolicy, "The direct MsQuic peer did not satisfy strict TLS 1.3 server certificate authentication.");

            stream = await connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, operationToken).ConfigureAwait(false);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(stream, token, operationToken).ConfigureAwait(false);
            byte response = await MsQuicHostProtocol.ReadAdmissionResponseAsync(stream, operationToken).ConfigureAwait(false);
            if (response == MsQuicHostProtocol.Rejected)
                throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.AuthenticationFailed, "The direct MsQuic peer rejected the bearer credential; no TS1 session was admitted.");
            if (response != MsQuicHostProtocol.Accepted)
                throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.SecurityPolicy, "The direct MsQuic peer returned an invalid admission response.");

            MsQuicTs1Carrier carrier = MsQuicTs1Carrier.CreateReliableStream(
                connection, stream, _options.MaxPacketSize, Ts1CarrierSecurityEvidence.Tls13Authenticated);
            return new MsQuicHostConnection(carrier);
        }
        catch (Ts1CarrierConnectException)
        {
            await DisposeQuietlyAsync(stream, connection).ConfigureAwait(false);
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await DisposeQuietlyAsync(stream, connection).ConfigureAwait(false);
            throw;
        }
        catch (OperationCanceledException exception)
        {
            await DisposeQuietlyAsync(stream, connection).ConfigureAwait(false);
            throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.Unavailable, "The direct MsQuic connection handshake timed out.", exception);
        }
        catch (MsQuicException exception) when (validator.Calls > 0 && validator.Accepted == 0)
        {
            await DisposeQuietlyAsync(stream, connection).ConfigureAwait(false);
            throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.SecurityPolicy, "The direct MsQuic peer failed strict TLS 1.3 server certificate validation.", exception);
        }
        catch (MsQuicHostProtocolException exception)
        {
            await DisposeQuietlyAsync(stream, connection).ConfigureAwait(false);
            throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.SecurityPolicy, exception.Message, exception);
        }
        catch (Exception exception) when (exception is MsQuicException or IOException or SocketException)
        {
            await DisposeQuietlyAsync(stream, connection).ConfigureAwait(false);
            throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.Unavailable, "The direct MsQuic carrier connection failed: " + exception.Message, exception);
        }
        catch
        {
            await DisposeQuietlyAsync(stream, connection).ConfigureAwait(false);
            throw;
        }
    }

    private static async ValueTask DisposeQuietlyAsync(MsQuicStream? stream, MsQuicConnection? connection)
    {
        if (stream is not null)
        {
            try { await stream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (connection is not null)
        {
            try { await connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    /// <inheritdoc />
    public override string ToString() => $"MsQuicCarrierFactory {{ NodeId = {NodeId}, Credential = [redacted] }}";
}