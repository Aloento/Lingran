using System.Collections.Concurrent;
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

namespace TsubasaSharp.MsQuic.Hosting;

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
    private readonly ConcurrentDictionary<MsQuicTs1Carrier, long> _carriers = new();
    private long _nextConnectionId;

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

    /// <summary>
    /// Captures one diagnostic snapshot of the native QUIC connection statistics
    /// (<see cref="MsQuicConnection.GetStatistics"/>) per live direct MsQuic carrier connection
    /// this factory created. Entries that can no longer be read, for example because the carrier
    /// was disposed, are pruned and omitted; the method never throws. Each snapshot carries the
    /// factory-assigned <see cref="MsQuicConnectionStatisticsSnapshot.ConnectionId"/>.
    /// </summary>
    public IReadOnlyList<MsQuicConnectionStatisticsSnapshot> GetConnectionStatisticsSnapshots()
    {
        if (_carriers.IsEmpty) return [];
        List<MsQuicConnectionStatisticsSnapshot> snapshots = [];
        foreach ((MsQuicTs1Carrier carrier, long connectionId) in _carriers)
        {
            if (carrier.TryGetConnectionStatistics(out MsQuicConnectionStatisticsSnapshot? snapshot))
            {
                snapshots.Add(snapshot with { ConnectionId = connectionId });
            }
            else
            {
                _carriers.TryRemove(carrier, out _);
            }
        }
        return snapshots;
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

    internal static MsQuicClientConnectionOptions CreateClientConnectionOptions(
        IPEndPoint remote,
        string serverName,
        MsQuicClientHostOptions options,
        MsQuicStrictCertificateValidator validator)
    {
        bool datagramMode = options.EnableUnreliableDatagrams;
        return new MsQuicClientConnectionOptions
        {
            RemoteEndPoint = remote,
            IdleTimeout = options.IdleTimeout,
            EnableDatagrams = datagramMode,
            ReceivedDatagramQueueCapacity = datagramMode ? options.DatagramOptions.ReceiveQueueCapacity : 1024,
            StreamReceiveWindowBytes = options.StreamReceiveWindowBytes,
            StreamReceiveBufferBytes = options.StreamReceiveBufferBytes,
            ConnectionFlowControlWindowBytes = options.ConnectionFlowControlWindowBytes,
            CongestionControlAlgorithm = options.CongestionControlAlgorithm,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = serverName,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [datagramMode ? MsQuicHostProtocol.DatagramAlpn : MsQuicHostProtocol.Alpn],
                RemoteCertificateValidationCallback = validator.Callback,
            },
        };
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

        bool datagramMode = _options.EnableUnreliableDatagrams;
        string expectedAlpn = datagramMode ? MsQuicHostProtocol.DatagramAlpnText : MsQuicHostProtocol.AlpnText;
        MsQuicClientConnectionOptions clientOptions = CreateClientConnectionOptions(remote, _serverName, _options, validator);

        MsQuicConnection? connection = null;
        MsQuicStream? stream = null;
        try
        {
            connection = await MsQuicConnection.ConnectAsync(clientOptions, operationToken).ConfigureAwait(false);
            if (!string.Equals(connection.NegotiatedApplicationProtocol.ToString(), expectedAlpn, StringComparison.Ordinal))
                throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.SecurityPolicy, "The direct MsQuic peer did not negotiate the required TS1 ALPN.");
            if (datagramMode && (!connection.IsDatagramSendEnabled ||
                connection.MaxDatagramSendSize < 64 + MsQuicHostProtocol.DatagramAdmissionTagLength))
                throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.Unavailable, "The direct MsQuic ALPN was selected, but QUIC DATAGRAM was not negotiated; refusing any downgrade to the framed stream.");
            if (connection.RemoteCertificate is null || validator.Accepted == 0)
                throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.SecurityPolicy, "The direct MsQuic peer did not satisfy strict TLS 1.3 server certificate authentication.");

            stream = await connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, operationToken).ConfigureAwait(false);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(stream, token, operationToken).ConfigureAwait(false);
            int effectiveMps = _options.MaxPacketSize;
            byte[]? datagramAdmissionTag = null;
            if (datagramMode)
            {
                int offered = Math.Min(_options.MaxPacketSize,
                    connection.MaxDatagramSendSize - MsQuicHostProtocol.DatagramAdmissionTagLength);
                if (offered < 64)
                    throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.Unavailable, "The negotiated QUIC DATAGRAM maximum is too small for a TS1 packet.");
                await MsQuicHostProtocol.WriteDatagramRequestOfferAsync(stream, offered, operationToken).ConfigureAwait(false);
                (byte response, int chosenMps, byte[] admissionTag) =
                    await MsQuicHostProtocol.ReadDatagramAdmissionResponseAsync(stream, operationToken).ConfigureAwait(false);
                if (response == MsQuicHostProtocol.Rejected)
                    throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.AuthenticationFailed, "The direct MsQuic peer rejected the bearer credential; no TS1 session was admitted.");
                if (response != MsQuicHostProtocol.Accepted || chosenMps < 64 || chosenMps > offered ||
                    chosenMps > _options.MaxPacketSize ||
                    (long)chosenMps + MsQuicHostProtocol.DatagramAdmissionTagLength > connection.MaxDatagramSendSize ||
                    admissionTag.Length != MsQuicHostProtocol.DatagramAdmissionTagLength)
                    throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.SecurityPolicy, "The direct MsQuic peer returned an invalid or unnegotiated datagram Mps.");
                int stale = MsQuicPreAdmissionDatagramDrain.DiscardBuffered(
                    connection, _options.DatagramOptions.ReceiveQueueCapacity);
                if (stale == _options.DatagramOptions.ReceiveQueueCapacity)
                {
                    throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.SecurityPolicy,
                        "The direct MsQuic peer flooded the bounded receive queue with pre-admission datagrams.");
                }
                effectiveMps = chosenMps;
                datagramAdmissionTag = admissionTag;
            }
            else
            {
                byte response = await MsQuicHostProtocol.ReadAdmissionResponseAsync(stream, operationToken).ConfigureAwait(false);
                if (response == MsQuicHostProtocol.Rejected)
                    throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.AuthenticationFailed, "The direct MsQuic peer rejected the bearer credential; no TS1 session was admitted.");
                if (response != MsQuicHostProtocol.Accepted)
                    throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.SecurityPolicy, "The direct MsQuic peer returned an invalid admission response.");
            }

            MsQuicTs1Carrier carrier = datagramMode
                ? MsQuicTs1Carrier.CreateUnreliableDatagram(connection, stream, effectiveMps,
                    Ts1CarrierSecurityEvidence.Tls13Authenticated, datagramAdmissionTag!, _options.DatagramOptions)
                : MsQuicTs1Carrier.CreateReliableStream(
                    connection, stream, _options.MaxPacketSize, Ts1CarrierSecurityEvidence.Tls13Authenticated);
            long connectionId = Interlocked.Increment(ref _nextConnectionId);
            _carriers.TryAdd(carrier, connectionId);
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
        catch (MsQuicDatagramUnavailableException exception)
        {
            await DisposeQuietlyAsync(stream, connection).ConfigureAwait(false);
            throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.Unavailable, exception.Message, exception);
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
