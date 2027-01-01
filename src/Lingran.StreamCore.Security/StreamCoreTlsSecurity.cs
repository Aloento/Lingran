using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Lingran.Auth;

namespace Lingran.StreamCore.Security;

/// <summary>
/// TLS 1.3-only StreamCore security factories. Client and server always require TLS 1.3, ALPN
/// ts1-streamcore/1, an authenticated SslStream and an in-TLS TS1Q bearer admission exchange before
/// returning a session. No plaintext or pre-TLS credential path and no TLS 1.2/1.1 fallback exists.
/// </summary>
public static class StreamCoreTlsSecurity
{
    /// <summary>
    /// Creates a client session over an already-connected UDP socket: StreamCore cookie handshake,
    /// StreamCoreDuplexSession creation, TLS 1.3 client authentication with explicit roots/SNI/ALPN, then TS1Q admission.
    /// After argument/options validation, ownership of <paramref name="connectedUdpSocket"/> is transferred to this call;
    /// it is disposed if creation fails and when the returned session is disposed.
    /// </summary>
    public static async Task<StreamCoreTlsSession> CreateClientAsync(
        Socket connectedUdpSocket,
        StreamCoreTlsClientOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connectedUdpSocket);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        bool sessionCreated = false;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            StreamCoreSessionContext context;
            using (var streamCoreCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                streamCoreCts.CancelAfter(options.HandshakeTimeout);
                try
                {
                    context = await StreamCoreHandshake.ConnectAsync(connectedUdpSocket, options.HandshakeOptions, streamCoreCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (OperationCanceledException exception) when (streamCoreCts.IsCancellationRequested)
                {
                    throw new StreamCoreTlsException(StreamCoreTlsFailureKind.Timeout, "The StreamCore cookie handshake timed out.", exception);
                }
                catch (Exception exception)
                {
                    throw new StreamCoreTlsException(StreamCoreTlsFailureKind.StreamCoreError, "The StreamCore cookie handshake failed.", exception);
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
            StreamCoreDuplexSession session;
            try
            {
                session = new StreamCoreDuplexSession(connectedUdpSocket, context, options.ProtocolConfig);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception exception)
            {
                throw new StreamCoreTlsException(StreamCoreTlsFailureKind.StreamCoreError, "The StreamCore duplex session could not be created.", exception);
            }
            sessionCreated = true;
            return await AuthenticateAsClientAsync(session, options, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            if (!sessionCreated)
            {
                try { connectedUdpSocket.Dispose(); } catch (Exception) { }
            }
            throw;
        }
    }

    /// <summary>
    /// Creates a server session from a shared-socket demultiplexed transport and an accepted StreamCore session context:
    /// owns the transport, constructs StreamCoreDuplexSession, performs TLS 1.3 server authentication, then TS1Q admission.
    /// After argument/options validation, ownership of <paramref name="transport"/> is transferred to this call; it is disposed
    /// if creation fails and when the returned session is disposed.
    /// </summary>
    public static async Task<StreamCoreTlsSession> CreateServerAsync(
        IStreamCoreDatagramTransport transport,
        StreamCoreSessionContext context,
        StreamCoreTlsServerOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        context.Validate();
        bool transportOwnedBySession = false;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            StreamCoreDuplexSession session;
            try
            {
                session = new StreamCoreDuplexSession(transport, context, options.ProtocolConfig);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception exception)
            {
                throw new StreamCoreTlsException(StreamCoreTlsFailureKind.StreamCoreError, "The StreamCore duplex session could not be created.", exception);
            }
            transportOwnedBySession = true;
            return await AuthenticateAsServerAsync(session, options, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            if (!transportOwnedBySession)
            {
                try { await transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            throw;
        }
    }

    /// <summary>Authenticates a client over an arbitrary bidirectional stream (taking ownership of it).</summary>
    public static Task<StreamCoreTlsSession> AuthenticateAsClientAsync(
        Stream transport,
        StreamCoreTlsClientOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        return AuthenticateAsClientAsync(new OwnedStreamCarrier(transport), options, cancellationToken);
    }

    /// <summary>Authenticates a client over a carrier (taking ownership of it).</summary>
    public static Task<StreamCoreTlsSession> AuthenticateAsClientAsync(
        IStreamCoreTlsCarrier carrier,
        StreamCoreTlsClientOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        ArgumentNullException.ThrowIfNull(options);
        return AuthenticateAsClientCoreAsync(carrier, options, cancellationToken);
    }

    /// <summary>Authenticates a client over an existing StreamCoreDuplexSession (taking ownership of it).</summary>
    public static Task<StreamCoreTlsSession> AuthenticateAsClientAsync(
        StreamCoreDuplexSession session,
        StreamCoreTlsClientOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(options);
        return AuthenticateAsClientAsync(new SessionCarrier(session), options, cancellationToken);
    }

    /// <summary>Authenticates a server over an arbitrary bidirectional stream (taking ownership of it).</summary>
    public static Task<StreamCoreTlsSession> AuthenticateAsServerAsync(
        Stream transport,
        StreamCoreTlsServerOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        return AuthenticateAsServerAsync(new OwnedStreamCarrier(transport), options, cancellationToken);
    }

    /// <summary>Authenticates a server over a carrier (taking ownership of it).</summary>
    public static Task<StreamCoreTlsSession> AuthenticateAsServerAsync(
        IStreamCoreTlsCarrier carrier,
        StreamCoreTlsServerOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        ArgumentNullException.ThrowIfNull(options);
        return AuthenticateAsServerCoreAsync(carrier, options, cancellationToken);
    }

    /// <summary>Authenticates a server over an existing StreamCoreDuplexSession (taking ownership of it).</summary>
    public static Task<StreamCoreTlsSession> AuthenticateAsServerAsync(
        StreamCoreDuplexSession session,
        StreamCoreTlsServerOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(options);
        return AuthenticateAsServerAsync(new SessionCarrier(session), options, cancellationToken);
    }

    private static async Task<StreamCoreTlsSession> AuthenticateAsClientCoreAsync(
        IStreamCoreTlsCarrier carrier,
        StreamCoreTlsClientOptions options,
        CancellationToken cancellationToken)
    {
        var lifetimeCts = new CancellationTokenSource();
        SslStream? ssl = null;
        bool success = false;
        try
        {
            options.Validate();
            cancellationToken.ThrowIfCancellationRequested();
            var validator = new ServerCertificateValidator(SnapshotRoots(options.TrustRoots), options.TargetHost, options.TimeProvider);
            var observer = new TlsFlightObserver(observeClientHello: false);
            var carrierStream = new TlsCarrierStream(carrier.Stream, lifetimeCts.Token, observer);
            ssl = new SslStream(carrierStream, leaveInnerStreamOpen: true);
            var sslOptions = new SslClientAuthenticationOptions
            {
                TargetHost = options.TargetHost,
                EnabledSslProtocols = StreamCoreTlsProtocol.RequiredTlsProtocol,
                ApplicationProtocols = [StreamCoreTlsProtocol.Alpn],
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                CertificateChainPolicy = validator.CreateChainPolicy(),
                RemoteCertificateValidationCallback = validator.Validate,
                AllowRenegotiation = false,
                AllowTlsResume = false,
            };
            await AuthenticateClientTlsAsync(ssl, sslOptions, options, validator, observer, cancellationToken).ConfigureAwait(false);
            EnsureNegotiated(ssl, isServer: false);
            await RunClientAdmissionAsync(ssl, options, cancellationToken).ConfigureAwait(false);
            bool reportAuthenticationEnabled = false;
            if (carrier is SessionCarrier reportCarrier)
            {
                await NegotiateReportAuthenticationAsync(ssl, reportCarrier.Session, isClient: true, options.AdmissionTimeout, cancellationToken).ConfigureAwait(false);
                reportAuthenticationEnabled = true;
            }
            var session = new StreamCoreTlsSession(
                ssl,
                carrier,
                lifetimeCts,
                ssl.SslProtocol,
                ssl.NegotiatedApplicationProtocol,
                identity: null,
                reportAuthenticationEnabled);
            success = true;
            return session;
        }
        catch (PlatformNotSupportedException exception)
        {
            throw Tls13Platform.Unavailable("The TLS 1.3 client handshake failed.", exception);
        }
        finally
        {
            if (!success)
            {
                lifetimeCts.Cancel();
                await DisposeQuietlyAsync(ssl, carrier).ConfigureAwait(false);
                try { lifetimeCts.Dispose(); } catch (Exception) { }
            }
        }
    }

    private static async Task<StreamCoreTlsSession> AuthenticateAsServerCoreAsync(
        IStreamCoreTlsCarrier carrier,
        StreamCoreTlsServerOptions options,
        CancellationToken cancellationToken)
    {
        var lifetimeCts = new CancellationTokenSource();
        SslStream? ssl = null;
        bool success = false;
        try
        {
            options.Validate();
            cancellationToken.ThrowIfCancellationRequested();
            var observer = new TlsFlightObserver(observeClientHello: true);
            var carrierStream = new TlsCarrierStream(carrier.Stream, lifetimeCts.Token, observer);
            ssl = new SslStream(carrierStream, leaveInnerStreamOpen: true);
            var sslOptions = new SslServerAuthenticationOptions
            {
                ServerCertificate = options.ServerCertificate,
                ServerCertificateContext = options.ServerCertificateContext,
                EnabledSslProtocols = StreamCoreTlsProtocol.RequiredTlsProtocol,
                ApplicationProtocols = [StreamCoreTlsProtocol.Alpn],
                ClientCertificateRequired = false,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowRenegotiation = false,
                AllowTlsResume = false,
            };
            await AuthenticateServerTlsAsync(ssl, sslOptions, options, observer, cancellationToken).ConfigureAwait(false);
            EnsureNegotiated(ssl, isServer: true);
            BearerTokenIdentity identity = await RunServerAdmissionAsync(ssl, options, cancellationToken).ConfigureAwait(false);
            bool reportAuthenticationEnabled = false;
            if (carrier is SessionCarrier reportCarrier)
            {
                await NegotiateReportAuthenticationAsync(ssl, reportCarrier.Session, isClient: false, options.AdmissionTimeout, cancellationToken).ConfigureAwait(false);
                reportAuthenticationEnabled = true;
            }
            var session = new StreamCoreTlsSession(
                ssl,
                carrier,
                lifetimeCts,
                ssl.SslProtocol,
                ssl.NegotiatedApplicationProtocol,
                identity,
                reportAuthenticationEnabled);
            success = true;
            return session;
        }
        catch (PlatformNotSupportedException exception)
        {
            throw Tls13Platform.Unavailable("The TLS 1.3 server handshake failed.", exception);
        }
        finally
        {
            if (!success)
            {
                lifetimeCts.Cancel();
                await DisposeQuietlyAsync(ssl, carrier).ConfigureAwait(false);
                try { lifetimeCts.Dispose(); } catch (Exception) { }
            }
        }
    }

    private static async Task AuthenticateClientTlsAsync(
        SslStream ssl,
        SslClientAuthenticationOptions sslOptions,
        StreamCoreTlsClientOptions options,
        ServerCertificateValidator validator,
        TlsFlightObserver observer,
        CancellationToken cancellationToken)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(options.HandshakeTimeout);
        try
        {
            await ssl.AuthenticateAsClientAsync(sslOptions, timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception) when (timeoutCts.IsCancellationRequested)
        {
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.Timeout, "The TLS 1.3 handshake timed out.", exception);
        }
        catch (Exception exception)
        {
            if (validator.Failure is { } validatedFailure)
                throw CreateCertificateFailure(validatedFailure, options.TargetHost, exception);
            StreamCoreTlsFailureKind kind = ClassifyClientTlsFailure(exception, observer);
            if (kind == StreamCoreTlsFailureKind.Tls13Unavailable)
                throw Tls13Platform.Unavailable("The TLS 1.3 client handshake failed.", exception);
            throw new StreamCoreTlsException(kind, DescribeClientFailure(kind, options.TargetHost), exception);
        }
    }

    private static async Task AuthenticateServerTlsAsync(
        SslStream ssl,
        SslServerAuthenticationOptions sslOptions,
        StreamCoreTlsServerOptions options,
        TlsFlightObserver observer,
        CancellationToken cancellationToken)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(options.HandshakeTimeout);
        try
        {
            await ssl.AuthenticateAsServerAsync(sslOptions, timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception) when (timeoutCts.IsCancellationRequested)
        {
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.Timeout, "The TLS 1.3 server handshake timed out.", exception);
        }
        catch (Exception exception)
        {
            StreamCoreTlsFailureKind kind = ClassifyServerTlsFailure(exception, observer);
            if (kind == StreamCoreTlsFailureKind.Tls13Unavailable)
                throw Tls13Platform.Unavailable("The TLS 1.3 server handshake failed.", exception);
            if (kind == StreamCoreTlsFailureKind.AlpnMismatch)
                throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AlpnMismatch, $"The client did not offer the required ALPN protocol '{StreamCoreTlsProtocol.AlpnText}'.", exception);
            throw new StreamCoreTlsException(kind, "The TLS 1.3 server handshake failed.", exception);
        }
    }

    private static async Task RunClientAdmissionAsync(
        SslStream ssl,
        StreamCoreTlsClientOptions options,
        CancellationToken cancellationToken)
    {
        using var admissionCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        admissionCts.CancelAfter(options.AdmissionTimeout);
        try
        {
            await StreamCoreTlsAdmission.ClientAdmitAsync(ssl, options.BearerToken, admissionCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception) when (admissionCts.IsCancellationRequested)
        {
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.Timeout, "The TS1Q admission exchange timed out.", exception);
        }
        catch (StreamCoreTlsException)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException)
        {
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionTruncated, "The TS1Q admission exchange ended before a complete response arrived.", exception);
        }
    }

    private static async Task<BearerTokenIdentity> RunServerAdmissionAsync(
        SslStream ssl,
        StreamCoreTlsServerOptions options,
        CancellationToken cancellationToken)
    {
        using var admissionCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        admissionCts.CancelAfter(options.AdmissionTimeout);
        try
        {
            return await StreamCoreTlsAdmission.AcceptAsync(ssl, options.ResolveAuthenticator(), admissionCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception) when (admissionCts.IsCancellationRequested)
        {
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.Timeout, "The TS1Q admission exchange timed out.", exception);
        }
        catch (StreamCoreTlsException)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException)
        {
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionTruncated, "The TS1Q admission exchange ended before admission completed.", exception);
        }
    }

    private static readonly byte[] ReportAuthLabel = Encoding.ASCII.GetBytes("ts1-streamcore/report-auth/v1");

    /// <summary>
    /// Post-TLS, post-TS1Q control-plane key exchange over the already authenticated TLS stream. The client sends a
    /// fresh 32-byte nonce C then reads server nonce S; the server reads C then sends S. The 32-byte REPORT HMAC key
    /// is SHA-256(label || C || S || sessionId) and is enabled on the underlying StreamCore session on both sides.
    /// Writes and reads are sequential (client write->read, server read->write) so no full-duplex TLS deadlock occurs.
    /// </summary>
    private static async Task NegotiateReportAuthenticationAsync(
        SslStream ssl,
        StreamCoreDuplexSession session,
        bool isClient,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        using var exchangeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        exchangeCts.CancelAfter(timeout);
        byte[] key;
        try
        {
            if (isClient)
            {
                byte[] clientNonce = RandomNumberGenerator.GetBytes(StreamCoreWire.ReportAuthKeyBytes);
                byte[]? serverNonce = null;
                try
                {
                    await ssl.WriteAsync(clientNonce, exchangeCts.Token).ConfigureAwait(false);
                    await ssl.FlushAsync(exchangeCts.Token).ConfigureAwait(false);
                    serverNonce = await ReadExactControlAsync(ssl, StreamCoreWire.ReportAuthKeyBytes, exchangeCts.Token).ConfigureAwait(false);
                    key = DeriveReportAuthenticationKey(session.SessionId, clientNonce, serverNonce);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(clientNonce);
                    if (serverNonce is not null) CryptographicOperations.ZeroMemory(serverNonce);
                }
            }
            else
            {
                byte[] clientNonce = await ReadExactControlAsync(ssl, StreamCoreWire.ReportAuthKeyBytes, exchangeCts.Token).ConfigureAwait(false);
                byte[] serverNonce = RandomNumberGenerator.GetBytes(StreamCoreWire.ReportAuthKeyBytes);
                try
                {
                    key = DeriveReportAuthenticationKey(session.SessionId, clientNonce, serverNonce);
                    await ssl.WriteAsync(serverNonce, exchangeCts.Token).ConfigureAwait(false);
                    await ssl.FlushAsync(exchangeCts.Token).ConfigureAwait(false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(clientNonce);
                    CryptographicOperations.ZeroMemory(serverNonce);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception) when (exchangeCts.IsCancellationRequested)
        {
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.Timeout, "The post-TLS control-plane authentication exchange timed out.", exception);
        }
        catch (StreamCoreTlsException)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException)
        {
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.ControlAuthenticationFailed, "The post-TLS control-plane authentication exchange ended before a complete nonce arrived.", exception);
        }
        try
        {
            session.EnableReportAuthentication(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static byte[] DeriveReportAuthenticationKey(StreamCoreSessionId sessionId, ReadOnlySpan<byte> clientNonce, ReadOnlySpan<byte> serverNonce)
    {
        Span<byte> transcript = stackalloc byte[ReportAuthLabel.Length + 32 + 32 + StreamCoreWire.SessionIdBytes];
        ReportAuthLabel.AsSpan().CopyTo(transcript);
        clientNonce.CopyTo(transcript.Slice(ReportAuthLabel.Length));
        serverNonce.CopyTo(transcript.Slice(ReportAuthLabel.Length + 32));
        sessionId.WriteTo(transcript.Slice(ReportAuthLabel.Length + 64));
        return SHA256.HashData(transcript);
    }

    private static async Task<byte[]> ReadExactControlAsync(Stream stream, int count, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, count - offset), cancellationToken).ConfigureAwait(false);
            if (read <= 0)
                throw new StreamCoreTlsException(StreamCoreTlsFailureKind.ControlAuthenticationFailed, "The post-TLS control-plane nonce exchange was truncated.");
            offset += read;
        }
        return buffer;
    }

    private static StreamCoreTlsFailureKind ClassifyClientTlsFailure(Exception exception, TlsFlightObserver observer)
    {
        if (exception is PlatformNotSupportedException || Tls13Platform.Contains<PlatformNotSupportedException>(exception))
            return StreamCoreTlsFailureKind.Tls13Unavailable;
        if (observer.LastAlert == 120)
            return StreamCoreTlsFailureKind.AlpnMismatch;
        if (observer.LastAlert == 70)
            return StreamCoreTlsFailureKind.Tls13Unavailable;
        if (observer.ServerHelloSeen && observer.ServerSelectedVersion is ushort selected && selected != 0x0304)
            return StreamCoreTlsFailureKind.Tls13Unavailable;
        if (Tls13Platform.IsWindowsWithoutTls13 && Tls13Platform.IsAlgorithmMismatch(exception))
            return StreamCoreTlsFailureKind.Tls13Unavailable;
        return StreamCoreTlsFailureKind.TlsHandshakeFailed;
    }

    private static StreamCoreTlsFailureKind ClassifyServerTlsFailure(Exception exception, TlsFlightObserver observer)
    {
        if (exception is PlatformNotSupportedException || Tls13Platform.Contains<PlatformNotSupportedException>(exception))
            return StreamCoreTlsFailureKind.Tls13Unavailable;
        if (observer.ClientHelloSeen)
        {
            if (!observer.ClientOffersTls13)
                return StreamCoreTlsFailureKind.Tls13Unavailable;
            if (!observer.ClientOffersRequiredAlpn)
                return StreamCoreTlsFailureKind.AlpnMismatch;
        }
        if (observer.LastAlert == 70)
            return StreamCoreTlsFailureKind.Tls13Unavailable;
        if (observer.LastAlert == 120)
            return StreamCoreTlsFailureKind.AlpnMismatch;
        if (Tls13Platform.IsWindowsWithoutTls13 && Tls13Platform.IsAlgorithmMismatch(exception))
            return StreamCoreTlsFailureKind.Tls13Unavailable;
        return StreamCoreTlsFailureKind.TlsHandshakeFailed;
    }

    private static string DescribeClientFailure(StreamCoreTlsFailureKind kind, string targetHost)
    {
        return kind switch
        {
            StreamCoreTlsFailureKind.AlpnMismatch => $"The server did not negotiate the required ALPN protocol '{StreamCoreTlsProtocol.AlpnText}'.",
            StreamCoreTlsFailureKind.HostnameMismatch => $"The server certificate does not match the required host '{targetHost}'.",
            StreamCoreTlsFailureKind.CertificateUntrusted => "The server certificate chain is not trusted by the configured explicit trust roots.",
            StreamCoreTlsFailureKind.CertificateInvalid => "The server certificate is not valid for serverAuth or is expired/not yet valid.",
            _ => "The TLS 1.3 client handshake failed.",
        };
    }

    private static StreamCoreTlsException CreateCertificateFailure(StreamCoreTlsFailureKind kind, string targetHost, Exception exception)
    {
        string message = kind switch
        {
            StreamCoreTlsFailureKind.HostnameMismatch => $"The server certificate does not match the required host '{targetHost}'.",
            StreamCoreTlsFailureKind.CertificateUntrusted => "The server certificate chain is not trusted by the configured explicit trust roots.",
            StreamCoreTlsFailureKind.CertificateInvalid => "The server certificate is not valid for serverAuth or is expired/not yet valid.",
            _ => "The server certificate was rejected.",
        };
        return new StreamCoreTlsException(kind, message, exception);
    }

    private static void EnsureNegotiated(SslStream ssl, bool isServer)
    {
        if (ssl.SslProtocol != SslProtocols.Tls13)
        {
            throw Tls13Platform.Unavailable(
                $"The {(isServer ? "server" : "client")} requires TLS 1.3, but the peer negotiated {ssl.SslProtocol}.",
                innerException: null);
        }
        if (!ssl.NegotiatedApplicationProtocol.Equals(StreamCoreTlsProtocol.Alpn))
        {
            string negotiated = ssl.NegotiatedApplicationProtocol.Protocol.IsEmpty
                ? "<none>"
                : ssl.NegotiatedApplicationProtocol.ToString();
            throw new StreamCoreTlsException(
                StreamCoreTlsFailureKind.AlpnMismatch,
                $"The peer did not negotiate the required ALPN protocol '{StreamCoreTlsProtocol.AlpnText}' (negotiated '{negotiated}').");
        }
    }

    private static X509Certificate2[] SnapshotRoots(X509Certificate2Collection roots)
        => roots.Cast<X509Certificate2>().ToArray();

    private static async ValueTask DisposeQuietlyAsync(SslStream? ssl, IStreamCoreTlsCarrier carrier)
    {
        if (ssl is not null)
        {
            try { await ssl.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { ssl.Dispose(); } catch (Exception) { }
        }
        try { await carrier.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private sealed class OwnedStreamCarrier : IStreamCoreTlsCarrier
    {
        private readonly Stream _stream;

        internal OwnedStreamCarrier(Stream stream) => _stream = stream;

        public Stream Stream => _stream;

        public Task CompleteWritingAsync(CancellationToken cancellationToken = default) => _stream.FlushAsync(cancellationToken);

        public ValueTask DisposeAsync() => _stream.DisposeAsync();
    }

    private sealed class SessionCarrier : IStreamCoreTlsCarrier
    {
        private readonly StreamCoreDuplexSession _session;

        internal SessionCarrier(StreamCoreDuplexSession session)
        {
            _session = session;
            Stream = session.Stream;
        }

        public Stream Stream { get; }
        internal StreamCoreDuplexSession Session => _session;

        public Task CompleteWritingAsync(CancellationToken cancellationToken = default) => _session.CompleteWritingAsync(cancellationToken);

        public ValueTask DisposeAsync() => _session.DisposeAsync();
    }
}
