using System.Globalization;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using BcHashAlgorithm = Org.BouncyCastle.Tls.HashAlgorithm;

namespace Lingran.TlsPortable;

/// <summary>
/// Portable pure-C# TLS 1.3-only client and server factories over a bidirectional transport stream
/// (typically a connected <see cref="System.Net.Sockets.NetworkStream"/>). Both sides accept TLS 1.3 only,
/// require the exact configured ALPN protocol, never negotiate 0-RTT, PSK resumption or session tickets,
/// and validate the actually negotiated security parameters before returning a stream.
/// </summary>
public static class PortableTls13
{
    /// <summary>Default bounded handshake deadline used by the options classes.</summary>
    public static readonly TimeSpan DefaultHandshakeTimeout = TimeSpan.FromSeconds(10);

    /// <summary>Upper bound accepted for a handshake deadline.</summary>
    public static readonly TimeSpan MaxHandshakeTimeout = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Performs a TLS 1.3-only client handshake over an already-connected transport. The returned stream
    /// owns the TLS session, not the transport by default (see <see cref="PortableTls13ClientOptions.LeaveTransportOpen"/>).
    /// A failed, canceled or timed-out handshake disposes the transport; disposing while an operation is in
    /// flight also aborts and disposes the transport.
    /// </summary>
    public static Task<Stream> ConnectAsync(
        Stream transport,
        string targetHost,
        IReadOnlyList<X509Certificate2> trustRoots,
        string alpnProtocol,
        CancellationToken cancellationToken = default)
        => ConnectAsync(
            transport,
            new PortableTls13ClientOptions
            {
                TargetHost = targetHost,
                TrustRoots = trustRoots,
                AlpnProtocol = alpnProtocol,
            },
            cancellationToken);

    /// <summary>Client overload with an explicit handshake deadline and clock.</summary>
    public static Task<Stream> ConnectAsync(
        Stream transport,
        string targetHost,
        IReadOnlyList<X509Certificate2> trustRoots,
        string alpnProtocol,
        TimeSpan handshakeTimeout,
        TimeProvider? timeProvider,
        CancellationToken cancellationToken = default)
        => ConnectAsync(
            transport,
            new PortableTls13ClientOptions
            {
                TargetHost = targetHost,
                TrustRoots = trustRoots,
                AlpnProtocol = alpnProtocol,
                HandshakeTimeout = handshakeTimeout,
                TimeProvider = timeProvider ?? TimeProvider.System,
            },
            cancellationToken);

    /// <summary>
    /// Performs a TLS 1.3-only client handshake using explicit options. Only the roots in
    /// <see cref="PortableTls13ClientOptions.TrustRoots"/> are trusted; operating-system trust anchors are never used.
    /// </summary>
    public static async Task<Stream> ConnectAsync(
        Stream transport,
        PortableTls13ClientOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        ValidateTransport(transport);

        string targetHost = Tls13Policy.NormalizeTargetHost(options.TargetHost);
        byte[][] alpnProtocols;
        if (options.OmitApplicationProtocol
            && (!string.IsNullOrEmpty(options.AlpnProtocol) || (options.AlpnProtocols is { Count: > 0 })))
            throw new ArgumentException("OmitApplicationProtocol cannot be combined with an ALPN protocol identifier.", nameof(options));
        if (options.AlpnProtocols is { Count: > 0 } configuredProtocols)
            alpnProtocols = Tls13Policy.EncodeAlpnProtocols(configuredProtocols);
        else if (options.OmitApplicationProtocol)
            alpnProtocols = Array.Empty<byte[]>();
        else
            alpnProtocols = [Tls13Policy.EncodeAlpnProtocol(options.AlpnProtocol)];
        bool acceptNoAlpn = alpnProtocols.Length == 0 && options.OmitApplicationProtocol;
        IReadOnlyList<X509Certificate2> trustRoots = options.TrustRoots;
        if (trustRoots is null || trustRoots.Count == 0)
            throw new ArgumentException("At least one explicit trust root is required; system trust is never used.", nameof(options));
        foreach (X509Certificate2? root in trustRoots)
        {
            if (root is null)
                throw new ArgumentException("TrustRoots must not contain null entries.", nameof(options));
        }
        TimeSpan timeout = Tls13Policy.ValidateHandshakeTimeout(options.HandshakeTimeout);
        TimeProvider timeProvider = options.TimeProvider
            ?? throw new ArgumentException("TimeProvider must not be null.", nameof(options));

        var crypto = new BcTlsCrypto();
        var validator = new ServerCertificateValidator(targetHost, trustRoots, timeProvider);
        var client = new Tls13Client(crypto, targetHost, alpnProtocols, Tls13Policy.IsIpLiteral(targetHost), validator);

        return await RunHandshakeAsync(
            transport,
            timeout,
            options.LeaveTransportOpen,
            cancellationToken,
            adapter => new PortableTlsClientProtocol(adapter),
            protocol => ((TlsClientProtocol)protocol).Connect(client),
            () => client.SecurityParameters,
            securityParameters => Tls13Policy.ValidateNegotiated(securityParameters, alpnProtocols, acceptNoAlpn, isServer: false),
            getAuthenticationFailure: () => client.AuthenticationFailure)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Performs a TLS 1.3-only server handshake over an already-connected transport. The returned stream
    /// owns the TLS session, not the transport by default (see <see cref="PortableTls13ServerOptions.LeaveTransportOpen"/>).
    /// A failed, canceled or timed-out handshake disposes the transport; disposing while an operation is in
    /// flight also aborts and disposes the transport.
    /// </summary>
    public static Task<Stream> AcceptAsync(
        Stream transport,
        X509Certificate2 serverCertificate,
        string alpnProtocol,
        CancellationToken cancellationToken = default)
        => AcceptAsync(
            transport,
            new PortableTls13ServerOptions
            {
                ServerCertificate = serverCertificate,
                AlpnProtocol = alpnProtocol,
            },
            cancellationToken);

    /// <summary>Server overload with an explicit intermediate certificate chain (ordered from the leaf issuer upward).</summary>
    public static Task<Stream> AcceptAsync(
        Stream transport,
        X509Certificate2 serverCertificate,
        IReadOnlyList<X509Certificate2>? intermediateCertificates,
        string alpnProtocol,
        CancellationToken cancellationToken = default)
        => AcceptAsync(
            transport,
            new PortableTls13ServerOptions
            {
                ServerCertificate = serverCertificate,
                IntermediateCertificates = intermediateCertificates ?? Array.Empty<X509Certificate2>(),
                AlpnProtocol = alpnProtocol,
            },
            cancellationToken);

    /// <summary>Performs a TLS 1.3-only server handshake using explicit options.</summary>
    public static async Task<Stream> AcceptAsync(
        Stream transport,
        PortableTls13ServerOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        ValidateTransport(transport);

        byte[][] alpnProtocols = options.AlpnProtocols is { Count: > 0 } configuredProtocols
            ? Tls13Policy.EncodeAlpnProtocols(configuredProtocols)
            : [Tls13Policy.EncodeAlpnProtocol(options.AlpnProtocol)];
        TimeSpan timeout = Tls13Policy.ValidateHandshakeTimeout(options.HandshakeTimeout);
        X509Certificate2 serverCertificate = options.ServerCertificate
            ?? throw new ArgumentException("ServerCertificate is required.", nameof(options));

        var crypto = new BcTlsCrypto();
        ServerCredentials credentials = PrepareServerCredentials(crypto, serverCertificate, options.IntermediateCertificates);
        var server = new Tls13Server(
            crypto,
            alpnProtocols,
            options.AllowNoApplicationProtocol,
            credentials.Chain,
            credentials.PrivateKey,
            credentials.SignatureAlgorithms);

        return await RunHandshakeAsync(
            transport,
            timeout,
            options.LeaveTransportOpen,
            cancellationToken,
            adapter => new PortableTlsServerProtocol(adapter),
            protocol => ((TlsServerProtocol)protocol).Accept(server),
            () => server.SecurityParameters,
            securityParameters => Tls13Policy.ValidateNegotiated(securityParameters, alpnProtocols, options.AllowNoApplicationProtocol, isServer: true))
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Validates that a server certificate and chain can be used by the portable backend before a listener starts.
    /// Requires an exportable RSA (&gt;= 2048 bits) or ECDSA (P-256/P-384/P-521) private key and no null intermediates.
    /// Throws <see cref="ArgumentException"/> with a stable message when the key is absent, non-exportable or unsupported.
    /// </summary>
    public static void ValidateServerCredentials(
        X509Certificate2 serverCertificate,
        IReadOnlyList<X509Certificate2>? intermediateCertificates = null)
    {
        ArgumentNullException.ThrowIfNull(serverCertificate);
        _ = PrepareServerCredentials(new BcTlsCrypto(), serverCertificate, intermediateCertificates);
    }

    private static async Task<Stream> RunHandshakeAsync(
        Stream transport,
        TimeSpan timeout,
        bool leaveTransportOpen,
        CancellationToken cancellationToken,
        Func<HandshakeTransportStream, TlsProtocol> createProtocol,
        Action<TlsProtocol> performHandshake,
        Func<SecurityParameters> getSecurityParameters,
        Action<SecurityParameters> validateNegotiated,
        Func<AuthenticationException?>? getAuthenticationFailure = null)
    {
        var adapter = new HandshakeTransportStream(transport);
        TlsProtocol? protocol = null;
        using var timeoutSource = new CancellationTokenSource();
        using var handshakeSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutSource.Token);
        timeoutSource.CancelAfter(timeout);
        CancellationToken handshakeToken = handshakeSource.Token;
        adapter.BeginHandshake(handshakeToken);
        CancellationTokenRegistration abortRegistration = handshakeToken.Register(
            static state => ((HandshakeTransportStream)state!).Abort(), adapter);
        bool success = false;
        try
        {
            if (cancellationToken.IsCancellationRequested)
                throw new OperationCanceledException("The TLS 1.3 handshake was canceled.", cancellationToken);

            protocol = createProtocol(adapter);
            try
            {
                await Task.Run(() =>
                {
                    handshakeToken.ThrowIfCancellationRequested();
                    performHandshake(protocol);
                }).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                if (cancellationToken.IsCancellationRequested)
                    throw new OperationCanceledException("The TLS 1.3 handshake was canceled.", exception, cancellationToken);
                if (handshakeToken.IsCancellationRequested)
                    throw new TimeoutException($"The TLS 1.3 handshake did not complete within {FormatTimeout(timeout)}.", exception);
                if (getAuthenticationFailure?.Invoke() is { } authenticationFailure)
                    throw authenticationFailure;
                if (exception is AuthenticationException or TimeoutException or OperationCanceledException)
                    throw;
                throw new AuthenticationException($"TLS 1.3 handshake failed: {Tls13Policy.DescribeHandshakeFailure(exception)}", exception);
            }

            // Remove the cancellation callback before the adapter switches to pass-through data mode.
            abortRegistration.Dispose();
            if (cancellationToken.IsCancellationRequested)
                throw new OperationCanceledException("The TLS 1.3 handshake was canceled.", cancellationToken);
            if (handshakeToken.IsCancellationRequested)
                throw new TimeoutException($"The TLS 1.3 handshake did not complete within {FormatTimeout(timeout)}.");

            adapter.EndHandshake();
            SecurityParameters securityParameters = getSecurityParameters();
            validateNegotiated(securityParameters);
            var stream = new PortableTls13Stream(protocol, adapter, leaveTransportOpen, securityParameters);
            success = true;
            return stream;
        }
        finally
        {
            abortRegistration.Dispose();
            adapter.EndHandshake();
            if (!success)
            {
                if (protocol is not null)
                {
                    try { protocol.Close(); } catch (Exception) { }
                }
                try { adapter.Dispose(); } catch (Exception) { }
                adapter.DisposeTransport();
            }
        }
    }

    private static void ValidateTransport(Stream transport)
    {
        if (!transport.CanRead || !transport.CanWrite)
            throw new ArgumentException("Transport must be readable and writable.", nameof(transport));
    }

    private static string FormatTimeout(TimeSpan timeout)
    {
        if (timeout < TimeSpan.FromSeconds(1))
            return timeout.TotalMilliseconds.ToString("0.###", CultureInfo.InvariantCulture) + " ms";
        return timeout.TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture) + " seconds";
    }

    private static ServerCredentials PrepareServerCredentials(
        BcTlsCrypto crypto,
        X509Certificate2 leaf,
        IReadOnlyList<X509Certificate2>? intermediateCertificates)
    {
        if (!leaf.HasPrivateKey)
            throw new ArgumentException("ServerCertificate must include a private key.", nameof(leaf));

        IReadOnlyList<X509Certificate2> intermediates = intermediateCertificates ?? Array.Empty<X509Certificate2>();
        var tlsCertificates = new List<TlsCertificate>(1 + intermediates.Count);
        tlsCertificates.Add(crypto.CreateCertificate(CertificateType.X509, leaf.RawData));
        foreach (X509Certificate2? intermediate in intermediates)
        {
            if (intermediate is null)
                throw new ArgumentException("IntermediateCertificates must not contain null entries.", nameof(intermediateCertificates));
            tlsCertificates.Add(crypto.CreateCertificate(CertificateType.X509, intermediate.RawData));
        }
        // TLS 1.3 Certificate messages always carry a certificate_request_context (empty for server auth).
        var entries = new CertificateEntry[tlsCertificates.Count];
        for (int index = 0; index < entries.Length; index++)
            entries[index] = new CertificateEntry(tlsCertificates[index], null);
        var chain = new Certificate(Array.Empty<byte>(), entries);

        try
        {
            using (RSA? rsa = leaf.GetRSAPrivateKey())
            {
                if (rsa is not null)
                {
                    if (rsa.KeySize < 2048)
                        throw new ArgumentException("RSA server keys must be at least 2048 bits.", nameof(leaf));
                    AsymmetricKeyParameter rsaPrivateKey = DotNetUtilities.GetRsaKeyPair(rsa).Private;
                    bool rsaPssCertificate = string.Equals(
                        leaf.PublicKey.Oid.Value,
                        "1.2.840.113549.1.1.10",
                        StringComparison.Ordinal);
                    SignatureAndHashAlgorithm[] rsaAlgorithms = rsaPssCertificate
                        ?
                        [
                            SignatureAndHashAlgorithm.rsa_pss_pss_sha256,
                            SignatureAndHashAlgorithm.rsa_pss_pss_sha384,
                            SignatureAndHashAlgorithm.rsa_pss_pss_sha512,
                        ]
                        :
                        [
                            SignatureAndHashAlgorithm.rsa_pss_rsae_sha256,
                            SignatureAndHashAlgorithm.rsa_pss_rsae_sha384,
                            SignatureAndHashAlgorithm.rsa_pss_rsae_sha512,
                        ];
                    return new ServerCredentials(chain, rsaPrivateKey, rsaAlgorithms);
                }
            }

            using (ECDsa? ecdsa = leaf.GetECDsaPrivateKey())
            {
                if (ecdsa is null)
                    throw new ArgumentException("ServerCertificate private key must be RSA or ECDSA.", nameof(leaf));
                ECParameters parameters = ecdsa.ExportParameters(includePrivateParameters: false);
                string? curve = parameters.Curve.Oid.Value ?? parameters.Curve.Oid.FriendlyName;
                short hashAlgorithm = curve switch
                {
                    "1.2.840.10045.3.1.7" or "nistP256" or "ECDSA_P256" or "P-256" => BcHashAlgorithm.sha256,
                    "1.3.132.0.34" or "nistP384" or "ECDSA_P384" or "P-384" => BcHashAlgorithm.sha384,
                    "1.3.132.0.35" or "nistP521" or "ECDSA_P521" or "P-521" => BcHashAlgorithm.sha512,
                    _ => throw new ArgumentException("Unsupported ECDSA curve for TLS 1.3 (P-256, P-384 and P-521 are supported).", nameof(leaf)),
                };
                AsymmetricKeyParameter ecPrivateKey = DotNetUtilities.GetECDsaKeyPair(ecdsa).Private;
                SignatureAndHashAlgorithm[] ecAlgorithms =
                [
                    SignatureAndHashAlgorithm.GetInstance(hashAlgorithm, SignatureAlgorithm.ecdsa),
                ];
                return new ServerCredentials(chain, ecPrivateKey, ecAlgorithms);
            }
        }
        catch (ArgumentException)
        {
            throw;
        }
        catch (Exception exception) when (exception is CryptographicException or IOException or NotSupportedException or PlatformNotSupportedException)
        {
            throw new ArgumentException("ServerCertificate private key could not be read; it must be an exportable RSA or ECDSA private key.", nameof(leaf), exception);
        }
    }

    private sealed record ServerCredentials(
        Certificate Chain,
        AsymmetricKeyParameter PrivateKey,
        SignatureAndHashAlgorithm[] SignatureAlgorithms);
}
