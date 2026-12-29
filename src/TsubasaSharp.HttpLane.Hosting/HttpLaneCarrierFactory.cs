using System.Security.Authentication;
using TsubasaSharp.Session;

namespace TsubasaSharp.HttpLane.Hosting;

/// <summary>
/// Creates one fresh authenticated HTTP lane per connection attempt and exposes it as a TS1 carrier. The factory
/// does not retry, replace a session, or pool connections; those policies belong to the session runtime. With no
/// supplied HttpClient, HTTPS construction enforces HTTP/2 exactly, TLS 1.3 and the platform certificate validator.
/// </summary>
public sealed class HttpLaneCarrierFactory : ITs1CarrierFactory
{
    private readonly HttpLaneClientOptions _options;
    private readonly HttpClient? _httpClient;

    /// <summary>Creates a factory from an immutable snapshot of lane options. The options must not install lane callbacks.</summary>
    /// <param name="options">Endpoint, bearer token and packet/queue sizes for each new lane.</param>
    /// <param name="httpClient">
    /// Optional caller-owned standard HttpClient. Its transport is not attestable, so HTTPS connections through it
    /// report Unknown and the production session rejects them. Prefer omitting it to use the owned TLS 1.3 stack.
    /// </param>
    public HttpLaneCarrierFactory(HttpLaneClientOptions options, HttpClient? httpClient = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.OnPacketReceived is not null || options.OnClosed is not null)
        {
            throw new ArgumentException("The carrier adapter owns lane callbacks; do not configure OnPacketReceived or OnClosed on its options.", nameof(options));
        }
        ValidateOptions(options);
        if (httpClient is not null && options.TrustRoots is not null)
        {
            throw new ArgumentException("TrustRoots apply only to the owned HTTPS transport; a caller-supplied HttpClient owns its validation settings.", nameof(options));
        }
        _httpClient = httpClient;
        _options = Copy(options);
    }

    /// <inheritdoc />
    public Ts1CarrierKind Kind => Ts1CarrierKind.T1TlsHttp2;

    /// <summary>Checks only that the factory is configured and the caller has not canceled; it sends no traffic.</summary>
    public ValueTask<bool> IsHealthyAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(true);
    }

    /// <inheritdoc />
    public async ValueTask<ITs1CarrierConnection> ConnectAsync(
        Ts1CarrierConnectContext context,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        HttpLaneCarrierConnection? connection = null;
        HttpLaneClientOptions laneOptions = Copy(_options);
        // SetCallbacks is deliberately separated into a helper so the closure captures the connection assigned
        // before any network await. Lane callbacks may fire before ConnectAsync returns headers to this method.
        laneOptions = WithCallbacks(laneOptions, () => connection!);
        connection = new HttpLaneCarrierConnection(laneOptions);

        try
        {
            HttpLaneClient lane = _httpClient is null
                ? await HttpLaneClient.ConnectAsync(laneOptions, cancellationToken).ConfigureAwait(false)
                : await HttpLaneClient.ConnectAsync(laneOptions, _httpClient, cancellationToken).ConfigureAwait(false);
            connection.Bind(lane, EvidenceFor(lane.TransportSecurity));
            return connection;
        }
        catch (HttpLaneRejectedException exception)
        {
            await connection.HandshakeFailedAsync().ConfigureAwait(false);
            throw Classify(exception);
        }
        catch (HttpRequestException exception)
        {
            await connection.HandshakeFailedAsync().ConfigureAwait(false);
            Ts1CarrierConnectFailure failure = ContainsAuthenticationFailure(exception)
                ? Ts1CarrierConnectFailure.SecurityPolicy
                : Ts1CarrierConnectFailure.Unavailable;
            throw new Ts1CarrierConnectException(failure, "The HTTP lane could not be established with the required transport security.", exception);
        }
        catch (IOException exception)
        {
            await connection.HandshakeFailedAsync().ConfigureAwait(false);
            throw new Ts1CarrierConnectException(Ts1CarrierConnectFailure.Unavailable, "The HTTP lane transport failed before an authenticated lane was established.", exception);
        }
        catch (OperationCanceledException)
        {
            await connection.HandshakeFailedAsync().ConfigureAwait(false);
            throw;
        }
        catch
        {
            // Any unexpected transport or caller-disposed-client failure must also release the pending adapter.
            await connection.HandshakeFailedAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal static Ts1CarrierSecurityEvidence EvidenceFor(HttpLaneTransportSecurity security) => security switch
    {
        // Construction evidence: the lane owns SocketsHttpHandler configured for TLS 1.3/HTTP2, with normal
        // certificate validation, and its 200 status came from that authenticated request. It is not a transcript
        // of the negotiated connection; the independent TLS 1.3 run remains a deployment gate.
        HttpLaneTransportSecurity.OwnedTls13Enforced => Ts1CarrierSecurityEvidence.Tls13Authenticated,
        // h2c is an explicitly opted-in loopback functional transport. The bearer was verified on the server
        // before the 200 headers, but there is no transport security evidence at all.
        HttpLaneTransportSecurity.PlaintextLoopbackTest => new(Ts1TransportSecurity.Unknown, Authenticated: true, UsedZeroRtt: false),
        // A supplied HttpClient can ignore certificate checks or fabricate a 200 response, so neither transport
        // nor authentication is attested here.
        _ => new(Ts1TransportSecurity.Unknown, Authenticated: false, UsedZeroRtt: false),
    };

    private static Ts1CarrierConnectException Classify(HttpLaneRejectedException exception)
    {
        Ts1CarrierConnectFailure failure = exception.StatusCode switch
        {
            401 or 403 => Ts1CarrierConnectFailure.AuthenticationFailed,
            400 or 426 => Ts1CarrierConnectFailure.SecurityPolicy,
            _ => Ts1CarrierConnectFailure.Unavailable,
        };
        return new Ts1CarrierConnectException(
            failure,
            $"The HTTP lane endpoint refused the request with status {exception.StatusCode}.");
    }

    private static bool ContainsAuthenticationFailure(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is AuthenticationException) return true;
        }
        return false;
    }

    private static void ValidateOptions(HttpLaneClientOptions options)
    {
        if (options.Endpoint is null || !options.Endpoint.IsAbsoluteUri || options.Endpoint.UserInfo.Length != 0)
        {
            throw new ArgumentException("Endpoint must be an absolute URI without embedded user information.", nameof(options));
        }
        if (options.Endpoint.Scheme == Uri.UriSchemeHttp)
        {
            if (!options.AllowInsecureLoopback || !options.Endpoint.IsLoopback)
            {
                throw new ArgumentException("Plaintext HTTP requires explicit loopback-only test configuration.", nameof(options));
            }
        }
        else if (options.Endpoint.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("Endpoint must use https (or explicit loopback http for tests).", nameof(options));
        }
        if (string.IsNullOrEmpty(options.BearerToken))
        {
            throw new ArgumentException("BearerToken is required.", nameof(options));
        }
        var codec = new Ts1FrameCodec(options.MaxPacketSize);
        if (options.TrustRoots is not null)
        {
            if (options.Endpoint.Scheme != Uri.UriSchemeHttps)
            {
                throw new ArgumentException("TrustRoots apply only to HTTPS endpoints.", nameof(options));
            }

            if (options.TrustRoots.Count is < 1 or > HttpLaneClientOptions.MaxTrustRoots)
            {
                throw new ArgumentException("TrustRoots must contain between 1 and MaxTrustRoots certificates.", nameof(options));
            }

            foreach (System.Security.Cryptography.X509Certificates.X509Certificate2? root in options.TrustRoots)
            {
                if (root is null)
                {
                    throw new ArgumentException("TrustRoots must not contain null certificates.", nameof(options));
                }
            }
        }
        if (options.OutboundQueueCapacity is < 1 or > 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "OutboundQueueCapacity must be between 1 and 1024.");
        }
        if (options.MaxWriteBatchBytes < codec.MaxPacketSize + Ts1FrameCodec.HeaderSize || options.MaxWriteBatchBytes > 16 * 1024 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxWriteBatchBytes must hold at least one encoded frame and be at most 16 MiB.");
        }
        if (options.InitialHttp2StreamWindowSize < 65_535)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "InitialHttp2StreamWindowSize must be at least 65,535 bytes.");
        }
    }

    private static HttpLaneClientOptions Copy(HttpLaneClientOptions options) => new()
    {
        Endpoint = options.Endpoint,
        BearerToken = options.BearerToken,
        MaxPacketSize = options.MaxPacketSize,
        OutboundQueueCapacity = options.OutboundQueueCapacity,
        MaxWriteBatchBytes = options.MaxWriteBatchBytes,
        InitialHttp2StreamWindowSize = options.InitialHttp2StreamWindowSize,
        AllowInsecureLoopback = options.AllowInsecureLoopback,
        TrustRoots = options.TrustRoots?.ToArray(),
        Group = options.Group,
    };

    private static HttpLaneClientOptions WithCallbacks(HttpLaneClientOptions source, Func<HttpLaneCarrierConnection> connection)
    {
        return new HttpLaneClientOptions
        {
            Endpoint = source.Endpoint,
            BearerToken = source.BearerToken,
            MaxPacketSize = source.MaxPacketSize,
            OutboundQueueCapacity = source.OutboundQueueCapacity,
            MaxWriteBatchBytes = source.MaxWriteBatchBytes,
            InitialHttp2StreamWindowSize = source.InitialHttp2StreamWindowSize,
            AllowInsecureLoopback = source.AllowInsecureLoopback,
            TrustRoots = source.TrustRoots,
            Group = source.Group,
            OnPacketReceived = (_, packet) => connection().AcceptPacket(packet),
            OnClosed = (_, closure) => connection().AcceptClosure(closure),
        };
    }
}
