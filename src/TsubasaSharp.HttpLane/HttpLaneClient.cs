using System.Buffers;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;

namespace TsubasaSharp.HttpLane;

/// <summary>
/// A client lane over a standard <see cref="HttpClient"/> HTTP/2 request stream. <see cref="ConnectAsync(HttpLaneClientOptions, HttpClient?, CancellationToken)"/>
/// returns only after an HTTP/2 2xx response with <c>application/octet-stream</c> has been validated, so no T1 frame
/// can be queued before the authenticated response. The request body waits on a bounded channel; response frames are
/// decoded incrementally and delivered on callbacks registered in <see cref="HttpLaneClientOptions"/> before connect.
/// The default transport requires HTTPS with TLS 1.3 and the platform certificate validator; plaintext is only
/// allowed with the explicit loopback test option. No custom encryption or certificate bypass is implemented.
/// </summary>
public sealed class HttpLaneClient
{
    private readonly Ts1FrameCodec _codec;
    private readonly Channel<PooledFrame> _outbound;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationTokenSource _requestCts = new();
    private readonly TaskCompletionSource<HttpLaneClosure> _closedTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Action<HttpLaneClient, ReadOnlyMemory<byte>>? _onPacketReceived;
    private readonly Action<HttpLaneClient, HttpLaneClosure>? _onClosed;
    private readonly HttpLaneTransportSecurity _transportSecurity;
    private X509Certificate2[]? _ownedTrustRoots;
    private HttpClient? _ownedHttpClient;
    private HttpRequestMessage? _request;
    private HttpResponseMessage? _response;
    private HttpLaneRequestContent? _content;
    private Task? _readLoop;
    private Exception? _serializeFailure;
    private int _closed;
    private int _sendClosed;
    private int _abortRequested;
    private int _disposeRequested;
    private HttpLaneClosure? _closure;

    private HttpLaneClient(
        HttpLaneClientOptions options,
        Ts1FrameCodec codec,
        HttpClient httpClient,
        HttpClient? ownedHttpClient,
        X509Certificate2[]? ownedTrustRoots)
    {
        _codec = codec;
        _ownedHttpClient = ownedHttpClient;
        _ownedTrustRoots = ownedTrustRoots;
        _transportSecurity = ResolveTransportSecurity(options, ownedHttpClient is not null);
        _onPacketReceived = options.OnPacketReceived;
        _onClosed = options.OnClosed;
        _outbound = Channel.CreateBounded<PooledFrame>(new BoundedChannelOptions(options.OutboundQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
    }

    /// <summary>True until the lane has completed its final cleanup and notified its close callback.</summary>
    public bool IsOpen => Volatile.Read(ref _closed) == 0;

    /// <summary>The final closure after the lane has closed; otherwise null.</summary>
    public HttpLaneClosure? Closure => Volatile.Read(ref _closure);

    /// <summary>
    /// How this lane's HTTP transport was constructed. Production routing must accept only
    /// <see cref="HttpLaneTransportSecurity.OwnedTls13Enforced"/> for HTTPS, together with the server's authenticated
    /// TLS 1.3 guard; a caller-supplied client and plaintext loopback are not verified TLS 1.3 evidence.
    /// </summary>
    public HttpLaneTransportSecurity TransportSecurity => _transportSecurity;

    /// <summary>Raised for each complete, valid response TS1 packet. For early packets, use the options callback instead.</summary>
    /// <remarks>The payload is a borrowed view valid only during the callback; copy it to retain it.</remarks>
    public event Action<HttpLaneClient, ReadOnlyMemory<byte>>? PacketReceived;

    /// <summary>Raised exactly once when the lane closes. For an immediate close, use the options callback instead.</summary>
    public event Action<HttpLaneClient, HttpLaneClosure>? Closed;

    /// <summary>
    /// Opens an authenticated HTTP/2 lane using a dedicated standard <see cref="HttpClient"/> configured for exactly
    /// one HTTP/2 connection, HTTPS with TLS 1.3, no redirects/decompression/cookies, and no overall timeout.
    /// </summary>
    public static ValueTask<HttpLaneClient> ConnectAsync(HttpLaneClientOptions options, CancellationToken cancellationToken = default)
    {
        return ConnectAsync(options, httpClient: null, cancellationToken);
    }

    /// <summary>
    /// Opens a lane using <paramref name="httpClient"/> when supplied; the caller owns and disposes that client and is
    /// responsible for its HTTP/2, TLS certificate validation, redirect, decompression, and timeout settings. When
    /// null, a dedicated hardened client is created and disposed with the lane. A shared client with multiplexing
    /// must not open concurrent lanes on one connection: the v0 server allows only one lane per H2 connection.
    /// </summary>
    public static async ValueTask<HttpLaneClient> ConnectAsync(HttpLaneClientOptions options, HttpClient? httpClient, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        var codec = new Ts1FrameCodec(options.MaxPacketSize);
        HttpClient? owned = null;
        X509Certificate2[]? ownedTrustRoots = null;
        if (httpClient is null)
        {
            owned = CreateDefaultHttpClient(options.InitialHttp2StreamWindowSize, options.TrustRoots, out ownedTrustRoots);
            httpClient = owned;
        }
        else if (options.TrustRoots is not null)
        {
            throw new ArgumentException("TrustRoots apply only to the owned HTTPS transport; a caller-supplied HttpClient owns its validation settings.", nameof(options));
        }

        var lane = new HttpLaneClient(options, codec, httpClient, owned, ownedTrustRoots);
        try
        {
            var content = new HttpLaneRequestContent(lane._outbound.Reader, options.MaxWriteBatchBytes, lane.OnSerializeFailed);
            var request = new HttpRequestMessage(HttpMethod.Post, options.Endpoint)
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = content,
            };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", options.BearerToken);
            request.Headers.Accept.ParseAdd("application/octet-stream");
            if (options.Group is { } group)
            {
                request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.GroupIdHeader, group.GroupId);
                request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.CapabilityHeader, group.Capability);
                request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.LaneIndexHeader, group.LaneIndex.ToString(System.Globalization.CultureInfo.InvariantCulture));
                request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.LaneCountHeader, group.LaneCount.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            lane._request = request;
            lane._content = content;

            HttpResponseMessage response;
            using (cancellationToken.Register(static state => ((CancellationTokenSource)state!).Cancel(), lane._requestCts))
            {
                response = await httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, lane._requestCts.Token).ConfigureAwait(false);
            }

            lane._response = response;
            string? mediaType = response.Content.Headers.ContentType?.MediaType;
            bool accepted = response.IsSuccessStatusCode
                && response.Version.Major == 2
                && string.Equals(mediaType, "application/octet-stream", StringComparison.OrdinalIgnoreCase);
            if (!accepted)
            {
                throw new HttpLaneRejectedException((int)response.StatusCode, mediaType, "The endpoint did not return an authenticated HTTP/2 2xx application/octet-stream lane (or returned a non-2xx status).");
            }

            Stream stream = await response.Content.ReadAsStreamAsync(lane._lifetimeCts.Token).ConfigureAwait(false);
            lane._readLoop = lane.ReadLoopAsync(stream);
            return lane;
        }
        catch
        {
            lane.AbandonHandshake();
            throw;
        }
    }

    /// <summary>
    /// Encodes one TS1 packet as a <c>TS1_PACKET</c> request frame and queues it. The queue is bounded; this method
    /// waits for room, providing backpressure. Canceling the token cancels only this enqueue attempt.
    /// </summary>
    public async ValueTask SendPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        ThrowIfSendClosed();
        PooledFrame frame = _codec.EncodePacketPooled(packet.Span);
        bool queued = false;
        try
        {
            ThrowIfSendClosed();
            await _outbound.Writer.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
            queued = true;
        }
        catch (ChannelClosedException exception)
        {
            throw new HttpLaneClosedException(Closure?.Reason, "The lane send direction is closed.", exception);
        }
        finally
        {
            if (!queued)
            {
                frame.Return();
            }
        }
    }

    /// <summary>
    /// Half-closes the request body by completing the outbound frame sequence without canceling response reads.
    /// Further sends fail; the lane closes normally once the peer ends its valid response frame sequence.
    /// </summary>
    public void CompleteSending()
    {
        if (Interlocked.Exchange(ref _sendClosed, 1) == 0)
        {
            _outbound.Writer.TryComplete();
        }
    }

    /// <summary>Half-closes the request body and waits for the lane's close callback and final outcome.</summary>
    public async ValueTask<HttpLaneClosure> CloseAsync(CancellationToken cancellationToken = default)
    {
        CompleteSending();
        return await WaitForClosedAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Waits for the lane to finish closing and returns its final outcome.</summary>
    public Task<HttpLaneClosure> WaitForClosedAsync(CancellationToken cancellationToken = default)
    {
        return _closedTcs.Task.WaitAsync(cancellationToken);
    }

    /// <summary>Aborts the active HTTP/2 lane locally; the close reason is LocalAbort.</summary>
    public void Abort()
    {
        if (Volatile.Read(ref _closed) != 0)
        {
            return;
        }

        Interlocked.Exchange(ref _abortRequested, 1);
        CancelTransport();
    }

    /// <summary>Stops and releases the lane. Disposing an open lane reports Disposed; a supplied HttpClient is not owned.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Volatile.Read(ref _closed) != 0)
        {
            if (_readLoop is not null)
            {
                await _readLoop.ConfigureAwait(false);
            }

            return;
        }

        Interlocked.Exchange(ref _disposeRequested, 1);
        CancelTransport();
        if (_readLoop is not null)
        {
            await _readLoop.ConfigureAwait(false);
        }
        else
        {
            FinalizeLane(HttpLaneCloseReason.Disposed, null);
        }
    }

    private static HttpClient CreateDefaultHttpClient(
        int initialHttp2StreamWindowSize,
        IReadOnlyList<X509Certificate2>? trustRoots,
        out X509Certificate2[]? ownedTrustRoots)
    {
        SocketsHttpHandler handler = CreateDefaultHttpHandler(initialHttp2StreamWindowSize, trustRoots, out ownedTrustRoots);
        try
        {
            var client = new HttpClient(handler, disposeHandler: true)
            {
                Timeout = Timeout.InfiniteTimeSpan,
            };
            return client;
        }
        catch
        {
            handler.Dispose();
            ReleaseTrustRoots(ownedTrustRoots);
            ownedTrustRoots = null;
            throw;
        }
    }

    internal static SocketsHttpHandler CreateDefaultHttpHandler(
        int initialHttp2StreamWindowSize,
        IReadOnlyList<X509Certificate2>? trustRoots,
        out X509Certificate2[]? ownedTrustRoots)
    {
        ownedTrustRoots = null;
        var sslOptions = new SslClientAuthenticationOptions
        {
            EnabledSslProtocols = SslProtocols.Tls13,
        };
        X509Certificate2[]? roots = null;
        if (trustRoots is not null)
        {
            roots = new X509Certificate2[trustRoots.Count];
            try
            {
                for (int index = 0; index < roots.Length; index++)
                {
                    roots[index] = new X509Certificate2(trustRoots[index]);
                }

                var policy = new X509ChainPolicy
                {
                    TrustMode = X509ChainTrustMode.CustomRootTrust,
                    RevocationMode = X509RevocationMode.NoCheck,
                };
                policy.CustomTrustStore.AddRange(roots);
                sslOptions.CertificateChainPolicy = policy;
            }
            catch
            {
                foreach (X509Certificate2? root in roots)
                {
                    root?.Dispose();
                }

                throw;
            }
        }

        SocketsHttpHandler? handler = null;
        try
        {
            handler = new SocketsHttpHandler
            {
                EnableMultipleHttp2Connections = false,
                AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.None,
                UseCookies = false,
                SslOptions = sslOptions,
                InitialHttp2StreamWindowSize = initialHttp2StreamWindowSize,
            };
            ownedTrustRoots = roots;
            return handler;
        }
        catch
        {
            handler?.Dispose();
            ReleaseTrustRoots(roots);
            throw;
        }
    }

    private static void ReleaseTrustRoots(X509Certificate2[]? roots)
    {
        if (roots is null)
        {
            return;
        }

        foreach (X509Certificate2 root in roots)
        {
            root.Dispose();
        }
    }

    internal static HttpLaneTransportSecurity ResolveTransportSecurity(HttpLaneClientOptions options, bool ownsHttpClient)
    {
        if (options.Endpoint.Scheme == Uri.UriSchemeHttp)
        {
            return HttpLaneTransportSecurity.PlaintextLoopbackTest;
        }

        return ownsHttpClient
            ? HttpLaneTransportSecurity.OwnedTls13Enforced
            : HttpLaneTransportSecurity.CallerSuppliedUnknown;
    }

    private async Task ReadLoopAsync(Stream stream)
    {
        Ts1FrameDecoder decoder = _codec.CreateDecoder();
        // A body read may contain several complete frames while the decoder still bounds every individual frame.
        int bufferSize = _codec.GetReceiveBufferSize();
        byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
        HttpLaneCloseReason reason = HttpLaneCloseReason.Completed;
        Exception? error = null;
        try
        {
            while (true)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(0, bufferSize), _lifetimeCts.Token).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                decoder.Feed(buffer.AsMemory(0, read), payload =>
                {
                    try
                    {
                        PublishPacket(payload);
                    }
                    catch (Exception exception)
                    {
                        throw new HttpLaneCallbackException(exception);
                    }
                });
            }

            decoder.Complete();
            // A response END_STREAM alone does not make the duplex lane a clean completion. Some HTTP/2
            // stacks surface a server-side stream reset after the last response frame as a zero-byte read.
            // Completed requires both body directions to finish their frame sequences normally: the local
            // request body must also have drained and returned from serialization. Otherwise treating that
            // EOF as Completed would misreport a hard server invalidation/abort as a graceful half-close.
            if (_content is not { SerializationCompleted: true })
            {
                reason = HttpLaneCloseReason.TransportError;
                error = new IOException("The HTTP lane response ended before the local request body completed its clean frame sequence.");
            }
        }
        catch (Ts1ProtocolException exception)
        {
            reason = HttpLaneCloseReason.ProtocolError;
            error = exception;
        }
        catch (HttpLaneCallbackException exception)
        {
            reason = HttpLaneCloseReason.CallbackError;
            error = exception.InnerException ?? exception;
        }
        catch (Exception exception)
        {
            HttpLaneCloseReason? requested = RequestedCloseReason();
            if (requested is not null)
            {
                reason = requested.Value;
                error = null;
            }
            else if (exception is OperationCanceledException && Volatile.Read(ref _serializeFailure) is null)
            {
                reason = HttpLaneCloseReason.Canceled;
                error = exception;
            }
            else
            {
                reason = HttpLaneCloseReason.TransportError;
                error = Volatile.Read(ref _serializeFailure) ?? exception;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            if (reason == HttpLaneCloseReason.Completed)
            {
                HttpLaneCloseReason? requested = RequestedCloseReason();
                if (requested is not null)
                {
                    reason = requested.Value;
                }
                else if (Volatile.Read(ref _serializeFailure) is Exception serializeFailure)
                {
                    reason = HttpLaneCloseReason.TransportError;
                    error = serializeFailure;
                }
            }

            FinalizeLane(reason, error);
        }
    }

    private void OnSerializeFailed(Exception exception)
    {
        if (Volatile.Read(ref _closed) != 0 || RequestedCloseReason() is not null)
        {
            return;
        }

        Interlocked.CompareExchange(ref _serializeFailure, exception, null);
        try
        {
            _lifetimeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private void PublishPacket(ReadOnlyMemory<byte> packet)
    {
        _onPacketReceived?.Invoke(this, packet);
        PacketReceived?.Invoke(this, packet);
    }

    private void FinalizeLane(HttpLaneCloseReason reason, Exception? error)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return;
        }

        Interlocked.Exchange(ref _sendClosed, 1);
        if (reason == HttpLaneCloseReason.Completed)
        {
            _outbound.Writer.TryComplete();
        }
        else
        {
            _outbound.Writer.TryComplete(error ?? new HttpLaneClosedException(reason, "The HTTP lane has closed."));
        }

        try
        {
            _lifetimeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        try
        {
            _requestCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        _content?.AbortSerialization();
        try
        {
            _response?.Dispose();
        }
        catch
        {
        }

        try
        {
            _request?.Dispose();
        }
        catch
        {
        }

        try
        {
            _ownedHttpClient?.Dispose();
        }
        catch
        {
        }

        _ownedHttpClient = null;
        DisposeOwnedTrustRoots();
        HttpLaneClosure closure = new(reason, error);
        Volatile.Write(ref _closure, closure);
        NotifyClosed(closure);
        _closedTcs.TrySetResult(closure);
    }

    private void NotifyClosed(HttpLaneClosure closure)
    {
        try
        {
            _onClosed?.Invoke(this, closure);
        }
        catch
        {
        }

        Action<HttpLaneClient, HttpLaneClosure>? handlers = Closed;
        if (handlers is null)
        {
            return;
        }

        foreach (Action<HttpLaneClient, HttpLaneClosure> handler in handlers.GetInvocationList())
        {
            try
            {
                handler(this, closure);
            }
            catch
            {
                // Close notification is best-effort and must never escape the lane's read loop.
            }
        }
    }

    private void AbandonHandshake()
    {
        Interlocked.Exchange(ref _closed, 1);
        try
        {
            _lifetimeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        try
        {
            _requestCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        _content?.AbortSerialization();
        try
        {
            _response?.Dispose();
        }
        catch
        {
        }

        try
        {
            _request?.Dispose();
        }
        catch
        {
        }

        try
        {
            _ownedHttpClient?.Dispose();
        }
        catch
        {
        }

        _ownedHttpClient = null;
        DisposeOwnedTrustRoots();
    }

    private void DisposeOwnedTrustRoots()
    {
        X509Certificate2[]? roots = Interlocked.Exchange(ref _ownedTrustRoots, null);
        if (roots is null)
        {
            return;
        }

        foreach (X509Certificate2 root in roots)
        {
            try
            {
                root.Dispose();
            }
            catch
            {
            }
        }
    }

    private void CancelTransport()
    {
        try
        {
            _lifetimeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        try
        {
            _requestCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        _content?.AbortSerialization();
    }

    private HttpLaneCloseReason? RequestedCloseReason()
    {
        if (Volatile.Read(ref _disposeRequested) != 0)
        {
            return HttpLaneCloseReason.Disposed;
        }

        if (Volatile.Read(ref _abortRequested) != 0)
        {
            return HttpLaneCloseReason.LocalAbort;
        }

        return null;
    }

    private void ThrowIfSendClosed()
    {
        if (Volatile.Read(ref _sendClosed) != 0)
        {
            throw new HttpLaneClosedException(Closure?.Reason, "The lane send direction is closed or completed.");
        }
    }
}
