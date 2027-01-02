using System.Buffers;
using System.Net.Sockets;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;
using Lingran.Auth;
using Lingran.Exit;

namespace Lingran.QuicStreams;

/// <summary>
/// HTTP/3 exit-profile request handler layered on the public cover endpoint. A request is handled
/// here only when it is an HTTP/3 POST to the cover tunnel path with the exact tunnel headers and
/// one Authorization bearer token accepted by the configured bearer store. Every other request
/// returns false without touching the request or response, so the cover pipeline handles it
/// byte-for-byte like a cover-only host. No application QUIC close codes or stream-0 preamble are
/// used; all failures are ordinary HTTP statuses, body status bytes or HTTP/3 stream resets.
/// </summary>
internal sealed class Http3ExitTunnelHandler
{
    internal const string TunnelPath = "/";
    internal const string TunnelContentType = "application/x-lingran-exit";
    internal const string ExitHeaderName = "x-lingran-exit";
    internal const string ExitHeaderValue = "1";
    private const int MaximumContentTypeLength = 64;
    // A canonical 256-bit Base64url value (32 zero bytes). Tunnel-shaped requests that do not
    // present a syntactically valid bearer credential still authenticate this fixed value so
    // that the bearer-store lookup cost is the same as for a well-formed wrong credential.
    private static readonly string DummyBearerToken = new('A', BearerTokenFormat.EncodedSecretLength);

    private sealed class FlowFailure
    {
        internal int ExitIoError;
    }

    private readonly QuicStreamServerOptions _options;
    private readonly object _gate = new();
    private readonly Dictionary<string, int> _connectionFlows = new(StringComparer.Ordinal);
    private int _activeFlows;
    private long _acceptedFlows;
    private long _completedFlows;
    private long _refusedFlows;
    private long _malformedOpens;
    private long _deniedFlows;
    private long _exitIoErrors;
    private long _nextFlowId;

    internal Http3ExitTunnelHandler(QuicStreamServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate(requireCertificate: false);
        _options = options;
    }

    internal int ActiveFlows { get { lock (_gate) return _activeFlows; } }
    internal int ActiveSessions { get { lock (_gate) return _connectionFlows.Count; } }
    internal long AcceptedFlows => Interlocked.Read(ref _acceptedFlows);
    internal long CompletedFlows => Interlocked.Read(ref _completedFlows);
    internal long RefusedFlows => Interlocked.Read(ref _refusedFlows);
    internal long MalformedOpens => Interlocked.Read(ref _malformedOpens);
    internal long ExitIoErrors => Interlocked.Read(ref _exitIoErrors);

    internal async ValueTask<bool> HandleAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!IsTunnelCandidate(context.Request)) return false;
        if (!BearerAuthorizationHeader.TryRead(context.Request, out string token)
            || !BearerTokenFormat.IsWellFormed(token.AsSpan()))
        {
            // A missing or malformed credential must not skip the token-store validation work:
            // otherwise response timing could distinguish it from a well-formed wrong token.
            token = DummyBearerToken;
        }

        bool authenticated;
        try
        {
            BearerTokenAuthenticationResult result = await _options.Authenticator!
                .AuthenticateAsync(token, cancellationToken).ConfigureAwait(false);
            authenticated = result.Succeeded;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            authenticated = false;
        }
        if (!authenticated) return false;

        await HandleAuthenticatedAsync(context, cancellationToken).ConfigureAwait(false);
        return true;
    }

    private static bool IsTunnelCandidate(HttpRequest request)
    {
        if (!HttpProtocol.IsHttp3(request.Protocol)) return false;
        if (!HttpMethods.IsPost(request.Method)) return false;
        if (!string.Equals(request.Path.Value, TunnelPath, StringComparison.Ordinal)) return false;
        string? contentType = request.ContentType;
        if (string.IsNullOrEmpty(contentType) || contentType.Length > MaximumContentTypeLength
            || !string.Equals(contentType, TunnelContentType, StringComparison.OrdinalIgnoreCase)) return false;
        var exitHeaders = request.Headers[ExitHeaderName];
        return exitHeaders.Count == 1 && string.Equals(exitHeaders[0], ExitHeaderValue, StringComparison.Ordinal);
    }

    private async ValueTask HandleAuthenticatedAsync(HttpContext context, CancellationToken cancellationToken)
    {
        string connectionId = context.Connection.Id ?? string.Empty;
        if (!TryAcquireFlowSlot(connectionId))
        {
            Interlocked.Increment(ref _refusedFlows);
            await WriteBinaryStatusAsync(context, TcpExitStatus.LimitExceeded, cancellationToken).ConfigureAwait(false);
            return;
        }

        long flowId = Interlocked.Increment(ref _nextFlowId);
        ITcpExitConnection? exitConnection = null;
        try
        {
            IHttpMaxRequestBodySizeFeature? sizeFeature = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if (sizeFeature is { IsReadOnly: false }) sizeFeature.MaxRequestBodySize = null;
            IHttpMinRequestBodyDataRateFeature? minRequestRate = context.Features.Get<IHttpMinRequestBodyDataRateFeature>();
            if (minRequestRate is not null) minRequestRate.MinDataRate = null;
            IHttpMinResponseDataRateFeature? minResponseRate = context.Features.Get<IHttpMinResponseDataRateFeature>();
            if (minResponseRate is not null) minResponseRate.MinDataRate = null;

            TcpExitRequest? request;
            try
            {
                request = await ReadOpenHeaderAsync(context.Request.Body, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                request = null;
            }
            if (request is null)
            {
                Interlocked.Increment(ref _malformedOpens);
                await WriteBadRequestAsync(context, cancellationToken).ConfigureAwait(false);
                return;
            }

            bool allowed;
            try
            {
                allowed = await _options.Authorizer!.AuthorizeAsync(
                    new TcpExitAuthorizationContext(unchecked((uint)flowId), request), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                allowed = false;
            }
            if (!allowed)
            {
                Interlocked.Increment(ref _deniedFlows);
                await WriteBinaryStatusAsync(context, TcpExitStatus.Denied, cancellationToken).ConfigureAwait(false);
                return;
            }

            TcpExitStatus status = TcpExitStatus.ConnectFailed;
            try
            {
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                connectCts.CancelAfter(_options.ConnectTimeout);
                exitConnection = await _options.Connector!.ConnectAsync(request, connectCts.Token).ConfigureAwait(false);
                status = exitConnection is null ? TcpExitStatus.ConnectFailed : TcpExitStatus.Success;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (OperationCanceledException)
            {
                status = TcpExitStatus.Timeout;
            }
            catch (SocketException exception)
            {
                status = MapSocketFailure(exception.SocketErrorCode);
            }
            catch (Exception)
            {
                status = TcpExitStatus.ConnectFailed;
            }

            if (status != TcpExitStatus.Success || exitConnection is null)
            {
                if (exitConnection is not null)
                {
                    try { await exitConnection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    exitConnection = null;
                }
                await WriteBinaryStatusAsync(context, status, cancellationToken).ConfigureAwait(false);
                return;
            }

            Interlocked.Increment(ref _acceptedFlows);
            await RelayAsync(context, exitConnection, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            if (exitConnection is not null)
            {
                try { await exitConnection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            ReleaseFlowSlot(connectionId);
            Interlocked.Increment(ref _completedFlows);
        }
    }

    private static async ValueTask<TcpExitRequest?> ReadOpenHeaderAsync(Stream body, CancellationToken cancellationToken)
    {
        byte[] header = new byte[TcpExitProtocol.MaxRequestLength];
        if (!await ReadExactlyAsync(body, header.AsMemory(0, TcpExitProtocol.RequestPrefixLength), cancellationToken).ConfigureAwait(false))
            return null;
        TcpExitProtocolError prefixError = TcpExitProtocol.InspectRequestPrefix(
            header.AsSpan(0, TcpExitProtocol.RequestPrefixLength), out int totalLength);
        if (prefixError != TcpExitProtocolError.None) return null;
        if (!await ReadExactlyAsync(body, header.AsMemory(TcpExitProtocol.RequestPrefixLength, totalLength - TcpExitProtocol.RequestPrefixLength), cancellationToken).ConfigureAwait(false))
            return null;
        return TcpExitProtocol.TryDecodeRequest(header.AsSpan(0, totalLength), out TcpExitRequest? request, out _) && request is not null
            ? request
            : null;
    }

    private static async ValueTask<bool> ReadExactlyAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], cancellationToken).ConfigureAwait(false);
            if (read <= 0) return false;
            offset += read;
        }
        return true;
    }

    private async ValueTask RelayAsync(HttpContext context, ITcpExitConnection exitConnection, CancellationToken requestAborted)
    {
        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = "application/octet-stream";
        context.Response.Headers.CacheControl = "no-store";
        await context.Response.Body.WriteAsync(
            TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), requestAborted).ConfigureAwait(false);
        await context.Response.Body.FlushAsync(requestAborted).ConfigureAwait(false);

        using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(requestAborted);
        var failure = new FlowFailure();
        Task toExit = PumpRequestToExitAsync(context.Request.Body, exitConnection, relayCts, failure);
        Task toClient = PumpExitToResponseAsync(exitConnection, context.Response.Body, context, relayCts, failure);
        await Task.WhenAll(toExit, toClient).ConfigureAwait(false);
        if (Volatile.Read(ref failure.ExitIoError) != 0)
        {
            Interlocked.Increment(ref _exitIoErrors);
            throw new IOException("The TCP exit connection failed during relay; the HTTP/3 response stream is reset.");
        }
    }

    private async Task PumpRequestToExitAsync(
        Stream requestBody, ITcpExitConnection exitConnection, CancellationTokenSource relayCts, FlowFailure failure)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(_options.StreamBufferSize);
        try
        {
            while (!relayCts.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await requestBody.ReadAsync(buffer.AsMemory(0, _options.StreamBufferSize), relayCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception)
                {
                    // A reset client request stream is a client abort, never an exit I/O error.
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }

                if (read == 0)
                {
                    try
                    {
                        await exitConnection.CompleteWritesAsync(relayCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                    catch (Exception)
                    {
                        Volatile.Write(ref failure.ExitIoError, 1);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    }
                    return;
                }

                int offset = 0;
                while (offset < read)
                {
                    int written;
                    try
                    {
                        written = await exitConnection.WriteAsync(buffer.AsMemory(offset, read - offset), relayCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                    catch (Exception)
                    {
                        Volatile.Write(ref failure.ExitIoError, 1);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        return;
                    }
                    if (written <= 0)
                    {
                        Volatile.Write(ref failure.ExitIoError, 1);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        return;
                    }
                    offset += written;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task PumpExitToResponseAsync(
        ITcpExitConnection exitConnection, Stream responseBody, HttpContext context,
        CancellationTokenSource relayCts, FlowFailure failure)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(_options.StreamBufferSize);
        try
        {
            while (!relayCts.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await exitConnection.ReadAsync(buffer.AsMemory(0, _options.StreamBufferSize), relayCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception)
                {
                    if (!relayCts.IsCancellationRequested)
                    {
                        Volatile.Write(ref failure.ExitIoError, 1);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    }
                    return;
                }

                if (read == 0)
                {
                    try
                    {
                        await context.Response.CompleteAsync().ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                    catch (Exception)
                    {
                        if (!relayCts.IsCancellationRequested)
                        {
                            Volatile.Write(ref failure.ExitIoError, 1);
                            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        }
                    }
                    return;
                }
                if (read < 0)
                {
                    Volatile.Write(ref failure.ExitIoError, 1);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }

                try
                {
                    await responseBody.WriteAsync(buffer.AsMemory(0, read), relayCts.Token).ConfigureAwait(false);
                    await responseBody.FlushAsync(relayCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception)
                {
                    if (!relayCts.IsCancellationRequested)
                    {
                        Volatile.Write(ref failure.ExitIoError, 1);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    }
                    return;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async ValueTask WriteBinaryStatusAsync(HttpContext context, TcpExitStatus status, CancellationToken cancellationToken)
    {
        if (context.Response.HasStarted)
        {
            context.Abort();
            return;
        }
        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = "application/octet-stream";
        context.Response.Headers.CacheControl = "no-store";
        byte[] response = TcpExitProtocol.EncodeResponse(status);
        context.Response.ContentLength = response.Length;
        try
        {
            await context.Response.Body.WriteAsync(response, cancellationToken).ConfigureAwait(false);
            await context.Response.CompleteAsync().ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (IOException)
        {
            context.Abort();
        }
    }

    private static async ValueTask WriteBadRequestAsync(HttpContext context, CancellationToken cancellationToken)
    {
        if (context.Response.HasStarted) return;
        byte[] body = "Bad Request."u8.ToArray();
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        context.Response.ContentType = "text/plain; charset=utf-8";
        context.Response.Headers.CacheControl = "no-store";
        context.Response.ContentLength = body.Length;
        try
        {
            await context.Response.Body.WriteAsync(body, cancellationToken).ConfigureAwait(false);
            await context.Response.CompleteAsync().ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (IOException)
        {
            context.Abort();
        }
    }

    private bool TryAcquireFlowSlot(string connectionId)
    {
        lock (_gate)
        {
            if (_activeFlows >= _options.MaxConcurrentFlows) return false;
            if (_connectionFlows.TryGetValue(connectionId, out int connectionFlowCount))
            {
                if (connectionFlowCount >= _options.MaxConcurrentFlowsPerConnection) return false;
                _connectionFlows[connectionId] = connectionFlowCount + 1;
            }
            else
            {
                if (_connectionFlows.Count >= _options.MaxConcurrentSessions) return false;
                _connectionFlows.Add(connectionId, 1);
            }
            _activeFlows++;
            return true;
        }
    }

    private void ReleaseFlowSlot(string connectionId)
    {
        lock (_gate)
        {
            _activeFlows--;
            if (_connectionFlows.TryGetValue(connectionId, out int count))
            {
                if (count <= 1) _connectionFlows.Remove(connectionId);
                else _connectionFlows[connectionId] = count - 1;
            }
        }
    }

    private static TcpExitStatus MapSocketFailure(SocketError error) => error switch
    {
        SocketError.ConnectionRefused => TcpExitStatus.ConnectionRefused,
        SocketError.TimedOut => TcpExitStatus.Timeout,
        _ => TcpExitStatus.ConnectFailed,
    };

    private static async ValueTask CancelQuietlyAsync(CancellationTokenSource source)
    {
        try { await source.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
    }
}
