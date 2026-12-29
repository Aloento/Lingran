using System.Buffers;
using System.Security.Authentication;
using System.Security.Claims;
using System.Text;
using System.Threading.Channels;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using TsubasaSharp.Auth;

namespace TsubasaSharp.HttpLane;

/// <summary>
/// Authenticated Kestrel HTTP/2 full-duplex lane handler. The host configures a public HTTPS listener with TLS 1.3
/// and HTTP/2, calls <c>AddOpaqueBearerToken()</c>, and routes the configured path to <see cref="TryHandleAsync"/>.
/// The method is also directly assignable to <c>CoverServerOptions.Preprocessor</c>: non-lane paths return false so
/// the cover site handles them, while the configured path owns its 405/401/429/200 outcomes without creating lane
/// state before authentication. The runtime handler supports HTTP/2 only; tests use loopback h2c solely for
/// functional coverage and do not claim that TLS 1.3 or 0-RTT policy has been exercised.
/// </summary>
public sealed class HttpLaneServer
{
    private readonly HttpLaneServerOptions _options;
    private readonly Ts1FrameCodec _codec;
    private readonly HashSet<string> _usedConnections = new(StringComparer.Ordinal);
    private readonly object _connectionGate = new();
    private int _activeLaneCount;

    /// <summary>Creates a lane handler with validated options. Register <c>AddOpaqueBearerToken()</c> on the host.</summary>
    public HttpLaneServer(HttpLaneServerOptions? options = null)
    {
        _options = options ?? new HttpLaneServerOptions();
        _options.Validate();
        _codec = new Ts1FrameCodec(_options.MaxPacketSize);
    }

    /// <summary>The validated options used by this handler.</summary>
    public HttpLaneServerOptions Options => _options;

    /// <summary>Number of lanes currently counted against the concurrency cap. Exposed for tests and diagnostics.</summary>
    public int ActiveLaneCount => Volatile.Read(ref _activeLaneCount);

    /// <summary>
    /// Handles the configured path and method as an authenticated full-duplex lane. Returns false without touching the
    /// response for any non-lane path. Returns true after fully handling a lane-path request, including standard 405,
    /// 400/505, 401, 429, or established 200 responses. No lane object, callback, or connection slot is created before
    /// bearer authentication succeeds.
    /// </summary>
    public async ValueTask<bool> TryHandleAsync(HttpContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!string.Equals(context.Request.Path.Value, _options.Path, StringComparison.Ordinal))
        {
            return false;
        }

        if (!HttpMethods.IsPost(context.Request.Method))
        {
            context.Response.Headers.Allow = "POST";
            await WriteErrorAsync(context, StatusCodes.Status405MethodNotAllowed, "Method not allowed.", cancellationToken).ConfigureAwait(false);
            return true;
        }

        if (!HttpProtocol.IsHttp2(context.Request.Protocol))
        {
            await WriteErrorAsync(context, 505, "HTTP/2 is required.", cancellationToken).ConfigureAwait(false);
            return true;
        }

        if (_options.RequireHttps && (!context.Request.IsHttps || context.Features.Get<ITlsHandshakeFeature>()?.Protocol != SslProtocols.Tls13))
        {
            await WriteErrorAsync(context, StatusCodes.Status400BadRequest, "HTTPS with TLS 1.3 is required.", cancellationToken).ConfigureAwait(false);
            return true;
        }

        AuthenticateResult authentication = await context.AuthenticateAsync(BearerTokenDefaults.AuthenticationScheme).ConfigureAwait(false);
        ClaimsPrincipal? principal = authentication.Principal;
        if (!authentication.Succeeded || principal?.Identity?.IsAuthenticated != true)
        {
            // Let the existing opaque-bearer handler produce its uniform empty 401 challenge. No token is logged.
            await context.ChallengeAsync(BearerTokenDefaults.AuthenticationScheme).ConfigureAwait(false);
            return true;
        }

        context.User = principal;
        string connectionId = context.Connection.Id;
        BearerTokenService? tokens = context.RequestServices.GetService<BearerTokenService>();
        IBearerTokenStore? tokenStore = context.RequestServices.GetService<IBearerTokenStore>();
        if (tokens is null || tokenStore is null)
        {
            await WriteErrorAsync(context, StatusCodes.Status503ServiceUnavailable, "Bearer token validation is unavailable.", cancellationToken).ConfigureAwait(false);
            return true;
        }

        if (!Guid.TryParse(principal.FindFirstValue(BearerTokenClaimTypes.TokenId), out Guid tokenId) || tokenId == Guid.Empty)
        {
            await context.ChallengeAsync(BearerTokenDefaults.AuthenticationScheme).ConfigureAwait(false);
            return true;
        }

        using CancellationTokenSource setupCts = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, cancellationToken);
        TimeProvider timeProvider = context.RequestServices.GetService<TimeProvider>() ?? TimeProvider.System;
        await using var credentialLease = new HttpLaneServerCredentialLease(
            tokens,
            tokenId,
            _options.TokenRevalidationInterval,
            timeProvider,
            tokenStore as IBearerTokenInvalidationSource);
        bool tokenActive;
        try
        {
            tokenActive = await credentialLease.StartAsync(setupCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (setupCts.IsCancellationRequested)
        {
            return true;
        }
        catch
        {
            // Fail closed when the store cannot prove that the authenticated token is still active. Do not log
            // store details or token material from this request path.
            await WriteErrorAsync(context, StatusCodes.Status503ServiceUnavailable, "Bearer token validation is unavailable.", setupCts.Token).ConfigureAwait(false);
            return true;
        }

        if (!tokenActive)
        {
            // The token was revoked, rotated, expired or removed between authentication and admission.
            await context.ChallengeAsync(BearerTokenDefaults.AuthenticationScheme).ConfigureAwait(false);
            return true;
        }

        HttpLaneGroupAdmission? group = null;
        bool anyGroupHeader = context.Request.Headers[HttpLaneGroupAdmission.GroupIdHeader].Count != 0
            || context.Request.Headers[HttpLaneGroupAdmission.CapabilityHeader].Count != 0
            || context.Request.Headers[HttpLaneGroupAdmission.LaneIndexHeader].Count != 0
            || context.Request.Headers[HttpLaneGroupAdmission.LaneCountHeader].Count != 0;
        if (anyGroupHeader)
        {
            if (!_options.AllowGroupedLanes)
            {
                await WriteErrorAsync(context, StatusCodes.Status400BadRequest, "Grouped lanes are not enabled.", setupCts.Token).ConfigureAwait(false);
                return true;
            }
            if (context.Request.Headers[HttpLaneGroupAdmission.GroupIdHeader].Count != 1
                || context.Request.Headers[HttpLaneGroupAdmission.CapabilityHeader].Count != 1
                || context.Request.Headers[HttpLaneGroupAdmission.LaneIndexHeader].Count != 1
                || context.Request.Headers[HttpLaneGroupAdmission.LaneCountHeader].Count != 1
                || !HttpLaneGroupAdmission.TryParse(
                    context.Request.Headers[HttpLaneGroupAdmission.GroupIdHeader].ToString(),
                    context.Request.Headers[HttpLaneGroupAdmission.CapabilityHeader].ToString(),
                    context.Request.Headers[HttpLaneGroupAdmission.LaneIndexHeader].ToString(),
                    context.Request.Headers[HttpLaneGroupAdmission.LaneCountHeader].ToString(),
                    out group))
            {
                await WriteErrorAsync(context, StatusCodes.Status400BadRequest, "Invalid lane group presentation.", setupCts.Token).ConfigureAwait(false);
                return true;
            }
        }
        else if (_options.RequireGroupedLanes)
        {
            await WriteErrorAsync(context, StatusCodes.Status400BadRequest, "Grouped lanes are required.", setupCts.Token).ConfigureAwait(false);
            return true;
        }

        bool duplicateConnection;
        lock (_connectionGate)
        {
            duplicateConnection = !_usedConnections.Add(connectionId);
        }

        if (duplicateConnection)
        {
            // A second lane on one H2 connection is rejected even after the first has completed.
            return await WriteTooManyAsync(context, cancellationToken).ConfigureAwait(false);
        }

        bool counted = false;
        bool established = false;
        try
        {
            int active = Interlocked.Increment(ref _activeLaneCount);
            if (active > _options.MaxConcurrentLanes)
            {
                Interlocked.Decrement(ref _activeLaneCount);
                RemoveConnection(connectionId);
                await WriteTooManyAsync(context, setupCts.Token).ConfigureAwait(false);
                return true;
            }

            counted = true;
            IHttpMaxRequestBodySizeFeature? bodySize = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if (bodySize is { IsReadOnly: false })
            {
                // The lane is an open-ended stream. Host-wide request-size limits intended for ordinary
                // cover requests must not truncate a legitimately long-lived authenticated lane.
                bodySize.MaxRequestBodySize = null;
            }
            else if (bodySize is { MaxRequestBodySize: not null })
            {
                throw new InvalidOperationException("The host made the maximum request body size read-only; an unbounded HTTP lane cannot be established.");
            }

            CancellationToken connectionClosed = context.Features.Get<IConnectionLifetimeFeature>()?.ConnectionClosed
                ?? throw new InvalidOperationException("The server transport does not expose a connection-lifetime feature.");
            connectionClosed.Register(static state =>
            {
                var pair = ((HttpLaneServer Server, string ConnectionId))state!;
                pair.Server.RemoveConnection(pair.ConnectionId);
            }, (this, connectionId));

            var lane = new HttpLaneServerLane(_options, _codec, context, principal, group);
            credentialLease.Bind(lane.InvalidateToken);

            context.Features.Get<IHttpResponseBodyFeature>()?.DisableBuffering();
            context.Response.StatusCode = StatusCodes.Status200OK;
            context.Response.ContentType = "application/octet-stream";
            context.Response.Headers.CacheControl = "no-store";
            context.Response.ContentLength = null;

            try
            {
                await context.Response.Body.FlushAsync(setupCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (setupCts.IsCancellationRequested)
            {
                return true;
            }
            catch (IOException)
            {
                context.Abort();
                return true;
            }

            established = true;
            await RunLaneAsync(lane, context, setupCts.Token).ConfigureAwait(false);
            return true;
        }
        finally
        {
            if (counted)
            {
                Interlocked.Decrement(ref _activeLaneCount);
            }

            if (!established)
            {
                // A connection that never established a lane may be tried again if it is still alive.
                RemoveConnection(connectionId);
            }
        }
    }

    private async Task RunLaneAsync(HttpLaneServerLane lane, HttpContext context, CancellationToken cancellationToken)
    {
        using CancellationTokenSource laneCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        lane.AttachRuntime(laneCts, context.Abort);
        Task writerTask = WriteResponsesAsync(lane, context.Response.Body, laneCts.Token);
        Task? readerTask = null;
        HttpLaneCloseReason reason = HttpLaneCloseReason.Completed;
        Exception? error = null;

        try
        {
            if (lane.IsTokenInvalidated)
            {
                throw new OperationCanceledException("The lane's bearer credential is no longer active.", laneCts.Token);
            }

            if (_options.OnLaneStartedAsync is { } onLaneStarted)
            {
                try
                {
                    await onLaneStarted(lane, laneCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (laneCts.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception exception)
                {
                    throw new HttpLaneCallbackException(exception);
                }
            }

            readerTask = ReadRequestsAsync(lane, context.Request.Body, laneCts.Token);
            Task first = await Task.WhenAny(readerTask, writerTask).ConfigureAwait(false);
            if (ReferenceEquals(first, writerTask))
            {
                await writerTask.ConfigureAwait(false);
                await readerTask.ConfigureAwait(false);
            }
            else
            {
                await readerTask.ConfigureAwait(false);
                await writerTask.ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException exception) when (laneCts.IsCancellationRequested || context.RequestAborted.IsCancellationRequested)
        {
            HttpLaneCloseReason? requested = lane.RequestedAbortReason;
            if (requested is not null)
            {
                reason = requested.Value;
                error = lane.RequestedAbortError;
            }
            else
            {
                reason = HttpLaneCloseReason.Canceled;
                error = exception;
            }
        }
        catch (Ts1ProtocolException exception)
        {
            reason = HttpLaneCloseReason.ProtocolError;
            error = exception;
            context.Abort();
        }
        catch (HttpLaneCallbackException exception)
        {
            reason = HttpLaneCloseReason.CallbackError;
            error = exception.InnerException ?? exception;
            context.Abort();
        }
        catch (Exception exception)
        {
            reason = HttpLaneCloseReason.TransportError;
            error = exception;
            context.Abort();
        }
        finally
        {
            if (lane.IsTokenInvalidated)
            {
                reason = HttpLaneCloseReason.TokenInvalidated;
                error = new OperationCanceledException("The lane's bearer credential is no longer active.");
            }

            laneCts.Cancel();
            lane.FailOutbound(error ?? new OperationCanceledException("The HTTP lane has closed.", laneCts.Token));

            if (readerTask is not null)
            {
                try
                {
                    await readerTask.ConfigureAwait(false);
                }
                catch
                {
                    // The primary failure was already captured above.
                }
            }

            try
            {
                await writerTask.ConfigureAwait(false);
            }
            catch
            {
                // The primary failure was already captured above.
            }

            lane.CompleteClosed(reason, error);
        }
    }

    private async Task ReadRequestsAsync(HttpLaneServerLane lane, Stream body, CancellationToken cancellationToken)
    {
        Ts1FrameDecoder decoder = _codec.CreateDecoder();
        // A body read may contain several complete frames while the decoder still bounds every individual frame.
        int bufferSize = _codec.GetReceiveBufferSize();
        byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
        try
        {
            while (true)
            {
                int read = await body.ReadAsync(buffer.AsMemory(0, bufferSize), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                try
                {
                    decoder.Feed(buffer.AsMemory(0, read), payload => lane.PublishPacket(payload));
                }
                catch (Ts1ProtocolException)
                {
                    throw;
                }
                catch (Exception exception)
                {
                    throw new HttpLaneCallbackException(exception);
                }
            }

            decoder.Complete();
            lane.CompleteOutbound();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task WriteResponsesAsync(HttpLaneServerLane lane, Stream body, CancellationToken cancellationToken)
    {
        await HttpLaneFrameBatcher.WriteAsync(
            lane.OutboundReader,
            body,
            _options.MaxWriteBatchBytes,
            flushBeforeFirstFrame: false,
            stopBeforeWrite: () => lane.IsTokenInvalidated,
            cancellationToken).ConfigureAwait(false);
    }

    private ValueTask<bool> WriteTooManyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        context.Response.Headers.RetryAfter = "1";
        return WriteErrorAsync(context, StatusCodes.Status429TooManyRequests, "Too many lanes.", cancellationToken);
    }

    private static async ValueTask<bool> WriteErrorAsync(HttpContext context, int statusCode, string message, CancellationToken cancellationToken)
    {
        if (context.Response.HasStarted)
        {
            context.Abort();
            return true;
        }

        byte[] bytes = Encoding.UTF8.GetBytes(message);
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "text/plain; charset=utf-8";
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.ContentLength = bytes.Length;
        if (!cancellationToken.IsCancellationRequested)
        {
            await context.Response.Body.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
            // Complete small early rejections immediately. Otherwise some clients keep an open streaming
            // request body and wait for the final response, even though the error headers are already known.
            await context.Response.Body.FlushAsync(cancellationToken).ConfigureAwait(false);
            await context.Response.CompleteAsync().ConfigureAwait(false);
        }

        return true;
    }

    private void RemoveConnection(string connectionId)
    {
        lock (_connectionGate)
        {
            _usedConnections.Remove(connectionId);
        }
    }
}
