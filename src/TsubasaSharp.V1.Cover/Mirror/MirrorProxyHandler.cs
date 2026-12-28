using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Text;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Yarp.ReverseProxy.Forwarder;

namespace TsubasaSharp.V1.Cover;

/// <summary>
/// Read-only reverse proxy for a configured public website. YARP handles streaming and WebSocket
/// transport; this class and its collaborators enforce the public-target policy, DNS pinning,
/// same-origin redirects, header allowlists, timeouts, response-size limits and concurrency.
/// Cookies, Authorization, Proxy-Authorization, request bodies and other sensitive headers are
/// never forwarded or captured.
/// </summary>
public sealed class MirrorProxyHandler : IDisposable
{
    internal const string TimeoutProblemBody = "The upstream did not respond in time.";
    internal const string PolicyProblemBody = "The requested content could not be fetched from a public upstream.";
    internal const string UnreachableProblemBody = "The upstream could not be reached.";

    private static readonly string[] ForwardedRequestHeaders =
    [
        "Accept", "Accept-Language", "Range", "If-None-Match", "If-Modified-Since",
    ];

    private static readonly string[] ForwardedWebSocketHeaders =
    [
        "Sec-WebSocket-Version", "Sec-WebSocket-Key", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions",
    ];

    private const string WebSocketGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    private static readonly object StateItemKey = new();

    private readonly MirrorSiteOptions _options;
    private readonly SemaphoreSlim _concurrency;
    private readonly ServiceProvider _services;
    private readonly IHttpForwarder _forwarder;
    private readonly MirrorForwardingTransformer _transformer;
    private readonly HttpMessageInvoker _client;
    private readonly ForwarderRequestConfig _requestConfig;
    private readonly string _destinationPrefix;
    private int _disposed;

    public MirrorProxyHandler(MirrorSiteOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        if (options.Upstream is null) throw new ArgumentException("MirrorSiteOptions.Upstream must be configured.", nameof(options));
        var upstream = options.Upstream;
        if (!upstream.IsAbsoluteUri || (upstream.Scheme != Uri.UriSchemeHttp && upstream.Scheme != Uri.UriSchemeHttps))
            throw new ArgumentException("The mirror upstream must be an absolute http or https URI.", nameof(options));
        if (!string.IsNullOrEmpty(upstream.UserInfo)) throw new ArgumentException("The mirror upstream must not contain userinfo or credentials.", nameof(options));
        if (!string.IsNullOrEmpty(upstream.Query) || !string.IsNullOrEmpty(upstream.Fragment)) throw new ArgumentException("The mirror upstream origin must not contain a query or fragment.", nameof(options));
        try
        {
            MirrorTargetPolicy.ValidateTargetUri(upstream);
        }
        catch (MirrorPolicyException exception)
        {
            // Configuration errors are argument errors; request-time policy failures stay 502 responses.
            throw new ArgumentException(exception.Message, nameof(options), exception);
        }
        var prefix = options.PathPrefix;
        if (string.IsNullOrEmpty(prefix) || prefix[0] != '/' || prefix.Contains("//", StringComparison.Ordinal) || prefix.Contains('\\', StringComparison.Ordinal) || prefix.Contains('?', StringComparison.Ordinal) || prefix.Contains('#', StringComparison.Ordinal) || prefix.Any(char.IsWhiteSpace) || prefix.Any(char.IsControl) || prefix.Split('/').Any(segment => segment is "." or ".."))
            throw new ArgumentException("PathPrefix must be an absolute URL path beginning with / without empty, dot, query or fragment segments.", nameof(options));
        if (prefix.Length > 1 && prefix.EndsWith('/', StringComparison.Ordinal))
            throw new ArgumentException("PathPrefix must not end with / unless it is the root prefix.", nameof(options));
        var path = upstream.AbsolutePath;
        if (path != "/" && (path.Contains("//", StringComparison.Ordinal) || path.Contains('\\', StringComparison.Ordinal) || path.Contains('?', StringComparison.Ordinal) || path.Contains('#', StringComparison.Ordinal) || path.Any(char.IsWhiteSpace) || path.Split('/').Any(segment => segment is "." or "..")))
            throw new ArgumentException("The mirror upstream base path contains an unsupported segment.", nameof(options));
        if (options.MaxRedirects is < 0 or > 10) throw new ArgumentOutOfRangeException(nameof(options), "MaxRedirects must be between 0 and 10.");
        if (options.MaxResponseBodyBytes is < 1 or > 1024L * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(options), "MaxResponseBodyBytes must be between 1 byte and 1 GiB.");
        if (!IsAcceptableTimeout(options.RequestTimeout) || !IsAcceptableTimeout(options.IdleReadTimeout) || !IsAcceptableTimeout(options.ConnectTimeout) || !IsAcceptableTimeout(options.TotalRequestTimeout))
            throw new ArgumentOutOfRangeException(nameof(options), "Mirror timeouts must be positive and no more than 30 days.");
        if (options.MaxConcurrentRequests is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(options), "MaxConcurrentRequests must be between 1 and 1024.");
        if (string.IsNullOrWhiteSpace(options.UserAgent) || options.UserAgent.Length > 200 || options.UserAgent.Contains('\r') || options.UserAgent.Contains('\n'))
            throw new ArgumentException("UserAgent must be a single non-empty header value of at most 200 characters.", nameof(options));
        _concurrency = new SemaphoreSlim(options.MaxConcurrentRequests, options.MaxConcurrentRequests);
        _destinationPrefix = upstream.GetLeftPart(UriPartial.Authority) + "/";
        _requestConfig = new ForwarderRequestConfig
        {
            ActivityTimeout = options.IdleReadTimeout,
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
            AllowResponseBuffering = false,
        };
        _transformer = new MirrorForwardingTransformer(options);
        _client = new HttpMessageInvoker(new MirrorUpstreamHandler(options, CreateHandler()), disposeHandler: true);
        _services = new ServiceCollection().AddLogging().AddHttpForwarder().BuildServiceProvider();
        _forwarder = _services.GetRequiredService<IHttpForwarder>();
    }

    internal static MirrorRequestState GetState(HttpContext context)
    {
        if (context.Items.TryGetValue(StateItemKey, out var value) && value is MirrorRequestState state) return state;
        throw new InvalidOperationException("The mirror request state is unavailable.");
    }

    private static bool IsAcceptableTimeout(TimeSpan value) => value > TimeSpan.Zero && value <= TimeSpan.FromDays(30);

    public async Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var clientToken = context.RequestAborted;
        var method = context.Request.Method;
        if (!HttpMethods.IsGet(method) && !HttpMethods.IsHead(method))
        {
            await WriteProblemAsync(context, StatusCodes.Status405MethodNotAllowed, "Method not allowed. This mirror serves GET and HEAD only.", allow: "GET, HEAD").ConfigureAwait(false);
            return;
        }
        if (HasRequestBody(context))
        {
            await WriteProblemAsync(context, StatusCodes.Status400BadRequest, "A request body is not accepted.").ConfigureAwait(false);
            return;
        }
        bool isWebSocket;
        try
        {
            isWebSocket = ValidateWebSocketHandshake(context);
        }
        catch (MirrorPolicyException)
        {
            await WriteProblemAsync(context, StatusCodes.Status400BadRequest, "The WebSocket handshake is not valid.").ConfigureAwait(false);
            return;
        }
        if (!_concurrency.Wait(0))
        {
            await WriteProblemAsync(context, StatusCodes.Status503ServiceUnavailable, "The mirror is busy. Try again shortly.", retryAfter: "1").ConfigureAwait(false);
            return;
        }

        using var totalTimeout = CancellationTokenSource.CreateLinkedTokenSource(clientToken);
        try
        {
            totalTimeout.CancelAfter(_options.TotalRequestTimeout);
            var target = BuildUpstreamUri(context);
            var state = new MirrorRequestState(target, method, isWebSocket, clientToken, totalTimeout.Token);
            state.ForwardedHeaders.AddRange(CaptureForwardHeaders(context.Request.Headers));
            if (isWebSocket) state.WebSocketHeaders.AddRange(CaptureWebSocketHeaders(context.Request.Headers));
            context.Items[StateItemKey] = state;
            using var deadline = totalTimeout.Token.Register(static value =>
            {
                var requestState = (MirrorRequestState)value!;
                if (!requestState.ClientToken.IsCancellationRequested) requestState.Fail(MirrorFailure.Timeout);
            }, state);

            ForwarderError error;
            try
            {
                error = await _forwarder.SendAsync(context, _destinationPrefix, _client, _requestConfig, _transformer, totalTimeout.Token).ConfigureAwait(false);
            }
            finally
            {
                state.DisposeRegistrations();
                context.Items.Remove(StateItemKey);
            }

            if (error == ForwarderError.None) return;
            if (clientToken.IsCancellationRequested)
            {
                if (context.Response.HasStarted) context.Abort();
                return;
            }
            if (context.Response.HasStarted)
            {
                context.Abort();
                return;
            }
            switch (state.Failure)
            {
                case MirrorFailure.Timeout:
                    await WriteProblemAsync(context, StatusCodes.Status504GatewayTimeout, TimeoutProblemBody).ConfigureAwait(false);
                    break;
                case MirrorFailure.Unreachable:
                    await WriteProblemAsync(context, StatusCodes.Status502BadGateway, UnreachableProblemBody).ConfigureAwait(false);
                    break;
                case MirrorFailure.Policy:
                case MirrorFailure.ResponseTooLarge:
                    await WriteProblemAsync(context, StatusCodes.Status502BadGateway, PolicyProblemBody).ConfigureAwait(false);
                    break;
                default:
                    if (error is ForwarderError.RequestTimedOut or ForwarderError.UpgradeActivityTimeout)
                        await WriteProblemAsync(context, StatusCodes.Status504GatewayTimeout, TimeoutProblemBody).ConfigureAwait(false);
                    else if (error is ForwarderError.ResponseBodyDestination)
                        await WriteProblemAsync(context, StatusCodes.Status502BadGateway, PolicyProblemBody).ConfigureAwait(false);
                    else if (error is ForwarderError.RequestCanceled or ForwarderError.ResponseBodyCanceled)
                        await WriteProblemAsync(context, StatusCodes.Status504GatewayTimeout, TimeoutProblemBody).ConfigureAwait(false);
                    else
                        await WriteProblemAsync(context, StatusCodes.Status502BadGateway, UnreachableProblemBody).ConfigureAwait(false);
                    break;
            }
        }
        catch (MirrorNotFoundException)
        {
            await WriteProblemAsync(context, StatusCodes.Status404NotFound, "Not found.").ConfigureAwait(false);
        }
        catch (MirrorPolicyException)
        {
            await WriteProblemAsync(context, StatusCodes.Status502BadGateway, PolicyProblemBody).ConfigureAwait(false);
        }
        catch (MirrorTimeoutException)
        {
            await WriteProblemAsync(context, StatusCodes.Status504GatewayTimeout, TimeoutProblemBody).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (clientToken.IsCancellationRequested)
        {
            if (context.Response.HasStarted) context.Abort();
        }
        catch (OperationCanceledException)
        {
            await WriteProblemAsync(context, StatusCodes.Status504GatewayTimeout, TimeoutProblemBody).ConfigureAwait(false);
        }
        catch (HttpRequestException)
        {
            await WriteProblemAsync(context, StatusCodes.Status502BadGateway, UnreachableProblemBody).ConfigureAwait(false);
        }
        catch (IOException)
        {
            await WriteProblemAsync(context, StatusCodes.Status502BadGateway, "The upstream connection failed.").ConfigureAwait(false);
        }
        finally
        {
            context.Items.Remove(StateItemKey);
            _concurrency.Release();
        }
    }

    private SocketsHttpHandler CreateHandler()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            AutomaticDecompression = DecompressionMethods.None,
            PreAuthenticate = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(30),
            MaxResponseHeadersLength = 32,
            MaxConnectionsPerServer = _options.MaxConcurrentRequests,
            ConnectCallback = ConnectAsync,
        };
        if (_options.TestServerCertificateValidationCallback is not null)
        {
            handler.SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = _options.TestServerCertificateValidationCallback,
            };
        }
        return handler;
    }

    private ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
        => MirrorTargetPolicy.ConnectAsync(_options, context.DnsEndPoint.Host, context.DnsEndPoint.Port, cancellationToken);

    private static bool HasRequestBody(HttpContext context)
    {
        if (context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody == true) return true;
        if (context.Request.ContentLength is > 0) return true;
        return context.Request.Headers.TryGetValue("Transfer-Encoding", out var transferEncoding)
            && transferEncoding.Count > 0 && transferEncoding.Any(value => !string.IsNullOrWhiteSpace(value));
    }

    private static bool ValidateWebSocketHandshake(HttpContext context)
    {
        var request = context.Request;
        var extended = context.Features.Get<IHttpExtendedConnectFeature>();
        if (extended is not null && extended.IsExtendedConnect)
        {
            if (!HttpMethods.IsGet(request.Method)) throw new MirrorPolicyException("WebSocket requests must use GET.");
            if (!string.Equals(extended.Protocol, "websocket", StringComparison.OrdinalIgnoreCase)) throw new MirrorPolicyException("Only WebSocket extended CONNECT is supported.");
            if (!HeaderEquals(request.Headers["Sec-WebSocket-Version"], "13")) throw new MirrorPolicyException("The WebSocket version is not supported.");
            return true;
        }
        if (!request.Headers.TryGetValue("Upgrade", out var upgradeValues) || upgradeValues.Count == 0) return false;
        if (!HttpMethods.IsGet(request.Method)) throw new MirrorPolicyException("WebSocket requests must use GET.");
        if (!HeaderHasToken(upgradeValues, "websocket")) throw new MirrorPolicyException("Only WebSocket upgrades are supported.");
        if (!HeaderHasToken(request.Headers["Connection"], "upgrade")) throw new MirrorPolicyException("The WebSocket connection header is missing.");
        if (!HeaderEquals(request.Headers["Sec-WebSocket-Version"], "13")) throw new MirrorPolicyException("The WebSocket version is not supported.");
        if (!request.Headers.TryGetValue("Sec-WebSocket-Key", out var keyValues) || keyValues.Count != 1 || !TryParseWebSocketKey(keyValues[0]))
            throw new MirrorPolicyException("The WebSocket key is invalid.");
        var upgrade = context.Features.Get<IHttpUpgradeFeature>();
        if (upgrade is null || !upgrade.IsUpgradableRequest) throw new MirrorPolicyException("The connection cannot be upgraded.");
        return true;
    }

    private static bool HeaderEquals(StringValues values, string expected)
        => values.Count == 1 && string.Equals(values[0], expected, StringComparison.Ordinal);

    private static bool HeaderHasToken(IEnumerable<string?> values, string token)
    {
        foreach (var value in values)
        {
            if (value is null) continue;
            foreach (var part in value.Split(','))
            {
                if (string.Equals(part.Trim(), token, StringComparison.OrdinalIgnoreCase)) return true;
            }
        }
        return false;
    }

    private static bool TryParseWebSocketKey(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length != 24 || value != value.Trim()) return false;
        Span<byte> decoded = stackalloc byte[16];
        if (!Convert.TryFromBase64String(value, decoded, out var written) || written != 16) return false;
        return string.Equals(Convert.ToBase64String(decoded), value, StringComparison.Ordinal);
    }

    private static List<(string Name, string Value)> CaptureForwardHeaders(IHeaderDictionary incoming)
    {
        var forwarded = new List<(string Name, string Value)>();
        foreach (var name in ForwardedRequestHeaders)
        {
            if (!incoming.TryGetValue(name, out var values)) continue;
            var joined = values.ToString();
            if (joined.Length == 0 || joined.Length > 4096 || joined.Contains('\r') || joined.Contains('\n')) continue;
            forwarded.Add((name, joined));
        }
        return forwarded;
    }

    private static List<(string Name, string Value)> CaptureWebSocketHeaders(IHeaderDictionary incoming)
    {
        var forwarded = new List<(string Name, string Value)>();
        foreach (var name in ForwardedWebSocketHeaders)
        {
            if (!incoming.TryGetValue(name, out var values)) continue;
            var joined = values.ToString();
            if (joined.Length is 0 or > 4096 || joined.Contains('\r') || joined.Contains('\n')) continue;
            forwarded.Add((name, joined));
        }
        return forwarded;
    }

    private Uri BuildUpstreamUri(HttpContext context)
    {
        var rawTarget = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (string.IsNullOrEmpty(rawTarget))
        {
            rawTarget = context.Request.Path.ToUriComponent() + context.Request.QueryString.ToUriComponent();
        }
        var questionMark = rawTarget.IndexOf('?', StringComparison.Ordinal);
        var rawPath = questionMark >= 0 ? rawTarget[..questionMark] : rawTarget;
        var query = questionMark >= 0 ? rawTarget[questionMark..] : string.Empty;

        string localPath;
        if (_options.PathPrefix == "/")
        {
            if (rawPath.Length == 0 || rawPath[0] != '/' || rawPath.StartsWith("//", StringComparison.Ordinal) || rawPath.Contains('\\') || rawPath.Any(char.IsControl))
                throw new MirrorPolicyException("The request target is not an acceptable origin-form path.");
            if (ContainsDotSegment(rawPath))
                throw new MirrorPolicyException("The request path must not contain dot segments or encoded path separators.");
            localPath = rawPath;
        }
        else
        {
            var decoded = context.Request.Path.Value ?? "/";
            if (!decoded.StartsWith(_options.PathPrefix, StringComparison.Ordinal)) throw new MirrorNotFoundException();
            var remainder = decoded[_options.PathPrefix.Length..];
            if (remainder.Length == 0) remainder = "/";
            if (remainder[0] != '/') throw new MirrorNotFoundException();
            var segments = remainder.Split('/');
            if (segments.Any(segment => segment is "." or ".."))
                throw new MirrorPolicyException("The request path must not contain dot segments.");
            localPath = string.Join('/', segments.Select(Uri.EscapeDataString));
        }

        localPath = localPath.Replace("#", "%23", StringComparison.Ordinal);
        if (query.Length > 0)
        {
            query = query.Replace("#", "%23", StringComparison.Ordinal);
            if (query.Any(char.IsControl)) throw new MirrorPolicyException("The request query contains control characters.");
        }

        var upstream = _options.Upstream!;
        var authority = upstream.GetLeftPart(UriPartial.Authority);
        var basePath = upstream.AbsolutePath.TrimEnd('/');
        if (!Uri.TryCreate(authority + basePath + localPath + query, UriKind.Absolute, out var result))
            throw new MirrorPolicyException("The upstream request URI could not be constructed.");
        if (!string.Equals(result.Scheme, upstream.Scheme, StringComparison.Ordinal)
            || !string.Equals(result.IdnHost, upstream.IdnHost, StringComparison.OrdinalIgnoreCase)
            || result.Port != upstream.Port
            || !string.IsNullOrEmpty(result.UserInfo))
            throw new MirrorPolicyException("The constructed request URI escaped the configured upstream origin.");
        if (basePath.Length > 0
            && !string.Equals(result.AbsolutePath, basePath, StringComparison.Ordinal)
            && !result.AbsolutePath.StartsWith(basePath + "/", StringComparison.Ordinal))
            throw new MirrorPolicyException("The constructed request URI escaped the configured upstream base path.");
        return result;
    }

    private static bool ContainsDotSegment(string rawPath)
    {
        foreach (var segment in rawPath.Split('/'))
        {
            string decoded;
            try
            {
                decoded = Uri.UnescapeDataString(segment);
            }
            catch (UriFormatException)
            {
                return true;
            }
            if (decoded is "." or ".." || decoded.Contains('/') || decoded.Contains('\\') || decoded.Any(char.IsControl))
                return true;
        }
        return false;
    }

    internal static bool IsValidWebSocketUpgradeResponse(HttpResponseMessage response, HttpRequestMessage request)
    {
        if (!TryGetJoined(response.Headers, "Connection", out var connection) || !HeaderHasToken(connection.Split(','), "upgrade")) return false;
        if (!TryGetJoined(response.Headers, "Upgrade", out var upgrade) || !HeaderHasToken(upgrade.Split(','), "websocket")) return false;
        if (!response.Headers.TryGetValues("Sec-WebSocket-Accept", out var accepts)) return false;
        var acceptValues = accepts.ToArray();
        if (acceptValues.Length != 1 || acceptValues[0].Length is 0 or > 256) return false;
        if (!request.Headers.TryGetValues("Sec-WebSocket-Key", out var keys)) return false;
        var keyValues = keys.ToArray();
        if (keyValues.Length != 1) return false;
        var expected = Convert.ToBase64String(System.Security.Cryptography.SHA1.HashData(Encoding.ASCII.GetBytes(keyValues[0] + WebSocketGuid)));
        return string.Equals(expected, acceptValues[0].Trim(), StringComparison.Ordinal);
    }

    private static bool TryGetJoined(HttpHeaders headers, string name, out string value)
    {
        if (!headers.TryGetValues(name, out var values))
        {
            value = string.Empty;
            return false;
        }
        value = string.Join(", ", values);
        return value.Length > 0;
    }

    private static async Task WriteProblemAsync(HttpContext context, int statusCode, string message, string? allow = null, string? retryAfter = null)
    {
        if (context.Response.HasStarted)
        {
            context.Abort();
            return;
        }
        context.Response.Clear();
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "text/plain; charset=utf-8";
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        if (allow is not null) context.Response.Headers.Allow = allow;
        if (retryAfter is not null) context.Response.Headers.RetryAfter = retryAfter;
        var bytes = Encoding.UTF8.GetBytes(message);
        context.Response.ContentLength = bytes.Length;
        if (HttpMethods.IsHead(context.Request.Method)) return;
        try
        {
            await context.Response.Body.WriteAsync(bytes, context.RequestAborted).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            context.Abort();
        }
        catch (IOException)
        {
            context.Abort();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _client.Dispose();
        _services.Dispose();
        _concurrency.Dispose();
    }
}
