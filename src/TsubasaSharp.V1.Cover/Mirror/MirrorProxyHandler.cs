using System.Buffers;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Primitives;

namespace TsubasaSharp.V1.Cover;

/// <summary>
/// Read-only reverse proxy for a configured public website. Every hop (initial target and each
/// redirect) is resolved and validated as publicly routable before a connection is made; the
/// connector pins the checked IP address. Cookies, Authorization, Proxy-Authorization, query
/// credentials in the URL, request bodies, and other sensitive headers are never forwarded or
/// captured. Redirects, sizes, timeouts and concurrency are bounded.
/// </summary>
public sealed class MirrorProxyHandler : IDisposable
{
    private static readonly string[] ForwardedRequestHeaders =
    [
        "Accept", "Accept-Language", "Range", "If-None-Match", "If-Modified-Since",
    ];

    private static readonly string[] RelayedResponseHeaders =
    [
        "Accept-Ranges", "Cache-Control", "Content-Disposition", "Content-Encoding", "Content-Language",
        "Content-Range", "Content-Type", "ETag", "Expires", "Last-Modified", "Vary",
    ];

    private readonly MirrorSiteOptions _options;
    private readonly SemaphoreSlim _concurrency;
    private readonly HttpClient _client;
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
        if (upstream.Port != (upstream.Scheme == Uri.UriSchemeHttps ? 443 : 80)) throw new ArgumentException("The mirror upstream must use the default public port for its scheme (80 or 443).", nameof(options));
        if (!string.IsNullOrEmpty(upstream.Query) || !string.IsNullOrEmpty(upstream.Fragment)) throw new ArgumentException("The mirror upstream origin must not contain a query or fragment.", nameof(options));
        try
        {
            ValidateTargetUri(upstream);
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
        if (path != "/" && (path.Contains("//", StringComparison.Ordinal) || path.Contains("\\", StringComparison.Ordinal) || path.Contains("?", StringComparison.Ordinal) || path.Contains("#", StringComparison.Ordinal) || path.Any(char.IsWhiteSpace) || path.Split('/').Any(segment => segment is "." or "..")))
            throw new ArgumentException("The mirror upstream base path contains an unsupported segment.", nameof(options));
        if (options.MaxRedirects is < 0 or > 10) throw new ArgumentOutOfRangeException(nameof(options), "MaxRedirects must be between 0 and 10.");
        if (options.MaxResponseBodyBytes is < 1 or > 1024L * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(options), "MaxResponseBodyBytes must be between 1 byte and 1 GiB.");
        if (options.RequestTimeout <= TimeSpan.Zero || options.IdleReadTimeout <= TimeSpan.Zero || options.ConnectTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "Mirror timeouts must be positive.");
        if (options.MaxConcurrentRequests is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(options), "MaxConcurrentRequests must be between 1 and 1024.");
        if (string.IsNullOrWhiteSpace(options.UserAgent) || options.UserAgent.Length > 200 || options.UserAgent.Contains('\r') || options.UserAgent.Contains('\n'))
            throw new ArgumentException("UserAgent must be a single non-empty header value of at most 200 characters.", nameof(options));
        _concurrency = new SemaphoreSlim(options.MaxConcurrentRequests, options.MaxConcurrentRequests);
        _client = new HttpClient(CreateHandler(), disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    public async Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var cancellationToken = context.RequestAborted;
        var method = context.Request.Method;
        if (!HttpMethods.IsGet(method) && !HttpMethods.IsHead(method))
        {
            await WriteProblemAsync(context, StatusCodes.Status405MethodNotAllowed, "Method not allowed. This mirror serves GET and HEAD only.", "GET, HEAD").ConfigureAwait(false);
            return;
        }
        if (!_concurrency.Wait(0))
        {
            await WriteProblemAsync(context, StatusCodes.Status503ServiceUnavailable, "The mirror is busy. Try again shortly.", retryAfter: "1").ConfigureAwait(false);
            return;
        }
        try
        {
            var target = BuildUpstreamUri(context);
            var forwarded = CaptureForwardHeaders(context.Request.Headers);
            using var response = await SendWithRedirectsAsync(method, target, forwarded, cancellationToken).ConfigureAwait(false);
            await RelayResponseAsync(context, response, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The client went away; there is no response left to write.
        }
        catch (MirrorTimeoutException)
        {
            await WriteProblemAsync(context, StatusCodes.Status504GatewayTimeout, "The upstream did not respond in time.").ConfigureAwait(false);
        }
        catch (MirrorNotFoundException)
        {
            await WriteProblemAsync(context, StatusCodes.Status404NotFound, "Not found.").ConfigureAwait(false);
        }
        catch (MirrorPolicyException)
        {
            await WriteProblemAsync(context, StatusCodes.Status502BadGateway, "The requested content could not be fetched from a public upstream.").ConfigureAwait(false);
        }
        catch (HttpRequestException)
        {
            await WriteProblemAsync(context, StatusCodes.Status502BadGateway, "The upstream could not be reached.").ConfigureAwait(false);
        }
        catch (IOException)
        {
            await WriteProblemAsync(context, StatusCodes.Status502BadGateway, "The upstream connection failed.").ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            await WriteProblemAsync(context, StatusCodes.Status504GatewayTimeout, "The upstream did not respond in time.").ConfigureAwait(false);
        }
        finally
        {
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

    private async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectTimeout.CancelAfter(_options.ConnectTimeout);
        try
        {
            var addresses = await ResolveAndValidateAsync(context.DnsEndPoint.Host, connectTimeout.Token).ConfigureAwait(false);
            var address = addresses[0];
            if (_options.TestStreamConnector is not null)
            {
                return await _options.TestStreamConnector(address, context.DnsEndPoint.Port, connectTimeout.Token).ConfigureAwait(false);
            }
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), connectTimeout.Token).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
        catch (OperationCanceledException) when (connectTimeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new MirrorTimeoutException();
        }
    }

    private async ValueTask<IPAddress[]> ResolveAndValidateAsync(string host, CancellationToken cancellationToken)
    {
        host = NormalizeHost(host);
        if (IPAddress.TryParse(host, out var literal))
        {
            if (!PublicAddressPolicy.IsPublicAddress(literal)) throw new MirrorPolicyException("The upstream target address is not public.");
            return [literal];
        }
        if (!IsPlausiblePublicHostName(host)) throw new MirrorPolicyException("The upstream target host name is not a plausible public DNS name.");

        IPAddress[] addresses;
        try
        {
            addresses = _options.TestDnsResolver is not null
                ? await _options.TestDnsResolver(host, cancellationToken).ConfigureAwait(false)
                : await Dns.GetHostAddressesAsync(host, cancellationToken).WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (exception is SocketException or TimeoutException)
        {
            throw new MirrorPolicyException("The upstream host name could not be resolved.");
        }
        if (addresses is null || addresses.Length == 0) throw new MirrorPolicyException("The upstream host name did not resolve to any address.");
        foreach (var address in addresses)
        {
            if (!PublicAddressPolicy.IsPublicAddress(address)) throw new MirrorPolicyException("The upstream host resolves to a non-public address.");
        }
        return addresses;
    }

    private static void ValidateTargetUri(Uri uri)
    {
        if (!uri.IsAbsoluteUri) throw new MirrorPolicyException("The upstream target must be absolute.");
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) throw new MirrorPolicyException("Only HTTP and HTTPS upstreams are supported.");
        if (!string.IsNullOrEmpty(uri.UserInfo)) throw new MirrorPolicyException("Credentials in upstream URLs are not allowed.");
        if (uri.Port != (uri.Scheme == Uri.UriSchemeHttps ? 443 : 80)) throw new MirrorPolicyException("Upstream ports are restricted to the scheme default.");
        if (!string.IsNullOrEmpty(uri.Fragment)) throw new MirrorPolicyException("Upstream targets must not include a fragment.");
        if (string.IsNullOrEmpty(uri.Host)) throw new MirrorPolicyException("The upstream target has no host.");
        var host = NormalizeHost(uri.IdnHost);
        if (IPAddress.TryParse(host, out var literal))
        {
            if (!PublicAddressPolicy.IsPublicAddress(literal)) throw new MirrorPolicyException("The upstream target address is not public.");
            return;
        }
        if (!IsPlausiblePublicHostName(host)) throw new MirrorPolicyException("The upstream target host name is not a plausible public DNS name.");
    }

    private static string NormalizeHost(string host) => host.Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant();

    private static bool IsPlausiblePublicHostName(string host)
    {
        if (host.Length is 0 or > 253 || !host.Contains('.')) return false;
        if (host.Equals("localhost", StringComparison.Ordinal) || host.EndsWith(".localhost", StringComparison.Ordinal)) return false;
        foreach (var label in host.Split('.'))
        {
            if (label.Length is 0 or > 63) return false;
            if (label[0] == '-' || label[^1] == '-') return false;
            foreach (var character in label)
            {
                if (!(char.IsAsciiLetterOrDigit(character) || character == '-')) return false;
            }
        }
        return true;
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

    private async Task<HttpResponseMessage> SendWithRedirectsAsync(string method, Uri initialUri, List<(string Name, string Value)> forwarded, CancellationToken cancellationToken)
    {
        var currentUri = initialUri;
        var visited = new HashSet<string>(StringComparer.Ordinal) { initialUri.AbsoluteUri };
        for (var redirectCount = 0; ; redirectCount++)
        {
            ValidateTargetUri(currentUri);
            await ResolveAndValidateAsync(currentUri.IdnHost, cancellationToken).ConfigureAwait(false);

            using var request = new HttpRequestMessage(new HttpMethod(method), currentUri);
            request.Headers.TryAddWithoutValidation("User-Agent", _options.UserAgent);
            foreach (var (name, value) in forwarded) request.Headers.TryAddWithoutValidation(name, value);

            HttpResponseMessage response;
            using (var headerTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                headerTimeout.CancelAfter(_options.RequestTimeout);
                try
                {
                    response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, headerTimeout.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    throw new MirrorTimeoutException();
                }
                catch (HttpRequestException exception) when (exception.InnerException is MirrorPolicyException)
                {
                    throw new MirrorPolicyException("The upstream connection was rejected by the public-target policy.");
                }
                catch (HttpRequestException exception) when (exception.InnerException is MirrorTimeoutException)
                {
                    throw new MirrorTimeoutException();
                }
            }

            if (!IsRedirectStatus(response.StatusCode)) return response;
            var location = response.Headers.Location;
            if (!_options.FollowRedirects || location is null || redirectCount >= _options.MaxRedirects)
            {
                response.Dispose();
                throw new MirrorPolicyException("The upstream redirect cannot be followed within the configured limit.");
            }
            Uri nextUri;
            try
            {
                nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
            }
            catch (UriFormatException)
            {
                response.Dispose();
                throw new MirrorPolicyException("The upstream redirect target is malformed.");
            }
            response.Dispose();
            ValidateTargetUri(nextUri);
            if (currentUri.Scheme == Uri.UriSchemeHttps && nextUri.Scheme == Uri.UriSchemeHttp)
                throw new MirrorPolicyException("The upstream redirect downgrades HTTPS to HTTP.");
            nextUri = new Uri(nextUri.GetLeftPart(UriPartial.Query), UriKind.Absolute);
            if (!visited.Add(nextUri.AbsoluteUri)) throw new MirrorPolicyException("The upstream redirect loops.");
            currentUri = nextUri;
        }
    }

    private static bool IsRedirectStatus(HttpStatusCode statusCode)
        => statusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect;

    private async Task RelayResponseAsync(HttpContext context, HttpResponseMessage upstream, CancellationToken cancellationToken)
    {
        var contentLength = upstream.Content.Headers.ContentLength;
        if (contentLength is not null && contentLength.Value > _options.MaxResponseBodyBytes) throw new MirrorPolicyException("The upstream response exceeds the configured size limit.");

        context.Response.StatusCode = (int)upstream.StatusCode;
        foreach (var header in RelayedResponseHeaders)
        {
            if (upstream.Headers.TryGetValues(header, out var values) || upstream.Content.Headers.TryGetValues(header, out values))
            {
                context.Response.Headers[header] = new StringValues([.. values]);
            }
        }
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        if (contentLength is not null) context.Response.ContentLength = contentLength.Value;

        if (HttpMethods.IsHead(context.Request.Method) || upstream.StatusCode is HttpStatusCode.NoContent or HttpStatusCode.ResetContent or HttpStatusCode.NotModified) return;

        await using var upstreamStream = await upstream.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        var buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        try
        {
            long total = 0;
            while (true)
            {
                int read;
                using (var idleTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
                {
                    idleTimeout.CancelAfter(_options.IdleReadTimeout);
                    try
                    {
                        read = await upstreamStream.ReadAsync(buffer.AsMemory(0, buffer.Length), idleTimeout.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                    {
                        throw new MirrorTimeoutException();
                    }
                }
                if (read == 0) break;
                total += read;
                if (total > _options.MaxResponseBodyBytes) throw new MirrorPolicyException("The upstream response exceeds the configured size limit.");
                await context.Response.Body.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                // Flush every relayed chunk so event-stream (SSE) and other slow upstream streams reach the client promptly.
                await context.Response.Body.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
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
        _concurrency.Dispose();
    }

    private sealed class MirrorPolicyException : Exception
    {
        public MirrorPolicyException(string message) : base(message) { }
    }

    private sealed class MirrorNotFoundException : Exception
    {
    }

    private sealed class MirrorTimeoutException : Exception
    {
    }
}
