using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;

namespace TsubasaSharp.V1.RuleSets.Update;

internal sealed record HttpFetchResult
{
    public required RuleSetUpdateReason FailureReason { get; init; }
    public string Detail { get; init; } = "";
    public int? StatusCode { get; init; }
    public byte[]? Body { get; init; }
    public string? ETag { get; init; }
    public bool NotModified { get; init; }
    public bool Succeeded => FailureReason == RuleSetUpdateReason.None;
}

/// <summary>
/// HTTPS-only fetching with manual same-origin-only redirects, bounded streaming reads, per-request
/// timeouts, no cookies/credentials/DPoP, conditional GET and bounded retries with exponential
/// downward jitter. TLS trust uses the platform default unless a test-only handler is supplied via
/// the internal constructor. No handler configuration comes from update data or options.
/// </summary>
internal sealed class UpdateHttpTransport : IDisposable
{
    private readonly HttpClient _client;
    private readonly RuleSetUpdateOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly Random _random;
    private readonly Uri _feedUri;

    public UpdateHttpTransport(RuleSetUpdateOptions options, TimeProvider timeProvider, Random random, HttpMessageHandler? testHandler)
    {
        _options = options;
        _timeProvider = timeProvider;
        _random = random;
        _feedUri = options.FeedUri;
        HttpMessageHandler handler = testHandler ?? CreateProductionHandler(options);
        _client = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
        _client.DefaultRequestHeaders.Clear();
    }

    private static HttpMessageHandler CreateProductionHandler(RuleSetUpdateOptions options) => new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        Credentials = null,
        PreAuthenticate = false,
        AutomaticDecompression = DecompressionMethods.None,
        ConnectTimeout = options.RequestTimeout,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    };

    public async Task<HttpFetchResult> FetchAsync(Uri uri, string? ifNoneMatch, int maxBytes, bool allowNotModified, CancellationToken cancellationToken)
    {
        HttpFetchResult? last = null;
        for (int attempt = 0; attempt < _options.Retry.MaxAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (attempt > 0)
            {
                TimeSpan delay = _options.Retry.ComputeBackoffDelay(attempt - 1, _random);
                await Task.Delay(delay, _timeProvider, cancellationToken).ConfigureAwait(false);
            }
            (HttpFetchResult result, bool retryable) = await FetchOnceAsync(uri, ifNoneMatch, maxBytes, allowNotModified, cancellationToken).ConfigureAwait(false);
            if (result.Succeeded || result.NotModified) return result;
            last = result;
            if (!retryable || attempt == _options.Retry.MaxAttempts - 1) return result;
        }
        return last!;
    }

    private bool IsAllowedFeedOrigin(Uri target)
    {
        return target.IsAbsoluteUri
            && string.Equals(target.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            && string.Equals(target.Host, _feedUri.Host, StringComparison.OrdinalIgnoreCase)
            && target.Port == _feedUri.Port
            && target.UserInfo.Length == 0;
    }

    private async Task<(HttpFetchResult Result, bool Retryable)> FetchOnceAsync(
        Uri initialUri, string? ifNoneMatch, int maxBytes, bool allowNotModified, CancellationToken cancellationToken)
    {
        using var timeout = new CancellationTokenSource(_options.RequestTimeout, _timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        CancellationToken token = linked.Token;
        try
        {
            Uri current = initialUri;
            for (int hop = 0; ; hop++)
            {
                if (!IsAllowedFeedOrigin(current))
                    return (Failure(RuleSetUpdateReason.RedirectRejected, "The request URI is not the configured HTTPS feed origin.", null), false);
                using var request = new HttpRequestMessage(HttpMethod.Get, current);
                if (ifNoneMatch is not null) request.Headers.TryAddWithoutValidation("If-None-Match", ifNoneMatch);
                using HttpResponseMessage response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
                int status = (int)response.StatusCode;
                if (status == 304)
                {
                    if (!allowNotModified || ifNoneMatch is null)
                        return (Failure(RuleSetUpdateReason.UnexpectedNotModified, "HTTP 304 was returned without a conditional request.", status), false);
                    string etag304 = response.Headers.ETag?.ToString() ?? ifNoneMatch;
                    return (new HttpFetchResult { FailureReason = RuleSetUpdateReason.None, StatusCode = 304, ETag = etag304, NotModified = true }, false);
                }
                if (IsRedirect(status))
                {
                    if (hop >= _options.MaxRedirects)
                        return (Failure(RuleSetUpdateReason.TooManyRedirects, "Redirect count exceeds the configured limit.", status), false);
                    Uri? location = response.Headers.Location;
                    if (location is null)
                        return (Failure(RuleSetUpdateReason.RedirectRejected, "Redirect response has no Location header.", status), false);
                    Uri target;
                    try { target = location.IsAbsoluteUri ? location : new Uri(current, location); }
                    catch (UriFormatException) { return (Failure(RuleSetUpdateReason.RedirectRejected, "Redirect Location is malformed.", status), false); }
                    if (!IsAllowedFeedOrigin(target))
                        return (Failure(RuleSetUpdateReason.RedirectRejected, "Redirect target is not the same HTTPS origin as the feed.", status), false);
                    current = target;
                    continue;
                }
                if (status != 200)
                {
                    bool retryable = status is 408 or 429 || (status >= 500 && status <= 599);
                    return (Failure(RuleSetUpdateReason.HttpStatusError, "HTTP status " + status + " from the update endpoint.", status), retryable);
                }

                string? etag = response.Headers.ETag?.ToString();
                long? contentLength = response.Content.Headers.ContentLength;
                using Stream stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
                byte[] body;
                try { body = await ReadLimitedAsync(stream, maxBytes, token).ConfigureAwait(false); }
                catch (ResponseTooLargeException)
                {
                    return (Failure(RuleSetUpdateReason.ResponseTooLarge, "The response exceeded the configured size limit.", status), false);
                }
                if (contentLength is not null && body.LongLength != contentLength.Value)
                    return (Failure(RuleSetUpdateReason.IncompleteDownload, "Response body length does not match Content-Length.", status), true);
                return (new HttpFetchResult { FailureReason = RuleSetUpdateReason.None, StatusCode = status, Body = body, ETag = etag }, false);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return (Failure(RuleSetUpdateReason.Timeout, "The update HTTP request timed out.", null), true);
        }
        catch (AuthenticationException)
        {
            return (Failure(RuleSetUpdateReason.TlsValidationFailed, "TLS certificate validation failed.", null), false);
        }
        catch (HttpRequestException ex)
        {
            if (HasAuthenticationFailure(ex))
                return (Failure(RuleSetUpdateReason.TlsValidationFailed, "TLS certificate validation failed.", ex.StatusCode is { } code ? (int)code : null), false);
            // Some TLS stacks surface a truncated response body as an HttpRequestException wrapping
            // an IOException (rather than throwing the IOException directly). Keep that failure
            // classified as an incomplete download on every platform; it remains retryable.
            for (Exception? inner = ex.InnerException; inner is not null; inner = inner.InnerException)
            {
                if (inner is IOException)
                    return (Failure(RuleSetUpdateReason.IncompleteDownload, "The HTTP response ended before it was complete.", null), true);
            }
            return (Failure(RuleSetUpdateReason.NetworkError, "The HTTPS request failed.", ex.StatusCode is { } status ? (int)status : null), true);
        }
        catch (IOException)
        {
            return (Failure(RuleSetUpdateReason.IncompleteDownload, "The HTTP response ended before it was complete.", null), true);
        }
        catch (SocketException)
        {
            return (Failure(RuleSetUpdateReason.NetworkError, "The HTTPS connection failed.", null), true);
        }
    }

    private static bool IsRedirect(int status) => status is 301 or 302 or 303 or 307 or 308;

    private static bool HasAuthenticationFailure(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is AuthenticationException) return true;
        }
        return false;
    }

    private static HttpFetchResult Failure(RuleSetUpdateReason reason, string detail, int? status) =>
        new() { FailureReason = reason, Detail = detail, StatusCode = status };

    private static async Task<byte[]> ReadLimitedAsync(Stream stream, int maxBytes, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[16 * 1024];
        using var output = new MemoryStream();
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0) break;
            if (output.Length + read > maxBytes) throw new ResponseTooLargeException();
            output.Write(buffer, 0, read);
        }
        return output.ToArray();
    }

    public void Dispose() => _client.Dispose();

    private sealed class ResponseTooLargeException : Exception { }
}
