using System.Net;
using System.Security.Authentication;

namespace TsubasaSharp.RuleSets.Feed;

internal sealed record FeedHttpGetResult(byte[]? Body, string? ETag, bool NotModified);

/// <summary>
/// Small, bounded HTTPS transport for the GitHub release feed. Redirects are followed manually
/// only to named GitHub hosts; cookies and automatic decompression are disabled for the owned
/// client. Error details contain neither URLs nor response data.
/// </summary>
internal sealed class RuleSetFeedHttpTransport : IDisposable
{
    private static readonly HashSet<string> AllowedHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    };

    private readonly HttpClient _client;
    private readonly bool _ownsClient;
    private readonly TimeProvider _time;
    private readonly RuleSetFeedOptions _options;
    private bool _disposed;

    public RuleSetFeedHttpTransport(RuleSetFeedOptions options, TimeProvider time, HttpClient? client = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(time);
        _options = options;
        _time = time;
        if (client is null)
        {
            _client = new HttpClient(CreateHandler(options), disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
            _ownsClient = true;
        }
        else
        {
            _client = client;
            _ownsClient = false;
        }
    }

    internal RuleSetFeedHttpTransport(RuleSetFeedOptions options, TimeProvider time, HttpMessageHandler handler)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(handler);
        _options = options;
        _time = time;
        _client = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
        _ownsClient = true;
    }

    private static SocketsHttpHandler CreateHandler(RuleSetFeedOptions options) => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.None,
        ConnectTimeout = options.RequestTimeout,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
    };

    public async Task<FeedHttpGetResult> GetAsync(
        Uri uri,
        string? ifNoneMatch,
        long maxBytes,
        string purpose,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(uri);
        if (maxBytes <= 0) throw new ArgumentOutOfRangeException(nameof(maxBytes));

        try
        {
            int hop = 0;
            while (true)
            {
                EnsureAllowed(uri);
                using var request = new HttpRequestMessage(HttpMethod.Get, uri);
                request.Headers.TryAddWithoutValidation("User-Agent", "TsubasaSharp.RuleSets.Feed/0.7.0");
                request.Headers.TryAddWithoutValidation("Accept", "application/vnd.github+json, application/json");
                request.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");
                if (hop == 0 && ifNoneMatch is not null) request.Headers.TryAddWithoutValidation("If-None-Match", ifNoneMatch);

                using var timeout = new CancellationTokenSource(_options.RequestTimeout, _time);
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
                using HttpResponseMessage response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, linked.Token).ConfigureAwait(false);

                Uri? finalUri = response.RequestMessage?.RequestUri;
                if (finalUri is not null && !SameUri(finalUri, uri))
                    throw new RuleSetFeedException(RuleSetFeedReason.RedirectRejected, "The HTTP client followed a redirect without allowlist validation.");

                if (response.StatusCode == HttpStatusCode.NotModified)
                {
                    if (hop == 0 && ifNoneMatch is not null)
                        return new FeedHttpGetResult(null, SafeETag(response), NotModified: true);
                    throw new RuleSetFeedException(RuleSetFeedReason.UnexpectedNotModified, "GitHub returned HTTP 304 without a conditional request.");
                }

                if (IsRedirect(response.StatusCode))
                {
                    if (hop >= _options.MaxRedirects)
                        throw new RuleSetFeedException(RuleSetFeedReason.TooManyRedirects, "GitHub returned more redirects than the configured limit.");
                    Uri? location = response.Headers.Location;
                    if (location is null) throw new RuleSetFeedException(RuleSetFeedReason.RedirectRejected, "The GitHub response has no usable redirect location.");
                    Uri next;
                    try { next = location.IsAbsoluteUri ? location : new Uri(uri, location); }
                    catch (UriFormatException ex)
                    {
                        throw new RuleSetFeedException(RuleSetFeedReason.RedirectRejected, "The GitHub redirect location is invalid.", ex);
                    }
                    EnsureAllowed(next);
                    uri = next;
                    hop++;
                    continue;
                }

                if (response.StatusCode != HttpStatusCode.OK)
                    throw new RuleSetFeedException(RuleSetFeedReason.HttpStatusError, "The GitHub " + purpose + " request returned HTTP " + ((int)response.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture) + ".");

                long? declared = response.Content.Headers.ContentLength;
                if (declared is long declaredLength && declaredLength > maxBytes)
                    throw new RuleSetFeedException(RuleSetFeedReason.ResponseTooLarge, "The GitHub " + purpose + " response exceeds the configured size limit.");

                using Stream stream = await response.Content.ReadAsStreamAsync(linked.Token).ConfigureAwait(false);
                byte[] body = await ReadBoundedAsync(stream, maxBytes, purpose, linked.Token).ConfigureAwait(false);
                if (declared is long contentLength && contentLength != body.LongLength)
                    throw new RuleSetFeedException(RuleSetFeedReason.IncompleteDownload, "The GitHub " + purpose + " response ended before its declared length.");
                return new FeedHttpGetResult(body, SafeETag(response), NotModified: false);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new RuleSetFeedException(RuleSetFeedReason.Timeout, "The GitHub feed request timed out.");
        }
        catch (HttpRequestException ex)
        {
            if (ContainsTlsFailure(ex))
                throw new RuleSetFeedException(RuleSetFeedReason.TlsValidationFailed, "The GitHub feed TLS validation failed.", ex);
            throw new RuleSetFeedException(RuleSetFeedReason.NetworkError, "The GitHub feed request failed at the network layer.", ex);
        }
        catch (IOException ex)
        {
            throw new RuleSetFeedException(RuleSetFeedReason.IncompleteDownload, "The GitHub feed response was interrupted.", ex);
        }
    }

    private static async Task<byte[]> ReadBoundedAsync(Stream stream, long maxBytes, string purpose, CancellationToken cancellationToken)
    {
        using var memory = new MemoryStream();
        byte[] chunk = new byte[81_920];
        while (true)
        {
            int read = await stream.ReadAsync(chunk.AsMemory(0, chunk.Length), cancellationToken).ConfigureAwait(false);
            if (read == 0) break;
            if (memory.Length + read > maxBytes)
                throw new RuleSetFeedException(RuleSetFeedReason.ResponseTooLarge, "The GitHub " + purpose + " response exceeds the configured size limit.");
            memory.Write(chunk, 0, read);
        }
        return memory.ToArray();
    }

    private static bool IsRedirect(HttpStatusCode status) => status is
        HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther or
        HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect;

    private static void EnsureAllowed(Uri uri)
    {
        if (!uri.IsAbsoluteUri || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            uri.UserInfo.Length != 0 || uri.Port != 443 || !AllowedHosts.Contains(uri.Host) || uri.Fragment.Length != 0)
            throw new RuleSetFeedException(RuleSetFeedReason.RedirectRejected, "Only allowlisted GitHub HTTPS endpoints may be accessed.");
    }

    private static bool SameUri(Uri a, Uri b) =>
        string.Equals(a.Scheme, b.Scheme, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.Host, b.Host, StringComparison.OrdinalIgnoreCase) &&
        a.Port == b.Port &&
        string.Equals(a.PathAndQuery, b.PathAndQuery, StringComparison.Ordinal);

    private static string? SafeETag(HttpResponseMessage response)
    {
        string? tag = response.Headers.ETag?.Tag;
        if (tag is null || tag.Length == 0 || tag.Length > 512) return null;
        foreach (char c in tag)
        {
            if (char.IsControl(c)) return null;
        }
        return tag;
    }

    private static bool ContainsTlsFailure(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is AuthenticationException) return true;
        }
        return false;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_ownsClient) _client.Dispose();
    }
}
