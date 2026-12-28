using System.Net;
using System.Net.Http.Headers;
using System.Text;

namespace TsubasaSharp.V1.Nodes;

/// <summary>Bounded, read-only TS1 subscription reader. It performs GET only, never stores or logs the URL and never uploads configuration.</summary>
public sealed class SubscriptionReader
{
    private const int ReadBufferSize = 8192;
    private readonly ISubscriptionTransport _transport;
    private readonly SubscriptionReaderOptions _options;

    /// <summary>Creates a reader over an injected transport; no network access occurs until <see cref="ReadAsync"/> is called.</summary>
    public SubscriptionReader(ISubscriptionTransport transport, SubscriptionReaderOptions? options = null)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        _options = options ?? new SubscriptionReaderOptions();
        _options.Validate();
    }

    /// <summary>The immutable options used by this reader.</summary>
    public SubscriptionReaderOptions Options => _options;

    /// <summary>
    /// Fetches a TS1 manifest or revalidates a previous one, returning a new manifest without changing any runtime state.
    /// Pass the previous result's <see cref="SubscriptionReadResult.Validators"/> to send If-None-Match and If-Modified-Since.
    /// </summary>
    public async Task<SubscriptionReadResult> ReadAsync(
        Uri subscriptionUri,
        SubscriptionValidators? validators = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(subscriptionUri);
        cancellationToken.ThrowIfCancellationRequested();
        ValidateSubscriptionUri(subscriptionUri, "invalid_subscription_uri", "insecure_scheme");

        Uri currentUri = subscriptionUri;
        SubscriptionValidators conditional = validators ?? SubscriptionValidators.None;
        int redirectCount = 0;

        while (true)
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(_options.RequestTimeout);
            var request = new SubscriptionTransportRequest(
                currentUri, conditional.ETag, conditional.LastModified, _options.MaxResponseBytes);

            SubscriptionTransportResponse response;
            try
            {
                response = await _transport.SendAsync(request, timeoutCts.Token).ConfigureAwait(false)
                    ?? throw new SubscriptionReadException("transport_error");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (SubscriptionReadException)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                throw new SubscriptionReadException("timeout");
            }
            catch (Exception)
            {
                throw new SubscriptionReadException("transport_error");
            }

            try
            {
                if (IsRedirectStatus(response.StatusCode))
                {
                    if (redirectCount >= _options.MaxRedirects) throw new SubscriptionReadException("too_many_redirects");
                    Uri nextUri = ResolveRedirect(currentUri, response.Location);
                    redirectCount++;
                    currentUri = nextUri;
                    // A validator belongs to the previous resource and is never forwarded to a redirect target.
                    conditional = SubscriptionValidators.None;
                    continue;
                }

                if (response.StatusCode == 304)
                {
                    if (!conditional.HasValidators) throw new SubscriptionReadException("unexpected_not_modified");
                    SubscriptionValidators merged = new(
                        SubscriptionValidators.NormalizeETagOrNull(response.ETag) ?? conditional.ETag,
                        response.LastModified ?? conditional.LastModified);
                    return new SubscriptionReadResult(SubscriptionFetchOutcome.NotModified, null, merged);
                }

                if (response.StatusCode != 200) throw new SubscriptionReadException("unexpected_status");
                ValidateContentType(response.ContentType);
                if (response.Content is null) throw new SubscriptionReadException("missing_body");

                byte[] body;
                try
                {
                    body = await ReadBoundedAsync(response.Content, _options.MaxResponseBytes, timeoutCts.Token).ConfigureAwait(false);
                }
                catch (SubscriptionReadException)
                {
                    throw;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (OperationCanceledException)
                {
                    throw new SubscriptionReadException("timeout");
                }
                catch (Exception)
                {
                    throw new SubscriptionReadException("body_read_error");
                }

                Ts1NodeManifest manifest = Ts1ManifestCodec.ParseUtf8(body);
                SubscriptionValidators nextValidators = new(
                    SubscriptionValidators.NormalizeETagOrNull(response.ETag), response.LastModified);
                return new SubscriptionReadResult(SubscriptionFetchOutcome.Fetched, manifest, nextValidators);
            }
            finally
            {
                try
                {
                    await response.DisposeAsync().ConfigureAwait(false);
                }
                catch
                {
                    // A transport supplied cleanup failure must not replace the bounded, URL-free outcome.
                }
            }
        }
    }

    private static bool IsRedirectStatus(int statusCode) => statusCode is 301 or 302 or 303 or 307 or 308;

    private Uri ResolveRedirect(Uri currentUri, Uri? location)
    {
        if (location is null) throw new SubscriptionReadException("invalid_redirect");
        Uri nextUri;
        if (location.IsAbsoluteUri)
        {
            nextUri = location;
        }
        else if (!Uri.TryCreate(currentUri, location, out Uri? combined))
        {
            throw new SubscriptionReadException("invalid_redirect");
        }
        else
        {
            nextUri = combined;
        }

        try
        {
            ValidateSubscriptionUri(nextUri, "invalid_redirect", "invalid_redirect");
        }
        catch (SubscriptionReadException)
        {
            throw new SubscriptionReadException("invalid_redirect");
        }

        return nextUri;
    }

    private void ValidateSubscriptionUri(Uri uri, string invalidCode, string schemeCode)
    {
        if (!uri.IsAbsoluteUri || string.IsNullOrEmpty(uri.Host) || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new SubscriptionReadException(invalidCode);
        }

        if (Encoding.UTF8.GetByteCount(uri.OriginalString) > Ts1Limits.MaxSubscriptionUriBytes)
        {
            throw new SubscriptionReadException(invalidCode == "invalid_subscription_uri" ? "uri_too_long" : invalidCode);
        }

        if (string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return;
        if (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            && _options.AllowInsecureLoopbackHttp && IsLoopbackHost(uri))
        {
            return;
        }

        throw new SubscriptionReadException(schemeCode);
    }

    private static bool IsLoopbackHost(Uri uri)
    {
        string host = uri.Host;
        if (host.Length > 1 && host[0] == '[' && host[^1] == ']') host = host[1..^1];
        if (IPAddress.TryParse(host, out IPAddress? address)) return IPAddress.IsLoopback(address);
        return uri.HostNameType == UriHostNameType.Dns
            && string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase);
    }

    private static void ValidateContentType(string? contentType)
    {
        if (contentType is null || !MediaTypeHeaderValue.TryParse(contentType, out MediaTypeHeaderValue? parsed)
            || parsed.MediaType is null
            || !string.Equals(parsed.MediaType, Ts1Formats.SubscriptionMediaType, StringComparison.OrdinalIgnoreCase))
        {
            throw new SubscriptionReadException("unsupported_content_type");
        }

        if (parsed.Parameters.Count == 0) return;
        if (parsed.Parameters.Count != 1) throw new SubscriptionReadException("unsupported_content_type");
        NameValueHeaderValue parameter = parsed.Parameters.First();
        if (!string.Equals(parameter.Name, "charset", StringComparison.OrdinalIgnoreCase))
        {
            throw new SubscriptionReadException("unsupported_content_type");
        }

        string? charset = parameter.Value?.Trim('"');
        if (!string.Equals(charset, "utf-8", StringComparison.OrdinalIgnoreCase))
        {
            throw new SubscriptionReadException("unsupported_content_type");
        }
    }

    private static async Task<byte[]> ReadBoundedAsync(Stream content, int maxBytes, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[ReadBufferSize];
        using var memory = new MemoryStream();
        while (true)
        {
            int read = await content.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
            if (read == 0) break;
            if (memory.Length + read > maxBytes) throw new SubscriptionReadException("response_too_large");
            memory.Write(buffer, 0, read);
        }

        return memory.ToArray();
    }
}
