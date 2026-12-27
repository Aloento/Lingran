using System.Text;

namespace TsubasaSharp.V1.Nodes;

/// <summary>Bounded options for <see cref="SubscriptionReader"/>. HTTPS is required except for explicit loopback development.</summary>
public sealed class SubscriptionReaderOptions
{
    /// <summary>Timeout for each HTTP exchange, including reading the response body. Defaults to 15 seconds.</summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>Maximum accepted manifest response body size. Defaults to and is capped at 256 KiB.</summary>
    public int MaxResponseBytes { get; init; } = Ts1Limits.MaxDocumentBytes;

    /// <summary>Maximum number of redirects followed for one read; default 3, allowed range 0 through 5. Redirects never forward conditional validators.</summary>
    public int MaxRedirects { get; init; } = 3;

    /// <summary>Explicitly permits plain HTTP only for loopback hosts. The default is <see langword="false"/>.</summary>
    public bool AllowInsecureLoopbackHttp { get; init; }

    internal void Validate()
    {
        if (RequestTimeout <= TimeSpan.Zero || RequestTimeout > TimeSpan.FromMinutes(10))
        {
            throw new ArgumentOutOfRangeException(nameof(RequestTimeout));
        }

        if (MaxResponseBytes < 1 || MaxResponseBytes > Ts1Limits.MaxDocumentBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxResponseBytes));
        }

        if (MaxRedirects is < 0 or > 5)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxRedirects));
        }
    }
}

/// <summary>Server validators from the last successful read, used to make the next read conditional.</summary>
public sealed record SubscriptionValidators
{
    /// <summary>Creates a validated set of conditional-request values.</summary>
    public SubscriptionValidators(string? eTag = null, DateTimeOffset? lastModified = null)
    {
        if (eTag is not null && !IsValidETag(eTag))
        {
            throw new ArgumentException("The ETag is not a valid HTTP entity tag.", nameof(eTag));
        }

        ETag = eTag;
        LastModified = lastModified?.ToUniversalTime();
    }

    /// <summary>A validator set with neither an ETag nor a Last-Modified value.</summary>
    public static SubscriptionValidators None { get; } = new();

    /// <summary>The HTTP entity tag to send as <c>If-None-Match</c>, or <see langword="null"/>.</summary>
    public string? ETag { get; }

    /// <summary>The HTTP date to send as <c>If-Modified-Since</c>, or <see langword="null"/>.</summary>
    public DateTimeOffset? LastModified { get; }

    /// <summary>Whether any conditional validator is available.</summary>
    public bool HasValidators => ETag is not null || LastModified is not null;

    internal static string? NormalizeETagOrNull(string? eTag) => eTag is not null && IsValidETag(eTag) ? eTag : null;

    internal static bool IsValidETag(string eTag)
    {
        if (eTag.Length is < 2 or > 256) return false;
        string value = eTag;
        if (value.StartsWith("W/", StringComparison.Ordinal)) value = value[2..];
        if (value.Length < 2 || value[0] != '"' || value[^1] != '"') return false;
        for (int index = 1; index < value.Length - 1; index++)
        {
            char c = value[index];
            if (!(c == 0x21 || c is >= (char)0x23 and <= (char)0x7E)) return false;
        }

        return true;
    }

    /// <inheritdoc />
    public override string ToString() =>
        $"SubscriptionValidators {{ ETag = {(ETag is null ? "none" : "present")}, LastModified = {LastModified?.ToString("O") ?? "none"} }}";
}

/// <summary>A read-only HTTP GET request issued by <see cref="SubscriptionReader"/> to an injected transport.</summary>
public sealed record SubscriptionTransportRequest
{
    /// <summary>Creates a read request. The URL can contain a private token, so it is redacted from <see cref="ToString"/>.</summary>
    public SubscriptionTransportRequest(
        Uri requestUri,
        string? ifNoneMatch = null,
        DateTimeOffset? ifModifiedSince = null,
        int maxResponseBytes = Ts1Limits.MaxDocumentBytes)
    {
        ArgumentNullException.ThrowIfNull(requestUri);
        if (!requestUri.IsAbsoluteUri) throw new ArgumentException("The request URI must be absolute.", nameof(requestUri));
        if (maxResponseBytes < 1 || maxResponseBytes > Ts1Limits.MaxDocumentBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(maxResponseBytes));
        }

        RequestUri = requestUri;
        IfNoneMatch = ifNoneMatch;
        IfModifiedSince = ifModifiedSince?.ToUniversalTime();
        MaxResponseBytes = maxResponseBytes;
    }

    /// <summary>The GET target. Never write this value to logs without redaction.</summary>
    public Uri RequestUri { get; }

    /// <summary>Value for the <c>If-None-Match</c> header, when a previous ETag is available.</summary>
    public string? IfNoneMatch { get; }

    /// <summary>Value for the <c>If-Modified-Since</c> header, when a previous Last-Modified date is available.</summary>
    public DateTimeOffset? IfModifiedSince { get; }

    /// <summary>Maximum response body bytes the reader will accept.</summary>
    public int MaxResponseBytes { get; }

    /// <inheritdoc />
    public override string ToString() => "SubscriptionTransportRequest([redacted uri])";
}

/// <summary>A transport-level response. The reader validates status, media type, validators and body bounds.</summary>
public sealed class SubscriptionTransportResponse : IAsyncDisposable
{
    /// <summary>Stores response metadata and an optional caller-owned content stream.</summary>
    public SubscriptionTransportResponse(
        int statusCode,
        Stream? content = null,
        string? eTag = null,
        DateTimeOffset? lastModified = null,
        string? contentType = null,
        Uri? location = null)
    {
        if (statusCode is < 100 or > 599) throw new ArgumentOutOfRangeException(nameof(statusCode));
        StatusCode = statusCode;
        Content = content;
        ETag = eTag;
        LastModified = lastModified?.ToUniversalTime();
        ContentType = contentType;
        Location = location;
    }

    /// <summary>The HTTP status code.</summary>
    public int StatusCode { get; }

    /// <summary>The body stream for a 200 response; disposed with this response.</summary>
    public Stream? Content { get; }

    /// <summary>The ETag header value, if any.</summary>
    public string? ETag { get; }

    /// <summary>The Last-Modified header value in UTC, if any.</summary>
    public DateTimeOffset? LastModified { get; }

    /// <summary>The raw Content-Type header value, if any.</summary>
    public string? ContentType { get; }

    /// <summary>The Location header value, if any. Relative locations are resolved by the reader.</summary>
    public Uri? Location { get; }

    /// <summary>Disposes the response content stream.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Content is not null) await Content.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>Injected, cancellable transport for subscription GET requests. Implementations must not add credentials, cookies or uploads.</summary>
public interface ISubscriptionTransport
{
    /// <summary>Sends one GET request with the supplied conditional headers and returns the response metadata and optional body.</summary>
    ValueTask<SubscriptionTransportResponse> SendAsync(SubscriptionTransportRequest request, CancellationToken cancellationToken);
}

/// <summary>Outcome of one bounded subscription read.</summary>
public enum SubscriptionFetchOutcome
{
    /// <summary>A 200 response was received and its manifest was validated.</summary>
    Fetched,

    /// <summary>A conditional request received 304; the previous manifest should be kept.</summary>
    NotModified,
}

/// <summary>The result of a read. It never includes the subscription URL. Runtime policy is not changed by a read.</summary>
public sealed class SubscriptionReadResult
{
    internal SubscriptionReadResult(SubscriptionFetchOutcome outcome, Ts1NodeManifest? manifest, SubscriptionValidators validators)
    {
        Outcome = outcome;
        Manifest = manifest;
        Validators = validators;
    }

    /// <summary>Whether a new manifest was fetched or the previous version is still current.</summary>
    public SubscriptionFetchOutcome Outcome { get; }

    /// <summary>The new validated manifest when <see cref="Outcome"/> is <see cref="SubscriptionFetchOutcome.Fetched"/>; otherwise <see langword="null"/>.</summary>
    public Ts1NodeManifest? Manifest { get; }

    /// <summary>Validators to retain for the next read. On 304 these carry forward the prior values.</summary>
    public SubscriptionValidators Validators { get; }

    /// <inheritdoc />
    public override string ToString() =>
        $"SubscriptionReadResult {{ Outcome = {Outcome}, Manifest = {(Manifest is null ? "none" : Manifest.Count.ToString(System.Globalization.CultureInfo.InvariantCulture))} }}";
}

/// <summary>A bounded, URL-free subscription read failure. Details are intentionally omitted so URLs and tokens cannot leak.</summary>
public sealed class SubscriptionReadException : Exception
{
    /// <summary>Creates a failure carrying only a stable machine-readable code.</summary>
    public SubscriptionReadException(string code) : base($"TS1 subscription read failed ({code}).") => Code = code;

    /// <summary>Stable code: invalid_subscription_uri, insecure_scheme, uri_too_long, transport_error, timeout, too_many_redirects, invalid_redirect, unexpected_status, unexpected_not_modified, missing_body, response_too_large, unsupported_content_type, body_read_error.</summary>
    public string Code { get; }
}
