using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace TsubasaSharp.Acme;

/// <summary>Secret source for a Cloudflare API token. Implementations must not persist or log the token.</summary>
public interface ICloudflareCredentialProvider
{
    ValueTask<string> GetApiTokenAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Reads the API token from an environment variable at the time of each provider call. The default
/// variable is TSUBASA_CLOUDFLARE_API_TOKEN. The token is held only in memory for the duration of a call.
/// </summary>
public sealed class EnvironmentCloudflareCredentialProvider : ICloudflareCredentialProvider
{
    public const string DefaultVariableName = "TSUBASA_CLOUDFLARE_API_TOKEN";

    private readonly string _variableName;
    private readonly Func<string, string?> _readVariable;

    public EnvironmentCloudflareCredentialProvider(string variableName = DefaultVariableName, Func<string, string?>? readVariable = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(variableName);
        _variableName = variableName;
        _readVariable = readVariable ?? Environment.GetEnvironmentVariable;
    }

    public string VariableName => _variableName;

    public ValueTask<string> GetApiTokenAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string? token;
        try
        {
            token = _readVariable(_variableName);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw new DnsProviderConfigurationException($"The Cloudflare API token environment variable {_variableName} could not be read.", ex);
        }

        if (string.IsNullOrWhiteSpace(token))
        {
            throw new DnsProviderConfigurationException($"The Cloudflare API token environment variable {_variableName} is not set or is empty.");
        }

        return ValueTask.FromResult(token);
    }

    public override string ToString() => $"EnvironmentCloudflareCredentialProvider({_variableName})";
}

public sealed record CloudflareDns01ProviderOptions
{
    public Uri ApiBaseUrl { get; init; } = new("https://api.cloudflare.com/client/v4/");

    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>Retries after HTTP 429/503, a request timeout or a transport failure. Zero disables retries.</summary>
    public int MaxRetryAttempts { get; init; } = 2;

    public TimeSpan RetryBaseDelay { get; init; } = TimeSpan.FromSeconds(1);

    public TimeSpan RetryMaxDelay { get; init; } = TimeSpan.FromSeconds(30);

    public double JitterFraction { get; init; } = 0.2;

    /// <summary>Upper bound on pages requested while listing zones or records. A larger result set is an error, never a silent truncation.</summary>
    public int MaxPages { get; init; } = 50;

    public int PageSize { get; init; } = 50;

    public string UserAgent { get; init; } = "TsubasaSharp.Acme/0.1";

    public int MaxDiagnosticErrors { get; init; } = 4;

    public int MaxDiagnosticLength { get; init; } = 200;
}

/// <summary>
/// Cloudflare DNS API v4 adapter (plain HttpClient, no vendor SDK). It implements only the DNS-01
/// operations needed by ACME: locating a zone, creating a TXT record, polling for that record and
/// deleting it by id. Credentials come from an <see cref="ICloudflareCredentialProvider"/> and are
/// only ever placed in the Authorization header. HTTP 429/503, timeouts and transport errors are
/// retried a bounded number of times (Retry-After is honoured); API diagnostics are bounded, strip
/// credentials and never echo the response body. Every API call is local to the given HttpClient,
/// so tests substitute a fake handler and no live Cloudflare endpoint is contacted by this project.
/// </summary>
public sealed class CloudflareDns01Provider : IDns01Provider
{
    private readonly HttpClient _http;
    private readonly ICloudflareCredentialProvider _credentials;
    private readonly IAcmeWaiter _waiter;
    private readonly IAcmeLogger _logger;
    private readonly Func<double> _jitterSource;
    private readonly TimeProvider _timeProvider;
    private readonly AcmeRetryPolicy _retryPolicy;
    private readonly CloudflareDns01ProviderOptions _options;
    private readonly Uri _apiBase;

    public CloudflareDns01Provider(
        HttpClient httpClient,
        ICloudflareCredentialProvider credentials,
        CloudflareDns01ProviderOptions? options = null,
        IAcmeWaiter? waiter = null,
        IAcmeLogger? logger = null,
        Func<double>? jitterSource = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(credentials);
        _http = httpClient;
        _credentials = credentials;
        _options = options ?? new CloudflareDns01ProviderOptions();
        _waiter = waiter ?? SystemAcmeWaiter.Instance;
        _logger = logger ?? NullAcmeLogger.Instance;
        _jitterSource = jitterSource ?? Random.Shared.NextDouble;
        _timeProvider = timeProvider ?? TimeProvider.System;

        if (_options.ApiBaseUrl is null || !_options.ApiBaseUrl.IsAbsoluteUri || _options.ApiBaseUrl.Scheme is not ("https" or "http"))
        {
            throw new ArgumentException("ApiBaseUrl must be an absolute http or https URL.", nameof(options));
        }

        if (_options.RequestTimeout <= TimeSpan.Zero || _options.RequestTimeout == Timeout.InfiniteTimeSpan)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "RequestTimeout must be a positive finite duration.");
        }

        if (_options.MaxRetryAttempts < 0 || _options.MaxRetryAttempts > 10)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxRetryAttempts must be between 0 and 10.");
        }

        if (_options.RetryBaseDelay < TimeSpan.Zero || _options.RetryMaxDelay < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Retry delays must be non-negative.");
        }

        if (double.IsNaN(_options.JitterFraction) || _options.JitterFraction is < 0 or > 1)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "JitterFraction must be between 0 and 1.");
        }

        if (_options.MaxPages < 1 || _options.MaxPages > 1000)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxPages must be between 1 and 1000.");
        }

        if (_options.PageSize < 1 || _options.PageSize > 5000)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "PageSize must be between 1 and 5000.");
        }

        if (_options.MaxDiagnosticErrors < 0 || _options.MaxDiagnosticErrors > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxDiagnosticErrors must be between 0 and 100.");
        }

        if (_options.MaxDiagnosticLength < 8 || _options.MaxDiagnosticLength > 4096)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxDiagnosticLength must be between 8 and 4096.");
        }

        _apiBase = new Uri(_options.ApiBaseUrl.AbsoluteUri.TrimEnd('/') + "/", UriKind.Absolute);
        _retryPolicy = new AcmeRetryPolicy(new AcmeRetryOptions
        {
            MaxRetryAfterRetries = _options.MaxRetryAttempts,
            BaseDelay = _options.RetryBaseDelay,
            MaxDelay = _options.RetryMaxDelay,
            JitterFraction = _options.JitterFraction,
        });
    }

    public string ProviderName => "Cloudflare";

    public async ValueTask<DnsZone> FindZoneAsync(string recordName, CancellationToken cancellationToken = default)
    {
        string name = DnsProviderNames.Normalize(recordName, nameof(recordName));
        string token = await GetTokenAsync(cancellationToken).ConfigureAwait(false);
        DnsZone? best = null;

        for (int page = 1; ; page++)
        {
            using JsonDocument document = await SendAsync(
                HttpMethod.Get,
                $"zones?per_page={_options.PageSize}&page={page}&status=active",
                token,
                "list zones",
                payload: null,
                cancellationToken).ConfigureAwait(false);
            JsonElement result = document.RootElement.GetProperty("result");
            if (result.ValueKind != JsonValueKind.Array)
            {
                throw InvalidResponse("list zones", "Cloudflare returned a zone list that was not a JSON array.");
            }

            foreach (JsonElement item in result.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                string? id = ReadString(item, "id");
                string? zoneName = ReadString(item, "name");
                if (string.IsNullOrWhiteSpace(id) || string.IsNullOrWhiteSpace(zoneName))
                {
                    continue;
                }

                string normalizedZone;
                try
                {
                    normalizedZone = DnsProviderNames.Normalize(zoneName, "name");
                }
                catch (ArgumentException)
                {
                    continue;
                }

                if (!DnsProviderNames.IsWithinZone(name, normalizedZone))
                {
                    continue;
                }

                if (best is null || normalizedZone.Length > best.Name.Length)
                {
                    best = new DnsZone(id.Trim(), normalizedZone);
                }
            }

            int? totalPages = ReadTotalPages(document.RootElement);
            bool hasMore = totalPages is { } total ? page < total : result.GetArrayLength() >= _options.PageSize;
            if (!hasMore)
            {
                break;
            }

            if (page >= _options.MaxPages)
            {
                throw new DnsProviderApiException(
                    ProviderName,
                    "list zones",
                    200,
                    "pagination_limit",
                    new[] { $"Cloudflare zone listing did not finish within {_options.MaxPages} pages; refusing to guess the zone. Increase MaxPages or use a more specific token scope." },
                    retryable: false);
            }
        }

        if (best is null)
        {
            throw new DnsProviderApiException(
                ProviderName,
                "list zones",
                200,
                "zone_not_found",
                new[] { $"No accessible active Cloudflare zone contains {name}. Check that the API token has Zone:Read permission for the zone and that the zone is active." },
                retryable: false);
        }

        return best;
    }

    public async ValueTask<DnsTxtRecord> CreateTxtRecordAsync(
        DnsZone zone,
        string recordName,
        string value,
        TimeSpan ttl,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(zone);
        string zoneId = RequireIdentifier(zone.Id, nameof(zone));
        string zoneName = DnsProviderNames.Normalize(zone.Name, nameof(zone));
        string name = DnsProviderNames.Normalize(recordName, nameof(recordName));
        ValidateRecordInZone(name, zoneName);
        ValidateTxtValue(value);
        ValidateTtl(ttl);
        long ttlSeconds = (long)Math.Round(ttl.TotalSeconds);
        string token = await GetTokenAsync(cancellationToken).ConfigureAwait(false);

        Dictionary<string, object?> payload = new()
        {
            ["type"] = "TXT",
            ["name"] = name,
            ["content"] = value,
            ["ttl"] = ttlSeconds,
        };
        using JsonDocument document = await SendAsync(
            HttpMethod.Post,
            $"zones/{Uri.EscapeDataString(zoneId)}/dns_records",
            token,
            "create TXT record",
            payload,
            cancellationToken).ConfigureAwait(false);
        JsonElement result = document.RootElement.GetProperty("result");
        if (result.ValueKind != JsonValueKind.Object)
        {
            throw InvalidResponse("create TXT record", "Cloudflare returned a created record that was not a JSON object.");
        }

        string? id = ReadString(result, "id");
        if (string.IsNullOrWhiteSpace(id))
        {
            throw InvalidResponse("create TXT record", "Cloudflare did not return a record id for the created TXT record.");
        }

        string? returnedName = ReadString(result, "name");
        if (returnedName is not null && !DnsProviderNames.NameEquals(returnedName, name))
        {
            throw InvalidResponse("create TXT record", "Cloudflare returned a record with a different name than requested.");
        }

        string? returnedContent = ReadString(result, "content");
        string content = value;
        if (returnedContent is not null)
        {
            content = NormalizeTxtContent(returnedContent);
            if (!string.Equals(content, NormalizeTxtContent(value), StringComparison.Ordinal))
            {
                throw InvalidResponse("create TXT record", "Cloudflare returned a record with different content than requested.");
            }
        }

        return new DnsTxtRecord(id.Trim(), zoneId, name, content);
    }

    public async ValueTask<IReadOnlyList<DnsTxtRecord>> GetTxtRecordsAsync(DnsZone zone, string recordName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(zone);
        string zoneId = RequireIdentifier(zone.Id, nameof(zone));
        string zoneName = DnsProviderNames.Normalize(zone.Name, nameof(zone));
        string name = DnsProviderNames.Normalize(recordName, nameof(recordName));
        ValidateRecordInZone(name, zoneName);
        string token = await GetTokenAsync(cancellationToken).ConfigureAwait(false);
        List<DnsTxtRecord> records = new();

        for (int page = 1; ; page++)
        {
            string query = $"zones/{Uri.EscapeDataString(zoneId)}/dns_records?type=TXT&name={Uri.EscapeDataString(name)}&per_page={_options.PageSize}&page={page}";
            using JsonDocument document = await SendAsync(HttpMethod.Get, query, token, "list TXT records", payload: null, cancellationToken).ConfigureAwait(false);
            JsonElement result = document.RootElement.GetProperty("result");
            if (result.ValueKind != JsonValueKind.Array)
            {
                throw InvalidResponse("list TXT records", "Cloudflare returned a record list that was not a JSON array.");
            }

            foreach (JsonElement item in result.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                string? id = ReadString(item, "id");
                string? itemName = ReadString(item, "name");
                string? content = ReadString(item, "content");
                if (string.IsNullOrWhiteSpace(id) || itemName is null || content is null)
                {
                    continue;
                }

                if (!DnsProviderNames.NameEquals(itemName, name))
                {
                    continue;
                }

                records.Add(new DnsTxtRecord(id.Trim(), zoneId, name, NormalizeTxtContent(content)));
            }

            int? totalPages = ReadTotalPages(document.RootElement);
            bool hasMore = totalPages is { } total ? page < total : result.GetArrayLength() >= _options.PageSize;
            if (!hasMore)
            {
                break;
            }

            if (page >= _options.MaxPages)
            {
                throw new DnsProviderApiException(
                    ProviderName,
                    "list TXT records",
                    200,
                    "pagination_limit",
                    new[] { $"Cloudflare TXT listing for {name} did not finish within {_options.MaxPages} pages; refusing to use a partial answer." },
                    retryable: false);
            }
        }

        return records;
    }

    public async ValueTask<bool> DeleteTxtRecordAsync(DnsZone zone, string recordId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(zone);
        string zoneId = RequireIdentifier(zone.Id, nameof(zone));
        string id = RequireIdentifier(recordId, nameof(recordId));
        string token = await GetTokenAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using JsonDocument document = await SendAsync(
                HttpMethod.Delete,
                $"zones/{Uri.EscapeDataString(zoneId)}/dns_records/{Uri.EscapeDataString(id)}",
                token,
                "delete TXT record",
                payload: null,
                cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (DnsProviderApiException ex) when (ex.StatusCode == 404 || string.Equals(ex.ApiErrorCode, "81044", StringComparison.Ordinal))
        {
            // Cloudflare reports 81044 / HTTP 404 for an already-removed record. Cleanup is idempotent.
            return false;
        }
    }

    public override string ToString() => $"CloudflareDns01Provider({_apiBase})";

    private async ValueTask<string> GetTokenAsync(CancellationToken cancellationToken)
    {
        string token = await _credentials.GetApiTokenAsync(cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new DnsProviderConfigurationException("The Cloudflare API token provider returned an empty token.");
        }

        string trimmed = token.Trim();
        foreach (char c in trimmed)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c))
            {
                throw new DnsProviderConfigurationException("The Cloudflare API token contains invalid whitespace or control characters.");
            }
        }

        return trimmed;
    }

    private async ValueTask<JsonDocument> SendAsync(
        HttpMethod method,
        string relativeUrl,
        string accessToken,
        string operation,
        object? payload,
        CancellationToken cancellationToken)
    {
        int maxAttempts = _options.MaxRetryAttempts + 1;
        for (int attempt = 1; ; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int statusCode = 0;
            string? body = null;
            string? requestId = null;
            TimeSpan? retryAfter = null;
            bool timedOut = false;
            string? transportMessage = null;

            using (HttpRequestMessage request = new(method, new Uri(_apiBase, relativeUrl)))
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                if (!string.IsNullOrEmpty(_options.UserAgent))
                {
                    request.Headers.TryAddWithoutValidation("User-Agent", _options.UserAgent);
                }

                if (payload is not null)
                {
                    request.Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
                }

                using CancellationTokenSource timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutSource.CancelAfter(_options.RequestTimeout);
                try
                {
                    using HttpResponseMessage response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeoutSource.Token).ConfigureAwait(false);
                    statusCode = (int)response.StatusCode;
                    requestId = ReadRequestId(response);
                    retryAfter = ReadRetryAfter(response);
                    body = await ReadBodyAsync(response, timeoutSource.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    timedOut = true;
                }
                catch (HttpRequestException ex)
                {
                    transportMessage = ex.Message;
                }
                catch (IOException ex)
                {
                    transportMessage = ex.Message;
                }
            }

            if (timedOut)
            {
                if (attempt <= _options.MaxRetryAttempts)
                {
                    TimeSpan retryDelay = _retryPolicy.ComputeDelay(attempt, retryAfter: null, _jitterSource());
                    _logger.Warning("acme.dns01.cloudflare.retry", $"Cloudflare {operation} exceeded the request timeout; retrying in {retryDelay.TotalSeconds:0.###}s (attempt {attempt}/{maxAttempts}).");
                    await _waiter.WaitAsync(retryDelay, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                throw new DnsProviderTimeoutException(
                    ProviderName,
                    operation,
                    _options.RequestTimeout,
                    $"Cloudflare {operation} exceeded the {_options.RequestTimeout.TotalSeconds:0.###}s request timeout after {attempt} attempt(s).");
            }

            if (transportMessage is not null)
            {
                if (attempt <= _options.MaxRetryAttempts)
                {
                    TimeSpan retryDelay = _retryPolicy.ComputeDelay(attempt, retryAfter: null, _jitterSource());
                    _logger.Warning("acme.dns01.cloudflare.retry", $"Cloudflare {operation} failed at the transport layer; retrying in {retryDelay.TotalSeconds:0.###}s (attempt {attempt}/{maxAttempts}).");
                    await _waiter.WaitAsync(retryDelay, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                throw new DnsProviderException(ProviderName, operation, $"Cloudflare {operation} failed with a transport error: {transportMessage}", retryable: true);
            }

            JsonDocument? document = null;
            string? parseFailure = null;
            if (!string.IsNullOrWhiteSpace(body))
            {
                try
                {
                    document = JsonDocument.Parse(body);
                }
                catch (JsonException)
                {
                    parseFailure = "Cloudflare API returned a response that was not valid JSON.";
                }
            }

            (string? errorCode, List<string> diagnostics) = document is null
                ? (null, new List<string>())
                : ExtractErrors(document.RootElement, accessToken);

            if (statusCode is 429 or 503)
            {
                document?.Dispose();
                if (attempt <= _options.MaxRetryAttempts)
                {
                    TimeSpan retryDelay = _retryPolicy.ComputeDelay(attempt, retryAfter, _jitterSource());
                    _logger.Warning("acme.dns01.cloudflare.retry", $"Cloudflare {operation} returned HTTP {statusCode}; retrying in {retryDelay.TotalSeconds:0.###}s (attempt {attempt}/{maxAttempts}).");
                    await _waiter.WaitAsync(retryDelay, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                if (diagnostics.Count == 0)
                {
                    diagnostics.Add($"Cloudflare returned HTTP {statusCode}.");
                }

                throw new DnsProviderApiException(ProviderName, operation, statusCode, errorCode, diagnostics, retryable: true, retryAfter: retryAfter, requestId: requestId);
            }

            if (statusCode is < 200 or >= 300)
            {
                document?.Dispose();
                if (diagnostics.Count == 0)
                {
                    diagnostics.Add($"Cloudflare returned HTTP {statusCode}.");
                }

                throw new DnsProviderApiException(ProviderName, operation, statusCode, errorCode, diagnostics, retryable: statusCode >= 500, retryAfter: retryAfter, requestId: requestId);
            }

            if (document is null)
            {
                throw InvalidResponse(operation, parseFailure ?? "Cloudflare API returned an empty response body.");
            }

            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("success", out JsonElement success)
                || success.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
                || !root.TryGetProperty("result", out _))
            {
                document.Dispose();
                throw InvalidResponse(operation, "Cloudflare API response did not contain a valid success/result envelope.");
            }

            if (!success.GetBoolean() || diagnostics.Count > 0)
            {
                document.Dispose();
                if (diagnostics.Count == 0)
                {
                    diagnostics.Add("Cloudflare reported an unsuccessful operation without structured error details.");
                }

                throw new DnsProviderApiException(ProviderName, operation, statusCode, errorCode, diagnostics, retryable: false, retryAfter: retryAfter, requestId: requestId);
            }

            return document;
        }
    }

    private DnsProviderApiException InvalidResponse(string operation, string diagnostic) =>
        new(ProviderName, operation, 200, "invalid_response", new[] { diagnostic }, retryable: false);

    private (string? Code, List<string> Diagnostics) ExtractErrors(JsonElement root, string accessToken)
    {
        List<string> diagnostics = new();
        string? firstCode = null;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("errors", out JsonElement errors) || errors.ValueKind != JsonValueKind.Array)
        {
            return (null, diagnostics);
        }

        foreach (JsonElement error in errors.EnumerateArray())
        {
            if (diagnostics.Count >= _options.MaxDiagnosticErrors)
            {
                break;
            }

            if (error.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            string? code = null;
            if (error.TryGetProperty("code", out JsonElement codeElement))
            {
                code = codeElement.ValueKind switch
                {
                    JsonValueKind.Number => codeElement.GetRawText(),
                    JsonValueKind.String => codeElement.GetString(),
                    _ => null,
                };
            }

            string? message = error.TryGetProperty("message", out JsonElement messageElement) && messageElement.ValueKind == JsonValueKind.String
                ? messageElement.GetString()
                : null;
            string? safeCode = Scrub(code, accessToken, 64);
            if (firstCode is null && safeCode is not null)
            {
                firstCode = safeCode;
            }

            string? safeMessage = Scrub(message, accessToken, _options.MaxDiagnosticLength);
            diagnostics.Add((safeCode is not null ? $"[{safeCode}] " : string.Empty) + (safeMessage ?? "Cloudflare returned an error without a message."));
        }

        return (firstCode, diagnostics);
    }

    private static string? Scrub(string? text, string accessToken, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string cleaned = text.Replace(accessToken, "[redacted]", StringComparison.Ordinal);
        StringBuilder builder = new(Math.Min(cleaned.Length, maxLength));
        bool pendingSpace = false;
        foreach (char c in cleaned)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c))
            {
                pendingSpace = builder.Length > 0;
                continue;
            }

            if (pendingSpace)
            {
                if (builder.Length >= maxLength)
                {
                    break;
                }

                builder.Append(' ');
                pendingSpace = false;
            }

            if (builder.Length >= maxLength)
            {
                break;
            }

            builder.Append(c);
        }

        string result = builder.ToString().Trim();
        return result.Length == 0 ? null : result;
    }

    private TimeSpan? ReadRetryAfter(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Retry-After", out IEnumerable<string>? values))
        {
            return null;
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        foreach (string value in values)
        {
            if (AcmeRetryPolicy.TryParseRetryAfter(value, now, out TimeSpan parsed))
            {
                return parsed;
            }
        }

        return null;
    }

    private static string? ReadRequestId(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("cf-ray", out IEnumerable<string>? values))
        {
            return null;
        }

        string? first = values.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(first))
        {
            return null;
        }

        first = first.Trim();
        if (first.Length > 64)
        {
            first = first[..64];
        }

        foreach (char c in first)
        {
            if (char.IsControl(c))
            {
                return null;
            }
        }

        return first;
    }

    private static async ValueTask<string> ReadBodyAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        const int MaxBodyCharacters = 1_000_000;
        await using Stream stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using StreamReader reader = new(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
        char[] buffer = new char[8192];
        StringBuilder builder = new();
        while (true)
        {
            int read = await reader.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            int remaining = MaxBodyCharacters - builder.Length;
            if (remaining <= 0)
            {
                break;
            }

            builder.Append(buffer, 0, Math.Min(read, remaining));
        }

        return builder.ToString();
    }

    private static string? ReadString(JsonElement element, string propertyName) =>
        element.TryGetProperty(propertyName, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static int? ReadTotalPages(JsonElement root)
    {
        if (root.TryGetProperty("result_info", out JsonElement info) && info.ValueKind == JsonValueKind.Object
            && info.TryGetProperty("total_pages", out JsonElement totalPages) && totalPages.ValueKind == JsonValueKind.Number
            && totalPages.TryGetInt32(out int pages) && pages >= 0)
        {
            return pages;
        }

        return null;
    }

    private static string RequireIdentifier(string? value, string parameterName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value, parameterName);
        string trimmed = value.Trim();
        if (trimmed.Length > 128)
        {
            throw new ArgumentException("The identifier is too long.", parameterName);
        }

        foreach (char c in trimmed)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_')
            {
                throw new ArgumentException("The identifier contains unsupported characters.", parameterName);
            }
        }

        return trimmed;
    }

    private static void ValidateRecordInZone(string recordName, string zoneName)
    {
        if (!DnsProviderNames.IsWithinZone(recordName, zoneName))
        {
            throw new ArgumentException($"The record name {recordName} is not inside the zone {zoneName}.", nameof(recordName));
        }
    }

    private static void ValidateTxtValue(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            throw new ArgumentException("The TXT value must not be empty.", nameof(value));
        }

        if (value.Length > 2048)
        {
            throw new ArgumentException("The TXT value exceeds 2048 characters.", nameof(value));
        }

        foreach (char c in value)
        {
            if (char.IsControl(c))
            {
                throw new ArgumentException("The TXT value contains control characters.", nameof(value));
            }
        }
    }

    private static void ValidateTtl(TimeSpan ttl)
    {
        long seconds = (long)Math.Round(ttl.TotalSeconds);
        bool valid = (seconds == 1 || seconds is >= 60 and <= 86400) && Math.Abs(ttl.TotalSeconds - seconds) < 0.000_001;
        if (!valid)
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), "TXT TTL must be 1 second (automatic) or between 60 and 86400 seconds.");
        }
    }

    private static string NormalizeTxtContent(string content)
    {
        string trimmed = content.Trim();
        if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
        {
            string inner = trimmed[1..^1];
            if (inner.IndexOfAny(new[] { '"', '\\' }) < 0)
            {
                return inner;
            }
        }

        return trimmed;
    }
}
