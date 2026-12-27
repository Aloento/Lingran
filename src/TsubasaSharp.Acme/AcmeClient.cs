using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace TsubasaSharp.Acme;

public sealed record AcmeAccountRegistration
{
    public string? ContactEmail { get; init; }
    public bool TermsOfServiceAgreed { get; init; }
}

public interface IAcmeTransport
{
    Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken);
}

public sealed class HttpClientAcmeTransport : IAcmeTransport
{
    private readonly HttpClient _client;

    public HttpClientAcmeTransport(HttpClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
    }

    public Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        return _client.SendAsync(request, HttpCompletionOption.ResponseContentRead, cancellationToken);
    }
}

public sealed class AcmeClientOptions
{
    public required Uri DirectoryUrl { get; init; }
    public required AcmeAccountKey AccountKey { get; init; }
    public required IAcmeTransport Transport { get; init; }
    public IAcmeWaiter Waiter { get; init; } = SystemAcmeWaiter.Instance;
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
    public IAcmeLogger Logger { get; init; } = NullAcmeLogger.Instance;
    public AcmeRetryOptions Retry { get; init; } = new();
    public AcmePollingOptions Polling { get; init; } = new();
    public Func<double> JitterSource { get; init; } = Random.Shared.NextDouble;
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public string UserAgent { get; init; } = "TsubasaSharp.Acme/0.1";
    public int MaxBadNonceRetries { get; init; } = 2;
}

/// <summary>
/// Minimal ACME v2 (RFC 8555) protocol client for ECDSA P-256 account keys (ES256 JWS).
/// It implements directory/account/order/authorization/challenge/finalize/download operations,
/// nonce handling, badNonce retry, Retry-After aware backoff and polling. Keeping this a
/// standalone protocol seam lets a production build swap in Certes or another reviewed library.
/// </summary>
public sealed class AcmeClient
{
    private readonly AcmeClientOptions _options;
    private readonly AcmeRetryPolicy _retryPolicy;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private AcmeDirectory? _directory;
    private string? _nonce;
    private string? _accountUrl;

    public AcmeClient(AcmeClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.DirectoryUrl);
        ArgumentNullException.ThrowIfNull(options.AccountKey);
        ArgumentNullException.ThrowIfNull(options.Transport);
        if (!options.DirectoryUrl.IsAbsoluteUri)
        {
            throw new ArgumentException("DirectoryUrl must be absolute.", nameof(options));
        }

        if (options.MaxBadNonceRetries < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxBadNonceRetries must be non-negative.");
        }

        if (options.Polling.MaxPolls < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Polling.MaxPolls must be at least 1.");
        }

        _options = options;
        _retryPolicy = new AcmeRetryPolicy(options.Retry);
    }

    public Uri DirectoryUrl => _options.DirectoryUrl;

    public string? AccountUrl => _accountUrl;

    public AcmeAccountKey AccountKey => _options.AccountKey;

    public IAcmeLogger Logger => _options.Logger;

    public async Task<AcmeDirectory> GetDirectoryAsync(CancellationToken cancellationToken = default)
    {
        if (_directory is not null)
        {
            return _directory;
        }

        string url = _options.DirectoryUrl.ToString();
        AcmeResponse response = await SendPlainAsync(HttpMethod.Get, url, "application/json", cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccess)
        {
            throw CreateProtocolException(response, url);
        }

        JsonElement root = ParseJsonObject(response, url, "directory");
        AcmeDirectory directory = AcmeParsing.ParseDirectory(root, _options.DirectoryUrl);
        _directory = directory;
        _options.Logger.Information("acme.directory.loaded", $"ACME directory loaded from {url}.");
        return directory;
    }

    public async Task<AcmeAccount> CreateAccountAsync(AcmeAccountRegistration registration, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(registration);
        if (!registration.TermsOfServiceAgreed)
        {
            throw new ArgumentException("The ACME CA terms of service must be explicitly accepted (TermsOfServiceAgreed = true).", nameof(registration));
        }

        string? email = registration.ContactEmail;
        if (email is not null)
        {
            email = email.Trim();
            if (email.Length == 0 || email.Any(char.IsWhiteSpace) || !email.Contains('@') || email.StartsWith('@') || email.EndsWith('@'))
            {
                throw new ArgumentException("ContactEmail is not a valid email address.", nameof(registration));
            }
        }

        AcmeDirectory directory = await GetDirectoryAsync(cancellationToken).ConfigureAwait(false);
        if (directory.ExternalAccountRequired)
        {
            throw new AcmeProtocolException(
                "The ACME CA requires external account binding, which this prototype does not implement.",
                new AcmeProblem { Type = AcmeProblemTypes.ExternalAccountRequired, Detail = "External account binding is not supported by this prototype." },
                200,
                null,
                directory.NewAccount.ToString());
        }

        JsonObject payload = new() { ["termsOfServiceAgreed"] = true };
        if (email is not null)
        {
            payload["contact"] = new JsonArray(JsonValue.Create("mailto:" + email));
        }

        string newAccountUrl = directory.NewAccount.ToString();
        AcmeResponse response = await SendJwsAsync(newAccountUrl, payload, useJwk: true, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode is not (200 or 201))
        {
            throw CreateProtocolException(response, newAccountUrl);
        }

        string accountUrl = RequireLocation(response, directory.NewAccount, "newAccount");
        JsonElement root = ParseJsonObject(response, newAccountUrl, "newAccount");
        AcmeAccount account = AcmeParsing.ParseAccount(root, accountUrl);
        _accountUrl = accountUrl;
        _options.Logger.Information("acme.account.ready", $"ACME account at {accountUrl} has status {account.Status} (HTTP {response.StatusCode}).");
        return account;
    }

    public async Task<AcmeOrder> NewOrderAsync(IReadOnlyList<string> domains, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domains);
        IReadOnlyList<string> normalized = AcmeDnsNames.NormalizeDistinct(domains);
        AcmeDirectory directory = await GetDirectoryAsync(cancellationToken).ConfigureAwait(false);
        JsonArray identifiers = [];
        foreach (string domain in normalized)
        {
            identifiers.Add(new JsonObject { ["type"] = "dns", ["value"] = domain });
        }

        JsonObject payload = new() { ["identifiers"] = identifiers };
        string newOrderUrl = directory.NewOrder.ToString();
        AcmeResponse response = await SendJwsAsync(newOrderUrl, payload, useJwk: false, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != 201)
        {
            throw CreateProtocolException(response, newOrderUrl);
        }

        string orderUrl = RequireLocation(response, directory.NewOrder, "newOrder");
        JsonElement root = ParseJsonObject(response, newOrderUrl, "newOrder");
        AcmeOrder order = AcmeParsing.ParseOrder(root, orderUrl, response.RetryAfter);
        _options.Logger.Information("acme.order.created", $"ACME order created for {string.Join(", ", normalized)} at {orderUrl} (status {order.Status}).");
        return order;
    }

    public async Task<AcmeOrder> GetOrderAsync(string orderUrl, CancellationToken cancellationToken = default)
    {
        ValidateAbsoluteUrl(orderUrl, nameof(orderUrl));
        AcmeResponse response = await SendJwsAsync(orderUrl, payload: null, useJwk: false, cancellationToken).ConfigureAwait(false);
        JsonElement root = ParseJsonObject(response, orderUrl, "order");
        return AcmeParsing.ParseOrder(root, orderUrl, response.RetryAfter);
    }

    public async Task<AcmeAuthorization> GetAuthorizationAsync(string authorizationUrl, CancellationToken cancellationToken = default)
    {
        ValidateAbsoluteUrl(authorizationUrl, nameof(authorizationUrl));
        (AcmeAuthorization authorization, _) = await FetchAuthorizationAsync(authorizationUrl, cancellationToken).ConfigureAwait(false);
        return authorization;
    }

    public async Task<AcmeChallenge> TriggerChallengeAsync(string challengeUrl, CancellationToken cancellationToken = default)
    {
        ValidateAbsoluteUrl(challengeUrl, nameof(challengeUrl));
        AcmeResponse response = await SendJwsAsync(challengeUrl, new JsonObject(), useJwk: false, cancellationToken).ConfigureAwait(false);
        JsonElement root = ParseJsonObject(response, challengeUrl, "challenge");
        AcmeChallenge challenge = AcmeParsing.ParseChallenge(root);
        _options.Logger.Information("acme.challenge.triggered", $"ACME challenge {challenge.Type.ToWire()} at {challengeUrl} returned status {challenge.Status}.");
        return challenge;
    }

    public async Task<AcmeOrder> FinalizeOrderAsync(AcmeOrder order, byte[] csrDer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(order);
        ArgumentNullException.ThrowIfNull(csrDer);
        if (order.FinalizeUrl is null)
        {
            throw new InvalidOperationException("The ACME order has no finalize URL.");
        }

        JsonObject payload = new() { ["csr"] = Base64Url.Encode(csrDer) };
        AcmeResponse response = await SendJwsAsync(order.FinalizeUrl, payload, useJwk: false, cancellationToken).ConfigureAwait(false);
        JsonElement root = ParseJsonObject(response, order.FinalizeUrl, "finalize");
        AcmeOrder result = AcmeParsing.ParseOrder(root, order.Url, response.RetryAfter);
        _options.Logger.Information("acme.order.finalized", $"ACME order {order.Url} finalize returned status {result.Status}.");
        return result;
    }

    public async Task<string> DownloadCertificateAsync(string certificateUrl, CancellationToken cancellationToken = default)
    {
        ValidateAbsoluteUrl(certificateUrl, nameof(certificateUrl));
        AcmeResponse response = await SendJwsAsync(certificateUrl, payload: null, useJwk: false, cancellationToken).ConfigureAwait(false);
        string text = Encoding.UTF8.GetString(response.Body);
        if (!text.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
        {
            throw new AcmeProtocolException(
                "ACME certificate response did not contain a PEM certificate chain.",
                new AcmeProblem { Type = AcmeProblemTypes.Malformed, Detail = "Missing PEM certificate chain", Status = response.StatusCode },
                response.StatusCode,
                response.RetryAfter,
                certificateUrl);
        }

        return text.TrimEnd() + "\n";
    }

    /// <summary>Polls an authorization until it leaves the pending state (normally valid or invalid).</summary>
    public async Task<AcmeAuthorization> PollAuthorizationAsync(string authorizationUrl, CancellationToken cancellationToken = default)
    {
        ValidateAbsoluteUrl(authorizationUrl, nameof(authorizationUrl));
        (AcmeAuthorization authorization, AcmeResponse response) = await FetchAuthorizationAsync(authorizationUrl, cancellationToken).ConfigureAwait(false);
        int polls = 0;
        while (authorization.Status == AcmeAuthorizationStatus.Pending)
        {
            if (polls >= _options.Polling.MaxPolls)
            {
                throw new AcmePollingTimeoutException($"ACME authorization {authorizationUrl} was still pending after {_options.Polling.MaxPolls} polls.", authorizationUrl);
            }

            TimeSpan delay = _retryPolicy.ClampPollingDelay(response.RetryAfter ?? _options.Polling.DefaultInterval, _options.Polling.MaxDelay);
            _options.Logger.Debug("acme.authorization.poll", $"ACME authorization {authorizationUrl} is pending; waiting {FormatDelay(delay)} (poll {polls + 1}).");
            await _options.Waiter.WaitAsync(delay, cancellationToken).ConfigureAwait(false);
            polls++;
            (authorization, response) = await FetchAuthorizationAsync(authorizationUrl, cancellationToken).ConfigureAwait(false);
        }

        return authorization;
    }

    /// <summary>
    /// Polls an order while it is pending or processing. When initial is supplied from a previous
    /// response, its RetryAfter hint is honoured before the first poll.
    /// </summary>
    public async Task<AcmeOrder> PollOrderAsync(string orderUrl, AcmeOrder? initial = null, CancellationToken cancellationToken = default)
    {
        ValidateAbsoluteUrl(orderUrl, nameof(orderUrl));
        AcmeOrder order;
        TimeSpan? hint;
        if (initial is null)
        {
            order = await GetOrderAsync(orderUrl, cancellationToken).ConfigureAwait(false);
            hint = order.RetryAfter;
        }
        else
        {
            order = initial;
            hint = initial.RetryAfter;
        }

        int polls = 0;
        while (order.Status is AcmeOrderStatus.Pending or AcmeOrderStatus.Processing)
        {
            if (polls >= _options.Polling.MaxPolls)
            {
                throw new AcmePollingTimeoutException($"ACME order {orderUrl} was still {order.Status} after {_options.Polling.MaxPolls} polls.", orderUrl);
            }

            TimeSpan delay = _retryPolicy.ClampPollingDelay(hint ?? _options.Polling.DefaultInterval, _options.Polling.MaxDelay);
            _options.Logger.Debug("acme.order.poll", $"ACME order {orderUrl} is {order.Status}; waiting {FormatDelay(delay)} (poll {polls + 1}).");
            await _options.Waiter.WaitAsync(delay, cancellationToken).ConfigureAwait(false);
            polls++;
            order = await GetOrderAsync(orderUrl, cancellationToken).ConfigureAwait(false);
            hint = order.RetryAfter;
        }

        return order;
    }

    private async Task<(AcmeAuthorization Authorization, AcmeResponse Response)> FetchAuthorizationAsync(string authorizationUrl, CancellationToken cancellationToken)
    {
        AcmeResponse response = await SendJwsAsync(authorizationUrl, payload: null, useJwk: false, cancellationToken).ConfigureAwait(false);
        JsonElement root = ParseJsonObject(response, authorizationUrl, "authorization");
        return (AcmeParsing.ParseAuthorization(root, authorizationUrl), response);
    }

    private async Task<AcmeResponse> SendJwsAsync(string url, JsonNode? payload, bool useJwk, CancellationToken cancellationToken)
    {
        byte[] payloadBytes = payload is null ? [] : Encoding.UTF8.GetBytes(payload.ToJsonString());
        int badNonceRetries = 0;
        int rateLimitRetries = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            AcmeResponse response;
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                string nonce = _nonce ?? await FetchNonceUnlockedAsync(cancellationToken).ConfigureAwait(false);
                _nonce = null;
                using HttpRequestMessage request = CreateJwsRequest(url, payloadBytes, nonce, useJwk);
                response = await SendRawAsync(request, cancellationToken).ConfigureAwait(false);
                if (response.ReplayNonce is not null)
                {
                    _nonce = response.ReplayNonce;
                }
            }
            finally
            {
                _gate.Release();
            }

            if (response.IsSuccess)
            {
                return response;
            }

            AcmeProblem problem = AcmeParsing.ParseProblem(response.Body, response.StatusCode);
            if (problem.Type == AcmeProblemTypes.BadNonce && badNonceRetries < _options.MaxBadNonceRetries)
            {
                badNonceRetries++;
                _options.Logger.Warning("acme.nonce.retry", $"ACME server rejected a nonce (attempt {badNonceRetries}); retrying with a fresh nonce.");
                continue;
            }

            bool rateLimited = response.StatusCode == 429 || problem.Type == AcmeProblemTypes.RateLimited;
            bool serviceUnavailable = response.StatusCode == 503;
            if ((rateLimited || serviceUnavailable) && rateLimitRetries < _options.Retry.MaxRetryAfterRetries)
            {
                rateLimitRetries++;
                double jitterSample = NextJitter();
                TimeSpan delay = _retryPolicy.ComputeDelay(rateLimitRetries, response.RetryAfter, jitterSample);
                _options.Logger.Warning("acme.request.backoff", $"ACME server returned HTTP {response.StatusCode}; waiting {FormatDelay(delay)} before retry {rateLimitRetries} for {url}.");
                await _options.Waiter.WaitAsync(delay, cancellationToken).ConfigureAwait(false);
                continue;
            }

            throw CreateProtocolException(response, url, problem);
        }
    }

    private async Task<string> FetchNonceUnlockedAsync(CancellationToken cancellationToken)
    {
        AcmeDirectory directory = _directory ?? await GetDirectoryAsync(cancellationToken).ConfigureAwait(false);
        using HttpRequestMessage request = new(HttpMethod.Head, directory.NewNonce);
        request.Headers.UserAgent.ParseAdd(_options.UserAgent);
        AcmeResponse response = await SendRawAsync(request, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccess)
        {
            throw CreateProtocolException(response, directory.NewNonce.ToString());
        }

        if (string.IsNullOrWhiteSpace(response.ReplayNonce))
        {
            throw new AcmeProtocolException(
                "ACME newNonce response did not include a Replay-Nonce header.",
                new AcmeProblem { Type = AcmeProblemTypes.ServerInternal, Detail = "Missing Replay-Nonce header" },
                response.StatusCode,
                response.RetryAfter,
                directory.NewNonce.ToString());
        }

        return response.ReplayNonce;
    }

    private HttpRequestMessage CreateJwsRequest(string url, byte[] payloadBytes, string nonce, bool useJwk)
    {
        JsonObject header = new() { ["alg"] = "ES256", ["nonce"] = nonce, ["url"] = url };
        if (useJwk)
        {
            header["jwk"] = JsonNode.Parse(_options.AccountKey.CanonicalJwkJson);
        }
        else
        {
            header["kid"] = _accountUrl ?? throw new InvalidOperationException("An ACME account must be created before using kid-authenticated requests.");
        }

        string protectedB64 = Base64Url.Encode(Encoding.UTF8.GetBytes(header.ToJsonString()));
        string payloadB64 = Base64Url.Encode(payloadBytes);
        string signingInput = protectedB64 + "." + payloadB64;
        byte[] signature = _options.AccountKey.SignEs256(Encoding.ASCII.GetBytes(signingInput));
        string body = "{\"protected\":\"" + protectedB64 + "\",\"payload\":\"" + payloadB64 + "\",\"signature\":\"" + Base64Url.Encode(signature) + "\"}";
        HttpRequestMessage request = new(HttpMethod.Post, url)
        {
            Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body)),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/jose+json");
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.UserAgent.ParseAdd(_options.UserAgent);
        return request;
    }

    private async Task<AcmeResponse> SendPlainAsync(HttpMethod method, string url, string? accept, CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(method, url);
        if (accept is not null)
        {
            request.Headers.Accept.ParseAdd(accept);
        }

        request.Headers.UserAgent.ParseAdd(_options.UserAgent);
        return await SendRawAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private async Task<AcmeResponse> SendRawAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_options.RequestTimeout);
        try
        {
            using HttpResponseMessage message = await _options.Transport.SendAsync(request, timeoutCts.Token).ConfigureAwait(false);
            byte[] body = await message.Content.ReadAsByteArrayAsync(timeoutCts.Token).ConfigureAwait(false);
            string? location = message.Headers.Location?.ToString();
            if (location is not null)
            {
                Uri baseUri = message.RequestMessage?.RequestUri ?? request.RequestUri ?? throw new InvalidOperationException("ACME request has no URI.");
                if (Uri.TryCreate(baseUri, location, out Uri? resolved))
                {
                    location = resolved.ToString();
                }
            }

            string? retryAfterRaw = GetFirstHeader(message, "Retry-After");
            TimeSpan? retryAfter = null;
            if (retryAfterRaw is not null && AcmeRetryPolicy.TryParseRetryAfter(retryAfterRaw, _options.TimeProvider.GetUtcNow(), out TimeSpan parsedDelay))
            {
                retryAfter = parsedDelay;
            }

            return new AcmeResponse
            {
                StatusCode = (int)message.StatusCode,
                Body = body,
                Location = location,
                ContentType = message.Content.Headers.ContentType?.ToString() ?? string.Empty,
                RetryAfter = retryAfter,
                ReplayNonce = GetFirstHeader(message, "Replay-Nonce"),
            };
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new AcmeTransportException($"ACME request to {request.RequestUri} timed out after {_options.RequestTimeout}.");
        }
        catch (HttpRequestException ex)
        {
            throw new AcmeTransportException($"ACME transport failed for {request.RequestUri}: {ex.Message}", ex);
        }
        catch (IOException ex)
        {
            throw new AcmeTransportException($"ACME transport failed for {request.RequestUri}: {ex.Message}", ex);
        }
    }

    private static string? GetFirstHeader(HttpResponseMessage message, string name)
    {
        if (message.Headers.TryGetValues(name, out IEnumerable<string>? values))
        {
            return values.FirstOrDefault();
        }

        if (message.Content.Headers.TryGetValues(name, out values))
        {
            return values.FirstOrDefault();
        }

        return null;
    }

    private double NextJitter()
    {
        double value = _options.JitterSource();
        return double.IsFinite(value) ? Math.Clamp(value, 0.0, 1.0) : 0.0;
    }

    private JsonElement ParseJsonObject(AcmeResponse response, string requestUrl, string context)
    {
        return AcmeParsing.ParseJsonObject(response.Body, response.StatusCode, response.RetryAfter, requestUrl, context);
    }

    private static string RequireLocation(AcmeResponse response, Uri requestUri, string context)
    {
        if (string.IsNullOrWhiteSpace(response.Location))
        {
            throw new AcmeProtocolException(
                $"ACME {context} response did not include a Location header.",
                new AcmeProblem { Type = AcmeProblemTypes.ServerInternal, Detail = "Missing Location header", Status = response.StatusCode },
                response.StatusCode,
                response.RetryAfter,
                requestUri.ToString());
        }

        return response.Location;
    }

    private static void ValidateAbsoluteUrl(string url, string parameterName)
    {
        ArgumentException.ThrowIfNullOrEmpty(url, parameterName);
        if (!Uri.TryCreate(url, UriKind.Absolute, out _))
        {
            throw new ArgumentException("The ACME resource URL must be absolute.", parameterName);
        }
    }

    private static AcmeProtocolException CreateProtocolException(AcmeResponse response, string url, AcmeProblem? problem = null)
    {
        problem ??= AcmeParsing.ParseProblem(response.Body, response.StatusCode);
        string detail = string.IsNullOrWhiteSpace(problem.Detail) ? "no problem detail" : problem.Detail;
        if (detail.Length > 300)
        {
            detail = detail[..300];
        }

        return new AcmeProtocolException(
            $"ACME request to {url} failed with HTTP {response.StatusCode} ({problem.Type}): {detail}",
            problem,
            response.StatusCode,
            response.RetryAfter,
            url);
    }

    internal static string FormatDelay(TimeSpan delay)
    {
        return delay.TotalSeconds >= 1 ? $"{delay.TotalSeconds:0.###}s" : $"{delay.TotalMilliseconds:0}ms";
    }

    private sealed class AcmeResponse
    {
        public required int StatusCode { get; init; }
        public required byte[] Body { get; init; }
        public string? Location { get; init; }
        public string? ContentType { get; init; }
        public TimeSpan? RetryAfter { get; init; }
        public string? ReplayNonce { get; init; }
        public bool IsSuccess => StatusCode is >= 200 and < 300;
    }
}
