using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.Acme;

namespace TsubasaSharp.Acme.Tests;

/// <summary>
/// Artifact stores standing in for a DNS zone, HTTP-01 route table and TLS-ALPN-01 listener.
/// Shared by test challenge solvers (which write) and the mock CA (which reads to validate).
/// </summary>
public sealed class FakeChallengeStores
{
    private readonly object _sync = new();
    private readonly Dictionary<string, string> _http01 = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<string>> _dnsTxt = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, byte[]> _tlsAlpn = new(StringComparer.OrdinalIgnoreCase);

    public void SetHttp01(string token, string body)
    {
        lock (_sync)
        {
            _http01[token] = body;
        }
    }

    public void RemoveHttp01(string token)
    {
        lock (_sync)
        {
            _http01.Remove(token);
        }
    }

    public string? GetHttp01(string token)
    {
        lock (_sync)
        {
            return _http01.TryGetValue(token, out string? value) ? value : null;
        }
    }

    public void AddDnsTxt(string recordName, string value)
    {
        lock (_sync)
        {
            if (!_dnsTxt.TryGetValue(recordName, out List<string>? values))
            {
                values = [];
                _dnsTxt[recordName] = values;
            }

            if (!values.Contains(value, StringComparer.Ordinal))
            {
                values.Add(value);
            }
        }
    }

    public void RemoveDnsTxt(string recordName, string value)
    {
        lock (_sync)
        {
            if (_dnsTxt.TryGetValue(recordName, out List<string>? values))
            {
                values.Remove(value);
                if (values.Count == 0)
                {
                    _dnsTxt.Remove(recordName);
                }
            }
        }
    }

    public bool HasDnsTxt(string recordName, string value)
    {
        lock (_sync)
        {
            return _dnsTxt.TryGetValue(recordName, out List<string>? values) && values.Contains(value, StringComparer.Ordinal);
        }
    }

    public IReadOnlyList<string> GetDnsTxt(string recordName)
    {
        lock (_sync)
        {
            return _dnsTxt.TryGetValue(recordName, out List<string>? values) ? values.ToArray() : [];
        }
    }

    public void SetTlsAlpn(string domain, byte[] certificateDer)
    {
        lock (_sync)
        {
            _tlsAlpn[domain] = certificateDer;
        }
    }

    public void RemoveTlsAlpn(string domain)
    {
        lock (_sync)
        {
            _tlsAlpn.Remove(domain);
        }
    }

    public byte[]? GetTlsAlpn(string domain)
    {
        lock (_sync)
        {
            return _tlsAlpn.TryGetValue(domain, out byte[]? value) ? value : null;
        }
    }
}

/// <summary>
/// In-memory ACME v2 CA (RFC 8555 subset) implemented as an HttpMessageHandler. No sockets,
/// DNS or external services are involved. It verifies JWS signatures and nonces, and validates
/// HTTP-01/DNS-01/TLS-ALPN-01 artifacts against FakeChallengeStores, so tests exercise real
/// protocol state transitions rather than a canned sequence of responses.
/// </summary>
public sealed class MockAcmeServer : HttpMessageHandler
{
    public const string BaseUrl = "https://acme.example.com/acme";
    public static readonly Uri DirectoryUrl = new(BaseUrl + "/directory");

    private readonly object _sync = new();
    private readonly ECDsa _rootKey;
    private readonly ECDsa _intermediateKey;
    private readonly X509Certificate2 _rootCertificate;
    private readonly X509Certificate2 _intermediateCertificate;
    private readonly FakeChallengeStores _stores;
    private readonly HashSet<string> _validNonces = new(StringComparer.Ordinal);
    private readonly Dictionary<string, AccountState> _accountsByUrl = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _accountUrlByThumbprint = new(StringComparer.Ordinal);
    private readonly Dictionary<int, OrderState> _orders = [];
    private readonly Dictionary<int, AuthzState> _authorizations = [];
    private readonly Dictionary<int, ChallengeState> _challenges = [];
    private int _nextAccountId;
    private int _nextOrderId;
    private int _nextAuthzId;
    private int _nextChallengeId;

    public MockAcmeServer(FakeChallengeStores? stores = null)
    {
        _stores = stores ?? new FakeChallengeStores();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // Each mock server mints a fresh CA key. Observed on Windows: reusing subject names for a
        // new mock CA key could make chain building validate against an earlier same-named CA and
        // fail with NotSignatureValid. Distinct names per instance avoid that test-artifact collision.
        string caSuffix = Guid.NewGuid().ToString("N");
        CertificateRequest rootRequest = new("CN=Mock ACME Test Root " + caSuffix, _rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 1, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        _rootCertificate = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddYears(5));

        _intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest intermediateRequest = new("CN=Mock ACME Test Intermediate " + caSuffix, _intermediateKey, HashAlgorithmName.SHA256);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        intermediateRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        intermediateRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, false));
        X509SignatureGenerator generator = X509SignatureGenerator.CreateForECDsa(_rootKey);
        _intermediateCertificate = intermediateRequest.Create(_rootCertificate.SubjectName, generator, now.AddDays(-1), now.AddYears(2), NewSerial());
    }

    public FakeChallengeStores Stores => _stores;

    public X509Certificate2 RootCertificate => _rootCertificate;

    public X509Certificate2Collection CreateTrustRoots() => [_rootCertificate];

    // Optional external artifact sources used by end-to-end tests of challenge registries and DNS providers.
    // When set, the mock CA validates against the delegate instead of FakeChallengeStores.
    public Func<string, string?>? ExternalHttp01Response { get; set; }
    public Func<string, string, bool>? ExternalDnsTxtLookup { get; set; }
    public Func<string, byte[]?>? ExternalTlsAlpnCertificate { get; set; }

    // Knobs used by tests to drive retry/polling/failure scenarios.
    public int PendingValidationPolls { get; set; }
    public int PendingRetryAfterSeconds { get; set; } = 1;
    public int OrderProcessingPolls { get; set; }
    public int OrderRetryAfterSeconds { get; set; } = 2;
    public int BadNonceInjections { get; set; }
    public int RateLimitNewOrderResponses { get; set; }
    public int RateLimitRetryAfterSeconds { get; set; } = 7;
    public int ServiceUnavailableNewOrderResponses { get; set; }
    public int FinalizeFailuresRemaining { get; set; }

    /// <summary>Clock used for issued certificates, authorization expiry and timestamps; defaults to the system clock.</summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <summary>Backdating applied to issued leaves. Override with <see cref="LeafLifetime"/> for short-lived real-time tests.</summary>
    public TimeSpan LeafNotBeforeSkew { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Validity span for newly issued leaves; defaults to 90 days.</summary>
    public TimeSpan LeafLifetime { get; set; } = TimeSpan.FromDays(90);

    // Counters for assertions.
    public int RequestsTotal { get; private set; }
    public int DirectoryRequests { get; private set; }
    public int NonceHeadRequests { get; private set; }
    public int AccountCreations { get; private set; }
    public int ExistingAccountReturns { get; private set; }
    public int NewOrderRequests { get; private set; }
    public int ChallengeTriggerRequests { get; private set; }
    public int FinalizeRequests { get; private set; }
    public int CertificateDownloads { get; private set; }
    public List<string> RequestLog { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        byte[] body = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(cancellationToken);
        string method = request.Method.Method;
        string url = request.RequestUri!.ToString();
        string path = request.RequestUri.AbsolutePath;
        string? contentType = request.Content?.Headers.ContentType?.MediaType;
        MockResponse mock;
        lock (_sync)
        {
            RequestsTotal++;
            RequestLog.Add($"{method} {path}");
            mock = Handle(method, url, path, body, contentType);
        }

        HttpResponseMessage response = new((HttpStatusCode)mock.StatusCode)
        {
            Content = new ByteArrayContent(mock.Body),
            RequestMessage = request,
        };
        if (mock.ContentType is not null)
        {
            response.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(mock.ContentType);
        }

        foreach ((string name, string value) in mock.Headers)
        {
            response.Headers.TryAddWithoutValidation(name, value);
        }

        return response;
    }

    private MockResponse Handle(string method, string url, string path, byte[] body, string? contentType)
    {
        if (path == "/acme/directory" && method == "GET")
        {
            DirectoryRequests++;
            return BuildDirectoryResponse();
        }

        if (path == "/acme/new-nonce" && (method == "HEAD" || method == "GET"))
        {
            if (method == "HEAD")
            {
                NonceHeadRequests++;
            }

            Dictionary<string, string> headers = new() { ["Replay-Nonce"] = IssueNonce(), ["Cache-Control"] = "no-store" };
            return new MockResponse(200, [], null, headers);
        }

        if (method != "POST")
        {
            return Problem(405, "malformed", "Method not allowed.");
        }

        MockResponse response = HandleJws(url, path, body, contentType);
        if (!response.Headers.ContainsKey("Replay-Nonce"))
        {
            response.Headers["Replay-Nonce"] = IssueNonce();
        }

        return response;
    }

    private MockResponse HandleJws(string url, string path, byte[] body, string? contentType)
    {
        if (!string.Equals(contentType, "application/jose+json", StringComparison.OrdinalIgnoreCase))
        {
            return Problem(415, "malformed", "JWS requests must use application/jose+json.");
        }

        JsonElement jws;
        try
        {
            using JsonDocument document = JsonDocument.Parse(body);
            jws = document.RootElement.Clone();
        }
        catch (JsonException)
        {
            return Problem(400, "malformed", "The JWS body is not valid JSON.");
        }

        string? protectedB64 = GetString(jws, "protected");
        string? payloadB64 = GetString(jws, "payload");
        string? signatureB64 = GetString(jws, "signature");
        if (protectedB64 is null || payloadB64 is null || signatureB64 is null)
        {
            return Problem(400, "malformed", "The JWS is missing a required member.");
        }

        JsonElement header;
        try
        {
            using JsonDocument document = JsonDocument.Parse(Base64Url.Decode(protectedB64));
            header = document.RootElement.Clone();
        }
        catch (Exception ex) when (ex is JsonException or FormatException)
        {
            return Problem(400, "malformed", "The JWS protected header is invalid.");
        }

        if (GetString(header, "alg") != "ES256")
        {
            return Problem(400, "malformed", "Only ES256 account keys are accepted by this test CA.");
        }

        string? nonce = GetString(header, "nonce");
        if (nonce is null || !_validNonces.Remove(nonce))
        {
            return Problem(400, "badNonce", "The JWS nonce is missing or was already used.");
        }

        if (!string.Equals(GetString(header, "url"), url, StringComparison.Ordinal))
        {
            return Problem(400, "malformed", "The JWS url header does not match the request URL.");
        }

        string? kid = GetString(header, "kid");
        AccountState? account = null;
        ECParameters verifyKey;
        string thumbprint;
        bool isNewAccount = path == "/acme/new-account";
        if (isNewAccount)
        {
            if (kid is not null || !header.TryGetProperty("jwk", out JsonElement jwk) || !TryImportJwk(jwk, out verifyKey, out thumbprint))
            {
                return Problem(400, "malformed", "newAccount requests must carry a valid P-256 JWK.");
            }
        }
        else
        {
            if (kid is null || !_accountsByUrl.TryGetValue(kid, out AccountState? found))
            {
                return Problem(400, "accountDoesNotExist", "The kid does not name a registered test account.");
            }

            if (header.TryGetProperty("jwk", out _))
            {
                return Problem(400, "malformed", "Only newAccount requests may use a JWK header.");
            }

            account = found;
            verifyKey = account.PublicKey;
            thumbprint = account.Thumbprint;
        }

        if (!VerifyEs256(verifyKey, protectedB64, payloadB64, signatureB64))
        {
            return Problem(400, "malformed", "The JWS signature did not verify.");
        }

        if (BadNonceInjections > 0)
        {
            BadNonceInjections--;
            return Problem(400, "badNonce", "The test CA rejected this nonce by injection.");
        }

        bool emptyPayload = payloadB64.Length == 0;
        byte[] payloadBytes;
        try
        {
            payloadBytes = emptyPayload ? [] : Base64Url.Decode(payloadB64);
        }
        catch (FormatException)
        {
            return Problem(400, "malformed", "The JWS payload is not valid base64url.");
        }

        JsonElement payload = default;
        if (!emptyPayload)
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(payloadBytes);
                payload = document.RootElement.Clone();
                if (payload.ValueKind != JsonValueKind.Object)
                {
                    return Problem(400, "malformed", "The JWS payload must be a JSON object.");
                }
            }
            catch (JsonException)
            {
                return Problem(400, "malformed", "The JWS payload is not valid JSON.");
            }
        }

        if (isNewAccount)
        {
            if (emptyPayload)
            {
                return Problem(400, "malformed", "newAccount requires a JSON payload.");
            }

            return HandleNewAccount(payload, verifyKey, thumbprint);
        }

        if (path == "/acme/new-order")
        {
            if (emptyPayload)
            {
                return Problem(400, "malformed", "newOrder requires a JSON payload.");
            }

            return HandleNewOrder(account!, payload);
        }

        if (TryMatchId(path, "/acme/authz/", out int authzId))
        {
            if (!emptyPayload)
            {
                return Problem(400, "malformed", "Authorization retrieval must be a POST-as-GET with an empty payload.");
            }

            if (!_authorizations.TryGetValue(authzId, out AuthzState? authz) || !Owns(account!, authz.OrderId))
            {
                return Problem(404, "malformed", "Authorization not found for this account.");
            }

            if (authz.Status == "pending" && authz.Triggered && authz.RemainingPendingPolls > 0)
            {
                authz.RemainingPendingPolls--;
                if (authz.RemainingPendingPolls == 0)
                {
                    EvaluateValidation(authz);
                }
            }

            Dictionary<string, string>? headers = null;
            if (authz.Status == "pending")
            {
                headers = new Dictionary<string, string> { ["Retry-After"] = PendingRetryAfterSeconds.ToString(CultureInfo.InvariantCulture) };
            }

            return JsonResponse(200, BuildAuthorizationJson(authz), headers);
        }

        if (TryMatchId(path, "/acme/challenge/", out int challengeId))
        {
            if (emptyPayload || payload.EnumerateObject().Any())
            {
                return Problem(400, "malformed", "A challenge response must be the empty JSON object {}.");
            }

            if (!_challenges.TryGetValue(challengeId, out ChallengeState? challenge))
            {
                return Problem(404, "malformed", "Challenge not found.");
            }

            AuthzState authz = _authorizations[challenge.AuthzId];
            if (!Owns(account!, authz.OrderId))
            {
                return Problem(404, "malformed", "Challenge not found for this account.");
            }

            if (authz.Status == "pending" && !authz.Triggered)
            {
                ChallengeTriggerRequests++;
                authz.Triggered = true;
                authz.TriggeredChallengeId = challenge.Id;
                if (PendingValidationPolls <= 0)
                {
                    EvaluateValidation(authz);
                }
                else
                {
                    authz.RemainingPendingPolls = PendingValidationPolls;
                    challenge.Status = "processing";
                }
            }
            else if (authz.Status == "pending" && authz.Triggered && PendingValidationPolls > 0 && authz.RemainingPendingPolls > 0)
            {
                // The pending poll counter is advanced on authorization retrieval, as a real CA would.
                challenge.Status = "processing";
            }

            return JsonResponse(200, BuildChallengeJson(challenge));
        }

        if (TryMatchId(path, "/acme/order/", out int orderId))
        {
            if (!emptyPayload)
            {
                return Problem(400, "malformed", "Order retrieval must be a POST-as-GET with an empty payload.");
            }

            if (!_orders.TryGetValue(orderId, out OrderState? order) || order.AccountId != account!.Id)
            {
                return Problem(404, "malformed", "Order not found for this account.");
            }

            if (order.Status == "processing" && order.RemainingProcessingPolls > 0)
            {
                order.RemainingProcessingPolls--;
                if (order.RemainingProcessingPolls == 0)
                {
                    order.Status = "valid";
                }
            }

            Dictionary<string, string>? headers = null;
            if (order.Status == "processing")
            {
                headers = new Dictionary<string, string> { ["Retry-After"] = OrderRetryAfterSeconds.ToString(CultureInfo.InvariantCulture) };
            }

            return JsonResponse(200, BuildOrderJson(order), headers);
        }

        if (TryMatchId(path, "/acme/finalize/", out int finalizeId))
        {
            if (emptyPayload)
            {
                return Problem(400, "malformed", "finalize requires a JSON payload.");
            }

            if (!_orders.TryGetValue(finalizeId, out OrderState? order) || order.AccountId != account!.Id)
            {
                return Problem(404, "malformed", "Order not found for this account.");
            }

            FinalizeRequests++;
            if (FinalizeFailuresRemaining > 0)
            {
                FinalizeFailuresRemaining--;
                return Problem(500, "serverInternal", "The test CA failed to finalize the order by injection.");
            }

            if (order.Status != "ready")
            {
                return Problem(403, "orderNotReady", "The order is not ready for finalize.");
            }

            string? csrB64 = GetString(payload, "csr");
            if (csrB64 is null)
            {
                return Problem(400, "malformed", "finalize payload is missing csr.");
            }

            byte[] csrDer;
            try
            {
                csrDer = Base64Url.Decode(csrB64);
            }
            catch (FormatException)
            {
                return Problem(400, "malformed", "The csr is not valid base64url.");
            }

            X509Certificate2 leaf;
            try
            {
                CertificateRequest request = CertificateRequest.LoadSigningRequest(csrDer, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
                DateTimeOffset now = TimeProvider.GetUtcNow();
                X509SignatureGenerator generator = X509SignatureGenerator.CreateForECDsa(_intermediateKey);
                leaf = request.Create(_intermediateCertificate.SubjectName, generator, now.Subtract(LeafNotBeforeSkew), now.Add(LeafLifetime), NewSerial());
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException)
            {
                return Problem(400, "badCSR", "The test CA could not load the CSR: " + ex.Message);
            }

            using (leaf)
            {
                HashSet<string> names = GetDnsNames(leaf);
                List<string> missing = [];
                foreach (AcmeIdentifier identifier in order.Identifiers)
                {
                    if (!names.Contains(AcmeDnsNames.Normalize(identifier.Value)))
                    {
                        missing.Add(identifier.Value);
                    }
                }

                if (missing.Count > 0)
                {
                    return Problem(400, "badCSR", "The CSR does not contain the ordered identifier(s): " + string.Join(", ", missing));
                }

                order.CertificatePem = leaf.ExportCertificatePem().TrimEnd() + "\n" + _intermediateCertificate.ExportCertificatePem().TrimEnd() + "\n";
            }

            order.CertificateUrl = $"{BaseUrl}/cert/{order.Id}";
            order.RemainingProcessingPolls = OrderProcessingPolls;
            order.Status = order.RemainingProcessingPolls > 0 ? "processing" : "valid";
            Dictionary<string, string>? headers = null;
            if (order.Status == "processing")
            {
                headers = new Dictionary<string, string> { ["Retry-After"] = OrderRetryAfterSeconds.ToString(CultureInfo.InvariantCulture) };
            }

            return JsonResponse(200, BuildOrderJson(order), headers);
        }

        if (TryMatchId(path, "/acme/cert/", out int certId))
        {
            if (!emptyPayload)
            {
                return Problem(400, "malformed", "Certificate retrieval must be a POST-as-GET with an empty payload.");
            }

            if (!_orders.TryGetValue(certId, out OrderState? order) || order.AccountId != account!.Id || order.Status != "valid" || order.CertificatePem is null)
            {
                return Problem(403, "orderNotReady", "The certificate is not downloadable for this order.");
            }

            CertificateDownloads++;
            byte[] pem = Encoding.UTF8.GetBytes(order.CertificatePem);
            Dictionary<string, string> headers = new() { ["Location"] = order.CertificateUrl ?? $"{BaseUrl}/cert/{order.Id}" };
            return new MockResponse(200, pem, "application/pem-certificate-chain", headers);
        }

        return Problem(404, "malformed", "Unknown test CA path.");
    }

    private MockResponse HandleNewAccount(JsonElement payload, ECParameters verifyKey, string thumbprint)
    {
        if (!payload.TryGetProperty("termsOfServiceAgreed", out JsonElement agreed) || agreed.ValueKind != JsonValueKind.True)
        {
            return Problem(400, "malformed", "The test CA requires termsOfServiceAgreed=true.");
        }

        List<string> contacts = [];
        if (payload.TryGetProperty("contact", out JsonElement contactElement) && contactElement.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in contactElement.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } contact)
                {
                    if (!contact.StartsWith("mailto:", StringComparison.Ordinal))
                    {
                        return Problem(400, "malformed", "Only mailto: contact URIs are supported by the test CA.");
                    }

                    contacts.Add(contact);
                }
            }
        }

        if (_accountUrlByThumbprint.TryGetValue(thumbprint, out string? existingUrl))
        {
            ExistingAccountReturns++;
            return JsonResponse(200, BuildAccountJson(_accountsByUrl[existingUrl]), new Dictionary<string, string> { ["Location"] = existingUrl });
        }

        AccountState account = new()
        {
            Id = ++_nextAccountId,
            Url = $"{BaseUrl}/account/{_nextAccountId}",
            Thumbprint = thumbprint,
            PublicKey = verifyKey,
            Contacts = contacts,
            CreatedAt = TimeProvider.GetUtcNow(),
        };
        _accountsByUrl[account.Url] = account;
        _accountUrlByThumbprint[thumbprint] = account.Url;
        AccountCreations++;
        return JsonResponse(201, BuildAccountJson(account), new Dictionary<string, string> { ["Location"] = account.Url });
    }

    private MockResponse HandleNewOrder(AccountState account, JsonElement payload)
    {
        NewOrderRequests++;
        if (RateLimitNewOrderResponses > 0)
        {
            RateLimitNewOrderResponses--;
            return Problem(429, "rateLimited", "The test CA is rate limiting new orders.", RateLimitRetryAfterSeconds);
        }

        if (ServiceUnavailableNewOrderResponses > 0)
        {
            ServiceUnavailableNewOrderResponses--;
            return Problem(503, "serverInternal", "The test CA is temporarily unavailable.");
        }

        if (!payload.TryGetProperty("identifiers", out JsonElement identifiers) || identifiers.ValueKind != JsonValueKind.Array)
        {
            return Problem(400, "malformed", "newOrder requires an identifiers array.");
        }

        List<AcmeIdentifier> requested = [];
        foreach (JsonElement item in identifiers.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                return Problem(400, "malformed", "identifier entries must be objects.");
            }

            string? type = GetString(item, "type");
            string? value = GetString(item, "value");
            if (type != "dns" || value is null)
            {
                return Problem(400, "rejectedIdentifier", "Only dns identifiers are supported by the test CA.");
            }

            try
            {
                requested.Add(new AcmeIdentifier("dns", AcmeDnsNames.Normalize(value)));
            }
            catch (ArgumentException)
            {
                return Problem(400, "rejectedIdentifier", "The test CA rejected an invalid DNS identifier.");
            }
        }

        if (requested.Count == 0)
        {
            return Problem(400, "malformed", "newOrder requires at least one identifier.");
        }

        OrderState order = new()
        {
            Id = ++_nextOrderId,
            AccountId = account.Id,
            Identifiers = requested,
            Expires = TimeProvider.GetUtcNow().AddDays(7),
        };

        foreach (AcmeIdentifier identifier in requested)
        {
            bool wildcard = AcmeDnsNames.IsWildcard(identifier.Value);
            string baseDomain = AcmeDnsNames.BaseDomain(identifier.Value);
            AuthzState authz = new()
            {
                Id = ++_nextAuthzId,
                OrderId = order.Id,
                Identifier = baseDomain,
                Wildcard = wildcard,
                Expires = order.Expires,
            };

            AddChallenge(authz, AcmeChallengeType.Dns01);
            if (!wildcard)
            {
                AddChallenge(authz, AcmeChallengeType.Http01);
                AddChallenge(authz, AcmeChallengeType.TlsAlpn01);
            }

            _authorizations[authz.Id] = authz;
            order.AuthorizationIds.Add(authz.Id);
        }

        _orders[order.Id] = order;
        return JsonResponse(201, BuildOrderJson(order), new Dictionary<string, string> { ["Location"] = $"{BaseUrl}/order/{order.Id}" });
    }

    private void AddChallenge(AuthzState authz, AcmeChallengeType type)
    {
        ChallengeState challenge = new()
        {
            Id = ++_nextChallengeId,
            AuthzId = authz.Id,
            Type = type,
            Token = Base64Url.Encode(RandomNumberGenerator.GetBytes(24)),
        };
        _challenges[challenge.Id] = challenge;
        authz.Challenges.Add(challenge);
    }

    private void EvaluateValidation(AuthzState authz)
    {
        if (authz.Status != "pending" || authz.TriggeredChallengeId is not { } challengeId || !_challenges.TryGetValue(challengeId, out ChallengeState? challenge))
        {
            return;
        }

        if (challenge.Status == "valid" || challenge.Status == "invalid")
        {
            return;
        }

        OrderState order = _orders[authz.OrderId];
        AccountState account = _accountsByUrl.Values.First(candidate => candidate.Id == order.AccountId);
        string keyAuthorization = challenge.Token + "." + account.Thumbprint;
        if (ValidateArtifact(authz, challenge, keyAuthorization))
        {
            challenge.Status = "valid";
            challenge.ValidatedAt = TimeProvider.GetUtcNow();
            authz.Status = "valid";
            authz.Error = null;
            if (order.AuthorizationIds.All(id => _authorizations[id].Status == "valid") && order.Status == "pending")
            {
                order.Status = "ready";
            }

            return;
        }

        AcmeProblem problem = new()
        {
            Type = AcmeProblemTypes.Unauthorized,
            Detail = challenge.Type switch
            {
                AcmeChallengeType.Http01 => "The HTTP-01 key authorization was not found at the challenge path of the test store.",
                AcmeChallengeType.Dns01 => "The DNS-01 TXT record was not found or did not match in the test store.",
                AcmeChallengeType.TlsAlpn01 => "The TLS-ALPN-01 validation certificate was not found or did not match in the test store.",
                _ => "Challenge validation failed.",
            },
            Status = 403,
        };
        challenge.Status = "invalid";
        challenge.Error = problem;
        authz.Status = "invalid";
        authz.Error = problem;
        order.Status = "invalid";
        order.Error = problem;
    }

    private bool ValidateArtifact(AuthzState authz, ChallengeState challenge, string keyAuthorization)
    {
        switch (challenge.Type)
        {
            case AcmeChallengeType.Http01:
                if (ExternalHttp01Response is not null)
                {
                    return string.Equals(ExternalHttp01Response(challenge.Token), keyAuthorization, StringComparison.Ordinal);
                }

                return string.Equals(_stores.GetHttp01(challenge.Token), keyAuthorization, StringComparison.Ordinal);
            case AcmeChallengeType.Dns01:
                if (ExternalDnsTxtLookup is not null)
                {
                    return ExternalDnsTxtLookup("_acme-challenge." + authz.Identifier, AcmeKeyAuthorization.CreateTxtValue(keyAuthorization));
                }

                return _stores.HasDnsTxt("_acme-challenge." + authz.Identifier, AcmeKeyAuthorization.CreateTxtValue(keyAuthorization));
            case AcmeChallengeType.TlsAlpn01:
                byte[]? der = ExternalTlsAlpnCertificate is not null
                    ? ExternalTlsAlpnCertificate(authz.Identifier)
                    : _stores.GetTlsAlpn(authz.Identifier);
                if (der is null)
                {
                    return false;
                }

                using (X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(der))
                {
                    if (!GetDnsNames(certificate).Contains(authz.Identifier))
                    {
                        return false;
                    }

                    X509Extension? extension = certificate.Extensions[AcmeTlsAlpn01.ValidationExtensionOid];
                    if (extension is null || !extension.Critical)
                    {
                        return false;
                    }

                    return extension.RawData.AsSpan().SequenceEqual(AcmeTlsAlpn01.EncodeValidationExtensionValue(keyAuthorization));
                }

            default:
                return false;
        }
    }

    private bool Owns(AccountState account, int orderId) => _orders.TryGetValue(orderId, out OrderState? order) && order.AccountId == account.Id;

    private JsonObject BuildDirectoryJson()
    {
        return new JsonObject
        {
            ["newNonce"] = BaseUrl + "/new-nonce",
            ["newAccount"] = BaseUrl + "/new-account",
            ["newOrder"] = BaseUrl + "/new-order",
            ["revokeCert"] = BaseUrl + "/revoke-cert",
            ["keyChange"] = BaseUrl + "/key-change",
            ["meta"] = new JsonObject
            {
                ["termsOfService"] = "https://acme.example.com/terms",
                ["website"] = "https://example.com/",
                ["caaIdentities"] = new JsonArray(JsonValue.Create("example.com")),
                ["externalAccountRequired"] = false,
            },
        };
    }

    private MockResponse BuildDirectoryResponse() => JsonResponse(200, BuildDirectoryJson());

    private JsonObject BuildAccountJson(AccountState account)
    {
        JsonArray contacts = [];
        foreach (string contact in account.Contacts)
        {
            contacts.Add(contact);
        }

        return new JsonObject
        {
            ["status"] = account.Status,
            ["contact"] = contacts,
            ["orders"] = $"{BaseUrl}/account/{account.Id}/orders",
            ["createdAt"] = account.CreatedAt.ToString("O", CultureInfo.InvariantCulture),
        };
    }

    private JsonObject BuildOrderJson(OrderState order)
    {
        JsonArray identifiers = [];
        foreach (AcmeIdentifier identifier in order.Identifiers)
        {
            identifiers.Add(new JsonObject { ["type"] = identifier.Type, ["value"] = identifier.Value });
        }

        JsonArray authorizations = [];
        foreach (int authzId in order.AuthorizationIds)
        {
            authorizations.Add($"{BaseUrl}/authz/{authzId}");
        }

        JsonObject result = new()
        {
            ["status"] = order.Status,
            ["expires"] = order.Expires.ToString("O", CultureInfo.InvariantCulture),
            ["identifiers"] = identifiers,
            ["authorizations"] = authorizations,
            ["finalize"] = $"{BaseUrl}/finalize/{order.Id}",
        };
        if (order.Status == "valid" && order.CertificateUrl is not null)
        {
            result["certificate"] = order.CertificateUrl;
        }

        if (order.Error is not null)
        {
            result["error"] = BuildProblemJson(order.Error);
        }

        return result;
    }

    private JsonObject BuildAuthorizationJson(AuthzState authz)
    {
        JsonArray challenges = [];
        foreach (ChallengeState challenge in authz.Challenges)
        {
            challenges.Add(BuildChallengeJson(challenge));
        }

        JsonObject result = new()
        {
            ["identifier"] = new JsonObject { ["type"] = "dns", ["value"] = authz.Identifier },
            ["status"] = authz.Status,
            ["expires"] = authz.Expires.ToString("O", CultureInfo.InvariantCulture),
            ["challenges"] = challenges,
        };
        if (authz.Wildcard)
        {
            result["wildcard"] = true;
        }

        if (authz.Error is not null)
        {
            result["error"] = BuildProblemJson(authz.Error);
        }

        return result;
    }

    private JsonObject BuildChallengeJson(ChallengeState challenge)
    {
        JsonObject result = new()
        {
            ["type"] = challenge.Type.ToWire(),
            ["url"] = $"{BaseUrl}/challenge/{challenge.Id}",
            ["token"] = challenge.Token,
            ["status"] = challenge.Status,
        };
        if (challenge.ValidatedAt is { } validated)
        {
            result["validated"] = validated.ToString("O", CultureInfo.InvariantCulture);
        }

        if (challenge.Error is not null)
        {
            result["error"] = BuildProblemJson(challenge.Error);
        }

        return result;
    }

    private static JsonObject BuildProblemJson(AcmeProblem problem)
    {
        return new JsonObject
        {
            ["type"] = problem.Type,
            ["detail"] = problem.Detail,
            ["status"] = problem.Status ?? 400,
        };
    }

    private string IssueNonce()
    {
        string nonce = Base64Url.Encode(RandomNumberGenerator.GetBytes(24));
        _validNonces.Add(nonce);
        return nonce;
    }

    private static MockResponse Problem(int status, string shortType, string detail, int? retryAfterSeconds = null)
    {
        string type = shortType.StartsWith("urn:", StringComparison.Ordinal) ? shortType : AcmeProblemTypes.Prefix + shortType;
        JsonObject problem = new() { ["type"] = type, ["detail"] = detail, ["status"] = status };
        Dictionary<string, string> headers = [];
        if (retryAfterSeconds is not null)
        {
            headers["Retry-After"] = retryAfterSeconds.Value.ToString(CultureInfo.InvariantCulture);
        }

        return new MockResponse(status, Encoding.UTF8.GetBytes(problem.ToJsonString()), "application/problem+json", headers);
    }

    private static MockResponse JsonResponse(int status, JsonObject body, Dictionary<string, string>? headers = null)
    {
        return new MockResponse(status, Encoding.UTF8.GetBytes(body.ToJsonString()), "application/json", headers);
    }

    private static string? GetString(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    private static bool TryMatchId(string path, string prefix, out int id)
    {
        id = 0;
        return path.StartsWith(prefix, StringComparison.Ordinal) && int.TryParse(path[prefix.Length..], NumberStyles.None, CultureInfo.InvariantCulture, out id);
    }

    private static bool TryImportJwk(JsonElement jwk, out ECParameters parameters, out string thumbprint)
    {
        parameters = default;
        thumbprint = string.Empty;
        if (jwk.ValueKind != JsonValueKind.Object || GetString(jwk, "kty") != "EC" || GetString(jwk, "crv") != "P-256")
        {
            return false;
        }

        string? x = GetString(jwk, "x");
        string? y = GetString(jwk, "y");
        if (x is null || y is null)
        {
            return false;
        }

        try
        {
            byte[] xBytes = Base64Url.Decode(x);
            byte[] yBytes = Base64Url.Decode(y);
            if (xBytes.Length != 32 || yBytes.Length != 32)
            {
                return false;
            }

            parameters = new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = xBytes, Y = yBytes },
            };
            using ECDsa probe = ECDsa.Create(parameters);
            string canonical = $"{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{x}\",\"y\":\"{y}\"}}";
            thumbprint = Base64Url.Sha256Thumbprint(canonical);
            return true;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return false;
        }
    }

    private static bool VerifyEs256(ECParameters publicKey, string protectedB64, string payloadB64, string signatureB64)
    {
        try
        {
            using ECDsa verifier = ECDsa.Create(publicKey);
            byte[] signingInput = Encoding.ASCII.GetBytes(protectedB64 + "." + payloadB64);
            byte[] signature = Base64Url.Decode(signatureB64);
            return signature.Length == 64 && verifier.VerifyData(signingInput, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return false;
        }
    }

    private static HashSet<string> GetDnsNames(X509Certificate2 certificate)
    {
        X509Extension? extension = certificate.Extensions["2.5.29.17"];
        if (extension is null)
        {
            return new HashSet<string>(StringComparer.Ordinal);
        }

        X509SubjectAlternativeNameExtension san = extension as X509SubjectAlternativeNameExtension ?? new X509SubjectAlternativeNameExtension(extension.RawData, extension.Critical);
        return new HashSet<string>(san.EnumerateDnsNames().Select(static name => name.TrimEnd('.').ToLowerInvariant()), StringComparer.Ordinal);
    }

    private static byte[] NewSerial()
    {
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        if (serial[0] == 0)
        {
            serial[0] = 1;
        }

        return serial;
    }

    private sealed class MockResponse
    {
        public MockResponse(int statusCode, byte[] body, string? contentType, Dictionary<string, string>? headers = null)
        {
            StatusCode = statusCode;
            Body = body;
            ContentType = contentType;
            if (headers is not null)
            {
                foreach ((string name, string value) in headers)
                {
                    Headers[name] = value;
                }
            }
        }

        public int StatusCode { get; }
        public byte[] Body { get; }
        public string? ContentType { get; }
        public Dictionary<string, string> Headers { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private sealed class AccountState
    {
        public int Id { get; init; }
        public required string Url { get; init; }
        public required string Thumbprint { get; init; }
        public required ECParameters PublicKey { get; init; }
        public List<string> Contacts { get; init; } = [];
        public string Status { get; init; } = "valid";
        public DateTimeOffset CreatedAt { get; init; }
    }

    private sealed class OrderState
    {
        public int Id { get; init; }
        public int AccountId { get; init; }
        public List<AcmeIdentifier> Identifiers { get; init; } = [];
        public List<int> AuthorizationIds { get; init; } = [];
        public string Status { get; set; } = "pending";
        public DateTimeOffset Expires { get; init; }
        public string? CertificateUrl { get; set; }
        public string? CertificatePem { get; set; }
        public AcmeProblem? Error { get; set; }
        public int RemainingProcessingPolls { get; set; }
    }

    private sealed class AuthzState
    {
        public int Id { get; init; }
        public int OrderId { get; init; }
        public required string Identifier { get; init; }
        public bool Wildcard { get; init; }
        public string Status { get; set; } = "pending";
        public DateTimeOffset Expires { get; init; }
        public List<ChallengeState> Challenges { get; } = [];
        public AcmeProblem? Error { get; set; }
        public bool Triggered { get; set; }
        public int? TriggeredChallengeId { get; set; }
        public int RemainingPendingPolls { get; set; }
    }

    private sealed class ChallengeState
    {
        public int Id { get; init; }
        public int AuthzId { get; init; }
        public AcmeChallengeType Type { get; init; }
        public required string Token { get; init; }
        public string Status { get; set; } = "pending";
        public AcmeProblem? Error { get; set; }
        public DateTimeOffset? ValidatedAt { get; set; }
    }
}
