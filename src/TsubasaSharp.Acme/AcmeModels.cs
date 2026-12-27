using System.Globalization;
using System.Text.Json;

namespace TsubasaSharp.Acme;

public sealed record AcmeIdentifier(string Type, string Value);

public sealed record AcmeProblem
{
    public string Type { get; init; } = "about:blank";
    public string? Detail { get; init; }
    public int? Status { get; init; }
    public IReadOnlyList<AcmeSubproblem> Subproblems { get; init; } = [];
}

public sealed record AcmeSubproblem(string Type, string? Detail, AcmeIdentifier? Identifier);

public static class AcmeProblemTypes
{
    public const string Prefix = "urn:ietf:params:acme:error:";
    public const string BadNonce = Prefix + "badNonce";
    public const string RateLimited = Prefix + "rateLimited";
    public const string ServerInternal = Prefix + "serverInternal";
    public const string Malformed = Prefix + "malformed";
    public const string Unauthorized = Prefix + "unauthorized";
    public const string AccountDoesNotExist = Prefix + "accountDoesNotExist";
    public const string OrderNotReady = Prefix + "orderNotReady";
    public const string RejectedIdentifier = Prefix + "rejectedIdentifier";
    public const string ExternalAccountRequired = Prefix + "externalAccountRequired";

    public static string ShortCode(string type)
    {
        const string prefix = "urn:ietf:params:acme:error:";
        return type.StartsWith(prefix, StringComparison.Ordinal) ? type[prefix.Length..] : type;
    }
}

public sealed record AcmeDirectory(
    Uri NewNonce,
    Uri NewAccount,
    Uri NewOrder,
    Uri? RevokeCertificate,
    Uri? KeyChange,
    Uri? TermsOfService,
    string? Website,
    bool ExternalAccountRequired);

public sealed record AcmeAccount(
    string AccountUrl,
    string Status,
    IReadOnlyList<string> Contact,
    string? OrdersUrl,
    DateTimeOffset? CreatedAt);

public sealed record AcmeChallenge
{
    public required AcmeChallengeType Type { get; init; }
    public required string Url { get; init; }
    public required string Token { get; init; }
    public AcmeChallengeStatus Status { get; init; }
    public DateTimeOffset? ValidatedAt { get; init; }
    public AcmeProblem? Error { get; init; }
}

public sealed record AcmeAuthorization
{
    public required string Url { get; init; }
    public required AcmeIdentifier Identifier { get; init; }
    public bool Wildcard { get; init; }
    public AcmeAuthorizationStatus Status { get; init; }
    public DateTimeOffset? Expires { get; init; }
    public IReadOnlyList<AcmeChallenge> Challenges { get; init; } = [];
    public AcmeProblem? Error { get; init; }
}

public sealed record AcmeOrder
{
    public required string Url { get; init; }
    public AcmeOrderStatus Status { get; init; }
    public DateTimeOffset? Expires { get; init; }
    public IReadOnlyList<AcmeIdentifier> Identifiers { get; init; } = [];
    public IReadOnlyList<string> AuthorizationUrls { get; init; } = [];
    public string? FinalizeUrl { get; init; }
    public string? CertificateUrl { get; init; }
    public AcmeProblem? Error { get; init; }
    public string? Profile { get; init; }

    /// <summary>Retry-After hint observed on the HTTP response that produced this snapshot (not a CA field).</summary>
    public TimeSpan? RetryAfter { get; init; }
}

public enum AcmeOrderStatus
{
    Unknown,
    Pending,
    Ready,
    Processing,
    Valid,
    Invalid,
}

public enum AcmeAuthorizationStatus
{
    Unknown,
    Pending,
    Valid,
    Invalid,
    Deactivated,
    Expired,
    Revoked,
}

public enum AcmeChallengeStatus
{
    Unknown,
    Pending,
    Processing,
    Valid,
    Invalid,
}

public sealed class AcmeProtocolException : Exception
{
    public AcmeProtocolException(string message, AcmeProblem problem, int httpStatusCode, TimeSpan? retryAfter, string? requestUrl, Exception? innerException = null)
        : base(message, innerException)
    {
        Problem = problem;
        HttpStatusCode = httpStatusCode;
        RetryAfter = retryAfter;
        RequestUrl = requestUrl;
    }

    public AcmeProblem Problem { get; }

    public int HttpStatusCode { get; }

    public TimeSpan? RetryAfter { get; }

    public string? RequestUrl { get; }

    public string ErrorCode => AcmeProblemTypes.ShortCode(Problem.Type);
}

public sealed class AcmeTransportException : Exception
{
    public AcmeTransportException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}

public sealed class AcmePollingTimeoutException : Exception
{
    public AcmePollingTimeoutException(string message, string url)
        : base(message)
    {
        Url = url;
    }

    public string Url { get; }
}

internal static class AcmeParsing
{
    public static JsonElement ParseJsonObject(byte[] body, int statusCode, TimeSpan? retryAfter, string url, string context)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(body);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new JsonException("The root value is not an object.");
            }

            return document.RootElement.Clone();
        }
        catch (JsonException)
        {
            throw new AcmeProtocolException(
                $"ACME {context} response from {url} was not a JSON object (HTTP {statusCode}).",
                new AcmeProblem { Type = AcmeProblemTypes.Malformed, Detail = "Invalid JSON response", Status = statusCode },
                statusCode,
                retryAfter,
                url);
        }
    }

    public static AcmeProblem ParseProblem(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object)
        {
            return new AcmeProblem();
        }

        string type = root.TryGetProperty("type", out JsonElement typeElement) && typeElement.ValueKind == JsonValueKind.String
            ? typeElement.GetString() ?? "about:blank"
            : "about:blank";
        string? detail = root.TryGetProperty("detail", out JsonElement detailElement) && detailElement.ValueKind == JsonValueKind.String
            ? detailElement.GetString()
            : null;
        int? status = root.TryGetProperty("status", out JsonElement statusElement) && statusElement.TryGetInt32(out int parsedStatus)
            ? parsedStatus
            : null;
        List<AcmeSubproblem> subproblems = [];
        if (root.TryGetProperty("subproblems", out JsonElement subs) && subs.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement sub in subs.EnumerateArray())
            {
                if (sub.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                string subType = sub.TryGetProperty("type", out JsonElement st) && st.ValueKind == JsonValueKind.String
                    ? st.GetString() ?? "about:blank"
                    : "about:blank";
                string? subDetail = sub.TryGetProperty("detail", out JsonElement sd) && sd.ValueKind == JsonValueKind.String
                    ? sd.GetString()
                    : null;
                AcmeIdentifier? identifier = null;
                if (sub.TryGetProperty("identifier", out JsonElement id) && id.ValueKind == JsonValueKind.Object)
                {
                    identifier = ParseIdentifier(id);
                }

                subproblems.Add(new AcmeSubproblem(subType, subDetail, identifier));
            }
        }

        return new AcmeProblem { Type = type, Detail = detail, Status = status, Subproblems = subproblems };
    }

    public static AcmeProblem ParseProblem(byte[] body, int statusCode)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(body);
            AcmeProblem problem = ParseProblem(document.RootElement);
            return problem.Status is null ? problem with { Status = statusCode } : problem;
        }
        catch (JsonException)
        {
            return new AcmeProblem { Type = "about:blank", Detail = null, Status = statusCode };
        }
    }

    public static AcmeIdentifier ParseIdentifier(JsonElement element)
    {
        string type = element.TryGetProperty("type", out JsonElement t) && t.ValueKind == JsonValueKind.String ? t.GetString() ?? string.Empty : string.Empty;
        string value = element.TryGetProperty("value", out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? string.Empty : string.Empty;
        return new AcmeIdentifier(type, value);
    }

    public static AcmeDirectory ParseDirectory(JsonElement root, Uri directoryUrl)
    {
        Uri ResolveRequired(string name)
        {
            if (!root.TryGetProperty(name, out JsonElement value) || value.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(value.GetString()))
            {
                throw Malformed($"ACME directory is missing the required '{name}' field.", directoryUrl.ToString());
            }

            string raw = value.GetString()!;

            // Relative links are resolved against the directory URL; ACME normally uses absolute URLs.
            if (Uri.TryCreate(raw, UriKind.Absolute, out Uri? absolute))
            {
                return absolute;
            }

            return new Uri(directoryUrl, raw);
        }

        Uri? ResolveOptional(string name)
        {
            if (!root.TryGetProperty(name, out JsonElement value) || value.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(value.GetString()))
            {
                return null;
            }

            string raw = value.GetString()!;
            return Uri.TryCreate(raw, UriKind.Absolute, out Uri? absolute) ? absolute : new Uri(directoryUrl, raw);
        }

        Uri? terms = null;
        string? website = null;
        bool externalAccountRequired = false;
        if (root.TryGetProperty("meta", out JsonElement meta) && meta.ValueKind == JsonValueKind.Object)
        {
            if (meta.TryGetProperty("termsOfService", out JsonElement tos) && tos.ValueKind == JsonValueKind.String && Uri.TryCreate(tos.GetString(), UriKind.Absolute, out Uri? tosUri))
            {
                terms = tosUri;
            }

            if (meta.TryGetProperty("website", out JsonElement ws) && ws.ValueKind == JsonValueKind.String)
            {
                website = ws.GetString();
            }

            if (meta.TryGetProperty("externalAccountRequired", out JsonElement eab) && (eab.ValueKind == JsonValueKind.True || eab.ValueKind == JsonValueKind.False))
            {
                externalAccountRequired = eab.GetBoolean();
            }
        }

        return new AcmeDirectory(
            ResolveRequired("newNonce"),
            ResolveRequired("newAccount"),
            ResolveRequired("newOrder"),
            ResolveOptional("revokeCert"),
            ResolveOptional("keyChange"),
            terms,
            website,
            externalAccountRequired);
    }

    public static AcmeAccount ParseAccount(JsonElement root, string accountUrl)
    {
        string status = root.TryGetProperty("status", out JsonElement s) && s.ValueKind == JsonValueKind.String ? s.GetString() ?? "unknown" : "unknown";
        List<string> contacts = [];
        if (root.TryGetProperty("contact", out JsonElement c) && c.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in c.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } contact)
                {
                    contacts.Add(contact);
                }
            }
        }

        string? orders = root.TryGetProperty("orders", out JsonElement o) && o.ValueKind == JsonValueKind.String ? o.GetString() : null;
        DateTimeOffset? createdAt = ParseDate(root, "createdAt");
        return new AcmeAccount(accountUrl, status, contacts, orders, createdAt);
    }

    public static AcmeOrder ParseOrder(JsonElement root, string orderUrl, TimeSpan? retryAfter)
    {
        List<AcmeIdentifier> identifiers = [];
        if (root.TryGetProperty("identifiers", out JsonElement ids) && ids.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in ids.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object)
                {
                    identifiers.Add(ParseIdentifier(item));
                }
            }
        }

        List<string> authorizations = [];
        if (root.TryGetProperty("authorizations", out JsonElement authzs) && authzs.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in authzs.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } url)
                {
                    authorizations.Add(url);
                }
            }
        }

        return new AcmeOrder
        {
            Url = orderUrl,
            Status = ParseOrderStatus(root.TryGetProperty("status", out JsonElement st) && st.ValueKind == JsonValueKind.String ? st.GetString() : null),
            Expires = ParseDate(root, "expires"),
            Identifiers = identifiers,
            AuthorizationUrls = authorizations,
            FinalizeUrl = root.TryGetProperty("finalize", out JsonElement f) && f.ValueKind == JsonValueKind.String ? f.GetString() : null,
            CertificateUrl = root.TryGetProperty("certificate", out JsonElement cert) && cert.ValueKind == JsonValueKind.String ? cert.GetString() : null,
            Error = root.TryGetProperty("error", out JsonElement err) && err.ValueKind == JsonValueKind.Object ? ParseProblem(err) : null,
            Profile = root.TryGetProperty("profile", out JsonElement p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null,
            RetryAfter = retryAfter,
        };
    }

    public static AcmeAuthorization ParseAuthorization(JsonElement root, string authorizationUrl)
    {
        AcmeIdentifier identifier = root.TryGetProperty("identifier", out JsonElement id) && id.ValueKind == JsonValueKind.Object
            ? ParseIdentifier(id)
            : new AcmeIdentifier(string.Empty, string.Empty);
        List<AcmeChallenge> challenges = [];
        if (root.TryGetProperty("challenges", out JsonElement array) && array.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in array.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object)
                {
                    challenges.Add(ParseChallenge(item));
                }
            }
        }

        return new AcmeAuthorization
        {
            Url = authorizationUrl,
            Identifier = identifier,
            Wildcard = root.TryGetProperty("wildcard", out JsonElement w) && w.ValueKind == JsonValueKind.True,
            Status = ParseAuthorizationStatus(root.TryGetProperty("status", out JsonElement st) && st.ValueKind == JsonValueKind.String ? st.GetString() : null),
            Expires = ParseDate(root, "expires"),
            Challenges = challenges,
            Error = root.TryGetProperty("error", out JsonElement err) && err.ValueKind == JsonValueKind.Object ? ParseProblem(err) : null,
        };
    }

    public static AcmeChallenge ParseChallenge(JsonElement root)
    {
        AcmeChallengeType type = AcmeChallengeTypes.TryParse(root.TryGetProperty("type", out JsonElement t) && t.ValueKind == JsonValueKind.String ? t.GetString() : null, out AcmeChallengeType parsedType)
            ? parsedType
            : AcmeChallengeType.Unknown;
        return new AcmeChallenge
        {
            Type = type,
            Url = root.TryGetProperty("url", out JsonElement u) && u.ValueKind == JsonValueKind.String ? u.GetString() ?? string.Empty : string.Empty,
            Token = root.TryGetProperty("token", out JsonElement tok) && tok.ValueKind == JsonValueKind.String ? tok.GetString() ?? string.Empty : string.Empty,
            Status = ParseChallengeStatus(root.TryGetProperty("status", out JsonElement st) && st.ValueKind == JsonValueKind.String ? st.GetString() : null),
            ValidatedAt = ParseDate(root, "validated"),
            Error = root.TryGetProperty("error", out JsonElement err) && err.ValueKind == JsonValueKind.Object ? ParseProblem(err) : null,
        };
    }

    public static AcmeOrderStatus ParseOrderStatus(string? wire) => wire?.ToLowerInvariant() switch
    {
        "pending" => AcmeOrderStatus.Pending,
        "ready" => AcmeOrderStatus.Ready,
        "processing" => AcmeOrderStatus.Processing,
        "valid" => AcmeOrderStatus.Valid,
        "invalid" => AcmeOrderStatus.Invalid,
        _ => AcmeOrderStatus.Unknown,
    };

    public static AcmeAuthorizationStatus ParseAuthorizationStatus(string? wire) => wire?.ToLowerInvariant() switch
    {
        "pending" => AcmeAuthorizationStatus.Pending,
        "valid" => AcmeAuthorizationStatus.Valid,
        "invalid" => AcmeAuthorizationStatus.Invalid,
        "deactivated" => AcmeAuthorizationStatus.Deactivated,
        "expired" => AcmeAuthorizationStatus.Expired,
        "revoked" => AcmeAuthorizationStatus.Revoked,
        _ => AcmeAuthorizationStatus.Unknown,
    };

    public static AcmeChallengeStatus ParseChallengeStatus(string? wire) => wire?.ToLowerInvariant() switch
    {
        "pending" => AcmeChallengeStatus.Pending,
        "processing" => AcmeChallengeStatus.Processing,
        "valid" => AcmeChallengeStatus.Valid,
        "invalid" => AcmeChallengeStatus.Invalid,
        _ => AcmeChallengeStatus.Unknown,
    };

    public static DateTimeOffset? ParseDate(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out JsonElement value) || value.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        return DateTimeOffset.TryParse(value.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset result)
            ? result
            : null;
    }

    public static AcmeProtocolException Malformed(string message, string url)
    {
        return new AcmeProtocolException(
            message,
            new AcmeProblem { Type = AcmeProblemTypes.Malformed, Detail = message },
            200,
            null,
            url);
    }
}
