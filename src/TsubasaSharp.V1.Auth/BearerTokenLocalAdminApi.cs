using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace TsubasaSharp.V1.Auth;

/// <summary>
/// Loopback-only token administration API with an independent administrative credential. It exposes:
/// <list type="bullet">
/// <item><description><c>POST /v1/admin/tokens</c> with a JSON body <c>{"label":"...","lifetimeSeconds":N}</c> issues a token. The response is the only time its secret is returned; <c>lifetimeSeconds</c> is optional.</description></item>
/// <item><description><c>GET /v1/admin/tokens</c> lists metadata without digests or secrets.</description></item>
/// <item><description><c>POST /v1/admin/tokens/{tokenId}/rotate</c> rotates a token; the body is empty, <c>{}</c> or <c>{"lifetimeSeconds":N}</c>.</description></item>
/// <item><description><c>DELETE /v1/admin/tokens/{tokenId}</c> revokes one token and returns the number of changed records (0 or 1).</description></item>
/// <item><description><c>POST /v1/admin/devices/{deviceId}/revoke</c> revokes every active token for a device and returns the count.</description></item>
/// </list>
/// Requests are handled only from a loopback connection (the real peer address, never forwarded headers).
/// Non-loopback clients receive an empty 404 for every path under <c>/v1/admin</c>. The administrative bearer
/// key is verified in constant time before routing, and every failed key check produces the same empty 401
/// challenge. Request bodies are bounded to 4096 bytes with strict JSON. Responses are never cached; secrets
/// are returned by value only to the caller and are never written to logs. The host MUST bind the management
/// listener to loopback only and MUST NOT expose or reverse-proxy this API through the public Cover listener.
/// </summary>
public sealed class BearerTokenLocalAdminApi
{
    /// <summary>Path prefix owned by this API.</summary>
    public const string PathPrefix = "/v1/admin";

    /// <summary>Maximum accepted JSON request body size.</summary>
    public const int MaximumRequestBodyBytes = 4096;

    private static readonly JsonDocumentOptions DocumentOptions = new()
    {
        MaxDepth = 4,
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
    };

    private static readonly JsonSerializerOptions ResponseJsonOptions = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly BearerTokenService _tokens;
    private readonly BearerTokenAdminKey _adminKey;
    private readonly ILogger<BearerTokenLocalAdminApi>? _logger;

    /// <summary>Creates the handler from the token service and an independently supplied admin key.</summary>
    public BearerTokenLocalAdminApi(
        BearerTokenService tokens,
        BearerTokenAdminKey adminKey,
        ILogger<BearerTokenLocalAdminApi>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(tokens);
        ArgumentNullException.ThrowIfNull(adminKey);
        _tokens = tokens;
        _adminKey = adminKey;
        _logger = logger;
    }

    /// <summary>
    /// Handles a request under <see cref="PathPrefix"/> and returns true when this API owns the response.
    /// Returns false without touching the response for unrelated paths. A non-loopback caller receives an
    /// empty 404 for every path under the prefix, before key verification. If the response has already
    /// started and an internal error occurs, the error is logged by type only and the response is terminated.
    /// </summary>
    public async ValueTask<bool> HandleAsync(HttpContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();

        string path = context.Request.Path.Value ?? string.Empty;
        if (!IsAdminPath(path))
        {
            return false;
        }

        if (!IsLoopback(context.Connection.RemoteIpAddress))
        {
            WriteEmpty(context, StatusCodes.Status404NotFound);
            return true;
        }

        // Verify the independent administration key before method, path suffix or body processing.
        if (!BearerAuthorizationHeader.TryRead(context.Request, out string key) || !_adminKey.Verify(key))
        {
            WriteEmpty(context, StatusCodes.Status401Unauthorized);
            context.Response.Headers.WWWAuthenticate = "Bearer";
            return true;
        }

        try
        {
            await HandleAuthorizedAsync(context, path, cancellationToken).ConfigureAwait(false);
        }
        catch (AdminRequestException exception)
        {
            if (!context.Response.HasStarted)
            {
                await WriteErrorAsync(context, exception.StatusCode, exception.ErrorCode, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested || context.RequestAborted.IsCancellationRequested)
        {
            throw;
        }
        catch (ArgumentException)
        {
            if (!context.Response.HasStarted)
            {
                await WriteErrorAsync(context, StatusCodes.Status400BadRequest, "invalid_request", cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception exception)
        {
            // Never log exception messages: store implementations can include record data in diagnostics.
            _logger?.LogError("Token administration failed ({ExceptionType}).", exception.GetType().Name);
            if (!context.Response.HasStarted)
            {
                await WriteErrorAsync(context, StatusCodes.Status500InternalServerError, "server_error", cancellationToken).ConfigureAwait(false);
            }
        }

        return true;
    }

    private async ValueTask HandleAuthorizedAsync(HttpContext context, string path, CancellationToken cancellationToken)
    {
        (RouteKind kind, Guid resourceId) = MatchPath(path);
        string? requiredMethod = kind switch
        {
            RouteKind.Tokens => null,
            RouteKind.Rotate => HttpMethods.Post,
            RouteKind.RevokeToken => HttpMethods.Delete,
            RouteKind.RevokeDevice => HttpMethods.Post,
            _ => string.Empty,
        };

        if (kind == RouteKind.None)
        {
            await WriteErrorAsync(context, StatusCodes.Status404NotFound, "not_found", cancellationToken).ConfigureAwait(false);
            return;
        }

        string method = context.Request.Method;
        if (kind == RouteKind.Tokens)
        {
            if (string.Equals(method, HttpMethods.Get, StringComparison.Ordinal))
            {
                IReadOnlyList<BearerTokenDescriptor> descriptors = await _tokens.ListAsync(cancellationToken).ConfigureAwait(false);
                BearerTokenDescriptor[] ordered = descriptors
                    .OrderBy(static descriptor => descriptor.IssuedAt)
                    .ThenBy(static descriptor => descriptor.TokenId)
                    .ToArray();
                await WriteJsonAsync(context, StatusCodes.Status200OK, new TokenListResponse(ordered), cancellationToken).ConfigureAwait(false);
                return;
            }

            if (string.Equals(method, HttpMethods.Post, StringComparison.Ordinal))
            {
                TokenMutationRequest request = await ReadTokenMutationAsync(context, allowEmpty: false, labelRequired: true, cancellationToken).ConfigureAwait(false);
                using IssuedBearerToken issued = await _tokens.IssueAsync(request.Label!, request.Lifetime, cancellationToken).ConfigureAwait(false);
                await WriteIssuedTokenAsync(context, StatusCodes.Status201Created, issued, cancellationToken).ConfigureAwait(false);
                return;
            }

            WriteMethodNotAllowed(context, [HttpMethods.Get, HttpMethods.Post]);
            return;
        }

        if (!string.Equals(method, requiredMethod, StringComparison.Ordinal))
        {
            WriteMethodNotAllowed(context, kind == RouteKind.Rotate || kind == RouteKind.RevokeDevice ? [HttpMethods.Post] : [HttpMethods.Delete]);
            return;
        }

        if (kind == RouteKind.Rotate)
        {
            TokenMutationRequest request = await ReadTokenMutationAsync(context, allowEmpty: true, labelRequired: false, cancellationToken).ConfigureAwait(false);
            BearerTokenRotationResult result = await _tokens.RotateAsync(resourceId, request.Lifetime, cancellationToken).ConfigureAwait(false);
            if (!result.Succeeded || result.Issued is null)
            {
                if (result.FailureReason == BearerTokenFailureReason.Conflict)
                {
                    throw new AdminRequestException(StatusCodes.Status409Conflict, "conflict");
                }

                throw new AdminRequestException(StatusCodes.Status404NotFound, "not_found");
            }

            using IssuedBearerToken issued = result.Issued;
            await WriteIssuedTokenAsync(context, StatusCodes.Status200OK, issued, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (kind == RouteKind.RevokeToken)
        {
            bool revoked = await _tokens.RevokeAsync(resourceId, cancellationToken).ConfigureAwait(false);
            await WriteJsonAsync(context, StatusCodes.Status200OK, new RevocationResponse(revoked ? 1 : 0), cancellationToken).ConfigureAwait(false);
            return;
        }

        int changed = await _tokens.RevokeDeviceAsync(resourceId, cancellationToken).ConfigureAwait(false);
        await WriteJsonAsync(context, StatusCodes.Status200OK, new RevocationResponse(changed), cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask WriteIssuedTokenAsync(HttpContext context, int statusCode, IssuedBearerToken issued, CancellationToken cancellationToken)
    {
        string secret = issued.RevealSecret();
        IssuedTokenResponse response = new(
            secret,
            new BearerTokenDescriptor(issued.TokenId, issued.DeviceId, issued.Label, issued.IssuedAt, issued.ExpiresAt, null, null));
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(response, ResponseJsonOptions);
        await WritePayloadAsync(context, statusCode, payload, cancellationToken).ConfigureAwait(false);
    }

    private static async ValueTask<TokenMutationRequest> ReadTokenMutationAsync(
        HttpContext context,
        bool allowEmpty,
        bool labelRequired,
        CancellationToken cancellationToken)
    {
        byte[]? raw = await ReadBoundedBodyAsync(context.Request, allowEmpty, cancellationToken).ConfigureAwait(false);
        if (raw is null)
        {
            return new TokenMutationRequest(null, null);
        }

        if (!context.Request.HasJsonContentType())
        {
            throw new AdminRequestException(StatusCodes.Status415UnsupportedMediaType, "unsupported_media_type");
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(raw, DocumentOptions);
        }
        catch (JsonException)
        {
            throw new AdminRequestException(StatusCodes.Status400BadRequest, "invalid_request");
        }

        using (document)
        {
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new AdminRequestException(StatusCodes.Status400BadRequest, "invalid_request");
            }

            HashSet<string> names = new(StringComparer.Ordinal);
            string? label = null;
            int? lifetimeSeconds = null;
            foreach (JsonProperty property in root.EnumerateObject())
            {
                if (!names.Add(property.Name))
                {
                    throw new AdminRequestException(StatusCodes.Status400BadRequest, "invalid_request");
                }

                if (property.Name == "label" && labelRequired)
                {
                    if (property.Value.ValueKind != JsonValueKind.String)
                    {
                        throw new AdminRequestException(StatusCodes.Status400BadRequest, "invalid_request");
                    }

                    label = property.Value.GetString();
                }
                else if (property.Name == "lifetimeSeconds")
                {
                    if (property.Value.ValueKind != JsonValueKind.Number || !property.Value.TryGetInt32(out int parsed) || parsed <= 0)
                    {
                        throw new AdminRequestException(StatusCodes.Status400BadRequest, "invalid_request");
                    }

                    lifetimeSeconds = parsed;
                }
                else
                {
                    throw new AdminRequestException(StatusCodes.Status400BadRequest, "invalid_request");
                }
            }

            if (labelRequired && label is null)
            {
                throw new AdminRequestException(StatusCodes.Status400BadRequest, "invalid_request");
            }

            TimeSpan? lifetime = lifetimeSeconds is int seconds ? TimeSpan.FromSeconds(seconds) : null;
            return new TokenMutationRequest(label, lifetime);
        }
    }

    private static async ValueTask<byte[]?> ReadBoundedBodyAsync(HttpRequest request, bool allowEmpty, CancellationToken cancellationToken)
    {
        if (request.ContentLength is > MaximumRequestBodyBytes)
        {
            throw new AdminRequestException(StatusCodes.Status413PayloadTooLarge, "payload_too_large");
        }

        byte[] buffer = new byte[MaximumRequestBodyBytes + 1];
        int total = 0;
        while (true)
        {
            int read = await request.Body.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > MaximumRequestBodyBytes)
            {
                throw new AdminRequestException(StatusCodes.Status413PayloadTooLarge, "payload_too_large");
            }
        }

        if (total == 0)
        {
            if (allowEmpty)
            {
                return null;
            }

            throw new AdminRequestException(StatusCodes.Status400BadRequest, "invalid_request");
        }

        return buffer[..total];
    }

    private static (RouteKind Kind, Guid ResourceId) MatchPath(string path)
    {
        string[] segments = path.Split('/');
        if (segments.Length < 4 || segments[0].Length != 0
            || !string.Equals(segments[1], "v1", StringComparison.Ordinal)
            || !string.Equals(segments[2], "admin", StringComparison.Ordinal))
        {
            return (RouteKind.None, Guid.Empty);
        }

        if (segments.Length == 4 && string.Equals(segments[3], "tokens", StringComparison.Ordinal))
        {
            return (RouteKind.Tokens, Guid.Empty);
        }

        if (segments.Length == 5 && string.Equals(segments[3], "tokens", StringComparison.Ordinal)
            && Guid.TryParseExact(segments[4], "D", out Guid tokenId) && tokenId != Guid.Empty)
        {
            return (RouteKind.RevokeToken, tokenId);
        }

        if (segments.Length == 6 && string.Equals(segments[3], "tokens", StringComparison.Ordinal)
            && Guid.TryParseExact(segments[4], "D", out tokenId) && tokenId != Guid.Empty
            && string.Equals(segments[5], "rotate", StringComparison.Ordinal))
        {
            return (RouteKind.Rotate, tokenId);
        }

        if (segments.Length == 6 && string.Equals(segments[3], "devices", StringComparison.Ordinal)
            && Guid.TryParseExact(segments[4], "D", out Guid deviceId) && deviceId != Guid.Empty
            && string.Equals(segments[5], "revoke", StringComparison.Ordinal))
        {
            return (RouteKind.RevokeDevice, deviceId);
        }

        return (RouteKind.None, Guid.Empty);
    }

    private static async ValueTask WriteJsonAsync<T>(HttpContext context, int statusCode, T value, CancellationToken cancellationToken)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(value, ResponseJsonOptions);
        await WritePayloadAsync(context, statusCode, payload, cancellationToken).ConfigureAwait(false);
    }

    private static async ValueTask WriteErrorAsync(HttpContext context, int statusCode, string errorCode, CancellationToken cancellationToken)
    {
        await WriteJsonAsync(context, statusCode, new ErrorResponse(errorCode), cancellationToken).ConfigureAwait(false);
    }

    private static async ValueTask WritePayloadAsync(HttpContext context, int statusCode, byte[] payload, CancellationToken cancellationToken)
    {
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "application/json; charset=utf-8";
        context.Response.ContentLength = payload.Length;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.XContentTypeOptions = "nosniff";
        await context.Response.Body.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
    }

    private static void WriteMethodNotAllowed(HttpContext context, string[] allowedMethods)
    {
        WriteEmpty(context, StatusCodes.Status405MethodNotAllowed);
        context.Response.Headers.Allow = string.Join(", ", allowedMethods.Order(StringComparer.Ordinal));
    }

    private static void WriteEmpty(HttpContext context, int statusCode)
    {
        context.Response.StatusCode = statusCode;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.ContentLength = 0;
    }

    private static bool IsAdminPath(string path)
    {
        return string.Equals(path, PathPrefix, StringComparison.Ordinal)
            || path.StartsWith(PathPrefix + "/", StringComparison.Ordinal);
    }

    private static bool IsLoopback(IPAddress? address)
    {
        if (address is null)
        {
            return false;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return IPAddress.IsLoopback(address);
    }

    private enum RouteKind
    {
        None,
        Tokens,
        Rotate,
        RevokeToken,
        RevokeDevice,
    }

    private sealed record TokenMutationRequest(string? Label, TimeSpan? Lifetime);

    private sealed record IssuedTokenResponse(string Token, BearerTokenDescriptor Descriptor);

    private sealed record TokenListResponse(IReadOnlyList<BearerTokenDescriptor> Tokens);

    private sealed record RevocationResponse(int Revoked);

    private sealed record ErrorResponse(string Error);

    private sealed class AdminRequestException(int statusCode, string errorCode) : Exception(errorCode)
    {
        internal int StatusCode { get; } = statusCode;

        internal string ErrorCode { get; } = errorCode;
    }
}

/// <summary>ASP.NET Core middleware integration for <see cref="BearerTokenLocalAdminApi"/>.</summary>
public static class BearerTokenLocalAdminExtensions
{
    /// <summary>
    /// Adds the loopback-only token administration API to the pipeline. Place it before authentication and
    /// endpoints on a management listener that is bound to loopback and never publicly reachable. Unrelated
    /// paths continue to the next middleware unchanged; every path under <see cref="BearerTokenLocalAdminApi.PathPrefix"/>
    /// is owned by the API and is rejected there when the caller is not loopback.
    /// </summary>
    public static IApplicationBuilder UseOpaqueBearerTokenLocalAdmin(this IApplicationBuilder app, BearerTokenAdminKey adminKey)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(adminKey);
        BearerTokenService tokens = app.ApplicationServices.GetRequiredService<BearerTokenService>();
        ILogger<BearerTokenLocalAdminApi>? logger = app.ApplicationServices.GetService<ILogger<BearerTokenLocalAdminApi>>();
        BearerTokenLocalAdminApi api = new(tokens, adminKey, logger);
        return app.Use(async (context, next) =>
        {
            if (!await api.HandleAsync(context, context.RequestAborted).ConfigureAwait(false))
            {
                await next(context).ConfigureAwait(false);
            }
        });
    }
}
