using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace TsubasaSharp.V1.Auth;

/// <summary>
/// ASP.NET Core authentication handler implementing RFC 6750-style bearer authentication with opaque tokens
/// generated and verified by <see cref="BearerTokenService"/>. Only a single <c>Authorization: Bearer ...</c>
/// header is accepted; tokens in query strings, forms, cookies or other headers are ignored. Every failure
/// produces the same empty 401 challenge so expired, revoked, rotated, malformed and unknown tokens are
/// indistinguishable to a remote client. The handler never writes token material to logs or responses.
/// </summary>
/// <remarks>
/// This handler does not provide transport security. The host MUST terminate TLS 1.3 (for example in Kestrel
/// or the selected HTTP/3 stack) and MUST disable or reject TLS/QUIC 0-RTT early data on listeners that reach
/// authenticated routes and session establishment. If the chosen stack cannot disable or reject 0-RTT,
/// it MUST NOT carry these routes. Token-bearing requests are stateful and are never accepted from early data.
/// </remarks>
public sealed class BearerTokenAuthenticationHandler : AuthenticationHandler<BearerTokenAuthenticationOptions>
{
    private const int MaximumAuthorizationHeaderLength = 1024;
    private const string HttpAuthenticationScheme = "Bearer";
    private const string FailureMessage = "Invalid bearer token.";
    private readonly BearerTokenService _tokens;

    /// <summary>Creates the handler through dependency injection.</summary>
    public BearerTokenAuthenticationHandler(
        IOptionsMonitor<BearerTokenAuthenticationOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        BearerTokenService tokens)
        : base(options, logger, encoder)
    {
        ArgumentNullException.ThrowIfNull(tokens);
        _tokens = tokens;
    }

    /// <inheritdoc />
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        Microsoft.Extensions.Primitives.StringValues headers = Request.Headers["Authorization"];
        if (headers.Count == 0)
        {
            return AuthenticateResult.NoResult();
        }

        if (headers.Count != 1)
        {
            return AuthenticateResult.Fail(FailureMessage);
        }

        string? header = headers[0];
        if (string.IsNullOrEmpty(header) || header.Length > MaximumAuthorizationHeaderLength)
        {
            return AuthenticateResult.Fail(FailureMessage);
        }

        if (!TryExtractToken(header, out string token))
        {
            return AuthenticateResult.Fail(FailureMessage);
        }

        BearerTokenAuthenticationResult result = await _tokens.AuthenticateAsync(token, Context.RequestAborted).ConfigureAwait(false);
        if (!result.Succeeded || result.Identity is null)
        {
            return AuthenticateResult.Fail(FailureMessage);
        }

        BearerTokenIdentity identity = result.Identity;
        Claim[] claims =
        [
            new(ClaimTypes.NameIdentifier, identity.DeviceId.ToString("D")),
            new(ClaimTypes.Name, identity.Label),
            new(BearerTokenClaimTypes.DeviceId, identity.DeviceId.ToString("D")),
            new(BearerTokenClaimTypes.TokenId, identity.TokenId.ToString("D")),
            new(BearerTokenClaimTypes.DeviceLabel, identity.Label),
        ];
        ClaimsPrincipal principal = new(new ClaimsIdentity(claims, Scheme.Name));
        AuthenticationTicket ticket = new(principal, Scheme.Name);
        return AuthenticateResult.Success(ticket);
    }

    /// <inheritdoc />
    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.Headers["WWW-Authenticate"] = BuildChallenge();
        Response.Headers["Cache-Control"] = "no-store";
        Response.ContentLength = 0;
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status403Forbidden;
        Response.Headers["Cache-Control"] = "no-store";
        Response.ContentLength = 0;
        return Task.CompletedTask;
    }

    private string BuildChallenge()
    {
        return Options.Realm is null
            ? HttpAuthenticationScheme
            : $"{HttpAuthenticationScheme} realm=\"{Options.Realm}\"";
    }

    private static bool TryExtractToken(string header, out string token)
    {
        token = string.Empty;
        int separator = header.IndexOf(' ');
        if (separator <= 0)
        {
            return false;
        }

        ReadOnlySpan<char> scheme = header.AsSpan(0, separator);
        if (!scheme.Equals(HttpAuthenticationScheme.AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        int start = separator;
        while (start < header.Length && header[start] == ' ')
        {
            start++;
        }

        if (start >= header.Length)
        {
            return false;
        }

        ReadOnlySpan<char> candidate = header.AsSpan(start);
        if (candidate.Length != BearerTokenFormat.EncodedSecretLength)
        {
            return false;
        }

        // Whitespace, extra parameters and non-canonical encodings are rejected by the service format check.
        token = candidate.ToString();
        return true;
    }
}
