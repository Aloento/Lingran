using System.Globalization;
using System.Net;
using System.Text.Json;
using Lingran.FastTcp.Appearance;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Lingran.Auth;

/// <summary>
/// Minimal HTTPS bootstrap endpoint for FastTCP. It plugs into <c>CoverServerOptions.Preprocessor</c> (or any
/// ASP.NET Core pipeline) and is guarded by <see cref="BearerTokenFrontDoor"/>: only POST requests on the exact
/// configured path with a valid opaque Bearer credential reach it, after real TLS 1.3 transport checks (no
/// Early-Data/0-RTT). Missing/invalid Bearer credentials return false without writing a challenge, so the real
/// cover site handles them exactly like any unregistered path; active probing cannot identify the route by a 401.
/// All other paths return false untouched so the real cover site handles them exactly as before.
/// A successful call issues a short-lived, client-IP and target-port bound, one-time FastTCP bootstrap token with
/// bounded per-IP issuance. Responses carry no server software identifiers, and failures are empty standard HTTP
/// status codes; the token secret is returned once and never logged.
/// </summary>
public sealed class FastTcpBootstrapEndpoint
{
    /// <summary>Default exact route handled by the endpoint.</summary>
    public const string DefaultPath = "/api/fasttcp/bootstrap";
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly FastTcpBootstrapTokenAuthority _authority;
    private readonly int _targetPort;
    private BearerTokenFrontDoor? _frontDoor;

    private FastTcpBootstrapEndpoint(FastTcpBootstrapTokenAuthority authority, int targetPort, string path, string method)
    {
        _authority = authority;
        _targetPort = targetPort;
        Path = path;
        Method = method;
    }

    /// <summary>Exact registered HTTP path.</summary>
    public string Path { get; }
    /// <summary>Registered HTTP method.</summary>
    public string Method { get; }

    /// <summary>Creates an endpoint backed by the application's registered opaque Bearer authentication services.</summary>
    public static FastTcpBootstrapEndpoint Create(IServiceProvider services, FastTcpBootstrapTokenAuthority authority,
        int targetPort, string path = DefaultPath, string? method = null, bool fallThroughWhenUnauthenticated = true)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(authority);
        method ??= HttpMethods.Post;
        if (targetPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(targetPort));
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(method);
        if (path.Length is 0 or > 1024 || path[0] != '/' || path.Any(static value => value < 0x20 || value == 0x7F || value is '?' or '#' or '\\'))
            throw new ArgumentException("Route path must be an exact absolute path of at most 1024 characters without a query, fragment or control character.", nameof(path));
        if (method.Length is 0 or > 32 || method.Any(static value => !char.IsAsciiLetterUpper(value) && !char.IsAsciiDigit(value) && value != '-'))
            throw new ArgumentException("HTTP method must be an uppercase ASCII token of at most 32 characters.", nameof(method));
        var endpoint = new FastTcpBootstrapEndpoint(authority, targetPort, path, method);
        endpoint._frontDoor = BearerTokenFrontDoor.Create(services, routes => routes.Add(method, path, endpoint.IssueAsync),
            fallThroughWhenUnauthenticated);
        return endpoint;
    }

    /// <summary>True when the exact path belongs to this endpoint (the front door will handle it; cover is bypassed).</summary>
    public bool Handles(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return _frontDoor!.Handles(context);
    }

    /// <summary>Cover preprocessor entry point. Unregistered paths return false and leave the request untouched.</summary>
    public ValueTask<bool> HandleAsync(HttpContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        return _frontDoor!.HandleAsync(context, cancellationToken);
    }

    private async Task IssueAsync(HttpContext context)
    {
        IPAddress? clientAddress = context.Connection.RemoteIpAddress;
        if (clientAddress is null)
        {
            WriteEmpty(context, StatusCodes.Status400BadRequest);
            return;
        }
        FastTcpBootstrapTokenIssueResult result = _authority.Issue(clientAddress, _targetPort);
        if (result.Status == FastTcpBootstrapTokenIssueStatus.RateLimited)
        {
            context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            if (result.RetryAfter is TimeSpan retry)
                context.Response.Headers.RetryAfter = Math.Max(1, (long)Math.Ceiling(retry.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
            context.Response.Headers.CacheControl = "no-store";
            context.Response.ContentLength = 0;
            return;
        }
        if (result.Status != FastTcpBootstrapTokenIssueStatus.Issued || result.Ticket is null)
        {
            WriteEmpty(context, StatusCodes.Status503ServiceUnavailable);
            return;
        }
        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.ContentType = "application/json; charset=utf-8";
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new BootstrapResponse(
            result.Ticket.Token, result.Ticket.ExpiresAt, result.Ticket.TargetPort), JsonOptions);
        context.Response.ContentLength = payload.Length;
        await context.Response.Body.WriteAsync(payload, context.RequestAborted).ConfigureAwait(false);
    }

    private static void WriteEmpty(HttpContext context, int statusCode)
    {
        context.Response.StatusCode = statusCode;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.ContentLength = 0;
    }

    private sealed record BootstrapResponse(string Token, DateTimeOffset ExpiresAt, int TargetPort);
}
