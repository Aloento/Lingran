using System.Security.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http;

namespace TsubasaSharp.V1.Auth;

/// <summary>Shared application-layer transport checks for credential-bearing routes.</summary>
internal static class BearerTokenTransportPolicy
{
    private const string EarlyDataHeader = "Early-Data";
    private const int Status425TooEarly = 425;

    /// <summary>Writes a generic rejection and returns true when the request is not acceptable.</summary>
    internal static bool Reject(HttpContext context)
    {
        if (context.Request.Headers.ContainsKey(EarlyDataHeader))
        {
            WriteEmpty(context, Status425TooEarly);
            return true;
        }

        ITlsHandshakeFeature? handshake = context.Features.Get<ITlsHandshakeFeature>();
        if (!context.Request.IsHttps || handshake is null || handshake.Protocol != SslProtocols.Tls13)
        {
            WriteEmpty(context, StatusCodes.Status403Forbidden);
            return true;
        }

        return false;
    }

    internal static void WriteEmpty(HttpContext context, int statusCode)
    {
        context.Response.StatusCode = statusCode;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.ContentLength = 0;
    }
}

/// <summary>ASP.NET Core pipeline integration for the bearer transport guard.</summary>
public static class BearerTokenTransportExtensions
{
    /// <summary>
    /// Rejects requests to this pipeline unless they arrived over TLS 1.3, and rejects any request carrying
    /// the TLS <c>Early-Data</c> header with 425 Too Early. Both rejections are empty, <c>Cache-Control: no-store</c>
    /// and precede authentication. Place this first in a pipeline dedicated to authenticated routes.
    /// </summary>
    /// <remarks>
    /// This middleware is an application-layer check, not a TLS/QUIC configuration switch. It cannot detect
    /// 0-RTT requests that the server stack accepts without forwarding an Early-Data indication. The listener
    /// owner MUST disable 0-RTT (including HTTP/3 0-RTT) in the stack. See the package README for Kestrel guidance.
    /// </remarks>
    public static IApplicationBuilder UseOpaqueBearerTokenTransportGuard(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Use(async (context, next) =>
        {
            if (!BearerTokenTransportPolicy.Reject(context))
            {
                await next(context).ConfigureAwait(false);
            }
        });
    }
}
