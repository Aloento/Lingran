using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace TsubasaSharp.V1.Auth;

/// <summary>Strict parser for the single RFC 6750 Authorization bearer credential header.</summary>
internal static class BearerAuthorizationHeader
{
    internal const int MaximumHeaderLength = 1024;
    private const string HttpAuthenticationScheme = "Bearer";

    /// <summary>Reads exactly one Authorization header, never any query, form or cookie credential.</summary>
    internal static bool TryRead(HttpRequest request, out string token)
    {
        ArgumentNullException.ThrowIfNull(request);
        StringValues headers = request.Headers.Authorization;
        if (headers.Count != 1)
        {
            token = string.Empty;
            return false;
        }

        string? header = headers[0];
        if (string.IsNullOrEmpty(header) || header.Length > MaximumHeaderLength)
        {
            token = string.Empty;
            return false;
        }

        return TryExtractToken(header, out token);
    }

    internal static bool TryExtractToken(string header, out string token)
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

        // The service rejects whitespace, extra parameters and non-canonical encodings by format check.
        token = candidate.ToString();
        return true;
    }
}
