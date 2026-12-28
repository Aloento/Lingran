using System.Globalization;
using System.Net;
using System.Text;

namespace TsubasaSharp.V1.ClientHost.H3;

internal static class H3EndpointMapper
{
    internal const int MaxPathLength = 2048;

    internal static Uri Map(Uri? endpoint, string lanePath)
    {
        if (endpoint is null || !endpoint.IsAbsoluteUri)
        {
            throw InvalidEndpoint();
        }

        if (!string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new H3ClientBindingException(
                H3ClientBindingErrorCodes.EndpointNotHttps,
                "The HTTP/3 lane endpoint must use HTTPS.");
        }

        if (endpoint.UserInfo.Length != 0)
        {
            throw new H3ClientBindingException(
                H3ClientBindingErrorCodes.EndpointUserInfoForbidden,
                "The HTTP/3 lane endpoint must not contain user information.");
        }

        if (endpoint.Query.Length != 0)
        {
            throw new H3ClientBindingException(
                H3ClientBindingErrorCodes.EndpointQueryForbidden,
                "The HTTP/3 lane endpoint must not contain a query.");
        }

        if (endpoint.Fragment.Length != 0)
        {
            throw new H3ClientBindingException(
                H3ClientBindingErrorCodes.EndpointFragmentForbidden,
                "The HTTP/3 lane endpoint must not contain a fragment.");
        }

        if (string.IsNullOrEmpty(endpoint.Host) ||
            endpoint.HostNameType == UriHostNameType.Unknown ||
            endpoint.Port is < 1 or > 65535)
        {
            throw InvalidEndpoint();
        }

        ValidateEndpointPath(endpoint);
        string encodedLanePath = EncodeLanePath(lanePath);
        string basePath = endpoint.AbsolutePath.TrimEnd('/');
        string combinedEscapedPath = basePath + encodedLanePath;

        string combinedDecodedPath;
        try
        {
            combinedDecodedPath = Uri.UnescapeDataString(combinedEscapedPath);
        }
        catch (UriFormatException)
        {
            throw UnsupportedEndpointPath();
        }

        if (combinedDecodedPath.Length > MaxPathLength)
        {
            throw UnsupportedEndpointPath();
        }

        UriBuilder builder = new(endpoint) { Path = combinedEscapedPath };
        return builder.Uri;
    }

    internal static string EncodeLanePath(string lanePath)
    {
        if (string.IsNullOrEmpty(lanePath) ||
            lanePath[0] != '/' ||
            lanePath.Length > MaxPathLength ||
            (lanePath.Length > 1 && lanePath[1] == '/'))
        {
            throw InvalidLanePath();
        }

        foreach (char character in lanePath)
        {
            if (character == '%' ||
                character == '?' ||
                character == '#' ||
                character == '\\' ||
                char.IsControl(character) ||
                char.IsWhiteSpace(character))
            {
                throw InvalidLanePath();
            }
        }

        string[] segments = lanePath.Split('/');
        for (int index = 1; index < segments.Length; index++)
        {
            string segment = segments[index];
            if (segment.Length == 0)
            {
                if (index == segments.Length - 1)
                {
                    continue;
                }

                throw InvalidLanePath();
            }

            if (segment is "." or "..")
            {
                throw InvalidLanePath();
            }
        }

        StringBuilder encoded = new(lanePath.Length);
        for (int index = 1; index < segments.Length; index++)
        {
            encoded.Append('/');
            encoded.Append(Uri.EscapeDataString(segments[index]));
        }

        return encoded.ToString();
    }

    private static void ValidateEndpointPath(Uri endpoint)
    {
        string escapedPath = endpoint.AbsolutePath;
        if (escapedPath.Length == 0 || escapedPath[0] != '/')
        {
            throw UnsupportedEndpointPath();
        }

        if (escapedPath.Contains("%2f", StringComparison.OrdinalIgnoreCase) ||
            escapedPath.Contains("%5c", StringComparison.OrdinalIgnoreCase))
        {
            throw UnsupportedEndpointPath();
        }

        if (TryGetRawPath(endpoint.OriginalString, out string rawPath))
        {
            ValidateRawEndpointPath(rawPath);
        }

        string decodedPath;
        try
        {
            decodedPath = Uri.UnescapeDataString(escapedPath);
        }
        catch (UriFormatException)
        {
            throw UnsupportedEndpointPath();
        }

        ValidateDecodedEndpointPath(decodedPath);
    }

    private static void ValidateRawEndpointPath(string rawPath)
    {
        if (rawPath.Length == 0 || rawPath[0] != '/' || rawPath.Contains('\\'))
        {
            throw UnsupportedEndpointPath();
        }

        ValidatePercentEscapes(rawPath);

        foreach (string segment in rawPath.Split('/'))
        {
            string decodedSegment;
            try
            {
                decodedSegment = Uri.UnescapeDataString(segment);
            }
            catch (UriFormatException)
            {
                throw UnsupportedEndpointPath();
            }

            if (decodedSegment is "." or ".." ||
                decodedSegment.IndexOfAny(['/', '\\', '?', '#']) >= 0)
            {
                throw UnsupportedEndpointPath();
            }

            foreach (char character in decodedSegment)
            {
                if (char.IsControl(character))
                {
                    throw UnsupportedEndpointPath();
                }
            }
        }
    }

    private static void ValidateDecodedEndpointPath(string decodedPath)
    {
        if (decodedPath.Length == 0 ||
            decodedPath[0] != '/' ||
            decodedPath.IndexOfAny(['\\', '?', '#']) >= 0)
        {
            throw UnsupportedEndpointPath();
        }

        foreach (char character in decodedPath)
        {
            if (char.IsControl(character))
            {
                throw UnsupportedEndpointPath();
            }
        }

        foreach (string segment in decodedPath.Split('/'))
        {
            if (segment is "." or "..")
            {
                throw UnsupportedEndpointPath();
            }
        }
    }

    private static void ValidatePercentEscapes(string rawPath)
    {
        for (int index = 0; index < rawPath.Length; index++)
        {
            if (rawPath[index] != '%')
            {
                continue;
            }

            if (index + 2 >= rawPath.Length ||
                !Uri.IsHexDigit(rawPath[index + 1]) ||
                !Uri.IsHexDigit(rawPath[index + 2]))
            {
                throw UnsupportedEndpointPath();
            }

            index += 2;
        }
    }

    private static bool TryGetRawPath(string originalString, out string rawPath)
    {
        int schemeSeparator = originalString.IndexOf("://", StringComparison.Ordinal);
        if (schemeSeparator < 0)
        {
            rawPath = string.Empty;
            return false;
        }

        int authorityStart = schemeSeparator + 3;
        int pathStart = originalString.IndexOfAny(['/', '?', '#'], authorityStart);
        if (pathStart < 0 || originalString[pathStart] != '/')
        {
            rawPath = string.Empty;
            return false;
        }

        int pathEnd = originalString.IndexOfAny(['?', '#'], pathStart);
        rawPath = pathEnd < 0
            ? originalString[pathStart..]
            : originalString[pathStart..pathEnd];
        return true;
    }


    private static H3ClientBindingException InvalidEndpoint() =>
        new(
            H3ClientBindingErrorCodes.EndpointInvalid,
            "The HTTP/3 lane endpoint must be an absolute HTTPS URI with a valid host and port.");

    private static H3ClientBindingException InvalidLanePath() =>
        new(
            H3ClientBindingErrorCodes.InvalidLanePath,
            "The HTTP/3 lane path must be a non-empty path without percent-encoded, query, fragment, dot-segment, whitespace, control, or backslash content.");

    private static H3ClientBindingException UnsupportedEndpointPath() =>
        new(
            H3ClientBindingErrorCodes.EndpointPathUnsupported,
            "The HTTP/3 lane endpoint path cannot be combined safely with the configured lane path.");


}
