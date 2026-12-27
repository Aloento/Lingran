using System.Globalization;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.V1.Dns;

/// <summary>Minimal HTTP/1.1 response reader for DoH POST responses (RFC 8484).</summary>
internal static class DohHttpResponseReader
{
    public static async ValueTask<byte[]> ReadAsync(Stream stream, int maxHeaderBytes, int maxBodyBytes, CancellationToken cancellationToken)
    {
        int headerBytes = 0;
        string statusLine = await ReadLineAsync(stream, maxHeaderBytes, cancellationToken).ConfigureAwait(false);
        headerBytes += statusLine.Length + 2;
        if (headerBytes > maxHeaderBytes)
        {
            throw Protocol($"The HTTP response headers exceed the limit of {maxHeaderBytes} bytes.");
        }

        string[] parts = statusLine.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2
            || parts[0] is not ("HTTP/1.1" or "HTTP/1.0")
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int statusCode)
            || statusCode is < 100 or > 599)
        {
            throw Protocol("The DoH server returned a malformed HTTP status line.");
        }

        var headers = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        while (true)
        {
            string line = await ReadLineAsync(stream, maxHeaderBytes, cancellationToken).ConfigureAwait(false);
            headerBytes += line.Length + 2;
            if (headerBytes > maxHeaderBytes)
            {
                throw Protocol($"The HTTP response headers exceed the limit of {maxHeaderBytes} bytes.");
            }

            if (line.Length == 0)
            {
                break;
            }

            if (line[0] is ' ' or '\t')
            {
                throw Protocol("Obsolete HTTP header folding is not accepted.");
            }

            int colon = line.IndexOf(':');
            if (colon <= 0)
            {
                throw Protocol("The DoH server returned a malformed HTTP header.");
            }

            string name = line[..colon];
            foreach (char c in name)
            {
                if (c <= ' ' || c >= 0x7F || c == ':')
                {
                    throw Protocol("The DoH server returned an invalid HTTP header name.");
                }
            }

            string value = line[(colon + 1)..].Trim(' ', '\t');
            if (!headers.TryGetValue(name, out List<string>? values))
            {
                values = [];
                headers.Add(name, values);
            }

            values.Add(value);
        }

        if (statusCode != 200)
        {
            throw new DnsUpstreamException(
                DnsUpstreamFailure.HttpStatus,
                $"The DoH server returned HTTP status {statusCode} instead of 200.",
                httpStatusCode: statusCode);
        }

        if (!headers.TryGetValue("Content-Type", out List<string>? contentTypes) || contentTypes.Count != 1)
        {
            throw new DnsUpstreamException(DnsUpstreamFailure.MediaType, "The DoH response must carry exactly one Content-Type header.");
        }

        string mediaType = contentTypes[0];
        int parameterStart = mediaType.IndexOf(';');
        if (parameterStart >= 0)
        {
            mediaType = mediaType[..parameterStart];
        }

        mediaType = mediaType.Trim();
        if (!string.Equals(mediaType, "application/dns-message", StringComparison.OrdinalIgnoreCase))
        {
            throw new DnsUpstreamException(
                DnsUpstreamFailure.MediaType,
                $"The DoH response media type '{contentTypes[0]}' is not application/dns-message.");
        }

        if (headers.TryGetValue("Content-Encoding", out List<string>? encodings))
        {
            foreach (string encoding in encodings)
            {
                if (!string.Equals(encoding.Trim(), "identity", StringComparison.OrdinalIgnoreCase))
                {
                    throw Protocol($"Unsupported DoH Content-Encoding '{encoding}'.");
                }
            }
        }

        bool chunked = false;
        if (headers.TryGetValue("Transfer-Encoding", out List<string>? transferEncodings))
        {
            string joined = string.Join(",", transferEncodings).Trim();
            if (!string.Equals(joined, "chunked", StringComparison.OrdinalIgnoreCase))
            {
                throw Protocol($"Unsupported DoH Transfer-Encoding '{joined}'.");
            }

            chunked = true;
        }

        long? contentLength = null;
        if (headers.TryGetValue("Content-Length", out List<string>? contentLengths))
        {
            long parsedLength = -1;
            foreach (string headerValue in contentLengths)
            {
                foreach (string piece in headerValue.Split(','))
                {
                    string trimmedPiece = piece.Trim();
                    if (trimmedPiece.Length == 0
                        || !long.TryParse(trimmedPiece, NumberStyles.None, CultureInfo.InvariantCulture, out long length)
                        || length < 0)
                    {
                        throw Protocol("The DoH response carried an invalid Content-Length header.");
                    }

                    if (parsedLength >= 0 && parsedLength != length)
                    {
                        throw Protocol("The DoH response carried conflicting Content-Length values.");
                    }

                    parsedLength = length;
                }
            }

            contentLength = parsedLength;
        }

        if (chunked && contentLength.HasValue)
        {
            throw Protocol("The DoH response must not carry both Transfer-Encoding and Content-Length.");
        }

        byte[] body;
        if (chunked)
        {
            body = await ReadChunkedAsync(stream, maxBodyBytes, cancellationToken).ConfigureAwait(false);
        }
        else if (contentLength.HasValue)
        {
            if (contentLength.Value > maxBodyBytes)
            {
                throw ResponseTooLarge(contentLength.Value, maxBodyBytes);
            }

            body = new byte[(int)contentLength.Value];
            await stream.ReadExactlyAsync(body, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            body = await ReadToEndAsync(stream, maxBodyBytes, cancellationToken).ConfigureAwait(false);
        }

        if (body.Length < 12)
        {
            throw Protocol("The DoH response body is shorter than a DNS header.");
        }

        return body;
    }

    private static async ValueTask<byte[]> ReadChunkedAsync(Stream stream, int maxBodyBytes, CancellationToken cancellationToken)
    {
        using var body = new MemoryStream();
        while (true)
        {
            string sizeLine = await ReadLineAsync(stream, 1024, cancellationToken).ConfigureAwait(false);
            int extensionStart = sizeLine.IndexOf(';');
            if (extensionStart >= 0)
            {
                sizeLine = sizeLine[..extensionStart];
            }

            sizeLine = sizeLine.Trim();
            if (sizeLine.Length == 0
                || !int.TryParse(sizeLine, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out int chunkSize)
                || chunkSize < 0)
            {
                throw Protocol("The DoH server returned an invalid chunk size.");
            }

            if (chunkSize == 0)
            {
                int trailerBytes = 0;
                while (true)
                {
                    string trailer = await ReadLineAsync(stream, 1024, cancellationToken).ConfigureAwait(false);
                    trailerBytes += trailer.Length + 2;
                    if (trailerBytes > 16384)
                    {
                        throw Protocol("The chunked response trailers are too large.");
                    }

                    if (trailer.Length == 0)
                    {
                        break;
                    }
                }

                break;
            }

            if ((long)body.Length + chunkSize > maxBodyBytes)
            {
                throw ResponseTooLarge((long)body.Length + chunkSize, maxBodyBytes);
            }

            byte[] chunk = new byte[chunkSize];
            await stream.ReadExactlyAsync(chunk, cancellationToken).ConfigureAwait(false);
            body.Write(chunk);
            string terminator = await ReadLineAsync(stream, 2, cancellationToken).ConfigureAwait(false);
            if (terminator.Length != 0)
            {
                throw Protocol("The DoH server did not terminate a chunk with CRLF.");
            }
        }

        return body.ToArray();
    }

    private static async ValueTask<byte[]> ReadToEndAsync(Stream stream, int maxBodyBytes, CancellationToken cancellationToken)
    {
        using var body = new MemoryStream();
        byte[] buffer = new byte[4096];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if ((long)body.Length + read > maxBodyBytes)
            {
                throw ResponseTooLarge((long)body.Length + read, maxBodyBytes);
            }

            body.Write(buffer, 0, read);
        }

        return body.ToArray();
    }

    private static async ValueTask<string> ReadLineAsync(Stream stream, int maxLength, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[maxLength + 3];
        int count = 0;
        while (true)
        {
            if (count == buffer.Length)
            {
                throw Protocol($"An HTTP line exceeds the configured limit of {maxLength} bytes.");
            }

            int read = await stream.ReadAsync(buffer.AsMemory(count, 1), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new IOException("The DoH connection ended before the HTTP line was complete.");
            }

            if (buffer[count++] == (byte)'\n')
            {
                break;
            }
        }

        if (count < 2 || buffer[count - 2] != (byte)'\r')
        {
            throw Protocol("HTTP response lines must end with CRLF.");
        }

        int length = count - 2;
        if (length > maxLength)
        {
            throw Protocol($"An HTTP line exceeds the configured limit of {maxLength} bytes.");
        }

        return Encoding.Latin1.GetString(buffer, 0, length);
    }

    private static DnsUpstreamException Protocol(string message) => new(DnsUpstreamFailure.Protocol, message);

    private static DnsUpstreamException ResponseTooLarge(long actual, int limit) =>
        new(DnsUpstreamFailure.ResponseTooLarge, $"The DoH response body of {actual} bytes exceeds the limit of {limit} bytes.");
}
