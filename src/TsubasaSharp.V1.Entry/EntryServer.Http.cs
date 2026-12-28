using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.V1.Entry;

public sealed partial class EntryServer
{
    private static readonly byte[] HttpConnectionEstablished = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");

    private enum HttpHeaderReadStatus
    {
        Complete,
        EndOfStream,
        Incomplete,
        TooLarge,
        Invalid,
    }

    private readonly record struct HttpRequestHeader(string Method, string Target, string Version, List<KeyValuePair<string, string>> Headers);

    private async Task HandleHttpAsync(
        Socket client,
        EntryBufferedReader reader,
        IPEndPoint remote,
        IPEndPoint local,
        CancellationTokenSource handshake)
    {
        CancellationToken cancellationToken = handshake.Token;
        (HttpHeaderReadStatus status, byte[] block) = await ReadHttpHeaderBlockAsync(reader, cancellationToken).ConfigureAwait(false);
        if (status == HttpHeaderReadStatus.EndOfStream || status == HttpHeaderReadStatus.Incomplete)
            return;
        if (status == HttpHeaderReadStatus.TooLarge)
        {
            await SendHttpErrorAsync(client, 431, "Request Header Fields Too Large", null, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (status != HttpHeaderReadStatus.Complete || !TryParseHttpRequestHeader(block, out HttpRequestHeader request))
        {
            await SendHttpErrorAsync(client, 400, "Bad Request", null, cancellationToken).ConfigureAwait(false);
            return;
        }

        // A browser-originated cross-origin request must never be turned into a CONNECT tunnel. These
        // headers are not part of the CONNECT protocol; their presence is refused before dispatch.
        foreach (KeyValuePair<string, string> header in request.Headers)
        {
            if (IsCrossOriginHeader(header.Key))
            {
                await SendHttpErrorAsync(client, 403, "Forbidden", null, cancellationToken).ConfigureAwait(false);
                return;
            }
        }

        if (!await AuthenticateHttpAsync(client, request.Headers, cancellationToken).ConfigureAwait(false))
            return;

        if (!string.Equals(request.Version, "HTTP/1.1", StringComparison.Ordinal))
        {
            await SendHttpErrorAsync(client, 505, "HTTP Version Not Supported", null, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (!string.Equals(request.Method, "CONNECT", StringComparison.Ordinal))
        {
            await SendHttpErrorAsync(client, 405, "Method Not Allowed", "Allow: CONNECT", cancellationToken).ConfigureAwait(false);
            return;
        }

        string? hostHeader = null;
        foreach (KeyValuePair<string, string> header in request.Headers)
        {
            if (string.Equals(header.Key, "Host", StringComparison.OrdinalIgnoreCase))
            {
                if (hostHeader is not null)
                {
                    await SendHttpErrorAsync(client, 400, "Bad Request", null, cancellationToken).ConfigureAwait(false);
                    return;
                }

                hostHeader = header.Value;
            }
            else if (string.Equals(header.Key, "Content-Length", StringComparison.OrdinalIgnoreCase)
                || string.Equals(header.Key, "Transfer-Encoding", StringComparison.OrdinalIgnoreCase)
                || string.Equals(header.Key, "Expect", StringComparison.OrdinalIgnoreCase))
            {
                await SendHttpErrorAsync(client, 400, "Bad Request", null, cancellationToken).ConfigureAwait(false);
                return;
            }
        }

        if (hostHeader is null || !string.Equals(hostHeader, request.Target, StringComparison.OrdinalIgnoreCase))
        {
            await SendHttpErrorAsync(client, 400, "Bad Request", null, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (!TryParseHttpAuthority(request.Target, out EntryDestination? destination) || destination is null)
        {
            await SendHttpErrorAsync(client, 400, "Bad Request", null, cancellationToken).ConfigureAwait(false);
            return;
        }

        var flowRequest = new EntryFlowRequest(
            EntryProtocol.HttpConnect,
            EntryTransportProtocol.Tcp,
            destination,
            remote,
            local);

        (IEntryTcpFlow? flow, EntryFlowFailure failure) = await DispatchTcpAsync(flowRequest, cancellationToken).ConfigureAwait(false);
        if (flow is null)
        {
            (int statusCode, string reason) = MapHttpFailure(failure);
            await SendHttpErrorAsync(client, statusCode, reason, null, cancellationToken).ConfigureAwait(false);
            return;
        }

        try
        {
            if (cancellationToken.IsCancellationRequested)
                throw new OperationCanceledException(cancellationToken);

            await SendAllAsync(client, HttpConnectionEstablished, cancellationToken).ConfigureAwait(false);
            handshake.CancelAfter(Timeout.InfiniteTimeSpan);
            await RelayTcpAsync(client, reader, flow, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await DisposeFlowQuietlyAsync(flow).ConfigureAwait(false);
        }
    }

    private static (int Status, string Reason) MapHttpFailure(EntryFlowFailure failure) => failure switch
    {
        EntryFlowFailure.Denied => (403, "Forbidden"),
        EntryFlowFailure.Unavailable => (503, "Service Unavailable"),
        EntryFlowFailure.Timeout => (504, "Gateway Timeout"),
        EntryFlowFailure.InvalidTarget => (400, "Bad Request"),
        _ => (502, "Bad Gateway"),
    };

    private static bool IsCrossOriginHeader(string name)
        => string.Equals(name, "Origin", StringComparison.OrdinalIgnoreCase)
        || name.StartsWith("Sec-Fetch-", StringComparison.OrdinalIgnoreCase)
        || name.StartsWith("Access-Control-Request-", StringComparison.OrdinalIgnoreCase);

    private async ValueTask<bool> AuthenticateHttpAsync(
        Socket client,
        List<KeyValuePair<string, string>> headers,
        CancellationToken cancellationToken)
    {
        if (_options.CredentialVerifier is null)
            return true;

        string? offered = null;
        foreach (KeyValuePair<string, string> header in headers)
        {
            if (!string.Equals(header.Key, "Proxy-Authorization", StringComparison.OrdinalIgnoreCase))
                continue;
            if (offered is not null)
            {
                await SendHttpErrorAsync(client, 407, "Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"TsubasaSharp\"", cancellationToken).ConfigureAwait(false);
                return false;
            }

            offered = header.Value;
        }

        byte[]? decoded = null;
        try
        {
            if (!TryDecodeHttpBasic(offered, out decoded) || decoded is null)
            {
                await SendHttpErrorAsync(client, 407, "Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"TsubasaSharp\"", cancellationToken).ConfigureAwait(false);
                return false;
            }

            int separator = Array.IndexOf(decoded, (byte)':');
            if (separator < 0)
            {
                await SendHttpErrorAsync(client, 407, "Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"TsubasaSharp\"", cancellationToken).ConfigureAwait(false);
                return false;
            }

            bool accepted = await VerifyCredentialAsync(
                decoded.AsMemory(0, separator),
                decoded.AsMemory(separator + 1),
                cancellationToken).ConfigureAwait(false);
            if (!accepted)
            {
                await SendHttpErrorAsync(client, 407, "Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"TsubasaSharp\"", cancellationToken).ConfigureAwait(false);
                return false;
            }

            return true;
        }
        finally
        {
            if (decoded is not null)
                CryptographicOperations.ZeroMemory(decoded);
        }
    }

    private static bool TryDecodeHttpBasic(string? headerValue, out byte[]? decoded)
    {
        decoded = null;
        if (string.IsNullOrEmpty(headerValue) || headerValue.Length < 7)
            return false;
        if (!headerValue.StartsWith("Basic", StringComparison.OrdinalIgnoreCase))
            return false;

        int index = 5;
        if (headerValue[index] != ' ' && headerValue[index] != '\t')
            return false;
        while (index < headerValue.Length && (headerValue[index] == ' ' || headerValue[index] == '\t'))
            index++;
        if (index >= headerValue.Length)
            return false;

        for (int i = index; i < headerValue.Length; i++)
        {
            char c = headerValue[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='))
                return false;
        }

        try
        {
            decoded = Convert.FromBase64String(headerValue[index..]);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private async ValueTask<(HttpHeaderReadStatus Status, byte[] Block)> ReadHttpHeaderBlockAsync(
        EntryBufferedReader reader,
        CancellationToken cancellationToken)
    {
        int limit = _options.MaxHttpHeaderBytes;
        byte[] buffer = new byte[limit];
        int length = 0;
        bool afterCarriageReturn = false;

        while (true)
        {
            int value = await reader.ReadByteAsync(cancellationToken).ConfigureAwait(false);
            if (value < 0)
            {
                return (length == 0 ? HttpHeaderReadStatus.EndOfStream : HttpHeaderReadStatus.Incomplete, []);
            }

            if (length >= limit)
                return (HttpHeaderReadStatus.TooLarge, []);

            if (value == '\n')
            {
                if (!afterCarriageReturn)
                    return (HttpHeaderReadStatus.Invalid, []);
                afterCarriageReturn = false;
            }
            else if (value == '\r')
            {
                if (afterCarriageReturn)
                    return (HttpHeaderReadStatus.Invalid, []);
                afterCarriageReturn = true;
            }
            else if (afterCarriageReturn)
            {
                return (HttpHeaderReadStatus.Invalid, []);
            }

            buffer[length++] = (byte)value;
            if (length >= 4
                && buffer[length - 4] == '\r'
                && buffer[length - 3] == '\n'
                && buffer[length - 2] == '\r'
                && buffer[length - 1] == '\n')
            {
                return (HttpHeaderReadStatus.Complete, buffer.AsSpan(0, length).ToArray());
            }
        }
    }

    private static bool TryParseHttpRequestHeader(byte[] block, out HttpRequestHeader request)
    {
        request = default;
        if (block.Length < 4)
            return false;

        foreach (byte value in block)
        {
            if (value == (byte)'\t' || value == (byte)'\r' || value == (byte)'\n')
                continue;
            if (value < 0x20 || value > 0x7E)
                return false;
        }

        string text = Encoding.ASCII.GetString(block, 0, block.Length - 4);
        string[] lines = text.Split("\r\n", StringSplitOptions.None);
        string[] requestLine = lines[0].Split(' ');
        if (requestLine.Length != 3 || requestLine[0].Length == 0 || requestLine[1].Length == 0 || requestLine[2].Length == 0)
            return false;
        if (requestLine[0].Any(c => !IsHttpTokenChar(c)))
            return false;

        var headers = new List<KeyValuePair<string, string>>();
        for (int i = 1; i < lines.Length; i++)
        {
            string line = lines[i];
            if (line.Length == 0 || line[0] == ' ' || line[0] == '\t')
                return false;

            int colon = line.IndexOf(':');
            if (colon <= 0)
                return false;
            string name = line[..colon];
            if (!IsHttpToken(name))
                return false;

            string value = line[(colon + 1)..].Trim(' ', '\t');
            headers.Add(new KeyValuePair<string, string>(name, value));
        }

        request = new HttpRequestHeader(requestLine[0], requestLine[1], requestLine[2], headers);
        return true;
    }

    private static bool IsHttpToken(string text)
    {
        if (text.Length == 0)
            return false;
        foreach (char c in text)
        {
            if (!IsHttpTokenChar(c))
                return false;
        }

        return true;
    }

    private static bool IsHttpTokenChar(char c)
        => (c >= 'A' && c <= 'Z')
        || (c >= 'a' && c <= 'z')
        || (c >= '0' && c <= '9')
        || c is '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or '^' or '_' or '`' or '|' or '~';

    private static bool TryParseHttpAuthority(string authority, out EntryDestination? destination)
    {
        destination = null;
        if (string.IsNullOrEmpty(authority) || authority.Length > 320)
            return false;

        string host;
        if (authority[0] == '[')
        {
            int closing = authority.IndexOf(']');
            if (closing <= 1 || closing + 2 > authority.Length - 1 || authority[closing + 1] != ':')
                return false;
            string literal = authority[1..closing];
            if (literal.Contains('%', StringComparison.Ordinal) || literal.Any(char.IsWhiteSpace))
                return false;
            if (!IPAddress.TryParse(literal, out IPAddress? address) || address.AddressFamily != AddressFamily.InterNetworkV6)
                return false;
            string portText = authority[(closing + 2)..];
            if (!TryParseHttpPort(portText, out int ipv6Port))
                return false;
            destination = EntryDestination.FromAddress(address, ipv6Port);
            return true;
        }

        int colon = authority.IndexOf(':');
        if (colon <= 0 || colon != authority.LastIndexOf(':'))
            return false;
        host = authority[..colon];
        if (host.Length > 255 || !host.All(IsHttpHostChar))
            return false;
        if (!TryParseHttpPort(authority[(colon + 1)..], out int port))
            return false;

        try
        {
            destination = EntryDestination.FromHost(host, port);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static bool IsHttpHostChar(char c)
        => (c >= 'A' && c <= 'Z')
        || (c >= 'a' && c <= 'z')
        || (c >= '0' && c <= '9')
        || c is '.' or '-' or '_' or '~';

    private static bool TryParseHttpPort(string text, out int port)
    {
        port = 0;
        if (text.Length is < 1 or > 5)
            return false;
        int value = 0;
        foreach (char c in text)
        {
            if (c < '0' || c > '9')
                return false;
            value = (value * 10) + (c - '0');
        }

        if (value is < 1 or > 65535)
            return false;
        port = value;
        return true;
    }

    private static async ValueTask SendHttpErrorAsync(
        Socket client,
        int status,
        string reason,
        string? additionalHeader,
        CancellationToken cancellationToken)
    {
        byte[] body = Encoding.ASCII.GetBytes(reason + ".\n");
        string extra = additionalHeader is null ? string.Empty : additionalHeader + "\r\n";
        string responseHead =
            "HTTP/1.1 " + status.ToString(System.Globalization.CultureInfo.InvariantCulture) + " " + reason + "\r\n"
            + "Connection: close\r\n"
            + "Cache-Control: no-store\r\n"
            + "Content-Type: text/plain; charset=utf-8\r\n"
            + "Content-Length: " + body.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + "\r\n"
            + extra
            + "\r\n";
        byte[] head = Encoding.ASCII.GetBytes(responseHead);
        byte[] response = new byte[head.Length + body.Length];
        head.CopyTo(response, 0);
        body.CopyTo(response, head.Length);
        await SendAllAsync(client, response, cancellationToken).ConfigureAwait(false);
    }
}
