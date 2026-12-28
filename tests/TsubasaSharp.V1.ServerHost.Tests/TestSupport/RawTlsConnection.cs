using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace TsubasaSharp.V1.ServerHost.Tests;

internal sealed record RawHttpResponse(int StatusCode, string ReasonPhrase, IReadOnlyDictionary<string, string> Headers, byte[] Body)
{
    public string BodyText => Encoding.UTF8.GetString(Body);

    public string Header(string name) => Headers.TryGetValue(name, out var value) ? value : string.Empty;
}

/// <summary>Minimal TLS + HTTP/1.1 client used to observe negotiated protocol, certificate and keep-alive behavior.</summary>
internal sealed class RawTlsConnection : IAsyncDisposable
{
    private readonly TcpClient _client;
    private readonly SslStream _stream;

    private RawTlsConnection(TcpClient client, SslStream stream, X509Certificate2? remoteLeaf, byte[][] remoteChainRaw)
    {
        _client = client;
        _stream = stream;
        RemoteLeaf = remoteLeaf;
        RemoteChainRaw = remoteChainRaw;
    }

    public X509Certificate2? RemoteLeaf { get; }

    /// <summary>Certificate chain elements observed by the client-side validation callback, including intermediates sent by the server.</summary>
    public IReadOnlyList<byte[]> RemoteChainRaw { get; }

    public SslProtocols SslProtocol => _stream.SslProtocol;

    public SslApplicationProtocol NegotiatedApplicationProtocol => _stream.NegotiatedApplicationProtocol;

    public static async Task<RawTlsConnection> ConnectAsync(
        int port,
        string targetHost,
        SslProtocols protocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        string? alpn = "http/1.1",
        CancellationToken cancellationToken = default)
    {
        var client = new TcpClient();
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, port, cancellationToken);
            X509Certificate2? captured = null;
            var chainRaw = new List<byte[]>();
            var stream = new SslStream(client.GetStream(), leaveInnerStreamOpen: false, (_, certificate, chain, _) =>
            {
                if (certificate is null) return false;
                captured = new X509Certificate2(certificate);
                if (chain is not null)
                {
                    foreach (var element in chain.ChainElements) chainRaw.Add(element.Certificate.RawData);
                }
                return true;
            });
            try
            {
                var options = new SslClientAuthenticationOptions
                {
                    TargetHost = targetHost,
                    EnabledSslProtocols = protocols,
                };
                if (alpn is not null) options.ApplicationProtocols = [new SslApplicationProtocol(alpn)];
                await stream.AuthenticateAsClientAsync(options, cancellationToken);
                return new RawTlsConnection(client, stream, captured, [.. chainRaw]);
            }
            catch
            {
                stream.Dispose();
                captured?.Dispose();
                throw;
            }
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    public async Task SendRequestAsync(
        string method,
        string target,
        string hostHeader,
        IReadOnlyDictionary<string, string>? headers = null,
        string? body = null,
        bool keepAlive = true,
        CancellationToken cancellationToken = default)
    {
        var builder = new StringBuilder();
        builder.Append(method).Append(' ').Append(target).Append(" HTTP/1.1\r\n");
        builder.Append("Host: ").Append(hostHeader).Append("\r\n");
        builder.Append("Connection: ").Append(keepAlive ? "keep-alive" : "close").Append("\r\n");
        if (headers is not null)
        {
            foreach (var header in headers)
            {
                if (string.Equals(header.Key, "Host", StringComparison.OrdinalIgnoreCase)) continue;
                builder.Append(header.Key).Append(": ").Append(header.Value).Append("\r\n");
            }
        }
        var bodyBytes = body is null ? [] : Encoding.UTF8.GetBytes(body);
        if (body is not null) builder.Append("Content-Length: ").Append(bodyBytes.Length).Append("\r\n");
        builder.Append("\r\n");
        var headerBytes = Encoding.ASCII.GetBytes(builder.ToString());
        await _stream.WriteAsync(headerBytes, cancellationToken);
        if (bodyBytes.Length > 0) await _stream.WriteAsync(bodyBytes, cancellationToken);
        await _stream.FlushAsync(cancellationToken);
    }

    public async Task<RawHttpResponse> ReadResponseAsync(string requestMethod = "GET", CancellationToken cancellationToken = default)
    {
        var statusLine = await ReadLineAsync(_stream, cancellationToken) ?? throw new IOException("The connection closed before a status line was received.");
        var parts = statusLine.Split(' ', 3);
        if (parts.Length < 2 || !int.TryParse(parts[1], out var status)) throw new IOException("Unexpected status line: " + statusLine);
        var reason = parts.Length > 2 ? parts[2] : string.Empty;
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? line;
        while (!string.IsNullOrEmpty(line = await ReadLineAsync(_stream, cancellationToken)))
        {
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon <= 0) continue;
            var name = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();
            headers[name] = headers.TryGetValue(name, out var existing) ? existing + ", " + value : value;
        }
        byte[] body = [];
        var noBody = requestMethod == "HEAD" || status is 204 or 304 || status is >= 100 and < 200;
        if (!noBody)
        {
            if (headers.TryGetValue("Transfer-Encoding", out var transferEncoding) && transferEncoding.Contains("chunked", StringComparison.OrdinalIgnoreCase))
            {
                body = await ReadChunkedAsync(_stream, cancellationToken);
            }
            else if (headers.TryGetValue("Content-Length", out var contentLength) && int.TryParse(contentLength, out var length))
            {
                body = await ReadExactAsync(_stream, length, cancellationToken);
            }
            else
            {
                using var memory = new MemoryStream();
                await _stream.CopyToAsync(memory, cancellationToken);
                body = memory.ToArray();
            }
        }
        return new RawHttpResponse(status, reason, headers, body);
    }

    private static async Task<string?> ReadLineAsync(Stream stream, CancellationToken cancellationToken)
    {
        var bytes = new List<byte>(64);
        var single = new byte[1];
        while (true)
        {
            var read = await stream.ReadAsync(single, cancellationToken);
            if (read == 0) return bytes.Count == 0 ? null : Encoding.ASCII.GetString(bytes.ToArray());
            if (single[0] == (byte)'\n') break;
            if (single[0] != (byte)'\r') bytes.Add(single[0]);
        }
        return Encoding.ASCII.GetString(bytes.ToArray());
    }

    private static async Task<byte[]> ReadExactAsync(Stream stream, int length, CancellationToken cancellationToken)
    {
        var buffer = new byte[length];
        var offset = 0;
        while (offset < length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset, length - offset), cancellationToken);
            if (read == 0) throw new IOException("The connection closed before the declared response body was received.");
            offset += read;
        }
        return buffer;
    }

    private static async Task<byte[]> ReadChunkedAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var output = new MemoryStream();
        while (true)
        {
            var sizeLine = await ReadLineAsync(stream, cancellationToken) ?? throw new IOException("Missing chunk size.");
            var terminator = sizeLine.IndexOf(';', StringComparison.Ordinal);
            if (terminator >= 0) sizeLine = sizeLine[..terminator];
            var size = Convert.ToInt32(sizeLine.Trim(), 16);
            if (size == 0)
            {
                while (!string.IsNullOrEmpty(await ReadLineAsync(stream, cancellationToken)))
                {
                }
                return output.ToArray();
            }
            output.Write(await ReadExactAsync(stream, size, cancellationToken));
            await ReadExactAsync(stream, 2, cancellationToken);
        }
    }

    public async ValueTask DisposeAsync()
    {
        try { await _stream.FlushAsync(); } catch (IOException) { } catch (ObjectDisposedException) { }
        _stream.Dispose();
        _client.Dispose();
        RemoteLeaf?.Dispose();
    }
}
