using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace TsubasaSharp.V1.Cover.Tests;

/// <summary>A captured HTTP/1.1 request received by a loopback test upstream.</summary>
internal sealed class TestUpstreamRequest
{
    public TestUpstreamRequest(string method, string target, IReadOnlyDictionary<string, string> headers)
    {
        Method = method;
        Target = target;
        Headers = headers;
    }

    public string Method { get; }
    public string Target { get; }
    public IReadOnlyDictionary<string, string> Headers { get; }
    public string Path => Target.Split('?', 2)[0];

    public string Header(string name) => Headers.TryGetValue(name, out var value) ? value : string.Empty;
}

/// <summary>Writes small synthetic HTTP/1.1 responses over one upstream connection.</summary>
internal sealed class TestUpstreamResponder(Stream stream)
{
    public async Task SendTextAsync(int statusCode, string body, IReadOnlyDictionary<string, string>? headers = null, bool omitBody = false, CancellationToken cancellationToken = default)
    {
        var bytes = Encoding.UTF8.GetBytes(body);
        var allHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (headers is not null)
        {
            foreach (var pair in headers) allHeaders[pair.Key] = pair.Value;
        }
        allHeaders.TryAdd("Content-Length", bytes.Length.ToString(CultureInfo.InvariantCulture));
        await stream.WriteAsync(Encoding.ASCII.GetBytes(BuildHead(statusCode, allHeaders)), cancellationToken).ConfigureAwait(false);
        if (!omitBody && bytes.Length > 0) await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task StartChunkedAsync(int statusCode, IReadOnlyDictionary<string, string>? headers = null, CancellationToken cancellationToken = default)
    {
        var allHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (headers is not null)
        {
            foreach (var pair in headers) allHeaders[pair.Key] = pair.Value;
        }
        allHeaders.TryAdd("Transfer-Encoding", "chunked");
        await stream.WriteAsync(Encoding.ASCII.GetBytes(BuildHead(statusCode, allHeaders)), cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public Task WriteChunkAsync(string text, CancellationToken cancellationToken = default)
        => WriteChunkAsync(Encoding.UTF8.GetBytes(text), cancellationToken);

    public async Task WriteChunkAsync(byte[] bytes, CancellationToken cancellationToken = default)
    {
        var prefix = Encoding.ASCII.GetBytes(bytes.Length.ToString("X", CultureInfo.InvariantCulture) + "\r\n");
        await stream.WriteAsync(prefix, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync("\r\n"u8.ToArray(), cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task EndChunksAsync(CancellationToken cancellationToken = default)
    {
        await stream.WriteAsync("0\r\n\r\n"u8.ToArray(), cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static string BuildHead(int statusCode, IDictionary<string, string> headers)
    {
        var builder = new StringBuilder();
        builder.Append("HTTP/1.1 ").Append(statusCode.ToString(CultureInfo.InvariantCulture)).Append(' ').Append(Reason(statusCode)).Append("\r\n");
        if (!headers.ContainsKey("Connection")) headers["Connection"] = "close";
        foreach (var pair in headers) builder.Append(pair.Key).Append(": ").Append(pair.Value).Append("\r\n");
        builder.Append("\r\n");
        return builder.ToString();
    }

    private static string Reason(int statusCode) => statusCode switch
    {
        200 => "OK",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Test Response",
    };
}

/// <summary>
/// Loopback HTTP/1.1 upstream used only through the mirror test transport seam. It speaks just enough
/// HTTP for synthetic responses, including chunked bodies, delayed replies and optional TLS.
/// </summary>
internal sealed class TestUpstreamServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly Func<TestUpstreamRequest, TestUpstreamResponder, CancellationToken, Task> _handler;
    private readonly CancellationTokenSource _shutdown = new();
    private readonly Task _acceptLoop;
    private readonly object _connectionsLock = new();
    private readonly List<Task> _connections = [];
    private readonly ConcurrentQueue<Exception> _handlerErrors = new();
    private readonly X509Certificate2? _tlsCertificate;
    private string? _observedSni;
    private int _disposed;

    private TestUpstreamServer(Func<TestUpstreamRequest, TestUpstreamResponder, CancellationToken, Task> handler, X509Certificate2? tlsCertificate)
    {
        _handler = handler;
        _tlsCertificate = tlsCertificate;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    public static TestUpstreamServer Start(Func<TestUpstreamRequest, TestUpstreamResponder, CancellationToken, Task> handler)
        => new(handler, tlsCertificate: null);

    public static TestUpstreamServer StartTls(Func<TestUpstreamRequest, TestUpstreamResponder, CancellationToken, Task> handler, X509Certificate2 serverCertificate)
        => new(handler, serverCertificate);

    public int Port { get; }

    public string? ObservedSni => Volatile.Read(ref _observedSni);

    public IReadOnlyList<Exception> HandlerErrors => _handlerErrors.ToArray();

    public void AssertNoHandlerErrors()
    {
        if (_handlerErrors.TryDequeue(out var error)) ExceptionDispatchInfo.Capture(error).Throw();
    }

    private async Task AcceptLoopAsync()
    {
        var cancellationToken = _shutdown.Token;
        while (!cancellationToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) when (cancellationToken.IsCancellationRequested) { break; }
            var task = HandleClientAsync(client, cancellationToken);
            lock (_connectionsLock) _connections.Add(task);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken cancellationToken)
    {
        using (client)
        {
            try
            {
                Stream stream = client.GetStream();
                if (_tlsCertificate is not null)
                {
                    var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                    await ssl.AuthenticateAsServerAsync(CreateSslOptions(), cancellationToken).ConfigureAwait(false);
                    stream = ssl;
                }
                await using (stream.ConfigureAwait(false))
                {
                    var headerBlock = await ReadHeadersAsync(stream, cancellationToken).ConfigureAwait(false);
                    if (headerBlock is null) return;
                    var request = Parse(headerBlock);
                    await _handler(request, new TestUpstreamResponder(stream), cancellationToken).ConfigureAwait(false);
                    await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
            catch (IOException) { }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
            catch (AuthenticationException) { }
            catch (Exception exception)
            {
                _handlerErrors.Enqueue(exception);
            }
        }
    }

    private SslServerAuthenticationOptions CreateSslOptions()
    {
        var options = new SslServerAuthenticationOptions
        {
            ClientCertificateRequired = false,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            ApplicationProtocols = [SslApplicationProtocol.Http11],
        };
        if (_tlsCertificate is null) return options;
        options.ServerCertificateSelectionCallback = (_, hostName) =>
        {
            Volatile.Write(ref _observedSni, hostName);
            return _tlsCertificate;
        };
        return options;
    }

    private static async Task<string?> ReadHeadersAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[4096];
        while (buffer.Length < 64 * 1024)
        {
            var read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
            if (read == 0) return null;
            buffer.Write(chunk, 0, read);
            var data = buffer.GetBuffer().AsSpan(0, (int)buffer.Length);
            var terminator = data.IndexOf("\r\n\r\n"u8);
            if (terminator >= 0) return Encoding.ASCII.GetString(data[..terminator]);
        }
        throw new InvalidDataException("Test upstream request headers exceed the test limit.");
    }

    private static TestUpstreamRequest Parse(string headerBlock)
    {
        var lines = headerBlock.Split("\r\n");
        var requestLine = lines[0].Split(' ', 3);
        if (requestLine.Length != 3 || !requestLine[2].StartsWith("HTTP/1.", StringComparison.Ordinal))
            throw new InvalidDataException("Test upstream received a malformed request line.");
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var index = 1; index < lines.Length; index++)
        {
            var line = lines[index];
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon <= 0) continue;
            var name = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();
            if (headers.TryGetValue(name, out var existing)) headers[name] = existing + ", " + value;
            else headers[name] = value;
        }
        return new TestUpstreamRequest(requestLine[0], requestLine[1], headers);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _shutdown.Cancel();
        _listener.Stop();
        try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        catch (TimeoutException) { }
        catch (AggregateException) { }
        Task[] connections;
        lock (_connectionsLock) connections = _connections.ToArray();
        try { await Task.WhenAll(connections).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); }
        catch (Exception exception) when (exception is TimeoutException or OperationCanceledException or AggregateException) { }
        _shutdown.Dispose();
    }
}
