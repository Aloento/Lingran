using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.Telemetry.Management;

/// <summary>
/// Bounded HTTP/1.1 host for <see cref="ManagementRouter"/> over loopback TCP or a Unix domain socket.
/// It exists so the management plane needs no web framework: one request per connection, a
/// <c>Content-Length</c> body only (chunked requests are refused), a bounded header block and body,
/// bounded concurrency, and per-phase read/write timeouts. Responses always carry
/// <c>Connection: close</c>; <c>HEAD</c> is answered like <c>GET</c> without the body.
/// </summary>
public sealed class ManagementHost
{
    private readonly ManagementRouter router;
    private readonly ManagementHostOptions options;
    private readonly Socket listener;
    private readonly string? unixSocketPath;
    private readonly string where;
    private readonly SemaphoreSlim slots;
    private readonly CancellationTokenSource stopping = new();
    private readonly ConcurrentDictionary<Socket, byte> activeSockets = new();
    private readonly ConcurrentDictionary<Task, byte> connections = new();
    private readonly Task acceptTask;
    private readonly object stopGate = new();
    private Task? stopTask;

    /// <summary>Binds the listener synchronously (failing fast on a bad address) and starts accepting in the background.</summary>
    public static ManagementHost Start(ManagementRouter router, ManagementHostOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(router);
        return new ManagementHost(router, options ?? new ManagementHostOptions());
    }

    private ManagementHost(ManagementRouter router, ManagementHostOptions options)
    {
        this.router = router;
        this.options = options;
        if (string.IsNullOrWhiteSpace(options.Address)) throw new ArgumentException("Address must name a loopback TCP endpoint or unix:PATH.", nameof(options));
        if (options.ReadHeaderTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "ReadHeaderTimeout must be positive.");
        if (options.ReadTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "ReadTimeout must be positive.");
        if (options.WriteTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "WriteTimeout must be positive.");
        if (options.ShutdownTimeout < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "ShutdownTimeout must not be negative.");
        if (options.MaxHeaderBytes <= 0) throw new ArgumentOutOfRangeException(nameof(options), "MaxHeaderBytes must be positive.");
        if (options.MaxBodyBytes <= 0) throw new ArgumentOutOfRangeException(nameof(options), "MaxBodyBytes must be positive.");
        if (options.MaxConcurrentConnections <= 0) throw new ArgumentOutOfRangeException(nameof(options), "MaxConcurrentConnections must be positive.");
        slots = new SemaphoreSlim(options.MaxConcurrentConnections, options.MaxConcurrentConnections);
        if (options.Address.StartsWith("unix:", StringComparison.Ordinal))
        {
            string requested = options.Address["unix:".Length..];
            if (requested.Length == 0) throw new ArgumentException("unix:PATH needs a path.", nameof(options));
            unixSocketPath = Path.GetFullPath(requested);
            PrepareUnixSocket(unixSocketPath, options.ReplaceStaleSocket);
            listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                listener.Bind(new UnixDomainSocketEndPoint(unixSocketPath));
                listener.Listen(64);
            }
            catch
            {
                listener.Dispose();
                throw;
            }
            if (!OperatingSystem.IsWindows())
            {
                try { File.SetUnixFileMode(unixSocketPath, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
            where = "unix:" + unixSocketPath;
        }
        else
        {
            (IPAddress address, int port) = ParseTcp(options.Address);
            listener = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                if (address.AddressFamily == AddressFamily.InterNetworkV6) listener.DualMode = false;
                listener.Bind(new IPEndPoint(address, port));
                listener.Listen(64);
            }
            catch
            {
                listener.Dispose();
                throw;
            }
            var bound = (IPEndPoint)listener.LocalEndPoint!;
            string host = address.AddressFamily == AddressFamily.InterNetworkV6 ? "[" + bound.Address + "]" : bound.Address.ToString();
            where = "http://" + host + ":" + bound.Port.ToString(CultureInfo.InvariantCulture) + "/";
        }
        acceptTask = Task.Run(AcceptLoopAsync);
    }

    /// <summary>Where the host is listening: <c>http://127.0.0.1:PORT/</c> or <c>unix:/absolute/path</c>.</summary>
    public string Where => where;

    /// <summary>The router this host serves.</summary>
    public ManagementRouter Router => router;

    /// <summary>Stops accepting, waits up to the configured shutdown timeout for in-flight responses, then closes what is left and removes the Unix socket file.</summary>
    public Task StopAsync()
    {
        lock (stopGate)
        {
            stopTask ??= StopCoreAsync();
            return stopTask;
        }
    }

    /// <summary>Stops the host and releases its socket file.</summary>
    public ValueTask DisposeAsync() => new(StopAsync());

    private async Task StopCoreAsync()
    {
        stopping.Cancel();
        try { listener.Dispose(); } catch (Exception) { }
        try { await acceptTask.ConfigureAwait(false); } catch (Exception) { }
        Task[] pending = connections.Keys.ToArray();
        if (pending.Length > 0)
        {
            Task all = Task.WhenAll(pending);
            Task first = await Task.WhenAny(all, Task.Delay(options.ShutdownTimeout)).ConfigureAwait(false);
            if (!ReferenceEquals(first, all))
            {
                foreach (Socket socket in activeSockets.Keys)
                {
                    try { socket.Dispose(); } catch (Exception) { }
                }
                await Task.WhenAny(all, Task.Delay(TimeSpan.FromSeconds(1))).ConfigureAwait(false);
            }
        }
        if (unixSocketPath is not null)
        {
            try { File.Delete(unixSocketPath); } catch (Exception) { }
        }
    }

    private async Task AcceptLoopAsync()
    {
        while (!stopping.IsCancellationRequested)
        {
            try
            {
                await slots.WaitAsync(stopping.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            Socket accepted;
            try
            {
                accepted = await listener.AcceptAsync(stopping.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { slots.Release(); break; }
            catch (ObjectDisposedException) { slots.Release(); break; }
            catch (SocketException) { slots.Release(); break; }
            activeSockets[accepted] = 0;
            Task connection = HandleConnectionAsync(accepted);
            if (!connection.IsCompleted)
            {
                connections[connection] = 0;
                _ = connection.ContinueWith(
                    completed => connections.TryRemove(completed, out _),
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
        }
    }

    private async Task HandleConnectionAsync(Socket socket)
    {
        try
        {
            if (unixSocketPath is null) socket.NoDelay = true;
            using var stream = new NetworkStream(socket, ownsSocket: false);
            ManagementResponse response;
            string method = "GET";
            try
            {
                ManagementRequest? request = await ReadRequestAsync(socket, stream).ConfigureAwait(false);
                if (request is null) return;
                method = request.Method;
                response = await router.HandleAsync(request, stopping.Token).ConfigureAwait(false);
            }
            catch (HttpProtocolException error)
            {
                response = ManagementResponse.Text(error.StatusCode, error.Message);
            }
            Action? afterSend = response.AfterSend;
            try
            {
                await WriteResponseAsync(stream, method, response).ConfigureAwait(false);
            }
            finally
            {
                afterSend?.Invoke();
            }
        }
        catch (Exception)
        {
        }
        finally
        {
            activeSockets.TryRemove(socket, out _);
            try { socket.Dispose(); } catch (Exception) { }
            try { slots.Release(); } catch (ObjectDisposedException) { }
        }
    }

    private async Task<ManagementRequest?> ReadRequestAsync(Socket socket, NetworkStream stream)
    {
        var collected = new MemoryStream();
        var chunk = new byte[4096];
        int headerEnd = -1;
        using (var headerCts = CancellationTokenSource.CreateLinkedTokenSource(stopping.Token))
        {
            headerCts.CancelAfter(options.ReadHeaderTimeout);
            while (headerEnd < 0)
            {
                int read;
                try
                {
                    read = await stream.ReadAsync(chunk.AsMemory(0, chunk.Length), headerCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!stopping.IsCancellationRequested)
                {
                    throw new HttpProtocolException(408, "request header timeout\n");
                }
                catch (IOException) when (!stopping.IsCancellationRequested && headerCts.IsCancellationRequested)
                {
                    throw new HttpProtocolException(408, "request header timeout\n");
                }
                if (read == 0)
                {
                    if (collected.Length == 0) return null;
                    throw new HttpProtocolException(400, "bad request\n");
                }
                int previousLength = (int)collected.Length;
                collected.Write(chunk, 0, read);
                byte[] data = collected.GetBuffer();
                int length = (int)collected.Length;
                for (int i = Math.Max(0, previousLength - 3); i + 3 < length; i++)
                {
                    if (data[i] == 13 && data[i + 1] == 10 && data[i + 2] == 13 && data[i + 3] == 10)
                    {
                        headerEnd = i;
                        break;
                    }
                }
                if (headerEnd < 0 && length > options.MaxHeaderBytes)
                    throw new HttpProtocolException(431, "request header fields too large\n");
            }
        }
        byte[] headerData = collected.GetBuffer();
        int total = (int)collected.Length;
        if (headerEnd + 4 > options.MaxHeaderBytes) throw new HttpProtocolException(431, "request header fields too large\n");
        string headerText = Encoding.Latin1.GetString(headerData, 0, headerEnd);
        string[] lines = headerText.Split("\r\n");
        string[] requestLine = lines[0].Split(' ');
        if (requestLine.Length != 3 || !IsToken(requestLine[0]) || requestLine[2] is not ("HTTP/1.1" or "HTTP/1.0"))
            throw new HttpProtocolException(400, "bad request\n");
        string method = requestLine[0];
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length; i++)
        {
            string line = lines[i];
            int colon = line.IndexOf(':');
            if (colon <= 0) throw new HttpProtocolException(400, "bad request\n");
            string name = line[..colon];
            if (!IsToken(name)) throw new HttpProtocolException(400, "bad request\n");
            string value = line[(colon + 1)..].Trim(' ', '\t');
            if (headers.TryGetValue(name, out string? existing))
            {
                if (name.Equals("Host", StringComparison.OrdinalIgnoreCase)) continue;
                headers[name] = existing + ", " + value;
            }
            else
            {
                headers[name] = value;
            }
        }
        string target = requestLine[1];
        string rawPath;
        string rawQuery;
        if (target.StartsWith('/'))
        {
            int question = target.IndexOf('?');
            rawPath = question < 0 ? target : target[..question];
            rawQuery = question < 0 ? "" : target[(question + 1)..];
        }
        else if (target.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || target.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            int schemeEnd = target.IndexOf("://", StringComparison.Ordinal) + 3;
            int slash = target.IndexOf('/', schemeEnd);
            string authority = slash < 0 ? target[schemeEnd..] : target[schemeEnd..slash];
            if (authority.Contains('@')) throw new HttpProtocolException(400, "bad request\n");
            if (!headers.ContainsKey("Host")) headers["Host"] = authority;
            string rest = slash < 0 ? "/" : target[slash..];
            int question = rest.IndexOf('?');
            rawPath = question < 0 ? rest : rest[..question];
            rawQuery = question < 0 ? "" : rest[(question + 1)..];
        }
        else
        {
            throw new HttpProtocolException(400, "bad request\n");
        }
        string path = DecodeComponent(rawPath, plusAsSpace: false);
        Dictionary<string, string> query = ParseQuery(rawQuery);
        long contentLength = 0;
        if (headers.TryGetValue("Content-Length", out string? lengthText))
        {
            if (lengthText.Length == 0 || !long.TryParse(lengthText, NumberStyles.None, CultureInfo.InvariantCulture, out contentLength))
                throw new HttpProtocolException(400, "bad request\n");
            long limit = Math.Min(options.MaxBodyBytes, router.Options.MaxBodyBytes);
            if (contentLength > limit)
                throw new HttpProtocolException(413, "request body exceeds " + limit.ToString(CultureInfo.InvariantCulture) + " bytes\n");
        }
        if (headers.ContainsKey("Transfer-Encoding"))
            throw new HttpProtocolException(501, "chunked transfer encoding is not supported\n");
        if (headers.TryGetValue("Expect", out string? expect) && expect.Length > 0)
        {
            if (!expect.Equals("100-continue", StringComparison.OrdinalIgnoreCase))
                throw new HttpProtocolException(417, "expectation failed\n");
            if (contentLength > 0)
            {
                byte[] interim = Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n");
                using var interimCts = CancellationTokenSource.CreateLinkedTokenSource(stopping.Token);
                interimCts.CancelAfter(options.WriteTimeout);
                await stream.WriteAsync(interim, interimCts.Token).ConfigureAwait(false);
                await stream.FlushAsync(interimCts.Token).ConfigureAwait(false);
            }
        }
        byte[] body = [];
        if (contentLength > 0)
        {
            body = new byte[contentLength];
            int fromBuffer = Math.Min(total - (headerEnd + 4), (int)contentLength);
            if (fromBuffer > 0) Array.Copy(headerData, headerEnd + 4, body, 0, fromBuffer);
            int offset = fromBuffer;
            if (offset < body.Length)
            {
                using var bodyCts = CancellationTokenSource.CreateLinkedTokenSource(stopping.Token);
                bodyCts.CancelAfter(options.ReadTimeout);
                while (offset < body.Length)
                {
                    int read;
                    try
                    {
                        read = await stream.ReadAsync(body.AsMemory(offset), bodyCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (!stopping.IsCancellationRequested)
                    {
                        throw new HttpProtocolException(408, "request body timeout\n");
                    }
                    catch (IOException) when (!stopping.IsCancellationRequested && bodyCts.IsCancellationRequested)
                    {
                        throw new HttpProtocolException(408, "request body timeout\n");
                    }
                    if (read == 0) throw new HttpProtocolException(400, "bad request\n");
                    offset += read;
                }
            }
        }
        IPAddress? remote = null;
        bool viaSocket = unixSocketPath is not null;
        if (!viaSocket && socket.RemoteEndPoint is IPEndPoint endPoint) remote = endPoint.Address;
        return new ManagementRequest
        {
            Method = method,
            Path = path,
            Query = query,
            Headers = headers,
            Body = body,
            RemoteAddress = remote,
            ViaUnixSocket = viaSocket,
        };
    }

    private async Task WriteResponseAsync(NetworkStream stream, string method, ManagementResponse response)
    {
        bool head = string.Equals(method, "HEAD", StringComparison.OrdinalIgnoreCase);
        byte[] body = response.Body ?? [];
        int status = response.StatusCode;
        var text = new StringBuilder();
        text.Append("HTTP/1.1 ").Append(status.ToString(CultureInfo.InvariantCulture)).Append(' ').Append(Reason(status)).Append("\r\n");
        if (!string.IsNullOrEmpty(response.ContentType)) text.Append("Content-Type: ").Append(response.ContentType).Append("\r\n");
        foreach (KeyValuePair<string, string> pair in response.Headers)
        {
            if (pair.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)
                || pair.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)
                || pair.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase)) continue;
            if (pair.Key.Contains('\r') || pair.Key.Contains('\n') || pair.Value.Contains('\r') || pair.Value.Contains('\n')) continue;
            text.Append(pair.Key).Append(": ").Append(pair.Value).Append("\r\n");
        }
        text.Append("Content-Length: ").Append(body.Length.ToString(CultureInfo.InvariantCulture)).Append("\r\n");
        text.Append("Connection: close\r\n\r\n");
        byte[] headBytes = Encoding.UTF8.GetBytes(text.ToString());
        using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(stopping.Token);
        writeCts.CancelAfter(options.WriteTimeout);
        try
        {
            await stream.WriteAsync(headBytes, writeCts.Token).ConfigureAwait(false);
            if (!head && body.Length > 0) await stream.WriteAsync(body, writeCts.Token).ConfigureAwait(false);
            await stream.FlushAsync(writeCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        catch (IOException) { }
    }

    private static void PrepareUnixSocket(string path, bool replaceStale)
    {
        if (!Path.Exists(path)) return;
        if (!replaceStale) throw new IOException("Unix socket path already exists: " + path);
        using (var probe = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified))
        {
            try
            {
                probe.Connect(new UnixDomainSocketEndPoint(path));
                throw new IOException("another server is already listening on Unix socket " + path);
            }
            catch (SocketException)
            {
            }
        }
        File.Delete(path);
    }

    private static (IPAddress Address, int Port) ParseTcp(string address)
    {
        string host;
        string portText;
        if (address.StartsWith('['))
        {
            int end = address.IndexOf(']');
            if (end < 0 || end + 2 > address.Length || address[end + 1] != ':') throw BadAddress(address);
            host = address[1..end];
            portText = address[(end + 2)..];
        }
        else
        {
            int colon = address.LastIndexOf(':');
            if (colon <= 0 || address.IndexOf(':') != colon) throw BadAddress(address);
            host = address[..colon];
            portText = address[(colon + 1)..];
        }
        if (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port > 65535) throw BadAddress(address);
        IPAddress ip;
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)) ip = IPAddress.Loopback;
        else if (!IPAddress.TryParse(host, out ip!) || !IPAddress.IsLoopback(ip)) throw BadAddress(address);
        return (ip, port);
    }

    private static ArgumentException BadAddress(string address) =>
        new("ManagementHost listens on a loopback address (127.0.0.1:PORT, [::1]:PORT, localhost:PORT) or unix:PATH only: " + address);

    private static Dictionary<string, string> ParseQuery(string raw)
    {
        var query = new Dictionary<string, string>(StringComparer.Ordinal);
        if (raw.Length == 0) return query;
        foreach (string part in raw.Split('&'))
        {
            if (part.Length == 0) continue;
            int equals = part.IndexOf('=');
            string name = equals < 0 ? part : part[..equals];
            string value = equals < 0 ? "" : part[(equals + 1)..];
            query.TryAdd(DecodeComponent(name, plusAsSpace: true), DecodeComponent(value, plusAsSpace: true));
        }
        return query;
    }

    private static string DecodeComponent(string text, bool plusAsSpace)
    {
        if (text.IndexOf('%') < 0 && (!plusAsSpace || text.IndexOf('+') < 0)) return text;
        var bytes = new List<byte>(text.Length);
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c == '%')
            {
                if (i + 2 >= text.Length) throw new HttpProtocolException(400, "bad request\n");
                int high = HexValue(text[i + 1]);
                int low = HexValue(text[i + 2]);
                if (high < 0 || low < 0) throw new HttpProtocolException(400, "bad request\n");
                bytes.Add((byte)((high << 4) | low));
                i += 2;
            }
            else if (plusAsSpace && c == '+')
            {
                bytes.Add(32);
            }
            else if (c <= 0xFF)
            {
                bytes.Add((byte)c);
            }
        }
        return Encoding.UTF8.GetString(bytes.ToArray());
    }

    private static int HexValue(char c)
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    private static bool IsToken(string text)
    {
        if (text.Length == 0) return false;
        foreach (char c in text)
        {
            if (c <= 32 || c >= 127) return false;
            if ("()<>@,;:\\\"/[]?={}\t".IndexOf(c) >= 0) return false;
        }
        return true;
    }

    private static string Reason(int status) => status switch
    {
        100 => "Continue",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        422 => "Unprocessable Entity",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    };

    private sealed class HttpProtocolException : Exception
    {
        public HttpProtocolException(int statusCode, string message)
            : base(message)
        {
            StatusCode = statusCode;
        }

        public int StatusCode { get; }
    }
}
