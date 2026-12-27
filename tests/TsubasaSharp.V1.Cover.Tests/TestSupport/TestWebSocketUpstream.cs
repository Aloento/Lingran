using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.V1.Cover.Tests;

/// <summary>Loopback HTTP/1.1 WebSocket upstream used only through the mirror's transport seam. It echoes text frames and close handshakes.</summary>
internal sealed class TestWebSocketUpstream : IAsyncDisposable
{
    private const string WebSocketGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _shutdown = new();
    private readonly Task _acceptLoop;
    private readonly object _connectionsLock = new();
    private readonly List<Task> _connections = [];
    private readonly ConcurrentQueue<Exception> _handlerErrors = new();
    private readonly bool _corruptAccept;
    private int _disposed;

    public TestWebSocketUpstream(bool corruptAccept)
    {
        _corruptAccept = corruptAccept;
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    public int Port { get; }
    public ConcurrentQueue<TestUpstreamRequest> Requests { get; } = new();

    public IReadOnlyList<Exception> HandlerErrors => _handlerErrors.ToArray();

    public void AssertNoHandlerErrors()
    {
        if (_handlerErrors.TryDequeue(out var error)) ExceptionDispatchInfo.Capture(error).Throw();
    }

    private async Task AcceptLoopAsync()
    {
        while (!_shutdown.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_shutdown.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }
            var connection = HandleAsync(client, _shutdown.Token);
            lock (_connectionsLock) _connections.Add(connection);
        }
    }

    private async Task HandleAsync(TcpClient client, CancellationToken cancellationToken)
    {
        using (client)
        {
            try
            {
                using var stream = client.GetStream();
                var request = await ReadRequestAsync(stream, cancellationToken).ConfigureAwait(false);
                Requests.Enqueue(request);
                var key = request.Header("Sec-WebSocket-Key");
                if (request.Method != "GET" || request.Header("Upgrade").IndexOf("websocket", StringComparison.OrdinalIgnoreCase) < 0
                    || key.Length == 0 || request.Header("Sec-WebSocket-Version") != "13")
                {
                    await stream.WriteAsync("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), cancellationToken).ConfigureAwait(false);
                    return;
                }
                var accept = _corruptAccept
                    ? "not-a-valid-websocket-accept"
                    : Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key + WebSocketGuid)));
                var head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(head), cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                await EchoFramesAsync(stream, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
            catch (IOException)
            {
            }
            catch (Exception exception)
            {
                _handlerErrors.Enqueue(exception);
            }
        }
    }

    private static async Task<TestUpstreamRequest> ReadRequestAsync(Stream stream, CancellationToken cancellationToken)
    {
        var requestLine = await ReadLineAsync(stream, cancellationToken).ConfigureAwait(false)
            ?? throw new IOException("The connection closed before a request line was received.");
        var parts = requestLine.Split(' ', 3);
        if (parts.Length < 3) throw new IOException("Malformed request line.");
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        while (true)
        {
            var line = await ReadLineAsync(stream, cancellationToken).ConfigureAwait(false)
                ?? throw new IOException("The connection closed inside request headers.");
            if (line.Length == 0) break;
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon <= 0) continue;
            var name = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();
            headers[name] = headers.TryGetValue(name, out var existing) ? existing + ", " + value : value;
        }
        return new TestUpstreamRequest(parts[0], parts[1], headers);
    }

    private static async Task<string?> ReadLineAsync(Stream stream, CancellationToken cancellationToken)
    {
        var bytes = new List<byte>(64);
        var single = new byte[1];
        while (true)
        {
            var read = await stream.ReadAsync(single, cancellationToken).ConfigureAwait(false);
            if (read == 0) return bytes.Count == 0 ? null : Encoding.ASCII.GetString(bytes.ToArray());
            if (single[0] == (byte)'\n') break;
            if (single[0] != (byte)'\r') bytes.Add(single[0]);
        }
        return Encoding.ASCII.GetString(bytes.ToArray());
    }

    private static async Task EchoFramesAsync(Stream stream, CancellationToken cancellationToken)
    {
        var header = new byte[2];
        while (true)
        {
            await ReadExactAsync(stream, header, cancellationToken).ConfigureAwait(false);
            var opcode = header[0] & 0x0f;
            var masked = (header[1] & 0x80) != 0;
            long length = header[1] & 0x7f;
            if (length == 126)
            {
                var extended = new byte[2];
                await ReadExactAsync(stream, extended, cancellationToken).ConfigureAwait(false);
                length = BinaryPrimitives.ReadUInt16BigEndian(extended);
            }
            else if (length == 127)
            {
                var extended = new byte[8];
                await ReadExactAsync(stream, extended, cancellationToken).ConfigureAwait(false);
                length = BinaryPrimitives.ReadInt64BigEndian(extended);
            }
            if (length is < 0 or > 1024 * 1024) throw new IOException("Unexpected WebSocket frame length in the test upstream.");
            var mask = new byte[4];
            if (masked) await ReadExactAsync(stream, mask, cancellationToken).ConfigureAwait(false);
            var payload = new byte[(int)length];
            if (payload.Length > 0) await ReadExactAsync(stream, payload, cancellationToken).ConfigureAwait(false);
            if (masked)
            {
                for (var index = 0; index < payload.Length; index++) payload[index] ^= mask[index % 4];
            }
            switch (opcode)
            {
                case 8:
                    await WriteFrameAsync(stream, 8, payload, cancellationToken).ConfigureAwait(false);
                    return;
                case 9:
                    await WriteFrameAsync(stream, 10, payload, cancellationToken).ConfigureAwait(false);
                    break;
                case 1 or 2:
                    await WriteFrameAsync(stream, opcode, payload, cancellationToken).ConfigureAwait(false);
                    break;
            }
        }
    }

    private static async Task WriteFrameAsync(Stream stream, int opcode, byte[] payload, CancellationToken cancellationToken)
    {
        if (payload.Length > 125) throw new IOException("The test upstream only writes short WebSocket frames.");
        var frame = new byte[2 + payload.Length];
        frame[0] = (byte)(0x80 | opcode);
        frame[1] = (byte)payload.Length;
        payload.CopyTo(frame, 2);
        await stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task ReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[offset..], cancellationToken).ConfigureAwait(false);
            if (read == 0) throw new IOException("The connection closed inside a WebSocket frame.");
            offset += read;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _shutdown.Cancel();
        _listener.Stop();
        try { await _acceptLoop.ConfigureAwait(false); } catch (OperationCanceledException) { } catch (ObjectDisposedException) { } catch (SocketException) { }
        Task[] connections;
        lock (_connectionsLock) connections = [.. _connections];
        try
        {
            await Task.WhenAll(connections).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
        }
        catch (IOException)
        {
        }
        catch (OperationCanceledException)
        {
        }
        _shutdown.Dispose();
    }
}
