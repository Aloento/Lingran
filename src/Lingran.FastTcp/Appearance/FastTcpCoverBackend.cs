using System.Net;
using System.Net.Sockets;

namespace Lingran.FastTcp.Appearance;

/// <summary>Connection context passed to a real cover backend. LocalEndPoint is the pseudo-TCP destination the probe reached.</summary>
public sealed record FastTcpCoverConnectRequest(IPEndPoint LocalEndPoint, IPEndPoint RemoteEndPoint);

/// <summary>Duplex byte stream to a real cover service. Implementations own their socket/connection resources.</summary>
public interface IFastTcpCoverConnection : IAsyncDisposable
{
    ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default);
    /// <summary>Returns the number of bytes read, or 0 when the backend closed its side of the stream.</summary>
    ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default);
    ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Pluggable real cover backend for unauthenticated/failed FASTTCP flows. The appearance server relays every
/// cover byte to this backend (for example an existing CoverServer/Kestrel listener or any host:port TCP service),
/// so active TLS/HTTP probes observe the real cover server rather than a synthetic response. No TLS certificate is
/// generated or forged by the appearance layer.
/// </summary>
public interface IFastTcpCoverBackend
{
    ValueTask<IFastTcpCoverConnection> ConnectAsync(FastTcpCoverConnectRequest request, CancellationToken cancellationToken = default);
}

/// <summary>Built-in TCP passthrough backend connecting each cover flow to an arbitrary host:port.</summary>
public sealed class TcpFastTcpCoverBackend : IFastTcpCoverBackend
{
    private readonly string _host;
    private readonly int _port;

    public TcpFastTcpCoverBackend(string host, int port)
    {
        if (string.IsNullOrWhiteSpace(host)) throw new ArgumentException("A cover backend host is required.", nameof(host));
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        _host = host;
        _port = port;
    }

    public string Host => _host;
    public int Port => _port;

    public async ValueTask<IFastTcpCoverConnection> ConnectAsync(FastTcpCoverConnectRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(_host, _port, cancellationToken).ConfigureAwait(false);
            return new SocketCoverConnection(socket);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private sealed class SocketCoverConnection : IFastTcpCoverConnection
    {
        private readonly Socket _socket;
        private int _disposed;
        public SocketCoverConnection(Socket socket) => _socket = socket;

        public async ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            int offset = 0;
            while (offset < data.Length)
            {
                int sent = await _socket.SendAsync(data.Slice(offset), SocketFlags.None, cancellationToken).ConfigureAwait(false);
                if (sent <= 0) throw new IOException("The cover backend send failed.");
                offset += sent;
            }
        }

        public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => _socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken);

        public ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default)
        {
            try { _socket.Shutdown(SocketShutdown.Send); } catch (SocketException) { } catch (ObjectDisposedException) { }
            return default;
        }

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0) _socket.Dispose();
            return default;
        }
    }
}
