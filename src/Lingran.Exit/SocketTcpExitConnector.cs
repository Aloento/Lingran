using System.Net;
using System.Net.Sockets;

namespace Lingran.Exit;

/// <summary>
/// Production connector that opens a plain TCP <see cref="Socket"/> to an already authorized numeric destination.
/// Selecting this connector does not imply authorization: the caller must still supply a fail-closed authorizer.
/// </summary>
public sealed class SocketTcpExitConnector : ITcpExitConnector
{
    private readonly int _socketBufferBytes;

    /// <summary>Creates a connector with optional fixed kernel send/receive socket buffers; 0 keeps the OS defaults.</summary>
    public SocketTcpExitConnector(int socketBufferBytes = 0)
    {
        if (socketBufferBytes != 0 && socketBufferBytes is < 4096 or > 16 * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(socketBufferBytes));
        _socketBufferBytes = socketBufferBytes;
    }

    /// <inheritdoc />
    public async ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var socket = new Socket(request.DestinationAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            socket.NoDelay = true;
            if (_socketBufferBytes > 0)
            {
                socket.SendBufferSize = _socketBufferBytes;
                socket.ReceiveBufferSize = _socketBufferBytes;
            }
            await socket.ConnectAsync(
                new IPEndPoint(request.DestinationAddress, request.DestinationPort), cancellationToken).ConfigureAwait(false);
            return new SocketTcpExitConnection(socket);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private sealed class SocketTcpExitConnection : ITcpExitConnection
    {
        private readonly Socket _socket;
        private int _writesCompleted;

        public SocketTcpExitConnection(Socket socket)
        {
            _socket = socket;
        }

        public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken);

        public ValueTask<int> WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _socket.SendAsync(buffer, SocketFlags.None, cancellationToken);

        public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Interlocked.Exchange(ref _writesCompleted, 1) == 0)
                _socket.Shutdown(SocketShutdown.Send);
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync()
        {
            _socket.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
