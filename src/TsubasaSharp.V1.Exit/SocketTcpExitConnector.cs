using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Exit;

/// <summary>
/// Production connector that opens a plain TCP <see cref="Socket"/> to an already authorized numeric destination.
/// Selecting this connector does not imply authorization: the caller must still supply a fail-closed authorizer.
/// </summary>
public sealed class SocketTcpExitConnector : ITcpExitConnector
{
    /// <inheritdoc />
    public async ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var socket = new Socket(request.DestinationAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            socket.NoDelay = true;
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
