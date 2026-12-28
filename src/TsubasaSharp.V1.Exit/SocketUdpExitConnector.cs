using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Exit;

/// <summary>
/// Real-socket UDP connector. Each flow gets a fresh datagram socket of exactly the requested address family,
/// bound to the OS-chosen source port on the wildcard address before it is connected to the authorized destination.
/// </summary>
public sealed class SocketUdpExitConnector : IUdpExitConnector
{
    /// <inheritdoc />
    public async ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        AddressFamily family = request.DestinationAddress.AddressFamily;
        Socket? socket = null;
        try
        {
            socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
            if (family == AddressFamily.InterNetworkV6)
                socket.DualMode = false;
            IPAddress wildcard = family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any;
            socket.Bind(new IPEndPoint(wildcard, 0));
            await socket.ConnectAsync(
                new IPEndPoint(request.DestinationAddress, request.DestinationPort),
                cancellationToken).ConfigureAwait(false);
            return new SocketUdpExitConnection(socket);
        }
        catch
        {
            socket?.Dispose();
            throw;
        }
    }

    private sealed class SocketUdpExitConnection : IUdpExitConnection
    {
        private readonly Socket _socket;
        private int _disposed;

        internal SocketUdpExitConnection(Socket socket)
        {
            _socket = socket;
            LocalEndPoint = socket.LocalEndPoint
                ?? throw new InvalidOperationException("The connected UDP socket has no local endpoint.");
        }

        public EndPoint LocalEndPoint { get; }

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return SendCoreAsync(datagram, cancellationToken);
        }

        public ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return ReceiveCoreAsync(buffer, cancellationToken);
        }

        /// <inheritdoc />
        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                _socket.Dispose();
            return ValueTask.CompletedTask;
        }

        private async ValueTask SendCoreAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        {
            int sent = await _socket.SendAsync(datagram, SocketFlags.None, cancellationToken).ConfigureAwait(false);
            if (sent != datagram.Length)
                throw new IOException("The UDP socket did not accept the complete datagram.");
        }

        private async ValueTask<UdpExitReceiveResult> ReceiveCoreAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            try
            {
                int length = await _socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken).ConfigureAwait(false);
                return new UdpExitReceiveResult(length, false);
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.MessageSize)
            {
                return new UdpExitReceiveResult(0, true);
            }
        }
    }
}
