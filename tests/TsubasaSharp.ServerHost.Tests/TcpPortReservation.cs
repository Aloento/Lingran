using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.ServerHost.Tests;

/// <summary>
/// Reserves the IPv4 TCP namespace for one numeric port without listening on it.
/// Used to keep the anti-detect probe's TCP-on-QUIC-port negative observation causal:
/// another test's ephemeral TCP listener can otherwise claim the numeric port after a
/// one-shot preflight check. Binding the IPv4 wildcard removes the port from the OS TCP
/// ephemeral pool and prevents later loopback or wildcard listeners; holding the socket
/// unlistened makes a TCP connect fail while the host itself remains the only UDP owner.
/// </summary>
internal sealed class TcpPortReservation : IDisposable
{
    private Socket? _socket;

    private TcpPortReservation(Socket socket) => _socket = socket;

    internal static TcpPortReservation? TryAcquire(int port)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            // Windows permits wildcard and loopback listeners to coexist unless the wildcard
            // owner requests exclusive addressing; other platforms reject overlapping binds.
            if (OperatingSystem.IsWindows()) socket.ExclusiveAddressUse = true;
            socket.Bind(new IPEndPoint(IPAddress.Any, port));
            return new TcpPortReservation(socket);
        }
        catch (SocketException)
        {
            socket.Dispose();
            return null;
        }
    }

    public void Dispose()
    {
        Interlocked.Exchange(ref _socket, null)?.Dispose();
    }
}
