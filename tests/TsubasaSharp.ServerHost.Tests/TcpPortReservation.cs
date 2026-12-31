using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace TsubasaSharp.ServerHost.Tests;

/// <summary>
/// Reserves the IPv4 TCP namespace for one numeric port without listening on it.
/// Used to keep the anti-detect probe's TCP-on-QUIC-port negative observation causal:
/// another test's ephemeral TCP listener can otherwise claim the numeric port after a
/// one-shot preflight check. Holding unlistened sockets makes a TCP connect fail while
/// the host itself remains the only UDP owner.
/// </summary>
internal sealed class TcpPortReservation : IDisposable
{
    private Socket[]? _sockets;

    private TcpPortReservation(Socket[] sockets) => _sockets = sockets;

    internal static TcpPortReservation? TryAcquire(int port)
    {
        var sockets = new List<Socket>();
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var socket = CreateSocket();
                sockets.Add(socket);
                socket.ExclusiveAddressUse = true;
                socket.Bind(new IPEndPoint(IPAddress.Any, port));
            }
            else if (OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD())
            {
                // XNU/BSD SO_REUSEADDR makes bind use exact-address lookup (wild=0), so a
                // wildcard non-listening socket alone does not block a later loopback
                // listener. Hold exact reservations for wildcard, loopback and every local
                // unicast IPv4. Reuse on the reservation lets these same-UID sockets coexist;
                // a later TcpListener has SO_REUSEPORT cleared, so exact matches still fail.
                foreach (IPAddress address in GetBsdReservationAddresses())
                {
                    var socket = CreateSocket();
                    sockets.Add(socket);
                    socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    BindUnix(socket, address, port);
                }
            }
            else
            {
                var socket = CreateSocket();
                sockets.Add(socket);
                socket.ExclusiveAddressUse = true;
                // .NET's Unix SystemNative_Bind unconditionally sets SO_REUSEADDR=1 for TCP
                // immediately before calling bind(), overwriting ExclusiveAddressUse=true.
                // Two SO_REUSEADDR sockets can then share a port while one is still
                // unlistened, which lets a later TcpListener bind on top of the reservation.
                // Call libc bind() directly so the cleared reuse options stay in effect.
                BindUnix(socket, IPAddress.Any, port);
            }
            return new TcpPortReservation(sockets.ToArray());
        }
        catch (SocketException)
        {
            foreach (Socket socket in sockets) socket.Dispose();
            return null;
        }
    }

    private static Socket CreateSocket() =>
        new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

    private static IEnumerable<IPAddress> GetBsdReservationAddresses()
    {
        var addresses = new List<IPAddress> { IPAddress.Any, IPAddress.Loopback };
        try
        {
            foreach (NetworkInterface networkInterface in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (networkInterface.OperationalStatus != OperationalStatus.Up) continue;
                foreach (UnicastIPAddressInformation unicast in networkInterface.GetIPProperties().UnicastAddresses)
                {
                    IPAddress address = unicast.Address;
                    if (address.AddressFamily != AddressFamily.InterNetwork || addresses.Contains(address)) continue;
                    addresses.Add(address);
                }
            }
        }
        catch (NetworkInformationException)
        {
            // Wildcard and loopback reservations still protect the test's observed paths.
        }
        return addresses;
    }

    private static void BindUnix(Socket socket, IPAddress ipAddress, int port)
    {
        // sockaddr_in is 16 bytes on Linux and macOS. Linux starts with a 16-bit
        // native-endian sa_family; BSD/macOS prepends the 8-bit sin_len byte.
        byte[] address = new byte[16];
        if (OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD())
        {
            address[0] = 16;
            address[1] = 2;
        }
        else if (BitConverter.IsLittleEndian)
        {
            address[0] = 2;
            address[1] = 0;
        }
        else
        {
            address[0] = 0;
            address[1] = 2;
        }
        BinaryPrimitives.WriteUInt16BigEndian(address.AsSpan(2, 2), (ushort)port);
        ipAddress.GetAddressBytes().CopyTo(address, 4);
        int descriptor = checked((int)socket.Handle.ToInt64());
        if (NativeBind(descriptor, address, address.Length) != 0)
        {
            throw new SocketException(Marshal.GetLastPInvokeError());
        }
    }

    [DllImport("libc", EntryPoint = "bind", SetLastError = true)]
    private static extern int NativeBind(int socket, byte[] address, int addressLength);

    public void Dispose()
    {
        Socket[]? sockets = Interlocked.Exchange(ref _sockets, null);
        if (sockets is null) return;
        foreach (Socket socket in sockets) socket.Dispose();
    }
}
