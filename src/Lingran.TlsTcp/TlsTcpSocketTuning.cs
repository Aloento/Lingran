using System.Globalization;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace Lingran.TlsTcp;

/// <summary>
/// Optional Linux socket tuning for TLS-TCP. LINGRAN_TLS_TCP_TCP_CONGESTION selects the kernel congestion-control
/// algorithm; LINGRAN_TLS_TCP_TCP_SNDBUF and LINGRAN_TLS_TCP_TCP_RCVBUF set send and receive buffer sizes in bytes.
/// Invalid values are logged and ignored. Buffers are applied before connect and on the listener so accepted
/// sockets inherit the configured receive-window scale.
/// </summary>
internal static class TlsTcpSocketTuning
{
    private const int IPPROTO_TCP = 6;
    private const int TCP_CONGESTION = 13;
    private const int MinBufferBytes = 4 * 1024;
    private const int MaxBufferBytes = 64 * 1024 * 1024;

    internal static void Apply(TcpClient client) => Apply(client, Environment.GetEnvironmentVariable);

    internal static void Apply(TcpClient client, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(environment);
        ApplySocket(client.Client, environment, applyCongestion: true);
    }

    /// <summary>Applies buffer hooks to a listener socket before it starts, so accepted sockets inherit them.</summary>
    internal static void ApplyListener(TcpListener listener) => ApplyListener(listener, Environment.GetEnvironmentVariable);

    internal static void ApplyListener(TcpListener listener, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(listener);
        ArgumentNullException.ThrowIfNull(environment);
        ApplySocket(listener.Server, environment, applyCongestion: false);
    }

    private static void ApplySocket(Socket socket, Func<string, string?> environment, bool applyCongestion)
    {
        ApplyBuffer(socket, socket.ReceiveBufferSize, environment("LINGRAN_TLS_TCP_TCP_RCVBUF"), "LINGRAN_TLS_TCP_TCP_RCVBUF", static (s, value) => s.ReceiveBufferSize = value, "rcvbuf");
        ApplyBuffer(socket, socket.SendBufferSize, environment("LINGRAN_TLS_TCP_TCP_SNDBUF"), "LINGRAN_TLS_TCP_TCP_SNDBUF", static (s, value) => s.SendBufferSize = value, "sndbuf");
        if (!applyCongestion) return;
        string? algorithm = environment("LINGRAN_TLS_TCP_TCP_CONGESTION")?.Trim();
        if (string.IsNullOrEmpty(algorithm)) return;
        if (!OperatingSystem.IsLinux())
        {
            Console.Error.WriteLine("tls-tcp-socket-tuning: LINGRAN_TLS_TCP_TCP_CONGESTION is only supported on Linux; ignored.");
            return;
        }
        if (algorithm.Length > 15 || algorithm.Any(static c => !(char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '_')))
        {
            Console.Error.WriteLine("tls-tcp-socket-tuning: invalid LINGRAN_TLS_TCP_TCP_CONGESTION value; ignored.");
            return;
        }
        byte[] valueBytes = Encoding.ASCII.GetBytes(algorithm + "\0");
        int result = setsockopt((int)socket.Handle, IPPROTO_TCP, TCP_CONGESTION, valueBytes, (uint)valueBytes.Length);
        if (result == 0)
        {
            Console.Error.WriteLine("tls-tcp-socket-tuning: TCP_CONGESTION=" + algorithm);
            return;
        }
        int errno = Marshal.GetLastPInvokeError();
        Console.Error.WriteLine("tls-tcp-socket-tuning: TCP_CONGESTION=" + algorithm + " failed errno=" + errno.ToString(CultureInfo.InvariantCulture) + "; ignored.");
    }

    private static void ApplyBuffer(Socket socket, int original, string? configured, string variable, Action<Socket, int> setter, string label)
    {
        if (string.IsNullOrEmpty(configured)) return;
        configured = configured.Trim();
        if (configured.Length == 0) return;
        if (!int.TryParse(configured, NumberStyles.None, CultureInfo.InvariantCulture, out int bytes) || bytes < MinBufferBytes || bytes > MaxBufferBytes)
        {
            Console.Error.WriteLine("tls-tcp-socket-tuning: invalid " + variable + " value; ignored.");
            return;
        }
        if (bytes == original) return;
        try
        {
            setter(socket, bytes);
            Console.Error.WriteLine("tls-tcp-socket-tuning: " + label + "=" + bytes.ToString(CultureInfo.InvariantCulture));
        }
        catch (SocketException exception)
        {
            Console.Error.WriteLine("tls-tcp-socket-tuning: " + label + "=" + bytes.ToString(CultureInfo.InvariantCulture) + " failed (" + exception.SocketErrorCode + "); ignored.");
        }
    }

    [DllImport("libc", EntryPoint = "setsockopt", SetLastError = true)]
    private static extern int setsockopt(int fd, int level, int option, byte[] value, uint length);
}
