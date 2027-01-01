using System.Globalization;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace Lingran.TlsTcp;

/// <summary>
/// Opt-in A/B experiment hooks for the real T1 TLS/TCP socket. Defaults are untouched: nothing is changed
/// unless the process environment explicitly sets LINGRAN_T1_TCP_CONGESTION (Linux TCP_CONGESTION, for
/// example bbr or cubic), LINGRAN_T1_TCP_SNDBUF or LINGRAN_T1_TCP_RCVBUF (bytes). Failures are logged and
/// ignored so a missing congestion-control module can never break a connection. Standard kernel TCP/TLS
/// remains the only carrier; there is no custom TCP header, pacing shim or 0-RTT.
/// </summary>
internal static class TlsTcpSocketTuning
{
    private const int IPPROTO_TCP = 6;
    private const int TCP_CONGESTION = 13;
    private const int MinBufferBytes = 4 * 1024;
    private const int MaxBufferBytes = 64 * 1024 * 1024;

    internal static void Apply(TcpClient client)
    {
        Socket socket = client.Client;
        ApplyBuffer(socket, socket.ReceiveBufferSize, "LINGRAN_T1_TCP_RCVBUF", static (s, value) => s.ReceiveBufferSize = value, "rcvbuf");
        ApplyBuffer(socket, socket.SendBufferSize, "LINGRAN_T1_TCP_SNDBUF", static (s, value) => s.SendBufferSize = value, "sndbuf");
        string? algorithm = Environment.GetEnvironmentVariable("LINGRAN_T1_TCP_CONGESTION")?.Trim();
        if (string.IsNullOrEmpty(algorithm)) return;
        if (!OperatingSystem.IsLinux())
        {
            Console.Error.WriteLine("t1-tcp-tuning: LINGRAN_T1_TCP_CONGESTION is only supported on Linux; ignored.");
            return;
        }
        if (algorithm.Length > 15 || algorithm.Any(static c => !(char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '_')))
        {
            Console.Error.WriteLine("t1-tcp-tuning: invalid LINGRAN_T1_TCP_CONGESTION value; ignored.");
            return;
        }
        byte[] valueBytes = Encoding.ASCII.GetBytes(algorithm + "\0");
        int result = setsockopt((int)socket.Handle, IPPROTO_TCP, TCP_CONGESTION, valueBytes, (uint)valueBytes.Length);
        if (result == 0)
        {
            Console.Error.WriteLine("t1-tcp-tuning: TCP_CONGESTION=" + algorithm);
            return;
        }
        int errno = Marshal.GetLastPInvokeError();
        Console.Error.WriteLine("t1-tcp-tuning: TCP_CONGESTION=" + algorithm + " failed errno=" + errno.ToString(CultureInfo.InvariantCulture) + "; ignored.");
    }

    private static void ApplyBuffer(Socket socket, int original, string variable, Action<Socket, int> setter, string label)
    {
        string? configured = Environment.GetEnvironmentVariable(variable)?.Trim();
        if (string.IsNullOrEmpty(configured)) return;
        if (!int.TryParse(configured, NumberStyles.None, CultureInfo.InvariantCulture, out int bytes) || bytes < MinBufferBytes || bytes > MaxBufferBytes)
        {
            Console.Error.WriteLine("t1-tcp-tuning: invalid " + variable + " value; ignored.");
            return;
        }
        if (bytes == original) return;
        try
        {
            setter(socket, bytes);
            Console.Error.WriteLine("t1-tcp-tuning: " + label + "=" + bytes.ToString(CultureInfo.InvariantCulture));
        }
        catch (SocketException exception)
        {
            Console.Error.WriteLine("t1-tcp-tuning: " + label + "=" + bytes.ToString(CultureInfo.InvariantCulture) + " failed (" + exception.SocketErrorCode + "); ignored.");
        }
    }

    [DllImport("libc", EntryPoint = "setsockopt", SetLastError = true)]
    private static extern int setsockopt(int fd, int level, int option, byte[] value, uint length);
}
