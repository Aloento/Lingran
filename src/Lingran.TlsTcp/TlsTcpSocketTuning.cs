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
///
/// Buffer hooks are applied before connect on the client and on the listener before bind/accept on the server
/// (and again per accepted socket), so Linux negotiates the TCP receive-window scale from the configured
/// receive buffer instead of the default rmem maximum.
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
        ApplyBuffer(socket, socket.ReceiveBufferSize, environment("LINGRAN_T1_TCP_RCVBUF"), "LINGRAN_T1_TCP_RCVBUF", static (s, value) => s.ReceiveBufferSize = value, "rcvbuf");
        ApplyBuffer(socket, socket.SendBufferSize, environment("LINGRAN_T1_TCP_SNDBUF"), "LINGRAN_T1_TCP_SNDBUF", static (s, value) => s.SendBufferSize = value, "sndbuf");
        if (!applyCongestion) return;
        string? algorithm = environment("LINGRAN_T1_TCP_CONGESTION")?.Trim();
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

    private static void ApplyBuffer(Socket socket, int original, string? configured, string variable, Action<Socket, int> setter, string label)
    {
        if (string.IsNullOrEmpty(configured)) return;
        configured = configured.Trim();
        if (configured.Length == 0) return;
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
