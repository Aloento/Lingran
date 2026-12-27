using System.Net.Sockets;

namespace TsubasaSharp.Transport;

/// <summary>Per-socket UDP behavior required by latest v313 sessions.</summary>
internal static class UdpDatagramOptions
{
    /// <summary>
    /// Marks IPv4 UDP datagrams not to be fragmented (PROTOCOL 5.4): a too-large packet is
    /// dropped whole on the path and can be discovered by CapProbed, never silently split.
    /// IPv6 already forbids routers fragmenting and has no corresponding socket option.
    /// </summary>
    public static void TryEnableDontFragment(Socket socket)
    {
        if (socket.AddressFamily != AddressFamily.InterNetwork) return;
        try { socket.DontFragment = true; }
        catch (SocketException) { }
        catch (PlatformNotSupportedException) { }
        catch (NotSupportedException) { }
    }
}
