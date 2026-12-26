using System.Globalization;
using System.Text.Json;

namespace TsubasaSharp.Cli;

/// <summary>
/// Writes the newline-delimited JSON control stream for <c>tun --control</c>. Human-readable logs stay on
/// stderr. Version 1 events are: <c>ready</c> (command=tun, interface, ipv6, ipv6Mode, ipv6Status, mtu, l3,
/// backend, transport, postQuantum, server); <c>stats</c> (timestampMs, activeConnections, totalConnections,
/// bytesUp, bytesDown, packetsUp, packetsDown, ipv6BlockedPackets, droppedPackets — IP packet bytes and
/// counts from the raw-IP data plane); and <c>stopped</c>. <c>ipv6</c> is true only when IPv6 reachability
/// was confirmed; <c>ipv6Mode</c> is auto/off/require and <c>ipv6Status</c> is active, blocked or disabled.
/// <c>mtu</c> is the applied MTU. <c>l3</c> is always true and <c>backend</c> is raw-ip-udp: the TUN
/// adapter and the authenticated UDP transport exchange complete raw IPv4/IPv6 packets, and postQuantum
/// is always true because every latest session establishes hybrid post-quantum keys. No payload, rule
/// text, key or credential is ever written. Each event is one flushed line.
/// </summary>
internal sealed class TunControlStream : IDisposable
{
    private readonly TextWriter _writer;
    private readonly object _gate = new();
    private bool _failed;
    private bool _disposed;

    public TunControlStream(TextWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        _writer = writer;
    }

    public void WriteReady(string interfaceName, bool ipv6, string server, string ipv6Mode, string ipv6Status, int mtu)
    {
        WriteLine(string.Concat(
            "{\"v\":1,\"event\":\"ready\",\"command\":\"tun\",\"interface\":\"",
            JsonEncodedText.Encode(interfaceName).ToString(),
            "\",\"ipv6\":",
            ipv6 ? "true" : "false",
            ",\"ipv6Mode\":\"",
            JsonEncodedText.Encode(ipv6Mode).ToString(),
            "\",\"ipv6Status\":\"",
            JsonEncodedText.Encode(ipv6Status).ToString(),
            "\",\"mtu\":",
            mtu.ToString(CultureInfo.InvariantCulture),
            ",\"l3\":true,\"backend\":\"raw-ip-udp\",\"transport\":\"udp\",\"postQuantum\":true,\"server\":\"",
            JsonEncodedText.Encode(server).ToString(),
            "\"}"));
    }

    public void WriteStats(long timestampMs, long activeConnections, long totalConnections, long bytesUp, long bytesDown,
        long packetsUp = 0, long packetsDown = 0, long ipv6BlockedPackets = 0, long droppedPackets = 0)
    {
        WriteLine(FormattableString.Invariant(
            $"{{\"v\":1,\"event\":\"stats\",\"timestampMs\":{timestampMs},\"activeConnections\":{activeConnections},\"totalConnections\":{totalConnections},\"bytesUp\":{bytesUp},\"bytesDown\":{bytesDown},\"packetsUp\":{packetsUp},\"packetsDown\":{packetsDown},\"ipv6BlockedPackets\":{ipv6BlockedPackets},\"droppedPackets\":{droppedPackets}}}"));
    }

    public void WriteStopped() => WriteLine("{\"v\":1,\"event\":\"stopped\"}");

    private void WriteLine(string line)
    {
        lock (_gate)
        {
            if (_disposed || _failed) return;
            try
            {
                _writer.WriteLine(line);
                _writer.Flush();
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                _failed = true;
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
        }
    }
}
