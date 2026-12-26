using System.Globalization;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Transport;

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

    public void WriteReady(string interfaceName, bool ipv6, string server, string ipv6Mode, string ipv6Status, int mtu,
        string transport = "udp", string backend = "raw-ip-udp", int activePaths = 1)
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
            ",\"l3\":true,\"backend\":\"", JsonEncodedText.Encode(backend).ToString(),
            "\",\"transport\":\"", JsonEncodedText.Encode(transport).ToString(),
            "\",\"activePaths\":", activePaths.ToString(CultureInfo.InvariantCulture),
            ",\"postQuantum\":true,\"server\":\"",
            JsonEncodedText.Encode(server).ToString(),
            "\"}"));
    }

    public void WriteStats(long timestampMs, long activeConnections, long totalConnections, long bytesUp, long bytesDown,
        long packetsUp = 0, long packetsDown = 0, long ipv6BlockedPackets = 0, long droppedPackets = 0,
        int activePaths = 1, TransportCounters? transportCounters = null, IReadOnlyList<TransportPathStatistics>? paths = null)
    {
        var line = new StringBuilder(FormattableString.Invariant(
            $"{{\"v\":1,\"event\":\"stats\",\"timestampMs\":{timestampMs},\"activeConnections\":{activeConnections},\"totalConnections\":{totalConnections},\"bytesUp\":{bytesUp},\"bytesDown\":{bytesDown},\"packetsUp\":{packetsUp},\"packetsDown\":{packetsDown},\"ipv6BlockedPackets\":{ipv6BlockedPackets},\"droppedPackets\":{droppedPackets},\"activePaths\":{activePaths}"));
        if (transportCounters is not null)
        {
            line.Append(FormattableString.Invariant(
                $",\"transportDatagramsSent\":{transportCounters.DatagramsSent},\"transportDatagramsReceived\":{transportCounters.DatagramsReceived},\"transportBytesSent\":{transportCounters.BytesSent},\"transportBytesReceived\":{transportCounters.BytesReceived},\"fecSourcesSent\":{transportCounters.FecSourcesSent},\"fecRepairsSent\":{transportCounters.FecRepairsSent},\"fecSourcesReceived\":{transportCounters.FecSourcesReceived},\"fecRepairsReceived\":{transportCounters.FecRepairsReceived},\"fecRecovered\":{transportCounters.FecRecovered},\"fecFlushes\":{transportCounters.FecFlushes},\"nacksSent\":{transportCounters.NacksSent},\"nacksReceived\":{transportCounters.NacksReceived},\"harqRepairsSent\":{transportCounters.HarqRepairsSent},\"keepalivesSent\":{transportCounters.KeepalivesSent},\"policyDropped\":{transportCounters.PolicyDropped}"));
        }
        if (paths is not null)
        {
            line.Append(",\"paths\":[");
            for (int i = 0; i < paths.Count; i++)
            {
                TransportPathStatistics path = paths[i];
                if (i != 0) line.Append(',');
                line.Append(FormattableString.Invariant(
                    $"{{\"id\":{path.Path},\"enabled\":{(path.Enabled ? "true" : "false")},\"dead\":{(path.Dead ? "true" : "false")},\"sentPackets\":{path.SentPackets},\"sentBytes\":{path.SentBytes},\"receivedPackets\":{path.ReceivedPackets},\"receivedBytes\":{path.ReceivedBytes},\"hasReport\":{(path.HasReport ? "true" : "false")},\"hasLoss\":{(path.HasLoss ? "true" : "false")}"));
                if (path.RttMilliseconds is { } rtt) line.Append(FormattableString.Invariant($",\"rttMs\":{rtt}"));
                else line.Append(",\"rttMs\":null");
                if (path.Loss is { } loss) line.Append(FormattableString.Invariant($",\"loss\":{loss}"));
                else line.Append(",\"loss\":null");
                line.Append('}');
            }
            line.Append(']');
        }
        line.Append('}');
        WriteLine(line.ToString());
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
