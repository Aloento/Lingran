using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Lingran.FairBench;

/// <summary>Loopback UDP echo endpoint and an independent RTT/loss/goodput path probe.</summary>
public static class Probe
{
    private static readonly byte[] Magic = "LFPING1\0"u8.ToArray();
    private const int HeaderBytes = 20;

    public static int RunEcho(string[] args)
    {
        var bag = new OptionBag(args, 0);
        bag.AllowOnly("--listen");
        IPEndPoint listen = ArgUtil.ParseEndpoint(bag.Required("--listen"), "--listen");
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.ReceiveBufferSize = 8 << 20;
        socket.SendBufferSize = 8 << 20;
        socket.Bind(listen);
        Console.WriteLine("UDP_ECHO_READY listen=" + ArgUtil.FormatEndpoint((IPEndPoint)socket.LocalEndPoint!));
        Console.Out.Flush();
        byte[] buffer = new byte[65535];
        while (true)
        {
            EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
            int received;
            try
            {
                received = socket.ReceiveFrom(buffer, ref remote);
            }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.WouldBlock or SocketError.MessageSize or SocketError.Interrupted)
            {
                continue;
            }
            try
            {
                socket.SendTo(buffer, 0, received, SocketFlags.None, remote);
            }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.WouldBlock or SocketError.MessageSize or SocketError.NoBufferSpaceAvailable)
            {
            }
        }
    }

    public static int RunProbe(string[] args)
    {
        var bag = new OptionBag(args, 0);
        bag.AllowOnly("--target", "--count", "--interval-ms", "--size", "--timeout-ms", "--out", "--flood-seconds", "--flood-pps", "--flood-size", "--flood-offer-mbps");
        IPEndPoint target = ArgUtil.ParseEndpoint(bag.Required("--target"), "--target");
        int count = bag.Int("--count", 20);
        double intervalMs = bag.Double("--interval-ms", 20);
        int size = bag.Int("--size", 64);
        int timeoutMs = bag.Int("--timeout-ms", 1000);
        string? outPath = bag.Get("--out");
        double floodSeconds = bag.Double("--flood-seconds", 0);
        int floodPps = bag.Int("--flood-pps", 20000);
        int floodSize = bag.Int("--flood-size", 1200);
        double floodOfferMbps = bag.Double("--flood-offer-mbps", 0);
        if (count < 1) throw new ArgumentException("--count must be positive");
        if (intervalMs < 0) throw new ArgumentException("--interval-ms must not be negative");
        if (size < HeaderBytes || size > 65507) throw new ArgumentException("--size must be in 20..65507");
        if (timeoutMs < 10) throw new ArgumentException("--timeout-ms must be at least 10");
        if (floodSeconds < 0 || floodPps < 1 || floodSize < HeaderBytes || floodSize > 65507) throw new ArgumentException("invalid flood options");

        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.ReceiveBufferSize = 8 << 20;
        socket.SendBufferSize = 8 << 20;
        socket.Connect(target);
        var rtts = new List<double>(count);
        int receivedPings = 0;
        long freq = Stopwatch.Frequency;
        byte[] packet = new byte[size];
        byte[] reply = new byte[65535];
        for (int seq = 1; seq <= count; seq++)
        {
            Magic.CopyTo(packet, 0);
            BinaryPrimitives.WriteInt32LittleEndian(packet.AsSpan(8), seq);
            long sendTicks = Stopwatch.GetTimestamp();
            BinaryPrimitives.WriteInt64LittleEndian(packet.AsSpan(12), sendTicks);
            for (int i = HeaderBytes; i < packet.Length; i++) packet[i] = (byte)(seq + i);
            try { socket.Send(packet); } catch (SocketException) { }
            long deadline = sendTicks + (long)(timeoutMs / 1000.0 * freq);
            bool got = false;
            while (true)
            {
                long remainingTicks = deadline - Stopwatch.GetTimestamp();
                if (remainingTicks <= 0) break;
                int waitMicroseconds = (int)Math.Clamp(remainingTicks * 1_000_000L / freq, 1, 1000);
                if (!socket.Poll(waitMicroseconds, SelectMode.SelectRead)) continue;
                int n;
                try { n = socket.Receive(reply); }
                catch (SocketException ex) when (ex.SocketErrorCode is SocketError.WouldBlock or SocketError.TimedOut or SocketError.ConnectionReset or SocketError.MessageSize)
                {
                    continue;
                }
                if (n < HeaderBytes || !reply.AsSpan(0, Magic.Length).SequenceEqual(Magic)) continue;
                if (BinaryPrimitives.ReadInt32LittleEndian(reply.AsSpan(8)) != seq) continue;
                long now = Stopwatch.GetTimestamp();
                rtts.Add((now - sendTicks) * 1000.0 / freq);
                receivedPings++;
                got = true;
                break;
            }
            if (got) { }
            long elapsed = Stopwatch.GetTimestamp() - sendTicks;
            long intervalTicks = (long)(intervalMs / 1000.0 * freq);
            if (intervalTicks > elapsed)
            {
                long waitTicks = intervalTicks - elapsed;
                if (waitTicks > 0) Thread.Sleep((int)Math.Min(int.MaxValue, waitTicks * 1000L / freq));
            }
        }

        double[] sortedRtts = rtts.ToArray();
        Array.Sort(sortedRtts);
        double meanRtt = sortedRtts.Length == 0 ? double.NaN : sortedRtts.Average();

        object? floodReport = null;
        if (floodSeconds > 0)
        {
            int sent = 0, receivedPackets = 0, receivedBytes = 0;
            long firstRecv = 0, lastRecv = 0;
            int stop = 0;
            Exception? receiverError = null;
            var receiver = new Thread(() =>
            {
                try
                {
                    byte[] buffer = new byte[65535];
                    socket.ReceiveTimeout = 50;
                    while (Volatile.Read(ref stop) == 0)
                    {
                        int n;
                        try { n = socket.Receive(buffer); }
                        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock)
                        {
                            continue;
                        }
                        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.MessageSize or SocketError.Interrupted)
                        {
                            continue;
                        }
                        catch (SocketException) when (Volatile.Read(ref stop) != 0)
                        {
                            break;
                        }
                        if (n < HeaderBytes || !buffer.AsSpan(0, Magic.Length).SequenceEqual(Magic)) continue;
                        long tick = Stopwatch.GetTimestamp();
                        if (firstRecv == 0) firstRecv = tick;
                        lastRecv = tick;
                        receivedPackets++;
                        receivedBytes += floodSize;
                    }
                }
                catch (Exception ex)
                {
                    receiverError = ex;
                }
            })
            {
                IsBackground = true,
                Name = "fair-probe-receiver",
            };
            receiver.Start();
            byte[] floodPacket = new byte[floodSize];
            Magic.CopyTo(floodPacket, 0);
            for (int i = HeaderBytes; i < floodPacket.Length; i++) floodPacket[i] = (byte)(i * 131 + 7);
            long startTicks = Stopwatch.GetTimestamp();
            long endTicks = startTicks + (long)(floodSeconds * freq);
            long packetIntervalTicks = floodOfferMbps > 0 ? (long)((floodSize * 8.0) / (floodOfferMbps * 1e6) * freq) : 0;
            long nextSend = startTicks;
            int floodSeq = 0;
            while (true)
            {
                long now = Stopwatch.GetTimestamp();
                if (now >= endTicks) break;
                if (packetIntervalTicks > 0 && nextSend > now)
                {
                    long wait = nextSend - now;
                    if (wait > freq / 1000) Thread.Sleep((int)Math.Min(int.MaxValue, wait * 1000L / freq));
                    else Thread.SpinWait(50);
                    continue;
                }
                BinaryPrimitives.WriteInt32LittleEndian(floodPacket.AsSpan(8), ++floodSeq);
                BinaryPrimitives.WriteInt64LittleEndian(floodPacket.AsSpan(12), now);
                try { socket.Send(floodPacket); sent++; } catch (SocketException) { }
                nextSend = packetIntervalTicks > 0 ? Math.Max(now, nextSend) + packetIntervalTicks : 0;
            }
            Thread.Sleep(150);
            Volatile.Write(ref stop, 1);
            receiver.Join(3000);
            if (receiverError is not null) throw new InvalidOperationException("probe receiver failed", receiverError);
            double senderSeconds = (Stopwatch.GetTimestamp() - startTicks) / (double)freq;
            double echoSeconds = firstRecv > 0 && lastRecv > firstRecv ? (lastRecv - firstRecv) / (double)freq : 0;
            double echoGoodput = echoSeconds > 0 ? receivedBytes * 8.0 / echoSeconds / 1e6 : 0;
            double offeredMbps = senderSeconds > 0 ? sent * (double)floodSize * 8.0 / senderSeconds / 1e6 : 0;
            floodReport = new
            {
                seconds = floodSeconds,
                floodSize,
                sentPackets = sent,
                echoPackets = receivedPackets,
                echoBytes = receivedBytes,
                offeredPayloadMbps = offeredMbps,
                echoGoodputMbps = echoGoodput,
                echoLossFraction = sent > 0 ? (sent - receivedPackets) / (double)sent : 0,
                receiverError = receiverError?.Message,
            };
        }

        var report = new
        {
            kind = "lingran-fair-probe",
            version = 1,
            timestampUtc = DateTimeOffset.UtcNow.ToString("O"),
            target = ArgUtil.FormatEndpoint(target),
            ping = new
            {
                sent = count,
                received = receivedPings,
                lossFraction = (count - receivedPings) / (double)count,
                size,
                timeoutMs,
                rttMs = sortedRtts.Length == 0 ? null : new
                {
                    min = sortedRtts[0],
                    mean = meanRtt,
                    p50 = ArgUtil.Percentile(sortedRtts, 0.50),
                    p95 = ArgUtil.Percentile(sortedRtts, 0.95),
                    p99 = ArgUtil.Percentile(sortedRtts, 0.99),
                    max = sortedRtts[^1],
                },
            },
            flood = floodReport,
            processCpuSeconds = Process.GetCurrentProcess().TotalProcessorTime.TotalSeconds,
            arguments = Environment.GetCommandLineArgs(),
        };
        string json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
        if (outPath is not null)
        {
            string fullPath = Path.GetFullPath(outPath);
            string? directory = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
            File.WriteAllText(fullPath, json);
        }
        Console.WriteLine("PROBE_RESULT target=" + ArgUtil.FormatEndpoint(target) + " sent=" + count + " received=" + receivedPings
            + (sortedRtts.Length == 0 ? "" : " rtt_mean_ms=" + meanRtt.ToString("F3", System.Globalization.CultureInfo.InvariantCulture))
            + (floodReport is null ? "" : " flood_echo_mbps=" + floodReportToString(floodReport)));
        Console.Out.Flush();
        return 0;
    }

    private static string floodReportToString(object report)
    {
        var property = report.GetType().GetProperty("echoGoodputMbps");
        return property?.GetValue(report) is double value ? value.ToString("F3", System.Globalization.CultureInfo.InvariantCulture) : "n/a";
    }
}
