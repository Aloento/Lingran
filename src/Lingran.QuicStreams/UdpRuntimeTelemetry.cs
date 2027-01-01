using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using Meziantou.Framework.MsQuic;
using Lingran.Entry;
using Lingran.Exit;

namespace Lingran.QuicStreams;

internal static class UdpRuntimeCounters
{
    internal static long ClientIngressReceived;
    internal static long ClientIngressDropped;
    internal static long ClientQueueDropped;
    internal static long ClientPoolFullDropped;
    internal static long ClientSendCalls;
    internal static long ServerIngressReceived;
    internal static long ServerIngressDropped;
    internal static long ServerQueueDropped;
    internal static long ServerPoolFullDropped;
    internal static long ServerExitReceived;
    internal static long ServerExitDropped;
    internal static long ServerTooLargeDropped;
}

/// <summary>
/// Opt-in, read-only runtime telemetry for UDP paths. When LINGRAN_UDP_TELEMETRY names a file, one JSON object
/// per interval is appended. The default (unset/blank) is completely inert: no thread is created, no file is
/// opened, and the hot paths only pay the same static counters already used by session statistics. Optional
/// LINGRAN_UDP_TELEMETRY_INTERVAL_MS is clamped to 100..5000 ms (default 500). Schema:
/// <c>lingran.udp-runtime-telemetry.v1</c>. Telemetry never changes admission, routing, queue bounds, or exits.
/// </summary>
internal static class UdpRuntimeTelemetry
{
    internal const string EnvironmentVariableName = "LINGRAN_UDP_TELEMETRY";
    internal const string IntervalEnvironmentVariableName = "LINGRAN_UDP_TELEMETRY_INTERVAL_MS";
    internal const string Schema = "lingran.udp-runtime-telemetry.v1";
    internal const int DefaultIntervalMs = 500;
    internal const int MinimumIntervalMs = 100;
    internal const int MaximumIntervalMs = 5000;
    private static readonly ConcurrentDictionary<long, Registration> s_registrations = new();
    private static long s_nextId;
    private static int s_started;
    private static int s_enabled;

    private sealed record Registration(WeakReference<MsQuicConnection> Connection, string Role);

    internal static long Register(MsQuicConnection connection, string role)
    {
        if (!EnsureStartedFromEnvironment()) return 0;
        long id = Interlocked.Increment(ref s_nextId);
        s_registrations[id] = new Registration(new WeakReference<MsQuicConnection>(connection), role);
        return id;
    }

    internal static void Unregister(long id)
    {
        if (id != 0) s_registrations.TryRemove(id, out _);
    }

    internal static string? ResolvePath(string? environmentValue)
    {
        if (string.IsNullOrWhiteSpace(environmentValue)) return null;
        return environmentValue.Trim();
    }

    internal static int ResolveIntervalMs(string? environmentValue)
    {
        if (string.IsNullOrWhiteSpace(environmentValue)) return DefaultIntervalMs;
        if (!int.TryParse(environmentValue.Trim(), out int parsed)) return DefaultIntervalMs;
        return Math.Clamp(parsed, MinimumIntervalMs, MaximumIntervalMs);
    }

    private static bool EnsureStartedFromEnvironment()
    {
        if (Interlocked.CompareExchange(ref s_started, 1, 0) != 0) return Volatile.Read(ref s_enabled) != 0;
        string? path = ResolvePath(Environment.GetEnvironmentVariable(EnvironmentVariableName));
        if (path is null) return false;
        int interval = ResolveIntervalMs(Environment.GetEnvironmentVariable(IntervalEnvironmentVariableName));
        if (!StartWriter(path, interval))
        {
            // An unusable path must never affect the proxy; leave telemetry disabled for this process.
            return false;
        }
        Volatile.Write(ref s_enabled, 1);
        return true;
    }

    private static bool StartWriter(string path, int intervalMs)
    {
        try
        {
            string fullPath = Path.GetFullPath(path);
            string? directory = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
            // Open before starting the thread so an invalid/unwritable path fails closed (inert) immediately.
            using var probe = new FileStream(fullPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
            var thread = new Thread(() => WriterLoop(fullPath, intervalMs))
            {
                IsBackground = true,
                Name = "lingran-udp-telemetry",
            };
            thread.Start();
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static void WriterLoop(string path, int intervalMs)
    {
        try
        {
            using var writer = new StreamWriter(new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) { AutoFlush = true };
            var watch = Stopwatch.StartNew();
            while (true)
            {
                writer.WriteLine(CreateSampleJson(watch.ElapsedMilliseconds));
                Thread.Sleep(intervalMs);
            }
        }
        catch (Exception)
        {
            // Telemetry is diagnostic only; never terminate or fault the product process.
        }
    }

    /// <summary>Builds one sample from current counters, process memory, and live MsQuic connection statistics.</summary>
    internal static string CreateSampleJson(long elapsedMs = 0)
    {
        using Process process = Process.GetCurrentProcess();
        try { process.Refresh(); } catch (Exception) { }
        var connections = new List<object>();
        foreach (KeyValuePair<long, Registration> entry in s_registrations)
        {
            if (!entry.Value.Connection.TryGetTarget(out MsQuicConnection? connection))
            {
                s_registrations.TryRemove(entry.Key, out _);
                continue;
            }
            try
            {
                MsQuicConnectionStatistics s = connection.GetStatistics();
                connections.Add(new
                {
                    id = entry.Key,
                    role = entry.Value.Role,
                    smoothedRttUs = (long)s.SmoothedRoundTripTime.TotalMicroseconds,
                    minRttUs = (long)s.MinRoundTripTime.TotalMicroseconds,
                    maxRttUs = (long)s.MaxRoundTripTime.TotalMicroseconds,
                    rttVariationUs = (long)s.RoundTripTimeVariation.TotalMicroseconds,
                    pathMtu = s.PathMtu,
                    bytesSent = s.BytesSent,
                    packetsSent = s.PacketsSent,
                    streamBytesSent = s.StreamBytesSent,
                    bytesReceived = s.BytesReceived,
                    packetsReceived = s.PacketsReceived,
                    streamBytesReceived = s.StreamBytesReceived,
                    packetsLost = s.PacketsLost,
                    packetsDropped = s.PacketsDropped,
                    congestionEvents = s.CongestionEvents,
                    congestionWindowBytes = s.CongestionWindow,
                });
            }
            catch (Exception)
            {
                // Connection may close between the weak reference lookup and GetStatistics; skip that sample.
            }
        }
        var sample = new
        {
            schema = Schema,
            tsUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            pid = Environment.ProcessId,
            tMs = elapsedMs,
            process = new
            {
                rssBytes = ReadRssBytes(process),
                workingSetBytes = SafeWorkingSet(process),
                privateBytes = SafePrivateBytes(process),
                allocatedBytes = GC.GetTotalAllocatedBytes(precise: false),
                heapBytes = GC.GetTotalMemory(forceFullCollection: false),
                gen0Collections = GC.CollectionCount(0),
                gen1Collections = GC.CollectionCount(1),
                gen2Collections = GC.CollectionCount(2),
                cpuMs = SafeCpuMs(process),
            },
            entryRelay = new
            {
                associationsStarted = Interlocked.Read(ref UdpRelayTelemetryCounters.AssociationsStarted),
                associationsActive = Interlocked.Read(ref UdpRelayTelemetryCounters.AssociationsActive),
                relaysClosed = Interlocked.Read(ref UdpRelayTelemetryCounters.RelaysClosed),
                datagramsFromClient = Interlocked.Read(ref UdpRelayTelemetryCounters.DatagramsFromClient),
                bytesFromClient = Interlocked.Read(ref UdpRelayTelemetryCounters.BytesFromClient),
                datagramsToClient = Interlocked.Read(ref UdpRelayTelemetryCounters.DatagramsToClient),
                bytesToClient = Interlocked.Read(ref UdpRelayTelemetryCounters.BytesToClient),
                sourceRejected = Interlocked.Read(ref UdpRelayTelemetryCounters.SourceRejected),
                malformedDropped = Interlocked.Read(ref UdpRelayTelemetryCounters.MalformedDropped),
                oversizeDropped = Interlocked.Read(ref UdpRelayTelemetryCounters.OversizeDropped),
                headerCacheHits = Interlocked.Read(ref UdpRelayTelemetryCounters.HeaderCacheHits),
                headerCacheMisses = Interlocked.Read(ref UdpRelayTelemetryCounters.HeaderCacheMisses),
                flowDispatches = Interlocked.Read(ref UdpRelayTelemetryCounters.FlowDispatches),
                flowFailures = Interlocked.Read(ref UdpRelayTelemetryCounters.FlowFailures),
                recvErrors = Interlocked.Read(ref UdpRelayTelemetryCounters.RecvErrors),
                sendErrors = Interlocked.Read(ref UdpRelayTelemetryCounters.SendErrors),
                linuxBatchAssociations = Interlocked.Read(ref UdpRelayTelemetryCounters.LinuxBatchAssociations),
                linuxBatchActive = Interlocked.Read(ref UdpRelayTelemetryCounters.LinuxBatchActive),
                linuxBatchRecvCalls = Interlocked.Read(ref UdpRelayTelemetryCounters.LinuxBatchRecvCalls),
                linuxBatchRecvDatagrams = Interlocked.Read(ref UdpRelayTelemetryCounters.LinuxBatchRecvDatagrams),
                linuxBatchRecvTimeouts = Interlocked.Read(ref UdpRelayTelemetryCounters.LinuxBatchRecvTimeouts),
                linuxBatchSendCalls = Interlocked.Read(ref UdpRelayTelemetryCounters.LinuxBatchSendCalls),
                linuxBatchSendDatagrams = Interlocked.Read(ref UdpRelayTelemetryCounters.LinuxBatchSendDatagrams),
                linuxBatchSendBackpressureTimeouts = Interlocked.Read(ref UdpRelayTelemetryCounters.LinuxBatchSendBackpressureTimeouts),
                linuxBatchFallbacks = Interlocked.Read(ref UdpRelayTelemetryCounters.LinuxBatchFallbacks),
                rawCleanupTimeouts = Interlocked.Read(ref UdpRelayTelemetryCounters.RawCleanupTimeouts),
                linuxBatchAbandoned = Interlocked.Read(ref UdpRelayTelemetryCounters.LinuxBatchAbandoned),
            },
            exitSockets = new
            {
                active = Interlocked.Read(ref UdpExitTelemetryCounters.ActiveConnections),
                started = Interlocked.Read(ref UdpExitTelemetryCounters.ConnectionsStarted),
                sendCalls = Interlocked.Read(ref UdpExitTelemetryCounters.SendCalls),
                sendBytes = Interlocked.Read(ref UdpExitTelemetryCounters.SendBytes),
                sendSyncCompleted = Interlocked.Read(ref UdpExitTelemetryCounters.SendSyncCompleted),
                sendAsyncFallbacks = Interlocked.Read(ref UdpExitTelemetryCounters.SendAsyncFallbacks),
                sendErrors = Interlocked.Read(ref UdpExitTelemetryCounters.SendErrors),
                sendCanceled = Interlocked.Read(ref UdpExitTelemetryCounters.SendCanceled),
                receiveCalls = Interlocked.Read(ref UdpExitTelemetryCounters.ReceiveCalls),
                receiveBytes = Interlocked.Read(ref UdpExitTelemetryCounters.ReceiveBytes),
                receiveOversized = Interlocked.Read(ref UdpExitTelemetryCounters.ReceiveOversized),
                linuxBatchReceivers = Interlocked.Read(ref UdpExitTelemetryCounters.LinuxBatchReceivers),
                linuxBatchRecvmmsgCalls = Interlocked.Read(ref UdpExitTelemetryCounters.LinuxBatchRecvmmsgCalls),
                linuxBatchDatagrams = Interlocked.Read(ref UdpExitTelemetryCounters.LinuxBatchDatagrams),
                linuxBatchFallbacks = Interlocked.Read(ref UdpExitTelemetryCounters.LinuxBatchFallbacks),
            },
            quicStreamUdp = new
            {
                clientIngressReceived = Interlocked.Read(ref UdpRuntimeCounters.ClientIngressReceived),
                clientIngressDropped = Interlocked.Read(ref UdpRuntimeCounters.ClientIngressDropped),
                clientQueueDropped = Interlocked.Read(ref UdpRuntimeCounters.ClientQueueDropped),
                clientPoolFullDropped = Interlocked.Read(ref UdpRuntimeCounters.ClientPoolFullDropped),
                clientSendCalls = Interlocked.Read(ref UdpRuntimeCounters.ClientSendCalls),
                serverIngressReceived = Interlocked.Read(ref UdpRuntimeCounters.ServerIngressReceived),
                serverIngressDropped = Interlocked.Read(ref UdpRuntimeCounters.ServerIngressDropped),
                serverQueueDropped = Interlocked.Read(ref UdpRuntimeCounters.ServerQueueDropped),
                serverPoolFullDropped = Interlocked.Read(ref UdpRuntimeCounters.ServerPoolFullDropped),
                serverExitReceived = Interlocked.Read(ref UdpRuntimeCounters.ServerExitReceived),
                serverExitDropped = Interlocked.Read(ref UdpRuntimeCounters.ServerExitDropped),
                serverTooLargeDropped = Interlocked.Read(ref UdpRuntimeCounters.ServerTooLargeDropped),
            },
            connections = connections.ToArray(),
        };
        return JsonSerializer.Serialize(sample);
    }

    /// <summary>Appends one sample; used by the writer thread and deterministic tests.</summary>
    internal static void AppendSample(string path)
    {
        string fullPath = Path.GetFullPath(path);
        string? directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.AppendAllText(fullPath, CreateSampleJson() + Environment.NewLine);
    }

    private static long ReadRssBytes(Process process)
    {
        try
        {
            if (OperatingSystem.IsLinux())
            {
                string[] fields = File.ReadAllText("/proc/self/statm").Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length >= 2 && long.TryParse(fields[1], out long residentPages))
                    return residentPages * Environment.SystemPageSize;
            }
        }
        catch (Exception)
        {
        }
        return SafeWorkingSet(process);
    }

    private static long SafeWorkingSet(Process process)
    {
        try { return process.WorkingSet64; } catch (Exception) { return 0; }
    }

    private static long SafePrivateBytes(Process process)
    {
        try { return process.PrivateMemorySize64; } catch (Exception) { return 0; }
    }

    private static double SafeCpuMs(Process process)
    {
        try { return process.TotalProcessorTime.TotalMilliseconds; } catch (Exception) { return 0; }
    }
}
