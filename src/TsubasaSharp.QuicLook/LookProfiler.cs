using System.Diagnostics;

namespace TsubasaSharp.QuicLook;

// TEMPORARY M5 profiling instrumentation (env TSUBASHARP_QUICLOOK_PROFILE=1); remove before final commits.
internal static class LookProfiler
{
    internal static readonly bool Enabled = Environment.GetEnvironmentVariable("TSUBASHARP_QUICLOOK_PROFILE") == "1";
    private static long _start = Stopwatch.GetTimestamp();
    private static long _recvCount, _handleTicks, _flushTicks, _sendCount, _sendTicks, _sendBytes, _ackOnly, _dataPackets, _dataBytes, _pto, _acked, _loss, _recvAlloc, _handleAlloc, _flushAlloc, _timerFlushCount, _timerFlushTicks;
    internal static void Receive(long handleTicks, long flushTicks, long alloc, long handleAlloc, long flushAlloc)
    {
        Interlocked.Increment(ref _recvCount);
        Interlocked.Add(ref _handleTicks, handleTicks); Interlocked.Add(ref _flushTicks, flushTicks);
        Interlocked.Add(ref _recvAlloc, alloc); Interlocked.Add(ref _handleAlloc, handleAlloc); Interlocked.Add(ref _flushAlloc, flushAlloc);
    }
    internal static void Send(int bytes, long ticks) { Interlocked.Increment(ref _sendCount); Interlocked.Add(ref _sendTicks, ticks); Interlocked.Add(ref _sendBytes, bytes); }
    internal static void AckOnly() => Interlocked.Increment(ref _ackOnly);
    internal static void DataPacket(int bytes) { Interlocked.Increment(ref _dataPackets); Interlocked.Add(ref _dataBytes, bytes); }
    internal static void Pto() => Interlocked.Increment(ref _pto);
    internal static void Acked() => Interlocked.Increment(ref _acked);
    internal static void Loss() => Interlocked.Increment(ref _loss);
    internal static void TimerFlush(long ticks) { Interlocked.Increment(ref _timerFlushCount); Interlocked.Add(ref _timerFlushTicks, ticks); }
    internal static void Print(string extra)
    {
        if (!Enabled) return;
        long now = Stopwatch.GetTimestamp();
        double elapsed = (now - _start) / (double)Stopwatch.Frequency;
        if (elapsed < 1.0) return;
        _start = now;
        double f = 1000.0 / Stopwatch.Frequency;
        string line = "PROF dt=" + elapsed.ToString("F2") + " recv=" + Interlocked.Exchange(ref _recvCount, 0) + " handleMs=" + (Interlocked.Exchange(ref _handleTicks, 0) * f).ToString("F1") + " flushMs=" + (Interlocked.Exchange(ref _flushTicks, 0) * f).ToString("F1") + " timerFlushMs=" + (Interlocked.Exchange(ref _timerFlushTicks, 0) * f).ToString("F1") + " send=" + Interlocked.Exchange(ref _sendCount, 0) + " sendMs=" + (Interlocked.Exchange(ref _sendTicks, 0) * f).ToString("F1") + " sendMB=" + (Interlocked.Exchange(ref _sendBytes, 0) / 1048576.0).ToString("F1") + " ackOnly=" + Interlocked.Exchange(ref _ackOnly, 0) + " data=" + Interlocked.Exchange(ref _dataPackets, 0) + " dataMB=" + (Interlocked.Exchange(ref _dataBytes, 0) / 1048576.0).ToString("F1") + " acked=" + Interlocked.Exchange(ref _acked, 0) + " pto=" + Interlocked.Exchange(ref _pto, 0) + " loss=" + Interlocked.Exchange(ref _loss, 0) + " handleAllocMB=" + (Interlocked.Exchange(ref _handleAlloc, 0) / 1048576.0).ToString("F1") + " flushAllocMB=" + (Interlocked.Exchange(ref _flushAlloc, 0) / 1048576.0).ToString("F1") + " " + extra;
        Console.Error.WriteLine(line);
    }
}
