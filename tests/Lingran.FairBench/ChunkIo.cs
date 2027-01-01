using System.Diagnostics;
using System.Security.Cryptography;

namespace Lingran.FairBench;

/// <summary>Deterministic byte stream independent of Fill() call boundaries.</summary>
public sealed class PayloadGenerator
{
    private ulong _state;
    private ulong _word;
    private int _wordRemaining;

    public PayloadGenerator(ulong seed) { _state = seed; }

    public void Fill(Span<byte> destination)
    {
        while (destination.Length > 0)
        {
            if (_wordRemaining == 0)
            {
                _word = NextWord();
                _wordRemaining = 8;
            }
            int take = Math.Min(destination.Length, _wordRemaining);
            for (int i = 0; i < take; i++) destination[i] = (byte)(_word >> (8 * i));
            _word >>= 8 * take;
            _wordRemaining -= take;
            destination = destination[take..];
        }
    }

    private ulong NextWord()
    {
        _state += 0x9E3779B97F4A7C15UL;
        ulong z = _state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
        return z ^ (z >> 31);
    }
}

public sealed record UploadResult(byte[] ExpectedHash, long FirstMeasuredSubmitTicks, long LastMeasuredSubmitTicks);
public sealed record ReceiveResult(long BytesReceived, byte[] Hash, int ChunksCompleted);
public sealed record LatencySummary(double MinMs, double MeanMs, double P50Ms, double P95Ms, double P99Ms, double MaxMs, int Samples);

public static class ChunkIo
{
    public static byte[] ComputeExpectedHash(ulong seed, long totalBytes, int bufferBytes = 1 << 20)
    {
        var generator = new PayloadGenerator(seed);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[bufferBytes];
        long remaining = totalBytes;
        while (remaining > 0)
        {
            int n = (int)Math.Min(buffer.Length, remaining);
            generator.Fill(buffer.AsSpan(0, n));
            sha.AppendData(buffer, 0, n);
            remaining -= n;
        }
        return sha.GetHashAndReset();
    }

    public static async Task<UploadResult> UploadAsync(Stream stream, RunState state, ulong seed, CancellationToken cancellationToken = default)
    {
        int chunkBytes = checked((int)state.ChunkBytes);
        int chunkCount = state.ChunkCount;
        int warmupChunks = state.WarmupChunks;
        byte[] buffer = new byte[chunkBytes];
        var generator = new PayloadGenerator(seed);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long firstTick = 0, lastTick = 0;
        try
        {
            for (int i = 0; i < chunkCount; i++)
            {
                generator.Fill(buffer);
                sha.AppendData(buffer, 0, chunkBytes);
                if (i >= warmupChunks)
                {
                    long tick = Stopwatch.GetTimestamp();
                    state.SetSubmitTick(i, tick);
                    if (firstTick == 0) firstTick = tick;
                    lastTick = tick;
                }
                await stream.WriteAsync(buffer.AsMemory(0, chunkBytes), cancellationToken).ConfigureAwait(false);
            }
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            state.SetError(4);
            state.SetDone();
            throw;
        }
        byte[] expectedHash = sha.GetHashAndReset();
        state.SetExpectedHash(expectedHash);
        return new UploadResult(expectedHash, firstTick, lastTick);
    }

    public static async Task<ReceiveResult> ReceiveAsync(Stream stream, RunState state, Action? onWarmupBoundary = null, Action? onCompleted = null, CancellationToken cancellationToken = default)
    {
        int chunkBytes = checked((int)state.ChunkBytes);
        int chunkCount = state.ChunkCount;
        int warmupChunks = state.WarmupChunks;
        long total = state.TotalBytes;
        byte[] buffer = new byte[chunkBytes];
        long received = 0;
        long nextBoundary = chunkBytes;
        int nextChunk = 0;
        long lastCompletionTick = 0;
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        try
        {
            while (received < total)
            {
                int want = (int)Math.Min(chunkBytes, total - received);
                int n = await stream.ReadAsync(buffer.AsMemory(0, want), cancellationToken).ConfigureAwait(false);
                if (n <= 0) break;
                long tick = Stopwatch.GetTimestamp();
                sha.AppendData(buffer, 0, n);
                received += n;
                while (received >= nextBoundary && nextChunk < chunkCount)
                {
                    state.SetCompletionTick(nextChunk, tick);
                    if (nextChunk == chunkCount - 1) lastCompletionTick = tick;
                    if (nextChunk == warmupChunks - 1)
                    {
                        state.SetWarmupDone(tick);
                        onWarmupBoundary?.Invoke();
                    }
                    nextBoundary += chunkBytes;
                    nextChunk++;
                }
            }
        }
        catch
        {
            state.SetError(5);
            state.SetDone();
            onCompleted?.Invoke();
            throw;
        }
        byte[] hash = sha.GetHashAndReset();
        state.SetBytesReceived(received);
        state.SetHash(hash);
        if (received == total && nextChunk == chunkCount)
        {
            state.SetWindowEndTicks(lastCompletionTick);
        }
        else
        {
            state.SetError(1);
        }
        state.SetDone();
        onCompleted?.Invoke();
        return new ReceiveResult(received, hash, nextChunk);
    }

    /// <summary>Per-chunk completion minus submission latency, in milliseconds, over measured chunks only.</summary>
    public static LatencySummary MeasureLatency(RunState state)
    {
        int first = state.WarmupChunks;
        int count = state.ChunkCount - first;
        double[] latencies = new double[count];
        long freq = Stopwatch.Frequency;
        for (int i = 0; i < count; i++)
        {
            int index = first + i;
            long submit = state.GetSubmitTick(index);
            long complete = state.GetCompletionTick(index);
            if (submit <= 0 || complete <= 0) throw new InvalidOperationException("missing chunk timestamp at index " + index);
            latencies[i] = (complete - submit) * 1000.0 / freq;
        }
        Array.Sort(latencies);
        double mean = 0;
        foreach (double value in latencies) mean += value;
        mean /= latencies.Length;
        return new LatencySummary(
            MinMs: latencies[0],
            MeanMs: mean,
            P50Ms: ArgUtil.Percentile(latencies, 0.50),
            P95Ms: ArgUtil.Percentile(latencies, 0.95),
            P99Ms: ArgUtil.Percentile(latencies, 0.99),
            MaxMs: latencies[^1],
            Samples: latencies.Length);
    }
}
