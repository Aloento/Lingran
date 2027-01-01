using System.Diagnostics;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Blackbox.Tests;

internal static class StreamIo
{
    public static byte[] RandomBytes(int length, int seed)
    {
        byte[] bytes = new byte[length];
        new Random(seed).NextBytes(bytes);
        return bytes;
    }

    public static int[] Chunks(int total, int seed, int maxChunk, bool includeTinyWrites = true)
    {
        var random = new Random(seed);
        var chunks = new List<int>();
        int remaining = total;
        if (includeTinyWrites && remaining > 0)
        {
            int one = Math.Min(1, remaining);
            chunks.Add(one);
            remaining -= one;
        }
        if (includeTinyWrites && remaining > 0)
        {
            int hello = Math.Min(180, remaining);
            chunks.Add(hello);
            remaining -= hello;
        }
        int index = 0;
        while (remaining > 0)
        {
            int limit = Math.Min(maxChunk, remaining);
            int next = random.Next(1, limit + 1);
            if (index % 9 == 4 && limit >= 512) next = Math.Min(limit, 4096);
            chunks.Add(next);
            remaining -= next;
            index++;
        }
        return chunks.ToArray();
    }

    public static async Task WriteChunksAsync(Stream stream, byte[] payload, int[] chunks, TimeSpan timeout, bool flushAfterEach = false)
    {
        using var cts = new CancellationTokenSource(timeout);
        int offset = 0;
        foreach (int count in chunks)
        {
            if (count <= 0) continue;
            try
            {
                await stream.WriteAsync(payload.AsMemory(offset, count), cts.Token);
                if (flushAfterEach) await stream.FlushAsync(cts.Token);
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested)
            {
                throw new Xunit.Sdk.XunitException($"Write timed out after {timeout.TotalMilliseconds:0} ms at offset {offset}.");
            }
            offset += count;
        }
        if (offset != payload.Length)
        {
            throw new InvalidOperationException($"Chunk schedule covered {offset} of {payload.Length} bytes.");
        }
    }

    public static async Task<byte[]> ReadExactlyAsync(Stream stream, int count, TimeSpan timeout)
    {
        byte[] result = new byte[count];
        int read = 0;
        using var cts = new CancellationTokenSource(timeout);
        try
        {
            while (read < count)
            {
                int n = await stream.ReadAsync(result.AsMemory(read, count - read), cts.Token);
                if (n == 0)
                {
                    throw new Xunit.Sdk.XunitException($"Premature EOF after {read} of {count} bytes.");
                }
                if (n < 0 || n > count - read)
                {
                    throw new Xunit.Sdk.XunitException($"Invalid ReadAsync return value {n} at offset {read} of {count}.");
                }
                read += n;
            }
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
            throw new Xunit.Sdk.XunitException($"Read timed out after {timeout.TotalMilliseconds:0} ms at {read} of {count} bytes.");
        }
        return result;
    }

    public static async Task<int> ReadEofAsync(Stream stream, TimeSpan timeout)
    {
        byte[] probe = new byte[1];
        using var cts = new CancellationTokenSource(timeout);
        try
        {
            return await stream.ReadAsync(probe.AsMemory(), cts.Token);
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
            throw new Xunit.Sdk.XunitException($"Expected EOF within {timeout.TotalMilliseconds:0} ms but ReadAsync is still pending.");
        }
    }

    public static async Task<byte[]> ReadToEofAsync(Stream stream, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        var collected = new MemoryStream();
        byte[] buffer = new byte[4096];
        try
        {
            while (true)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(), cts.Token);
                if (n == 0) break;
                collected.Write(buffer, 0, n);
            }
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
            throw new Xunit.Sdk.XunitException($"Read to EOF timed out after {timeout.TotalMilliseconds:0} ms with {collected.Length} bytes received.");
        }
        return collected.ToArray();
    }

    public static void AssertBytesEqual(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string context)
    {
        if (expected.Length != actual.Length)
        {
            throw new Xunit.Sdk.XunitException($"{context}: length mismatch, expected {expected.Length}, actual {actual.Length}.");
        }
        for (int i = 0; i < expected.Length; i++)
        {
            if (expected[i] != actual[i])
            {
                throw new Xunit.Sdk.XunitException($"{context}: byte mismatch at offset {i}, expected 0x{expected[i]:X2}, actual 0x{actual[i]:X2}.");
            }
        }
    }

    public static async Task<bool> CompletesWithinAsync(Task task, TimeSpan timeout)
    {
        try
        {
            await task.WaitAsync(timeout);
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    public static async Task<bool> FinishesWithinAsync(Task task, TimeSpan timeout)
    {
        try
        {
            await task.WaitAsync(timeout);
            return true;
        }
        catch (TimeoutException) when (!task.IsCompleted)
        {
            // Only the WaitAsync timeout path means the task did not finish; a task that itself faulted with
            // TimeoutException (e.g. handshake timeout) completed normally and is reported as finished.
            return false;
        }
        catch (Exception)
        {
            return true;
        }
    }

    public static async Task WaitForAsync(Task task, TimeSpan timeout, string what)
    {
        var stopwatch = Stopwatch.StartNew();
        while (!task.IsCompleted)
        {
            if (stopwatch.Elapsed > timeout)
            {
                throw new Xunit.Sdk.XunitException($"Timed out after {timeout.TotalMilliseconds:0} ms waiting for {what}.");
            }
            await Task.Delay(10);
        }
    }
}
