using Meziantou.Framework.MsQuic;

namespace Lingran.MsQuic.Tests;

/// <summary>
/// Unit coverage for the pooled receive segments of the vendored binding. The buffer is internal to
/// Meziantou.Framework.MsQuic and reachable here through InternalsVisibleTo; no native MsQuic runtime
/// is required.
/// </summary>
public sealed class MsQuicReceiveBufferPoolingTests
{
    private static byte[] Pattern(int length, int seed)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++) data[i] = (byte)((i * 37 + seed) % 251);
        return data;
    }

    [Fact]
    public void Append_and_read_preserve_bytes_across_pooled_segment_boundaries()
    {
        var buffer = new MsQuicReceiveBuffer();
        byte[] source = Pattern(300_000, 11);
        int[] chunkSizes = [1, 17, 4095, 4096, 5000, 65_535, 65_536, 70_000, 100_000];
        int written = 0;
        int chunkIndex = 0;
        var reader = new Random(1234);
        byte[] assembled = new byte[source.Length];
        int assembledLength = 0;
        while (written < source.Length)
        {
            int chunk = Math.Min(chunkSizes[chunkIndex++ % chunkSizes.Length], source.Length - written);
            buffer.Append(source.AsSpan(written, chunk));
            written += chunk;
            Assert.Equal(written - assembledLength, buffer.Count);
            Assert.True(buffer.AllocatedBytes <= buffer.Count + 2L * MsQuicReceiveBuffer.MaxSegmentSize,
                "Pooled segments must stay bounded by the buffered bytes plus two segments.");

            if (chunkIndex % 3 == 0)
            {
                int toRead = reader.Next(1, 80_000);
                byte[] destination = new byte[toRead];
                int read = buffer.Read(destination);
                Assert.InRange(read, 1, toRead);
                destination.AsSpan(0, read).CopyTo(assembled.AsSpan(assembledLength));
                assembledLength += read;
                Assert.Equal(written - assembledLength, buffer.Count);
            }
        }

        while (assembledLength < source.Length)
        {
            byte[] destination = new byte[Math.Min(70_000, source.Length - assembledLength)];
            int read = buffer.Read(destination);
            Assert.True(read > 0);
            destination.AsSpan(0, read).CopyTo(assembled.AsSpan(assembledLength));
            assembledLength += read;
        }

        Assert.Equal(source, assembled);
        Assert.Equal(0, buffer.Count);
        Assert.Equal(0, buffer.AllocatedBytes);
        Assert.Equal(0, buffer.Read(new byte[16]));
    }

    [Fact]
    public void Repeated_append_read_cycles_reuse_pooled_segments_without_managed_allocations()
    {
        var buffer = new MsQuicReceiveBuffer();
        byte[] source = Pattern(1024 * 1024, 23);
        byte[] destination = new byte[64 * 1024];

        static void RunCycle(MsQuicReceiveBuffer target, ReadOnlySpan<byte> data, Span<byte> sink)
        {
            const int chunk = 20_000;
            for (int offset = 0; offset < data.Length; offset += chunk)
            {
                target.Append(data.Slice(offset, Math.Min(chunk, data.Length - offset)));
                int readTotal = 0;
                while (readTotal < target.Count)
                {
                    int read = target.Read(sink[..Math.Min(sink.Length, target.Count)]);
                    if (read == 0) throw new InvalidOperationException("The buffer did not return buffered bytes.");
                    readTotal += read;
                }
            }
        }

        // Warm the shared pool and the internal segment queue once so the second cycle measures reuse.
        RunCycle(buffer, source, destination);
        Assert.Equal(0, buffer.Count);
        Assert.Equal(0, buffer.AllocatedBytes);

        long before = GC.GetAllocatedBytesForCurrentThread();
        RunCycle(buffer, source, destination);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.Equal(0, buffer.Count);
        Assert.Equal(0, buffer.AllocatedBytes);
        Assert.True(allocated < 8 * 1024,
            $"A 1 MiB append/read cycle through pooled segments allocated {allocated} managed bytes on the calling thread.");
    }

    [Fact]
    public void Clear_returns_pooled_segments_and_resets_the_buffer_for_reuse()
    {
        var buffer = new MsQuicReceiveBuffer();
        buffer.Append(Pattern(200_000, 41));
        buffer.Read(new byte[12_345]);
        Assert.True(buffer.Count > 0);
        Assert.True(buffer.AllocatedBytes > 0);

        buffer.Clear();

        Assert.Equal(0, buffer.Count);
        Assert.Equal(0, buffer.AllocatedBytes);
        Assert.Equal(0, buffer.Read(new byte[64]));

        byte[] again = Pattern(90_000, 57);
        buffer.Append(again);
        byte[] destination = new byte[again.Length];
        int read = buffer.Read(destination);
        Assert.Equal(again.Length, read);
        Assert.Equal(again, destination);
        Assert.Equal(0, buffer.Count);
        Assert.Equal(0, buffer.AllocatedBytes);
    }

    [Fact]
    public void Large_append_is_split_into_segments_no_larger_than_the_maximum()
    {
        var buffer = new MsQuicReceiveBuffer();
        byte[] source = Pattern(200_000, 5);
        buffer.Append(source);

        Assert.Equal(source.Length, buffer.Count);
        Assert.True(buffer.AllocatedBytes >= source.Length);
        Assert.True(buffer.AllocatedBytes <= source.Length + 2L * MsQuicReceiveBuffer.MaxSegmentSize);

        byte[] destination = new byte[source.Length];
        Assert.Equal(source.Length, buffer.Read(destination));
        Assert.Equal(source, destination);
        Assert.Equal(0, buffer.AllocatedBytes);
    }
}
