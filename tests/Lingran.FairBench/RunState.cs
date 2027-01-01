using System.IO.MemoryMappedFiles;

namespace Lingran.FairBench;

/// <summary>
/// Cross-process measurement state in a file-backed memory-mapped file. The generator writes per-chunk submission
/// ticks (QPC, monotonic and shared across processes on this host); the receiver writes completion ticks,
/// received bytes, SHA-256 and completion flags. Layout is documented in README.md.
/// </summary>
public sealed class RunState : IDisposable
{
    public const int HeaderBytes = 256;
    private static readonly byte[] Magic = "LFBENCH2"u8.ToArray();

    private const int OffMagic = 0;
    private const int OffTotalBytes = 8;
    private const int OffWarmupBytes = 16;
    private const int OffChunkBytes = 24;
    private const int OffChunkCount = 32;
    private const int OffBytesReceived = 40;
    private const int OffWarmupDone = 48;
    private const int OffDone = 52;
    private const int OffError = 56;
    private const int OffHash = 64;
    private const int OffExpectedHash = 96;
    private const int OffWindowStartTicks = 128;
    private const int OffWindowEndTicks = 136;

    private readonly MemoryMappedFile _mmf;
    private readonly MemoryMappedViewAccessor _view;

    public string Name { get; }
    public long TotalBytes { get; }
    public long WarmupBytes { get; }
    public long ChunkBytes { get; }
    public int ChunkCount { get; }
    public int WarmupChunks => (int)(WarmupBytes / ChunkBytes);

    private RunState(MemoryMappedFile mmf, MemoryMappedViewAccessor view, string name, long totalBytes, long warmupBytes, long chunkBytes, int chunkCount)
    {
        _mmf = mmf;
        _view = view;
        Name = name;
        TotalBytes = totalBytes;
        WarmupBytes = warmupBytes;
        ChunkBytes = chunkBytes;
        ChunkCount = chunkCount;
    }

    private static void ValidateShape(long totalBytes, long warmupBytes, long chunkBytes, out int chunkCount)
    {
        if (chunkBytes < 4096 || chunkBytes > (64L << 20) || chunkBytes % 8 != 0)
            throw new ArgumentException("chunk bytes must be a multiple of 8 in 4096..67108864");
        if (totalBytes <= 0 || totalBytes % chunkBytes != 0)
            throw new ArgumentException("total bytes must be positive and a multiple of the chunk size");
        if (warmupBytes < chunkBytes || warmupBytes >= totalBytes || warmupBytes % chunkBytes != 0)
            throw new ArgumentException("warmup bytes must be at least one chunk, below total bytes and a multiple of the chunk size");
        long count = totalBytes / chunkBytes;
        if (count > 16_000_000) throw new ArgumentException("chunk count is too large");
        chunkCount = (int)count;
    }

    private static long SizeFor(int chunkCount) => HeaderBytes + 16L * chunkCount;

    private long SubmitOffset(int index) => HeaderBytes + 8L * index;
    private long CompletionOffset(int index) => HeaderBytes + 8L * ChunkCount + 8L * index;

    public static RunState Create(string path, long totalBytes, long warmupBytes, long chunkBytes)
    {
        ValidateShape(totalBytes, warmupBytes, chunkBytes, out int chunkCount);
        long size = SizeFor(chunkCount);
        string fullPath = Path.GetFullPath(path);
        string? directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        var file = new FileStream(fullPath, FileMode.Create, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
        var mmf = MemoryMappedFile.CreateFromFile(file, mapName: null, capacity: size, access: MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, leaveOpen: false);
        var view = mmf.CreateViewAccessor(0, size, MemoryMappedFileAccess.ReadWrite);
        view.WriteArray(OffMagic, Magic, 0, Magic.Length);
        view.Write(OffTotalBytes, totalBytes);
        view.Write(OffWarmupBytes, warmupBytes);
        view.Write(OffChunkBytes, chunkBytes);
        view.Write(OffChunkCount, chunkCount);
        return new RunState(mmf, view, fullPath, totalBytes, warmupBytes, chunkBytes, chunkCount);
    }

    public static RunState Open(string path)
    {
        string fullPath = Path.GetFullPath(path);
        var file = new FileStream(fullPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
        var mmf = MemoryMappedFile.CreateFromFile(file, mapName: null, capacity: 0, access: MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, leaveOpen: false);
        try
        {
            var view = mmf.CreateViewAccessor();
            byte[] magic = new byte[Magic.Length];
            view.ReadArray(OffMagic, magic, 0, magic.Length);
            if (!magic.AsSpan().SequenceEqual(Magic))
                throw new InvalidOperationException("shared state magic mismatch");
            long total = view.ReadInt64(OffTotalBytes);
            long warmup = view.ReadInt64(OffWarmupBytes);
            long chunk = view.ReadInt64(OffChunkBytes);
            int count = view.ReadInt32(OffChunkCount);
            ValidateShape(total, warmup, chunk, out int expectedCount);
            if (count != expectedCount) throw new InvalidOperationException("shared state chunk count mismatch");
            return new RunState(mmf, view, fullPath, total, warmup, chunk, count);
        }
        catch
        {
            mmf.Dispose();
            throw;
        }
    }

    public void SetSubmitTick(int chunkIndex, long ticks) => _view.Write(SubmitOffset(chunkIndex), ticks);
    public long GetSubmitTick(int chunkIndex) => _view.ReadInt64(SubmitOffset(chunkIndex));
    public void SetCompletionTick(int chunkIndex, long ticks) => _view.Write(CompletionOffset(chunkIndex), ticks);
    public long GetCompletionTick(int chunkIndex) => _view.ReadInt64(CompletionOffset(chunkIndex));

    public long GetBytesReceived() => _view.ReadInt64(OffBytesReceived);
    public void SetBytesReceived(long value) => _view.Write(OffBytesReceived, value);

    public bool IsWarmupDone => _view.ReadInt32(OffWarmupDone) != 0;

    public void SetWarmupDone(long windowStartTicks)
    {
        _view.Write(OffWindowStartTicks, windowStartTicks);
        _view.Flush();
        _view.Write(OffWarmupDone, 1);
        _view.Flush();
    }

    public long GetWindowStartTicks() => _view.ReadInt64(OffWindowStartTicks);
    public void SetWindowEndTicks(long ticks) => _view.Write(OffWindowEndTicks, ticks);
    public long GetWindowEndTicks() => _view.ReadInt64(OffWindowEndTicks);

    public bool IsDone => _view.ReadInt32(OffDone) != 0;

    public void SetDone()
    {
        _view.Flush();
        _view.Write(OffDone, 1);
        _view.Flush();
    }

    public int GetError() => _view.ReadInt32(OffError);
    public void SetError(int code) => _view.Write(OffError, code);

    public void SetHash(ReadOnlySpan<byte> hash)
    {
        if (hash.Length != 32) throw new ArgumentException("SHA-256 must be 32 bytes");
        byte[] copy = hash.ToArray();
        _view.WriteArray(OffHash, copy, 0, 32);
    }

    public byte[] GetHash()
    {
        byte[] hash = new byte[32];
        _view.ReadArray(OffHash, hash, 0, 32);
        return hash;
    }

    public void SetExpectedHash(ReadOnlySpan<byte> hash)
    {
        if (hash.Length != 32) throw new ArgumentException("SHA-256 must be 32 bytes");
        byte[] copy = hash.ToArray();
        _view.WriteArray(OffExpectedHash, copy, 0, 32);
    }

    public byte[] GetExpectedHash()
    {
        byte[] hash = new byte[32];
        _view.ReadArray(OffExpectedHash, hash, 0, 32);
        return hash;
    }

    public void Dispose()
    {
        _view.Dispose();
        _mmf.Dispose();
    }
}
