namespace Lingran.TlsTcp;

/// <summary>
/// Read-only pass-through wrapper that retains at most a fixed number of already-read bytes. The TLS-TCP engine
/// uses it while probing an in-TLS admission frame: when the credential or frame is rejected, exactly the bytes
/// consumed for that decision are replayed to the real cover listener and the rest of the stream is relayed live.
/// The bound is the bundle preamble plus the largest legal StreamCore admission frame, so a probe cannot make the
/// server buffer unbounded data.
/// </summary>
internal sealed class TlsTcpRecordingReadStream : Stream
{
    private readonly Stream _inner;
    private readonly MemoryStream _recorded;
    private readonly int _maxRecordedBytes;

    public TlsTcpRecordingReadStream(Stream inner, int maxRecordedBytes, ReadOnlySpan<byte> initialBytes = default)
    {
        ArgumentNullException.ThrowIfNull(inner);
        if (maxRecordedBytes < 0) throw new ArgumentOutOfRangeException(nameof(maxRecordedBytes));
        _inner = inner;
        _maxRecordedBytes = maxRecordedBytes;
        _recorded = new MemoryStream(Math.Min(Math.Max(maxRecordedBytes, 8), 128));
        if (!initialBytes.IsEmpty)
        {
            int take = Math.Min(initialBytes.Length, maxRecordedBytes);
            _recorded.Write(initialBytes[..take]);
        }
    }

    /// <summary>Copy of every byte read through this wrapper (bounded by the constructor limit).</summary>
    public byte[] GetRecordedBytes() => _recorded.ToArray();

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => _inner.CanWrite;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int read = await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        if (read > 0)
        {
            int remaining = _maxRecordedBytes - (int)_recorded.Length;
            if (remaining > 0) _recorded.Write(buffer.Span[..Math.Min(read, remaining)]);
        }
        return read;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count)
        => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
    public override void Write(ReadOnlySpan<byte> buffer) => _inner.Write(buffer);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        => _inner.WriteAsync(buffer, cancellationToken);
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => _inner.WriteAsync(buffer, offset, count, cancellationToken);
    public override void Flush() => _inner.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    protected override void Dispose(bool disposing) { /* the TLS-TCP engine owns the inner stream */ base.Dispose(disposing); }
    public override ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
