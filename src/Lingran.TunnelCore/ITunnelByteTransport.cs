namespace Lingran.TunnelCore;

/// <summary>
/// Minimal carrier contract consumed by the shared tunnel session core. A carrier supplies one already-connected,
/// reliable, ordered bidirectional byte stream and owns its own reliability, flow control and congestion control.
/// It carries no FEC, HARQ, retransmission, pacing or acknowledgement layer above the byte stream.
/// </summary>
public interface ITunnelByteTransport : IAsyncDisposable
{
    /// <summary>The connected raw byte stream. The TLS layer wraps it and owns it after a successful handshake.</summary>
    Stream Stream { get; }

    /// <summary>Half-closes only the write side after all queued bytes, if the carrier supports it; otherwise flushes/completes writes.</summary>
    ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Adapts an existing reliable <see cref="Stream"/> plus optional half-close/dispose callbacks to
/// <see cref="ITunnelByteTransport"/>. The FastTCP adapter wraps its client stream with <c>CompleteWritingAsync</c> and
/// <c>DisposeAsync</c>; TLS-TCP wraps a connected TcpClient stream. The adapter takes ownership of the stream.
/// </summary>
public sealed class StreamTunnelByteTransport : ITunnelByteTransport
{
    private readonly Stream _stream;
    private readonly Func<CancellationToken, ValueTask> _completeWrites;
    private readonly Func<ValueTask> _disposeAsync;
    private int _disposed;

    public StreamTunnelByteTransport(
        Stream stream,
        Func<CancellationToken, ValueTask>? completeWritesAsync = null,
        Func<ValueTask>? disposeAsync = null)
    {
        ArgumentNullException.ThrowIfNull(stream);
        _stream = stream;
        _completeWrites = completeWritesAsync ?? (static (ct) => default);
        _disposeAsync = disposeAsync ?? stream.DisposeAsync;
    }

    public Stream Stream => _stream;

    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
        => _completeWrites(cancellationToken);

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return ValueTask.CompletedTask;
        return DisposeCoreAsync();
    }

    private async ValueTask DisposeCoreAsync()
    {
        try { await _disposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }
}
