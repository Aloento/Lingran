using System.Buffers;
using System.Buffers.Binary;

namespace Lingran.TunnelCore;

/// <summary>
/// Reusable buffer that coalesces several length-prefixed flow messages into one bounded flow write. The bytes on
/// the wire are identical to writing each message with <see cref="TunnelMessageFraming.WriteMessageAsync"/>,
/// so peers need no protocol change. Callers must await <see cref="FlushAsync"/> before appending again.
/// </summary>
internal sealed class TunnelMessageBatch : IDisposable
{
    internal const int DefaultMaxBytes = 64 * 1024;
    private byte[]? _buffer;
    private int _length;
    private int _count;
    private bool _disposed;

    public TunnelMessageBatch(int maxBytes = DefaultMaxBytes)
    {
        if (maxBytes < TunnelMessageFraming.LengthPrefixBytes + 1)
            throw new ArgumentOutOfRangeException(nameof(maxBytes), "The batch must hold at least one framed message.");
        _buffer = ArrayPool<byte>.Shared.Rent(maxBytes);
        MaxBytes = maxBytes;
    }

    public int MaxBytes { get; }
    public int Length => _length;
    public int Count => _count;
    public bool IsEmpty => _count == 0;

    /// <summary>Appends one framed message; returns false without changing the batch when it would exceed the bound.</summary>
    public bool TryAppend(ReadOnlySpan<byte> message)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (message.Length is < 1 or > TunnelMessageFraming.MaxMessageBytes)
            throw new ArgumentOutOfRangeException(nameof(message), "A framed tunnel message must be between 1 and 65509 bytes.");
        int frameLength = TunnelMessageFraming.LengthPrefixBytes + message.Length;
        if (_length + frameLength > MaxBytes) return false;
        byte[] buffer = _buffer!;
        BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(_length, TunnelMessageFraming.LengthPrefixBytes), (uint)message.Length);
        message.CopyTo(buffer.AsSpan(_length + TunnelMessageFraming.LengthPrefixBytes, message.Length));
        _length += frameLength;
        _count++;
        return true;
    }

    /// <summary>Writes every buffered message with a single flow write and clears the batch afterwards.</summary>
    public async ValueTask FlushAsync(TunnelFlow flow, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(flow);
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_count == 0) return;
        int length = _length;
        _length = 0;
        _count = 0;
        await flow.WriteAsync(_buffer!.AsMemory(0, length), cancellationToken).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _length = 0;
        _count = 0;
        byte[]? buffer = _buffer;
        _buffer = null;
        if (buffer is not null) ArrayPool<byte>.Shared.Return(buffer);
    }
}
