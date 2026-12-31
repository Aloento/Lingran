namespace TsubasaSharp.QuicLook;

public sealed class QuicStreamException : IOException
{
    public ulong ErrorCode { get; }
    public QuicStreamException(ulong errorCode, string message) : base(message) { ErrorCode = errorCode; }
}

/// <summary>A QUIC stream owned by <see cref="LookQuicConnection"/>; reads and writes are flow-controlled and retransmitted on loss.</summary>
public sealed class LookQuicStream : IAsyncDisposable
{
    internal sealed class StreamChunk
    {
        internal required LookQuicStream Stream { get; init; }
        internal required ulong Offset { get; init; }
        internal required byte[] Data { get; init; }
        internal required int Length { get; init; }
        internal required bool Fin { get; init; }
        internal bool Pooled { get; init; }
        private bool _returned;

        internal void ReturnData()
        {
            if (!Pooled || _returned) return;
            _returned = true;
            System.Buffers.ArrayPool<byte>.Shared.Return(Data);
        }

        internal bool ReturnedForTests => _returned;
    }

    private const int MaximumWriteBufferBytes = 1024 * 1024;
    private readonly LookQuicConnection _connection;
    internal readonly List<byte> WriteBuffer = new();
    internal int WriteBufferOffset;
    internal int WriteBufferLength => WriteBuffer.Count - WriteBufferOffset;

    internal void AdvanceWriteBuffer(int count) => AdvanceWriteBufferCore(WriteBuffer, ref WriteBufferOffset, count);

    internal static void AdvanceWriteBufferCore(List<byte> buffer, ref int offset, int count)
    {
        offset += count;
        if (offset >= buffer.Count)
        {
            buffer.Clear();
            offset = 0;
        }
        else if (offset >= 65536 && offset * 2 >= buffer.Count)
        {
            buffer.RemoveRange(0, offset);
            offset = 0;
        }
    }
    internal readonly SortedDictionary<ulong, StreamChunk> Retransmit = new();

    internal void ClearRetransmit()
    {
        foreach (StreamChunk chunk in Retransmit.Values) chunk.ReturnData();
        Retransmit.Clear();
    }
    internal ulong NextNewOffset;
    internal ulong PeerStreamMaxData;
    internal bool FinRequested;
    internal bool FinSent;
    internal bool SendReset;
    internal ulong SendResetErrorCode;
    internal bool ReceiveStopped;
    internal bool Disposed;
    private readonly SortedDictionary<ulong, byte[]> _recvChunks = new();
    private readonly List<byte> _recvBuffer = new();
    private ulong _recvBaseOffset;
    private int _recvReadIndex;
    private ulong _recvBufferEndOffset;
    private ulong _highestReceivedOffset;
    private ulong? _finalSize;
    private bool _finReceived;
    private ulong? _recvResetError;
    private TaskCompletionSource? _change;
    internal ulong ConsumedBytes;
    internal ulong StreamFlowLimit = U2LookSpec.InitialMaxStreamData;

    internal LookQuicStream(LookQuicConnection connection, ulong id, ulong peerStreamMaxData)
    {
        _connection = connection;
        Id = id;
        PeerStreamMaxData = peerStreamMaxData;
    }

    internal Task GetChangeTaskLocked() => (_change ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).Task;

    internal void SignalLocked()
    {
        TaskCompletionSource? previous = _change;
        if (previous is null) return;
        _change = null;
        previous.TrySetResult();
    }

    public ulong Id { get; }
    public bool IsLocalInitiated => (Id & 1UL) == 0;
    public bool IsBidirectional => (Id & 2UL) == 0;
    public bool CanSend => (Id & 3UL) is 0 or 1 or 2;
    public bool CanReceive => (Id & 3UL) is 0 or 1 or 3;

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        if (source.Length == 0) return;
        int sourceOffset = 0;
        while (sourceOffset < source.Length)
        {
            Task? wait = null;
            int appended = 0;
            lock (_connection.Gate)
            {
                _connection.ThrowIfClosedLocked();
                ObjectDisposedException.ThrowIf(Disposed, this);
                if (!CanSend) throw new IOException("The QUIC stream is receive-only.");
                if (SendReset) throw new QuicStreamException(SendResetErrorCode, "The QUIC stream send side was reset.");
                if (FinRequested) throw new IOException("The QUIC stream send side has already been completed.");
                int room = MaximumWriteBufferBytes - WriteBufferLength;
                if (room <= 0) wait = _connection.GetChangeTaskLocked();
                else
                {
                    appended = Math.Min(room, source.Length - sourceOffset);
                    WriteBuffer.AddRange(source.Span.Slice(sourceOffset, appended));
                    _connection.FlushLocked();
                }
            }
            if (appended > 0) sourceOffset += appended;
            else await wait!.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public void CompleteWrites()
    {
        lock (_connection.Gate)
        {
            _connection.ThrowIfClosedLocked();
            ObjectDisposedException.ThrowIf(Disposed, this);
            if (!CanSend) throw new IOException("The QUIC stream is receive-only.");
            if (SendReset) throw new QuicStreamException(SendResetErrorCode, "The QUIC stream send side was reset.");
            if (FinRequested) return;
            FinRequested = true;
            _connection.FlushLocked();
        }
    }

    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        if (destination.Length == 0) return 0;
        while (true)
        {
            Task? wait = null;
            lock (_connection.Gate)
            {
                ObjectDisposedException.ThrowIf(Disposed, this);
                if (!CanReceive) throw new IOException("The QUIC stream is send-only.");
                int available = _recvBuffer.Count - _recvReadIndex;
                if (available > 0)
                {
                    int count = Math.Min(available, destination.Length);
                    System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_recvBuffer).Slice(_recvReadIndex, count).CopyTo(destination.Span);
                    _recvReadIndex += count;
                    ConsumedBytes += (ulong)count;
                    if (_recvReadIndex == _recvBuffer.Count)
                    {
                        _recvBaseOffset = _recvBufferEndOffset;
                        _recvBuffer.Clear();
                        if (_recvBuffer.Capacity > 1024 * 1024) _recvBuffer.Capacity = 0;
                        _recvReadIndex = 0;
                    }
                    _connection.NotifyStreamConsumedLocked(this, count);
                    return count;
                }
                if (_recvResetError is ulong errorCode)
                    throw new QuicStreamException(errorCode, "The QUIC stream was reset by the peer.");
                if (_finReceived || ReceiveStopped) return 0;
                _connection.ThrowIfClosedLocked();
                wait = GetChangeTaskLocked();
            }
            await wait!.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Aborts both directions using the supplied QUIC application error code.</summary>
    public void Abort(ulong errorCode = 0)
    {
        lock (_connection.Gate)
        {
            if (Disposed) return;
            if (CanSend && !SendReset && !FinSent)
            {
                _connection.RequestResetStreamLocked(this, errorCode);
            }
            if (CanReceive && !ReceiveStopped && !_finReceived && _recvResetError is null)
            {
                _connection.RequestStopSendingLocked(this, errorCode);
            }
            _connection.SignalLocked();
            SignalLocked();
            _connection.FlushLocked();
        }
    }

    public async ValueTask DisposeAsync()
    {
        lock (_connection.Gate)
        {
            if (Disposed) return;
            if (CanSend && !SendReset && !FinSent) _connection.RequestResetStreamLocked(this, 0);
            if (CanReceive && !ReceiveStopped && !_finReceived && _recvResetError is null) ReceiveStopped = true;
            DiscardReceiveCreditLocked();
            Disposed = true;
            WriteBuffer.Clear();
            WriteBuffer.Capacity = 0;
            WriteBufferOffset = 0;
            ClearRetransmit();
            _recvChunks.Clear();
            _recvBuffer.Clear();
            _recvBuffer.Capacity = 0;
            _recvReadIndex = 0;
            _connection.RemoveStreamLocked(this);
            _connection.SignalLocked();
            SignalLocked();
            _connection.FlushLocked();
        }
        await ValueTask.CompletedTask.ConfigureAwait(false);
    }

    internal bool HasFinalSizeForFlowControl => _finalSize is not null;
    internal ulong HighestReceivedForFlowControl => _highestReceivedOffset;
    internal ulong StreamFlowLimitForFlowControl => StreamFlowLimit;

    internal void ReceiveChunkLocked(ulong offset, bool fin, ReadOnlySpan<byte> data)
    {
        if (!CanReceive) throw new QuicProtocolException("STREAM frame received for a send-only stream " + Id + ".");
        if (Disposed) return;
        if (ReceiveStopped)
        {
            // RFC 9000 section 3.5: data arriving after STOP_SENDING still counts toward stream/connection flow control.
            AccountDiscardedChunkLocked(offset, fin, data.Length);
            return;
        }
        if (SendReset && Id == 0) { }
        if (FinSent && !CanReceive) { }
        ulong end = checked(offset + (ulong)data.Length);
        if (_finalSize is ulong knownFinal)
        {
            if (end > knownFinal) throw new QuicProtocolException("STREAM data exceeds the known final size on stream " + Id + ".");
            if (fin && end != knownFinal) throw new QuicProtocolException("STREAM FIN conflicts with the known final size on stream " + Id + ".");
        }
        else if (fin)
        {
            if (end < _highestReceivedOffset) throw new QuicProtocolException("STREAM FIN final size is smaller than received data on stream " + Id + ".");
            _finalSize = end;
        }
        ulong previousHighest = _highestReceivedOffset;
        if (end > previousHighest)
        {
            if (end > StreamFlowLimit) throw new QuicProtocolException("Peer exceeded the stream receive window on stream " + Id + ".");
            _connection.AccountConnectionReceiveLocked(this, end - previousHighest);
            _highestReceivedOffset = end;
        }
        if (data.Length > 0 && end > _recvBaseOffset && offset < _recvBufferEndOffset)
            VerifyOverlapLocked(offset, data);
        if (data.Length > 0 && offset == _recvBufferEndOffset)
        {
            int previousCount = _recvBuffer.Count;
            System.Runtime.InteropServices.CollectionsMarshal.SetCount(_recvBuffer, previousCount + data.Length);
            data.CopyTo(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_recvBuffer).Slice(previousCount, data.Length));
            _recvBufferEndOffset = end;
        }
        else if (end > _recvBufferEndOffset)
        {
            ulong storeOffset = offset;
            byte[] storeData = data.ToArray();
            if (storeOffset < _recvBufferEndOffset)
            {
                int skip = (int)(_recvBufferEndOffset - storeOffset);
                storeOffset = _recvBufferEndOffset;
                storeData = storeData[skip..];
            }
            if (storeData.Length > 0 || (fin && storeOffset > _recvBufferEndOffset)) AddPendingLocked(storeOffset, storeData);
        }
        DrainPendingLocked();
        if (_recvResetError is null && _finalSize is ulong finalSize && _recvBufferEndOffset == finalSize && _recvChunks.Count == 0)
            _finReceived = true;
        if (data.Length > 0 || fin || _finReceived) SignalLocked();
    }

    private void AccountDiscardedChunkLocked(ulong offset, bool fin, int length)
    {
        ulong end = checked(offset + (ulong)length);
        if (_finalSize is ulong knownFinal)
        {
            if (end > knownFinal) throw new QuicProtocolException("STREAM data exceeds the known final size on stream " + Id + ".");
            if (fin && end != knownFinal) throw new QuicProtocolException("STREAM FIN conflicts with the known final size on stream " + Id + ".");
        }
        else if (fin)
        {
            if (end < _highestReceivedOffset) throw new QuicProtocolException("STREAM FIN final size is smaller than received data on stream " + Id + ".");
            _finalSize = end;
        }
        if (end > _highestReceivedOffset)
        {
            if (end > StreamFlowLimit) throw new QuicProtocolException("Peer exceeded the stream receive window on stream " + Id + ".");
            ulong delta = end - _highestReceivedOffset;
            _connection.AccountConnectionReceiveLocked(this, delta);
            _highestReceivedOffset = end;
            ConsumedBytes += delta;
            _connection.NotifyStreamDiscardedLocked(delta);
        }
        if (_finalSize is ulong finalSize && finalSize == _highestReceivedOffset) _finReceived = true;
    }

    internal void HandleResetStreamLocked(ulong errorCode, ulong finalSize)
    {
        if (!CanReceive) throw new QuicProtocolException("RESET_STREAM received for a send-only stream " + Id + ".");
        if (finalSize < _highestReceivedOffset) throw new QuicProtocolException("RESET_STREAM final size is smaller than received data on stream " + Id + ".");
        if (_finalSize is ulong known && known != finalSize) throw new QuicProtocolException("RESET_STREAM final size conflicts with the known final size on stream " + Id + ".");
        if (finalSize > _highestReceivedOffset)
        {
            if (finalSize > StreamFlowLimit) throw new QuicProtocolException("RESET_STREAM final size exceeds the stream receive window on stream " + Id + ".");
            _connection.AccountConnectionReceiveLocked(this, finalSize - _highestReceivedOffset);
            _highestReceivedOffset = finalSize;
        }
        _finalSize = finalSize;
        _recvResetError = errorCode;
        DiscardReceiveCreditLocked();
        _recvChunks.Clear();
        _recvBuffer.Clear();
        _recvReadIndex = 0;
        ReceiveStopped = true;
        SignalLocked();
    }

    internal void HandleStopSendingLocked(ulong errorCode)
    {
        if (!CanSend) throw new QuicProtocolException("STOP_SENDING received for a receive-only stream " + Id + ".");
        if (!SendReset && !FinSent) _connection.RequestResetStreamLocked(this, errorCode);
    }

    private void DiscardReceiveCreditLocked()
    {
        if (!CanReceive || _highestReceivedOffset <= ConsumedBytes) return;
        ulong delta = _highestReceivedOffset - ConsumedBytes;
        ConsumedBytes = _highestReceivedOffset;
        _connection.NotifyStreamDiscardedLocked(delta);
    }

    private void VerifyOverlapLocked(ulong offset, ReadOnlySpan<byte> data)
    {
        ulong start = Math.Max(offset, _recvBaseOffset);
        ulong end = Math.Min(offset + (ulong)data.Length, _recvBufferEndOffset);
        if (end <= start) return;
        int count = checked((int)(end - start));
        ReadOnlySpan<byte> buffered = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_recvBuffer).Slice((int)(start - _recvBaseOffset), count);
        if (!buffered.SequenceEqual(data.Slice((int)(start - offset), count)))
            throw new QuicProtocolException("Conflicting STREAM data at offset " + start + " on stream " + Id + ".");
    }

    private void AddPendingLocked(ulong offset, byte[] data)
    {
        if (data.Length == 0) return;
        ulong end = checked(offset + (ulong)data.Length);
        if (end <= _recvBufferEndOffset) return;
        if (offset < _recvBufferEndOffset)
        {
            int skip = (int)(_recvBufferEndOffset - offset);
            offset = _recvBufferEndOffset;
            data = data[skip..];
        }
        var overlapping = new List<KeyValuePair<ulong, byte[]>>();
        foreach (var pair in _recvChunks)
        {
            ulong pairEnd = checked(pair.Key + (ulong)pair.Value.Length);
            if (pairEnd <= offset || pair.Key >= end) continue;
            overlapping.Add(pair);
        }
        if (overlapping.Count == 0)
        {
            _recvChunks[offset] = data;
            return;
        }
        ulong mergedStart = offset;
        ulong mergedEnd = end;
        foreach (var pair in overlapping)
        {
            if (pair.Key < mergedStart) mergedStart = pair.Key;
            ulong pairEnd = checked(pair.Key + (ulong)pair.Value.Length);
            if (pairEnd > mergedEnd) mergedEnd = pairEnd;
        }
        byte[] merged = new byte[checked(mergedEnd - mergedStart)];
        data.CopyTo(merged, (int)(offset - mergedStart));
        foreach (var pair in overlapping)
        {
            int start = (int)(pair.Key - mergedStart);
            for (int i = 0; i < pair.Value.Length; i++)
            {
                ulong position = pair.Key + (ulong)i;
                int target = start + i;
                if (position >= offset && position < end)
                {
                    if (merged[target] != pair.Value[i])
                        throw new QuicProtocolException("Conflicting overlapping STREAM data at offset " + position + " on stream " + Id + ".");
                }
                else merged[target] = pair.Value[i];
            }
            _recvChunks.Remove(pair.Key);
        }
        _recvChunks[mergedStart] = merged;
    }

    private void DrainPendingLocked()
    {
        while (_recvChunks.Remove(_recvBufferEndOffset, out byte[]? chunk) && chunk is not null)
        {
            int previousCount = _recvBuffer.Count;
            System.Runtime.InteropServices.CollectionsMarshal.SetCount(_recvBuffer, previousCount + chunk.Length);
            chunk.CopyTo(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_recvBuffer).Slice(previousCount, chunk.Length));
            _recvBufferEndOffset += (ulong)chunk.Length;
        }
    }
}
