namespace Lingran.StreamCore;

/// <summary>Bounded byte ring with explicit Data / NeedMoreData / EndOfStream polling and async backpressure.</summary>
internal sealed class ByteRingBuffer : IStreamCoreByteSource
{
    private readonly int _capacity;
    private byte[]? _buffer;
    private readonly object _sync = new();
    private int _head;
    private int _tail;
    private int _count;
    private bool _completed;
    private bool _aborted;
    private Exception? _abortException;
    private bool _waitersAborted;
    private Exception? _waiterAbortException;
    private TaskCompletionSource<bool>? _readWaiter;
    private TaskCompletionSource<bool>? _writeWaiter;

    public ByteRingBuffer(int capacity)
    {
        if (capacity < 1) throw new ArgumentOutOfRangeException(nameof(capacity));
        _capacity = capacity;
    }

    public int Capacity => _capacity;
    public int Available { get { lock (_sync) return _count; } }
    public bool IsCompleted { get { lock (_sync) return _completed; } }
    public bool IsAborted { get { lock (_sync) return _aborted; } }
    public int FreeSpace { get { lock (_sync) return _capacity - _count; } }

    private void ThrowIfAborted()
    {
        if (_aborted) throw new IOException(_abortException?.Message ?? "StreamCore byte buffer is aborted.", _abortException);
    }

    private void ThrowIfWaitersAborted()
    {
        if (!_waitersAborted) return;
        if (_waiterAbortException is ObjectDisposedException disposed) throw disposed;
        throw new ObjectDisposedException(nameof(StreamCoreDuplexSession), _waiterAbortException?.Message ?? "The StreamCore session has been disposed.");
    }

    /// <summary>Wakes pending stream Read/Write waiters immediately with ObjectDisposedException without touching
    /// ring storage or abort flags used by live engine threads. Safe to call when a close join timed out and a
    /// thread may still be using this ring; the storage is only released by Abort after all engine loops stop.</summary>
    public void AbortWaiters(Exception? exception = null)
    {
        lock (_sync)
        {
            _waitersAborted = true;
            _waiterAbortException = exception ?? new ObjectDisposedException(nameof(StreamCoreDuplexSession));
            PulseRead();
            PulseWrite();
        }
    }

    private void PulseRead()
    {
        TaskCompletionSource<bool>? waiter = _readWaiter;
        _readWaiter = null;
        waiter?.TrySetResult(true);
    }

    private void PulseWrite()
    {
        TaskCompletionSource<bool>? waiter = _writeWaiter;
        _writeWaiter = null;
        waiter?.TrySetResult(true);
    }

    private int CopyToBuffer(ReadOnlySpan<byte> source)
    {
        byte[] buffer = _buffer ??= new byte[_capacity];
        int space = buffer.Length - _count;
        int take = Math.Min(space, source.Length);
        if (take == 0) return 0;
        int first = Math.Min(take, buffer.Length - _tail);
        source.Slice(0, first).CopyTo(buffer.AsSpan(_tail, first));
        if (take > first) source.Slice(first, take - first).CopyTo(buffer.AsSpan(0, take - first));
        _tail = (_tail + take) % buffer.Length;
        _count += take;
        return take;
    }

    private int CopyFromBuffer(Span<byte> destination)
    {
        int take = Math.Min(destination.Length, _count);
        if (take == 0) return 0;
        byte[] buffer = _buffer!;
        int first = Math.Min(take, buffer.Length - _head);
        buffer.AsSpan(_head, first).CopyTo(destination.Slice(0, first));
        if (take > first) buffer.AsSpan(0, take - first).CopyTo(destination.Slice(first, take - first));
        _head = (_head + take) % buffer.Length;
        _count -= take;
        return take;
    }

    /// <summary>Non-blocking sender-side poll: Data only when bytes were copied; NeedMoreData is not EOF.</summary>
    public StreamCoreReadResult Poll(Span<byte> destination)
    {
        lock (_sync)
        {
            ThrowIfAborted();
            if (_count > 0)
            {
                int copied = CopyFromBuffer(destination);
                if (copied > 0) PulseWrite();
                return new StreamCoreReadResult(StreamCoreReadStatus.Data, copied);
            }
            return new StreamCoreReadResult(_completed ? StreamCoreReadStatus.EndOfStream : StreamCoreReadStatus.NeedMoreData, 0);
        }
    }

    /// <summary>Receiver-side all-or-nothing append used for decoded blocks.</summary>
    public bool TryAppend(ReadOnlySpan<byte> data)
    {
        lock (_sync)
        {
            ThrowIfAborted();
            if (_completed) throw new InvalidOperationException("Cannot append after CompleteWriting.");
            if (_capacity - _count < data.Length) return false;
            CopyToBuffer(data);
            PulseRead();
            return true;
        }
    }

    /// <summary>Receiver-side all-or-nothing block append that copies only the exact valid bytes (no padding).</summary>
    public bool TryAppendBlock(byte[] blockData, int stride, int symbolBytes, int dataCount, uint validBytes)
    {
        if (validBytes == 0 || validBytes > (uint)dataCount * (uint)symbolBytes) throw new ArgumentOutOfRangeException(nameof(validBytes));
        lock (_sync)
        {
            ThrowIfAborted();
            if (_completed) throw new InvalidOperationException("Cannot append after CompleteWriting.");
            if (_capacity - _count < (int)validBytes) return false;
            uint remaining = validBytes;
            for (int i = 0; i < dataCount && remaining > 0; i++)
            {
                int take = (int)Math.Min((uint)symbolBytes, remaining);
                ReadOnlySpan<byte> symbol = blockData.AsSpan(i * stride, take);
                CopyToBuffer(symbol);
                remaining -= (uint)take;
            }
            PulseRead();
            return true;
        }
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        if (data.Length == 0) return;
        int offset = 0;
        bool committed = false;
        while (offset < data.Length)
        {
            Task? waitTask = null;
            lock (_sync)
            {
                ThrowIfWaitersAborted();
                ThrowIfAborted();
                if (_completed) throw new IOException("The StreamCore write side has been completed.");
                int copied = CopyToBuffer(data.Span.Slice(offset));
                if (copied > 0)
                {
                    offset += copied;
                    committed = true;
                    PulseRead();
                    if (offset >= data.Length) return;
                }
                if (copied == 0)
                {
                    _writeWaiter ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    waitTask = _writeWaiter.Task;
                }
            }
            if (waitTask is not null)
            {
                try
                {
                    if (committed) await waitTask.ConfigureAwait(false);
                    else await waitTask.WaitAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!committed)
                {
                    throw;
                }
            }
        }
    }

    public void Write(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return;
        int offset = 0;
        while (offset < data.Length)
        {
            Task? waitTask = null;
            lock (_sync)
            {
                ThrowIfWaitersAborted();
                ThrowIfAborted();
                if (_completed) throw new IOException("The StreamCore write side has been completed.");
                int copied = CopyToBuffer(data.Slice(offset));
                if (copied > 0)
                {
                    offset += copied;
                    PulseRead();
                    if (offset >= data.Length) return;
                }
                if (copied == 0)
                {
                    _writeWaiter ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    waitTask = _writeWaiter.Task;
                }
            }
            waitTask?.GetAwaiter().GetResult();
        }
    }

    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        if (destination.Length == 0) return 0;
        while (true)
        {
            Task? waitTask = null;
            lock (_sync)
            {
                ThrowIfWaitersAborted();
                ThrowIfAborted();
                if (_count > 0)
                {
                    int copied = CopyFromBuffer(destination.Span);
                    PulseWrite();
                    return copied;
                }
                if (_completed) return 0;
                _readWaiter ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                waitTask = _readWaiter.Task;
            }
            await waitTask.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public int Read(Span<byte> destination)
    {
        if (destination.Length == 0) return 0;
        while (true)
        {
            Task? waitTask = null;
            lock (_sync)
            {
                ThrowIfWaitersAborted();
                ThrowIfAborted();
                if (_count > 0)
                {
                    int copied = CopyFromBuffer(destination);
                    PulseWrite();
                    return copied;
                }
                if (_completed) return 0;
                _readWaiter ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                waitTask = _readWaiter.Task;
            }
            waitTask.GetAwaiter().GetResult();
        }
    }

    public void CompleteWriting()
    {
        lock (_sync)
        {
            if (_completed) return;
            _completed = true;
            PulseRead();
            PulseWrite();
        }
    }

    public void Abort(Exception? exception = null)
    {
        lock (_sync)
        {
            if (_aborted) return;
            _aborted = true;
            _abortException = exception ?? new IOException("StreamCore stream is closed.");
            // Release eagerly allocated ring storage even while the session object itself is still referenced.
            _buffer = null;
            _head = 0;
            _tail = 0;
            _count = 0;
            PulseRead();
            PulseWrite();
        }
    }
}
