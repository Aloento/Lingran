using TsubasaSharp.TS1;
using TsubasaSharp.V1.Entry;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.ClientHost;

/// <summary>Adapts one established reliable TS1 flow to the Entry TCP relay contract.</summary>
internal sealed class ClientHostTcpFlow : IEntryTcpFlow
{
    private const string ClosedMessage = "The TS1 flow closed before the stream ended.";
    private readonly Ts1Flow _flow;
    private readonly TimeSpan _pollInterval;
    private long _bytesRead;
    private int _finSent;
    private int _disposed;

    public ClientHostTcpFlow(Ts1Flow flow, TimeSpan pollInterval, long consumedBeforeRelay = 0)
    {
        _flow = flow;
        _pollInterval = pollInterval;
        _bytesRead = consumedBeforeRelay;
    }

    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        if (destination.Length == 0)
            return 0;

        while (true)
        {
            ThrowIfDisposed();
            cancellationToken.ThrowIfCancellationRequested();
            int read;
            try
            {
                read = await _flow.ReadAsync(destination, cancellationToken).ConfigureAwait(false);
            }
            catch (Ts1SessionException)
            {
                throw new IOException(ClosedMessage);
            }

            if (read > 0)
            {
                Interlocked.Add(ref _bytesRead, read);
                return read;
            }

            long consumed = Volatile.Read(ref _bytesRead);
            if (_flow.PeerFinReceived && consumed >= 0 && (ulong)consumed >= _flow.PeerFinalBytes)
                return 0;
            if (_flow.State == FlowPhase.Closed)
                throw new IOException(ClosedMessage);
            await Task.Delay(_pollInterval, cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        int offset = 0;
        while (offset < source.Length)
        {
            ThrowIfDisposed();
            cancellationToken.ThrowIfCancellationRequested();
            int written;
            try
            {
                written = await _flow.WriteAsync(source[offset..], cancellationToken).ConfigureAwait(false);
            }
            catch (Ts1SessionException)
            {
                throw new IOException(ClosedMessage);
            }

            if (written > 0)
            {
                offset += written;
                continue;
            }
            if (_flow.State == FlowPhase.Closed)
                throw new IOException(ClosedMessage);
            await Task.Delay(_pollInterval, cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
            return;
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _finSent) != 0)
            return;
        if (_flow.State == FlowPhase.Closed)
        {
            if (_flow.ClosedNormally)
            {
                Volatile.Write(ref _finSent, 1);
                return;
            }
            throw new IOException(ClosedMessage);
        }

        try
        {
            await _flow.FinishAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Ts1SessionException)
        {
            if (_flow.State == FlowPhase.Closed && _flow.ClosedNormally)
            {
                Volatile.Write(ref _finSent, 1);
                return;
            }
            throw new IOException(ClosedMessage);
        }
        Volatile.Write(ref _finSent, 1);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        try
        {
            if (!_flow.IsClosed)
            {
                await _flow.ResetAsync(Ts1ErrorCode.Cancelled, CancellationToken.None)
                    .WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            }
        }
        catch
        {
            // Disposal is best effort; the owning session owns the definitive teardown.
        }
    }

    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref _disposed) != 0)
            throw new ObjectDisposedException(nameof(ClientHostTcpFlow));
    }
}
