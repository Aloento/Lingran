using Meziantou.Framework.MsQuic;
using TsubasaSharp.Entry;

namespace TsubasaSharp.QuicStreams;

/// <summary>
/// Adapts one established QUIC-FEC/1 TCP flow to the Entry relay contract. The control stream
/// carries only FEC control frames after the TcpExit open/status exchange; application bytes
/// travel through <see cref="QuicFecFlowConnection"/> as coded DATAGRAM symbols.
/// </summary>
internal sealed class QuicFecTcpFlow : IEntryTcpFlow
{
    private readonly QuicFecFlowConnection _flow;
    private readonly MsQuicStream _controlStream;
    private readonly Action<uint>? _onDisposed;
    private readonly uint _flowId;
    private int _disposed;
    private readonly SemaphoreSlim _finGate = new(1, 1);

    internal QuicFecTcpFlow(QuicFecFlowConnection flow, MsQuicStream controlStream, uint flowId, Action<uint>? onDisposed)
    {
        _flow = flow;
        _controlStream = controlStream;
        _flowId = flowId;
        _onDisposed = onDisposed;
    }

    internal uint FlowId => _flowId;
    internal bool IsFinished => _flow.IsFinished;
    internal bool IsSendingCompleted => _flow.IsSendingCompleted;
    internal bool IsReceiveCompleted => _flow.IsReceiveCompleted;
    internal QuicFecFlowConnection Flow => _flow;

    public ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _flow.ReadAsync(destination, cancellationToken);
    }

    public ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _flow.SendAsync(source, cancellationToken);
    }

    public async ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        cancellationToken.ThrowIfCancellationRequested();
        await _finGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            await _flow.CompleteSendingAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _finGate.Release();
        }
    }

    internal void OnDatagram(byte[] datagram, long nowMs) => _flow.OnDatagram(datagram, nowMs);
    internal ValueTask AbortAsync() => _flow.AbortAsync(QuicStreamProtocol.ClientAbortCode);

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        if (_flow.IsSendingCompleted && _flow.IsReceiveCompleted && !_flow.IsFinished)
        {
            try { await _flow.TryCompleteGracefullyAsync().ConfigureAwait(false); }
            catch (Exception) { }
        }
        if (!_flow.IsFinished)
        {
            try { await _flow.AbortAsync(QuicStreamProtocol.ClientAbortCode).ConfigureAwait(false); }
            catch (Exception) { }
        }
        await _flow.DisposeAsync().ConfigureAwait(false);
        try { _finGate.Dispose(); } catch (Exception) { }
        try { await _controlStream.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
        catch (Exception)
        {
        }
        _onDisposed?.Invoke(_flowId);
    }
}
