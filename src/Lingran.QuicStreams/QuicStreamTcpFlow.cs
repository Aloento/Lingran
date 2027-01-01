using Meziantou.Framework.MsQuic;
using Lingran.Entry;
using Lingran.Exit;

namespace Lingran.QuicStreams;

/// <summary>
/// Adapts one established QUIC-STREAM/1 bidirectional stream (after a Success status) directly to the
/// Entry TCP relay contract. Reads and writes are awaited on the native stream itself (no polling
/// and no extra send queue); a clean peer FIN reads as 0 and a peer RESET_STREAM surfaces as an
/// <see cref="IOException"/>. Disposal before a graceful half-close aborts the stream with
/// <see cref="QuicStreamProtocol.ClientAbortCode"/> (RESET_STREAM and STOP_SENDING).
/// </summary>
internal sealed class QuicStreamTcpFlow : IEntryTcpFlow
{
    private readonly MsQuicStream _stream;
    private readonly BbrInflightGuard? _sendGuard;
    private int _disposed;
    private int _finSent;

    internal QuicStreamTcpFlow(MsQuicStream stream, BbrInflightGuard? sendGuard = null)
    {
        _stream = stream;
        _sendGuard = sendGuard;
    }

    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (destination.Length == 0) return 0;
        int read = await _stream.ReadAsync(destination, cancellationToken).ConfigureAwait(false);
        return read < 0 ? 0 : read;
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (source.Length == 0) return;
        if (_sendGuard is null)
        {
            await _stream.WriteAsync(source, completeWrites: false, cancellationToken).ConfigureAwait(false);
            return;
        }

        using BbrInflightGuard.Lease lease = await _sendGuard.AcquireAsync(source.Length, cancellationToken).ConfigureAwait(false);
        await _stream.WriteAsync(source, completeWrites: false, cancellationToken).ConfigureAwait(false);
        lease.Commit();
    }

    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0) return ValueTask.CompletedTask;
        cancellationToken.ThrowIfCancellationRequested();
        if (Interlocked.Exchange(ref _finSent, 1) == 0)
        {
            try
            {
                _stream.CompleteWrites();
            }
            catch (Exception)
            {
                // A peer STOP_SENDING/RESET_STREAM has already failed this direction; later reads surface it.
            }
        }
        return ValueTask.CompletedTask;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        if (Volatile.Read(ref _finSent) == 0)
        {
            try { _stream.Abort(MsQuicAbortDirection.Both, QuicStreamProtocol.ClientAbortCode); } catch (Exception) { }
        }
        try
        {
            await _stream.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Teardown is best effort; the owning session owns the definitive connection close.
        }
    }
}

/// <summary>Maps TcpExitStatus values to Entry dispatch failures exactly like the TS1 TCP exit path.</summary>
internal static class QuicStreamExitErrors
{
    internal static EntryFlowDispatchException Map(TcpExitStatus status) => status switch
    {
        TcpExitStatus.Denied => new EntryFlowDispatchException(
            EntryFlowFailure.Denied, "The selected TS1 exit denied this TCP destination."),
        TcpExitStatus.ConnectionRefused => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit could not connect to the TCP destination because the connection was refused."),
        TcpExitStatus.Timeout => new EntryFlowDispatchException(
            EntryFlowFailure.Timeout, "The TS1 exit timed out while connecting to the TCP destination."),
        TcpExitStatus.ConnectFailed => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit could not connect to the TCP destination."),
        TcpExitStatus.LimitExceeded => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit cannot admit this TCP flow right now."),
        TcpExitStatus.InvalidRequest => new EntryFlowDispatchException(
            EntryFlowFailure.InvalidTarget, "The TS1 exit rejected this TCP destination as invalid."),
        TcpExitStatus.Unavailable => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit is not available for this TCP flow."),
        _ => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit returned an unsupported TCP exit status."),
    };

    internal static EntryFlowDispatchException MapUdp(UdpExitStatus status) => status switch
    {
        UdpExitStatus.Denied => new EntryFlowDispatchException(
            EntryFlowFailure.Denied, "The selected TS1 exit denied this UDP destination."),
        UdpExitStatus.ConnectFailed => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit could not connect to the UDP destination."),
        UdpExitStatus.Timeout => new EntryFlowDispatchException(
            EntryFlowFailure.Timeout, "The TS1 exit timed out while opening the UDP association."),
        UdpExitStatus.LimitExceeded => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit cannot admit this UDP flow right now."),
        UdpExitStatus.InvalidRequest => new EntryFlowDispatchException(
            EntryFlowFailure.InvalidTarget, "The TS1 exit rejected this UDP destination as invalid."),
        UdpExitStatus.Unreachable => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit reported the UDP destination as unreachable."),
        UdpExitStatus.SocketFailed => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit UDP socket failed."),
        _ => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit returned an unsupported UDP exit status."),
    };
}
