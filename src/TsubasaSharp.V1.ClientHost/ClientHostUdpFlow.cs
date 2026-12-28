using TsubasaSharp.TS1;
using TsubasaSharp.V1.Entry;
using TsubasaSharp.V1.Exit;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.ClientHost;

/// <summary>
/// One established TS1 UnreliableMessages flow relaying UDP datagrams for the local SOCKS5 entry.
/// Reads and writes map one datagram to one UdpExitProtocol message; there is no stream fallback,
/// retry, DNS resolution, or direct egress here.
/// </summary>
internal sealed class ClientHostUdpFlow : IEntryUdpFlow
{
    private const string ClosedMessage = "The TS1 UDP flow is closed.";

    private static readonly TimeSpan CleanupWait = TimeSpan.FromSeconds(1);

    private readonly Ts1Flow _flow;
    private readonly TimeSpan _pollInterval;
    private int _terminal;
    private int _finishStarted;
    private int _disposed;

    internal ClientHostUdpFlow(Ts1Flow flow, TimeSpan pollInterval)
    {
        _flow = flow;
        _pollInterval = pollInterval;
    }

    public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _terminal) != 0 || _flow.IsClosed || _flow.PeerFinReceived)
        {
            Volatile.Write(ref _terminal, 1);
            throw new IOException(ClosedMessage);
        }

        byte[] message = UdpExitProtocol.EncodeData(datagram.Span);
        bool queued;
        try
        {
            queued = await _flow.TrySendMessageAsync(message, cancellationToken).ConfigureAwait(false);
        }
        catch (Ts1SessionException ex)
        {
            Volatile.Write(ref _terminal, 1);
            throw new IOException(ClosedMessage, ex);
        }
        catch (ObjectDisposedException ex)
        {
            Volatile.Write(ref _terminal, 1);
            throw new IOException(ClosedMessage, ex);
        }

        if (!queued)
        {
            Volatile.Write(ref _terminal, 1);
            await ResetAfterSendFailureAsync().ConfigureAwait(false);
            throw new IOException(
                "The TS1 UDP send queue cannot accept the datagram because the flow is closed or backpressured.");
        }
    }

    public async ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Volatile.Read(ref _terminal) != 0)
                return null;

            byte[]? response;
            try
            {
                response = await _flow.ReceiveMessageAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Ts1SessionException ex)
            {
                Volatile.Write(ref _terminal, 1);
                if (_flow.PeerFinReceived || _flow.ClosedNormally)
                    return null;
                throw new IOException(ClosedMessage, ex);
            }
            catch (ObjectDisposedException ex)
            {
                Volatile.Write(ref _terminal, 1);
                throw new IOException(ClosedMessage, ex);
            }

            if (response is not null)
            {
                if (!UdpExitProtocol.TryDecodeServerMessage(response, out UdpExitServerMessage? message, out _) || message is null)
                    await ThrowProtocolErrorAsync("The TS1 exit returned a malformed UDP message.").ConfigureAwait(false);

                switch (message)
                {
                    case UdpExitServerMessage.Data data:
                        return new EntryDatagram(data.Payload);
                    case UdpExitServerMessage.StatusMessage { Status: UdpExitStatus.Success }:
                        await ThrowProtocolErrorAsync("The TS1 exit returned an unexpected UDP status.").ConfigureAwait(false);
                        break;
                    case UdpExitServerMessage.StatusMessage:
                        Volatile.Write(ref _terminal, 1);
                        await FinishAfterTerminalAsync().ConfigureAwait(false);
                        return null;
                }
            }

            if (Volatile.Read(ref _terminal) != 0)
                return null;
            if (_flow.PeerFinReceived)
            {
                Volatile.Write(ref _terminal, 1);
                await FinishAfterTerminalAsync().ConfigureAwait(false);
                return null;
            }
            if (_flow.IsClosed)
            {
                Volatile.Write(ref _terminal, 1);
                if (_flow.ClosedNormally)
                    return null;
                throw new IOException("The TS1 UDP flow closed unexpectedly.");
            }

            await Task.Delay(_pollInterval, cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        Volatile.Write(ref _terminal, 1);
        if (_flow.IsClosed)
            return;

        try
        {
            using var timeout = new CancellationTokenSource(CleanupWait);
            if (!_flow.LocalFinSent && !_flow.IsClosed)
            {
                try
                {
                    await _flow.TrySendMessageAsync(UdpExitProtocol.EncodeClose(), timeout.Token).ConfigureAwait(false);
                }
                catch
                {
                }
            }
            if (!_flow.LocalFinSent && !_flow.IsClosed)
            {
                try
                {
                    await _flow.FinishAsync(timeout.Token).ConfigureAwait(false);
                }
                catch
                {
                }
            }
            if (!_flow.IsClosed)
            {
                try
                {
                    await _flow.WaitUntilClosedAsync(timeout.Token).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }
        finally
        {
            if (!_flow.IsClosed)
            {
                try
                {
                    await _flow.ResetAsync(Ts1ErrorCode.Cancelled, CancellationToken.None)
                        .WaitAsync(CleanupWait).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }
    }

    private async ValueTask ResetAfterSendFailureAsync()
    {
        if (_flow.IsClosed)
            return;
        try
        {
            await _flow.ResetAsync(Ts1ErrorCode.Cancelled, CancellationToken.None)
                .WaitAsync(CleanupWait).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private async ValueTask ThrowProtocolErrorAsync(string message)
    {
        Volatile.Write(ref _terminal, 1);
        try
        {
            await _flow.ResetAsync(Ts1ErrorCode.Cancelled, CancellationToken.None)
                .WaitAsync(CleanupWait).ConfigureAwait(false);
        }
        catch
        {
        }
        throw new IOException(message);
    }

    private async ValueTask FinishAfterTerminalAsync()
    {
        if (Interlocked.Exchange(ref _finishStarted, 1) != 0 || _flow.IsClosed)
            return;
        try
        {
            using var timeout = new CancellationTokenSource(CleanupWait);
            await _flow.FinishAsync(timeout.Token).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref _disposed) != 0)
            throw new ObjectDisposedException(nameof(ClientHostUdpFlow));
    }
}
