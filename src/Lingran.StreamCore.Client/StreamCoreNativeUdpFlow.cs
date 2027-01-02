using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.StreamCore.Security;

namespace Lingran.StreamCore.Client;

/// <summary>
/// One native UDP association opened over an authenticated StreamCore TLS and admission control session. User datagrams
/// travel as unreliable, unordered LRUD packets on a dedicated connected UDP socket; the control session is only
/// used for association setup and lifetime, never to carry user datagrams. Each direction has its own random key
/// and monotonically increasing counter, and received packets pass a sliding replay window before being exposed.
/// </summary>
internal sealed class StreamCoreNativeUdpFlow : IEntryUdpFlow
{
    private const int ReceiveQueueCapacity = 256;
    private readonly StreamCoreTlsSession _controlSession;
    private readonly Socket _dataSocket;
    private readonly ulong _associationId;
    private readonly byte[] _clientToServerKey;
    private readonly byte[] _serverToClientKey;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly Channel<EntryDatagram> _received;
    private readonly UdpReplayWindow _replay = new();
    private readonly SemaphoreSlim _sendGate = new(1, 1);
    private ulong _outboundCounter;
    private int _completed;
    private int _disposed;
    private Task? _receiveTask;
    private Task? _controlTask;

    internal StreamCoreNativeUdpFlow(
        StreamCoreTlsSession controlSession,
        Socket dataSocket,
        ulong associationId,
        byte[] clientToServerKey,
        byte[] serverToClientKey)
    {
        _controlSession = controlSession;
        _dataSocket = dataSocket;
        _associationId = associationId;
        _clientToServerKey = clientToServerKey;
        _serverToClientKey = serverToClientKey;
        _received = Channel.CreateBounded<EntryDatagram>(new BoundedChannelOptions(ReceiveQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait,
        });
        CancellationToken token = _lifetimeCts.Token;
        _receiveTask = Task.Run(() => ReceiveLoopAsync(token));
        _controlTask = Task.Run(() => ControlWatchAsync(token));
    }

    public async ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _completed) != 0)
            throw new IOException("The UDP association is closed.");
        if (payload.Length > UdpAssociationProtocol.MaxPlaintextPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(payload), "The UDP datagram exceeds the native datagram payload limit (no IP fragmentation).");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeCts.Token);
        await _sendGate.WaitAsync(linked.Token).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _completed) != 0)
                throw new IOException("The UDP association is closed.");
            if (_outboundCounter == ulong.MaxValue)
                throw new IOException("The UDP association counter space is exhausted.");
            _outboundCounter++;
            byte[] packet;
            try
            {
                packet = UdpAssociationProtocol.EncodeDatagram(
                    _associationId, UdpDatagramDirection.ClientToServer, _outboundCounter, payload, _clientToServerKey);
            }
            catch (ArgumentOutOfRangeException exception)
            {
                throw new ArgumentException(exception.Message, nameof(payload), exception);
            }
            try
            {
                await _dataSocket.SendAsync(packet, SocketFlags.None, linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                Complete();
                throw new IOException("The native UDP datagram could not be sent.", exception);
            }
        }
        finally
        {
            _sendGate.Release();
        }
    }

    public async ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_received.Reader.TryRead(out EntryDatagram item))
            return item;
        while (await _received.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (_received.Reader.TryRead(out item))
                return item;
        }
        return null;
    }

    private async Task ReceiveLoopAsync(CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[UdpAssociationProtocol.MaxDatagramMessageLength];
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                int read = await _dataSocket.ReceiveAsync(buffer.AsMemory(), SocketFlags.None, cancellationToken).ConfigureAwait(false);
                if (read <= 0) continue;
                if (!UdpAssociationProtocol.TryOpenDatagram(
                        buffer.AsSpan(0, read), _serverToClientKey, UdpDatagramDirection.ServerToClient,
                        out ulong id, out ulong counter, out byte[]? payload, out _)
                    || payload is null || id != _associationId)
                {
                    continue;
                }
                if (!_replay.TryAccept(counter))
                    continue;
                _received.Writer.TryWrite(new EntryDatagram(payload));
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (Exception)
        {
        }
        finally
        {
            Complete();
        }
    }

    private async Task ControlWatchAsync(CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[64];
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                int read = await _controlSession.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read <= 0)
                    break;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
        }
        finally
        {
            Complete();
        }
    }

    private void Complete()
    {
        if (Interlocked.Exchange(ref _completed, 1) != 0)
            return;
        try { _lifetimeCts.Cancel(); } catch (ObjectDisposedException) { }
        _received.Writer.TryComplete();
        try { _dataSocket.Dispose(); } catch (Exception) { }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        Complete();
        try { await _controlSession.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        Task? receive = Interlocked.Exchange(ref _receiveTask, null);
        if (receive is not null) { try { await receive.ConfigureAwait(false); } catch (Exception) { } }
        Task? control = Interlocked.Exchange(ref _controlTask, null);
        if (control is not null) { try { await control.ConfigureAwait(false); } catch (Exception) { } }
        _sendGate.Dispose();
        _lifetimeCts.Dispose();
    }
}
