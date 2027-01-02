using System.Buffers;
using System.Buffers.Binary;
using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.Exit;
using Lingran.StreamCore.Security;

namespace Lingran.StreamCore.Client;

/// <summary>
/// Shared transport for one native StreamCore datagram association. A single writer drains a bounded outbound queue
/// using pooled encrypted frames; the receive loop authenticates with a reusable directional cipher and drains ready
/// datagrams in batches. Control-session closure ends the association.
/// </summary>
internal abstract class StreamCoreNativeDatagramTransport : IAsyncDisposable
{
    private const int SendBatchLimit = 32;
    private const int ReceiveBatchLimit = 32;
    private readonly StreamCoreTlsSession _controlSession;
    private readonly Socket _dataSocket;
    private readonly ulong _associationId;
    private readonly UdpAssociationCipher _cipher;
    private readonly Channel<OutboundFrame> _outbound;
    private readonly UdpReplayWindow _replay = new();
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly bool _dropNewest;
    private ulong _outboundCounter;
    private int _outboundQueued;
    private int _completed;
    private int _disposed;
    private readonly object _disposeGate = new();
    private Task? _disposeTask;
    private Task? _writerTask;
    private Task? _receiveTask;
    private Task? _controlTask;

    private readonly struct OutboundFrame
    {
        internal OutboundFrame(byte[] buffer, int length, int payloadLength)
        {
            Buffer = buffer;
            Length = length;
            PayloadLength = payloadLength;
        }
        internal byte[] Buffer { get; }
        internal int Length { get; }
        internal int PayloadLength { get; }
    }

    protected StreamCoreNativeDatagramTransport(
        StreamCoreTlsSession controlSession,
        Socket dataSocket,
        ulong associationId,
        byte[] clientToServerKey,
        byte[] serverToClientKey,
        StreamCoreDatagramTelemetry telemetry,
        int sendQueueCapacity,
        bool dropNewest)
    {
        _controlSession = controlSession;
        _dataSocket = dataSocket;
        _associationId = associationId;
        _cipher = new UdpAssociationCipher(clientToServerKey, serverToClientKey);
        Telemetry = telemetry;
        _dropNewest = dropNewest;
        _outbound = Channel.CreateBounded<OutboundFrame>(new BoundedChannelOptions(sendQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
        LifetimeToken = _lifetimeCts.Token;
        telemetry.AssociationOpened();
    }

    protected StreamCoreDatagramTelemetry Telemetry { get; }
    protected CancellationToken LifetimeToken { get; }
    internal bool IsCompleted => Volatile.Read(ref _completed) != 0;
    internal bool IsDisposed => Volatile.Read(ref _disposed) != 0;
    internal Action? DisposedCallback { get; set; }

    protected void Start()
    {
        // The data socket is dedicated to this association. Non-blocking mode lets the writer and receive loop drain
        // ready datagrams synchronously without an async state machine per datagram, while the existing async
        // socket operations remain the fallback whenever the kernel buffer is empty or full.
        try { _dataSocket.Blocking = false; } catch (Exception) { }
        CancellationToken token = LifetimeToken;
        _writerTask = Task.Run(() => WriterLoopAsync(token));
        _receiveTask = Task.Run(() => ReceiveLoopAsync(token));
        _controlTask = Task.Run(() => ControlWatchAsync(token));
    }

    protected void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    protected async ValueTask SendPayloadAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _completed) != 0)
            throw new IOException("The native datagram association is closed.");
        if (payload.Length > UdpAssociationProtocol.MaxPlaintextPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(payload), "The datagram payload exceeds the native datagram payload limit (no IP fragmentation).");
        ulong counter = Interlocked.Increment(ref _outboundCounter);
        if (counter == 0)
            throw new IOException("The native datagram association counter space is exhausted.");
        byte[] packet = ArrayPool<byte>.Shared.Rent(UdpAssociationProtocol.DatagramHeaderLength + payload.Length + UdpAssociationProtocol.AuthenticationTagBytes);
        int wireLength;
        try
        {
            wireLength = _cipher.Encrypt(packet, _associationId, UdpDatagramDirection.ClientToServer, counter, payload.Span);
        }
        catch
        {
            ArrayPool<byte>.Shared.Return(packet);
            throw;
        }
        var frame = new OutboundFrame(packet, wireLength, payload.Length);
        int depth = Interlocked.Increment(ref _outboundQueued);
        Telemetry.UpdatePeakSendQueue(depth);
        if (_outbound.Writer.TryWrite(frame)) return;
        if (_dropNewest)
        {
            Interlocked.Decrement(ref _outboundQueued);
            Telemetry.DroppedSendQueueFull();
            ArrayPool<byte>.Shared.Return(packet);
            return;
        }
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, LifetimeToken);
        try
        {
            await _outbound.Writer.WriteAsync(frame, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Interlocked.Decrement(ref _outboundQueued);
            ArrayPool<byte>.Shared.Return(packet);
            Telemetry.SendCanceled();
            throw;
        }
        catch (Exception exception) when (exception is ChannelClosedException or OperationCanceledException)
        {
            Interlocked.Decrement(ref _outboundQueued);
            ArrayPool<byte>.Shared.Return(packet);
            throw new IOException("The native datagram association is closed.", exception);
        }
    }

    protected void Complete()
    {
        if (Interlocked.Exchange(ref _completed, 1) != 0) return;
        try { _lifetimeCts.Cancel(); } catch (ObjectDisposedException) { }
        _outbound.Writer.TryComplete();
        try { _dataSocket.Dispose(); } catch (Exception) { }
        OnCompleted();
    }

    protected abstract void OnPayload(byte[] plaintext, int length);

    protected virtual void OnCompleted()
    {
    }

    private async Task WriterLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (await _outbound.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                int sentThisBatch = 0;
                while (sentThisBatch < SendBatchLimit && _outbound.Reader.TryRead(out OutboundFrame frame))
                {
                    Interlocked.Decrement(ref _outboundQueued);
                    try
                    {
                        int sent;
                        try
                        {
                            try
                            {
                                sent = _dataSocket.Send(frame.Buffer, 0, frame.Length, SocketFlags.None);
                            }
                            catch (SocketException socketException) when (socketException.SocketErrorCode is SocketError.WouldBlock or SocketError.Interrupted or SocketError.TimedOut)
                            {
                                sent = await _dataSocket.SendAsync(frame.Buffer.AsMemory(0, frame.Length), SocketFlags.None, cancellationToken).ConfigureAwait(false);
                            }
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            return;
                        }
                        catch (ObjectDisposedException)
                        {
                            return;
                        }
                        if (sent != frame.Length)
                            throw new IOException("The native datagram socket did not accept the complete datagram.");
                        Telemetry.DatagramSent(frame.PayloadLength);
                        sentThisBatch++;
                    }
                    catch (Exception)
                    {
                        Telemetry.SendFailed();
                        Complete();
                        return;
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(frame.Buffer);
                    }
                }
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
            while (_outbound.Reader.TryRead(out OutboundFrame remaining))
            {
                Interlocked.Decrement(ref _outboundQueued);
                ArrayPool<byte>.Shared.Return(remaining.Buffer);
            }
        }
    }

    private async Task ReceiveLoopAsync(CancellationToken cancellationToken)
    {
        byte[] packet = ArrayPool<byte>.Shared.Rent(UdpAssociationProtocol.MaxDatagramMessageLength);
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                int processed = 0;
                while (processed < ReceiveBatchLimit)
                {
                    int read;
                    try
                    {
                        try
                        {
                            read = _dataSocket.Receive(packet, 0, UdpAssociationProtocol.MaxDatagramMessageLength, SocketFlags.None);
                        }
                        catch (SocketException socketException) when (socketException.SocketErrorCode is SocketError.WouldBlock or SocketError.Interrupted or SocketError.TimedOut)
                        {
                            if (processed > 0) break;
                            read = await _dataSocket.ReceiveAsync(
                                packet.AsMemory(0, UdpAssociationProtocol.MaxDatagramMessageLength), SocketFlags.None, cancellationToken).ConfigureAwait(false);
                        }
                    }
                    catch (SocketException exception) when (exception.SocketErrorCode is SocketError.WouldBlock or SocketError.Interrupted or SocketError.TimedOut)
                    {
                        continue;
                    }
                    catch (SocketException exception) when (exception.SocketErrorCode == SocketError.MessageSize)
                    {
                        Telemetry.DroppedOversized();
                        processed++;
                        continue;
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (ObjectDisposedException)
                    {
                        return;
                    }
                    catch (SocketException)
                    {
                        Complete();
                        return;
                    }
                    if (read <= 0) continue;
                    processed++;
                    ProcessPacket(packet.AsSpan(0, read));
                }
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
            ArrayPool<byte>.Shared.Return(packet);
            Complete();
        }
    }

    private void ProcessPacket(ReadOnlySpan<byte> packet)
    {
        int declared = packet.Length >= UdpAssociationProtocol.DatagramHeaderLength
            ? BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(UdpAssociationProtocol.DatagramHeaderLength - 2, 2))
            : 0;
        byte[] plaintext = ArrayPool<byte>.Shared.Rent(Math.Max(1, declared));
        if (!_cipher.TryDecrypt(packet, UdpDatagramDirection.ServerToClient, plaintext,
                out ulong id, out ulong counter, out int length, out UdpAssociationProtocolError error))
        {
            if (error == UdpAssociationProtocolError.AuthenticationFailed) Telemetry.DroppedAuthenticationFailed();
            else if (error == UdpAssociationProtocolError.Oversized) Telemetry.DroppedOversized();
            else Telemetry.DroppedMalformed();
            ArrayPool<byte>.Shared.Return(plaintext);
            return;
        }
        if (id != _associationId)
        {
            Telemetry.DroppedWrongAssociation();
            ArrayPool<byte>.Shared.Return(plaintext);
            return;
        }
        if (!_replay.TryAccept(counter))
        {
            Telemetry.DroppedReplay();
            ArrayPool<byte>.Shared.Return(plaintext);
            return;
        }
        Telemetry.DatagramReceived(length);
        OnPayload(plaintext, length);
    }

    private async Task ControlWatchAsync(CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[64];
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                int read = await _controlSession.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read <= 0) break;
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

    public ValueTask DisposeAsync()
    {
        Task disposeTask;
        lock (_disposeGate)
        {
            _disposeTask ??= DisposeAsyncCore();
            disposeTask = _disposeTask;
        }
        return new ValueTask(disposeTask);
    }

    private async Task DisposeAsyncCore()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Complete();
        try { await _controlSession.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        Task? writer = Interlocked.Exchange(ref _writerTask, null);
        if (writer is not null) { try { await writer.ConfigureAwait(false); } catch (Exception) { } }
        Task? receive = Interlocked.Exchange(ref _receiveTask, null);
        if (receive is not null) { try { await receive.ConfigureAwait(false); } catch (Exception) { } }
        Task? control = Interlocked.Exchange(ref _controlTask, null);
        if (control is not null) { try { await control.ConfigureAwait(false); } catch (Exception) { } }
        _cipher.Dispose();
        _lifetimeCts.Dispose();
        Telemetry.AssociationClosed();
        OnDisposed();
        try { DisposedCallback?.Invoke(); } catch (Exception) { }
    }

    protected virtual void OnDisposed()
    {
    }
}