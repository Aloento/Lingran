using System.Buffers.Binary;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Threading.Channels;

namespace TsubasaSharp.H3Bridge;

/// <summary>A single authenticated fabric lane available to a TS1 session runtime adapter.</summary>
/// <remarks>
/// The lane carries opaque datagrams in both directions. Receive ordering is preserved and the reader is
/// expected to be a single consumer. <see cref="Completion"/> reports when the received side becomes
/// terminal (peer CLOSE, local close, protocol or transport failure, or listener stop) and never faults.
/// This type deliberately knows nothing about authentication, bearer credentials, or session protocol.
/// </remarks>
public sealed class OpenedLane
{
    private const int InboundCapacity = 1;

    private readonly Socket _socket;
    private readonly Stream _stream;
    private readonly Channel<ReadOnlyMemory<byte>> _inbound = Channel.CreateBounded<ReadOnlyMemory<byte>>(
        new BoundedChannelOptions(InboundCapacity)
        {
            AllowSynchronousContinuations = false,
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = true,
        });
    private readonly SemaphoreSlim _sendGate = new(1, 1);
    private readonly byte[] _sendBuffer;
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _lifetimeCts = new();
    private Task _readLoop = Task.CompletedTask;
    private Exception? _readFault;
    private int _ended;
    private int _sendingAllowed = 1;
    private int _closeFrameSent;
    private int _socketClosed;

    internal OpenedLane(Socket socket, Stream stream, FabricOpen open)
    {
        _socket = socket;
        _stream = stream;
        LaneId = open.LaneId;
        Subject = open.Subject;
        TokenId = open.TokenId;
        MaxDatagramPayload = open.MaxDatagramPayload;
        _sendBuffer = new byte[FabricProtocol.FrameHeaderSize + open.MaxDatagramPayload];
    }

    /// <summary>The opaque lane identifier supplied by OPEN (32 lowercase hexadecimal characters).</summary>
    public string LaneId { get; }

    /// <summary>The authenticated subject identifier supplied by the edge.</summary>
    public string Subject { get; }

    /// <summary>The authenticated token record identifier supplied by the edge.</summary>
    public string TokenId { get; }

    /// <summary>The largest allowed DATA payload in either direction for this lane.</summary>
    public int MaxDatagramPayload { get; }

    /// <summary>Completes successfully when the lane can no longer deliver received datagrams; never faults.</summary>
    public Task Completion => _completion.Task;

    internal void Begin()
    {
        _readLoop = ReadLoopAsync();
    }

    /// <summary>Receives the next DATA payload, preserving order.</summary>
    /// <param name="cancellationToken">Cancels only this wait; a canceled wait leaves the lane open.</param>
    /// <returns>The next payload, or null after a peer CLOSE or local close.</returns>
    /// <exception cref="FabricProtocolException">The peer violated the fabric framing or state rules.</exception>
    /// <exception cref="FabricLaneClosedException">The transport was lost or the listener stopped.</exception>
    public async ValueTask<ReadOnlyMemory<byte>?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        while (await _inbound.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (_inbound.Reader.TryRead(out ReadOnlyMemory<byte> payload))
            {
                return payload;
            }
        }

        Exception? fault = Volatile.Read(ref _readFault);
        if (fault is not null)
        {
            ExceptionDispatchInfo.Capture(fault).Throw();
        }

        return null;
    }

    /// <summary>Sends one DATA payload on the lane.</summary>
    /// <param name="datagram">The non-empty payload, at most <see cref="MaxDatagramPayload"/> bytes.</param>
    /// <param name="cancellationToken">
    /// Cancels a wait for the send gate without changing the lane. Cancellation after a write starts
    /// aborts the lane because a partial frame may have reached the peer.
    /// </param>
    /// <returns>A task that completes when both header and payload have been written.</returns>
    /// <exception cref="ArgumentException"><paramref name="datagram"/> is empty.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="datagram"/> exceeds <see cref="MaxDatagramPayload"/>.</exception>
    /// <exception cref="FabricLaneClosedException">The lane is closed or the transport failed.</exception>
    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        if (datagram.IsEmpty)
        {
            throw new ArgumentException("A fabric datagram must not be empty.", nameof(datagram));
        }

        if (datagram.Length > MaxDatagramPayload)
        {
            throw new ArgumentOutOfRangeException(nameof(datagram), datagram.Length, "The fabric datagram exceeds the lane maximum.");
        }

        return SendCoreAsync(datagram, cancellationToken);
    }

    /// <summary>Closes the lane once, sending a best-effort CLOSE frame if the transport is still usable.</summary>
    /// <param name="cancellationToken">Checked before closing starts; once closing starts it always completes.</param>
    /// <returns>A task that completes after the lane has ended and its reader has stopped.</returns>
    public async ValueTask CloseAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Exchange(ref _sendingAllowed, 0);

        await _sendGate.WaitAsync().ConfigureAwait(false);
        try
        {
            // A lane that failed with a protocol or transport fault is already terminal and closed by
            // EndLane. Never race a courtesy CLOSE onto that failed connection.
            if (Interlocked.Exchange(ref _closeFrameSent, 1) == 0 && Volatile.Read(ref _readFault) is null)
            {
                try
                {
                    byte[] closeFrame = FabricFrameCodec.Encode(FabricFrameType.Close, ReadOnlyMemory<byte>.Empty);
                    await _stream.WriteAsync(closeFrame, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    // Closing is best effort: the lane is terminated even when the peer is already gone.
                }
            }
        }
        finally
        {
            _sendGate.Release();
            EndLane(fault: null);
            CloseSocket(graceful: true);
        }

        await _readLoop.ConfigureAwait(false);
    }

    internal void StopFromServer()
    {
        EndLane(new FabricLaneClosedException("The fabric listener stopped."));
    }

    private async ValueTask SendCoreAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        await _sendGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _ended) != 0 || Volatile.Read(ref _sendingAllowed) == 0)
            {
                throw new FabricLaneClosedException("The fabric lane is closed for sending.");
            }

            // The send gate exclusively owns this lane's buffer. One write keeps the
            // header and payload in the same transport operation instead of awaiting twice.
            byte[] frame = _sendBuffer;
            frame[0] = FabricProtocol.Version;
            frame[1] = (byte)FabricFrameType.Data;
            frame[2] = 0;
            frame[3] = 0;
            BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(4, 4), (uint)datagram.Length);
            datagram.Span.CopyTo(frame.AsSpan(FabricProtocol.FrameHeaderSize));

            try
            {
                await _stream.WriteAsync(frame.AsMemory(0, FabricProtocol.FrameHeaderSize + datagram.Length), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                EndLane(new FabricLaneClosedException("A fabric send was canceled after it started; the lane is closed."));
                throw;
            }
            catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException)
            {
                var closure = new FabricLaneClosedException("The fabric transport closed while sending DATA.", exception);
                EndLane(closure);
                ExceptionDispatchInfo.Capture(closure).Throw();
            }
        }
        finally
        {
            _sendGate.Release();
        }
    }

    private async Task ReadLoopAsync()
    {
        Exception? fault = null;
        try
        {
            while (true)
            {
                FabricFrame frame = await FabricFrameCodec.ReadNextAsync(_stream, MaxDatagramPayload, _lifetimeCts.Token).ConfigureAwait(false);
                if (frame.Type == FabricFrameType.Data)
                {
                    try
                    {
                        await _inbound.Writer.WriteAsync(frame.Payload, _lifetimeCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (_lifetimeCts.IsCancellationRequested)
                    {
                        break;
                    }
                    catch (ChannelClosedException)
                    {
                        break;
                    }
                }
                else if (frame.Type == FabricFrameType.Close)
                {
                    await ApplyPeerCloseAsync().ConfigureAwait(false);
                    return;
                }
                else
                {
                    throw new FabricProtocolException("Unexpected fabric frame type after OPEN.");
                }
            }
        }
        catch (OperationCanceledException) when (_lifetimeCts.IsCancellationRequested)
        {
            // A local close, stop, or transport failure already ended the lane.
        }
        catch (FabricLaneException exception)
        {
            fault = exception;
        }
        catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException)
        {
            fault = new FabricLaneClosedException("The fabric peer closed the transport before CLOSE.", exception);
        }
        catch (Exception exception)
        {
            fault = new FabricLaneClosedException("The fabric lane failed.", exception);
        }
        finally
        {
            EndLane(fault);
        }
    }

    private async Task ApplyPeerCloseAsync()
    {
        // Setting this before waiting for the send gate rejects queued sends. Any send already holding the
        // gate finishes before the lane becomes terminal, so no DATA can start after the peer CLOSE.
        Interlocked.Exchange(ref _sendingAllowed, 0);
        try
        {
            await _sendGate.WaitAsync(_lifetimeCts.Token).ConfigureAwait(false);
            try
            {
                EndLane(fault: null);
            }
            finally
            {
                _sendGate.Release();
            }
        }
        catch (OperationCanceledException) when (_lifetimeCts.IsCancellationRequested)
        {
            // Another terminal transition won while this read loop was waiting.
        }
    }

    private void EndLane(Exception? fault)
    {
        if (Interlocked.Exchange(ref _ended, 1) != 0)
        {
            return;
        }

        if (fault is not null)
        {
            Volatile.Write(ref _readFault, fault);
        }

        Interlocked.Exchange(ref _sendingAllowed, 0);
        _inbound.Writer.TryComplete();
        _completion.TrySetResult();
        _lifetimeCts.Cancel();
        if (fault is not null)
        {
            CloseSocket(graceful: false);
        }
    }

    private void CloseSocket(bool graceful)
    {
        if (Interlocked.Exchange(ref _socketClosed, 1) != 0)
        {
            return;
        }

        if (graceful)
        {
            try
            {
                _socket.Shutdown(SocketShutdown.Send);
            }
            catch (Exception)
            {
                // The peer may already have closed the connection.
            }
        }

        try
        {
            _socket.Dispose();
        }
        catch (Exception)
        {
            // Socket disposal is idempotent for the purposes of lane shutdown.
        }
    }
}
