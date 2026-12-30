using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks.Sources;

namespace TsubasaSharp.Exit;

/// <summary>
/// Real-socket UDP connector. Each flow gets a fresh datagram socket of exactly the requested address family,
/// bound to the OS-chosen source port on the wildcard address before it is connected to the authorized destination.
/// </summary>
public sealed class SocketUdpExitConnector : IUdpExitConnector
{
    /// <summary>Default requested receive buffer of each connected UDP exit socket (4 MiB).</summary>
    public const int DefaultSocketReceiveBufferBytes = 4 * 1024 * 1024;

    /// <summary>Smallest accepted explicit receive buffer request (64 KiB).</summary>
    public const int MinimumSocketReceiveBufferBytes = 64 * 1024;

    /// <summary>Largest accepted explicit receive buffer request (16 MiB, excluding OS doubling/limits).</summary>
    public const int MaximumSocketReceiveBufferBytes = 16 * 1024 * 1024;

    /// <summary>Creates a connector that requests <see cref="DefaultSocketReceiveBufferBytes"/>. </summary>
    public SocketUdpExitConnector() : this(DefaultSocketReceiveBufferBytes)
    {
    }

    /// <summary>
    /// Creates a connector that asks the operating system for an explicit receive buffer on every connected exit
    /// socket. On Linux the kernel stores twice the requested value and caps it at <c>net.core.rmem_max</c>; other
    /// platforms may also clamp it. The request is applied only to UDP exit sockets created here, never to TCP sockets.
    /// </summary>
    /// <param name="socketReceiveBufferBytes">Requested SO_RCVBUF in bytes, 64 KiB..16 MiB.</param>
    public SocketUdpExitConnector(int socketReceiveBufferBytes)
    {
        if (socketReceiveBufferBytes < MinimumSocketReceiveBufferBytes || socketReceiveBufferBytes > MaximumSocketReceiveBufferBytes)
            throw new ArgumentOutOfRangeException(nameof(socketReceiveBufferBytes), socketReceiveBufferBytes,
                $"SocketReceiveBufferBytes must be between {MinimumSocketReceiveBufferBytes} and {MaximumSocketReceiveBufferBytes} bytes.");
        SocketReceiveBufferBytes = socketReceiveBufferBytes;
    }

    /// <summary>The explicit receive buffer size requested for each newly created connected UDP exit socket.</summary>
    public int SocketReceiveBufferBytes { get; }

    /// <inheritdoc />
    public async ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        AddressFamily family = request.DestinationAddress.AddressFamily;
        Socket? socket = null;
        try
        {
            socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
            socket.ReceiveBufferSize = SocketReceiveBufferBytes;
            if (family == AddressFamily.InterNetworkV6)
                socket.DualMode = false;
            IPAddress wildcard = family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any;
            socket.Bind(new IPEndPoint(wildcard, 0));
            await socket.ConnectAsync(
                new IPEndPoint(request.DestinationAddress, request.DestinationPort),
                cancellationToken).ConfigureAwait(false);
            return new SocketUdpExitConnection(socket);
        }
        catch
        {
            socket?.Dispose();
            throw;
        }
    }

    private sealed class SocketUdpExitConnection : IUdpExitConnection
    {
        private sealed class ReceiveSlot : IValueTaskSource<UdpExitReceiveResult>
        {
            internal ManualResetValueTaskSourceCore<UdpExitReceiveResult> Source = new();
            internal ValueTask<int> Pending;
            internal readonly Action OnCompleted;
            internal int Busy;
            private readonly SocketUdpExitConnection _owner;

            internal ReceiveSlot(SocketUdpExitConnection owner)
            {
                _owner = owner;
                OnCompleted = Complete;
            }

            private void Complete()
            {
                try
                {
                    UdpExitReceiveResult result;
                    try
                    {
                        result = new UdpExitReceiveResult(Pending.GetAwaiter().GetResult(), false);
                    }
                    catch (Exception exception) when (exception is SocketException { SocketErrorCode: SocketError.MessageSize })
                    {
                        result = new UdpExitReceiveResult(0, true);
                    }
                    catch (Exception exception)
                    {
                        // Cancellation and teardown errors are not delivered inline on the socket completion thread.
                        Source.RunContinuationsAsynchronously = true;
                        Interlocked.Decrement(ref _owner._pendingReceives);
                        Source.SetException(exception);
                        return;
                    }
                    Interlocked.Decrement(ref _owner._pendingReceives);
                    Source.SetResult(result);
                }
                finally
                {
                    Volatile.Write(ref Busy, 0);
                }
            }

            UdpExitReceiveResult IValueTaskSource<UdpExitReceiveResult>.GetResult(short token) => Source.GetResult(token);
            ValueTaskSourceStatus IValueTaskSource<UdpExitReceiveResult>.GetStatus(short token) => Source.GetStatus(token);
            void IValueTaskSource<UdpExitReceiveResult>.OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags) =>
                Source.OnCompleted(continuation, state, token, flags);
        }

        private readonly Socket _socket;
        private readonly List<ReceiveSlot> _receiveSlots = new();
        private readonly object _slotsGate = new();
        private int _pendingReceives;
        private int _disposed;

        internal SocketUdpExitConnection(Socket socket)
        {
            _socket = socket;
            LocalEndPoint = socket.LocalEndPoint
                ?? throw new InvalidOperationException("The connected UDP socket has no local endpoint.");
        }

        public EndPoint LocalEndPoint { get; }

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return SendCoreAsync(datagram, cancellationToken);
        }

        public ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (cancellationToken.IsCancellationRequested)
                return ValueTask.FromCanceled<UdpExitReceiveResult>(cancellationToken);
            // When a burst has already queued datagrams in the socket buffer, take the synchronous path
            // instead of registering an overlapped receive and paying an IOCP/ThreadPool hop per datagram.
            if (Volatile.Read(ref _pendingReceives) == 0)
            {
                try
                {
                    if (_socket.Available > 0)
                    {
                        int availableLength = _socket.Receive(buffer.Span, SocketFlags.None);
                        return new ValueTask<UdpExitReceiveResult>(new UdpExitReceiveResult(availableLength, false));
                    }
                }
                catch (Exception exception) when (exception is not SocketException { SocketErrorCode: SocketError.WouldBlock or SocketError.TryAgain })
                {
                    return FailedOrOversized(exception);
                }
                catch (Exception)
                {
                    // A concurrent state change emptied the socket between Available and Receive; use the async path.
                }
            }

            ReceiveSlot slot = AcquireReceiveSlot();
            slot.Source.Reset();
            short version = slot.Source.Version;
            Interlocked.Increment(ref _pendingReceives);
            ValueTask<int> pending;
            try
            {
                pending = _socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken);
            }
            catch (Exception exception)
            {
                Interlocked.Decrement(ref _pendingReceives);
                Volatile.Write(ref slot.Busy, 0);
                return FailedOrOversized(exception);
            }
            if (pending.IsCompleted)
            {
                try
                {
                    return new ValueTask<UdpExitReceiveResult>(new UdpExitReceiveResult(pending.GetAwaiter().GetResult(), false));
                }
                catch (Exception exception)
                {
                    return FailedOrOversized(exception);
                }
                finally
                {
                    Interlocked.Decrement(ref _pendingReceives);
                    Volatile.Write(ref slot.Busy, 0);
                }
            }
            slot.Pending = pending;
            try
            {
                pending.GetAwaiter().UnsafeOnCompleted(slot.OnCompleted);
            }
            catch (Exception exception)
            {
                Interlocked.Decrement(ref _pendingReceives);
                slot.Pending = default;
                Volatile.Write(ref slot.Busy, 0);
                return FailedOrOversized(exception);
            }
            return new ValueTask<UdpExitReceiveResult>(slot, version);
        }

        private ReceiveSlot AcquireReceiveSlot()
        {
            lock (_slotsGate)
            {
                for (int i = 0; i < _receiveSlots.Count; i++)
                {
                    ReceiveSlot candidate = _receiveSlots[i];
                    if (Volatile.Read(ref candidate.Busy) == 0)
                    {
                        Volatile.Write(ref candidate.Busy, 1);
                        return candidate;
                    }
                }
                var slot = new ReceiveSlot(this);
                Volatile.Write(ref slot.Busy, 1);
                _receiveSlots.Add(slot);
                return slot;
            }
        }

        private static ValueTask<UdpExitReceiveResult> FailedOrOversized(Exception exception) =>
            exception is SocketException { SocketErrorCode: SocketError.MessageSize }
                ? new ValueTask<UdpExitReceiveResult>(new UdpExitReceiveResult(0, true))
                : ValueTask.FromException<UdpExitReceiveResult>(exception);

        /// <inheritdoc />
        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                _socket.Dispose();
            return ValueTask.CompletedTask;
        }

        private async ValueTask SendCoreAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        {
            int sent = await _socket.SendAsync(datagram, SocketFlags.None, cancellationToken).ConfigureAwait(false);
            if (sent != datagram.Length)
                throw new IOException("The UDP socket did not accept the complete datagram.");
        }

    }
}