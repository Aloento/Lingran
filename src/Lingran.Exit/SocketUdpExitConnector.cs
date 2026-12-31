using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks.Sources;

namespace Lingran.Exit;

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

    /// <summary>
    /// Maps abort errors a canceled socket receive can surface to <see cref="OperationCanceledException"/>. .NET's
    /// Socket.ReceiveAsync normally translates these errors, but its synchronous-completion path (taken when the
    /// cancellation callback races operation setup) returns the raw SocketException. Only abort codes observed after
    /// the caller's token requested cancellation are mapped; unrelated socket failures stay untouched.
    /// </summary>
    internal static Exception TranslateCanceledReceive(Exception exception, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested
            && exception is SocketException socketException
            && socketException.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted or SocketError.NotSocket)
        {
            return new OperationCanceledException("The UDP receive was canceled.", exception, cancellationToken);
        }
        return exception;
    }

    private sealed class SocketUdpExitConnection : IUdpExitConnection, IUdpExitFastConnection
    {
        private sealed class ReceiveSlot : IValueTaskSource<UdpExitReceiveResult>
        {
            internal const int Free = 0;
            internal const int Active = 1;
            internal const int ResultPending = 2;
            internal const int ConsumedWhileCompleting = 3;

            internal ManualResetValueTaskSourceCore<UdpExitReceiveResult> Source = new();
            internal ValueTask<int> Pending;
            internal CancellationToken CancellationToken;
            internal readonly Action OnCompleted;
            internal int State;

            internal ReceiveSlot()
            {
                OnCompleted = Complete;
            }

            private void Complete()
            {
                UdpExitReceiveResult result;
                Exception? error = null;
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
                    result = default;
                    error = TranslateCanceledReceive(exception, CancellationToken);
                }
                Pending = default;
                CancellationToken = default;
                if (error is not null)
                {
                    // Cancellation and teardown errors are not delivered inline on the socket completion thread.
                    Source.RunContinuationsAsynchronously = true;
                    try { Source.SetException(error); }
                    finally { FinishCompletion(); }
                }
                else
                {
                    Source.RunContinuationsAsynchronously = false;
                    try { Source.SetResult(result); }
                    finally { FinishCompletion(); }
                }
            }

            private void FinishCompletion()
            {
                if (Interlocked.CompareExchange(ref State, ResultPending, Active) == ConsumedWhileCompleting)
                    Volatile.Write(ref State, Free);
            }

            UdpExitReceiveResult IValueTaskSource<UdpExitReceiveResult>.GetResult(short token)
            {
                try
                {
                    return Source.GetResult(token);
                }
                finally
                {
                    // Keep the slot reserved until its awaiter has consumed the result or exception. If the producer
                    // is still inside SetResult/SetException, its FinishCompletion call releases the slot instead.
                    if (Interlocked.CompareExchange(ref State, ConsumedWhileCompleting, Active) == ResultPending)
                        Volatile.Write(ref State, Free);
                }
            }

            ValueTaskSourceStatus IValueTaskSource<UdpExitReceiveResult>.GetStatus(short token) => Source.GetStatus(token);
            void IValueTaskSource<UdpExitReceiveResult>.OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags) =>
                Source.OnCompleted(continuation, state, token, flags);
        }

        private readonly Socket _socket;
        private readonly List<ReceiveSlot> _receiveSlots = new();
        private readonly object _slotsGate = new();
        private LinuxUdpExitBatchReceiver? _batchReceiver;
        private int _fastReceiveInitialized;
        private int _disposed;

        internal SocketUdpExitConnection(Socket socket)
        {
            _socket = socket;
            LocalEndPoint = socket.LocalEndPoint
                ?? throw new InvalidOperationException("The connected UDP socket has no local endpoint.");
            Interlocked.Increment(ref UdpExitTelemetryCounters.ActiveConnections);
            Interlocked.Increment(ref UdpExitTelemetryCounters.ConnectionsStarted);
        }

        public EndPoint LocalEndPoint { get; }

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (cancellationToken.IsCancellationRequested)
                return ValueTask.FromCanceled(cancellationToken);
            Interlocked.Increment(ref UdpExitTelemetryCounters.SendCalls);
            try
            {
                // Connected UDP sends almost always complete without blocking. Avoid allocating an async
                // state machine and a socket awaitable on that common path; WouldBlock keeps the fully
                // cancellable asynchronous fallback.
                int sent = _socket.Send(datagram.Span, SocketFlags.None);
                if (sent != datagram.Length)
                {
                    Interlocked.Increment(ref UdpExitTelemetryCounters.SendErrors);
                    return ValueTask.FromException(new IOException("The UDP socket did not accept the complete datagram."));
                }
                Interlocked.Increment(ref UdpExitTelemetryCounters.SendSyncCompleted);
                Interlocked.Add(ref UdpExitTelemetryCounters.SendBytes, sent);
                return ValueTask.CompletedTask;
            }
            catch (SocketException exception) when (exception.SocketErrorCode == SocketError.WouldBlock)
            {
                Interlocked.Increment(ref UdpExitTelemetryCounters.SendAsyncFallbacks);
                return SendCoreAsync(datagram, cancellationToken);
            }
            catch (Exception exception)
            {
                Interlocked.Increment(ref UdpExitTelemetryCounters.SendErrors);
                return ValueTask.FromException(exception);
            }
        }

        bool IUdpExitFastConnection.IsFastReceiveAvailable => OperatingSystem.IsLinux();

        bool IUdpExitFastConnection.IsLinuxBatchReceive => Volatile.Read(ref _batchReceiver) is not null;

        UdpExitReceiveResult? IUdpExitFastConnection.TryReceiveFast(Memory<byte> buffer)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (buffer.Length < UdpExitProtocol.MaxDatagramPayloadBytes)
            {
                // The server always passes its maximum-size pooled receive buffer. Keep smaller callers on
                // the managed API so oversized-message semantics stay exact.
                throw new InvalidOperationException("Fast UDP exit receive requires a maximum-size datagram buffer.");
            }
            if (Interlocked.Exchange(ref _fastReceiveInitialized, 1) == 0)
            {
                _batchReceiver = LinuxUdpExitBatchReceiver.TryCreate(_socket, UdpExitProtocol.MaxDatagramPayloadBytes);
                if (_batchReceiver is null)
                {
                    Interlocked.Increment(ref UdpExitTelemetryCounters.LinuxBatchFallbacks);
                    try { _socket.ReceiveTimeout = LinuxUdpExitBatchReceiver.WaitTimeoutMs; } catch (SocketException) { }
                }
            }
            Interlocked.Increment(ref UdpExitTelemetryCounters.ReceiveCalls);
            LinuxUdpExitBatchReceiver? batch = _batchReceiver;
            UdpExitReceiveResult result;
            if (batch is not null)
            {
                if (!batch.TryReceiveNext(buffer.Span, out result)) return null;
            }
            else
            {
                try
                {
                    int received = _socket.Receive(buffer.Span, SocketFlags.None);
                    result = new UdpExitReceiveResult(received, false);
                }
                catch (SocketException exception) when (exception.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock or SocketError.Interrupted)
                {
                    return null;
                }
                catch (SocketException exception) when (exception.SocketErrorCode == SocketError.MessageSize)
                {
                    Interlocked.Increment(ref UdpExitTelemetryCounters.ReceiveOversized);
                    result = new UdpExitReceiveResult(0, true);
                }
            }
            Interlocked.Increment(ref UdpExitTelemetryCounters.ReceiveBytes);
            if (result.Oversized) Interlocked.Increment(ref UdpExitTelemetryCounters.ReceiveOversized);
            return result;
        }

        public ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (cancellationToken.IsCancellationRequested)
                return ValueTask.FromCanceled<UdpExitReceiveResult>(cancellationToken);

            ReceiveSlot slot = AcquireReceiveSlot();
            slot.Source.Reset();
            short version = slot.Source.Version;
            ValueTask<int> pending;
            try
            {
                pending = _socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken);
            }
            catch (Exception exception)
            {
                ReleaseUnusedSlot(slot);
                return FailedOrOversized(exception, cancellationToken);
            }
            if (pending.IsCompleted)
            {
                try
                {
                    return new ValueTask<UdpExitReceiveResult>(new UdpExitReceiveResult(pending.GetAwaiter().GetResult(), false));
                }
                catch (Exception exception)
                {
                    return FailedOrOversized(exception, cancellationToken);
                }
                finally
                {
                    ReleaseUnusedSlot(slot);
                }
            }
            slot.Pending = pending;
            slot.CancellationToken = cancellationToken;
            try
            {
                pending.GetAwaiter().UnsafeOnCompleted(slot.OnCompleted);
            }
            catch (Exception exception)
            {
                slot.Pending = default;
                slot.CancellationToken = default;
                ReleaseUnusedSlot(slot);
                return FailedOrOversized(exception, cancellationToken);
            }
            return new ValueTask<UdpExitReceiveResult>(slot, version);
        }

        private static void ReleaseUnusedSlot(ReceiveSlot slot) => Volatile.Write(ref slot.State, ReceiveSlot.Free);

        private ReceiveSlot AcquireReceiveSlot()
        {
            lock (_slotsGate)
            {
                for (int i = 0; i < _receiveSlots.Count; i++)
                {
                    ReceiveSlot candidate = _receiveSlots[i];
                    if (Volatile.Read(ref candidate.State) == ReceiveSlot.Free
                        && Interlocked.CompareExchange(ref candidate.State, ReceiveSlot.Active, ReceiveSlot.Free) == ReceiveSlot.Free)
                        return candidate;
                }
                var slot = new ReceiveSlot();
                Volatile.Write(ref slot.State, ReceiveSlot.Active);
                _receiveSlots.Add(slot);
                return slot;
            }
        }

        private static ValueTask<UdpExitReceiveResult> FailedOrOversized(Exception exception, CancellationToken cancellationToken)
        {
            if (exception is SocketException { SocketErrorCode: SocketError.MessageSize })
                return new ValueTask<UdpExitReceiveResult>(new UdpExitReceiveResult(0, true));
            return ValueTask.FromException<UdpExitReceiveResult>(TranslateCanceledReceive(exception, cancellationToken));
        }

        /// <inheritdoc />
        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _socket.Dispose();
                _batchReceiver?.Dispose();
                _batchReceiver = null;
                Interlocked.Decrement(ref UdpExitTelemetryCounters.ActiveConnections);
            }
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
