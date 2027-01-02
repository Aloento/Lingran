using System.Buffers;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Lingran.Exit;

/// <summary>Testable seam beneath <see cref="SystemIcmpExitConnector"/> for one destination-bound echo transport.</summary>
internal interface IIcmpEchoTransport : IAsyncDisposable
{
    ValueTask<IcmpEchoReply> EchoAsync(ReadOnlyMemory<byte> payload, TimeSpan timeout, CancellationToken cancellationToken = default);
}

/// <summary>
/// Real system ICMP/ICMPv6 echo connector. On Unix each connection uses an unprivileged ping datagram socket when the
/// platform permits it and falls back to a raw ICMP socket when necessary; Windows uses the system ICMP API through
/// <see cref="Ping"/>. Missing permission raises a clear <see cref="UnauthorizedAccessException"/>; errors are never swallowed
/// and no exception causes a direct data path to be substituted.
/// </summary>
public sealed class SystemIcmpExitConnector : IIcmpExitConnector
{
    /// <summary>Default wait for one echo reply (two seconds).</summary>
    public static readonly TimeSpan DefaultEchoTimeout = TimeSpan.FromSeconds(2);

    /// <summary>Largest echo payload accepted by the platform ICMP paths and the connector (65500 bytes).</summary>
    public const int MaxEchoPayloadBytes = 65500;

    private readonly Func<IcmpExitRequest, IIcmpEchoTransport> _transportFactory;

    /// <summary>Creates a connector with <see cref="DefaultEchoTimeout"/>.</summary>
    public SystemIcmpExitConnector() : this(DefaultEchoTimeout)
    {
    }

    /// <summary>Creates a connector with an explicit per-echo reply deadline.</summary>
    /// <param name="echoTimeout">Deadline from 1 ms to 5 minutes per echo attempt.</param>
    public SystemIcmpExitConnector(TimeSpan echoTimeout)
        : this(echoTimeout, static request => CreatePlatformTransport(request))
    {
    }

    internal SystemIcmpExitConnector(Func<IcmpExitRequest, IIcmpEchoTransport> transportFactory)
        : this(DefaultEchoTimeout, transportFactory)
    {
    }

    internal SystemIcmpExitConnector(TimeSpan echoTimeout, Func<IcmpExitRequest, IIcmpEchoTransport> transportFactory)
    {
        if (echoTimeout < TimeSpan.FromMilliseconds(1) || echoTimeout > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(echoTimeout), echoTimeout, "EchoTimeout must be between 1 millisecond and 5 minutes.");
        ArgumentNullException.ThrowIfNull(transportFactory);
        EchoTimeout = echoTimeout;
        _transportFactory = transportFactory;
    }

    /// <summary>Per-echo reply deadline applied to every connection created by this connector.</summary>
    public TimeSpan EchoTimeout { get; }

    /// <inheritdoc />
    public ValueTask<IIcmpExitConnection> ConnectAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        IIcmpEchoTransport transport;
        try
        {
            transport = _transportFactory(request);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or SocketException or PlatformNotSupportedException or IOException)
        {
            throw;
        }
        if (transport is null)
            throw new InvalidOperationException("The ICMP echo transport factory did not return a connection.");
        return ValueTask.FromResult<IIcmpExitConnection>(new Connection(transport, EchoTimeout));
    }

    private static IIcmpEchoTransport CreatePlatformTransport(IcmpExitRequest request)
        => OperatingSystem.IsWindows()
            ? new WindowsPingTransport(request.DestinationAddress)
            : SocketIcmpEchoTransport.Create(request);

    private sealed class Connection : IIcmpExitConnection
    {
        private readonly IIcmpEchoTransport _transport;
        private readonly TimeSpan _echoTimeout;
        private int _disposed;

        internal Connection(IIcmpEchoTransport transport, TimeSpan echoTimeout)
        {
            _transport = transport;
            _echoTimeout = echoTimeout;
        }

        public async ValueTask<IcmpEchoReply> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (payload.Length > MaxEchoPayloadBytes)
                throw new ArgumentOutOfRangeException(nameof(payload), $"The ICMP echo payload cannot exceed {MaxEchoPayloadBytes} bytes.");
            cancellationToken.ThrowIfCancellationRequested();
            IcmpEchoReply reply = await _transport.EchoAsync(payload, _echoTimeout, cancellationToken).ConfigureAwait(false);
            return reply.Received ? reply : new IcmpEchoReply(false, ReadOnlyMemory<byte>.Empty);
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            await _transport.DisposeAsync().ConfigureAwait(false);
        }
    }

    private sealed class WindowsPingTransport : IIcmpEchoTransport
    {
        private readonly IPAddress _destination;
        private readonly Ping _ping = new();
        private readonly SemaphoreSlim _gate = new(1, 1);
        private int _disposed;

        internal WindowsPingTransport(IPAddress destination)
        {
            _destination = destination;
        }

        public async ValueTask<IcmpEchoReply> EchoAsync(ReadOnlyMemory<byte> payload, TimeSpan timeout, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                cancellationToken.ThrowIfCancellationRequested();
                PingReply reply;
                try
                {
                    reply = await _ping.SendPingAsync(_destination, timeout, payload.ToArray(), null, cancellationToken).ConfigureAwait(false);
                }
                catch (PingException exception)
                {
                    throw new IOException("The system ICMP echo request failed.", exception);
                }
                catch (InvalidOperationException exception)
                {
                    throw new IOException("The system ICMP echo request failed.", exception);
                }
                if (reply.Status != IPStatus.Success)
                    return new IcmpEchoReply(false, ReadOnlyMemory<byte>.Empty);
                byte[] data = reply.Buffer ?? [];
                if (!data.AsSpan().SequenceEqual(payload.Span))
                    return new IcmpEchoReply(false, ReadOnlyMemory<byte>.Empty);
                return new IcmpEchoReply(true, data);
            }
            finally
            {
                try { _gate.Release(); } catch (ObjectDisposedException) { }
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { await _gate.WaitAsync().ConfigureAwait(false); }
            catch (ObjectDisposedException) { return; }
            try
            {
                _ping.Dispose();
            }
            finally
            {
                try { _gate.Release(); } catch (ObjectDisposedException) { }
                _gate.Dispose();
            }
        }
    }

    private sealed class SocketIcmpEchoTransport : IIcmpEchoTransport
    {
        private const int ReceiveBufferBytes = 70_000;
        private static readonly IcmpEchoReply TimeoutReply = new(false, ReadOnlyMemory<byte>.Empty);
        private readonly Socket _socket;
        private readonly IPAddress _destination;
        private readonly IPAddress _localAddress;
        private readonly ushort _identifier;
        private readonly bool _isIpv6;
        private readonly bool _isRaw;
        private readonly bool _enforceIdentifier;
        private readonly SemaphoreSlim _gate = new(1, 1);
        private ushort _sequence = (ushort)Random.Shared.Next(0, 65536);
        private int _disposed;

        private SocketIcmpEchoTransport(Socket socket, IPAddress destination, IPAddress localAddress, ushort identifier, bool isRaw, bool enforceIdentifier)
        {
            _socket = socket;
            _destination = destination;
            _localAddress = localAddress;
            _identifier = identifier;
            _isIpv6 = destination.AddressFamily == AddressFamily.InterNetworkV6;
            _isRaw = isRaw;
            _enforceIdentifier = enforceIdentifier;
        }

        internal static SocketIcmpEchoTransport Create(IcmpExitRequest request)
        {
            AddressFamily family = request.DestinationAddress.AddressFamily;
            ProtocolType protocol = family == AddressFamily.InterNetworkV6 ? ProtocolType.IcmpV6 : ProtocolType.Icmp;
            Socket? socket = null;
            IPAddress localAddress = IPAddress.None;
            SocketException? datagramFailure = null;
            try
            {
                socket = CreateConnectedSocket(family, SocketType.Dgram, protocol, request.DestinationAddress, out localAddress);
            }
            catch (SocketException exception)
            {
                datagramFailure = exception;
            }
            if (socket is not null)
            {
                int localPort = ((IPEndPoint)socket.LocalEndPoint!).Port;
                return new SocketIcmpEchoTransport(socket, request.DestinationAddress, localAddress, (ushort)(localPort & 0xFFFF), isRaw: false, enforceIdentifier: false);
            }
            try
            {
                socket = CreateConnectedSocket(family, SocketType.Raw, protocol, request.DestinationAddress, out localAddress);
            }
            catch (SocketException rawFailure) when (rawFailure.SocketErrorCode == SocketError.AccessDenied)
            {
                throw new UnauthorizedAccessException(
                    "The operating system denied both unprivileged ICMP echo sockets and raw ICMP sockets. Grant ping socket access (for example net.ipv4.ping_group_range on Linux) or the required raw-socket capability.",
                    rawFailure);
            }
            catch (SocketException rawFailure)
            {
                throw new IOException(
                    "The operating system could not open an ICMP echo socket for the requested address family.",
                    new AggregateException(datagramFailure!, rawFailure));
            }
            return new SocketIcmpEchoTransport(socket, request.DestinationAddress, localAddress, NextIdentifier(), isRaw: true, enforceIdentifier: true);
        }

        private static ushort NextIdentifier()
        {
            ushort identifier = (ushort)Random.Shared.Next(1, 65536);
            return identifier;
        }

        private static Socket CreateConnectedSocket(
            AddressFamily family, SocketType socketType, ProtocolType protocolType, IPAddress destination, out IPAddress localAddress)
        {
            Socket? socket = null;
            try
            {
                socket = new Socket(family, socketType, protocolType);
                try
                {
                    socket.ReceiveBufferSize = 256 * 1024;
                    socket.SendBufferSize = 256 * 1024;
                }
                catch (SocketException)
                {
                }
                // Linux rejects IPV6_V6ONLY toggling on raw ICMPv6 sockets with EINVAL; raw ICMPv6
                // sockets are inherently IPv6-only and must not have DualMode configured.
                if (family == AddressFamily.InterNetworkV6 && socketType != SocketType.Raw) socket.DualMode = false;
                socket.Bind(new IPEndPoint(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
                socket.Connect(new IPEndPoint(destination, 0));
                localAddress = (socket.LocalEndPoint as IPEndPoint)?.Address
                    ?? throw new InvalidOperationException("The ICMP echo socket has no local address after connecting.");
                return socket;
            }
            catch
            {
                socket?.Dispose();
                throw;
            }
        }

        public async ValueTask<IcmpEchoReply> EchoAsync(ReadOnlyMemory<byte> payload, TimeSpan timeout, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                cancellationToken.ThrowIfCancellationRequested();
                ushort sequence = unchecked(++_sequence);
                if (sequence == 0) sequence = unchecked(++_sequence);
                int requestLength = IcmpEchoPacket.HeaderLength + payload.Length;
                byte[] request = ArrayPool<byte>.Shared.Rent(requestLength);
                byte[]? receive = null;
                try
                {
                    int built = IcmpEchoPacket.BuildRequest(
                        request.AsSpan(0, requestLength), _localAddress, _destination, _identifier, sequence, payload.Span, computeChecksum: _isRaw);
                    using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    timeoutCts.CancelAfter(timeout);
                    try
                    {
                        await _socket.SendAsync(request.AsMemory(0, built), SocketFlags.None, timeoutCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                    {
                        return TimeoutReply;
                    }
                    catch (SocketException exception) when (IsTimeout(exception, timeoutCts, cancellationToken))
                    {
                        return TimeoutReply;
                    }
                    receive = ArrayPool<byte>.Shared.Rent(ReceiveBufferBytes);
                    while (true)
                    {
                        int read;
                        try
                        {
                            read = await _socket.ReceiveAsync(receive.AsMemory(0, ReceiveBufferBytes), SocketFlags.None, timeoutCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                        {
                            return TimeoutReply;
                        }
                        catch (SocketException exception) when (IsTimeout(exception, timeoutCts, cancellationToken))
                        {
                            return TimeoutReply;
                        }
                        if (read <= 0) continue;
                        if (IcmpEchoPacket.TryParseReply(
                                receive.AsMemory(0, read),
                                rawIpv4Socket: _isRaw && !_isIpv6,
                                rawIpv6Socket: _isRaw && _isIpv6,
                                _destination,
                                _identifier,
                                _enforceIdentifier,
                                sequence,
                                payload.Span,
                                out ReadOnlyMemory<byte> replyPayload))
                        {
                            return new IcmpEchoReply(true, replyPayload.ToArray());
                        }
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(request);
                    if (receive is not null) ArrayPool<byte>.Shared.Return(receive);
                }
            }
            finally
            {
                try { _gate.Release(); } catch (ObjectDisposedException) { }
            }
        }

        private static bool IsTimeout(SocketException exception, CancellationTokenSource timeoutCts, CancellationToken caller)
            => !caller.IsCancellationRequested
                && timeoutCts.IsCancellationRequested
                && exception.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted or SocketError.TimedOut or SocketError.WouldBlock;

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                try { _socket.Dispose(); } catch (Exception) { }
                try { _gate.Dispose(); } catch (Exception) { }
            }
            return ValueTask.CompletedTask;
        }
    }
}
