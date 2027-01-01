using System.Diagnostics;
using System.Buffers;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks.Sources;
using System.Threading.Channels;
using Meziantou.Framework.MsQuic.Interop;

namespace Meziantou.Framework.MsQuic;

/// <summary>A QUIC connection: its streams and its datagrams (RFC 9221).</summary>
/// <remarks>
/// Create a client connection with <see cref="ConnectAsync"/>, or accept one with
/// <see cref="MsQuicListener.AcceptConnectionAsync"/>. Dispose the connection to close it: disposing closes it with
/// <see cref="MsQuicConnectionOptions.DefaultCloseErrorCode"/> unless <see cref="CloseAsync"/> closed it.
/// </remarks>
public sealed class MsQuicConnection : IAsyncDisposable
{
    // The datagram size MsQuic allows before it knows the path (QuicDatagramOnSendStateChanged in datagram.c): the
    // 1,200-byte UDP payload of a 1,280-byte IPv6 MTU, minus a short header with an 8-byte connection ID (5 + 8 bytes),
    // the datagram frame header (3 bytes) and the AEAD tag (16 bytes)
    private const int InitialMaxDatagramSendSize = 1200 - (5 + 8) - 3 - 16;

    private readonly MsQuicApi _api;
    private readonly MsQuicSafeHandle _handle;
    private readonly bool _isServer;
    private readonly TaskCompletionSource _connected = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _shutdownComplete = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<MsQuicException> _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);

    // Canceled when the connection is closed, to stop the work started for it (the options callback of a listener)
    private readonly CancellationTokenSource _closedCancellation = new();
    private readonly Channel<MsQuicStream> _inboundStreams = Channel.CreateUnbounded<MsQuicStream>(new UnboundedChannelOptions { SingleWriter = true });
    private Channel<byte[]> _receivedDatagrams = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(1024) { FullMode = BoundedChannelFullMode.DropOldest, SingleWriter = true });
    private readonly object _datagramSendPoolLock = new();
    private DatagramSendPool? _datagramSendPool;
    private readonly object _datagramReceiveGate = new();
    private readonly Queue<byte[]> _datagramHandlerBacklog = new();
    private MsQuicDatagramReceivedHandler? _datagramReceiveHandler;
    private bool _datagramHandlerDrainActive;
    private TaskCompletionSource? _datagramHandlerDrainCompletion;
    private long _datagramSendPoolFullDrops;
    private MsQuicConnectionOptions? _options;
    private MsQuicSafeHandle? _configuration;
    private SslClientAuthenticationOptions? _clientAuthenticationOptions;
    private string _targetHostName = "";
    private X509Certificate2? _remoteCertificate;
    private Exception? _certificateValidationException;
    private volatile MsQuicException? _closeException;
    private volatile bool _datagramSendEnabled;
    private volatile int _maxDatagramSendSize;
    private const int MaxPooledDatagramOperations = 256;
    private readonly object _datagramPoolGate = new();
    private readonly Stack<DatagramSendOperation> _datagramPool = new();
    private int _datagramPoolDisposed;
    private bool _datagramStateChanged;
    private bool _started;
    private int _closeRequested;
    private int _disposed;

    private MsQuicConnection(MsQuicApi api, bool isServer)
    {
        _api = api;
        _isServer = isServer;
        var context = GCHandle.Alloc(this);
        unsafe
        {
            nint handle;
            var status = api.Table->ConnectionOpen(api.Registration, &NativeCallback, (void*)GCHandle.ToIntPtr(context), &handle);
            if (MsQuicStatus.IsFailure(status))
            {
                context.Free();
                MsQuicApi.ThrowIfFailure(status, "ConnectionOpen");
            }

            _handle = new MsQuicSafeHandle(handle, api.Table->ConnectionClose, context);
        }
    }

    // A connection received by a listener (QUIC_LISTENER_EVENT_NEW_CONNECTION)
    private MsQuicConnection(MsQuicApi api, nint handle, QuicNewConnectionInfo* info)
    {
        unsafe
        {
            _api = api;
            _isServer = true;
            _started = true;
            var context = GCHandle.Alloc(this);
            _handle = new MsQuicSafeHandle(handle, api.Table->ConnectionClose, context);
            api.Table->SetCallbackHandler(handle, (delegate* unmanaged[Cdecl]<nint, void*, QuicConnectionEvent*, int>)&NativeCallback, (void*)GCHandle.ToIntPtr(context));
            LocalEndPoint = MsQuicAddress.Read(new ReadOnlySpan<byte>(info->LocalAddress, MsQuicAddress.Size));
            RemoteEndPoint = MsQuicAddress.Read(new ReadOnlySpan<byte>(info->RemoteAddress, MsQuicAddress.Size));
            _targetHostName = MsQuicApi.GetAsciiString(info->ServerName, info->ServerNameLength);
        }
    }

    /// <summary>Gets a value indicating whether MsQuic is available, see <see cref="MsQuicLibrary"/>.</summary>
    public static bool IsSupported => MsQuicLibrary.IsSupported;

    /// <summary>Gets the address of the peer.</summary>
    public IPEndPoint? RemoteEndPoint { get; private set; }

    /// <summary>Gets the local address of the connection.</summary>
    public IPEndPoint? LocalEndPoint { get; private set; }

    /// <summary>Gets the application protocol (ALPN) negotiated during the handshake.</summary>
    public SslApplicationProtocol NegotiatedApplicationProtocol { get; private set; }

    /// <summary>Gets the server name: the target host of a client connection, the server name indication (SNI) the client sent for a server connection.</summary>
    public string TargetHostName => _targetHostName;

    /// <summary>Gets the certificate of the server, for a client connection.</summary>
    public X509Certificate2? RemoteCertificate => _remoteCertificate;

    /// <summary>Gets a value indicating whether datagrams can be sent: both peers enabled them and the connection is established.</summary>
    public bool IsDatagramSendEnabled => _datagramSendEnabled;

    /// <summary>
    /// Installs a synchronous receive callback for incoming RFC 9221 datagrams, replacing the bounded
    /// <see cref="ReceiveDatagramAsync"/> queue while installed. Datagrams that arrived before installation and are
    /// still in the queue are delivered to the handler in arrival order. Payloads are copied when delivery is deferred
    /// by the queue or an active drain, while callbacks not deferred receive the native payload without copying. Pass
    /// <see langword="null"/> to return to the queued API; datagrams received while a handler is installed are not
    /// queued.
    /// MsQuic serializes connection callbacks, and disposal waits for SHUTDOWN_COMPLETE and any active drain of
    /// queued datagrams before clearing the handler, so the handler is never invoked after <see cref="DisposeAsync"/>
    /// completes.
    /// </summary>
    /// <param name="handler">
    /// The callback. Datagrams already queued are delivered synchronously on the calling thread while installing the
    /// handler; later datagrams are delivered on an MsQuic thread. The payload is valid only during the call. The
    /// handler must not dispose the connection synchronously: disposal waits for an active drain callback to return.
    /// </param>
    public void SetDatagramReceiveHandler(MsQuicDatagramReceivedHandler? handler)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var startDrain = false;
        lock (_datagramReceiveGate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            _datagramReceiveHandler = handler;
            if (handler is not null)
            {
                while (_receivedDatagrams.Reader.TryRead(out byte[]? datagram))
                {
                    _datagramHandlerBacklog.Enqueue(datagram);
                }
                if (!_datagramHandlerDrainActive)
                {
                    _datagramHandlerDrainActive = true;
                    _datagramHandlerDrainCompletion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    startDrain = true;
                }
            }
        }
        if (!startDrain)
            return;

        while (true)
        {
            MsQuicDatagramReceivedHandler? currentHandler;
            byte[] datagram;
            lock (_datagramReceiveGate)
            {
                currentHandler = _datagramReceiveHandler;
                if (currentHandler is null || Volatile.Read(ref _disposed) != 0)
                {
                    _datagramHandlerBacklog.Clear();
                    _datagramHandlerDrainActive = false;
                    _datagramHandlerDrainCompletion?.TrySetResult();
                    _datagramHandlerDrainCompletion = null;
                    return;
                }
                if (_datagramHandlerBacklog.Count == 0)
                {
                    _datagramHandlerDrainActive = false;
                    _datagramHandlerDrainCompletion?.TrySetResult();
                    _datagramHandlerDrainCompletion = null;
                    return;
                }
                datagram = _datagramHandlerBacklog.Dequeue();
            }
            try
            {
                currentHandler(datagram);
            }
            catch (Exception ex)
            {
                ReportCallbackException(ex);
            }
        }
    }

    /// <summary>Gets the maximum size of a datagram payload. It can grow during the connection, as path MTU discovery finds a larger MTU.</summary>
    public int MaxDatagramSendSize => _datagramSendEnabled ? _maxDatagramSendSize : 0;

    /// <summary>Gets the number of <see cref="TrySendDatagram(ReadOnlySpan{byte})"/> calls dropped because all pooled send slots were in use.</summary>
    public long DatagramSendPoolFullDrops => Interlocked.Read(ref _datagramSendPoolFullDrops);

    /// <summary>Default payload capacity of each pooled send slot; larger <see cref="TrySendDatagram(ReadOnlySpan{byte})"/> calls grow their slot on demand.</summary>
    public const int DatagramSendPoolSlotCapacity = 2048;

    /// <summary>
    /// Gets a task that completes when the connection is closed, with the exception that describes why: an exception
    /// whose <see cref="MsQuicException.Error"/> is <see cref="MsQuicError.ConnectionAborted"/> when the peer closed it,
    /// <see cref="MsQuicError.OperationAborted"/> when it was closed locally...
    /// </summary>
    public Task<MsQuicException> Closed => _closed.Task;

    internal MsQuicException? CloseException => _closeException;

    internal CancellationToken ClosedToken => _closedCancellation.Token;

    /// <summary>Connects to a QUIC server.</summary>
    /// <exception cref="PlatformNotSupportedException">MsQuic is not available.</exception>
    /// <exception cref="MsQuicException">The connection failed.</exception>
    public static async ValueTask<MsQuicConnection> ConnectAsync(MsQuicClientConnectionOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        MsQuicClientConnectionOptions.Validate(options);
        var api = MsQuicApi.Get();

        string targetHost;
        IPAddress[] addresses;
        int port;
        switch (options.RemoteEndPoint)
        {
            case IPEndPoint ipEndPoint:
                targetHost = options.ClientAuthenticationOptions.TargetHost ?? ipEndPoint.Address.ToString();
                addresses = [ipEndPoint.Address];
                port = ipEndPoint.Port;
                break;

            case DnsEndPoint dnsEndPoint:
                targetHost = options.ClientAuthenticationOptions.TargetHost ?? dnsEndPoint.Host;
                port = dnsEndPoint.Port;
                if (IPAddress.TryParse(dnsEndPoint.Host, out var address))
                {
                    addresses = [address];
                }
                else
                {
                    try
                    {
                        addresses = await Dns.GetHostAddressesAsync(dnsEndPoint.Host, dnsEndPoint.AddressFamily, cancellationToken).ConfigureAwait(false);
                    }
                    catch (SocketException ex)
                    {
                        throw new MsQuicException(MsQuicError.HostUnreachable, applicationErrorCode: null, transportErrorCode: null, $"The host name '{dnsEndPoint.Host}' could not be resolved: {ex.Message}", ex);
                    }

                    if (addresses.Length == 0)
                        throw new MsQuicException(MsQuicError.HostUnreachable, applicationErrorCode: null, transportErrorCode: null, $"The host name '{dnsEndPoint.Host}' has no address.");
                }

                break;

            default:
                throw new UnreachableException();
        }

        // The addresses are tried in order, as a server may listen on IPv4 only while the name also resolves to IPv6
        for (var i = 0; ; i++)
        {
            var connection = new MsQuicConnection(api, isServer: false);
            try
            {
                await connection.StartClientAsync(options, new IPEndPoint(addresses[i], port), targetHost, cancellationToken).ConfigureAwait(false);
                return connection;
            }
            catch (MsQuicException) when (i < addresses.Length - 1 && !cancellationToken.IsCancellationRequested)
            {
                await connection.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
    }

    private async ValueTask StartClientAsync(MsQuicClientConnectionOptions options, IPEndPoint remoteEndPoint, string targetHost, CancellationToken cancellationToken)
    {
        _options = options;
        _clientAuthenticationOptions = options.ClientAuthenticationOptions;
        _targetHostName = targetHost;
        RemoteEndPoint = remoteEndPoint;
        _receivedDatagrams = CreateDatagramChannel(options);
        _configuration = MsQuicConfiguration.CreateClient(_api, options);
        Start(remoteEndPoint, targetHost);
        _started = true;
        await WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
    }

    private void Start(IPEndPoint remoteEndPoint, string targetHost)
    {
        Span<byte> address = stackalloc byte[MsQuicAddress.Size];
        MsQuicAddress.Write(remoteEndPoint, address, dualMode: false);
        var hostBytes = Encoding.UTF8.GetBytes(targetHost + "\0");
        unsafe
        {
            fixed (byte* addressPointer = address)
            fixed (byte* host = hostBytes)
            {
                MsQuicApi.ThrowIfFailure(_api.Table->SetParam(_handle.DangerousGetHandle(), QuicParameters.ConnectionRemoteAddress, MsQuicAddress.Size, addressPointer), "SetParam(CONN_REMOTE_ADDRESS)");
                MsQuicApi.ThrowIfFailure(_api.Table->ConnectionStart(_handle.DangerousGetHandle(), _configuration!.DangerousGetHandle(), MsQuicAddress.GetNativeFamily(remoteEndPoint.AddressFamily), host, (ushort)remoteEndPoint.Port), "ConnectionStart");
            }
        }
    }

    internal static MsQuicConnection CreateInbound(MsQuicApi api, nint handle, QuicNewConnectionInfo* info)
    {
        unsafe
        {
            return new(api, handle, info);
        }
    }

    // Server side: applies the options of the listener and waits for the end of the handshake
    internal async ValueTask StartServerAsync(MsQuicServerConnectionOptions options, MsQuicSafeHandle configuration, CancellationToken cancellationToken)
    {
        _options = options;
        _receivedDatagrams = CreateDatagramChannel(options);
        SetConfiguration(configuration);
        await WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
    }

    // The configuration is shared by the connections of a listener, which disposes it: the reference keeps it open during
    // the call (MsQuic references it once the call returns), and a disposed configuration throws ObjectDisposedException
    private void SetConfiguration(MsQuicSafeHandle configuration)
    {
        var addedReference = false;
        try
        {
            configuration.DangerousAddRef(ref addedReference);
            unsafe
            {
                MsQuicApi.ThrowIfFailure(_api.Table->ConnectionSetConfiguration(_handle.DangerousGetHandle(), configuration.DangerousGetHandle()), "ConnectionSetConfiguration");
            }
        }
        finally
        {
            if (addedReference)
            {
                configuration.DangerousRelease();
            }
        }
    }

    private async ValueTask WaitForConnectionAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _connected.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Shutdown(_options!.DefaultCloseErrorCode);
            throw;
        }
    }

    private static Channel<byte[]> CreateDatagramChannel(MsQuicConnectionOptions options)
        => Channel.CreateBounded<byte[]>(new BoundedChannelOptions(options.ReceivedDatagramQueueCapacity) { FullMode = BoundedChannelFullMode.DropOldest, SingleWriter = true });

    /// <summary>Opens a stream.</summary>
    /// <param name="type">The type of the stream.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The stream, once the peer allows it (its stream limit).</returns>
    /// <remarks>Canceling the operation does not wait for the peer. When the peer allows the stream later, it sees a stream aborted with <see cref="MsQuicConnectionOptions.DefaultStreamErrorCode"/>.</remarks>
    public ValueTask<MsQuicStream> OpenOutboundStreamAsync(MsQuicStreamType type, CancellationToken cancellationToken = default)
        => OpenOutboundStreamAsync(type, waitUntilAvailable: true, cancellationToken);

    /// <summary>Opens a stream.</summary>
    /// <param name="type">The type of the stream.</param>
    /// <param name="waitUntilAvailable">
    /// <see langword="true"/> to wait until the peer allows one more stream; <see langword="false"/> to fail with
    /// <see cref="MsQuicError.StreamLimitReached"/> when it does not allow one now.
    /// </param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    public async ValueTask<MsQuicStream> OpenOutboundStreamAsync(MsQuicStreamType type, bool waitUntilAvailable, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        ThrowIfClosed();

        // Before creating the stream: the peer sees the identifier of a stream whose opening is canceled later
        cancellationToken.ThrowIfCancellationRequested();
        var stream = new MsQuicStream(_api, this, _handle, type, _options!.DefaultStreamErrorCode, _options.StreamDisposeTimeout);
        try
        {
            await stream.StartAsync(waitUntilAvailable, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        return stream;
    }

    /// <summary>Waits for the next stream the peer opens.</summary>
    /// <exception cref="MsQuicException">The connection is closed.</exception>
    public async ValueTask<MsQuicStream> AcceptInboundStreamAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        try
        {
            return await _inboundStreams.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException)
        {
            throw GetClosedException();
        }
    }

    /// <summary>Sends a QUIC datagram (RFC 9221). Datagrams are not retransmitted: the peer may not receive it.</summary>
    /// <param name="datagram">The payload, at most <see cref="MaxDatagramSendSize"/> bytes.</param>
    /// <param name="cancellationToken">The token to stop waiting. The datagram is still sent.</param>
    /// <returns>A task that completes when the datagram is sent on the network.</returns>
    /// <exception cref="MsQuicException">Datagrams are not enabled, the datagram is too large, or the connection closed before it was sent.</exception>
    public Task SendDatagramAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        ValueTask operation = SendDatagramPooledAsync(datagram);
        return operation.AsTask().WaitAsync(cancellationToken);
    }

    /// <summary>
    /// Sends a QUIC datagram using a pooled native send operation and returns a ValueTask that
    /// must be awaited. The datagram bytes are copied synchronously before this method returns.
    /// </summary>
    public ValueTask SendDatagramPooledAsync(ReadOnlyMemory<byte> datagram) => SendDatagramPooledSpanAsync(datagram.Span);

    /// <summary>Span overload of <see cref="SendDatagramPooledAsync(ReadOnlyMemory{byte})"/>.</summary>
    public ValueTask SendDatagramPooledSpanAsync(ReadOnlySpan<byte> datagram)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        ThrowIfClosed();
        if (!_datagramSendEnabled)
            throw new MsQuicException(MsQuicError.DatagramsNotEnabled, applicationErrorCode: null, transportErrorCode: null, "Datagrams are not enabled on the connection.");

        if (datagram.Length > _maxDatagramSendSize)
            throw new MsQuicException(MsQuicError.DatagramTooLarge, applicationErrorCode: null, transportErrorCode: null, $"The datagram is {datagram.Length} bytes, more than the maximum of {_maxDatagramSendSize} bytes.");

        DatagramSendOperation operation = RentDatagramOperation();
        operation.Prepare(datagram);
        int status;
        try
        {
            status = Send(operation);
        }
        catch
        {
            operation.Abandon();
            throw;
        }
        if (MsQuicStatus.IsFailure(status))
        {
            operation.Abandon();
            if (status == MsQuicStatus.InvalidParameter)
                throw new MsQuicException(MsQuicError.DatagramTooLarge, applicationErrorCode: null, transportErrorCode: null, "The datagram is too large.") { NativeErrorCode = status };

            ThrowIfClosed();
            MsQuicApi.ThrowIfFailure(status, "DatagramSend");
        }

        return new ValueTask(operation, operation.Version);
    }

    /// <summary>
    /// Queues one best-effort datagram without allocating a per-send operation or awaiting its SENT callback. The payload
    /// is copied into a reusable pooled native slot whose lifetime covers MsQuic's asynchronous framing; the slot is
    /// released when the send leaves the queue (SENT or CANCELED), and late ACK/lost callbacks are ignored by generation.
    /// </summary>
    /// <param name="datagram">The complete datagram payload.</param>
    /// <returns><see langword="true"/> when queued; <see langword="false"/> only when all pooled send slots are in use.</returns>
    /// <exception cref="ObjectDisposedException">The connection is disposed.</exception>
    /// <exception cref="MsQuicException">Datagrams are not enabled, the payload is too large, or the connection is closed.</exception>
    public bool TrySendDatagram(ReadOnlySpan<byte> datagram)
    {
        ValidateDatagramSend(datagram.Length);
        return TrySendDatagramCore(datagram, default);
    }

    /// <summary>
    /// Queues one best-effort datagram assembled from two buffers (for example a fixed protocol header and a payload)
    /// as a single QUIC DATAGRAM frame, without a managed concatenation allocation.
    /// </summary>
    /// <param name="first">The first segment of the datagram.</param>
    /// <param name="second">The second segment of the datagram.</param>
    /// <returns><see langword="true"/> when queued; <see langword="false"/> only when all pooled send slots are in use.</returns>
    public bool TrySendDatagram(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        if ((long)first.Length + second.Length > int.MaxValue)
            throw new MsQuicException(MsQuicError.DatagramTooLarge, applicationErrorCode: null, transportErrorCode: null, "The datagram is too large.");
        int totalLength = first.Length + second.Length;
        ValidateDatagramSend(totalLength);
        return TrySendDatagramCore(first, second);
    }

    private void ValidateDatagramSend(int length)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        ThrowIfClosed();
        if (!_datagramSendEnabled)
            throw new MsQuicException(MsQuicError.DatagramsNotEnabled, applicationErrorCode: null, transportErrorCode: null, "Datagrams are not enabled on the connection.");
        if (length > _maxDatagramSendSize)
            throw new MsQuicException(MsQuicError.DatagramTooLarge, applicationErrorCode: null, transportErrorCode: null, $"The datagram is {length} bytes, more than the maximum of {_maxDatagramSendSize} bytes.");
    }

    private bool TrySendDatagramCore(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        DatagramSendPool pool;
        int slotIndex;
        uint token;
        int status;
        lock (_datagramSendPoolLock)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            pool = _datagramSendPool ??= new DatagramSendPool();
            if (!pool.TryAcquireAndCopy(first, second, out slotIndex, out token))
            {
                Interlocked.Increment(ref _datagramSendPoolFullDrops);
                return false;
            }

            using (var handle = _handle.Acquire())
            {
                if (!handle.IsOpen)
                {
                    pool.ReturnToken(token);
                    throw new ObjectDisposedException(GetType().FullName);
                }

                unsafe
                {
                    // Hold the pool lock across the native call so DisposeAsync cannot free the slot's buffer
                    // until MsQuic has copied or queued this send.
                    status = _api.Table->DatagramSend(handle.Value, pool.GetBuffer(slotIndex), 1, 0, (void*)(nuint)token);
                }
            }
        }

        if (MsQuicStatus.IsFailure(status))
        {
            pool.ReturnToken(token);
            if (status == MsQuicStatus.InvalidParameter)
                throw new MsQuicException(MsQuicError.DatagramTooLarge, applicationErrorCode: null, transportErrorCode: null, "The datagram is too large.") { NativeErrorCode = status };

            ThrowIfClosed();
            MsQuicApi.ThrowIfFailure(status, "DatagramSend");
        }

        return true;
    }

    private int Send(DatagramSendOperation operation)
    {
        using var handle = _handle.Acquire();
        if (!handle.IsOpen)
            throw new ObjectDisposedException(GetType().FullName);

        unsafe
        {
            return _api.Table->DatagramSend(handle.Value, operation.Buffer, 1, 0, (void*)GCHandle.ToIntPtr(operation.Handle));
        }
    }

    private DatagramSendOperation RentDatagramOperation()
    {
        lock (_datagramPoolGate)
        {
            if (_datagramPool.Count > 0) return _datagramPool.Pop();
        }
        return new DatagramSendOperation(this);
    }

    private void ReturnDatagramOperation(DatagramSendOperation operation)
    {
        if (Volatile.Read(ref _datagramPoolDisposed) == 0)
        {
            lock (_datagramPoolGate)
            {
                if (Volatile.Read(ref _datagramPoolDisposed) == 0 && _datagramPool.Count < MaxPooledDatagramOperations)
                {
                    _datagramPool.Push(operation);
                    return;
                }
            }
        }
        operation.Free();
    }

    private void DisposeDatagramPool()
    {
        Volatile.Write(ref _datagramPoolDisposed, 1);
        while (true)
        {
            DatagramSendOperation? operation = null;
            lock (_datagramPoolGate)
            {
                if (_datagramPool.Count > 0) operation = _datagramPool.Pop();
            }
            if (operation is null) return;
            operation.Free();
        }
    }

    /// <summary>Waits for the next datagram the peer sends.</summary>
    /// <exception cref="MsQuicException">The connection is closed.</exception>
    public async ValueTask<byte[]> ReceiveDatagramAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        try
        {
            return await _receivedDatagrams.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException)
        {
            throw GetClosedException();
        }
    }

    /// <summary>Gets the statistics of the connection: round-trip time, bytes and packets sent and received, losses...</summary>
    public MsQuicConnectionStatistics GetStatistics()
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        using var handle = _handle.Acquire();
        ObjectDisposedException.ThrowIf(!handle.IsOpen, this);
        var statistics = default(QuicStatisticsV2);
        unsafe
        {
            var length = (uint)sizeof(QuicStatisticsV2);
            MsQuicApi.ThrowIfFailure(_api.Table->GetParam(handle.Value, QuicParameters.ConnectionStatisticsV2, &length, &statistics), "GetParam(CONN_STATISTICS_V2)");
        }

        return new MsQuicConnectionStatistics
        {
            SmoothedRoundTripTime = TimeSpan.FromMicroseconds(statistics.Rtt),
            MinRoundTripTime = TimeSpan.FromMicroseconds(statistics.MinRtt),
            MaxRoundTripTime = TimeSpan.FromMicroseconds(statistics.MaxRtt),
            RoundTripTimeVariation = TimeSpan.FromMicroseconds(statistics.RttVariance),
            PathMtu = statistics.SendPathMtu,
            BytesSent = (long)statistics.SendTotalBytes,
            PacketsSent = (long)statistics.SendTotalPackets,
            StreamBytesSent = (long)statistics.SendTotalStreamBytes,
            BytesReceived = (long)statistics.RecvTotalBytes,
            PacketsReceived = (long)statistics.RecvTotalPackets,
            StreamBytesReceived = (long)statistics.RecvTotalStreamBytes,
            PacketsLost = (long)(statistics.SendSuspectedLostPackets - Math.Min(statistics.SendSuspectedLostPackets, statistics.SendSpuriousLostPackets)),
            PacketsDropped = (long)statistics.RecvDroppedPackets,
            CongestionEvents = statistics.SendCongestionCount,
            CongestionWindow = statistics.SendCongestionWindow,
        };
    }

    /// <summary>
    /// Gets the sender-side congestion-control estimates of the connection (delivery-rate estimate,
    /// bytes in flight, send-buffer target and congestion window). This is the BBR network-statistics
    /// snapshot provided by <c>QUIC_PARAM_CONN_NETWORK_STATISTICS</c>; it is a point-in-time copy.
    /// </summary>
    public MsQuicNetworkStatistics GetNetworkStatistics()
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        using var handle = _handle.Acquire();
        ObjectDisposedException.ThrowIf(!handle.IsOpen, this);
        var statistics = default(QuicNetworkStatistics);
        unsafe
        {
            var length = (uint)sizeof(QuicNetworkStatistics);
            MsQuicApi.ThrowIfFailure(_api.Table->GetParam(handle.Value, QuicParameters.ConnectionNetworkStatistics, &length, &statistics), "GetParam(CONN_NETWORK_STATISTICS)");
        }

        return new MsQuicNetworkStatistics
        {
            BytesInFlight = statistics.BytesInFlight,
            PostedBytes = (long)statistics.PostedBytes,
            IdealBytes = (long)statistics.IdealBytes,
            SmoothedRoundTripTime = TimeSpan.FromMicroseconds(statistics.SmoothedRttUs),
            CongestionWindow = statistics.CongestionWindow,
            BandwidthBytesPerSecond = (long)statistics.BandwidthBytesPerSecond,
        };
    }

    /// <summary>Closes the connection with an application error code, and waits until the peer is notified.</summary>
    /// <param name="errorCode">The application error code, from 0 to 2^62-1.</param>
    /// <param name="cancellationToken">The token to stop waiting.</param>
    public async ValueTask CloseAsync(long errorCode, CancellationToken cancellationToken = default)
    {
        MsQuicConnectionOptions.ValidateErrorCode(errorCode);
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        Shutdown(errorCode);
        if (_started)
        {
            await _shutdownComplete.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private void Shutdown(long errorCode)
    {
        if (Interlocked.Exchange(ref _closeRequested, 1) == 0 && _started)
        {
            using var handle = _handle.Acquire();
            if (!handle.IsOpen)
                return;

            unsafe
            {
                _api.Table->ConnectionShutdown(handle.Value, QuicFlags.ConnectionShutdownNone, (ulong)errorCode);
            }
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
            return;

        if (_started)
        {
            Shutdown(_options?.DefaultCloseErrorCode ?? 0);
            await _shutdownComplete.Task.ConfigureAwait(false);
        }
        Task? drainCompletion = null;
        lock (_datagramReceiveGate)
        {
            _datagramReceiveHandler = null;
            if (_datagramHandlerDrainActive)
            {
                // Do not block the caller synchronously: shutdown may already have completed before the
                // await above, in which case this method continues on the caller's thread. A blocked
                // handler may itself be waiting for that thread to make progress.
                drainCompletion = _datagramHandlerDrainCompletion!.Task;
            }
            else
            {
                _datagramHandlerBacklog.Clear();
            }
        }
        if (drainCompletion is not null)
            await drainCompletion.ConfigureAwait(false);
        lock (_datagramReceiveGate)
        {
            _datagramHandlerBacklog.Clear();
        }

        // Streams the application did not accept
        _inboundStreams.Writer.TryComplete();
        while (_inboundStreams.Reader.TryRead(out var stream))
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }

        _handle.Dispose();
        lock (_datagramSendPoolLock)
        {
            _datagramSendPool?.Dispose();
            _datagramSendPool = null;
        }
        DisposeDatagramPool();
        _configuration?.Dispose();
        _remoteCertificate?.Dispose();
        _closed.TrySetResult(_closeException ?? new MsQuicException(MsQuicError.OperationAborted, applicationErrorCode: null, transportErrorCode: null, "The connection was disposed."));
        await _closedCancellation.CancelAsync().ConfigureAwait(false);
        _closedCancellation.Dispose();
    }

    internal static void ReportCallbackException(Exception exception)
    {
        Debug.Fail("Unexpected exception in an MsQuic callback: " + exception);
    }

    private void ThrowIfClosed()
    {
        if (_closeException is { } exception)
            throw exception;
    }

    // The exception of a stream operation that failed because the connection is closed or closing, or null when the status has
    // another cause. MsQuic returns INVALID_STATE when the connection is closed locally and ABORTED when the peer closed it,
    // maybe before the event that gives the reason: it is then not stored in _closeException, as the reason can be the error
    // code of the peer.
    internal MsQuicException? GetClosedException(int status)
    {
        if (status != MsQuicStatus.InvalidState && MsQuicStatus.ToError(status) is not MsQuicError.OperationAborted)
            return null;

        return _closeException ?? new MsQuicException(MsQuicError.OperationAborted, applicationErrorCode: null, transportErrorCode: null, "The connection is closed.") { NativeErrorCode = status };
    }

    private MsQuicException GetClosedException() => _closeException ?? new MsQuicException(MsQuicError.OperationAborted, applicationErrorCode: null, transportErrorCode: null, "The connection is closed.");

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int NativeCallback(nint handle, void* context, QuicConnectionEvent* connectionEvent)
    {
        unsafe
        {
            if (GCHandle.FromIntPtr((nint)context).Target is not MsQuicConnection connection)
                return MsQuicStatus.Success;

            try
            {
                return connection.HandleEvent(connectionEvent);
            }
            catch (Exception ex)
            {
                ReportCallbackException(ex);
                return MsQuicStatus.InternalError;
            }
        }
    }

    private int HandleEvent(QuicConnectionEvent* connectionEvent)
    {
        unsafe
        {
            switch (connectionEvent->Type)
            {
                case QuicConnectionEvent.Connected:
                    NegotiatedApplicationProtocol = new SslApplicationProtocol(new ReadOnlySpan<byte>(connectionEvent->ConnectedNegotiatedAlpn, connectionEvent->ConnectedNegotiatedAlpnLength).ToArray());
                    LocalEndPoint ??= GetAddress(QuicParameters.ConnectionLocalAddress);
                    if (!_datagramStateChanged)
                    {
                        InitializeDatagramState();
                    }

                    _connected.TrySetResult();
                    break;

                case QuicConnectionEvent.ShutdownInitiatedByTransport:
                    {
                        var status = connectionEvent->ShutdownByTransportStatus;
                        var error = MsQuicStatus.ToError(status);
                        var message = error switch
                        {
                            MsQuicError.ConnectionIdle => "The connection was idle for longer than the idle timeout.",
                            MsQuicError.ConnectionTimeout => "The connection timed out.",
                            MsQuicError.ConnectionRefused => "The peer refused the connection.",
                            MsQuicError.HostUnreachable => "The host is unreachable.",
                            MsQuicError.HandshakeFailure when _certificateValidationException is not null => "The certificate of the server is not valid: " + _certificateValidationException.Message,
                            MsQuicError.HandshakeFailure => "The TLS handshake failed.",
                            _ => $"The transport closed the connection (status 0x{status:X8}).",
                        };
                        var exception = new MsQuicException(error, applicationErrorCode: null, (long)connectionEvent->ShutdownByTransportErrorCode, message, _certificateValidationException) { NativeErrorCode = status };
                        SetCloseException(exception);
                        break;
                    }

                case QuicConnectionEvent.ShutdownInitiatedByPeer:
                    {
                        var errorCode = (long)connectionEvent->ShutdownByPeerErrorCode;
                        SetCloseException(new MsQuicException(MsQuicError.ConnectionAborted, errorCode, transportErrorCode: null, $"The peer closed the connection with the error code {errorCode}."));
                        break;
                    }

                case QuicConnectionEvent.ShutdownComplete:
                    {
                        var exception = SetCloseException(new MsQuicException(MsQuicError.OperationAborted, applicationErrorCode: null, transportErrorCode: null, "The connection was closed locally."));
                        _datagramSendEnabled = false;
                        _inboundStreams.Writer.TryComplete();
                        _receivedDatagrams.Writer.TryComplete();
                        _closed.TrySetResult(exception);

                        // Before _shutdownComplete, after which DisposeAsync disposes it. CancelAsync runs the callbacks
                        // of the token on the thread pool, not on the thread of MsQuic.
                        _ = _closedCancellation.CancelAsync();
                        _shutdownComplete.TrySetResult();
                        _handle.FreeContext();
                        break;
                    }

                case QuicConnectionEvent.PeerStreamStarted:
                    {
                        // MsQuic gives the peer a new stream once the stream is closed (StreamClose), not when its
                        // shutdown completes: the streams the application did not accept count against the limits of
                        // the connection, so the peer cannot queue more of them (System.Net.Quic sets it too)
                        connectionEvent->PeerStreamStartedFlags |= QuicFlags.StreamOpenDelayIdFcUpdates;
    #pragma warning disable CA2000 // Dispose objects before losing scope: AcceptInboundStreamAsync or DisposeAsync returns it
                        var stream = new MsQuicStream(_api, this, _handle, connectionEvent->PeerStreamStartedStream, connectionEvent->PeerStreamStartedFlags, _options?.DefaultStreamErrorCode ?? 0, _options?.StreamDisposeTimeout ?? MsQuicConnectionOptions.DefaultStreamDisposeTimeout);
    #pragma warning restore CA2000
                        if (!_inboundStreams.Writer.TryWrite(stream))
                        {
                            _ = stream.DisposeAsync().AsTask();
                        }

                        break;
                    }

                case QuicConnectionEvent.DatagramStateChanged:
                    _datagramStateChanged = true;
                    _maxDatagramSendSize = connectionEvent->DatagramStateChangedMaxSendLength;
                    _datagramSendEnabled = connectionEvent->DatagramStateChangedSendEnabled != 0;
                    break;

                case QuicConnectionEvent.DatagramReceived:
                    {
                        var buffer = connectionEvent->DatagramReceivedBuffer;
                        var payload = new ReadOnlySpan<byte>(buffer->Buffer, (int)buffer->Length);
                        MsQuicDatagramReceivedHandler? handler;
                        lock (_datagramReceiveGate)
                        {
                            handler = _datagramReceiveHandler;
                            if (handler is null)
                            {
                                _receivedDatagrams.Writer.TryWrite(payload.ToArray());
                                break;
                            }
                            if (_datagramHandlerDrainActive)
                            {
                                _datagramHandlerBacklog.Enqueue(payload.ToArray());
                                break;
                            }
                        }
                        try
                        {
                            handler(payload);
                        }
                        catch (Exception ex)
                        {
                            ReportCallbackException(ex);
                        }
                        break;
                    }

                case QuicConnectionEvent.DatagramSendStateChanged:
                    {
                        var context = connectionEvent->DatagramSendStateChangedClientContext;
                        if (context is not null)
                        {
                            nuint rawContext = (nuint)context;
                            if ((rawContext & ~(nuint)uint.MaxValue) == 0 && ((uint)rawContext & DatagramSendPool.PoolTag) != 0)
                            {
                                DatagramSendPool? pool;
                                lock (_datagramSendPoolLock)
                                {
                                    pool = _datagramSendPool;
                                }
                                pool?.OnSendStateChanged((uint)rawContext, connectionEvent->DatagramSendStateChangedState);
                            }
                            else
                            {
                                DatagramSendOperation.OnStateChanged(context, connectionEvent->DatagramSendStateChangedState, this);
                            }
                        }
                        break;
                    }

                case QuicConnectionEvent.PeerCertificateReceived:
                    return ValidateRemoteCertificate(connectionEvent->PeerCertificateReceivedCertificate, connectionEvent->PeerCertificateReceivedChain);
            }

            return MsQuicStatus.Success;
        }
    }

    private MsQuicException SetCloseException(MsQuicException exception)
    {
        var previous = Interlocked.CompareExchange(ref _closeException, exception, null);
        var result = previous ?? exception;
        _connected.TrySetException(result);
        _ = _connected.Task.Exception;
        return result;
    }

    // MsQuic indicates DATAGRAM_STATE_CHANGED when it reads the transport parameters of the peer. A server connection reads
    // them before the listener accepts it, so the event is not indicated, and the next one comes when the path MTU changes,
    // maybe after the connection is established. The state is read when the connection is established instead, with the
    // size MsQuic allows until the MTU changes.
    private void InitializeDatagramState()
    {
        byte sendEnabled = 0;
        uint length = sizeof(byte);
        unsafe
        {
            if (MsQuicStatus.IsFailure(_api.Table->GetParam(_handle.DangerousGetHandle(), QuicParameters.ConnectionDatagramSendEnabled, &length, &sendEnabled)) || sendEnabled == 0)
                return;
        }

        _maxDatagramSendSize = InitialMaxDatagramSendSize;
        _datagramSendEnabled = true;
    }

    private IPEndPoint? GetAddress(uint parameter)
    {
        Span<byte> address = stackalloc byte[MsQuicAddress.Size];
        unsafe
        {
            fixed (byte* addressPointer = address)
            {
                var length = (uint)MsQuicAddress.Size;
                if (MsQuicStatus.IsFailure(_api.Table->GetParam(_handle.DangerousGetHandle(), parameter, &length, addressPointer)))
                    return null;
            }
        }

        return MsQuicAddress.Read(address);
    }

    private int ValidateRemoteCertificate(void* certificatePointer, void* chainPointer)
    {
        unsafe
        {
            if (_isServer || _clientAuthenticationOptions is null)
                return MsQuicStatus.Success;

            X509Certificate2? certificate = null;
            X509Certificate2Collection? additionalCertificates = null;
            try
            {
                if (_api.UsesSchannel)
                {
                    if (certificatePointer is not null)
                    {
                        certificate = new X509Certificate2((nint)certificatePointer);
                    }
                }
                else
                {
                    var certificateBuffer = (QuicBuffer*)certificatePointer;
                    if (certificateBuffer is not null && certificateBuffer->Length > 0)
                    {
                        certificate = X509CertificateLoader.LoadCertificate(new ReadOnlySpan<byte>(certificateBuffer->Buffer, (int)certificateBuffer->Length));
                    }

                    var chainBuffer = (QuicBuffer*)chainPointer;
                    if (chainBuffer is not null && chainBuffer->Length > 0)
                    {
                        additionalCertificates = [];
    #pragma warning disable SYSLIB0057 // The chain is a PKCS #7 blob, which X509CertificateLoader does not load
                        additionalCertificates.Import(new ReadOnlySpan<byte>(chainBuffer->Buffer, (int)chainBuffer->Length));
    #pragma warning restore SYSLIB0057
                    }
                }

                if (MsQuicCertificateValidation.Validate(this, _clientAuthenticationOptions, _targetHostName, certificate, additionalCertificates, out var validationError))
                {
                    _remoteCertificate = certificate;
                    certificate = null;
                    return MsQuicStatus.Success;
                }

                _certificateValidationException = validationError;
                return MsQuicStatus.BadCertificate;
            }
            catch (Exception ex)
            {
                _certificateValidationException = ex;
                return MsQuicStatus.BadCertificate;
            }
            finally
            {
                certificate?.Dispose();
                if (additionalCertificates is not null)
                {
                    foreach (var additionalCertificate in additionalCertificates)
                    {
                        additionalCertificate.Dispose();
                    }
                }
            }
        }
    }

    /// <summary>
    /// Fixed pool of native datagram buffers for <see cref="TrySendDatagram(ReadOnlySpan{byte})"/>. MsQuic keeps the
    /// QUIC_BUFFER pointer until it writes the frame and reports SENT (or CANCELED before that); later ACK/lost callbacks
    /// carry only the opaque context, so slots are recycled at SENT and late states are ignored through the token
    /// generation. The token is a low-bit-tagged small integer, distinct from pointer-aligned GCHandles used by the
    /// awaiting API.
    /// </summary>
    private sealed class DatagramSendPool : IDisposable
    {
        internal const uint PoolTag = 1u;
        private const int SlotBits = 11;
        private const int SlotCount = 1 << SlotBits;
        private const uint SlotMask = SlotCount - 1;
        private const int GenerationShift = SlotBits + 1;
        private const uint GenerationMask = 0xFFFFFu;
        private const int DefaultBufferCapacity = DatagramSendPoolSlotCapacity;

        private readonly object _gate = new();
        private readonly Slot[] _slots = new Slot[SlotCount];
        private readonly int[] _free = new int[SlotCount];
        private int _freeCount;
        private int _nextSlot;
        private uint _generation;
        private bool _disposed;

        private struct Slot
        {
            public nint Block;
            public int Capacity;
            public uint Token;
        }

        public unsafe bool TryAcquireAndCopy(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, out int index, out uint token)
        {
            index = -1;
            token = 0;
            lock (_gate)
            {
                if (_disposed) return false;
                if (_freeCount > 0)
                {
                    index = _free[--_freeCount];
                }
                else if (_nextSlot < SlotCount)
                {
                    index = _nextSlot++;
                }
                else
                {
                    return false;
                }

                _generation = (_generation + 1) & GenerationMask;
                if (_generation == 0) _generation = 1;
                token = PoolTag | ((uint)index << 1) | (_generation << GenerationShift);
                _slots[index].Token = token;
                int totalLength = first.Length + second.Length;
                EnsureBlock(index, totalLength);
                var buffer = GetBuffer(index);
                first.CopyTo(new Span<byte>(buffer->Buffer, first.Length));
                second.CopyTo(new Span<byte>(buffer->Buffer + first.Length, second.Length));
                return true;
            }
        }

        public unsafe QuicBuffer* GetBuffer(int index) => (QuicBuffer*)_slots[index].Block;

        private unsafe void EnsureBlock(int index, int totalLength)
        {
            if (_slots[index].Block == 0 || _slots[index].Capacity < totalLength)
            {
                int capacity = Math.Max(totalLength, DefaultBufferCapacity);
                var block = (byte*)NativeMemory.Alloc((nuint)(sizeof(QuicBuffer) + capacity));
                nint oldBlock = _slots[index].Block;
                if (oldBlock != 0)
                    NativeMemory.Free((void*)oldBlock);
                _slots[index].Block = (nint)block;
                _slots[index].Capacity = capacity;
            }

            var buffer = (QuicBuffer*)_slots[index].Block;
            buffer->Length = (uint)totalLength;
            buffer->Buffer = (byte*)_slots[index].Block + sizeof(QuicBuffer);
        }

        public void OnSendStateChanged(uint token, int state)
        {
            // SENT releases the native buffer as soon as MsQuic has framed it; CANCELED and LOST_DISCARDED cover
            // queues that never reached SENT. Late ACK/loss callbacks are ignored because the buffer is already free
            // and the generation in the recycled token may no longer belong to that send.
            if ((token & PoolTag) == 0) return;
            if (state != QuicFlags.DatagramSendSent
                && state != QuicFlags.DatagramSendCanceled
                && state != QuicFlags.DatagramSendLostDiscarded)
                return;
            ReturnToken(token);
        }

        public void ReturnToken(uint token)
        {
            if ((token & PoolTag) == 0) return;
            int index = (int)((token >> 1) & SlotMask);
            lock (_gate)
            {
                if (index >= _slots.Length || _slots[index].Token != token) return;
                _slots[index].Token = 0;
                _free[_freeCount++] = index;
            }
        }

        public unsafe void Dispose()
        {
            lock (_gate)
            {
                if (_disposed) return;
                _disposed = true;
                for (int i = 0; i < _nextSlot; i++)
                {
                    if (_slots[i].Block != 0)
                    {
                        NativeMemory.Free((void*)_slots[i].Block);
                        _slots[i].Block = 0;
                    }
                    _slots[i].Token = 0;
                }
                _freeCount = 0;
                _nextSlot = 0;
            }
        }
    }

    // A datagram being sent: MsQuic reads its buffer until the send state is final. Each
    // pooled operation owns one pinned ArrayPool buffer and one native QUIC_BUFFER header,
    // both reused across sends; the operation returns to the connection pool only after both
    // the native final state and the ValueTask consumer are done.
    private sealed class DatagramSendOperation : IValueTaskSource
    {
        private readonly MsQuicConnection _owner;
        private readonly GCHandle _contextHandle;
        private ManualResetValueTaskSourceCore<bool> _completion;
        private nint _block;
        private byte[]? _array;
        private GCHandle _arrayHandle;
        private int _capacity;
        private int _nativeFinal;
        private int _consumerDone;
        private int _released;
        private int _resultSet;

        public DatagramSendOperation(MsQuicConnection owner)
        {
            _owner = owner;
            _completion.RunContinuationsAsynchronously = true;
            _contextHandle = GCHandle.Alloc(this);
            unsafe
            {
                _block = (nint)NativeMemory.Alloc((nuint)sizeof(QuicBuffer));
            }
        }

        public unsafe QuicBuffer* Buffer => (QuicBuffer*)_block;

        public GCHandle Handle => _contextHandle;

        public short Version => _completion.Version;

        public void Prepare(ReadOnlySpan<byte> payload)
        {
            if (_array is null || _capacity < payload.Length)
            {
                if (_array is not null)
                {
                    _arrayHandle.Free();
                    ArrayPool<byte>.Shared.Return(_array);
                }
                _array = ArrayPool<byte>.Shared.Rent(payload.Length);
                _capacity = _array.Length;
                _arrayHandle = GCHandle.Alloc(_array, GCHandleType.Pinned);
            }
            payload.CopyTo(_array.AsSpan());
            unsafe
            {
                QuicBuffer* buffer = Buffer;
                buffer->Length = (uint)payload.Length;
                buffer->Buffer = (byte*)_arrayHandle.AddrOfPinnedObject();
            }
            _completion.Reset();
            Volatile.Write(ref _nativeFinal, 0);
            Volatile.Write(ref _consumerDone, 0);
            Volatile.Write(ref _released, 0);
            Volatile.Write(ref _resultSet, 0);
        }

        public void Abandon()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0) _owner.ReturnDatagramOperation(this);
        }

        public void Free()
        {
            unsafe
            {
                if (_block != 0)
                {
                    NativeMemory.Free((void*)_block);
                    _block = 0;
                }
            }
            if (_contextHandle.IsAllocated) _contextHandle.Free();
            if (_array is not null)
            {
                _arrayHandle.Free();
                ArrayPool<byte>.Shared.Return(_array);
                _array = null;
                _capacity = 0;
            }
        }

        public static void OnStateChanged(void* context, int state, MsQuicConnection connection)
        {
            if (context is null) return;
            if (GCHandle.FromIntPtr((nint)context).Target is DatagramSendOperation operation)
                operation.HandleStateChanged(state, connection);
        }

        private void HandleStateChanged(int state, MsQuicConnection connection)
        {
            if (state != QuicFlags.DatagramSendUnknown && Interlocked.Exchange(ref _resultSet, 1) == 0)
            {
                if (state == QuicFlags.DatagramSendCanceled)
                {
                    _completion.SetException(connection._closeException ?? new MsQuicException(MsQuicError.OperationAborted, applicationErrorCode: null, transportErrorCode: null, "The datagram was not sent."));
                }
                else
                {
                    _completion.SetResult(true);
                }
            }

            if (state >= QuicFlags.DatagramSendLostDiscarded)
            {
                Volatile.Write(ref _nativeFinal, 1);
                TryRelease();
            }
        }

        private void TryRelease()
        {
            if (Volatile.Read(ref _nativeFinal) != 0 && Volatile.Read(ref _consumerDone) != 0 && Interlocked.Exchange(ref _released, 1) == 0)
                _owner.ReturnDatagramOperation(this);
        }

        public ValueTaskSourceStatus GetStatus(short token) => _completion.GetStatus(token);

        public void OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags)
            => _completion.OnCompleted(continuation, state, token, flags);

        public void GetResult(short token)
        {
            try
            {
                _completion.GetResult(token);
            }
            finally
            {
                Volatile.Write(ref _consumerDone, 1);
                TryRelease();
            }
        }
    }
}
