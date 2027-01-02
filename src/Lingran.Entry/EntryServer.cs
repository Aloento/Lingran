using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Lingran.Entry;

/// <summary>
/// A loopback-first local entry listener that accepts SOCKS5 CONNECT, SOCKS5 UDP ASSOCIATE and
/// HTTP CONNECT and hands every destination to one explicitly injected flow dispatcher.
///
/// The server performs no DNS lookup, makes no routing decision and never connects to a remote
/// destination itself. Its only egress action is invoking <see cref="IEntryFlowDispatcher"/>.
/// </summary>
public sealed partial class EntryServer : IAsyncDisposable
{
    private readonly EntryServerOptions _options;
    private readonly IEntryFlowDispatcher _dispatcher;
    private readonly TimeProvider _timeProvider;
    private readonly EntrySourceAcl _sourceAcl;
    private readonly Socket _listener;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly object _sync = new();
    private readonly Dictionary<IPAddress, int> _connectionsPerSource = new();
    private readonly ConcurrentDictionary<long, Task> _connections = new();
    private CancellationTokenRegistration _startCancellationRegistration;
    private Task? _acceptLoop;
    private Task? _stopTask;
    private long _nextConnectionId;
    private int _activeConnections;
    private int _state;
    private int _disposed;

    /// <summary>
    /// Validates options and binds the listener. Call <see cref="StartAsync"/> to begin accepting.
    /// A port of zero selects an ephemeral port, available from <see cref="BoundEndPoint"/>.
    /// </summary>
    /// <param name="options">Listener limits and access configuration.</param>
    /// <param name="dispatcher">The only egress interface. It owns policy, resolution and dialing.</param>
    /// <param name="timeProvider">Time source for handshake timeouts and rate limiting. Defaults to the system clock.</param>
    public EntryServer(EntryServerOptions options, IEntryFlowDispatcher dispatcher, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(dispatcher);
        options.Validate();

        _options = options;
        _dispatcher = dispatcher;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _sourceAcl = options.EffectiveAllowedSources;

        IPEndPoint requested = new(EntrySourceAcl.Normalize(options.ListenEndPoint.Address), options.ListenEndPoint.Port);
        Socket listener = CreateListener(requested);
        try
        {
            listener.Bind(requested);
            _listener = listener;
            BoundEndPoint = (IPEndPoint)listener.LocalEndPoint!;
        }
        catch
        {
            listener.Dispose();
            throw;
        }
    }

    /// <summary>The actual bound TCP endpoint. Useful when the configured port is zero.</summary>
    public IPEndPoint BoundEndPoint { get; }

    /// <summary>The number of currently admitted connections, including in-progress handshakes.</summary>
    public int ActiveConnections => Volatile.Read(ref _activeConnections);

    /// <summary>True after a successful start and before stop begins.</summary>
    public bool IsRunning => Volatile.Read(ref _state) == 1;

    /// <summary>
    /// Starts accepting connections. Passing a cancelable token arranges for it to stop the server
    /// when canceled. A server can be started only once.
    /// </summary>
    /// <param name="cancellationToken">Optional lifetime token; cancellation requests a stop.</param>
    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (_state != 0)
                throw new InvalidOperationException("The entry server has already been started.");

            if (cancellationToken.IsCancellationRequested)
            {
                _state = 2;
                return _stopTask = StopCoreAsync();
            }

            _state = 1;
            try
            {
                _listener.Listen(512);
            }
            catch
            {
                _state = 2;
                throw;
            }

            _acceptLoop = AcceptLoopAsync(_lifetime.Token);

            if (cancellationToken.CanBeCanceled)
            {
                CancellationTokenRegistration registration =
                    cancellationToken.Register(static state => _ = ((EntryServer)state!).StopAsync(), this);
                _startCancellationRegistration = registration;
                if (Volatile.Read(ref _state) != 1)
                {
                    _startCancellationRegistration = default;
                    registration.Dispose();
                }
            }
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Stops accepting, closes the listener, cancels active connections and waits for them to end.
    /// Calling stop repeatedly returns the same completion task.
    /// </summary>
    public Task StopAsync()
    {
        lock (_sync)
        {
            return _stopTask ??= StopCoreAsync();
        }
    }

    /// <summary>Stops the server and releases the listener.</summary>
    public async ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _disposed, 1);
        await StopAsync().ConfigureAwait(false);
    }

    private static Socket CreateListener(IPEndPoint endpoint)
    {
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        if (endpoint.AddressFamily == AddressFamily.InterNetworkV6 && endpoint.Address.Equals(IPAddress.IPv6Any))
            socket.DualMode = true;
        return socket;
    }

    private async Task StopCoreAsync()
    {
        _state = 2;
        _startCancellationRegistration.Dispose();
        _startCancellationRegistration = default;
        _lifetime.Cancel();
        try
        {
            _listener.Dispose();
        }
        catch (ObjectDisposedException)
        {
        }

        Task? acceptLoop = _acceptLoop;
        if (acceptLoop is not null)
        {
            try
            {
                await acceptLoop.ConfigureAwait(false);
            }
            catch
            {
            }
        }

        while (true)
        {
            Task[] pending = _connections.Values.ToArray();
            if (pending.Length == 0)
                break;
            try
            {
                await Task.WhenAll(pending).ConfigureAwait(false);
            }
            catch
            {
            }
        }
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await _listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (SocketException)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(50), _timeProvider, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                continue;
            }

            AcceptConnection(client, cancellationToken);
        }
    }

    private void AcceptConnection(Socket client, CancellationToken cancellationToken)
    {
        bool admitted = false;
        bool started = false;
        IPAddress? source = null;
        try
        {
            if (client.RemoteEndPoint is not IPEndPoint remote || client.LocalEndPoint is not IPEndPoint local)
                return;

            client.NoDelay = true;
            int acceptedReceiveBufferBytes = _options.AcceptedReceiveBufferBytes > 0
                ? _options.AcceptedReceiveBufferBytes
                : _options.AcceptedSocketBufferBytes;
            if (acceptedReceiveBufferBytes > 0)
            {
                client.ReceiveBufferSize = acceptedReceiveBufferBytes;
            }
            if (_options.AcceptedSocketBufferBytes > 0)
                client.SendBufferSize = _options.AcceptedSocketBufferBytes;
            EntryIngressDiagnostics.EmitBuffer("accepted_buffer", acceptedReceiveBufferBytes,
                client.ReceiveBufferSize, _options.AcceptedSocketBufferBytes);
            source = EntrySourceAcl.Normalize(remote.Address);
            if (!_sourceAcl.Allows(source) || cancellationToken.IsCancellationRequested)
                return;

            if (!TryAdmit(source))
                return;
            admitted = true;

            var requestSource = new IPEndPoint(source, remote.Port);
            var listener = new IPEndPoint(EntrySourceAcl.Normalize(local.Address), local.Port);
            long id = Interlocked.Increment(ref _nextConnectionId);
            var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _connections[id] = completion.Task;
            _ = RunConnectionAsync(client, requestSource, listener, id, completion, cancellationToken);
            started = true;
        }
        finally
        {
            if (!started)
            {
                try
                {
                    client.Dispose();
                }
                catch
                {
                }

                if (admitted && source is not null)
                    ReleaseAdmission(source);
            }
        }
    }

    private bool TryAdmit(IPAddress source)
    {
        lock (_sync)
        {
            if (_state != 1)
                return false;
            if (_activeConnections >= _options.MaxConnections)
                return false;
            _connectionsPerSource.TryGetValue(source, out int perSource);
            if (perSource >= _options.MaxConnectionsPerSource)
                return false;

            _connectionsPerSource[source] = perSource + 1;
            _activeConnections++;
            return true;
        }
    }

    private void ReleaseAdmission(IPAddress source)
    {
        lock (_sync)
        {
            if (_connectionsPerSource.TryGetValue(source, out int perSource))
            {
                if (perSource <= 1)
                    _connectionsPerSource.Remove(source);
                else
                    _connectionsPerSource[source] = perSource - 1;
            }

            if (_activeConnections > 0)
                _activeConnections--;
        }
    }

    private async Task RunConnectionAsync(
        Socket client,
        IPEndPoint remote,
        IPEndPoint local,
        long id,
        TaskCompletionSource completion,
        CancellationToken cancellationToken)
    {
        try
        {
            await HandleConnectionAsync(client, remote, local, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            // A connection error never escapes into the accept loop and never triggers a fallback.
        }
        finally
        {
            try
            {
                client.Dispose();
            }
            catch
            {
            }

            ReleaseAdmission(remote.Address);
            _connections.TryRemove(id, out _);
            completion.TrySetResult();
        }
    }

    private async Task HandleConnectionAsync(
        Socket client,
        IPEndPoint remote,
        IPEndPoint local,
        CancellationToken cancellationToken)
    {
        var reader = new EntryBufferedReader(client, _options.RelayBufferSize);
        using var handshake = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        handshake.CancelAfter(_options.HandshakeTimeout);

        try
        {
            int first = await reader.ReadByteAsync(handshake.Token).ConfigureAwait(false);
            if (first < 0)
                return;

            if (first == Socks5Codec.Version)
            {
                await HandleSocks5Async(client, reader, remote, local, handshake).ConfigureAwait(false);
            }
            else
            {
                reader.PushBack((byte)first);
                await HandleHttpAsync(client, reader, remote, local, handshake).ConfigureAwait(false);
            }
        }
        catch
        {
            // Timeouts, malformed input, reset peers and cancellation all end in a closed connection.
        }
    }

    private static async ValueTask SendAllAsync(Socket socket, ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        while (!buffer.IsEmpty)
        {
            int sent = await socket.SendAsync(buffer, SocketFlags.None, cancellationToken).ConfigureAwait(false);
            if (sent <= 0)
                throw new IOException("The peer closed during a send.");
            buffer = buffer[sent..];
        }
    }

    private static async ValueTask DisposeFlowQuietlyAsync(IEntryTcpFlow flow)
    {
        try
        {
            await flow.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private static byte MapSocks5Failure(EntryFlowFailure failure) => failure switch
    {
        EntryFlowFailure.Denied => Socks5Codec.ReplyNotAllowed,
        EntryFlowFailure.Unavailable => Socks5Codec.ReplyNetworkUnreachable,
        EntryFlowFailure.Timeout => 0x06,
        EntryFlowFailure.InvalidTarget => Socks5Codec.ReplyAddressTypeNotSupported,
        _ => Socks5Codec.ReplyGeneralFailure,
    };
}
