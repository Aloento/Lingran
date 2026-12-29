using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Dns;

/// <summary>Socket, client admission, and framing limits for a DNS listener.</summary>
public sealed class DnsServerOptions
{
    /// <summary>Loopback by default. Client admission is limited to loopback ranges unless <see cref="AllowedClients"/> is supplied explicitly.</summary>
    public IPAddress ListenAddress { get; init; } = IPAddress.Loopback;

    public int Port { get; init; }

    /// <summary>UDP is the default listener. TCP is never enabled implicitly.</summary>
    public bool EnableUdp { get; init; } = true;

    /// <summary>Explicit opt-in for TCP DNS (two-byte length framing).</summary>
    public bool EnableTcp { get; init; }

    /// <summary>Null means loopback client ranges only; an empty list rejects every client.</summary>
    public IReadOnlyList<IpPrefix>? AllowedClients { get; init; }

    /// <summary>Upper bound for UDP responses even if a client advertises a larger EDNS size.</summary>
    public int MaxUdpResponseBytes { get; init; } = 4096;

    public int MaxTcpRequestBytes { get; init; } = 65535;

    public int MaxConcurrentUdpQueries { get; init; } = 256;

    public int MaxConcurrentTcpConnections { get; init; } = 64;

    /// <summary>Deadline for a TCP request and the server-side resolver cancellation token.</summary>
    public TimeSpan QueryTimeout { get; init; } = TimeSpan.FromSeconds(10);

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(ListenAddress);
        if (ListenAddress.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            throw new ArgumentException("ListenAddress must be IPv4 or IPv6.");
        }
        if (Port is < 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(Port));
        }
        if (!EnableUdp && !EnableTcp)
        {
            throw new ArgumentException("At least one of UDP or TCP must be explicitly enabled.");
        }
        if (MaxUdpResponseBytes is < 512 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxUdpResponseBytes), "MaxUdpResponseBytes must be between 512 and 65535.");
        }
        if (MaxTcpRequestBytes is < 12 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxTcpRequestBytes), "MaxTcpRequestBytes must be between 12 and 65535.");
        }
        if (MaxConcurrentUdpQueries < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentUdpQueries));
        }
        if (MaxConcurrentTcpConnections < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentTcpConnections));
        }
        if (QueryTimeout <= TimeSpan.Zero || QueryTimeout.TotalMilliseconds > int.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(QueryTimeout), "QueryTimeout must be positive and within the timer range.");
        }
        if (AllowedClients is not null && AllowedClients.Any(static prefix => prefix is null))
        {
            throw new ArgumentException("AllowedClients cannot contain null entries.", nameof(AllowedClients));
        }
    }
}

/// <summary>
/// A small loopback-friendly DNS listener. UDP is enabled by default; TCP must be requested explicitly.
/// Query admission is restricted to the configured client prefixes, malformed packets are dropped,
/// and UDP replies are truncated with TC when they exceed the client's effective EDNS/512-byte limit.
/// </summary>
public sealed class DnsServer : IAsyncDisposable
{
    private static readonly IpPrefix[] DefaultAllowedClients = [IpPrefix.Parse("127.0.0.0/8"), IpPrefix.Parse("::1/128")];

    private readonly IDnsResolver _resolver;
    private readonly DnsServerOptions _options;
    private readonly IpPrefix[] _allowedClients;
    private readonly CancellationTokenSource _stopCts = new();
    private readonly SemaphoreSlim _udpConcurrency;
    private readonly SemaphoreSlim _tcpConcurrency;
    private readonly SemaphoreSlim _udpSendGate = new(1, 1);
    private readonly object _handlersGate = new();
    private readonly HashSet<Task> _udpHandlers = [];
    private Socket? _udpSocket;
    private Socket? _tcpSocket;
    private Task? _udpLoop;
    private Task? _tcpLoop;
    private Exception? _backgroundError;
    private int _started;
    private int _disposed;

    public DnsServer(IDnsResolver resolver, DnsServerOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(resolver);
        options ??= new DnsServerOptions();
        options.Validate();
        _resolver = resolver;
        _options = options;
        _allowedClients = options.AllowedClients?.ToArray() ?? DefaultAllowedClients;
        _udpConcurrency = new SemaphoreSlim(options.MaxConcurrentUdpQueries, options.MaxConcurrentUdpQueries);
        _tcpConcurrency = new SemaphoreSlim(options.MaxConcurrentTcpConnections, options.MaxConcurrentTcpConnections);
    }

    public DnsServerOptions Options => _options;

    public IPEndPoint? UdpEndPoint { get; private set; }

    public IPEndPoint? TcpEndPoint { get; private set; }

    public IReadOnlyList<IpPrefix> AllowedClients => _allowedClients;

    /// <summary>Unexpected listener error, if any. Expected shutdown errors are not recorded here.</summary>
    public Exception? BackgroundError => Volatile.Read(ref _backgroundError);

    public bool IsRunning => Volatile.Read(ref _started) != 0 && !_stopCts.IsCancellationRequested;

    /// <summary>Bind the selected listeners and start accepting datagrams/connections on background tasks.</summary>
    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (_stopCts.IsCancellationRequested)
        {
            throw new InvalidOperationException("A stopped DnsServer cannot be started again.");
        }
        if (Interlocked.Exchange(ref _started, 1) != 0)
        {
            throw new InvalidOperationException("A DnsServer can be started only once.");
        }

        Socket? udp = null;
        Socket? tcp = null;
        try
        {
            const int maxEphemeralBindAttempts = 256;
            for (int attempt = 1; ; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                // Let TCP choose first when the two listeners need a matching ephemeral port.
                // On Windows, UDP's ephemeral choice can land on a port that TCP cannot bind
                // (another TCP listener, or a reserved/excluded range). Choosing TCP first avoids
                // the much more common TCP-only collision; UDP is then checked against that port.
                if (_options.EnableTcp)
                {
                    int tcpPort = _options.Port != 0 ? _options.Port : 0;
                    tcp = new Socket(_options.ListenAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                    tcp.Bind(new IPEndPoint(_options.ListenAddress, tcpPort));
                    tcp.Listen(128);
                }

                int udpPort = _options.Port != 0
                    ? _options.Port
                    : tcp?.LocalEndPoint is IPEndPoint bound ? bound.Port : 0;
                if (_options.EnableUdp)
                {
                    udp = new Socket(_options.ListenAddress.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                    try
                    {
                        udp.Bind(new IPEndPoint(_options.ListenAddress, udpPort));
                    }
                    catch (SocketException ex) when (
                        _options.Port == 0 && _options.EnableUdp &&
                        attempt < maxEphemeralBindAttempts &&
                        ex.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
                    {
                        // The TCP-selected port may already have a UDP listener or be reserved for
                        // UDP (bind reports AccessDenied), so try a fresh ephemeral pair.
                        udp?.Dispose();
                        udp = null;
                        tcp?.Dispose();
                        tcp = null;
                        continue;
                    }
                }
                break;
            }

            cancellationToken.ThrowIfCancellationRequested();
            _udpSocket = udp;
            _tcpSocket = tcp;
            UdpEndPoint = udp?.LocalEndPoint as IPEndPoint;
            TcpEndPoint = tcp?.LocalEndPoint as IPEndPoint;
            CancellationToken stopToken = _stopCts.Token;
            if (udp is not null)
            {
                _udpLoop = Task.Run(() => RunUdpGuardedAsync(udp, stopToken), CancellationToken.None);
            }
            if (tcp is not null)
            {
                _tcpLoop = Task.Run(() => RunTcpGuardedAsync(tcp, stopToken), CancellationToken.None);
            }
            return Task.CompletedTask;
        }
        catch
        {
            udp?.Dispose();
            tcp?.Dispose();
            Volatile.Write(ref _started, 0);
            throw;
        }
    }

    /// <summary>Start, wait for cancellation or listener failure, then stop.</summary>
    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        await StartAsync(cancellationToken).ConfigureAwait(false);
        Task[] loops = new[] { _udpLoop, _tcpLoop }.Where(static task => task is not null).Cast<Task>().ToArray();
        try
        {
            await Task.WhenAll(loops).WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            await StopAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Stop accepting, close the sockets, and await listener tasks and in-flight UDP handlers.</summary>
    public async Task StopAsync()
    {
        _stopCts.Cancel();
        _udpSocket?.Dispose();
        _tcpSocket?.Dispose();
        Task?[] loops = [_udpLoop, _tcpLoop];
        foreach (Task? loop in loops)
        {
            if (loop is not null)
            {
                try { await loop.ConfigureAwait(false); } catch (OperationCanceledException) { }
            }
        }

        Task[] handlers;
        lock (_handlersGate)
        {
            handlers = _udpHandlers.ToArray();
        }
        if (handlers.Length > 0)
        {
            try { await Task.WhenAll(handlers).ConfigureAwait(false); } catch (OperationCanceledException) { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }
        await StopAsync().ConfigureAwait(false);
    }

    private async Task RunUdpGuardedAsync(Socket socket, CancellationToken cancellationToken)
    {
        try
        {
            await RunUdpAsync(socket, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (cancellationToken.IsCancellationRequested && ex is SocketException or ObjectDisposedException)
        {
        }
        catch (Exception ex)
        {
            Volatile.Write(ref _backgroundError, ex);
        }
    }

    private async Task RunUdpAsync(Socket socket, CancellationToken cancellationToken)
    {
        int maxRequestBytes = 65535;
        IPEndPoint wildcard = new(socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!cancellationToken.IsCancellationRequested)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(maxRequestBytes);
            SocketReceiveFromResult received;
            try
            {
                received = await socket.ReceiveFromAsync(buffer.AsMemory(0, maxRequestBytes), SocketFlags.None, wildcard, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (cancellationToken.IsCancellationRequested && ex is SocketException or ObjectDisposedException or OperationCanceledException)
            {
                ArrayPool<byte>.Shared.Return(buffer);
                break;
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
                ArrayPool<byte>.Shared.Return(buffer);
                continue;
            }

            if (received.RemoteEndPoint is not IPEndPoint remote || !IsAllowed(remote.Address))
            {
                ArrayPool<byte>.Shared.Return(buffer);
                continue;
            }

            if (!_udpConcurrency.Wait(0))
            {
                ArrayPool<byte>.Shared.Return(buffer);
                continue;
            }

            Task handler = ProcessUdpAsync(socket, buffer, received.ReceivedBytes, remote, cancellationToken);
            lock (_handlersGate)
            {
                _udpHandlers.Add(handler);
            }
            _ = handler.ContinueWith(
                completed =>
                {
                    lock (_handlersGate)
                    {
                        _udpHandlers.Remove(completed);
                    }
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
    }

    private async Task ProcessUdpAsync(
        Socket socket, byte[] rentedBuffer, int receivedBytes, IPEndPoint remote, CancellationToken cancellationToken)
    {
        DnsMessage? query = null;
        try
        {
            query = DnsWireCodec.Decode(rentedBuffer.AsSpan(0, receivedBytes));
            if (query.IsResponse)
            {
                return;
            }

            DnsMessage? response;
            try
            {
                response = await _resolver.ResolveAsync(query, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                response = DnsResponses.Error(query, DnsRcode.ServerFailure);
            }

            if (response is null)
            {
                return;
            }

            byte[] wire = EncodeUdpResponse(query, response);
            await _udpSendGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                int sent = await socket.SendToAsync(wire.AsMemory(), SocketFlags.None, remote, cancellationToken).ConfigureAwait(false);
                if (sent != wire.Length)
                {
                    throw new IOException("The UDP datagram was only partially sent.");
                }
            }
            finally
            {
                _udpSendGate.Release();
            }
        }
        catch (Exception ex) when (ex is DnsFormatException or OperationCanceledException or SocketException or ObjectDisposedException or IOException)
        {
            // Malformed datagrams and replies racing shutdown are not answered.
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rentedBuffer);
            _udpConcurrency.Release();
        }
    }

    private byte[] EncodeUdpResponse(DnsMessage query, DnsMessage response)
    {
        int advertised = query.Edns is null ? 512 : Math.Max(512, (int)query.Edns.UdpPayloadSize);
        int limit = Math.Min(advertised, _options.MaxUdpResponseBytes);
        byte[] wire = DnsWireCodec.Encode(response);
        if (wire.Length <= limit)
        {
            return wire;
        }

        DnsMessage truncated = response.Clone();
        truncated.Truncated = true;
        truncated.Answers.Clear();
        truncated.Authority.Clear();
        truncated.Additional.Clear();
        if (response.Edns is not null)
        {
            DnsEdns cleanEdns = new((ushort)limit, response.Edns.DnssecOk, flags: 0, version: 0);
            if ((int)response.Rcode > 15)
            {
                cleanEdns = new DnsEdns((ushort)limit, response.Edns.DnssecOk, flags: 0, version: 0)
                {
                    ExtendedRcode = (byte)((int)response.Rcode >> 4),
                };
            }
            truncated.Edns = cleanEdns;
        }
        wire = DnsWireCodec.Encode(truncated);
        if (wire.Length > limit)
        {
            throw new InvalidOperationException("The minimal truncated response exceeds the UDP payload limit.");
        }
        return wire;
    }

    private async Task RunTcpGuardedAsync(Socket listener, CancellationToken cancellationToken)
    {
        try
        {
            await RunTcpAsync(listener, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (cancellationToken.IsCancellationRequested && ex is SocketException or ObjectDisposedException)
        {
        }
        catch (Exception ex)
        {
            Volatile.Write(ref _backgroundError, ex);
        }
    }

    private async Task RunTcpAsync(Socket listener, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (cancellationToken.IsCancellationRequested && ex is SocketException or ObjectDisposedException or OperationCanceledException)
            {
                break;
            }

            if (client.RemoteEndPoint is not IPEndPoint remote || !IsAllowed(remote.Address) || !_tcpConcurrency.Wait(0))
            {
                client.Dispose();
                continue;
            }

            _ = HandleTcpAsync(client, cancellationToken);
        }
    }

    private async Task HandleTcpAsync(Socket client, CancellationToken cancellationToken)
    {
        using Socket ownedClient = client;
        try
        {
            client.NoDelay = true;
            await using NetworkStream stream = new(client, ownsSocket: false);
            byte[] lengthBuffer = new byte[2];
            while (!cancellationToken.IsCancellationRequested)
            {
                using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutCts.CancelAfter(_options.QueryTimeout);
                try
                {
                    await stream.ReadExactlyAsync(lengthBuffer.AsMemory(), timeoutCts.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is EndOfStreamException or IOException or OperationCanceledException)
                {
                    break;
                }

                int length = BinaryPrimitives.ReadUInt16BigEndian(lengthBuffer);
                if (length is 0 || length > _options.MaxTcpRequestBytes)
                {
                    break;
                }

                byte[] buffer = ArrayPool<byte>.Shared.Rent(length);
                try
                {
                    try
                    {
                        await stream.ReadExactlyAsync(buffer.AsMemory(0, length), timeoutCts.Token).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is EndOfStreamException or IOException or OperationCanceledException)
                    {
                        break;
                    }

                    DnsMessage query;
                    DnsMessage? response;
                    try
                    {
                        query = DnsWireCodec.Decode(buffer.AsSpan(0, length));
                    }
                    catch (DnsFormatException)
                    {
                        break;
                    }

                    if (query.IsResponse)
                    {
                        break;
                    }

                    try
                    {
                        response = await _resolver.ResolveAsync(query, timeoutCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        break;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        response = DnsResponses.Error(query, DnsRcode.ServerFailure);
                    }
                    catch (OperationCanceledException)
                    {
                        // The per-request deadline expired; close this stream without a fabricated answer.
                        break;
                    }

                    if (response is null)
                    {
                        break;
                    }

                    byte[] wire = DnsWireCodec.Encode(response);
                    if (wire.Length > ushort.MaxValue)
                    {
                        break;
                    }

                    byte[] frame = new byte[2 + wire.Length];
                    BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)wire.Length);
                    Buffer.BlockCopy(wire, 0, frame, 2, wire.Length);
                    await stream.WriteAsync(frame.AsMemory(), timeoutCts.Token).ConfigureAwait(false);
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                }
            }
        }
        catch (Exception ex) when (ex is SocketException or IOException or ObjectDisposedException or OperationCanceledException)
        {
        }
        finally
        {
            _tcpConcurrency.Release();
        }
    }

    private bool IsAllowed(IPAddress address)
    {
        IPAddress normalized = IpPrefix.Normalize(address);
        foreach (IpPrefix prefix in _allowedClients)
        {
            if (prefix.Contains(normalized))
            {
                return true;
            }
        }
        return false;
    }
}
