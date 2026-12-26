using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Threading.Channels;
using TsubasaSharp.Client.Core.Tunneling;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Client.Transport;

/// <summary>
/// Mobile raw-IP tunnel adapter over the latest upstream-compatible UDP transport. It maps the neutral
/// client contract to <see cref="UdpTransportClient"/>, tries configured server endpoints sequentially at
/// startup, exposes complete raw IPv4/IPv6 packets through bounded queues, and never falls back to a legacy
/// protocol or migrates an established session to another endpoint.
/// </summary>
public sealed class LatestRawIpTunnelClient : IRawIpTunnelClient, IRawIpTunnelClientIpv6Probe
{
    // Both queues are bounded so a slow TUN or network can never grow memory without limit. New receive
    // datagrams are dropped when the receive queue is full; a full send queue makes SendPacketAsync return false.
    internal const int ReceiveQueueCapacity = 256;
    internal const int SendQueueCapacity = 256;
    private const string DefaultIpv6GatewayText = "fd74:7375:6261::2";
    private static readonly TimeSpan DefaultIpv6ProbeTimeout = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan Ipv6ProbeRetryInterval = TimeSpan.FromMilliseconds(250);

    private readonly object _gate = new();
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Channel<byte[]> _receiveQueue;
    private readonly Channel<byte[]> _sendQueue;
    private readonly IPEndPoint[] _servers;
    private readonly InnerPrefix[] _innerPrefixes;
    private readonly TunnelCidr[] _innerAddresses;
    private readonly IPAddress? _ipv6Source;
    private readonly byte[] _psk;
    private readonly int _tunMtu;
    private readonly Action<Socket>? _configureSocket;
    private readonly SemaphoreSlim _probeGate = new(1, 1);
    private const int RetainedProbeSignatures = 8;
    private UdpTransportClient? _engine;
    private Task? _sendPump;
    private Task? _startOperation;
    private PendingProbe? _pendingProbe;
    private ProbeSignature[] _probeSignatures = Array.Empty<ProbeSignature>();
    private int _started;
    private int _active;
    private int _ipv6Permitted;
    private int _disposed;

    /// <summary>Creates a client for the validated neutral options. The session is opened by <see cref="StartAsync"/>.</summary>
    public LatestRawIpTunnelClient(RawIpTunnelClientOptions options, Action<Socket>? configureSocket = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _tunMtu = options.TunMtu;
        _psk = options.Psk.ToArray();
        _servers = options.Servers.ToArray();
        _innerAddresses = options.InnerAddresses.ToArray();
        _innerPrefixes = new InnerPrefix[options.InnerAddresses.Count];
        for (int index = 0; index < _innerPrefixes.Length; index++)
        {
            TunnelCidr prefix = options.InnerAddresses[index];
            _innerPrefixes[index] = new InnerPrefix(prefix.Address, prefix.PrefixLength);
            if (_ipv6Source is null && prefix.AddressFamily == AddressFamily.InterNetworkV6)
                _ipv6Source = prefix.Address;
        }

        _configureSocket = configureSocket;
        _receiveQueue = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(ReceiveQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
        _sendQueue = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(SendQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
    }

    /// <inheritdoc />
    public bool IsActive
    {
        get
        {
            if (Volatile.Read(ref _active) != 1 || _completion.Task.IsCompleted)
                return false;
            UdpTransportClient? engine = Volatile.Read(ref _engine);
            return engine is { IsEstablished: true };
        }
    }

    /// <inheritdoc />
    public Task Completion => _completion.Task;

    /// <inheritdoc />
    public IReadOnlyList<TunnelCidr> EffectiveInnerAddresses
    {
        get
        {
            bool permitIpv6 = Volatile.Read(ref _ipv6Permitted) == 1;
            var addresses = new List<TunnelCidr>(_innerAddresses.Length);
            foreach (TunnelCidr prefix in _innerAddresses)
            {
                if (prefix.AddressFamily == AddressFamily.InterNetwork || permitIpv6)
                    addresses.Add(prefix);
            }
            return addresses.ToArray();
        }
    }

    /// <inheritdoc />
    public RawIpTunnelClientOptions EffectiveOptions => new()
    {
        Psk = _psk,
        Servers = _servers,
        InnerAddresses = EffectiveInnerAddresses,
        TunMtu = _tunMtu,
        Transport = RawIpTunnelTransport.Udp,
    };

    /// <summary>The active latest transport engine, used by tests in this assembly.</summary>
    internal UdpTransportClient? Engine => Volatile.Read(ref _engine);

    /// <inheritdoc />
    public ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The raw-IP tunnel client has already been started.");
        Task operation = RunStartAsync(cancellationToken);
        Volatile.Write(ref _startOperation, operation);
        return new ValueTask(operation);
    }

    private async Task RunStartAsync(CancellationToken cancellationToken)
    {
        try
        {
            await StartCoreAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            if (Volatile.Read(ref _disposed) == 0)
                FailSession(ex);
            throw;
        }
    }

    private async Task StartCoreAsync(CancellationToken cancellationToken)
    {
        CancellationToken lifetimeToken;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            lifetimeToken = _lifetime.Token;
        }

        using var startCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, lifetimeToken);
        startCts.Token.ThrowIfCancellationRequested();
        var failures = new List<Exception>(_servers.Length);
        foreach (IPEndPoint server in _servers)
        {
            startCts.Token.ThrowIfCancellationRequested();
            UdpTransportClient? engine = null;
            Action<RawIpDatagram>? handler = null;
            try
            {
                engine = CreateEngine(server);
                UdpTransportClient attempt = engine;
                handler = datagram => OnEngineDatagram(attempt, datagram);
                attempt.DatagramReceived += handler;
                lock (_gate)
                {
                    ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                    _engine = attempt;
                }

                await attempt.StartAsync(startCts.Token).ConfigureAwait(false);
                if (!attempt.IsEstablished)
                    throw new InvalidOperationException("The latest raw-IP transport reported no established session.");
                if (attempt.Completion.IsCompleted)
                {
                    await attempt.Completion.ConfigureAwait(false);
                    throw new IOException("The latest raw-IP transport session closed during startup.");
                }

                lock (_gate)
                {
                    ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                    Volatile.Write(ref _active, 1);
                    Volatile.Write(ref _sendPump, Task.Run(() => SendPumpAsync(attempt, lifetimeToken), CancellationToken.None));
                }
                _ = ObserveEngineAsync(attempt);
                return;
            }
            catch (OperationCanceledException) when (startCts.Token.IsCancellationRequested)
            {
                await AbandonEngineAsync(engine, handler).ConfigureAwait(false);
                throw;
            }
            catch (Exception ex)
            {
                await AbandonEngineAsync(engine, handler).ConfigureAwait(false);
                failures.Add(ex);
            }
        }

        if (failures.Count == 1)
            ExceptionDispatchInfo.Capture(failures[0]).Throw();
        if (failures.Count == 0)
            throw new InvalidOperationException("The raw-IP tunnel has no configured server endpoints.");
        throw new AggregateException("The raw-IP tunnel could not be established on any configured server.", failures);
    }

    private UdpTransportClient CreateEngine(IPEndPoint server)
    {
        var options = new TransportOptions
        {
            Psk = _psk,
            InnerPrefixes = _innerPrefixes,
            InnerMtu = _tunMtu,
        };
        // Keep every upstream wire default. Only raise the largest wire datagram when the local TUN MTU
        // is above the engine's 1452-byte default so the engine's InnerMtu <= MaxWireDatagram invariant holds.
        if (_tunMtu > options.MaxWireDatagram)
            options = options with { MaxWireDatagram = _tunMtu };
        return new UdpTransportClient(server, options, _configureSocket);
    }

    private async Task AbandonEngineAsync(UdpTransportClient? engine, Action<RawIpDatagram>? handler)
    {
        if (engine is null)
            return;
        if (handler is not null)
            engine.DatagramReceived -= handler;
        lock (_gate)
        {
            if (ReferenceEquals(_engine, engine))
                _engine = null;
        }
        try
        {
            await engine.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
    }

    private void OnEngineDatagram(UdpTransportClient engine, RawIpDatagram datagram)
    {
        if (Volatile.Read(ref _active) != 1 || _completion.Task.IsCompleted ||
            !ReferenceEquals(Volatile.Read(ref _engine), engine))
            return;
        byte[] payload = datagram.Payload;
        if (payload.Length == 0 || payload.Length > _tunMtu)
            return;
        if (TryHandleProbeReply(payload))
            return;
        // Never hand provisional/unconfirmed IPv6 packets to the application queue.
        if ((payload[0] >> 4) == 6 && Volatile.Read(ref _ipv6Permitted) != 1)
            return;
        // Bounded receive queue: drop the newest datagram when the TUN consumer is behind.
        _receiveQueue.Writer.TryWrite(payload);
    }

    /// <inheritdoc />
    public ValueTask<bool> SendPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        if (!IsActive)
            return ValueTask.FromResult(false);
        if (packet.Length == 0 || packet.Length > _tunMtu || !IsRawIpPacket(packet.Span))
            return ValueTask.FromResult(false);
        // IPv6 is provisional until a gateway-local echo reply proves reachability. Before that (and after
        // a failed or timed-out probe) application IPv6 packets are dropped here rather than transmitted.
        if ((packet.Span[0] >> 4) == 6 && Volatile.Read(ref _ipv6Permitted) != 1)
            return ValueTask.FromResult(false);
        cancellationToken.ThrowIfCancellationRequested();
        byte[] copy = packet.ToArray();
        if (!_sendQueue.Writer.TryWrite(copy))
            return ValueTask.FromResult(false);
        return ValueTask.FromResult(true);
    }

    /// <inheritdoc />
    public async ValueTask<bool> ProbeIpv6GatewayAsync(IPAddress? gateway = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        IPAddress target = gateway ?? IPAddress.Parse(DefaultIpv6GatewayText);
        if (target.AddressFamily != AddressFamily.InterNetworkV6 || target.IsIPv6Multicast ||
            target.Equals(IPAddress.IPv6Any) || target.Equals(IPAddress.IPv6None) ||
            target.Equals(IPAddress.IPv6Loopback))
            throw new ArgumentException("The IPv6 gateway must be a unicast IPv6 address.", nameof(gateway));
        TimeSpan probeTimeout = timeout ?? DefaultIpv6ProbeTimeout;
        if (probeTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(timeout), probeTimeout, "The IPv6 probe timeout must be positive.");
        cancellationToken.ThrowIfCancellationRequested();
        if (_ipv6Source is null)
            return false;
        if (Volatile.Read(ref _ipv6Permitted) == 1)
            return true;
        UdpTransportClient? engine = Volatile.Read(ref _engine);
        if (!IsActive || engine is null)
            return false;

        await _probeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _ipv6Permitted) == 1)
                return true;
            engine = Volatile.Read(ref _engine);
            if (!IsActive || engine is null)
                return false;

            byte[] nonce = RandomNumberGenerator.GetBytes(16);
            ushort identifier = (ushort)RandomNumberGenerator.GetInt32(0, ushort.MaxValue + 1);
            ushort sequence = (ushort)RandomNumberGenerator.GetInt32(0, ushort.MaxValue + 1);
            var signature = new ProbeSignature(_ipv6Source, target, identifier, sequence, nonce);
            byte[] request = BuildIpv6EchoPacket(_ipv6Source, target, 128, identifier, sequence, nonce);
            var pending = new PendingProbe(signature);
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                if (!IsActive)
                    return false;
                _pendingProbe = pending;
                // Keep a few recent signatures so a delayed/canceled probe reply is dropped instead of
                // leaking into the application receive queue after a later probe succeeds.
                var signatures = new ProbeSignature[Math.Min(_probeSignatures.Length + 1, RetainedProbeSignatures)];
                int retained = Math.Min(_probeSignatures.Length, RetainedProbeSignatures - 1);
                if (retained > 0)
                    Array.Copy(_probeSignatures, _probeSignatures.Length - retained, signatures, 0, retained);
                signatures[^1] = signature;
                Volatile.Write(ref _probeSignatures, signatures);
            }
            try
            {
                var elapsed = Stopwatch.StartNew();
                TimeSpan nextSend = TimeSpan.Zero;
                Task<bool> reply = pending.Completion.Task;
                while (true)
                {
                    if (reply.IsCompleted)
                        return await reply.ConfigureAwait(false);
                    cancellationToken.ThrowIfCancellationRequested();
                    TimeSpan now = elapsed.Elapsed;
                    if (now >= probeTimeout)
                        return false;
                    if (now >= nextSend)
                    {
                        // Send the probe directly on the latest engine so the application send queue (and its
                        // IPv6 gate) is bypassed; echo replies are intercepted before the receive queue.
                        await engine.SendAsync(request, cancellationToken).ConfigureAwait(false);
                        nextSend = elapsed.Elapsed + Ipv6ProbeRetryInterval;
                        continue;
                    }
                    TimeSpan wait = nextSend - now;
                    TimeSpan untilTimeout = probeTimeout - now;
                    if (wait > untilTimeout)
                        wait = untilTimeout;
                    Task delay = Task.Delay(wait, cancellationToken);
                    Task completed = await Task.WhenAny(reply, delay).ConfigureAwait(false);
                    if (completed == reply)
                        return await reply.ConfigureAwait(false);
                    await delay.ConfigureAwait(false);
                }
            }
            finally
            {
                lock (_gate)
                {
                    if (ReferenceEquals(_pendingProbe, pending))
                        _pendingProbe = null;
                }
                pending.Completion.TrySetResult(false);
            }
        }
        finally
        {
            _probeGate.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<int> ReceivePacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.Length < _tunMtu)
            throw new ArgumentException("The receive buffer must be at least the configured TUN MTU.", nameof(buffer));
        cancellationToken.ThrowIfCancellationRequested();
        while (true)
        {
            if (_completion.Task.IsCompleted || Volatile.Read(ref _disposed) != 0)
                return 0;
            if (_receiveQueue.Reader.TryRead(out byte[]? packet))
            {
                if (packet.Length > buffer.Length)
                    continue;
                packet.CopyTo(buffer.Span);
                return packet.Length;
            }
            try
            {
                if (!await _receiveQueue.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                    return 0;
            }
            catch (ChannelClosedException)
            {
                return 0;
            }
        }
    }

    private async Task SendPumpAsync(UdpTransportClient engine, CancellationToken cancellationToken)
    {
        try
        {
            while (await _sendQueue.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                while (_sendQueue.Reader.TryRead(out byte[]? packet))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    await engine.SendAsync(packet, cancellationToken).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
        {
        }
        catch (ChannelClosedException)
        {
        }
        catch (Exception ex)
        {
            FailSession(ex);
        }
    }

    private async Task ObserveEngineAsync(UdpTransportClient engine)
    {
        Exception? failure = null;
        try
        {
            await engine.Completion.ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            failure = ex;
        }
        if (Volatile.Read(ref _disposed) != 0 || !ReferenceEquals(Volatile.Read(ref _engine), engine))
            return;
        FailSession(failure ?? new IOException("The latest raw-IP transport session closed unexpectedly."));
    }

    private void FailSession(Exception error)
    {
        ArgumentNullException.ThrowIfNull(error);
        PendingProbe? pending;
        lock (_gate)
        {
            if (Volatile.Read(ref _disposed) != 0)
                return;
            Volatile.Write(ref _active, 0);
            Volatile.Write(ref _ipv6Permitted, 0);
            pending = _pendingProbe;
            _pendingProbe = null;
        }
        pending?.Completion.TrySetResult(false);
        if (!_completion.TrySetException(error))
            return;
        _receiveQueue.Writer.TryComplete();
        _sendQueue.Writer.TryComplete();
        try
        {
            _lifetime.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private bool TryHandleProbeReply(ReadOnlySpan<byte> packet)
    {
        ProbeSignature? matched = null;
        foreach (ProbeSignature candidate in Volatile.Read(ref _probeSignatures))
        {
            if (IsMatchingIpv6EchoReply(packet, candidate))
            {
                matched = candidate;
                break;
            }
        }
        if (matched is null)
        {
            return false;
        }
        PendingProbe? pending = Volatile.Read(ref _pendingProbe);
        if (pending is null || !ReferenceEquals(pending.Signature, matched))
            return true;
        bool accepted = false;
        lock (_gate)
        {
            if (ReferenceEquals(_pendingProbe, pending))
            {
                _pendingProbe = null;
                if (Volatile.Read(ref _disposed) == 0 && Volatile.Read(ref _active) == 1 && IsActive)
                {
                    Volatile.Write(ref _ipv6Permitted, 1);
                    accepted = true;
                }
            }
        }
        pending.Completion.TrySetResult(accepted);
        // A reply to an earlier/expired probe is also dropped, never delivered to the application queue.
        return true;
    }

    private static bool IsMatchingIpv6EchoReply(ReadOnlySpan<byte> packet, ProbeSignature signature)
    {
        const int ipv6HeaderLength = 40;
        if (packet.Length < ipv6HeaderLength + 8 || (packet[0] >> 4) != 6)
            return false;
        if (BinaryPrimitives.ReadUInt16BigEndian(packet[4..]) != packet.Length - ipv6HeaderLength)
            return false;
        // The probe is unfragmented and carries only the ICMPv6 header, so no extension headers are accepted.
        if (packet[6] != 58)
            return false;
        if (!packet.Slice(8, 16).SequenceEqual(signature.Gateway.GetAddressBytes()) ||
            !packet.Slice(24, 16).SequenceEqual(signature.Source.GetAddressBytes()))
            return false;
        ReadOnlySpan<byte> icmp = packet[ipv6HeaderLength..];
        if (icmp[0] != 129 || icmp[1] != 0)
            return false;
        if (BinaryPrimitives.ReadUInt16BigEndian(icmp[4..]) != signature.Identifier ||
            BinaryPrimitives.ReadUInt16BigEndian(icmp[6..]) != signature.Sequence)
            return false;
        if (!icmp[8..].SequenceEqual(signature.Nonce))
            return false;
        ushort checksum = BinaryPrimitives.ReadUInt16BigEndian(icmp[2..]);
        // With the received checksum present, a valid ICMPv6 checksum folds to zero after the final complement.
        return checksum != 0 &&
            ComputeIpv6Checksum(signature.Gateway, signature.Source, icmp) == 0;
    }

    private static byte[] BuildIpv6EchoPacket(IPAddress source, IPAddress destination, byte type, ushort identifier, ushort sequence, ReadOnlySpan<byte> nonce)
    {
        int upperLength = 8 + nonce.Length;
        var packet = new byte[40 + upperLength];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), (ushort)upperLength);
        packet[6] = 58;
        packet[7] = 64; // hop limit; same value on the synthetic reply the gateway builds
        source.GetAddressBytes().AsSpan().CopyTo(packet.AsSpan(8));
        destination.GetAddressBytes().AsSpan().CopyTo(packet.AsSpan(24));
        Span<byte> icmp = packet.AsSpan(40);
        icmp[0] = type;
        icmp[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(icmp[4..], identifier);
        BinaryPrimitives.WriteUInt16BigEndian(icmp[6..], sequence);
        nonce.CopyTo(icmp[8..]);
        ushort checksum = ComputeIpv6Checksum(source, destination, icmp);
        BinaryPrimitives.WriteUInt16BigEndian(icmp[2..], checksum);
        return packet;
    }

    private static ushort ComputeIpv6Checksum(IPAddress source, IPAddress destination, ReadOnlySpan<byte> upperLayer)
    {
        uint sum = SumWords(source.GetAddressBytes()) + SumWords(destination.GetAddressBytes());
        sum += (uint)(upperLayer.Length >> 16);
        sum += (uint)(upperLayer.Length & 0xffff);
        sum += 58; // IPv6 pseudo-header next header
        sum += SumWords(upperLayer);
        while ((sum >> 16) != 0)
            sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)~sum;
    }

    private static uint SumWords(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        for (int index = 0; index + 1 < data.Length; index += 2)
            sum += BinaryPrimitives.ReadUInt16BigEndian(data[index..]);
        if ((data.Length & 1) != 0)
            sum += (uint)data[^1] << 8;
        return sum;
    }

    private static bool IsRawIpPacket(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 20)
            return false;
        switch (packet[0] >> 4)
        {
            case 4:
                int headerLength = (packet[0] & 0x0F) * 4;
                if (headerLength < 20 || headerLength > packet.Length)
                    return false;
                int totalLength = BinaryPrimitives.ReadUInt16BigEndian(packet[2..]);
                return totalLength >= headerLength && totalLength == packet.Length;
            case 6:
                return packet.Length >= 40 &&
                    BinaryPrimitives.ReadUInt16BigEndian(packet[4..]) + 40 == packet.Length;
            default:
                return false;
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        UdpTransportClient? engine;
        CancellationTokenSource lifetime;
        Task? startOperation;
        PendingProbe? pending;
        lock (_gate)
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;
            Volatile.Write(ref _active, 0);
            Volatile.Write(ref _ipv6Permitted, 0);
            pending = _pendingProbe;
            _pendingProbe = null;
            Volatile.Write(ref _probeSignatures, Array.Empty<ProbeSignature>());
            engine = _engine;
            _engine = null;
            lifetime = _lifetime;
            startOperation = _startOperation;
        }
        pending?.Completion.TrySetResult(false);

        try
        {
            lifetime.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        _receiveQueue.Writer.TryComplete();
        _sendQueue.Writer.TryComplete();
        while (_receiveQueue.Reader.TryRead(out _))
        {
        }
        while (_sendQueue.Reader.TryRead(out _))
        {
        }

        if (engine is not null)
        {
            try
            {
                await engine.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
        if (startOperation is not null)
        {
            try
            {
                await startOperation.ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
        Task? sendPump = Volatile.Read(ref _sendPump);
        if (sendPump is not null)
        {
            try
            {
                await sendPump.ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }

        _completion.TrySetResult();
        lifetime.Dispose();
        CryptographicOperations.ZeroMemory(_psk);
    }

    private sealed record ProbeSignature(IPAddress Source, IPAddress Gateway, ushort Identifier, ushort Sequence, byte[] Nonce);

    private sealed class PendingProbe
    {
        public PendingProbe(ProbeSignature signature)
        {
            Signature = signature;
        }

        public ProbeSignature Signature { get; }
        public TaskCompletionSource<bool> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
