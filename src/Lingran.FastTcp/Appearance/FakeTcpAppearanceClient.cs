using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Lingran.FastTcp;

namespace Lingran.FastTcp.Appearance;

public sealed class FakeTcpAppearanceClientOptions
{
    public IPAddress LocalAddress { get; init; } = null!;
    public IPEndPoint ServerEndPoint { get; init; } = null!;
    public byte[]? AdmissionKey { get; init; }
    public int TokenSlotSeconds { get; init; } = FastTcpSynToken.DefaultSlotSeconds;
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
    public int SynRetryMs { get; init; } = 200;
    public int MaxSynAttempts { get; init; } = 5;
    /// <summary>Optional opaque outer framing bytes prepended to each session datagram payload.</summary>
    public int OuterFramingBytes { get; init; }

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(LocalAddress);
        ArgumentNullException.ThrowIfNull(ServerEndPoint);
        if (LocalAddress.AddressFamily != ServerEndPoint.Address.AddressFamily)
            throw new ArgumentException("Local and server addresses must use the same address family.");
        if (ServerEndPoint.Port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(ServerEndPoint));
        if (AdmissionKey is not null && AdmissionKey.Length < 16) throw new ArgumentException("AdmissionKey must be at least 16 bytes.", nameof(AdmissionKey));
        if (TokenSlotSeconds is < 1 or > 3600) throw new ArgumentOutOfRangeException(nameof(TokenSlotSeconds));
        if (TimeProvider is null) throw new ArgumentException("TimeProvider must not be null.");
        if (SynRetryMs is < 10 or > 60000) throw new ArgumentOutOfRangeException(nameof(SynRetryMs));
        if (MaxSynAttempts is < 1 or > 20) throw new ArgumentOutOfRangeException(nameof(MaxSynAttempts));
        if (OuterFramingBytes is < 0 or > 64) throw new ArgumentOutOfRangeException(nameof(OuterFramingBytes));
    }
}

/// <summary>
/// Client-side pseudo-TCP appearance endpoint supporting several concurrent sessions to one server endpoint.
/// ConnectAsync performs the SYN/SYN-ACK appearance handshake (SYN retried a bounded number of times); after that,
/// every StreamCore datagram becomes one PSH|ACK packet and there is no stream retransmission, pacing, congestion
/// control, RACK or tail-loss probing. Incoming packets are fed synchronously with <see cref="ProcessIncomingPacket"/>.
/// </summary>
public sealed class FakeTcpAppearanceClient : IAsyncDisposable
{
    private sealed class ClientEntry
    {
        public required ushort LocalPort;
        public required IPEndPoint LocalEndPoint;
        public required uint ClientIsn;
        public required byte[] Syn;
        public readonly TaskCompletionSource<FakeTcpAppearanceSessionTransport> Completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public FakeTcpAppearanceSessionTransport? Transport;
    }

    private readonly FakeTcpAppearanceClientOptions _options;
    private readonly Action<byte[]>? _sendPacket;
    private readonly IFakeTcpPacketSink? _packetSink;
    private readonly byte[] _localAddressBytes;
    private readonly byte[] _serverAddressBytes;
    private readonly object _gate = new();
    private readonly Dictionary<ushort, ClientEntry> _entries = new();
    private int _nextEphemeralPort = 40000;
    private int _disposed;
    private long _synSent, _synAckReceived, _invalidPackets, _ignoredPackets, _resets, _finPackets;

    public FakeTcpAppearanceClient(FakeTcpAppearanceClientOptions options, Action<byte[]> sendPacket)
        : this(options, sendPacket, null)
    {
    }

    /// <summary>Creates a client whose accepted sessions use pooled packet buffers and the inline span sink.</summary>
    public FakeTcpAppearanceClient(FakeTcpAppearanceClientOptions options, IFakeTcpPacketSink packetSink)
        : this(options, null, packetSink)
    {
    }

    private FakeTcpAppearanceClient(FakeTcpAppearanceClientOptions options, Action<byte[]>? sendPacket, IFakeTcpPacketSink? packetSink)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (sendPacket is null && packetSink is null) throw new ArgumentNullException(nameof(packetSink));
        options.Validate();
        _options = options;
        _sendPacket = sendPacket;
        _packetSink = packetSink;
        int addressLength = options.LocalAddress.AddressFamily == AddressFamily.InterNetworkV6 ? 16 : 4;
        _localAddressBytes = new byte[addressLength];
        _serverAddressBytes = new byte[addressLength];
        if (!options.LocalAddress.TryWriteBytes(_localAddressBytes, out _) || !options.ServerEndPoint.Address.TryWriteBytes(_serverAddressBytes, out _))
            throw new ArgumentException("The appearance client address could not be encoded.");
    }

    public IPAddress LocalAddress => _options.LocalAddress;
    public IPEndPoint ServerEndPoint => _options.ServerEndPoint;
    public long SynSent => Interlocked.Read(ref _synSent);
    public long SynAckReceived => Interlocked.Read(ref _synAckReceived);
    public long InvalidPackets => Interlocked.Read(ref _invalidPackets);
    public long IgnoredPackets => Interlocked.Read(ref _ignoredPackets);
    public long Resets => Interlocked.Read(ref _resets);
    public long FinPackets => Interlocked.Read(ref _finPackets);

    public ValueTask<FakeTcpAppearanceSessionTransport> ConnectAsync(ushort localPort, CancellationToken cancellationToken = default)
        => new(ConnectCoreAsync(localPort, cancellationToken));

    private void SendControlPacket(byte[] packet)
    {
        if (_sendPacket is not null) _sendPacket(packet);
        else _packetSink!.Send(packet);
    }

    private async Task<FakeTcpAppearanceSessionTransport> ConnectCoreAsync(ushort localPort, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        ClientEntry entry;
        lock (_gate)
        {
            if (localPort == 0)
            {
                int attempts = 0;
                do
                {
                    localPort = (ushort)_nextEphemeralPort;
                    _nextEphemeralPort = _nextEphemeralPort >= 60000 ? 40000 : _nextEphemeralPort + 1;
                } while (_entries.ContainsKey(localPort) && ++attempts < 20000);
                if (_entries.ContainsKey(localPort)) throw new InvalidOperationException("No free pseudo-TCP local port is available.");
            }
            if (_entries.ContainsKey(localPort)) throw new InvalidOperationException($"The pseudo-TCP local port {localPort} is already in use by this client.");
            var local = new IPEndPoint(_options.LocalAddress, localPort);
            uint clientIsn = NextInitialSequence();
            byte[] options = _options.AdmissionKey is { } key
                ? [.. FastTcpSynToken.BuildOption(key, _options.TimeProvider.GetUtcNow(), _options.ServerEndPoint, local, _options.TokenSlotSeconds), .. FakeTcpAppearanceCodec.BuildSynOptions()]
                : FakeTcpAppearanceCodec.BuildSynOptions();
            byte[] syn = FakeTcpAppearanceCodec.BuildPacket(local, _options.ServerEndPoint, clientIsn, 0,
                FastTcpFlags.Syn, default, FakeTcpAppearanceCodec.DefaultWindow, options);
            entry = new ClientEntry { LocalPort = localPort, LocalEndPoint = local, ClientIsn = clientIsn, Syn = syn };
            _entries[localPort] = entry;
        }
        try
        {
            for (int attempt = 0; attempt < _options.MaxSynAttempts; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Interlocked.Increment(ref _synSent);
                SendControlPacket(entry.Syn);
                try
                {
                    return await entry.Completion.Task.WaitAsync(TimeSpan.FromMilliseconds(_options.SynRetryMs), cancellationToken).ConfigureAwait(false);
                }
                catch (TimeoutException) { }
            }
            throw new TimeoutException("The fake-TCP SYN-ACK appearance handshake timed out.");
        }
        catch
        {
            lock (_gate)
            {
                if (ReferenceEquals(entry.Transport, null)) _entries.Remove(entry.LocalPort);
            }
            FakeTcpAppearanceSessionTransport? late = Volatile.Read(ref entry.Transport);
            if (late is not null) { lock (_gate) _entries.Remove(entry.LocalPort); await late.DisposeAsync().ConfigureAwait(false); }
            throw;
        }
    }

    /// <summary>Feeds one raw IPv4/IPv6 packet captured for this client; non-matching or invalid packets are counted and ignored.</summary>
    public void ProcessIncomingPacket(ReadOnlyMemory<byte> raw, bool loopbackHint = false)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        if (!FastTcpPacketCodec.TryParseView(raw.Span, out FastTcpPacketCodec.FastTcpPacketView view, out _))
        {
            Interlocked.Increment(ref _invalidPackets);
            return;
        }
        if (!view.DestinationAddress.SequenceEqual(_localAddressBytes) || !view.SourceAddress.SequenceEqual(_serverAddressBytes)
            || view.SourcePort != _options.ServerEndPoint.Port)
        {
            Interlocked.Increment(ref _ignoredPackets);
            return;
        }
        ClientEntry? entry;
        lock (_gate) _entries.TryGetValue(view.DestinationPort, out entry);
        if (entry is null)
        {
            Interlocked.Increment(ref _ignoredPackets);
            return;
        }
        FastTcpFlags flags = view.Flags;
        if (entry.Transport is null)
        {
            if ((flags & FastTcpFlags.Rst) != 0)
            {
                Interlocked.Increment(ref _resets);
                lock (_gate) _entries.Remove(entry.LocalPort);
                entry.Completion.TrySetException(new IOException("The fake-TCP SYN handshake was reset by the server."));
                return;
            }
            if ((flags & FastTcpFlags.Syn) != 0 && (flags & FastTcpFlags.Ack) != 0 && view.AcknowledgmentNumber == unchecked(entry.ClientIsn + 1))
            {
                var remote = new IPEndPoint(new IPAddress(view.SourceAddress), view.SourcePort);
                var sessionOptions = new FakeTcpAppearanceSessionOptions
                {
                    LocalEndPoint = entry.LocalEndPoint,
                    RemoteEndPoint = remote,
                    InitialSendSequence = unchecked(entry.ClientIsn + 1),
                    InitialAcknowledgmentSequence = unchecked(view.SequenceNumber + 1),
                    OuterFramingBytes = _options.OuterFramingBytes,
                };
                var transport = _packetSink is not null
                    ? new FakeTcpAppearanceSessionTransport(sessionOptions, _packetSink)
                    : new FakeTcpAppearanceSessionTransport(sessionOptions, _sendPacket!);
                byte[] ack = FakeTcpAppearanceCodec.BuildPacket(entry.LocalEndPoint, remote, unchecked(entry.ClientIsn + 1),
                    unchecked(view.SequenceNumber + 1), FastTcpFlags.Ack, default, FakeTcpAppearanceCodec.DefaultWindow);
                try { SendControlPacket(ack); }
                catch (Exception exception)
                {
                    lock (_gate) _entries.Remove(entry.LocalPort);
                    transport.DisposeAsync().AsTask().GetAwaiter().GetResult();
                    entry.Completion.TrySetException(exception);
                    return;
                }
                lock (_gate) entry.Transport = transport;
                Interlocked.Increment(ref _synAckReceived);
                entry.Completion.TrySetResult(transport);
            }
            return;
        }
        if ((flags & FastTcpFlags.Rst) != 0)
        {
            Interlocked.Increment(ref _resets);
            lock (_gate) _entries.Remove(entry.LocalPort);
            entry.Transport.AbortFromPeer();
            return;
        }
        if ((flags & FastTcpFlags.Fin) != 0) Interlocked.Increment(ref _finPackets);
        if (FakeTcpAppearanceCodec.IsAppearanceData(flags, view.PayloadLength))
            entry.Transport.DeliverPayload(view.Payload, view.SequenceNumber);
    }

    private static uint NextInitialSequence()
    {
        Span<byte> bytes = stackalloc byte[4];
        RandomNumberGenerator.Fill(bytes);
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        List<ClientEntry> entries;
        lock (_gate)
        {
            entries = [.. _entries.Values];
            _entries.Clear();
        }
        foreach (ClientEntry entry in entries)
        {
            entry.Completion.TrySetException(new ObjectDisposedException(nameof(FakeTcpAppearanceClient)));
            if (entry.Transport is not null)
                try { await entry.Transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }
}
