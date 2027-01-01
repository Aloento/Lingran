using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Lingran.FastTcp;
using Lingran.StreamCore;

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
    /// <summary>Send the optional legacy SYN token option (kind 253). Default false: standard OS-shaped SYN only.</summary>
    public bool SendSynAdmissionToken { get; init; }
    /// <summary>Use the outer TLS application-data record look by default; requires a 16+ byte AdmissionKey.</summary>
    public bool EnableTlsRecordLook { get; init; } = true;
    /// <summary>Offer TCP timestamps in SYN and later segments. Opt-in because it lowers the IPv6 record-look budget to 1423 bytes.</summary>
    public bool EnableTcpTimestamps { get; init; }
    public FakeTcpAppearanceOsTemplate OsTemplate { get; init; } = FakeTcpAppearanceOsTemplate.Linux;
    public int MtuBytes { get; init; } = FakeTcpTlsRecordLook.StandardMtuBytes;

    /// <summary>Builds a StreamCore protocol config sized for this endpoint's record-look geometry (symbol 1408, or 1396 with TCP timestamps, at MTU 1500).</summary>
    public ProtocolConfig CreateSessionProtocolConfig(Func<int, ProtocolConfig> build)
    {
        Validate();
        return FakeTcpStreamCoreGeometry.CreateSessionProtocolConfig(build,
            LocalAddress.AddressFamily == AddressFamily.InterNetworkV6, EnableTlsRecordLook, EnableTcpTimestamps, MtuBytes);
    }

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(LocalAddress);
        ArgumentNullException.ThrowIfNull(ServerEndPoint);
        if (LocalAddress.AddressFamily != ServerEndPoint.Address.AddressFamily)
            throw new ArgumentException("Local and server addresses must use the same address family.");
        if (ServerEndPoint.Port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(ServerEndPoint));
        if (AdmissionKey is not null && AdmissionKey.Length < 16) throw new ArgumentException("AdmissionKey must be at least 16 bytes.", nameof(AdmissionKey));
        if ((EnableTlsRecordLook || SendSynAdmissionToken) && AdmissionKey is null)
            throw new ArgumentException("AdmissionKey is required for the TLS record look or the legacy SYN token option.", nameof(AdmissionKey));
        if (TokenSlotSeconds is < 1 or > 3600) throw new ArgumentOutOfRangeException(nameof(TokenSlotSeconds));
        if (TimeProvider is null) throw new ArgumentException("TimeProvider must not be null.");
        if (SynRetryMs is < 10 or > 60000) throw new ArgumentOutOfRangeException(nameof(SynRetryMs));
        if (MaxSynAttempts is < 1 or > 20) throw new ArgumentOutOfRangeException(nameof(MaxSynAttempts));
        if (MtuBytes is < 576 or > 65535) throw new ArgumentOutOfRangeException(nameof(MtuBytes));
    }
}

/// <summary>
/// Client-side pseudo-TCP appearance endpoint supporting several concurrent sessions to one server endpoint.
/// ConnectAsync performs a standard OS-shaped SYN/SYN-ACK handshake (no custom TCP options unless the optional
/// legacy admission token is requested); after that, every StreamCore datagram becomes one PSH|ACK segment, wrapped
/// in the outer TLS application-data record look by default. There is no stream retransmission, pacing, congestion
/// control, RACK or tail-loss probing. Incoming packets are fed synchronously with <see cref="ProcessIncomingPacket"/>.
/// </summary>
public sealed class FakeTcpAppearanceClient : IAsyncDisposable
{
    private sealed class ClientEntry
    {
        public required ushort LocalPort;
        public required IPEndPoint LocalEndPoint;
        public required uint ClientIsn;
        public required uint ClientTimestamp;
        public required byte[] Syn;
        public readonly TaskCompletionSource<FakeTcpAppearanceSessionTransport> Completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public FakeTcpAppearanceSessionTransport? Transport;
    }

    private readonly FakeTcpAppearanceClientOptions _options;
    private readonly FakeTcpAppearanceOsProfile _profile;
    private readonly Action<byte[]> _sendPacket;
    private readonly object _gate = new();
    private readonly Dictionary<ushort, ClientEntry> _entries = new();
    private int _nextEphemeralPort = 40000;
    private int _disposed;
    private long _synSent, _synAckReceived, _invalidPackets, _ignoredPackets, _resets, _finPackets;

    public FakeTcpAppearanceClient(FakeTcpAppearanceClientOptions options, Action<byte[]> sendPacket)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(sendPacket);
        options.Validate();
        _options = options;
        _profile = FakeTcpAppearanceOsProfile.For(options.OsTemplate);
        _sendPacket = sendPacket;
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
            uint clientTimestamp = _options.EnableTcpTimestamps ? NextTimestamp() : 0;
            List<byte> options = [];
            if (_options.SendSynAdmissionToken && _options.AdmissionKey is { } key)
                options.AddRange(FastTcpSynToken.BuildOption(key, _options.TimeProvider.GetUtcNow(), _options.ServerEndPoint, local, _options.TokenSlotSeconds));
            options.AddRange(FakeTcpAppearanceCodec.BuildSynOptions(_profile.ClientMss, _profile.ClientWindowScale, sackPermitted: true,
                _options.EnableTcpTimestamps ? clientTimestamp : null, _options.EnableTcpTimestamps ? 0u : null));
            byte[] syn = FakeTcpAppearanceCodec.BuildPacket(local, _options.ServerEndPoint, clientIsn, 0,
                FastTcpFlags.Syn, default, _profile.ClientWindow, options.ToArray());
            entry = new ClientEntry { LocalPort = localPort, LocalEndPoint = local, ClientIsn = clientIsn, ClientTimestamp = clientTimestamp, Syn = syn };
            _entries[localPort] = entry;
        }
        try
        {
            for (int attempt = 0; attempt < _options.MaxSynAttempts; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Interlocked.Increment(ref _synSent);
                _sendPacket(entry.Syn);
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
        if (!FakeTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out FastTcpParseError error))
        {
            Interlocked.Increment(ref _invalidPackets);
            return;
        }
        if (!packet.DestinationAddress.Equals(_options.LocalAddress) || !packet.SourceAddress.Equals(_options.ServerEndPoint.Address) || packet.SourcePort != _options.ServerEndPoint.Port)
        {
            Interlocked.Increment(ref _ignoredPackets);
            return;
        }
        ClientEntry? entry;
        lock (_gate) _entries.TryGetValue(packet.DestinationPort, out entry);
        if (entry is null)
        {
            Interlocked.Increment(ref _ignoredPackets);
            return;
        }
        if (entry.Transport is null)
        {
            if (packet.HasFlag(FastTcpFlags.Rst))
            {
                Interlocked.Increment(ref _resets);
                lock (_gate) _entries.Remove(entry.LocalPort);
                entry.Completion.TrySetException(new IOException("The fake-TCP SYN handshake was reset by the server."));
                return;
            }
            if (packet.HasFlag(FastTcpFlags.Syn) && packet.HasFlag(FastTcpFlags.Ack) && packet.AcknowledgmentNumber == unchecked(entry.ClientIsn + 1))
            {
                var remote = new IPEndPoint(packet.SourceAddress, packet.SourcePort);
                byte[]? lookKey = _options.EnableTlsRecordLook && _options.AdmissionKey is not null
                    ? FakeTcpTlsRecordLook.DeriveFlowMaskKey(_options.AdmissionKey, entry.ClientIsn, packet.SequenceNumber, entry.LocalEndPoint, remote)
                    : null;
                bool timestamps = _options.EnableTcpTimestamps && packet.TimestampValue.HasValue;
                var sessionOptions = new FakeTcpAppearanceSessionOptions
                {
                    LocalEndPoint = entry.LocalEndPoint,
                    RemoteEndPoint = remote,
                    InitialSendSequence = unchecked(entry.ClientIsn + 1),
                    InitialAcknowledgmentSequence = unchecked(packet.SequenceNumber + 1),
                    ReceiveWindow = _profile.ClientWindow,
                    TlsRecordLookMaskKey = lookKey,
                    EnableTimestamps = timestamps,
                    InitialSendTimestamp = entry.ClientTimestamp,
                    InitialPeerTimestamp = packet.TimestampValue ?? 0,
                    MtuBytes = _options.MtuBytes,
                };
                var transport = new FakeTcpAppearanceSessionTransport(sessionOptions, _sendPacket);
                byte[] ackOptions = timestamps
                    ? FakeTcpAppearanceCodec.BuildTimestampOptions(unchecked(entry.ClientTimestamp + 1), packet.TimestampValue ?? 0)
                    : [];
                byte[] ack = FakeTcpAppearanceCodec.BuildPacket(entry.LocalEndPoint, remote, unchecked(entry.ClientIsn + 1),
                    unchecked(packet.SequenceNumber + 1), FastTcpFlags.Ack, default, _profile.ClientWindow, ackOptions);
                try { _sendPacket(ack); }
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
        if (packet.HasFlag(FastTcpFlags.Rst))
        {
            Interlocked.Increment(ref _resets);
            lock (_gate) _entries.Remove(entry.LocalPort);
            entry.Transport.AbortFromPeer();
            return;
        }
        if (packet.HasFlag(FastTcpFlags.Fin)) Interlocked.Increment(ref _finPackets);
        if (FakeTcpAppearanceCodec.IsAppearanceData(packet))
            entry.Transport.DeliverTcpPayload(packet.Payload.Span, packet.SequenceNumber, packet.TimestampValue);
    }

    private static uint NextInitialSequence()
    {
        Span<byte> bytes = stackalloc byte[4];
        RandomNumberGenerator.Fill(bytes);
        return System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    private static uint NextTimestamp()
    {
        uint value = unchecked((uint)(Environment.TickCount64 & 0xFFFFFFFF));
        return value == 0 ? 1u : value;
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
