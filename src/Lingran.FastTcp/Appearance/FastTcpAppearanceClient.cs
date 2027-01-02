using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Lingran.FastTcp;
using Lingran.StreamCore;

namespace Lingran.FastTcp.Appearance;

public sealed class FastTcpAppearanceClientOptions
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
    public FastTcpAppearanceOsTemplate OsTemplate { get; init; } = FastTcpAppearanceOsTemplate.Linux;
    public int MtuBytes { get; init; } = FastTcpTlsRecordLook.StandardMtuBytes;
    /// <summary>Optional short-lived bootstrap Bearer token obtained from the HTTPS cover front door. It is
    /// sent as the first appearance payload before the upper layer's StreamCore handshake. The same-seq record is
    /// retransmitted on the SynRetryMs cadence, up to MaxSynAttempts total transmissions, until the peer sends any
    /// application datagram, the transport closes, or the client is disposed.</summary>
    public string? BootstrapToken { get; init; }

    /// <summary>Builds a StreamCore protocol config sized for this endpoint's record-look geometry (symbol 1408, or 1396 with TCP timestamps, at MTU 1500).</summary>
    public ProtocolConfig CreateSessionProtocolConfig(Func<int, ProtocolConfig> build)
    {
        Validate();
        return FastTcpStreamCoreGeometry.CreateSessionProtocolConfig(build,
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
        if (BootstrapToken is not null && !FastTcpBootstrapWire.IsValidEncodedToken(BootstrapToken))
            throw new ArgumentException("BootstrapToken must be a 43-character base64url token from the HTTPS bootstrap endpoint.", nameof(BootstrapToken));
    }
}

/// <summary>
/// Client-side pseudo-TCP appearance endpoint supporting several concurrent sessions to one server endpoint.
/// ConnectAsync performs a standard OS-shaped SYN/SYN-ACK handshake (no custom TCP options unless the optional
/// legacy admission token is requested); after that, every StreamCore datagram becomes one PSH|ACK segment, wrapped
/// in the outer TLS application-data record look by default. There is no stream retransmission, pacing, congestion
/// control, RACK or tail-loss probing. Incoming packets are fed synchronously with <see cref="ProcessIncomingPacket"/>.
/// The one bootstrap token record is an exception on the send side: it is retained and retransmitted with its original
/// sequence range on the bounded SynRetryMs/MaxSynAttempts schedule so a single lost token frame does not wedge the
/// appearance flow before StreamCore's own cookie, TLS 1.3 and StreamCore admission checks have even run.
/// </summary>
public sealed class FastTcpAppearanceClient : IAsyncDisposable
{
    private sealed class ClientEntry
    {
        public required ushort LocalPort;
        public required IPEndPoint LocalEndPoint;
        public required uint ClientIsn;
        public required uint ClientTimestamp;
        public required byte[] Syn;
        public readonly TaskCompletionSource<FastTcpAppearanceSessionTransport> Completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public FastTcpAppearanceSessionTransport? Transport;
    }

    private readonly FastTcpAppearanceClientOptions _options;
    private readonly FastTcpAppearanceOsProfile _profile;
    private readonly Action<byte[]>? _sendPacket;
    private readonly IFastTcpPacketSink? _packetSink;
    private readonly byte[] _localAddressBytes;
    private readonly byte[] _serverAddressBytes;
    private readonly object _gate = new();
    private readonly Dictionary<ushort, ClientEntry> _entries = new();
    private readonly CancellationTokenSource _lifetime = new();
    private int _nextEphemeralPort = 40000;
    private int _disposed;
    private long _synSent, _synAckReceived, _invalidPackets, _ignoredPackets, _resets, _finPackets;

    public FastTcpAppearanceClient(FastTcpAppearanceClientOptions options, Action<byte[]> sendPacket)
        : this(options, sendPacket, null)
    {
    }

    /// <summary>Creates a client whose accepted sessions use pooled packet buffers and the inline span sink.</summary>
    public FastTcpAppearanceClient(FastTcpAppearanceClientOptions options, IFastTcpPacketSink packetSink)
        : this(options, null, packetSink)
    {
    }

    private FastTcpAppearanceClient(FastTcpAppearanceClientOptions options, Action<byte[]>? sendPacket, IFastTcpPacketSink? packetSink)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (sendPacket is null && packetSink is null) throw new ArgumentNullException(nameof(packetSink));
        options.Validate();
        _options = options;
        _profile = FastTcpAppearanceOsProfile.For(options.OsTemplate);
        _sendPacket = sendPacket;
        _packetSink = packetSink;
        int addressLength = options.LocalAddress.AddressFamily == AddressFamily.InterNetworkV6 ? 16 : 4;
        _localAddressBytes = new byte[addressLength];
        _serverAddressBytes = new byte[addressLength];
        if (!options.LocalAddress.TryWriteBytes(_localAddressBytes, out _) || !options.ServerEndPoint.Address.TryWriteBytes(_serverAddressBytes, out _))
            throw new ArgumentException("The appearance client address could not be encoded.");
    }

    private void SendControlPacket(byte[] packet)
    {
        if (_sendPacket is not null) _sendPacket(packet);
        else _packetSink!.Send(packet);
    }

    public IPAddress LocalAddress => _options.LocalAddress;
    public IPEndPoint ServerEndPoint => _options.ServerEndPoint;
    public long SynSent => Interlocked.Read(ref _synSent);
    public long SynAckReceived => Interlocked.Read(ref _synAckReceived);
    public long InvalidPackets => Interlocked.Read(ref _invalidPackets);
    public long IgnoredPackets => Interlocked.Read(ref _ignoredPackets);
    public long Resets => Interlocked.Read(ref _resets);
    public long FinPackets => Interlocked.Read(ref _finPackets);

    public ValueTask<FastTcpAppearanceSessionTransport> ConnectAsync(ushort localPort, CancellationToken cancellationToken = default)
        => new(ConnectCoreAsync(localPort, cancellationToken));

    /// <summary>Opens one appearance transport with an explicit per-flow bootstrap token (null sends no bootstrap frame)
    /// instead of the token stored in options. Used by carriers that refresh one-time bootstrap tokens per TCP flow.</summary>
    public ValueTask<FastTcpAppearanceSessionTransport> ConnectWithBootstrapTokenAsync(
        ushort localPort, string? bootstrapToken, CancellationToken cancellationToken = default)
    {
        if (bootstrapToken is not null) ArgumentException.ThrowIfNullOrWhiteSpace(bootstrapToken);
        return new(ConnectCoreAsync(localPort, cancellationToken, bootstrapToken, overrideBootstrapToken: true));
    }

    private async Task<FastTcpAppearanceSessionTransport> ConnectCoreAsync(ushort localPort, CancellationToken cancellationToken,
        string? bootstrapTokenOverride = null, bool overrideBootstrapToken = false)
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
            options.AddRange(FastTcpAppearanceCodec.BuildSynOptions(_profile.ClientMss, _profile.ClientWindowScale, sackPermitted: true,
                _options.EnableTcpTimestamps ? clientTimestamp : null, _options.EnableTcpTimestamps ? 0u : null));
            byte[] syn = FastTcpAppearanceCodec.BuildPacket(local, _options.ServerEndPoint, clientIsn, 0,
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
                SendControlPacket(entry.Syn);
                try
                {
                    FastTcpAppearanceSessionTransport transport = await entry.Completion.Task.WaitAsync(TimeSpan.FromMilliseconds(_options.SynRetryMs), cancellationToken).ConfigureAwait(false);
                    string? bootstrapToken = overrideBootstrapToken ? bootstrapTokenOverride : _options.BootstrapToken;
                    if (bootstrapToken is { } token)
                    {
                        // Retain the built wire packet so retransmissions repeat the identical sequence range. This
                        // happens before the upper StreamCore cookie handshake starts and grants no authentication:
                        // the server still has to redeem the one-time token, validate the cookie HMAC and complete
                        // TLS 1.3 plus StreamCore admission admission.
                        transport.SendRetained(FastTcpBootstrapWire.Encode(token));
                        StartBootstrapTokenRetransmission(transport);
                    }
                    return transport;
                }
                catch (TimeoutException) { }
            }
            throw new TimeoutException("The FastTCP SYN-ACK appearance handshake timed out.");
        }
        catch
        {
            lock (_gate)
            {
                if (ReferenceEquals(entry.Transport, null)) _entries.Remove(entry.LocalPort);
            }
            FastTcpAppearanceSessionTransport? late = Volatile.Read(ref entry.Transport);
            if (late is not null) { lock (_gate) _entries.Remove(entry.LocalPort); await late.DisposeAsync().ConfigureAwait(false); }
            throw;
        }
    }

    private void StartBootstrapTokenRetransmission(FastTcpAppearanceSessionTransport transport)
    {
        int maxRetries = _options.MaxSynAttempts - 1;
        if (maxRetries <= 0) return;
        _ = Task.Run(async () =>
        {
            try
            {
                for (int retry = 0; retry < maxRetries; retry++)
                {
                    // Pure ACKs are ignored on purpose: a cover proxy also acknowledges segments, and a cover
                    // classification must not stop the retransmission of a possibly still-pending token record.
                    await Task.Delay(_options.SynRetryMs, _lifetime.Token).ConfigureAwait(false);
                    if (transport.IsClosed || transport.DatagramsReceived > 0) return;
                    if (!transport.TryRetransmitRetained()) return;
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });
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
                entry.Completion.TrySetException(new IOException("The FastTCP SYN handshake was reset by the server."));
                return;
            }
            if ((flags & FastTcpFlags.Syn) != 0 && (flags & FastTcpFlags.Ack) != 0 && view.AcknowledgmentNumber == unchecked(entry.ClientIsn + 1))
            {
                var remote = new IPEndPoint(new IPAddress(view.SourceAddress), view.SourcePort);
                byte[]? lookKey = _options.EnableTlsRecordLook && _options.AdmissionKey is not null
                    ? FastTcpTlsRecordLook.DeriveFlowMaskKey(_options.AdmissionKey, entry.ClientIsn, view.SequenceNumber, entry.LocalEndPoint, remote)
                    : null;
                bool hasPeerTimestamp = FastTcpPacketCodec.TryGetTimestamp(view.Options, out uint peerTimestamp, out _);
                bool timestamps = _options.EnableTcpTimestamps && hasPeerTimestamp;
                var sessionOptions = new FastTcpAppearanceSessionOptions
                {
                    LocalEndPoint = entry.LocalEndPoint,
                    RemoteEndPoint = remote,
                    InitialSendSequence = unchecked(entry.ClientIsn + 1),
                    InitialAcknowledgmentSequence = unchecked(view.SequenceNumber + 1),
                    ReceiveWindow = _profile.ClientWindow,
                    TlsRecordLookMaskKey = lookKey,
                    EnableTimestamps = timestamps,
                    InitialSendTimestamp = entry.ClientTimestamp,
                    InitialPeerTimestamp = peerTimestamp,
                    MtuBytes = _options.MtuBytes,
                };
                var transport = _packetSink is not null
                    ? new FastTcpAppearanceSessionTransport(sessionOptions, _packetSink)
                    : new FastTcpAppearanceSessionTransport(sessionOptions, _sendPacket!);
                byte[] ackOptions = timestamps
                    ? FastTcpAppearanceCodec.BuildTimestampOptions(unchecked(entry.ClientTimestamp + 1), peerTimestamp)
                    : [];
                byte[] ack = FastTcpAppearanceCodec.BuildPacket(entry.LocalEndPoint, remote, unchecked(entry.ClientIsn + 1),
                    unchecked(view.SequenceNumber + 1), FastTcpFlags.Ack, default, _profile.ClientWindow, ackOptions);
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
        if (FastTcpAppearanceCodec.IsAppearanceData(flags, view.PayloadLength))
        {
            uint? timestampValue = _options.EnableTcpTimestamps && FastTcpPacketCodec.TryGetTimestamp(view.Options, out uint value, out _) ? value : null;
            entry.Transport.DeliverTcpPayload(view.Payload, view.SequenceNumber, timestampValue);
        }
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
        _lifetime.Cancel();
        List<ClientEntry> entries;
        lock (_gate)
        {
            entries = [.. _entries.Values];
            _entries.Clear();
        }
        foreach (ClientEntry entry in entries)
        {
            entry.Completion.TrySetException(new ObjectDisposedException(nameof(FastTcpAppearanceClient)));
            if (entry.Transport is not null)
                try { await entry.Transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }
}
