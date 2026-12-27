using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Channels;
using TsubasaSharp.Client.Core.Tunneling;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Transport;
using TsubasaSharp.Tun;

namespace TsubasaSharp.TunnelHost;

/// <summary>Point-in-time counters for the raw-IP TUN data plane.</summary>
public readonly record struct RawIpTunnelStatistics(
    long PacketsUp,
    long PacketsDown,
    long BytesUp,
    long BytesDown,
    long Ipv6BlockedPackets,
    long DroppedPackets);

/// <summary>
/// Owns one latest-only desktop TUN session. It opens the OS TUN adapter, captures and journals
/// the prior address/route/DNS state, applies IPv4 (and optionally IPv6) state, confirms IPv6
/// gateway reachability with ICMPv6, then pumps complete raw IP packets between the adapter and
/// <see cref="IRawIpTransport"/>. Teardown restores the captured OS state and removes the journal.
/// </summary>
public sealed class RawIpTunnelHost : IAsyncDisposable
{
    private const int PacketBufferSize = ushort.MaxValue;
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly object _sync = new();
    private readonly RawIpTunnelHostOptions _options;
    private IRawIpTransport _transport;
    private readonly object _recoveryGate = new();
    private volatile bool _stopRequested;
    private CancellationTokenSource? _recoveryAttemptCts;
    private Task? _healthTask;
    private IPAddress[]? _runtimeRelayAddresses;
    private readonly TunnelJournalStore _journal;
    private TunnelJournalLock? _journalLock;
    private bool _disposed;
    private TunnelHostState _state = TunnelHostState.Stopped;
    private TunnelHostErrorCode? _lastErrorCode;
    private string? _lastError;
    private TunnelIpv6Status _ipv6Status = TunnelIpv6Status.Disabled;
    private string? _effectiveInterfaceName;
    private ITunnelPlatform? _platform;
    private TunnelPlatformSnapshot? _snapshot;
    private TunnelPlatformRequest? _sessionRequest;
    private ITunDevice? _device;
    private CancellationTokenSource? _runCts;
    private DownloadQueue? _downloadQueue;
    private IBlockingTunWriter? _downloadWriter;
    private bool _downloadAllowIpv6;
    private Task? _uploadTask;
    private Task? _downloadTask;
    private Task? _pumpMonitor;
    private bool _pumpHandlerAttached;
    private long _packetsUp;
    private long _packetsDown;
    private long _bytesUp;
    private long _bytesDown;
    private long _ipv6BlockedPackets;
    private long _droppedPackets;

    /// <summary>Creates a host over the established latest-only UDP transport client.</summary>
    public RawIpTunnelHost(RawIpTunnelHostOptions options, UdpTransportClient transport)
        : this(options, new UdpTransportClientRawIpTransport(transport))
    {
    }

    /// <summary>Creates a host over a raw-IP transport seam (for example a carrier or path wrapper).</summary>
    public RawIpTunnelHost(RawIpTunnelHostOptions options, IRawIpTransport transport)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(transport);
        try
        {
            options.Validate();
        }
        catch (Exception ex) when (ex is ArgumentException or ArgumentOutOfRangeException or NotSupportedException)
        {
            throw new TunnelHostException(TunnelHostErrorCode.InvalidOptions, ex.Message, ex);
        }
        _options = options;
        _transport = transport;
        _journal = new TunnelJournalStore(options.JournalPath);
    }

    /// <summary>Current host lifecycle state.</summary>
    public TunnelHostState State
    {
        get { lock (_sync) return _state; }
    }

    /// <summary>IPv6 activation state last established by the host.</summary>
    public TunnelIpv6Status Ipv6Status
    {
        get { lock (_sync) return _ipv6Status; }
    }

    /// <summary>True only when the IPv6 gateway answered the reachability probe.</summary>
    public bool Ipv6Active => Ipv6Status == TunnelIpv6Status.Active;

    /// <summary>Stable error category of the last failure, if any.</summary>
    public TunnelHostErrorCode? LastErrorCode
    {
        get { lock (_sync) return _lastErrorCode; }
    }

    /// <summary>Human-readable description of the last failure, if any.</summary>
    public string? LastError
    {
        get { lock (_sync) return _lastError; }
    }

    /// <summary>Interface name actually used for OS configuration.</summary>
    public string? EffectiveInterfaceName
    {
        get { lock (_sync) return _effectiveInterfaceName; }
    }

    /// <summary>Absolute path of the recovery journal owned by this host.</summary>
    public string JournalPath => _journal.FilePath;

    /// <summary>Thread-safe counter snapshot for this session.</summary>
    public RawIpTunnelStatistics Statistics => new(
        Interlocked.Read(ref _packetsUp),
        Interlocked.Read(ref _packetsDown),
        Interlocked.Read(ref _bytesUp),
        Interlocked.Read(ref _bytesDown),
        Interlocked.Read(ref _ipv6BlockedPackets),
        Interlocked.Read(ref _droppedPackets));

    /// <summary>
    /// Starts the TUN session and returns once the raw-IP pumps are running. In auto mode, IPv6
    /// becomes active only after the gateway-local ICMPv6 echo probe is answered; a silent gateway
    /// removes IPv6 identity/routes/DNS and reinstalls IPv6 block routes before returning.
    /// </summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_disposed) throw new ObjectDisposedException(nameof(RawIpTunnelHost));
            _stopRequested = false;
            TunnelHostState state;
            lock (_sync) state = _state;
            if (state == TunnelHostState.Running) return;
            if (state == TunnelHostState.Blocked)
                throw new TunnelHostException(_lastErrorCode ?? TunnelHostErrorCode.RecoveryFailed, _lastError ?? TunnelHostException.FailureMessage(TunnelHostErrorCode.RecoveryFailed));
            if (!_transport.IsEstablished)
                throw new TunnelHostException(TunnelHostErrorCode.DataPlaneStartFailed, "The Transport session is not established; no TUN state was changed.");
            if (state == TunnelHostState.Degraded)
            {
                await TeardownSessionAsync().ConfigureAwait(false);
                if (State == TunnelHostState.Blocked)
                    throw new TunnelHostException(_lastErrorCode ?? TunnelHostErrorCode.RestoreFailed, _lastError ?? TunnelHostException.FailureMessage(TunnelHostErrorCode.RestoreFailed));
            }
            EnsureJournalLock();
            ITunnelPlatform platform;
            try
            {
                platform = ResolvePlatform();
            }
            catch (TunnelHostException ex)
            {
                SetBlocked(ex.Code, ex.Message);
                throw;
            }
            catch (Exception ex)
            {
                var wrapped = new TunnelHostException(TunnelHostErrorCode.UnsupportedPlatform, "The OS TUN platform could not be constructed: " + ex.Message, ex);
                SetBlocked(wrapped.Code, wrapped.Message);
                throw wrapped;
            }
            await RecoverJournalLockedAsync(platform, cancellationToken).ConfigureAwait(false);
            await StartSessionLockedAsync(platform, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ReleaseJournalLockIfIdle();
            _lifecycle.Release();
        }
    }

    /// <summary>Stops the data plane, restores captured OS state and removes the recovery journal.</summary>
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        RequestRecoveryStop();
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_disposed) return;
            if (State == TunnelHostState.Stopped && !_journal.Exists) return;
            lock (_sync) _state = TunnelHostState.Stopping;
            bool restored = await TeardownSessionAsync().ConfigureAwait(false);
            if (!restored)
            {
                TunnelHostErrorCode code = _lastErrorCode ?? TunnelHostErrorCode.RestoreFailed;
                throw new TunnelHostException(code, _lastError ?? TunnelHostException.FailureMessage(code));
            }
            if (_journal.Exists)
            {
                EnsureJournalLock();
                try
                {
                    await RecoverJournalLockedAsync(ResolvePlatform(), cancellationToken).ConfigureAwait(false);
                }
                catch (TunnelHostException ex)
                {
                    throw new TunnelHostException(ex.Code, ex.Message, ex);
                }
            }
            lock (_sync)
            {
                _state = TunnelHostState.Stopped;
                _lastErrorCode = null;
                _lastError = null;
                _ipv6Status = TunnelIpv6Status.Disabled;
                _effectiveInterfaceName = null;
            }
        }
        finally
        {
            ReleaseJournalLockIfIdle();
            _lifecycle.Release();
        }
    }

    /// <summary>
    /// Attempts graceful teardown and releases every handle. A restoration failure leaves the
    /// journal in place and the host Blocked; DisposeAsync is idempotent and does not throw for
    /// restoration failure.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        RequestRecoveryStop();
        await _lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed) return;
            lock (_sync)
            {
                if (_state is TunnelHostState.Running or TunnelHostState.Starting or TunnelHostState.Degraded or TunnelHostState.Blocked or TunnelHostState.Stopping)
                    _state = TunnelHostState.Stopping;
            }
            if (_snapshot != null || _device != null || _runCts != null)
                await TeardownSessionAsync().ConfigureAwait(false);
            if (_snapshot == null && _journal.Exists)
            {
                try
                {
                    EnsureJournalLock();
                    await RecoverJournalLockedAsync(ResolvePlatform(), CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    TunnelHostErrorCode code = ex is TunnelHostException hostException ? hostException.Code : TunnelHostErrorCode.RecoveryFailed;
                    SetBlocked(code, ex.Message);
                }
            }
            lock (_sync)
            {
                if (_state == TunnelHostState.Stopping) _state = TunnelHostState.Stopped;
                _disposed = true;
            }
        }
        finally
        {
            ReleaseJournalLock();
            _lifecycle.Release();
        }
    }

    private async Task StartSessionLockedAsync(ITunnelPlatform platform, CancellationToken cancellationToken)
    {
        TunnelPlatformRequest request = BuildRequest(blockIpv6: _options.Ipv6Policy == TunnelIpv6Policy.Off);
        ITunDevice? device = null;
        TunnelPlatformSnapshot? snapshot = null;
        bool journalWritten = false;
        TunnelHostErrorCode stage = TunnelHostErrorCode.DeviceOpenFailed;
        Interlocked.Exchange(ref _packetsUp, 0);
        Interlocked.Exchange(ref _packetsDown, 0);
        Interlocked.Exchange(ref _bytesUp, 0);
        Interlocked.Exchange(ref _bytesDown, 0);
        Interlocked.Exchange(ref _ipv6BlockedPackets, 0);
        Interlocked.Exchange(ref _droppedPackets, 0);
        lock (_sync)
        {
            _state = TunnelHostState.Starting;
            _lastErrorCode = null;
            _lastError = null;
            _ipv6Status = TunnelIpv6Status.Disabled;
            _platform = platform;
            _snapshot = null;
            _sessionRequest = null;
            _device = null;
            _effectiveInterfaceName = null;
        }
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            device = CreateDevice(BuildDeviceOptions());
            if (device is null) throw new InvalidOperationException("The TUN device factory returned null.");
            if (device.InterfaceName is not null)
            {
                TunnelHostValidation.ValidateInterfaceName(device.InterfaceName, nameof(device.InterfaceName));
                if (!string.Equals(device.InterfaceName, request.InterfaceName, StringComparison.Ordinal))
                    request = request with { InterfaceName = device.InterfaceName };
            }
            _device = device;
            _effectiveInterfaceName = request.InterfaceName;

            stage = TunnelHostErrorCode.PlatformCaptureFailed;
            snapshot = await platform.CaptureAsync(request, cancellationToken).ConfigureAwait(false);
            ValidateCapturedSnapshot(platform, snapshot, request);
            _snapshot = snapshot;
            _sessionRequest = request;

            stage = TunnelHostErrorCode.JournalWriteFailed;
            cancellationToken.ThrowIfCancellationRequested();
            _journal.Write(new TunnelJournal
            {
                CreatedAtUtc = DateTimeOffset.UtcNow,
                PlatformSnapshot = snapshot,
                Request = request,
            });
            journalWritten = true;

            stage = TunnelHostErrorCode.PlatformApplyFailed;
            cancellationToken.ThrowIfCancellationRequested();
            await platform.ApplyAsync(snapshot, request, cancellationToken).ConfigureAwait(false);

            stage = TunnelHostErrorCode.Ipv6Unavailable;
            if (_options.Ipv6Policy != TunnelIpv6Policy.Off)
            {
                IPAddress gateway = TunnelHostOptions.GetTunnelPeerAddress(_options.Ipv6TunnelAddress, _options.Ipv6PrefixLength)
                    ?? throw new ArgumentException("The IPv6 tunnel subnet has no peer gateway address.");
                bool reachable = await ProbeIpv6Async(_options.Ipv6TunnelAddress, gateway, cancellationToken).ConfigureAwait(false);
                if (reachable)
                {
                    lock (_sync) _ipv6Status = TunnelIpv6Status.Active;
                }
                else if (_options.Ipv6Policy == TunnelIpv6Policy.Require)
                {
                    throw new TunnelHostException(
                        TunnelHostErrorCode.Ipv6Unavailable,
                        $"IPv6 is required but the gateway at {gateway} did not answer the ICMPv6 reachability probe.");
                }
                else
                {
                    // The blocked request drops IPv6 DNS, bypass routes and split routes. Strict platform
                    // validation ties a snapshot to the exact request that captured it, so restore the
                    // original state, then capture and journal a fresh snapshot for the blocked request.
                    await platform.RestoreAsync(snapshot, request, cancellationToken).ConfigureAwait(false);
                    _journal.Delete();
                    journalWritten = false;
                    snapshot = null;
                    _snapshot = null;
                    _sessionRequest = null;
                    TunnelPlatformRequest blocked = BuildBlockedRequest(request);
                    TunnelHostValidation.ValidatePlatformRequest(blocked);
                    request = blocked;
                    snapshot = await platform.CaptureAsync(request, cancellationToken).ConfigureAwait(false);
                    ValidateCapturedSnapshot(platform, snapshot, request);
                    _snapshot = snapshot;
                    _sessionRequest = request;
                    cancellationToken.ThrowIfCancellationRequested();
                    _journal.Write(new TunnelJournal
                    {
                        CreatedAtUtc = DateTimeOffset.UtcNow,
                        PlatformSnapshot = snapshot,
                        Request = request,
                    });
                    journalWritten = true;
                    await platform.ApplyAsync(snapshot, request, cancellationToken).ConfigureAwait(false);
                    lock (_sync) _ipv6Status = TunnelIpv6Status.Blocked;
                }
            }
            else
            {
                lock (_sync) _ipv6Status = TunnelIpv6Status.Disabled;
            }

            stage = TunnelHostErrorCode.DataPlaneStartFailed;
            cancellationToken.ThrowIfCancellationRequested();
            StartPumps(device, _ipv6Status == TunnelIpv6Status.Active);
            lock (_sync) _state = TunnelHostState.Running;
        }
        catch (Exception ex)
        {
            bool cancelled = ex is OperationCanceledException && cancellationToken.IsCancellationRequested;
            await StopPumpsAsync().ConfigureAwait(false);
            bool rollbackOk = true;
            Exception? rollbackFailure = null;
            if (journalWritten && snapshot != null)
            {
                try
                {
                    await platform.RestoreAsync(snapshot, request, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception restoreException)
                {
                    rollbackOk = false;
                    rollbackFailure = restoreException;
                }
                if (rollbackOk)
                {
                    try
                    {
                        _journal.Delete();
                    }
                    catch (Exception deleteException)
                    {
                        rollbackOk = false;
                        rollbackFailure = deleteException;
                    }
                }
            }
            if (!rollbackOk)
            {
                SetBlocked(TunnelHostErrorCode.RollbackFailed, TunnelHostException.FailureMessage(TunnelHostErrorCode.RollbackFailed));
                throw new TunnelHostException(TunnelHostErrorCode.RollbackFailed, TunnelHostException.FailureMessage(TunnelHostErrorCode.RollbackFailed), rollbackFailure ?? ex);
            }
            if (device is not null)
            {
                try
                {
                    await device.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception)
                {
                }
            }
            ClearSessionState();
            lock (_sync)
            {
                _state = TunnelHostState.Stopped;
                _ipv6Status = TunnelIpv6Status.Disabled;
                _effectiveInterfaceName = null;
                _lastErrorCode = cancelled ? null : ex is TunnelHostException hostException ? hostException.Code : stage;
                _lastError = cancelled ? null : ex is TunnelHostException he ? he.Message : ex.Message;
            }
            if (ex is TunnelHostException) throw;
            if (cancelled) throw;
            throw new TunnelHostException(stage, ex.Message, ex);
        }
    }

    private TunnelPlatformRequest BuildRequest(bool blockIpv6)
    {
        bool block = blockIpv6 || _options.Ipv6Policy == TunnelIpv6Policy.Off;
        IPAddress[] bypass = EffectiveBypassAddresses();
        TunnelPlatformRequest request = new()
        {
            InterfaceName = _options.InterfaceName,
            TunnelAddress = _options.TunnelAddress,
            PrefixLength = _options.PrefixLength,
            EnableIpv6 = true,
            BlockIpv6 = block,
            Ipv6TunnelAddress = _options.Ipv6TunnelAddress,
            Ipv6PrefixLength = _options.Ipv6PrefixLength,
            Mtu = _options.Mtu,
            DnsServers = block ? _options.DnsServers.Where(static a => a.AddressFamily == AddressFamily.InterNetwork).ToArray() : _options.DnsServers.ToArray(),
            BypassAddresses = block ? bypass.Where(static a => a.AddressFamily == AddressFamily.InterNetwork).ToArray() : bypass,
            Routes = TunnelInterfacePlanner.NormalizeRoutePrefixes(_options.Routes),
            LinuxDnsBackend = _options.LinuxDnsBackend,
        };
        if (block) request = BuildBlockedRequest(request);
        TunnelHostValidation.ValidatePlatformRequest(request);
        return request;
    }

    private IPAddress[] EffectiveBypassAddresses()
    {
        IReadOnlyList<IPAddress> source = _runtimeRelayAddresses ?? (IReadOnlyList<IPAddress>)_options.BypassAddresses;
        if (source.Count == 0) return [];
        var result = new List<IPAddress>(source.Count);
        foreach (IPAddress address in source)
        {
            // Loopback traffic never traverses the TUN, so it needs no captured bypass route and
            // platform ownership requests reject loopback and link-local bypass addresses.
            if (IPAddress.IsLoopback(address) || address.IsIPv6LinkLocal) continue;
            if (address.AddressFamily == AddressFamily.InterNetwork &&
                address.GetAddressBytes() is [169, 254, ..]) continue;
            if (address.AddressFamily == AddressFamily.InterNetworkV6 &&
                address.GetAddressBytes() is [0xFE, var second, ..] && (second & 0xC0) == 0xC0) continue;
            result.Add(address);
        }
        return result.ToArray();
    }

    private static TunnelPlatformRequest BuildBlockedRequest(TunnelPlatformRequest request) => request with
    {
        EnableIpv6 = true,
        BlockIpv6 = true,
        DnsServers = request.DnsServers.Where(static a => a.AddressFamily == AddressFamily.InterNetwork).ToArray(),
        BypassAddresses = request.BypassAddresses.Where(static a => a.AddressFamily == AddressFamily.InterNetwork).ToArray(),
        Routes = request.Routes.Where(static r => r.AddressFamily == AddressFamily.InterNetwork).ToArray(),
    };

    private TunDeviceOptions BuildDeviceOptions()
    {
        TunDeviceOptions source = _options.DeviceOptions;
        return new TunDeviceOptions
        {
            InterfaceName = _options.InterfaceName,
            WintunMode = source.WintunMode,
            WintunTunnelType = source.WintunTunnelType,
            WintunRequestedGuid = source.WintunRequestedGuid,
            WintunRingCapacity = source.WintunRingCapacity,
            WintunDllPath = source.WintunDllPath,
            WriteBackpressureTimeout = source.WriteBackpressureTimeout,
        };
    }

    private ITunDevice CreateDevice(TunDeviceOptions deviceOptions)
    {
        Func<TunDeviceOptions, ITunDevice> factory = _options.DeviceFactory ?? TunDeviceFactory.Create;
        if (_options.AutoCreateWindowsAdapter && OperatingSystem.IsWindows())
        {
            try
            {
                return factory(WithWintunMode(deviceOptions, WintunAdapterMode.Create));
            }
            catch (TunDeviceException ex) when (ex.NativeErrorCode is 183 or 190)
            {
                return factory(WithWintunMode(deviceOptions, WintunAdapterMode.OpenExisting));
            }
        }
        return factory(deviceOptions);
    }

    private static TunDeviceOptions WithWintunMode(TunDeviceOptions source, WintunAdapterMode mode) => new()
    {
        InterfaceName = source.InterfaceName,
        WintunMode = mode,
        WintunTunnelType = source.WintunTunnelType,
        WintunRequestedGuid = source.WintunRequestedGuid,
        WintunRingCapacity = source.WintunRingCapacity,
        WintunDllPath = source.WintunDllPath,
        WriteBackpressureTimeout = source.WriteBackpressureTimeout,
    };

    private async Task<bool> ProbeIpv6Async(IPAddress client, IPAddress gateway, CancellationToken cancellationToken)
    {
        const ushort identifier = 0x5453;
        const ushort sequence = 1;
        byte[] nonce = RandomNumberGenerator.GetBytes(8);
        byte[] request = BuildIcmpv6EchoRequest(client, gateway, identifier, sequence, nonce);
        var reply = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Action<RawIpDatagram> handler = datagram =>
        {
            if (datagram.Source.Equals(gateway) && datagram.Destination.Equals(client)
                && TryValidateIcmpv6EchoReply(datagram.Payload, client, gateway, identifier, sequence, nonce))
            {
                reply.TrySetResult(true);
            }
        };
        _transport.DatagramReceived += handler;
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(_options.Ipv6ProbeTimeout);
            int attempts = _options.Ipv6ProbeAttempts;
            long intervalTicks = Math.Max(TimeSpan.FromMilliseconds(25).Ticks, _options.Ipv6ProbeTimeout.Ticks / attempts);
            TimeSpan interval = TimeSpan.FromTicks(intervalTicks);
            for (int attempt = 0; attempt < attempts && !reply.Task.IsCompleted; attempt++)
            {
                try
                {
                    await _transport.SendAsync(request, timeoutCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception)
                {
                    return false;
                }
                Task delay = Task.Delay(interval, timeoutCts.Token);
                Task completed = await Task.WhenAny(reply.Task, delay).ConfigureAwait(false);
                if (completed == reply.Task && reply.Task.IsCompletedSuccessfully && reply.Task.Result) return true;
                cancellationToken.ThrowIfCancellationRequested();
                if (timeoutCts.IsCancellationRequested) break;
            }
            return reply.Task.IsCompletedSuccessfully && reply.Task.Result;
        }
        finally
        {
            _transport.DatagramReceived -= handler;
        }
    }

    private static byte[] BuildIcmpv6EchoRequest(IPAddress source, IPAddress destination, ushort identifier, ushort sequence, ReadOnlySpan<byte> data)
    {
        byte[] sourceBytes = source.GetAddressBytes();
        byte[] destinationBytes = destination.GetAddressBytes();
        if (sourceBytes.Length != 16 || destinationBytes.Length != 16) throw new ArgumentException("ICMPv6 requires IPv6 addresses.");
        int icmpLength = 8 + data.Length;
        byte[] packet = new byte[40 + icmpLength];
        packet[0] = 0x60;
        packet[4] = (byte)(icmpLength >> 8);
        packet[5] = (byte)icmpLength;
        packet[6] = 58;
        packet[7] = 64;
        sourceBytes.CopyTo(packet, 8);
        destinationBytes.CopyTo(packet, 24);
        packet[40] = 128;
        packet[41] = 0;
        packet[44] = (byte)(identifier >> 8);
        packet[45] = (byte)identifier;
        packet[46] = (byte)(sequence >> 8);
        packet[47] = (byte)sequence;
        data.CopyTo(packet.AsSpan(48));
        ushort checksum = ComputeIcmpv6Checksum(sourceBytes, destinationBytes, packet.AsSpan(40));
        packet[42] = (byte)(checksum >> 8);
        packet[43] = (byte)checksum;
        return packet;
    }

    private static bool TryValidateIcmpv6EchoReply(ReadOnlySpan<byte> packet, IPAddress client, IPAddress gateway, ushort identifier, ushort sequence, ReadOnlySpan<byte> data)
    {
        if (packet.Length < 40 + 8 + data.Length || (packet[0] >> 4) != 6) return false;
        int payloadLength = (packet[4] << 8) | packet[5];
        if (payloadLength != packet.Length - 40 || packet[6] != 58) return false;
        Span<byte> source = stackalloc byte[16];
        Span<byte> destination = stackalloc byte[16];
        gateway.TryWriteBytes(source, out int sourceLength);
        client.TryWriteBytes(destination, out int destinationLength);
        if (sourceLength != 16 || destinationLength != 16 || !packet.Slice(8, 16).SequenceEqual(source) || !packet.Slice(24, 16).SequenceEqual(destination)) return false;
        ReadOnlySpan<byte> icmp = packet.Slice(40);
        if (icmp[0] != 129 || icmp[1] != 0) return false;
        if (icmp[4] != (byte)(identifier >> 8) || icmp[5] != (byte)identifier) return false;
        if (icmp[6] != (byte)(sequence >> 8) || icmp[7] != (byte)sequence) return false;
        if (icmp.Length != 8 + data.Length || !icmp.Slice(8).SequenceEqual(data)) return false;
        return ComputeIcmpv6Checksum(source, destination, icmp) == 0;
    }

    private static ushort ComputeIcmpv6Checksum(ReadOnlySpan<byte> source, ReadOnlySpan<byte> destination, ReadOnlySpan<byte> icmp)
    {
        long sum = 0;
        for (int i = 0; i + 1 < source.Length; i += 2) sum += (source[i] << 8) | source[i + 1];
        for (int i = 0; i + 1 < destination.Length; i += 2) sum += (destination[i] << 8) | destination[i + 1];
        sum += (icmp.Length >> 16) + (icmp.Length & 0xFFFF);
        sum += 58;
        for (int i = 0; i + 1 < icmp.Length; i += 2) sum += (icmp[i] << 8) | icmp[i + 1];
        if ((icmp.Length & 1) != 0) sum += icmp[^1] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~(sum & 0xFFFF);
    }

    private void StartPumps(ITunDevice device, bool allowIpv6)
    {
        var queue = new DownloadQueue(_options.DownloadQueueCapacity);
        _downloadQueue = queue;
        _downloadAllowIpv6 = allowIpv6;
        Volatile.Write(ref _downloadWriter, device as IBlockingTunWriter);
        _runCts = new CancellationTokenSource();
        CancellationToken token = _runCts.Token;
        _transport.DatagramReceived += OnDatagram;
        _pumpHandlerAttached = true;
        _uploadTask = Task.Factory.StartNew(() => PumpUpload(device, allowIpv6, token), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        _downloadTask = Task.Factory.StartNew(() => PumpDownload(device, queue, allowIpv6, token), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        _healthTask = _options.Reconnect.Enabled && _transport is IRawIpTransportRecovery
            ? MonitorTransportHealthAsync(_transport, token)
            : null;
        _pumpMonitor = ObservePumpsAsync(_uploadTask, _downloadTask, _healthTask);
    }

    private async Task MonitorTransportHealthAsync(IRawIpTransport transport, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            await Task.Delay(_options.Reconnect.HealthCheckInterval, cancellationToken).ConfigureAwait(false);
            if (!transport.IsEstablished)
                throw new InvalidOperationException("The raw-IP transport session is no longer established.");
            if (transport is IRawIpTransportRelayMonitor monitor)
            {
                IReadOnlyList<IPAddress>? changed = await monitor.GetChangedRelayAddressesAsync(cancellationToken).ConfigureAwait(false);
                if (changed is { Count: > 0 })
                    throw new InvalidOperationException("The raw-IP relay endpoint changed; the session is being re-established.");
            }
        }
    }

    private void OnDatagram(RawIpDatagram datagram)
    {
        DownloadQueue? queue = Volatile.Read(ref _downloadQueue);
        if (queue is null) return;
        IBlockingTunWriter? writer = Volatile.Read(ref _downloadWriter);
        if (writer is not null)
        {
            byte[] payload = datagram.Payload;
            if (payload.Length >= 20)
            {
                int version = payload[0] >> 4;
                if ((version == 4 || (version == 6 && _downloadAllowIpv6)) && queue.TryWriteDirect(datagram, writer))
                {
                    Interlocked.Increment(ref _packetsDown);
                    Interlocked.Add(ref _bytesDown, payload.Length);
                    return;
                }
            }
        }
        if (!queue.TryAdd(datagram)) Interlocked.Increment(ref _droppedPackets);
    }

    private void PumpUpload(ITunDevice device, bool allowIpv6, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[PacketBufferSize];
        IBlockingTunReader? blocking = device as IBlockingTunReader;
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                int length;
                if (blocking is not null)
                {
                    length = blocking.ReadPacketBlocking(buffer, cancellationToken);
                }
                else
                {
                    ValueTask<int> read = device.ReadPacketAsync(buffer, cancellationToken);
                    length = read.IsCompletedSuccessfully ? read.Result : read.AsTask().GetAwaiter().GetResult();
                }
                if (length == 0) return;
                if (length < 20 || length > buffer.Length)
                {
                    Interlocked.Increment(ref _droppedPackets);
                    continue;
                }
                int version = buffer[0] >> 4;
                if (version == 6 && !allowIpv6)
                {
                    Interlocked.Increment(ref _ipv6BlockedPackets);
                    continue;
                }
                if (version is not (4 or 6))
                {
                    Interlocked.Increment(ref _droppedPackets);
                    continue;
                }
                Task send = _transport.SendAsync(buffer.AsMemory(0, length), cancellationToken);
                if (!send.IsCompletedSuccessfully) send.GetAwaiter().GetResult();
                Interlocked.Increment(ref _packetsUp);
                Interlocked.Add(ref _bytesUp, length);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    private void PumpDownload(ITunDevice device, DownloadQueue queue, bool allowIpv6, CancellationToken cancellationToken)
    {
        try
        {
            IBlockingTunWriter? direct = device as IBlockingTunWriter;
            while (queue.TryTake(out RawIpDatagram? datagram, cancellationToken))
            {
                try
                {
                    byte[] payload = datagram.Payload;
                    if (payload.Length < 20)
                    {
                        Interlocked.Increment(ref _droppedPackets);
                        continue;
                    }
                    int version = payload[0] >> 4;
                    if (version == 6 && !allowIpv6)
                    {
                        Interlocked.Increment(ref _ipv6BlockedPackets);
                        continue;
                    }
                    if (version is not (4 or 6))
                    {
                        Interlocked.Increment(ref _droppedPackets);
                        continue;
                    }
                    if (direct is null || !direct.TryWritePacketBlocking(payload, cancellationToken))
                    {
                        ValueTask write = device.WritePacketAsync(payload, cancellationToken);
                        if (!write.IsCompletedSuccessfully) write.AsTask().GetAwaiter().GetResult();
                    }
                    Interlocked.Increment(ref _packetsDown);
                    Interlocked.Add(ref _bytesDown, payload.Length);
                }
                finally
                {
                    queue.EndWrite();
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            queue.Complete();
        }
    }

    private async Task ObservePumpsAsync(Task upload, Task download, Task? health)
    {
        Exception? failure = null;
        try
        {
            Task first = health is null
                ? await Task.WhenAny(upload, download).ConfigureAwait(false)
                : await Task.WhenAny(upload, download, health).ConfigureAwait(false);
            await first.ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            failure = ex;
        }
        await _lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed || _state != TunnelHostState.Running) return;
            if (_options.Reconnect.Enabled && _transport is IRawIpTransportRecovery && !_stopRequested)
            {
                await RecoverTransportLoopAsync(failure).ConfigureAwait(false);
                return;
            }
            lock (_sync) _state = TunnelHostState.Degraded;
            bool restored = await TeardownSessionAsync().ConfigureAwait(false);
            lock (_sync)
            {
                if (restored)
                {
                    _lastErrorCode = TunnelHostErrorCode.DataPlaneExited;
                    _lastError = failure?.Message ?? "The TUN data plane stopped unexpectedly.";
                    _state = TunnelHostState.Degraded;
                }
            }
        }
        finally
        {
            ReleaseJournalLockIfIdle();
            _lifecycle.Release();
        }
    }

    private void RequestRecoveryStop()
    {
        _stopRequested = true;
        lock (_recoveryGate)
        {
            try { _recoveryAttemptCts?.Cancel(); }
            catch (ObjectDisposedException) { }
        }
    }

    private bool TryInstallRecoveryCancellation(CancellationTokenSource cts)
    {
        lock (_recoveryGate)
        {
            if (_stopRequested) return false;
            _recoveryAttemptCts = cts;
            return true;
        }
    }

    private void ClearRecoveryCancellation(CancellationTokenSource cts)
    {
        lock (_recoveryGate)
        {
            if (ReferenceEquals(_recoveryAttemptCts, cts)) _recoveryAttemptCts = null;
        }
    }

    private async Task<bool> DelayRecoveryAsync(TimeSpan delay)
    {
        using var cts = new CancellationTokenSource();
        if (!TryInstallRecoveryCancellation(cts)) return false;
        try
        {
            await Task.Delay(delay, cts.Token).ConfigureAwait(false);
            return !_stopRequested;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        finally
        {
            ClearRecoveryCancellation(cts);
        }
    }

    /// <summary>
    /// Rebuilds the transport and OS routing state after a network change or transport loss. Runs under
    /// the lifecycle lock with the TUN device and journal lock held; the device is closed only if recovery
    /// is abandoned or restoration fails.
    /// </summary>
    private async Task RecoverTransportLoopAsync(Exception? initialFailure)
    {
        await StopPumpsAsync().ConfigureAwait(false);
        TunnelReconnectOptions policy = _options.Reconnect;
        TimeSpan delay = policy.InitialDelay;
        int attempt = 0;
        string lastError = initialFailure?.Message ?? "The TUN data plane stopped unexpectedly.";
        while (true)
        {
            if (_stopRequested) return;
            if (policy.MaxAttempts > 0 && attempt >= policy.MaxAttempts)
            {
                await FinishFailedRecoveryAsync(lastError).ConfigureAwait(false);
                return;
            }
            if (!await DelayRecoveryAsync(delay).ConfigureAwait(false)) return;
            delay = TimeSpan.FromTicks(delay.Ticks >= policy.MaxDelay.Ticks / 2 ? policy.MaxDelay.Ticks : delay.Ticks * 2);
            attempt++;
            using var attemptCts = new CancellationTokenSource();
            if (!TryInstallRecoveryCancellation(attemptCts)) return;
            try
            {
                attemptCts.CancelAfter(policy.AttemptTimeout);
                if (_transport is not IRawIpTransportRecovery connector)
                    return;
                RawIpTransportReconnectResult result = await connector.ReconnectAsync(attemptCts.Token).ConfigureAwait(false);
                if (result is null) throw new InvalidOperationException("The transport recovery hook returned no result.");
                IRawIpTransport next = result.Transport ?? _transport;
                if (!next.IsEstablished) throw new InvalidOperationException("The transport recovery hook did not establish a session.");
                if (result.RelayAddresses is { Count: > 0 } relay)
                {
                    foreach (IPAddress address in relay)
                    {
                        if (address is null) throw new InvalidOperationException("The transport recovery hook returned a null relay address.");
                        if (address.AddressFamily == AddressFamily.InterNetworkV6 && _options.Ipv6Policy == TunnelIpv6Policy.Off)
                            throw new InvalidOperationException("The relay resolved to IPv6 while IPv6 is disabled.");
                    }
                    _runtimeRelayAddresses = relay.Distinct().ToArray();
                }
                if (_platform is null) throw new InvalidOperationException("The TUN platform is no longer available.");
                if (!ReferenceEquals(next, _transport)) _transport = next;
                await ApplyRecoveredNetworkAsync(_platform, attemptCts.Token).ConfigureAwait(false);
                ITunDevice device = _device ?? throw new InvalidOperationException("The TUN device is no longer open.");
                StartPumps(device, _ipv6Status == TunnelIpv6Status.Active);
                lock (_sync)
                {
                    _state = TunnelHostState.Running;
                    _lastErrorCode = null;
                    _lastError = null;
                }
                return;
            }
            catch (OperationCanceledException) when (_stopRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                lastError = ex.Message;
                if (_state == TunnelHostState.Blocked) return;
            }
            finally
            {
                ClearRecoveryCancellation(attemptCts);
            }
        }
    }

    private async Task FinishFailedRecoveryAsync(string message)
    {
        bool restored = await TeardownSessionAsync().ConfigureAwait(false);
        if (!restored) return;
        lock (_sync)
        {
            _lastErrorCode = TunnelHostErrorCode.DataPlaneExited;
            _lastError = message;
            _state = TunnelHostState.Degraded;
        }
    }

    /// <summary>
    /// Restores the previous OS state, captures the new upstream path, writes the new journal and
    /// re-applies addresses/routes/DNS on the existing device. On a recoverable failure the newly
    /// applied state is rolled back and no journal remains, so the retry loop starts from a clean OS.
    /// </summary>
    private async Task ApplyRecoveredNetworkAsync(ITunnelPlatform platform, CancellationToken cancellationToken)
    {
        if (_snapshot != null && _sessionRequest != null)
        {
            await platform.RestoreAsync(_snapshot, _sessionRequest, CancellationToken.None).ConfigureAwait(false);
            _journal.Delete();
            _snapshot = null;
            _sessionRequest = null;
        }
        TunnelPlatformRequest request = BuildRequest(blockIpv6: _options.Ipv6Policy == TunnelIpv6Policy.Off);
        if (_effectiveInterfaceName is { Length: > 0 } actualInterface && !string.Equals(actualInterface, request.InterfaceName, StringComparison.Ordinal))
            request = request with { InterfaceName = actualInterface };
        TunnelPlatformRequest restoreRequest = request;
        TunnelPlatformSnapshot? snapshot = await platform.CaptureAsync(request, cancellationToken).ConfigureAwait(false);
        ValidateCapturedSnapshot(platform, snapshot, request);
        _snapshot = snapshot;
        _sessionRequest = request;
        try
        {
            _journal.Write(new TunnelJournal
            {
                CreatedAtUtc = DateTimeOffset.UtcNow,
                PlatformSnapshot = snapshot,
                Request = request,
            });
            await platform.ApplyAsync(snapshot, request, cancellationToken).ConfigureAwait(false);
            if (_options.Ipv6Policy != TunnelIpv6Policy.Off)
            {
                IPAddress gateway = TunnelHostOptions.GetTunnelPeerAddress(_options.Ipv6TunnelAddress, _options.Ipv6PrefixLength)
                    ?? throw new ArgumentException("The IPv6 tunnel subnet has no peer gateway address.");
                bool reachable = await ProbeIpv6Async(_options.Ipv6TunnelAddress, gateway, cancellationToken).ConfigureAwait(false);
                if (reachable)
                {
                    lock (_sync) _ipv6Status = TunnelIpv6Status.Active;
                }
                else if (_options.Ipv6Policy == TunnelIpv6Policy.Require)
                {
                    throw new TunnelHostException(
                        TunnelHostErrorCode.Ipv6Unavailable,
                        $"IPv6 is required but the gateway at {gateway} did not answer the ICMPv6 reachability probe.");
                }
                else
                {
                    // A relay that itself resolved to IPv6 cannot fall back to blocking IPv6:
                    // dropping its bypass route would route the carrier through its own tunnel.
                    // Statically configured IPv6 bypass addresses (not the active relay) may be
                    // dropped by the blocked request like IPv6 DNS and split routes.
                    if (_runtimeRelayAddresses is { } runtimeRelay
                        && runtimeRelay.Any(static a => a.AddressFamily == AddressFamily.InterNetworkV6))
                        throw new InvalidOperationException("IPv6 is unavailable but the relay endpoint is IPv6; its bypass route cannot be preserved. The reconnect will be retried.");
                    // Re-capture for the blocked request: it drops IPv6 DNS, bypass routes and split
                    // routes, while the old snapshot is validated against the original request.
                    await platform.RestoreAsync(snapshot, request, cancellationToken).ConfigureAwait(false);
                    _journal.Delete();
                    snapshot = null;
                    _snapshot = null;
                    _sessionRequest = null;
                    TunnelPlatformRequest blocked = BuildBlockedRequest(request);
                    TunnelHostValidation.ValidatePlatformRequest(blocked);
                    request = blocked;
                    restoreRequest = blocked;
                    snapshot = await platform.CaptureAsync(request, cancellationToken).ConfigureAwait(false);
                    ValidateCapturedSnapshot(platform, snapshot, request);
                    _snapshot = snapshot;
                    _sessionRequest = request;
                    _journal.Write(new TunnelJournal
                    {
                        CreatedAtUtc = DateTimeOffset.UtcNow,
                        PlatformSnapshot = snapshot,
                        Request = request,
                    });
                    await platform.ApplyAsync(snapshot, request, cancellationToken).ConfigureAwait(false);
                    lock (_sync) _ipv6Status = TunnelIpv6Status.Blocked;
                }
            }
            else
            {
                lock (_sync) _ipv6Status = TunnelIpv6Status.Disabled;
            }
            _sessionRequest = restoreRequest;
        }
        catch (Exception ex)
        {
            if (snapshot is not null)
            {
                try
                {
                    await platform.RestoreAsync(snapshot, restoreRequest, CancellationToken.None).ConfigureAwait(false);
                    _journal.Delete();
                }
                catch (Exception rollback)
                {
                    SetBlocked(TunnelHostErrorCode.RollbackFailed, TunnelHostException.FailureMessage(TunnelHostErrorCode.RollbackFailed) + " " + rollback.Message);
                    throw new TunnelHostException(TunnelHostErrorCode.RollbackFailed, TunnelHostException.FailureMessage(TunnelHostErrorCode.RollbackFailed), rollback);
                }
            }
            _snapshot = null;
            _sessionRequest = null;
            lock (_sync) _ipv6Status = TunnelIpv6Status.Disabled;
            if (ex is OperationCanceledException) throw;
            throw;
        }
    }

    private async Task<bool> TeardownSessionAsync()
    {
        await StopPumpsAsync().ConfigureAwait(false);
        if (_snapshot != null && _platform != null && _sessionRequest != null)
        {
            try
            {
                await _platform.RestoreAsync(_snapshot, _sessionRequest, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                SetBlocked(TunnelHostErrorCode.RestoreFailed, TunnelHostException.FailureMessage(TunnelHostErrorCode.RestoreFailed) + " " + ex.Message);
                return false;
            }
            try
            {
                _journal.Delete();
            }
            catch (Exception ex)
            {
                SetBlocked(TunnelHostErrorCode.RestoreFailed, TunnelHostException.FailureMessage(TunnelHostErrorCode.RestoreFailed) + " " + ex.Message);
                return false;
            }
        }
        await DisposeDeviceBestEffortAsync().ConfigureAwait(false);
        ClearSessionState();
        lock (_sync)
        {
            _state = TunnelHostState.Stopped;
            _lastErrorCode = null;
            _lastError = null;
            _ipv6Status = TunnelIpv6Status.Disabled;
            _effectiveInterfaceName = null;
        }
        return true;
    }

    private async Task StopPumpsAsync()
    {
        if (_pumpHandlerAttached)
        {
            _transport.DatagramReceived -= OnDatagram;
            _pumpHandlerAttached = false;
        }
        Volatile.Write(ref _downloadWriter, null);
        Volatile.Read(ref _downloadQueue)?.Complete();
        CancellationTokenSource? cts = _runCts;
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }
        Task? upload = _uploadTask;
        Task? download = _downloadTask;
        Task? health = _healthTask;
        _healthTask = null;
        if (upload is not null)
        {
            try
            {
                await upload.ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
        if (download is not null)
        {
            try
            {
                await download.ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
        if (health is not null)
        {
            try
            {
                await health.ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
        cts?.Dispose();
        _runCts = null;
        _uploadTask = null;
        _downloadTask = null;
        _pumpMonitor = null;
        Volatile.Write(ref _downloadQueue, null);
    }

    /// <summary>
    /// Bounded, oldest-drop handoff from the transport receive callback to the dedicated download
    /// pump. Waiting on a monitor avoids thread-pool continuations for every received packet.
    /// </summary>
    private sealed class DownloadQueue
    {
        private readonly object _gate = new();
        private readonly Queue<RawIpDatagram> _items;
        private readonly int _capacity;
        private bool _completed;
        private int _inFlight;

        public DownloadQueue(int capacity)
        {
            _capacity = capacity;
            _items = new Queue<RawIpDatagram>(Math.Min(capacity, 256));
        }

        public bool TryAdd(RawIpDatagram datagram)
        {
            lock (_gate)
            {
                if (_completed) return false;
                if (_items.Count >= _capacity) _items.Dequeue();
                _items.Enqueue(datagram);
                Monitor.Pulse(_gate);
                return true;
            }
        }

        public bool TryTake(out RawIpDatagram datagram, CancellationToken cancellationToken)
        {
            lock (_gate)
            {
                while (_items.Count == 0)
                {
                    if (_completed || cancellationToken.IsCancellationRequested)
                    {
                        datagram = null!;
                        return false;
                    }

                    Monitor.Wait(_gate, 50);
                }

                datagram = _items.Dequeue();
                _inFlight++;
                return true;
            }
        }

        /// <summary>Marks the dequeued datagram as written (or abandoned) so direct writes may resume.</summary>
        public void EndWrite()
        {
            lock (_gate)
            {
                _inFlight--;
                Monitor.Pulse(_gate);
            }
        }

        /// <summary>
        /// Writes immediately on the receive thread only when no datagram is queued or being written,
        /// so the in-order stream is preserved; returns false to fall back to the bounded queue.
        /// </summary>
        public bool TryWriteDirect(RawIpDatagram datagram, IBlockingTunWriter writer)
        {
            lock (_gate)
            {
                if (_completed || _items.Count > 0 || _inFlight > 0) return false;
                try
                {
                    return writer.TryWritePacketBlocking(datagram.Payload);
                }
                catch (Exception)
                {
                    return false;
                }
            }
        }

        public void Complete()
        {
            lock (_gate)
            {
                _completed = true;
                Monitor.PulseAll(_gate);
            }
        }
    }

    private async Task DisposeDeviceBestEffortAsync()
    {
        ITunDevice? device = _device;
        _device = null;
        if (device is null) return;
        try
        {
            await device.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
    }

    private void ClearSessionState()
    {
        _snapshot = null;
        _sessionRequest = null;
        _platform = null;
        _device = null;
        _effectiveInterfaceName = null;
    }

    private ITunnelPlatform ResolvePlatform()
    {
        if (_options.Platform is not null) return _options.Platform;
        return TunnelPlatformFactory.Create(new TunnelHostOptions
        {
            ProcessRunner = _options.ProcessRunner,
            LinuxDnsBackend = _options.LinuxDnsBackend,
        });
    }

    private void EnsureJournalLock()
    {
        if (_journalLock is not null) return;
        try
        {
            _journalLock = _journal.AcquireLock();
        }
        catch (TunnelHostException ex)
        {
            SetBlocked(ex.Code, ex.Message);
            throw;
        }
    }

    private async Task RecoverJournalLockedAsync(ITunnelPlatform platform, CancellationToken cancellationToken)
    {
        TunnelJournal? journal;
        try
        {
            journal = _journal.Read();
        }
        catch (TunnelHostException ex)
        {
            SetBlocked(ex.Code, ex.Message);
            throw;
        }
        if (journal is null) return;
        if (!string.Equals(journal.PlatformSnapshot.PlatformId, platform.Id, StringComparison.Ordinal))
        {
            var mismatch = new TunnelHostException(TunnelHostErrorCode.RecoveryFailed, "The recovery journal belongs to a different OS platform backend.");
            SetBlocked(mismatch.Code, mismatch.Message);
            throw mismatch;
        }
        try
        {
            await platform.RestoreAsync(journal.PlatformSnapshot, journal.Request, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            var failure = new TunnelHostException(TunnelHostErrorCode.RecoveryFailed, TunnelHostException.FailureMessage(TunnelHostErrorCode.RecoveryFailed), ex);
            SetBlocked(failure.Code, failure.Message);
            throw failure;
        }
        try
        {
            _journal.Delete();
        }
        catch (Exception ex)
        {
            var failure = new TunnelHostException(TunnelHostErrorCode.RecoveryFailed, "The recovered journal could not be deleted.", ex);
            SetBlocked(failure.Code, failure.Message);
            throw failure;
        }
    }

    private static void ValidateCapturedSnapshot(ITunnelPlatform platform, TunnelPlatformSnapshot? snapshot, TunnelPlatformRequest request)
    {
        if (snapshot is null) throw new TunnelPlatformException(platform.Id, "Platform capture returned null.");
        if (!string.Equals(snapshot.PlatformId, platform.Id, StringComparison.Ordinal))
            throw new TunnelPlatformException(platform.Id, "Captured snapshot platform identifier does not match the platform backend.");
        if (!string.Equals(snapshot.InterfaceName, request.InterfaceName, StringComparison.Ordinal))
            throw new TunnelPlatformException(platform.Id, "Captured snapshot interface does not match the requested interface.");
        if (snapshot.OriginalState.ValueKind != JsonValueKind.Object)
            throw new TunnelPlatformException(platform.Id, "Captured snapshot original state must be a JSON object.");
    }

    private void SetBlocked(TunnelHostErrorCode code, string message)
    {
        lock (_sync)
        {
            _state = TunnelHostState.Blocked;
            _lastErrorCode = code;
            _lastError = message;
        }
    }

    private bool ShouldHoldJournalLock()
    {
        lock (_sync)
        {
            if (_state is TunnelHostState.Starting or TunnelHostState.Running or TunnelHostState.Stopping) return true;
            if (_snapshot is not null || _device is not null || _runCts is not null) return true;
        }
        try
        {
            return _journal.Exists;
        }
        catch (Exception)
        {
            return true;
        }
    }

    private void ReleaseJournalLockIfIdle()
    {
        if (ShouldHoldJournalLock()) return;
        ReleaseJournalLock();
    }

    private void ReleaseJournalLock()
    {
        TunnelJournalLock? journalLock = Interlocked.Exchange(ref _journalLock, null);
        journalLock?.Dispose();
    }
}
