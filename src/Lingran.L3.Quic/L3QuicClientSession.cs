using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Meziantou.Framework.MsQuic;
using Lingran.MsQuic.Hosting;

namespace Lingran.L3.Quic;

/// <summary>
/// QUIC-L3 client session. The session owns one QUIC connection, StreamCore admission on stream 0,
/// L3C control on stream 4, and the RFC 9221 DATAGRAM packet pumps. When constructed with an
/// <see cref="IL3TunDevice"/> it reads/writes complete IP packets from/to that device; otherwise
/// callers use <see cref="TrySendIpPacket"/> and <see cref="ReceivedPackets"/> directly.
/// </summary>
public sealed class L3QuicClientSession : IAsyncDisposable
{
    private sealed class ClientCounters
    {
        internal long DatagramsReceived;
        internal long DatagramsSent;
        internal long FragmentsSent;
        internal long PreAdmissionDatagramsDropped;
        internal long PacketsFromTun;
        internal long PacketsValidated;
        internal long PacketsToTun;
        internal long PacketsQueued;
        internal long PacketsSent;
        internal long PacketsReceived;
        internal long InvalidPacketsDropped;
        internal long ReassemblyDropped;
        internal long QueueDropped;
        internal long DatagramTooLarge;
        internal long TunReadFailed;
        internal long TunWriteFailed;
        internal long Renewals;
        internal long Renewed;
        internal long RateLimited;
    }

    private readonly L3QuicClientOptions _options;
    private readonly IL3TunDevice? _tun;
    private readonly Func<L3LeaseSnapshot, CancellationToken, ValueTask>? _beforeConfirm;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly Channel<byte[]> _outboundQueue;
    private readonly Channel<byte[]> _inboundQueue;
    private readonly Channel<byte[]> _receivedPackets;
    private readonly L3ControlFrameWriter _writer = new();
    private readonly DateTimeOffset _epoch;
    private readonly ClientCounters _counters = new();
    private readonly TaskCompletionSource<L3QuicTermination> _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly object _disposeGate = new();
    private MsQuicConnection? _connection;
    private MsQuicStream? _admissionStream;
    private MsQuicStream? _controlStream;
    private L3ControlFrameReader? _reader;
    private IL3DatagramTransport? _transport;
    private L3Reassembler? _reassembler;
    private L3CreditBucket? _inboundCredit;
    private L3CreditBucket? _outboundCredit;
    private L3LeaseBox? _leaseBox;
    private Task? _datagramPump;
    private Task? _controlPump;
    private Task? _outboundPump;
    private Task? _inboundDispatchPump;
    private Task? _tunReadPump;
    private Task? _renewalPump;
    private Task? _expiryPump;
    private Task? _closeObserver;
    private Task? _disposeTask;
    private long _nextPacketId;
    private ushort? _lastErrorCode;
    private int _started;
    private int _active;
    private int _terminated;
    private int _closing;
    private int _disposed;
    private int _state = (int)L3QuicClientState.Created;

    /// <summary>
    /// Creates a client session. <paramref name="beforeConfirm"/> runs after OFFER validation and before CONFIRM is sent,
    /// so a host (including Android VpnService) can create/configure its TUN and routes from the reserved lease while the
    /// server is still not forwarding. Throwing from it aborts the handshake without activating the lease.
    /// </summary>
    public L3QuicClientSession(
        L3QuicClientOptions options,
        IL3TunDevice? tun = null,
        Func<L3LeaseSnapshot, CancellationToken, ValueTask>? beforeConfirm = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _options = options;
        _tun = tun;
        _beforeConfirm = beforeConfirm;
        _epoch = options.Clock.GetUtcNow();
        _outboundQueue = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(options.PerSessionQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
        _inboundQueue = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(options.PerSessionQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
        _receivedPackets = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(options.PerSessionQueueCapacity)
        {
            SingleReader = false,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait,
        });
    }

    public L3QuicClientState State => (L3QuicClientState)Volatile.Read(ref _state);

    /// <summary>Completes when the session terminates, whether by BYE/close, peer close, protocol fault or failed start.</summary>
    public Task<L3QuicTermination> Closed => _closed.Task;

    public L3LeaseSnapshot? Lease => Volatile.Read(ref _leaseBox)?.Value;

    public ushort? LastErrorCode => _lastErrorCode;

    /// <summary>Validated inbound IP packets when no TUN device was supplied.</summary>
    public ChannelReader<byte[]> ReceivedPackets => _receivedPackets.Reader;

    public L3QuicClientStatistics Statistics => new(
        Interlocked.Read(ref _counters.DatagramsReceived),
        Interlocked.Read(ref _counters.DatagramsSent),
        Interlocked.Read(ref _counters.FragmentsSent),
        Interlocked.Read(ref _counters.PreAdmissionDatagramsDropped),
        Interlocked.Read(ref _counters.PacketsFromTun),
        Interlocked.Read(ref _counters.PacketsValidated),
        Interlocked.Read(ref _counters.PacketsToTun),
        Interlocked.Read(ref _counters.PacketsQueued),
        Interlocked.Read(ref _counters.PacketsSent),
        Interlocked.Read(ref _counters.PacketsReceived),
        Interlocked.Read(ref _counters.InvalidPacketsDropped),
        Interlocked.Read(ref _counters.ReassemblyDropped),
        Interlocked.Read(ref _counters.QueueDropped),
        Interlocked.Read(ref _counters.DatagramTooLarge),
        Interlocked.Read(ref _counters.TunReadFailed),
        Interlocked.Read(ref _counters.TunWriteFailed),
        Interlocked.Read(ref _counters.Renewals),
        Interlocked.Read(ref _counters.Renewed),
        Interlocked.Read(ref _counters.RateLimited));

    private TimeSpan Now
    {
        get
        {
            TimeSpan elapsed = _options.Clock.GetUtcNow() - _epoch;
            return elapsed < TimeSpan.Zero ? TimeSpan.Zero : elapsed;
        }
    }

    /// <summary>Connects, authenticates with StreamCore admission, negotiates the lease and activates bidirectional DATA.</summary>
    /// <exception cref="L3QuicException">Security, authentication, capacity, protocol or tunnel failure.</exception>
    public async Task<L3LeaseSnapshot> StartAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.CompareExchange(ref _started, 1, 0) != 0) throw new InvalidOperationException("The session has already been started.");
        Volatile.Write(ref _state, (int)L3QuicClientState.Connecting);
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeCts.Token);

            MsQuicConnection? connection = null;
            var validator = new MsQuicStrictCertificateValidator(_options.TrustRoots, _options.ServerName, _options.Clock);
            using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(linked.Token))
            {
                handshakeCts.CancelAfter(_options.HandshakeTimeout);
                try
                {
                    var connectionOptions = new MsQuicClientConnectionOptions
                    {
                        RemoteEndPoint = _options.RemoteEndPoint,
                        MaxInboundBidirectionalStreams = 0,
                        MaxInboundUnidirectionalStreams = 0,
                        EnableDatagrams = true,
                        ReceivedDatagramQueueCapacity = _options.ReceivedDatagramQueueCapacity,
                        IdleTimeout = _options.IdleTimeout,
                        HandshakeTimeout = _options.HandshakeTimeout,
                        CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic,
                        DefaultStreamErrorCode = L3CloseCodes.ProtocolViolation,
                        DefaultCloseErrorCode = L3CloseCodes.ClientShutdown,
                        StreamDisposeTimeout = TimeSpan.FromSeconds(1),
                        ClientAuthenticationOptions = new SslClientAuthenticationOptions
                        {
                            TargetHost = _options.ServerName,
                            EnabledSslProtocols = SslProtocols.Tls13,
                            ApplicationProtocols = [new SslApplicationProtocol(L3Protocol.Alpn)],
                            RemoteCertificateValidationCallback = validator.Callback,
                        },
                    };
                    connection = await MsQuicConnection.ConnectAsync(connectionOptions, handshakeCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && !_lifetimeCts.IsCancellationRequested)
                {
                    throw new L3QuicException(L3QuicFailureKind.Timeout, "The QUIC-L3 handshake timed out.", exception);
                }
                catch (MsQuicException exception) when (validator.Calls > 0 && validator.Accepted == 0)
                {
                    throw new L3QuicException(L3QuicFailureKind.Security, "Strict TLS 1.3 server certificate or hostname validation failed.", exception);
                }
                catch (MsQuicException exception) when (exception.Error == MsQuicError.HandshakeFailure)
                {
                    throw MapMsQuic(exception, L3QuicFailureKind.Security);
                }
            }

            if (!string.Equals(connection.NegotiatedApplicationProtocol.ToString(), L3Protocol.Alpn, StringComparison.Ordinal))
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw new L3QuicException(L3QuicFailureKind.Security, $"The server did not negotiate ALPN {L3Protocol.Alpn}.");
            }
            if (connection.RemoteCertificate is null || validator.Accepted == 0)
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw new L3QuicException(L3QuicFailureKind.Security, "The server did not satisfy strict certificate authentication.");
            }
            // DATAGRAM negotiation is a precondition of admission/lease/host route setup; never arm a half-usable tunnel.
            if (!L3QuicDatagramPolicy.IsUsable(connection.IsDatagramSendEnabled, connection.MaxDatagramSendSize))
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw new L3QuicException(
                    L3QuicFailureKind.TunnelUnavailable,
                    "The peer did not negotiate RECOVERABLE QUIC DATAGRAM with a usable send limit.",
                    closeCode: L3CloseCodes.TunnelUnavailable);
            }
            _connection = connection;
            _transport = new MsQuicL3DatagramTransport(connection);
            _closeObserver = ObserveCloseAsync(connection);
            _datagramPump = Task.Run(() => PumpDatagramsAsync());

            using (var authCts = CancellationTokenSource.CreateLinkedTokenSource(linked.Token))
            {
                authCts.CancelAfter(_options.AuthenticationTimeout);
                try
                {
                    _admissionStream = await connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, authCts.Token).ConfigureAwait(false);
                    if (_admissionStream.Id != L3Protocol.AdmissionStreamId || _admissionStream.Type != MsQuicStreamType.Bidirectional)
                        throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "The first client stream was not bidirectional stream 0.");
                    await MsQuicHostProtocol.WriteAdmissionRequestAsync(_admissionStream, _options.BearerToken, authCts.Token).ConfigureAwait(false);
                    byte response = await MsQuicHostProtocol.ReadAdmissionResponseAsync(_admissionStream, authCts.Token).ConfigureAwait(false);
                    if (response == MsQuicHostProtocol.Rejected)
                        throw new L3QuicException(L3QuicFailureKind.AuthenticationRejected, "The bearer credential was rejected.", closeCode: L3CloseCodes.AuthenticationRejected);
                    if (response != MsQuicHostProtocol.Accepted)
                        throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "The server returned an invalid admission response.");
                    _admissionStream.CompleteWrites();
                }
                catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && !_lifetimeCts.IsCancellationRequested)
                {
                    throw new L3QuicException(L3QuicFailureKind.Timeout, "The StreamCore admission exchange timed out.", exception);
                }
                catch (MsQuicHostProtocolException exception)
                {
                    throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "The StreamCore admission response was malformed.", exception);
                }
                catch (MsQuicException exception)
                {
                    throw MapMsQuic(exception, L3QuicFailureKind.ConnectionClosed);
                }
            }

            using (var controlCts = CancellationTokenSource.CreateLinkedTokenSource(linked.Token))
            {
                controlCts.CancelAfter(_options.ControlTimeout);
                try
                {
                    _controlStream = await connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, controlCts.Token).ConfigureAwait(false);
                    if (_controlStream.Id != L3Protocol.ControlStreamId || _controlStream.Type != MsQuicStreamType.Bidirectional)
                        throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "The control stream was not bidirectional stream 4.");
                    _reader = new L3ControlFrameReader(_controlStream);
                    await _writer.WriteAsync(_controlStream, new L3Hello(_options.OfferedFamilies, _options.RequestedMtu), controlCts.Token).ConfigureAwait(false);
                    L3ControlMessage offerMessage = await _reader.ReadAsync(controlCts.Token).ConfigureAwait(false);
                    ThrowIfErrorFrame(offerMessage);
                    if (offerMessage is not L3Offer offer) throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "Expected an OFFER control frame.");
                    ValidateOffer(offer);
                    L3LeaseSnapshot reserved = new(offer.LeaseId, L3LeaseState.Reserved, offer.FamilyMask, offer.Mtu, offer.TtlSeconds, offer.Ipv4Address, offer.Ipv6Address, Now, Now + TimeSpan.FromSeconds(offer.TtlSeconds));
                    Volatile.Write(ref _leaseBox, new L3LeaseBox(reserved));
                    ConfigureLease(reserved);
                    if (_beforeConfirm is not null)
                    {
                        try
                        {
                            await _beforeConfirm(reserved, controlCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && !_lifetimeCts.IsCancellationRequested)
                        {
                            throw new L3QuicException(L3QuicFailureKind.Timeout, "Host TUN configuration timed out before CONFIRM.", exception);
                        }
                        catch (L3QuicException)
                        {
                            throw;
                        }
                        catch (Exception exception)
                        {
                            throw new L3QuicException(L3QuicFailureKind.TunnelUnavailable, "Host TUN configuration failed before CONFIRM.", exception);
                        }
                    }
                    await _writer.WriteAsync(_controlStream, new L3Confirm(offer.LeaseId), controlCts.Token).ConfigureAwait(false);
                    L3ControlMessage confirmedMessage = await _reader.ReadAsync(controlCts.Token).ConfigureAwait(false);
                    ThrowIfErrorFrame(confirmedMessage);
                    if (confirmedMessage is not L3Confirmed confirmed || confirmed.LeaseId != offer.LeaseId)
                        throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "Expected CONFIRMED for the offered lease.");
                    L3LeaseSnapshot active = reserved with { State = L3LeaseState.Active, CreatedAt = Now, ExpiresAt = Now + TimeSpan.FromSeconds(offer.TtlSeconds) };
                    Volatile.Write(ref _leaseBox, new L3LeaseBox(active));
                }
                catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && !_lifetimeCts.IsCancellationRequested)
                {
                    throw new L3QuicException(L3QuicFailureKind.Timeout, "The L3 lease control handshake timed out.", exception);
                }
                catch (L3QuicProtocolException exception) when (exception.InnerException is MsQuicException msQuicException)
                {
                    throw await MapMsQuicAfterCloseAsync(connection, msQuicException, L3QuicFailureKind.ProtocolViolation).ConfigureAwait(false);
                }
                catch (L3QuicProtocolException exception)
                {
                    throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, exception.Message, exception, L3CloseCodes.ProtocolViolation);
                }
                catch (MsQuicException exception)
                {
                    throw await MapMsQuicAfterCloseAsync(connection, exception, L3QuicFailureKind.ConnectionClosed).ConfigureAwait(false);
                }
            }

            Volatile.Write(ref _active, 1);
            Volatile.Write(ref _state, (int)L3QuicClientState.Active);
            _outboundPump = Task.Run(() => PumpOutboundAsync());
            _inboundDispatchPump = Task.Run(() => PumpInboundDispatchAsync());
            if (_tun is not null) _tunReadPump = Task.Run(() => PumpTunReadAsync());
            _controlPump = Task.Run(() => ControlLoopAsync());
            _renewalPump = Task.Run(() => RenewalLoopAsync());
            _expiryPump = Task.Run(() => LeaseExpiryLoopAsync());
            return Lease!.Value;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await FailStartAsync(new L3QuicException(L3QuicFailureKind.ConnectionClosed, "The client session start was cancelled.")).ConfigureAwait(false);
            throw;
        }
        catch (L3QuicException exception)
        {
            await FailStartAsync(exception).ConfigureAwait(false);
            throw;
        }
        catch (Exception exception)
        {
            var failure = new L3QuicException(L3QuicFailureKind.ConnectionClosed, "The QUIC-L3 session failed to start.", exception);
            await FailStartAsync(failure).ConfigureAwait(false);
            throw failure;
        }
    }

    /// <summary>Queues one complete IP packet for the single datagram send worker. Returns false when inactive, invalid or full.</summary>
    public bool TrySendIpPacket(ReadOnlyMemory<byte> packet)
    {
        L3LeaseSnapshot? lease = Lease;
        if (Volatile.Read(ref _active) == 0 || lease is null || _outboundCredit is null) return false;
        if (Now >= lease.Value.ExpiresAt)
        {
            _ = FaultLeaseExpiredAsync();
            return false;
        }
        if (!L3QuicPacketValidation.TryValidate(packet.Span, lease.Value, requireSourceIsLease: true, requireDestinationIsLease: false, out _, out _))
        {
            Interlocked.Increment(ref _counters.InvalidPacketsDropped);
            return false;
        }
        if (!_outboundCredit.TryConsume(packet.Length, Now, out _))
        {
            Interlocked.Increment(ref _counters.RateLimited);
            return false;
        }
        if (!_outboundQueue.Writer.TryWrite(packet.ToArray()))
        {
            Interlocked.Increment(ref _counters.QueueDropped);
            return false;
        }
        Interlocked.Increment(ref _counters.PacketsQueued);
        return true;
    }

    private static async ValueTask<L3QuicException> MapMsQuicAfterCloseAsync(MsQuicConnection connection, MsQuicException exception, L3QuicFailureKind fallback)
    {
        if (L3QuicPorts.ParseCloseCode(exception) == 0)
        {
            try
            {
                MsQuicException closed = await connection.Closed.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
                if (L3QuicPorts.ParseCloseCode(closed) != 0) return MapMsQuic(closed, fallback);
            }
            catch (Exception)
            {
            }
        }
        return MapMsQuic(exception, fallback);
    }

    private static L3QuicException MapMsQuic(MsQuicException exception, L3QuicFailureKind fallback)
    {
        ushort code = L3QuicPorts.ParseCloseCode(exception);
        if (code != 0)
        {
            L3QuicFailureKind kind = L3QuicException.KindForCloseCode(code);
            string message = kind switch
            {
                L3QuicFailureKind.AuthenticationRejected => "The server rejected authentication.",
                L3QuicFailureKind.CapacityExceeded => "The server has no capacity for this lease.",
                L3QuicFailureKind.ProtocolViolation => "The server closed the connection after a protocol violation.",
                L3QuicFailureKind.LeaseExpired => "The lease expired.",
                L3QuicFailureKind.TunnelUnavailable => "The tunnel is unavailable.",
                L3QuicFailureKind.ServerShutdown => "The server is shutting down.",
                _ => "The server closed the QUIC connection.",
            };
            return new L3QuicException(kind, message, exception, code);
        }
        L3QuicFailureKind resolved = fallback == L3QuicFailureKind.Unknown ? L3QuicFailureKind.ConnectionClosed : fallback;
        return new L3QuicException(resolved, "The QUIC connection failed: " + exception.Error + ".", exception);
    }

    private static L3QuicFailureKind KindForErrorCode(ushort errorCode) =>
        errorCode == L3CloseCodes.AuthenticationRejected
            ? L3QuicFailureKind.AuthenticationRejected
            : L3ErrorCodes.IsKnown(errorCode)
                ? errorCode switch
                {
                    L3ErrorCodes.MtuRejected or L3ErrorCodes.FamilyUnavailable or L3ErrorCodes.GatewayUnavailable => L3QuicFailureKind.TunnelUnavailable,
                    _ => L3QuicFailureKind.ProtocolViolation,
                }
                : L3QuicFailureKind.ProtocolViolation;

    private static ushort CloseCodeForErrorCode(ushort errorCode, L3QuicFailureKind kind) =>
        errorCode == L3CloseCodes.AuthenticationRejected
            ? L3CloseCodes.AuthenticationRejected
            : kind == L3QuicFailureKind.TunnelUnavailable ? L3CloseCodes.TunnelUnavailable : L3CloseCodes.ProtocolViolation;

    private void ThrowIfErrorFrame(L3ControlMessage message)
    {
        if (message is not L3Error error) return;
        _lastErrorCode = error.ErrorCode;
        L3QuicFailureKind kind = KindForErrorCode(error.ErrorCode);
        throw new L3QuicException(kind, "The server returned L3 ERROR 0x" + error.ErrorCode.ToString("X4", System.Globalization.CultureInfo.InvariantCulture) + ".", errorCode: error.ErrorCode);
    }

    private ValueTask FaultLeaseExpiredAsync() =>
        FaultAsync(L3CloseCodes.LeaseExpired, L3QuicFailureKind.LeaseExpired, null, "The client lease expired before a renewal was confirmed.");

    private void ValidateOffer(L3Offer offer)
    {
        if (offer.LeaseId == 0 || (offer.FamilyMask & ~_options.OfferedFamilies) != 0 || !L3AddressFamilies.IsValidMask(offer.FamilyMask))
            throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "The OFFER contains an invalid lease or family mask.");
        if (offer.Mtu < L3Protocol.MinMtu || offer.Mtu > L3Protocol.MaxMtu)
            throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "The OFFER MTU is outside the protocol range.");
        // The server must not offer more than the client's requested maximum (HELLO RequestedMtu); a larger OFFER is a protocol violation.
        if (offer.Mtu > _options.RequestedMtu)
            throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "The OFFER MTU exceeds the requested maximum.");
        if (offer.TtlSeconds < 1 || offer.TtlSeconds > L3Protocol.MaxTtlSeconds)
            throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "The OFFER TTL is invalid.");
        bool wantsV4 = L3AddressFamilies.Contains(offer.FamilyMask, L3AddressFamilies.IPv4);
        bool wantsV6 = L3AddressFamilies.Contains(offer.FamilyMask, L3AddressFamilies.IPv6);
        if (wantsV4)
        {
            if (offer.Ipv4Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || !L3IpPacket.IsUnicast(offer.Ipv4Address))
                throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "The OFFER IPv4 address is invalid.");
        }
        else if (!offer.Ipv4Address.Equals(IPAddress.Any))
        {
            throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "The OFFER carries an IPv4 address for a disabled family.");
        }
        if (wantsV6)
        {
            if (offer.Ipv6Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6 || !L3IpPacket.IsUnicast(offer.Ipv6Address))
                throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "The OFFER IPv6 address is invalid.");
        }
        else if (!offer.Ipv6Address.Equals(IPAddress.IPv6Any))
        {
            throw new L3QuicException(L3QuicFailureKind.ProtocolViolation, "The OFFER carries an IPv6 address for a disabled family.");
        }
    }

    private void ConfigureLease(L3LeaseSnapshot lease)
    {
        _reassembler = new L3Reassembler(new L3ReassemblyOptions
        {
            Mtu = lease.Mtu,
            MaxSlots = 8,
            MemoryBudgetBytes = 32 * 1024,
            Timeout = L3Protocol.DefaultReassemblyTimeout,
            MaxTombstones = 8,
            ValidateInnerPacket = true,
            EnabledFamilies = lease.FamilyMask,
        });
        _inboundCredit = new L3CreditBucket(_options.CreditLimits);
        _outboundCredit = new L3CreditBucket(_options.CreditLimits);
    }

    private async Task FailStartAsync(L3QuicException failure)
    {
        if (Interlocked.Exchange(ref _terminated, 1) != 0) return;
        Volatile.Write(ref _active, 0);
        Volatile.Write(ref _state, (int)L3QuicClientState.Closed);
        _closed.TrySetResult(new L3QuicTermination(failure.CloseCode ?? 0, failure.Kind, failure.ErrorCode, failure.Message));
        try { await _lifetimeCts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        await DisposeTransportAfterFailedStartAsync().ConfigureAwait(false);
    }

    private async Task DisposeTransportAfterFailedStartAsync()
    {
        await WaitPumpQuietlyAsync(_datagramPump).ConfigureAwait(false);
        await DisposeStreamQuietlyAsync(_admissionStream).ConfigureAwait(false);
        await DisposeStreamQuietlyAsync(_controlStream).ConfigureAwait(false);
        if (_connection is not null)
        {
            try { await _connection.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private async Task ObserveCloseAsync(MsQuicConnection connection)
    {
        MsQuicException reason;
        try { reason = await connection.Closed.ConfigureAwait(false); }
        catch (Exception) { return; }
        ushort code = L3QuicPorts.ParseCloseCode(reason);
        L3QuicFailureKind kind = L3QuicException.KindForCloseCode(code);
        Terminate(code, kind, _lastErrorCode, code != 0 ? "The server closed the QUIC connection with 0x" + code.ToString("X4", System.Globalization.CultureInfo.InvariantCulture) + "." : "The QUIC connection closed.", faulted: code != L3CloseCodes.ClientShutdown);
    }

    private void Terminate(ushort closeCode, L3QuicFailureKind kind, ushort? errorCode, string message, bool faulted)
    {
        if (Interlocked.Exchange(ref _terminated, 1) != 0) return;
        Volatile.Write(ref _active, 0);
        Volatile.Write(ref _state, (int)(faulted ? L3QuicClientState.Faulted : L3QuicClientState.Closed));
        try { _lifetimeCts.Cancel(); } catch (ObjectDisposedException) { }
        _closed.TrySetResult(new L3QuicTermination(closeCode, kind, errorCode, message));
        if (closeCode != 0) _ = CloseConnectionQuietlyAsync(closeCode);
    }

    private ValueTask FaultAsync(ushort closeCode, L3QuicFailureKind kind, ushort? errorCode, string message)
    {
        Terminate(closeCode, kind, errorCode, message, faulted: true);
        return ValueTask.CompletedTask;
    }

    private async Task CloseConnectionQuietlyAsync(long code)
    {
        MsQuicConnection? connection = _connection;
        if (connection is null) return;
        using var timeout = new CancellationTokenSource(_options.ShutdownTimeout);
        try { await connection.CloseAsync(code, timeout.Token).ConfigureAwait(false); } catch (Exception) { }
    }

    private async Task PumpDatagramsAsync()
    {
        try
        {
            while (!_lifetimeCts.IsCancellationRequested)
            {
                byte[] datagram;
                try
                {
                    datagram = await _transport!.ReceiveDatagramAsync(_lifetimeCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (MsQuicException) { break; }
                catch (ObjectDisposedException) { break; }
                Interlocked.Increment(ref _counters.DatagramsReceived);
                if (Volatile.Read(ref _active) == 0)
                {
                    Interlocked.Increment(ref _counters.PreAdmissionDatagramsDropped);
                    continue;
                }
                L3LeaseSnapshot? lease = Lease;
                L3Reassembler? reassembler = _reassembler;
                L3CreditBucket? credit = _inboundCredit;
                if (lease is null || reassembler is null || credit is null) continue;
                L3ReassemblyStatus status = reassembler.Add(datagram, Now, out byte[]? packet);
                if (packet is null)
                {
                    if (status is not (L3ReassemblyStatus.Accepted or L3ReassemblyStatus.Duplicate))
                        Interlocked.Increment(ref _counters.ReassemblyDropped);
                    continue;
                }
                Interlocked.Increment(ref _counters.PacketsReceived);
                if (!L3QuicPacketValidation.TryValidate(packet, lease.Value, requireSourceIsLease: false, requireDestinationIsLease: true, out _, out _))
                {
                    Interlocked.Increment(ref _counters.InvalidPacketsDropped);
                    continue;
                }
                if (!credit.TryConsume(packet.Length, Now, out _))
                {
                    Interlocked.Increment(ref _counters.RateLimited);
                    continue;
                }
                if (!_inboundQueue.Writer.TryWrite(packet))
                    Interlocked.Increment(ref _counters.QueueDropped);
            }
        }
        catch (Exception)
        {
            if (!_lifetimeCts.IsCancellationRequested)
                await FaultAsync(L3CloseCodes.HandlerFailure, L3QuicFailureKind.ConnectionClosed, null, "The datagram receive pump failed.").ConfigureAwait(false);
        }
    }

    private async Task PumpInboundDispatchAsync()
    {
        try
        {
            while (await _inboundQueue.Reader.WaitToReadAsync(_lifetimeCts.Token).ConfigureAwait(false))
            {
                while (_inboundQueue.Reader.TryRead(out byte[]? packet))
                {
                    if (_tun is not null)
                    {
                        try
                        {
                            await _tun.WritePacketAsync(packet, _lifetimeCts.Token).ConfigureAwait(false);
                            Interlocked.Increment(ref _counters.PacketsToTun);
                        }
                        catch (OperationCanceledException) { return; }
                        catch (Exception)
                        {
                            Interlocked.Increment(ref _counters.TunWriteFailed);
                            await FaultAsync(L3CloseCodes.HandlerFailure, L3QuicFailureKind.ConnectionClosed, null, "The TUN write failed.").ConfigureAwait(false);
                            return;
                        }
                    }
                    else if (_receivedPackets.Writer.TryWrite(packet))
                    {
                        Interlocked.Increment(ref _counters.PacketsToTun);
                    }
                    else
                    {
                        Interlocked.Increment(ref _counters.QueueDropped);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            if (!_lifetimeCts.IsCancellationRequested)
                await FaultAsync(L3CloseCodes.HandlerFailure, L3QuicFailureKind.ConnectionClosed, null, "The inbound packet dispatch pump failed.").ConfigureAwait(false);
        }
    }

    private async Task PumpTunReadAsync()
    {
        L3LeaseSnapshot? initialLease = Lease;
        if (_tun is null || initialLease is null) return;
        byte[] buffer = new byte[initialLease.Value.Mtu];
        try
        {
            while (!_lifetimeCts.IsCancellationRequested && Volatile.Read(ref _active) != 0)
            {
                int read;
                try
                {
                    read = await _tun.ReadPacketAsync(buffer, _lifetimeCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception)
                {
                    Interlocked.Increment(ref _counters.TunReadFailed);
                    await FaultAsync(L3CloseCodes.HandlerFailure, L3QuicFailureKind.ConnectionClosed, null, "The TUN read failed.").ConfigureAwait(false);
                    return;
                }
                if (read <= 0)
                {
                    Interlocked.Increment(ref _counters.TunReadFailed);
                    await FaultAsync(L3CloseCodes.HandlerFailure, L3QuicFailureKind.ConnectionClosed, null, "The TUN device closed.").ConfigureAwait(false);
                    return;
                }
                Interlocked.Increment(ref _counters.PacketsFromTun);
                L3LeaseSnapshot? lease = Lease;
                if (read > buffer.Length || lease is null || _outboundCredit is null)
                {
                    Interlocked.Increment(ref _counters.InvalidPacketsDropped);
                    continue;
                }
                if (Now >= lease.Value.ExpiresAt)
                {
                    await FaultLeaseExpiredAsync().ConfigureAwait(false);
                    return;
                }
                byte[] packet = buffer[..read].ToArray();
                if (!L3QuicPacketValidation.TryValidate(packet, lease.Value, requireSourceIsLease: true, requireDestinationIsLease: false, out _, out _))
                {
                    Interlocked.Increment(ref _counters.InvalidPacketsDropped);
                    continue;
                }
                Interlocked.Increment(ref _counters.PacketsValidated);
                if (!_outboundCredit.TryConsume(read, Now, out _))
                {
                    Interlocked.Increment(ref _counters.RateLimited);
                    continue;
                }
                if (!_outboundQueue.Writer.TryWrite(packet))
                {
                    Interlocked.Increment(ref _counters.QueueDropped);
                    continue;
                }
                Interlocked.Increment(ref _counters.PacketsQueued);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            if (!_lifetimeCts.IsCancellationRequested)
                await FaultAsync(L3CloseCodes.HandlerFailure, L3QuicFailureKind.ConnectionClosed, null, "The TUN read pump failed.").ConfigureAwait(false);
        }
    }

    private async Task PumpOutboundAsync()
    {
        try
        {
            while (await _outboundQueue.Reader.WaitToReadAsync(_lifetimeCts.Token).ConfigureAwait(false))
            {
                while (_outboundQueue.Reader.TryRead(out byte[]? packet))
                {
                    L3LeaseSnapshot? lease = Lease;
                    if (Volatile.Read(ref _active) == 0 || lease is null) continue;
                    if (Now >= lease.Value.ExpiresAt)
                    {
                        await FaultLeaseExpiredAsync().ConfigureAwait(false);
                        return;
                    }
                    IL3DatagramTransport transport = _transport!;
                    int maxSend = transport.MaxDatagramSendSize;
                    if (!transport.IsSendEnabled || maxSend < L3Protocol.MinMaxDatagramSendSize)
                    {
                        await FaultAsync(L3CloseCodes.TunnelUnavailable, L3QuicFailureKind.TunnelUnavailable, null, "The QUIC DATAGRAM send limit is below the minimum.").ConfigureAwait(false);
                        return;
                    }
                    ulong packetId = unchecked((ulong)Interlocked.Increment(ref _nextPacketId));
                    if (!L3PacketFragmenter.TryFragment(packet, packetId, maxSend, lease.Value.Mtu, out L3FragmentPlan? plan, out L3ProtocolError error))
                    {
                        if (error == L3ProtocolError.TunnelUnavailable)
                            await FaultAsync(L3CloseCodes.TunnelUnavailable, L3QuicFailureKind.TunnelUnavailable, null, "The tunnel cannot fragment within the current DATAGRAM limit.").ConfigureAwait(false);
                        continue;
                    }
                    bool dropped = false;
                    foreach (byte[] datagram in plan!.Datagrams)
                    {
                        try
                        {
                            await transport.SendDatagramAsync(datagram, _lifetimeCts.Token).ConfigureAwait(false);
                            Interlocked.Increment(ref _counters.DatagramsSent);
                            Interlocked.Increment(ref _counters.FragmentsSent);
                        }
                        catch (MsQuicException exception) when (exception.Error == MsQuicError.DatagramTooLarge)
                        {
                            Interlocked.Increment(ref _counters.DatagramTooLarge);
                            dropped = true;
                            break;
                        }
                        catch (OperationCanceledException) { return; }
                        catch (MsQuicException) { return; }
                        catch (ObjectDisposedException) { return; }
                    }
                    if (!dropped) Interlocked.Increment(ref _counters.PacketsSent);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            if (!_lifetimeCts.IsCancellationRequested)
                await FaultAsync(L3CloseCodes.HandlerFailure, L3QuicFailureKind.ConnectionClosed, null, "The outbound send pump failed.").ConfigureAwait(false);
        }
    }

    private async Task ControlLoopAsync()
    {
        try
        {
            while (!_lifetimeCts.IsCancellationRequested)
            {
                L3ControlMessage message;
                try
                {
                    message = await _reader!.ReadAsync(_lifetimeCts.Token).ConfigureAwait(false);
                }
                catch (L3QuicProtocolException exception) when (exception.InnerException is MsQuicException)
                {
                    return;
                }
                catch (MsQuicException) { return; }
                L3LeaseSnapshot? lease = Lease;
                switch (message)
                {
                    case L3Renewed renewed when lease is not null && renewed.LeaseId == lease.Value.LeaseId:
                        if (renewed.TtlSeconds < 1 || renewed.TtlSeconds > L3Protocol.MaxTtlSeconds)
                        {
                            await FaultAsync(L3CloseCodes.ProtocolViolation, L3QuicFailureKind.ProtocolViolation, null, "The server sent an invalid RENEWED TTL.").ConfigureAwait(false);
                            return;
                        }
                        Volatile.Write(ref _leaseBox, new L3LeaseBox(lease.Value with { TtlSeconds = renewed.TtlSeconds, ExpiresAt = Now + TimeSpan.FromSeconds(renewed.TtlSeconds) }));
                        Interlocked.Increment(ref _counters.Renewed);
                        break;
                    case L3Error error:
                        _lastErrorCode = error.ErrorCode;
                        L3QuicFailureKind errorKind = KindForErrorCode(error.ErrorCode);
                        await FaultAsync(
                            CloseCodeForErrorCode(error.ErrorCode, errorKind),
                            errorKind,
                            error.ErrorCode,
                            "The server returned L3 ERROR 0x" + error.ErrorCode.ToString("X4", System.Globalization.CultureInfo.InvariantCulture) + ".").ConfigureAwait(false);
                        return;
                    default:
                        await FaultAsync(L3CloseCodes.ProtocolViolation, L3QuicFailureKind.ProtocolViolation, null, "The server sent an unexpected control frame.").ConfigureAwait(false);
                        return;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (MsQuicException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (L3QuicProtocolException)
        {
            await FaultAsync(L3CloseCodes.ProtocolViolation, L3QuicFailureKind.ProtocolViolation, null, "The server sent a malformed control frame.").ConfigureAwait(false);
        }
        catch (Exception)
        {
            if (!_lifetimeCts.IsCancellationRequested)
                await FaultAsync(L3CloseCodes.HandlerFailure, L3QuicFailureKind.ConnectionClosed, null, "The control receive pump failed.").ConfigureAwait(false);
        }
    }

    private async Task RenewalLoopAsync()
    {
        try
        {
            while (!_lifetimeCts.IsCancellationRequested)
            {
                L3LeaseSnapshot? lease = Lease;
                if (lease is null) break;
                double seconds = lease.Value.TtlSeconds / 3.0;
                TimeSpan interval = TimeSpan.FromSeconds(Math.Max(0.05, seconds));
                Task renewDelay = Task.Delay(interval, _options.Clock, _lifetimeCts.Token);
                if (_options.AfterRenewDelayScheduled is { } afterRenewDelayScheduled)
                    await afterRenewDelayScheduled().ConfigureAwait(false);
                await renewDelay.ConfigureAwait(false);
                lease = Lease;
                if (lease is null || Volatile.Read(ref _active) == 0 || _controlStream is null) break;
                if (Now >= lease.Value.ExpiresAt)
                {
                    await FaultLeaseExpiredAsync().ConfigureAwait(false);
                    return;
                }
                // Account for the attempt before handing the frame to the control writer. The server can reject
                // the renewal and close the session before WriteAsync returns or its send completion is awaited;
                // Terminate completes Closed and cancels the pending write, so incrementing after the call could
                // let a Closed observer read Renewals == 0 for a RENEW the server already processed.
                Interlocked.Increment(ref _counters.Renewals);
                ValueTask renewWrite = _writer.WriteAsync(_controlStream, new L3Renew(lease.Value.LeaseId), _lifetimeCts.Token);
                if (_options.AfterRenewWriteSubmitted is { } afterRenewWriteSubmitted)
                    await afterRenewWriteSubmitted().ConfigureAwait(false);
                await renewWrite.ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            if (!_lifetimeCts.IsCancellationRequested)
                await FaultAsync(L3CloseCodes.HandlerFailure, L3QuicFailureKind.ConnectionClosed, null, "The renewal pump failed.").ConfigureAwait(false);
        }
    }

    private async Task LeaseExpiryLoopAsync()
    {
        try
        {
            while (!_lifetimeCts.IsCancellationRequested)
            {
                L3LeaseSnapshot? lease = Lease;
                if (lease is null || Volatile.Read(ref _active) == 0)
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(50), _options.Clock, _lifetimeCts.Token).ConfigureAwait(false);
                    continue;
                }
                TimeSpan remaining = lease.Value.ExpiresAt - Now;
                if (remaining <= TimeSpan.Zero)
                {
                    await FaultLeaseExpiredAsync().ConfigureAwait(false);
                    return;
                }
                await Task.Delay(remaining, _options.Clock, _lifetimeCts.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            if (!_lifetimeCts.IsCancellationRequested)
                await FaultAsync(L3CloseCodes.HandlerFailure, L3QuicFailureKind.ConnectionClosed, null, "The lease expiry pump failed.").ConfigureAwait(false);
        }
    }

    /// <summary>Sends BYE, waits briefly for the server's 0x1103 close, then closes the connection locally. Does not dispose the caller's TUN.</summary>
    public async ValueTask CloseAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _closing, 1) != 0)
        {
            try { await _closed.Task.WaitAsync(cancellationToken).ConfigureAwait(false); } catch (Exception) { }
            return;
        }
        L3LeaseSnapshot? closingLease = Lease;
        bool wasActive = Volatile.Read(ref _active) != 0 && closingLease is not null && _controlStream is not null;
        Volatile.Write(ref _active, 0);
        if (wasActive)
        {
            try
            {
                using var byeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                byeCts.CancelAfter(_options.ShutdownTimeout);
                await _writer.WriteAsync(_controlStream!, new L3Bye(closingLease!.Value.LeaseId, 0), byeCts.Token).ConfigureAwait(false);
                await Task.Delay(TimeSpan.FromMilliseconds(100), byeCts.Token).ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
        Terminate(L3CloseCodes.ClientShutdown, L3QuicFailureKind.ConnectionClosed, null, "The client closed the session.", faulted: false);
    }

    /// <summary>Stops pumps/streams, closes the QUIC connection and releases session resources. Idempotent.</summary>
    public ValueTask DisposeAsync()
    {
        Task disposal;
        lock (_disposeGate)
        {
            _disposeTask ??= DisposeCoreAsync();
            disposal = _disposeTask;
        }
        return new ValueTask(disposal);
    }

    private async Task DisposeCoreAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        if (Volatile.Read(ref _started) == 1 && Volatile.Read(ref _terminated) == 0)
            await CloseAsync().ConfigureAwait(false);
        try { await _lifetimeCts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        Task?[] pumps = [_datagramPump, _controlPump, _outboundPump, _inboundDispatchPump, _tunReadPump, _renewalPump, _expiryPump];
        foreach (Task? pump in pumps) await WaitPumpQuietlyAsync(pump).ConfigureAwait(false);
        await DisposeStreamQuietlyAsync(_admissionStream).ConfigureAwait(false);
        await DisposeStreamQuietlyAsync(_controlStream).ConfigureAwait(false);
        if (_connection is not null)
        {
            try { await _connection.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
        }
        _writer.Dispose();
        _receivedPackets.Writer.TryComplete();
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
    }

    private static async ValueTask WaitPumpQuietlyAsync(Task? task)
    {
        if (task is null) return;
        try { await task.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
    }

    private static async ValueTask DisposeStreamQuietlyAsync(MsQuicStream? stream)
    {
        if (stream is null) return;
        try { await stream.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
    }
}
