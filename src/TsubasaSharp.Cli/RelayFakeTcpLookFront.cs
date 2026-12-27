using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using TsubasaSharp.Crypto;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Protocol;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

/// <summary>
/// One fake-TCP carrier whose TLS look handshake has completed. Every outbound Transport
/// packet becomes one masked TLS application-data record and every inbound record is
/// unmasked as exactly one complete record before Transport receives it. It can be paused
/// during adoption so records that arrive before the server subscribes are buffered by the
/// underlying fake-TCP carrier, then replayed after the first authenticated record is injected.
/// </summary>
internal sealed class TlsRecordLookCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
{
    private readonly ITransportDatagramCarrier _inner;
    private readonly TlsLookRecordShaper _shaper;
    private readonly TransportCarrierKind _kind;
    private readonly object _gate = new();
    private int _closed;
    private bool _started;

    public TlsRecordLookCarrier(ITransportDatagramCarrier inner, TlsLookRecordShaper shaper, TransportCarrierKind kind, bool start)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentNullException.ThrowIfNull(shaper);
        _inner = inner;
        _shaper = shaper;
        _kind = kind;
        if (start) Start();
    }

    public string Name => "tls-look-" + _inner.Name;
    public bool IsOpen => Volatile.Read(ref _closed) == 0 && _inner.IsOpen;
    public IPEndPoint LocalEndPoint => _inner is ITransportCarrierInfo info ? info.LocalEndPoint : new IPEndPoint(IPAddress.Any, 0);
    public IPEndPoint? RemoteEndPoint => _inner is ITransportCarrierInfo info ? info.RemoteEndPoint : null;
    public TransportCarrierKind Kind => _kind;
    public event Action<ReadOnlyMemory<byte>>? DatagramReceived;
    public event Action<Exception?>? Closed;

    /// <summary>Starts forwarding masked records from the inner carrier; no-op when already started.</summary>
    public void Start()
    {
        lock (_gate)
        {
            if (_started || Volatile.Read(ref _closed) != 0) return;
            _started = true;
            _inner.DatagramReceived += OnInnerDatagram;
            _inner.Closed += OnInnerClosed;
        }
    }

    /// <summary>Raises one already-unmasked packet before Start drains buffered inner records.</summary>
    public void Inject(byte[] packet)
    {
        if (Volatile.Read(ref _closed) == 0) DatagramReceived?.Invoke(packet);
    }

    public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!IsOpen) throw new ObjectDisposedException(Name);
        return _inner.SendAsync(_shaper.Wrap(wire.Span), cancellationToken);
    }

    private void OnInnerDatagram(ReadOnlyMemory<byte> datagram)
    {
        if (Volatile.Read(ref _closed) != 0) return;
        if (!_shaper.TryUnwrap(datagram.Span, out byte[]? packet) || packet is null || packet.Length == 0) return;
        DatagramReceived?.Invoke(packet);
    }

    private void OnInnerClosed(Exception? error)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        try { Closed?.Invoke(error); } catch { }
    }

    public async ValueTask DisposeAsync()
    {
        bool started;
        lock (_gate)
        {
            started = _started;
            _started = false;
        }
        if (started)
        {
            _inner.DatagramReceived -= OnInnerDatagram;
            _inner.Closed -= OnInnerClosed;
        }
        Interlocked.Exchange(ref _closed, 1);
        await _inner.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>
/// Completes one TLS look handshake over an accepted fake-TCP carrier and either adopts a
/// new latest transport session or binds the carrier to the authenticated path of an existing
/// session. The raw handshake segments never reach the Transport session layer.
/// </summary>
internal static class TlsLookCarrierAcceptor
{
    private static readonly TimeSpan HandshakeWait = TimeSpan.FromSeconds(10);

    public static async Task AcceptAsync(ITransportDatagramCarrier carrier, IPEndPoint remote, UdpTransportServer server,
        ReadOnlyMemory<byte> psk, TlsLookSegmentAcceptor acceptor, ulong offeredCapabilities, CancellationToken ct,
        Action<uint, bool>? onSessionAdopted = null)
    {
        byte[] key = psk.ToArray();
        try { await AcceptAsync(carrier, remote, server, new[] { key }, acceptor, offeredCapabilities, ct, onSessionAdopted).ConfigureAwait(false); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>Accepts one TLS-record look handshake using the key selected by the multi-key Look server.</summary>
    public static async Task AcceptAsync(ITransportDatagramCarrier carrier, IPEndPoint remote, UdpTransportServer server,
        IReadOnlyList<byte[]> psks, TlsLookSegmentAcceptor acceptor, ulong offeredCapabilities, CancellationToken ct,
        Action<uint, bool>? onSessionAdopted = null)
    {
        ArgumentNullException.ThrowIfNull(psks);
        if (carrier is ITransportCarrierOrderedReassembly ordered) ordered.ReassembleIncoming = true;
        var datagrams = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = true,
            AllowSynchronousContinuations = false,
        });
        Action<ReadOnlyMemory<byte>> received = memory => datagrams.Writer.TryWrite(memory.ToArray());
        Action<Exception?> closed = error => datagrams.Writer.TryComplete(error ?? new IOException("fake-TCP look carrier closed"));
        carrier.DatagramReceived += received;
        carrier.Closed += closed;
        bool transferred = false;
        try
        {
            TlsLookSegmentOffer offer;
            int maximumSegmentSize = carrier is ITransportCarrierSegmentSize sized
                ? Math.Clamp(sized.RemoteMaximumSegmentSize, 64, TlsLookClientOptions.MaximumSegmentSizeLimit)
                : TlsLookClientOptions.DefaultMaximumSegmentSize;
            using (var handshakeWait = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                handshakeWait.CancelAfter(HandshakeWait);
                while (true)
                {
                    byte[] segment;
                    try { segment = await datagrams.Reader.ReadAsync(handshakeWait.Token).ConfigureAwait(false); }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return; }
                    catch (ChannelClosedException) { return; }
                    offer = acceptor.Offer(remote, segment, maximumSegmentSize);
                    if (offer.Verdict is TlsLookSegmentVerdict.Answered) break;
                    if (offer.Verdict is TlsLookSegmentVerdict.Refused) return;
                }
            }

            if (offer.KeyIndex < 0 || offer.KeyIndex >= psks.Count) return;
            ReadOnlyMemory<byte> psk = psks[offer.KeyIndex];
            if (offer.Path is null && offer.NegotiatedSession is { } negotiated)
            {
                var shaped = new TlsRecordLookCarrier(carrier, new TlsLookRecordShaper(psk.Span, shortHeaders: true), TransportCarrierKind.FakeTcp, start: false);
                carrier.DatagramReceived -= received;
                carrier.Closed -= closed;
                bool adopted = false;
                try
                {
                    var session = new TransportNegotiatedSession(negotiated.SessionId, isClient: false,
                        negotiated.NegotiatedCapabilities & (ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapHops | ProtocolV2.CapAlong | ProtocolV2.CapDatagramPacket),
                        negotiated.ClientToServerKey, negotiated.ServerToClientKey);
                    await server.AdoptSessionAsync(session, psk, shaped, TransportCarrierKind.FakeTcp, ct).ConfigureAwait(false);
                    adopted = true;
                    try { onSessionAdopted?.Invoke(negotiated.SessionId, (negotiated.NegotiatedCapabilities & ProtocolV2.CapBack) != 0); }
                    catch (Exception ex) { CliLog.Error("relay", $"fake-TCP look session {negotiated.SessionId:x8} rest registration failed: {ex.Message}"); }
                    transferred = true;
                    shaped.Start();
                    foreach (byte[] segment in offer.Out) await carrier.SendAsync(segment, ct).ConfigureAwait(false);
                }
                finally
                {
                    if (!adopted) await shaped.DisposeAsync().ConfigureAwait(false);
                }
                return;
            }

            if (offer.Path is { } pathJoin)
            {
                foreach (byte[] segment in offer.Out) await carrier.SendAsync(segment, ct).ConfigureAwait(false);
                var shaper = new TlsLookRecordShaper(psk.Span, shortHeaders: true);
                using var dataWait = CancellationTokenSource.CreateLinkedTokenSource(ct);
                dataWait.CancelAfter(HandshakeWait);
                while (true)
                {
                    byte[] record;
                    try { record = await datagrams.Reader.ReadAsync(dataWait.Token).ConfigureAwait(false); }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return; }
                    catch (ChannelClosedException) { return; }
                    if (!shaper.TryUnwrap(record, out byte[]? packet) || packet is null || packet.Length < 8) continue;
                    uint sessionId = BinaryPrimitives.ReadUInt32BigEndian(packet);
                    byte path = (byte)(packet[4] & 0x7f);
                    if (sessionId != pathJoin.SessionId || path != pathJoin.Path || path >= 16) continue;
                    if (path == 0 && !pathJoin.Back) continue;
                    if (!IsEstablished(server, sessionId)) continue;
                    bool resting = server.IsSessionResting(sessionId);
                    if (resting && !pathJoin.Back) continue;
                    carrier.DatagramReceived -= received;
                    carrier.Closed -= closed;
                    var shaped = new TlsRecordLookCarrier(carrier, shaper, TransportCarrierKind.FakeTcp, start: false);
                    bool accepted = false;
                    try
                    {
                        if (resting)
                            await server.ResumeCarrierAsync(sessionId, pathJoin.Path, shaped, TransportCarrierKind.FakeTcp, ct).ConfigureAwait(false);
                        else
                            await server.AcceptCarrierAsync(shaped, TransportCarrierKind.FakeTcp, ct).ConfigureAwait(false);
                        accepted = true;
                        transferred = true;
                        shaped.Inject(packet);
                        shaped.Start();
                        if (resting) CliLog.Info("relay", $"TLS look Back resumed session={sessionId:x8} path={pathJoin.Path} from {remote}");
                        else
                        {
                            // BeginRest operator-disables every old path. A returned non-primary
                            // path authenticates on Inject but must be explicitly enabled again.
                            try { server.EnablePath(sessionId, pathJoin.Path); }
                            catch (Exception ex) when (ex is KeyNotFoundException or InvalidOperationException or ObjectDisposedException)
                            {
                                CliLog.Error("relay", $"TLS look path {pathJoin.Path} from {remote} could not be enabled: {ex.Message}");
                            }
                        }
                    }
                    finally
                    {
                        if (!accepted) await shaped.DisposeAsync().ConfigureAwait(false);
                    }
                    return;
                }
            }

            // A version refusal answer (or a handshake answer with no adoptable session) is still delivered.
            foreach (byte[] segment in offer.Out) await carrier.SendAsync(segment, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException or InvalidOperationException or UnauthorizedAccessException)
        {
            CliLog.Error("relay", $"fake-TCP TLS look from {remote}: {ex.Message}");
        }
        finally
        {
            if (!transferred)
            {
                carrier.DatagramReceived -= received;
                carrier.Closed -= closed;
                try { await carrier.DisposeAsync().ConfigureAwait(false); } catch { }
            }
        }
    }

    private static bool IsEstablished(UdpTransportServer server, uint sessionId)
    {
        try { return server.IsSessionEstablished(sessionId); }
        catch (ObjectDisposedException) { return false; }
    }
}

/// <summary>
/// Auto-detecting TLS look ingress over fake-TCP for the latest relay. It shares the numeric
/// port of the UDP relay, admits signed SYN tokens only, and hands answered hybrid handshakes
/// to TlsLookCarrierAcceptor. Raw fake-TCP sockets are required; unavailability is reported
/// before the host starts rather than silently falling back to another carrier.
/// </summary>
internal sealed class RelayFakeTcpLookFront : IAsyncDisposable
{
    private readonly FakeTcpDatagramCarrierListener _listener;
    private readonly UdpTransportServer _server;
    private readonly byte[] _psk;
    private readonly ulong _offeredCapabilities;
    private readonly TimeProvider _timeProvider;
    private readonly Action<uint, bool>? _onLookSessionAdopted;
    private readonly FakeTcpSynGate _synGate;
    private readonly TlsLookSegmentAcceptor _segments;
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<long, Task> _connections = new();
    private long _nextConnection;
    private Task? _acceptTask;
    private int _disposed;

    public RelayFakeTcpLookFront(IPEndPoint listen, UdpTransportServer server, ReadOnlyMemory<byte> psk,
        ulong offeredCapabilities, TimeProvider? timeProvider = null, Action<uint, bool>? onLookSessionAdopted = null)
    {
        ArgumentNullException.ThrowIfNull(listen);
        ArgumentNullException.ThrowIfNull(server);
        if (psk.Length != 32) throw new ArgumentException("PSK must be 32 bytes", nameof(psk));
        if (listen.Port is < 1 or > 65535) throw new ArgumentException("fake-TCP look listen port must be 1..65535", nameof(listen));
        FakeTcpCapability capability = FakeTcpCapabilities.Probe(listen.AddressFamily);
        if (!capability.Supported)
            throw new PlatformNotSupportedException("TLS look over fake-TCP is unavailable: " + capability.Detail);
        _server = server;
        _psk = psk.ToArray();
        _offeredCapabilities = offeredCapabilities;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _onLookSessionAdopted = onLookSessionAdopted;
        byte[] sequenceBytes = RandomNumberGenerator.GetBytes(4);
        uint initialSequence = BinaryPrimitives.ReadUInt32BigEndian(sequenceBytes);
        if (initialSequence == 0) initialSequence = 1;
        try
        {
            FakeTcpDatagramCarrierListenerOptions options = new()
            {
                Listener = new DatagramTcpListenerOptions
                {
                    TimeProvider = _timeProvider,
                    MaxPeers = 4096,
                },
                UsesCap312 = (offeredCapabilities & ProtocolV2.Cap312) != 0,
            };
            _synGate = new FakeTcpSynGate(_psk, _timeProvider);
            _listener = FakeTcpDatagramCarrierListener.Bind((ushort)listen.Port, initialSequence, _synGate, options, listen.Address);
            var serverOptions = new TlsLookServerOptions
            {
                PreSharedKeys = [_psk],
                Capabilities = offeredCapabilities,
                TimeProvider = _timeProvider,
                Here = IsKnownSession,
            };
            _segments = new TlsLookSegmentAcceptor(new TlsLookServer(serverOptions), _timeProvider);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(_psk);
            _stop.Dispose();
            throw;
        }
    }

    public IPEndPoint LocalEndPoint => _listener.LocalEndPoint;

    public void Start(CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_acceptTask is not null) throw new InvalidOperationException("fake-TCP look front already started");
        var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _stop.Token);
        _acceptTask = Task.Run(() => AcceptLoopAsync(linked));
    }

    private async Task AcceptLoopAsync(CancellationTokenSource linked)
    {
        CancellationToken ct = linked.Token;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                FakeTcpDatagramCarrier carrier;
                try { carrier = await _listener.AcceptAsync(ct).ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (ObjectDisposedException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex) { CliLog.Error("relay", $"fake-TCP TLS look accept failed: {ex.Message}"); break; }
                IPEndPoint remote = carrier.RemoteEndPoint;
                long id = Interlocked.Increment(ref _nextConnection);
                Task connection = Task.Run(async () =>
                {
                    try
                    {
                        await TlsLookCarrierAcceptor.AcceptAsync(carrier, remote, _server, _psk, _segments, _offeredCapabilities, ct, _onLookSessionAdopted).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
                    catch (Exception ex) { CliLog.Error("relay", $"fake-TCP TLS look handler from {remote}: {ex.Message}"); }
                }, CancellationToken.None);
                _connections[id] = connection;
                _ = ObserveConnectionAsync(id, connection);
            }
        }
        finally
        {
            linked.Dispose();
        }
    }

    private async Task ObserveConnectionAsync(long id, Task connection)
    {
        try { await connection.ConfigureAwait(false); }
        catch { }
        _connections.TryRemove(id, out _);
    }

    private bool IsKnownSession(uint sessionId)
    {
        try { return _server.HasSession(sessionId); }
        catch (ObjectDisposedException) { return false; }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _stop.Cancel();
        Task? accept = _acceptTask;
        if (accept is not null)
        {
            try { await accept.ConfigureAwait(false); } catch { }
        }
        Task[] connections = _connections.Values.ToArray();
        try { await Task.WhenAll(connections).ConfigureAwait(false); } catch { }
        await _listener.DisposeAsync().ConfigureAwait(false);
        CryptographicOperations.ZeroMemory(_psk);
        _stop.Dispose();
    }
}
