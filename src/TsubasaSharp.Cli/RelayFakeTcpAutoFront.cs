using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using TsubasaSharp.Crypto;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Protocol;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

/// <summary>
/// One authenticated fake-TCP listener for plain latest carriers and TLS-record Look carriers.
/// Each accepted flow is classified from its first datagram, then either enters Transport directly
/// or completes the TLS Look handshake using the key index selected by the multi-key Look server.
/// </summary>
internal sealed class RelayFakeTcpAutoFront : IAsyncDisposable
{
    private readonly FakeTcpDatagramCarrierListener _listener;
    private readonly UdpTransportServer _server;
    private readonly byte[][] _psks;
    private readonly ulong _lookOfferedCapabilities;
    private readonly TimeProvider _timeProvider;
    private readonly Action<uint, bool>? _onLookSessionAdopted;
    private readonly Action<Exception>? _onRuntimeFailure;
    private readonly FakeTcpSynGate _synGate;
    private readonly TlsLookSegmentAcceptor _segments;
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<long, Task> _connections = new();
    private long _nextConnection;
    private Task? _acceptTask;
    private int _disposed;

    public RelayFakeTcpAutoFront(IPEndPoint listen, UdpTransportServer server, IReadOnlyList<byte[]> psks,
        ulong offeredCapabilities, ulong lookOfferedCapabilities, TimeProvider? timeProvider = null,
        Action<Exception>? onRuntimeFailure = null, Action<uint, bool>? onLookSessionAdopted = null)
    {
        ArgumentNullException.ThrowIfNull(listen);
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(psks);
        if (listen.Port is < 1 or > 65535) throw new ArgumentException("fake-TCP listen port must be 1..65535", nameof(listen));
        if (psks.Count is < 1 or > 64) throw new ArgumentException("one to 64 PSKs are required", nameof(psks));
        _psks = new byte[psks.Count][];
        for (int i = 0; i < psks.Count; i++)
        {
            if (psks[i] is null || psks[i].Length != 32) throw new ArgumentException("each PSK must be 32 bytes", nameof(psks));
            _psks[i] = psks[i].ToArray();
        }
        _server = server;
        _lookOfferedCapabilities = lookOfferedCapabilities;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _onRuntimeFailure = onRuntimeFailure;
        _onLookSessionAdopted = onLookSessionAdopted;
        try
        {
            FakeTcpCapability capability = FakeTcpCapabilities.Probe(listen.AddressFamily);
            if (!capability.Supported)
                throw new PlatformNotSupportedException("fake-TCP is unavailable: " + capability.Detail);
            byte[] sequenceBytes = RandomNumberGenerator.GetBytes(4);
            uint initialSequence = BinaryPrimitives.ReadUInt32BigEndian(sequenceBytes);
            if (initialSequence == 0) initialSequence = 1;
            var options = new FakeTcpDatagramCarrierListenerOptions
            {
                Listener = new DatagramTcpListenerOptions { TimeProvider = _timeProvider, MaxPeers = 4096 },
                UsesCap312 = (offeredCapabilities & ProtocolV2.Cap312) != 0,
            };
            _synGate = new FakeTcpSynGate(_psks, _timeProvider);
            _listener = FakeTcpDatagramCarrierListener.Bind((ushort)listen.Port, initialSequence, _synGate, options, listen.Address);
            var serverOptions = new TlsLookServerOptions
            {
                PreSharedKeys = _psks,
                Capabilities = lookOfferedCapabilities,
                TimeProvider = _timeProvider,
                Here = IsKnownSession,
            };
            _segments = new TlsLookSegmentAcceptor(new TlsLookServer(serverOptions), _timeProvider);
        }
        catch
        {
            ClearKeys();
            _stop.Dispose();
            throw;
        }
    }

    public IPEndPoint LocalEndPoint => _listener.LocalEndPoint;

    public void Start(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_acceptTask is not null) throw new InvalidOperationException("fake-TCP auto front already started");
        var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stop.Token);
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
                catch (Exception ex)
                {
                    if (!ct.IsCancellationRequested) _onRuntimeFailure?.Invoke(ex);
                    break;
                }
                IPEndPoint remote = carrier.RemoteEndPoint;
                long id = Interlocked.Increment(ref _nextConnection);
                Task connection = Task.Run(async () =>
                {
                    try { await HandleConnectionAsync(carrier, remote, ct).ConfigureAwait(false); }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
                    catch (Exception ex) { CliLog.Error("gateway", $"fake-TCP handler from {remote}: {ex.Message}"); }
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

    private async Task HandleConnectionAsync(FakeTcpDatagramCarrier carrier, IPEndPoint remote, CancellationToken ct)
    {
        var replay = new ReplayDatagramCarrier(carrier);
        bool handedOff = false;
        try
        {
            ReadOnlyMemory<byte> first = await replay.PeekAsync(ct).ConfigureAwait(false);
            bool plain = IsPlainLatestFirstDatagram(first, IsKnownSession);
            if (plain)
            {
                await _server.AcceptCarrierAsync(replay, TransportCarrierKind.FakeTcp, ct).ConfigureAwait(false);
                handedOff = true;
            }
            else
            {
                await TlsLookCarrierAcceptor.AcceptAsync(replay, remote, _server, _psks, _segments,
                    _lookOfferedCapabilities, ct, _onLookSessionAdopted).ConfigureAwait(false);
                handedOff = true;
            }
        }
        finally
        {
            if (!handedOff) await replay.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task ObserveConnectionAsync(long id, Task connection)
    {
        try { await connection.ConfigureAwait(false); } catch (Exception) { }
        _connections.TryRemove(id, out _);
    }

    private bool IsKnownSession(uint sessionId)
    {
        try { return _server.HasSession(sessionId); }
        catch (ObjectDisposedException) { return false; }
    }

    /// <summary>
    /// A fresh plain session starts with the zero session-id handshake frame. An existing
    /// session's extra carrier starts directly with a phase-one packet whose first four bytes
    /// are its nonzero session id. Only a nonzero id that names no live session is left to
    /// the TLS Look acceptor.
    /// </summary>
    internal static bool IsPlainLatestFirstDatagram(ReadOnlyMemory<byte> first, Func<uint, bool> hasSession)
    {
        ArgumentNullException.ThrowIfNull(hasSession);
        if (first.Length < 4) return false;
        uint sessionId = BinaryPrimitives.ReadUInt32BigEndian(first.Span);
        return sessionId == 0 ? first.Length >= 24 : hasSession(sessionId);
    }

    private void ClearKeys()
    {
        foreach (byte[] key in _psks) CryptographicOperations.ZeroMemory(key);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _stop.Cancel();
        Task? accept = _acceptTask;
        if (accept is not null)
        {
            try { await accept.ConfigureAwait(false); } catch (Exception) { }
        }
        Task[] connections = _connections.Values.ToArray();
        try { await Task.WhenAll(connections).ConfigureAwait(false); } catch (Exception) { }
        await _listener.DisposeAsync().ConfigureAwait(false);
        ClearKeys();
        _stop.Dispose();
    }
}
