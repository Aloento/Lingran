using System.Net;
using System.Threading.Channels;
using Lingran.FastTcp.Datagram;
using Lingran.StreamCore;

namespace Lingran.FastTcp.Appearance;

public sealed record FastTcpStreamCoreAcceptedSession(
    FastTcpAppearanceSessionTransport Transport, StreamCoreSessionContext Context,
    IPEndPoint RemoteEndPoint, IPEndPoint LocalEndPoint);

/// <summary>
/// Glue between the FastTCP appearance server and the existing StreamCore cookie-handshake server. Accepted
/// pseudo-TCP transports are handed off as soon as Accept is sent. Because Accept travels over the unreliable
/// appearance channel, a per-flow bounded replay entry intercepts retransmitted valid-cookie Hello datagrams at the
/// appearance layer and resends Accept until the first post-handshake datagram proves the client received it; after
/// the pending window expires without progress the flow is reset (RST) and aborted on the server side as well.
/// </summary>
public sealed class FastTcpStreamCoreServer : IAsyncDisposable
{
    private sealed class AcceptReplay
    {
        public required byte[] Response;
        public required long ExpiresAtMs;
    }

    private readonly FastTcpAppearanceServer _appearance;
    private readonly StreamCoreHandshakeServer _handshake;
    private readonly Channel<FastTcpStreamCoreAcceptedSession> _accepted = Channel.CreateUnbounded<FastTcpStreamCoreAcceptedSession>();
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Task _acceptLoop;
    private readonly Task _replayLoop;
    private readonly List<Task> _handshakeTasks = [];
    private readonly Dictionary<FastTcpAppearanceSessionTransport, AcceptReplay> _replays = new();
    private readonly object _replaysGate = new();
    private readonly int _pendingHandshakeTimeoutMs;
    private readonly object _tasksGate = new();
    private int _replayCount;
    private int _disposed;
    private long _handshakeDrops, _handshakeAcceptReplays, _handshakeTimeouts, _handshakeCompletions;
    private Exception? _lastHandshakeError;

    public FastTcpStreamCoreServer(FastTcpAppearanceServerOptions options, Action<byte[]> sendPacket,
        StreamCoreHandshakeServerOptions? handshakeOptions = null, ProtocolConfig? protocolConfig = null)
        : this(options, sendPacket, null, handshakeOptions, protocolConfig)
    {
    }

    /// <summary>Creates a server whose appearance endpoints use pooled packet buffers and an inline span sink.</summary>
    public FastTcpStreamCoreServer(FastTcpAppearanceServerOptions options, IFastTcpPacketSink packetSink,
        StreamCoreHandshakeServerOptions? handshakeOptions = null, ProtocolConfig? protocolConfig = null)
        : this(options, null, packetSink, handshakeOptions, protocolConfig)
    {
    }

    private FastTcpStreamCoreServer(FastTcpAppearanceServerOptions options, Action<byte[]>? sendPacket,
        IFastTcpPacketSink? packetSink, StreamCoreHandshakeServerOptions? handshakeOptions, ProtocolConfig? protocolConfig)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (sendPacket is null && packetSink is null) throw new ArgumentNullException(nameof(packetSink));
        if (protocolConfig is not null && options.EnableTlsRecordLook)
        {
            // Fast-fail before any handshake packet is accepted: a 1412-byte symbol would exceed the IPv6 MTU
            // once the 5-byte TLS record header and IP/TCP headers are added.
            FastTcpStreamCoreGeometry.ValidateForRecordLook(protocolConfig,
                options.ListenEndPoint.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6,
                options.EnableTcpTimestamps, options.MtuBytes);
        }
        ProtocolConfig = protocolConfig;
        _pendingHandshakeTimeoutMs = (handshakeOptions ?? new StreamCoreHandshakeServerOptions()).PendingHandshakeTimeoutMs;
        _appearance = sendPacket is not null
            ? new FastTcpAppearanceServer(options, sendPacket)
            : new FastTcpAppearanceServer(options, packetSink!);
        _appearance.DataPacketInterceptor = InterceptDataPacket;
        _handshake = new StreamCoreHandshakeServer(handshakeOptions);
        _acceptLoop = Task.Run(AcceptLoopAsync);
        _replayLoop = Task.Run(ReplayLoopAsync);
    }

    public FastTcpAppearanceServer Appearance => _appearance;
    public StreamCoreHandshakeServer HandshakeServer => _handshake;
    /// <summary>Optional handler receiving appearance sessions whose first authenticated payload selected the native FastTCP datagram protocol. Without a handler such sessions are disposed.</summary>
    public Action<FastTcpAppearanceAcceptedClient>? NativeDatagramHandler { get; set; }
    /// <summary>Optional StreamCore protocol config validated against the record-look geometry at construction; pass it to the TLS session factory.</summary>
    public ProtocolConfig? ProtocolConfig { get; }
    public long HandshakeDroppedDatagrams => Interlocked.Read(ref _handshakeDrops);
    /// <summary>Accept frames resent in response to duplicate valid-cookie Hello retransmissions while pending.</summary>
    public long HandshakeAcceptReplays => Interlocked.Read(ref _handshakeAcceptReplays);
    /// <summary>Pending handshakes that never produced a post-handshake datagram and were reset and aborted.</summary>
    public long HandshakeTimeouts => Interlocked.Read(ref _handshakeTimeouts);
    /// <summary>Handshakes completed by observing the first post-handshake datagram.</summary>
    public long HandshakeCompletions => Interlocked.Read(ref _handshakeCompletions);
    public Exception? LastHandshakeError => Volatile.Read(ref _lastHandshakeError);

    public void ProcessIncomingPacket(ReadOnlyMemory<byte> raw, bool loopbackHint = false)
        => _appearance.ProcessIncomingPacket(raw, loopbackHint);

    public async ValueTask<FastTcpStreamCoreAcceptedSession> AcceptAsync(CancellationToken cancellationToken = default)
        => await _accepted.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_lifetime.IsCancellationRequested)
            {
                FastTcpAppearanceAcceptedClient client = await _appearance.AcceptAsync(_lifetime.Token).ConfigureAwait(false);
                if (client.IsNativeDatagram)
                {
                    Action<FastTcpAppearanceAcceptedClient>? handler = NativeDatagramHandler;
                    if (handler is null)
                    {
                        _ = client.Transport.DisposeAsync();
                    }
                    else
                    {
                        try { handler(client); }
                        catch (Exception) { _ = client.Transport.DisposeAsync(); }
                    }
                    continue;
                }
                Task task = HandleHandshakeAsync(client);
                lock (_tasksGate) _handshakeTasks.Add(task);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception exception) { _accepted.Writer.TryComplete(exception); }
    }

    private async Task HandleHandshakeAsync(FastTcpAppearanceAcceptedClient client)
    {
        bool handedOff = false;
        try
        {
            byte[] buffer = new byte[2048];
            byte[] response = new byte[256];
            while (!_lifetime.IsCancellationRequested)
            {
                int length = await client.Transport.ReceiveAsync(buffer, _lifetime.Token).ConfigureAwait(false);
                if (length <= 0) continue;
                StreamCoreHandshakeDecision decision = _handshake.ProcessDatagram(buffer.AsSpan(0, length), client.RemoteEndPoint, Environment.TickCount64, response);
                if (decision.Action == StreamCoreHandshakeAction.Drop)
                {
                    Interlocked.Increment(ref _handshakeDrops);
                    continue;
                }
                await client.Transport.SendAsync(response.AsMemory(0, decision.ResponseLength), _lifetime.Token).ConfigureAwait(false);
                if (decision.Action == StreamCoreHandshakeAction.SendAccept && decision.AcceptedContext is { } context)
                {
                    if (!_handshake.TryTakePending(context.SessionId, out StreamCoreSessionContext taken))
                    {
                        client.Transport.SendReset();
                        return;
                    }
                    byte[] replay = response.AsSpan(0, decision.ResponseLength).ToArray();
                    lock (_replaysGate)
                    {
                        _replays[client.Transport] = new AcceptReplay
                        {
                            Response = replay,
                            ExpiresAtMs = Environment.TickCount64 + _pendingHandshakeTimeoutMs,
                        };
                        Volatile.Write(ref _replayCount, _replays.Count);
                    }
                    var accepted = new FastTcpStreamCoreAcceptedSession(client.Transport, taken, client.RemoteEndPoint, client.LocalEndPoint);
                    if (_accepted.Writer.TryWrite(accepted))
                    {
                        handedOff = true;
                    }
                    else
                    {
                        lock (_replaysGate) { _replays.Remove(client.Transport); Volatile.Write(ref _replayCount, _replays.Count); }
                        client.Transport.SendReset();
                    }
                    return;
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception exception)
        {
            Volatile.Write(ref _lastHandshakeError, exception);
            _accepted.Writer.TryComplete(exception);
        }
        finally
        {
            if (!handedOff) { try { await client.Transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
        }
    }

    /// <summary>
    /// Appearance-layer interceptor for an accepted flow. Duplicate valid-cookie Hello retransmissions are consumed
    /// and answered with the identical signed Accept payload; any other datagram is the first post-handshake data and
    /// completes the replay window, then continues into the transport FIFO untouched.
    /// </summary>
    private bool InterceptDataPacket(FastTcpAppearanceSessionTransport transport, ReadOnlySpan<byte> payload)
    {
        if (Volatile.Read(ref _replayCount) == 0) return false;
        byte[]? response;
        bool completed = false;
        lock (_replaysGate)
        {
            if (!_replays.TryGetValue(transport, out AcceptReplay? replay)) return false;
            if (!IsHelloDatagram(payload))
            {
                // A late duplicate of the bootstrap token record is not post-handshake StreamCore data. Consume it
                // here so it neither enters the TLS stream nor closes the Accept replay window while it is live.
                if (FastTcpBootstrapWire.TryParse(payload, out _)) return true;
                _replays.Remove(transport);
                Volatile.Write(ref _replayCount, _replays.Count);
                completed = true;
                response = null;
            }
            else if (Environment.TickCount64 >= replay.ExpiresAtMs)
            {
                return false;
            }
            else
            {
                response = replay.Response;
            }
        }
        if (completed)
        {
            Interlocked.Increment(ref _handshakeCompletions);
            return false;
        }
        if (response is null) return false;
        try
        {
            transport.Send(response);
            Interlocked.Increment(ref _handshakeAcceptReplays);
        }
        catch (Exception) { }
        return true;
    }

    private async Task ReplayLoopAsync()
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(25));
            while (await timer.WaitForNextTickAsync(_lifetime.Token).ConfigureAwait(false))
            {
                List<FastTcpAppearanceSessionTransport>? expired = null;
                long nowMs = Environment.TickCount64;
                lock (_replaysGate)
                {
                    foreach (KeyValuePair<FastTcpAppearanceSessionTransport, AcceptReplay> pair in _replays)
                        if (nowMs >= pair.Value.ExpiresAtMs) (expired ??= []).Add(pair.Key);
                    if (expired is not null) foreach (FastTcpAppearanceSessionTransport transport in expired) _replays.Remove(transport);
                    if (expired is not null) Volatile.Write(ref _replayCount, _replays.Count);
                }
                if (expired is null) continue;
                foreach (FastTcpAppearanceSessionTransport transport in expired)
                {
                    Interlocked.Increment(ref _handshakeTimeouts);
                    transport.SendReset();
                    // The caller owns the accepted transport; abort it so its TLS handshake fails promptly instead
                    // of waiting for a full handshake timeout after the client has already been reset.
                    transport.AbortFromPeer();
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private static bool IsHelloDatagram(ReadOnlySpan<byte> datagram)
        => datagram.Length >= 4 && datagram[0] == (byte)'T' && datagram[1] == (byte)'S'
            && datagram[2] == StreamCoreWire.Version && datagram[3] == (byte)StreamCorePacketKind.Hello;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _lifetime.Cancel();
        _accepted.Writer.TryComplete();
        _appearance.DataPacketInterceptor = null;
        try { await _appearance.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        try { await _acceptLoop.ConfigureAwait(false); } catch (Exception) { }
        try { await _replayLoop.ConfigureAwait(false); } catch (Exception) { }
        Task[] tasks;
        lock (_tasksGate) tasks = [.. _handshakeTasks];
        foreach (Task task in tasks) { try { await task.ConfigureAwait(false); } catch (Exception) { } }
        while (_accepted.Reader.TryRead(out FastTcpStreamCoreAcceptedSession? pending))
            try { await pending.Transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        lock (_replaysGate) { _replays.Clear(); Volatile.Write(ref _replayCount, 0); }
        _handshake.Dispose();
        _lifetime.Dispose();
    }
}
