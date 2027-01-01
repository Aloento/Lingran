using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;

namespace Lingran.FastTcp;

/// <summary>Flow identity from the local (terminated destination) and remote (client) endpoints.</summary>
internal readonly record struct FastTcpFlowKey(IPAddress LocalAddress, int LocalPort, IPAddress RemoteAddress, int RemotePort);

/// <summary>Lifecycle state of a server-side FastTCP connection.</summary>
public enum FastTcpState
{
    SynReceived,
    Established,
    CloseWait,
    FinWait1,
    Closing,
    LastAck,
    Closed,
}

/// <summary>Mutable counters shared by a stack and its connections; access is serialized by the stack gate.</summary>
internal sealed class FastTcpCounters
{
    public long PacketsReceived;
    public long PacketsSent;
    public long InvalidPackets;
    public long ChecksumErrors;
    public long NonTcpPackets;
    public long SynReceived;
    public long SynRetransmits;
    public long SynDropped;
    public long AcceptedConnections;
    public long ClosedConnections;
    public long AbortedConnections;
    public long RejectedConnections;
    public long BytesToApplication;
    public long BytesFromApplication;
    public long SegmentsSent;
    public long Retransmissions;
    public long FastRetransmits;
    public long TimeoutRetransmissions;
    public long OutOfOrderSegments;
    public long DuplicateAcks;
    public long DuplicateSegments;
    public long WindowUpdates;
    public long ZeroWindowEvents;
    public long SendCallbackErrors;
    public long ConnectRefusals;
}

/// <summary>
/// Experimental user-space TCP server endpoint for intercepted flows (passive open only).
/// Feed it complete IPv4/IPv6 TCP packets (for example from a TUN or WinDivert source); it emits
/// SYN-ACK, data, ACK, FIN and RST packets through <see cref="OnPacketSend"/>. Application bytes
/// arrive on accepted <see cref="FastTcpClient.Stream"/> instances.
/// </summary>
/// <remarks>
/// <para>Scope: handshake, MSS/SACK-permitted/window-scale negotiation, cumulative ACK, out-of-order
/// reassembly with SACK generation, RTO with exponential backoff, three-duplicate-ACK fast retransmit,
/// NewReno partial-ACK retransmission, Reno or CUBIC congestion control and FIN/RST handling.</para>
/// <para>Not implemented: timestamps, pacing, PRR/RACK, SYN cookies, TLS/HTTP/auth/cover (those belong to a
/// higher layer), overlapping-segment merging beyond exact duplicate handling, and every RFC 9293 corner.
/// The stack is passive-open only: it answers SYNs but never initiates a connection.</para>
/// <para>OnPacketSend is invoked while the stack gate is held. The callback must only copy/enqueue the
/// packet and return; it must not call back into the stack synchronously.</para>
/// </remarks>
public sealed class FastTcpStack : IDisposable
{
    private readonly FastTcpOptions _options;
    private readonly Func<uint> _isnFactory;
    private readonly Func<long> _nowMs;
    private readonly object _gate = new();
    private readonly Dictionary<FastTcpFlowKey, FastTcpConnection> _connections = new();
    private readonly FastTcpCounters _counters = new();
    private readonly Timer? _timer;
    private FastTcpListener? _listener;
    private long _nextConnectionId;
    private bool _disposed;

    /// <summary>Creates a stack.</summary>
    /// <param name="options">Limits and algorithm selection; defaults are used when omitted.</param>
    /// <param name="initialSequenceNumberFactory">Optional deterministic ISN source for tests.</param>
    /// <param name="monotonicNowMs">Optional clock in milliseconds; defaults to <see cref="Environment.TickCount64"/>.</param>
    public FastTcpStack(FastTcpOptions? options = null, Func<uint>? initialSequenceNumberFactory = null, Func<long>? monotonicNowMs = null)
    {
        options ??= new FastTcpOptions();
        options.Validate();
        _options = options;
        _isnFactory = initialSequenceNumberFactory ?? (() => unchecked((uint)Random.Shared.NextInt64(0, 1L << 32)));
        _nowMs = monotonicNowMs ?? (() => Environment.TickCount64);
        if (options.EnableTimers)
        {
            _timer = new Timer(static state => ((FastTcpStack)state!).PollTimersSafe(), this, options.TimerPeriodMs, options.TimerPeriodMs);
        }
    }

    /// <summary>Receives every emitted complete IP packet. Invoked under the stack gate; must not call back.</summary>
    public Action<ReadOnlyMemory<byte>>? OnPacketSend { get; set; }

    internal FastTcpOptions Options => _options;
    internal object Gate => _gate;
    internal FastTcpCounters Counters => _counters;
    internal long NowMs() => _nowMs();

    /// <summary>Starts accepting SYNs for any destination address and port (one listener per stack).</summary>
    public FastTcpListener ListenAny()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_listener is not null)
            {
                throw new InvalidOperationException("The stack already has a listener.");
            }

            _listener = new FastTcpListener(this);
            return _listener;
        }
    }

    /// <summary>Processes one complete IPv4/IPv6 packet. Invalid or non-TCP packets are counted and dropped.</summary>
    public void ProcessIncoming(ReadOnlyMemory<byte> rawPacket)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _counters.PacketsReceived++;
            if (!FastTcpPacketCodec.TryParse(rawPacket, out FastTcpPacket packet, out FastTcpParseError error))
            {
                _counters.InvalidPackets++;
                if (error is FastTcpParseError.BadIpChecksum or FastTcpParseError.BadTcpChecksum)
                {
                    _counters.ChecksumErrors++;
                }
                else if (error == FastTcpParseError.NotTcp)
                {
                    _counters.NonTcpPackets++;
                }

                return;
            }

            long now = _nowMs();
            FastTcpFlowKey key = new(packet.DestinationAddress, packet.DestinationPort, packet.SourceAddress, packet.SourcePort);
            if (_connections.TryGetValue(key, out FastTcpConnection? connection))
            {
                connection.HandleSegmentLocked(packet, now);
                return;
            }

            if (packet.HasFlag(FastTcpFlags.Syn) && !packet.HasFlag(FastTcpFlags.Ack))
            {
                HandleNewSynLocked(packet, key, now);
                return;
            }

            if (!packet.HasFlag(FastTcpFlags.Rst))
            {
                SendResetForUnknownLocked(packet, key);
            }
        }
    }

    /// <summary>Polls retransmission deadlines using the configured clock.</summary>
    public void PollTimers()
    {
        lock (_gate)
        {
            PollTimersLocked(_nowMs());
        }
    }

    /// <summary>Polls retransmission deadlines at an explicit monotonic time (deterministic simulations).</summary>
    public void PollTimers(long nowMs)
    {
        lock (_gate)
        {
            PollTimersLocked(nowMs);
        }
    }

    private void PollTimersSafe()
    {
        try
        {
            PollTimers();
        }
        catch (Exception)
        {
            // A timer callback must never tear down the process. Connection paths handle their own errors.
        }
    }

    private void PollTimersLocked(long now)
    {
        if (_disposed || _connections.Count == 0)
        {
            return;
        }

        FastTcpConnection[] snapshot = [.. _connections.Values];
        foreach (FastTcpConnection connection in snapshot)
        {
            connection.PollLocked(now);
        }
    }

    private void HandleNewSynLocked(FastTcpPacket packet, FastTcpFlowKey key, long now)
    {
        if (_listener is null)
        {
            _counters.RejectedConnections++;
            return;
        }

        int pending = 0;
        foreach (FastTcpConnection existing in _connections.Values)
        {
            if (existing.State == FastTcpState.SynReceived)
            {
                pending++;
            }
        }

        if (_connections.Count >= _options.MaxConnections || pending >= _options.MaxPendingHandshakes)
        {
            _counters.SynDropped++;
            _counters.RejectedConnections++;
            return;
        }

        _counters.SynReceived++;
        FastTcpConnection connection = new(
            this,
            _listener,
            key,
            unchecked(++_nextConnectionId),
            packet,
            unchecked(_isnFactory()),
            now);
        _connections.Add(key, connection);
        connection.HandleSegmentLocked(packet, now);
    }

    private void SendResetForUnknownLocked(FastTcpPacket packet, FastTcpFlowKey key)
    {
        _counters.ConnectRefusals++;
        if (packet.HasFlag(FastTcpFlags.Ack))
        {
            EmitPacketLocked(key, packet.AcknowledgmentNumber, 0, FastTcpFlags.Rst, 0, default, default);
        }
        else
        {
            uint acknowledgment = packet.SequenceNumber + (uint)packet.Payload.Length;
            if (packet.HasFlag(FastTcpFlags.Syn))
            {
                acknowledgment++;
            }

            if (packet.HasFlag(FastTcpFlags.Fin))
            {
                acknowledgment++;
            }

            EmitPacketLocked(key, 0, acknowledgment, FastTcpFlags.Rst | FastTcpFlags.Ack, 0, default, default);
        }
    }

    internal void EmitPacketLocked(
        FastTcpFlowKey key,
        uint sequenceNumber,
        uint acknowledgmentNumber,
        FastTcpFlags flags,
        ushort window,
        ReadOnlySpan<byte> payload,
        ReadOnlySpan<byte> options)
    {
        _counters.PacketsSent++;
        byte[] packet;
        try
        {
            packet = FastTcpPacketWriter.Build(
                key.LocalAddress,
                key.LocalPort,
                key.RemoteAddress,
                key.RemotePort,
                sequenceNumber,
                acknowledgmentNumber,
                flags,
                window,
                payload,
                options);
        }
        catch (Exception)
        {
            return;
        }

        try
        {
            OnPacketSend?.Invoke(packet);
        }
        catch (Exception)
        {
            _counters.SendCallbackErrors++;
        }
    }

    internal void RemoveListener(FastTcpListener listener)
    {
        lock (_gate)
        {
            if (ReferenceEquals(_listener, listener))
            {
                _listener = null;
            }
        }
    }

    internal void RemoveConnectionLocked(FastTcpConnection connection, bool aborted)
    {
        if (_connections.TryGetValue(connection.Key, out FastTcpConnection? current) && ReferenceEquals(current, connection))
        {
            _connections.Remove(connection.Key);
        }

        if (aborted)
        {
            _counters.AbortedConnections++;
        }
        else
        {
            _counters.ClosedConnections++;
        }
    }

    /// <summary>Returns a consistent snapshot of stack counters.</summary>
    public FastTcpStatistics GetStatistics()
    {
        lock (_gate)
        {
            return new FastTcpStatistics
            {
                PacketsReceived = _counters.PacketsReceived,
                PacketsSent = _counters.PacketsSent,
                InvalidPackets = _counters.InvalidPackets,
                ChecksumErrors = _counters.ChecksumErrors,
                NonTcpPackets = _counters.NonTcpPackets,
                SynReceived = _counters.SynReceived,
                SynRetransmits = _counters.SynRetransmits,
                SynDropped = _counters.SynDropped,
                AcceptedConnections = _counters.AcceptedConnections,
                ClosedConnections = _counters.ClosedConnections,
                AbortedConnections = _counters.AbortedConnections,
                RejectedConnections = _counters.RejectedConnections,
                ActiveConnections = _connections.Count,
                BytesToApplication = _counters.BytesToApplication,
                BytesFromApplication = _counters.BytesFromApplication,
                SegmentsSent = _counters.SegmentsSent,
                Retransmissions = _counters.Retransmissions,
                FastRetransmits = _counters.FastRetransmits,
                TimeoutRetransmissions = _counters.TimeoutRetransmissions,
                OutOfOrderSegments = _counters.OutOfOrderSegments,
                DuplicateAcks = _counters.DuplicateAcks,
                DuplicateSegments = _counters.DuplicateSegments,
                WindowUpdates = _counters.WindowUpdates,
                ZeroWindowEvents = _counters.ZeroWindowEvents,
                SendCallbackErrors = _counters.SendCallbackErrors,
                ConnectRefusals = _counters.ConnectRefusals,
            };
        }
    }

    /// <summary>Returns point-in-time snapshots for every live connection.</summary>
    public FastTcpConnectionSnapshot[] GetConnectionSnapshots()
    {
        lock (_gate)
        {
            FastTcpConnectionSnapshot[] result = new FastTcpConnectionSnapshot[_connections.Count];
            int index = 0;
            foreach (FastTcpConnection connection in _connections.Values)
            {
                result[index++] = connection.GetSnapshotLocked();
            }

            return result;
        }
    }

    /// <summary>Aborts every connection, stops timers and releases listeners. Emits no packets during disposal.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _timer?.Dispose();
            _listener?.CompleteFromStack();
            FastTcpConnection[] snapshot = [.. _connections.Values];
            _connections.Clear();
            foreach (FastTcpConnection connection in snapshot)
            {
                connection.DisposeFromStackLocked();
            }
        }
    }
}

/// <summary>Accepts established connections from a <see cref="FastTcpStack"/>.</summary>
public sealed class FastTcpListener : IDisposable
{
    private readonly FastTcpStack _stack;
    private readonly Channel<FastTcpClient> _accepted = Channel.CreateUnbounded<FastTcpClient>(new UnboundedChannelOptions { SingleWriter = true, SingleReader = false });
    private int _disposed;

    internal FastTcpListener(FastTcpStack stack)
    {
        _stack = stack;
    }

    internal void Enqueue(FastTcpClient client)
    {
        if (Volatile.Read(ref _disposed) != 0 || !_accepted.Writer.TryWrite(client))
        {
            _ = client.DisposeAsync();
        }
    }

    /// <summary>Waits for the next established connection; throws <see cref="OperationCanceledException"/> on cancellation.</summary>
    public async ValueTask<FastTcpClient> AcceptAsync(CancellationToken cancellationToken = default)
    {
        return await _accepted.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Enumerates accepted connections until the listener is disposed or cancelled.</summary>
    public async IAsyncEnumerable<FastTcpClient> AcceptAllAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        while (true)
        {
            FastTcpClient? client;
            try
            {
                client = await _accepted.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException)
            {
                yield break;
            }

            yield return client;
        }
    }

    internal void CompleteFromStack()
    {
        Interlocked.Exchange(ref _disposed, 1);
        _accepted.Writer.TryComplete();
    }

    /// <summary>Stops accepting new connections; already accepted connections stay alive.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _stack.RemoveListener(this);
            _accepted.Writer.TryComplete();
            while (_accepted.Reader.TryRead(out FastTcpClient? client))
            {
                _ = client.DisposeAsync();
            }
        }
    }
}

/// <summary>One established FastTCP flow handed to application code.</summary>
public sealed class FastTcpClient : IAsyncDisposable
{
    private readonly FastTcpConnection _connection;

    internal FastTcpClient(FastTcpConnection connection)
    {
        _connection = connection;
        Stream = new FastTcpStream(connection);
    }

    /// <summary>The local (terminated destination) endpoint.</summary>
    public IPEndPoint LocalEndPoint => new(_connection.Key.LocalAddress, _connection.Key.LocalPort);

    /// <summary>The remote (client) endpoint.</summary>
    public IPEndPoint RemoteEndPoint => new(_connection.Key.RemoteAddress, _connection.Key.RemotePort);

    /// <summary>Duplex application stream. Only one pending read is supported at a time.</summary>
    public Stream Stream { get; }

    /// <summary>Returns a point-in-time snapshot of connection state and congestion-control variables.</summary>
    public FastTcpConnectionSnapshot GetSnapshot() => _connection.GetSnapshot();

    public ValueTask DisposeAsync()
    {
        _connection.CloseFromApplication();
        return ValueTask.CompletedTask;
    }
}

/// <summary>Application-side stream over one FastTCP connection.</summary>
public sealed class FastTcpStream : Stream
{
    private readonly FastTcpConnection _connection;
    private int _disposed;

    internal FastTcpStream(FastTcpConnection connection)
    {
        _connection = connection;
    }

    public override bool CanRead => Volatile.Read(ref _disposed) == 0;
    public override bool CanWrite => Volatile.Read(ref _disposed) == 0;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset + count, buffer.Length);
        return ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => _connection.ReadAsync(buffer, cancellationToken);

    public override void Write(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset + count, buffer.Length);
        WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        => _connection.WriteAsync(buffer, cancellationToken);

    /// <summary>Accepts as many bytes as currently fit without blocking; intended for deterministic experiments.</summary>
    public bool TryWrite(ReadOnlySpan<byte> buffer, out int bytesWritten)
        => _connection.TryWrite(buffer, out bytesWritten);

    /// <summary>Sends FIN after all queued data while leaving reads usable (TCP half-close).</summary>
    public ValueTask CompleteWritingAsync(CancellationToken cancellationToken = default)
        => _connection.CompleteWritingAsync(cancellationToken);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _connection.CloseFromApplication();
        }

        base.Dispose(disposing);
    }
}
