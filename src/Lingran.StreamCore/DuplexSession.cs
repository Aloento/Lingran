using System.Buffers;
using System.Diagnostics;
using System.Net.Sockets;
using System.Text.Json;

namespace Lingran.StreamCore;

/// <summary>Immutable stats snapshot for a StreamCore session.</summary>
public sealed record StreamCoreSessionStats
{
    public long AppBytesSent { get; init; }
    public long AppBytesReceived { get; init; }
    public long DatagramsSent { get; init; }
    public long DatagramsReceived { get; init; }
    public long ReportsBuilt { get; init; }
    public long ReportsReceived { get; init; }
    public long InvalidReports { get; init; }
    public long ReplayReports { get; init; }
    public long RejectedForeignPackets { get; init; }
    public long RejectedWrongDirection { get; init; }
    public long RejectedVersion { get; init; }
    public long RepairBytesQueued { get; init; }
    public long RepairBytesRateLimited { get; init; }
    public long RepairBytesReportLimited { get; init; }
    public long RepairQueueDropped { get; init; }
    public int RepairQueueCount { get; init; }
    public long RepairQueueBytes { get; init; }
    public long RepairQueueHighWatermarkBytes { get; init; }
    public long BlocksSent { get; init; }
    public long BlocksReceived { get; init; }
    public long BlocksRecoveredWithFec { get; init; }
    public long BlocksCompletedDirect { get; init; }
    public long DecodeFailures { get; init; }
    public long HarqRedundantRepairs { get; init; }
    public long ExtraRepairRowsSent { get; init; }
    public long HarqRepairPacketsSent { get; init; }
    public long DuplicatePackets { get; init; }
    public long InvalidPackets { get; init; }
    public long WindowEvictions { get; init; }
    public bool EndAnnounced { get; init; }
    public bool PeerEndAcknowledged { get; init; }
    public bool EndReceived { get; init; }
    public bool IsFullyDelivered { get; init; }
    public long WarmupPacketsSent { get; init; }
    public long WarmupPacketsReceived { get; init; }
    public long KeepAlivePacketsSent { get; init; }
    public long KeepAlivePacketsReceived { get; init; }
    public long SendErrors { get; init; }
    public long ReceiveErrors { get; init; }
    public long HandshakePacketsIgnored { get; init; }
    public double PacingRateMbps { get; init; }
    public double RttP50Ms { get; init; }
    public string ControlState { get; init; } = "";
    public string ControlReason { get; init; } = "";
    public double ControlDeliveredMaxMbps { get; init; }
    public double ControlSrttMs { get; init; }
    public double ControlMinSrttMs { get; init; }
    public double ControlLossEwma { get; init; }
    public double ControlLossBaseline { get; init; }
    public double ControlLossFactor { get; init; }
    public double ControlLowLoss { get; init; }
    public double ControlHighLoss { get; init; }
    public bool ControlCongested { get; init; }
    public long ControlCongestionEvents { get; init; }
    public long ControlProbes { get; init; }
    public int CurrentBaseParityRows { get; init; }
    public long BlocksSealedWithZeroParity { get; init; }
    public long BlocksSealedPartial { get; init; }
    public double AdaptiveLossEwma { get; init; }
    public long ExtraRepairPacketsReceived { get; init; }
    public long HarqRepairPacketsReceived { get; init; }
    public string IoMode { get; init; } = "managed";
    public long BatchSendmmsgCalls { get; init; }
    public long BatchRecvmmsgCalls { get; init; }
    public long BatchPartialSends { get; init; }
    public bool BatchGsoEnabled { get; init; }
    public bool BatchGroEnabled { get; init; }
    public long BatchGsoSendmsgCalls { get; init; }
    public long BatchGroDatagrams { get; init; }
    public long PlanCacheHits { get; init; }
    public long PlanCacheMisses { get; init; }
    public int PlanCacheCount { get; init; }
    public bool ReportAuthenticationEnabled { get; init; }
    public long ReportAuthenticationFailures { get; init; }
    /// <summary>REPORT frames dropped only because the sender/receiver authentication transition had not completed
    /// (untagged report after local enable, or authenticated-flagged report before local enable).</summary>
    public long ReportAuthenticationPreKeyRejections { get; init; }
    public bool PeerSupportsWireV3 { get; init; }
    public long V3PacketsSent { get; init; }
    public long V3PacketsReceived { get; init; }
    /// <summary>Number of ReceiveBatch calls made by the shared-listener batch receive path.</summary>
    public long BatchReceiveCalls { get; init; }
    /// <summary>ReceiveBatch calls that had to wait (or polled nothing); calls - empty = batches that drained datagrams.</summary>
    public long BatchReceiveEmptyCalls { get; init; }
    /// <summary>Datagrams drained through the shared-listener batch receive path.</summary>
    public long BatchReceivePackets { get; init; }
    public int BatchReceiveMaxBatch { get; init; }
}

internal sealed class SocketDatagramTransport : IStreamCoreDatagramTransport, IStreamCoreSyncSendTransport
{
    private readonly Socket _socket;
    public SocketDatagramTransport(Socket socket, bool leaveOpen) { _socket = socket; LeaveOpen = leaveOpen; }
    public bool LeaveOpen { get; }
    public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken) => _socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken);
    public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        await _socket.SendAsync(datagram, SocketFlags.None, cancellationToken).ConfigureAwait(false);
    }
    internal int ReceiveBlocking(Span<byte> buffer) => _socket.Receive(buffer);
    public void Send(ReadOnlySpan<byte> datagram) => _socket.Send(datagram);
    internal void SendBlocking(ReadOnlySpan<byte> datagram) => Send(datagram);
    internal bool PollRead(int microseconds) => _socket.Poll(microseconds, SelectMode.SelectRead);
    internal LinuxUdpBatchSocket? TryCreateBatchIo(int maxBatch, int sendSlotBytes, int recvSlotBytes, bool enableUdpOffload = false)
    {
        if (LeaveOpen) return null;
        try { return LinuxUdpBatchSocket.TryCreate(_socket, maxBatch, sendSlotBytes, recvSlotBytes, enableUdpOffload); }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or PlatformNotSupportedException or InvalidOperationException or IOException or SocketException)
        {
            return null;
        }
    }
    public ValueTask DisposeAsync()
    {
        if (!LeaveOpen) _socket.Dispose();
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// SslStream-compatible full-duplex byte stream backed by StreamCore. Exact bytes only (padding never exposed).
/// CompleteWriting/CompleteWritingAsync half-closes only the local write direction; Read remains open for the peer direction.
/// Disposing the stream performs the session's bounded graceful close.
/// </summary>
public sealed class StreamCoreStream : Stream
{
    private readonly StreamCoreDuplexSession _session;
    private readonly ByteRingBuffer _writeQueue;
    private readonly ByteRingBuffer _readQueue;
    private int _writeCompleted;
    private int _disposed;

    internal StreamCoreStream(StreamCoreDuplexSession session, ByteRingBuffer writeQueue, ByteRingBuffer readQueue)
    {
        _session = session; _writeQueue = writeQueue; _readQueue = readQueue;
    }

    public override bool CanRead => Volatile.Read(ref _disposed) == 0;
    public override bool CanWrite => Volatile.Read(ref _disposed) == 0 && Volatile.Read(ref _writeCompleted) == 0;
    public override bool CanSeek => false;
    public override bool CanTimeout => false;
    /// <summary>Bytes that can be queued on the send side without blocking for carrier drain.</summary>
    internal int WritableBytes => _writeQueue.FreeSpace;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush() { ThrowIfDisposed(); }
    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested) return Task.FromCanceled(cancellationToken);
        ThrowIfDisposed();
        return Task.CompletedTask;
    }

    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(nameof(StreamCoreStream));
    }

    internal void MarkDisposed() => Volatile.Write(ref _disposed, 1);

    public override int Read(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (offset + count > buffer.Length) throw new ArgumentException("Offset/count outside buffer.");
        ThrowIfDisposed();
        int read = _readQueue.Read(buffer.AsSpan(offset, count));
        if (read > 0) { _session.NotifyReceiveConsumed(); _session.DiagAppRead(read); }
        return read;
    }

    public override int Read(Span<byte> buffer)
    {
        ThrowIfDisposed();
        int read = _readQueue.Read(buffer);
        if (read > 0) { _session.NotifyReceiveConsumed(); _session.DiagAppRead(read); }
        return read;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        int read = await _readQueue.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        if (read > 0) { _session.NotifyReceiveConsumed(); _session.DiagAppRead(read); }
        return read;
    }

    public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (offset + count > buffer.Length) throw new ArgumentException("Offset/count outside buffer.");
        ThrowIfDisposed();
        int read = await _readQueue.ReadAsync(buffer.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);
        if (read > 0) { _session.NotifyReceiveConsumed(); _session.DiagAppRead(read); }
        return read;
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (offset + count > buffer.Length) throw new ArgumentException("Offset/count outside buffer.");
        ThrowIfDisposed();
        if (Volatile.Read(ref _writeCompleted) != 0) throw new IOException("The StreamCore write side has been completed.");
        _writeQueue.Write(buffer.AsSpan(offset, count));
        _session.SignalSend();
        _session.DiagAppWrite(count);
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ThrowIfDisposed();
        if (Volatile.Read(ref _writeCompleted) != 0) throw new IOException("The StreamCore write side has been completed.");
        _writeQueue.Write(buffer);
        _session.SignalSend();
        _session.DiagAppWrite(buffer.Length);
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        if (Volatile.Read(ref _writeCompleted) != 0) return ValueTask.FromException(new IOException("The StreamCore write side has been completed."));
        return WriteCoreAsync(buffer, cancellationToken);
    }

    private async ValueTask WriteCoreAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        await _writeQueue.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        _session.SignalSend();
        _session.DiagAppWrite(buffer.Length);
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (offset + count > buffer.Length) throw new ArgumentException("Offset/count outside buffer.");
        return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>Half-close local write direction only; buffered bytes flush, partial block tail-flushes, END is sent/retransmitted; Read stays open.</summary>
    public void CompleteWriting()
    {
        ThrowIfDisposed();
        if (Interlocked.Exchange(ref _writeCompleted, 1) != 0) return;
        _writeQueue.CompleteWriting();
        _session.SignalSend();
    }

    public Task CompleteWritingAsync(CancellationToken cancellationToken = default)
    {
        return CompleteWritingCoreAsync(cancellationToken);
    }

    private async Task CompleteWritingCoreAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        CompleteWriting();
        await _session.WaitForLocalEndAnnouncedAsync(cancellationToken).ConfigureAwait(false);
    }

    protected override void Dispose(bool disposing)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        Volatile.Write(ref _disposed, 1);
        if (disposing) _session.Dispose();
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { await _session.DisposeAsync().ConfigureAwait(false); }
        finally { GC.SuppressFinalize(this); }
    }
}

/// <summary>
/// Full-duplex StreamCore session. One receive thread, one paced send thread, fixed-cadence report and warm-up timers.
/// Reports are built on a 5 ms System.Threading.Timer (no busy-wait); send/receive engines are single-writer under a gate.
/// </summary>
public sealed class StreamCoreDuplexSession : IAsyncDisposable, IDisposable
{
    private readonly ProtocolConfig _cfg;
    private readonly StreamCoreSessionContext _context;
    private readonly IStreamCoreDatagramTransport _transport;
    private readonly bool _ownsTransport;
    private readonly ByteRingBuffer _writeQueue;
    private readonly ByteRingBuffer _readQueue;
    private readonly StreamCoreStream _stream;
    private readonly IRateController _controller;
    private readonly StreamSender _sender;
    private readonly StreamReceiver _receiver;
    private readonly object _gate = new();
    private readonly object _disposeLock = new();
    // Opt-in session-summary diagnostics (LINGRAN_STREAMCORE_DIAG_SESSION_STATS=1); default off, no output.
    private static readonly bool DiagnosticSessionStats = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_SESSION_STATS") == "1";

    internal static string? FormatDiagnosticSessionStats(StreamCoreSessionStats stats, bool enabled)
        => enabled ? "STREAMCORE_SESSION_STATS " + JsonSerializer.Serialize(stats) : null;
    private readonly CancellationTokenSource _cts = new();
    private readonly SendWaiter _sendSignal = new();
    private readonly Thread _receiveThread;
    private readonly Thread _sendThread;
    private readonly Timer? _reportTimer;
    private readonly Timer? _warmupTimer;
    private readonly long _startTicks;
    private long _diagLastSendUs = -1, _diagLastRecvUs = -1, _diagLastWriteUs = -1, _diagLastReadUs = -1;
    private long _diagLastWriteBucket = -1, _diagLastReadBucket = -1, _diagLastRecvBucket = -1;
    private long _diagAppWritten, _diagAppRead;
    private string _diagLastReason = "";
    private static int s_nextDiagSessionId;
    private readonly int _diagSessionId = Interlocked.Increment(ref s_nextDiagSessionId);
    private byte[] _recvBuffer;
    private byte[] _sendBuffer;
    private byte[] _pendingReport;
    private byte[] _sendReportBuffer;
    private readonly byte[] _keepAliveBuffer = new byte[StreamCoreWire.HeaderBytes];
    private readonly List<OutgoingPacket> _batch = new();
    private readonly List<int> _sendLengths = new();
    private readonly LinuxUdpBatchSocket? _batchIo;
    private readonly SocketDatagramTransport? _batchSocketTransport;
    // Diagnostic override LINGRAN_STREAMCORE_DIAG_BATCH_SIZE (1..64, default 32) for receive-batch sweeps.
    private static readonly int SharedReceiveBatchSize = ParseDiagnosticBatchSize();
    private readonly StreamCoreInboundDatagram[] _inboundScratch = new StreamCoreInboundDatagram[SharedReceiveBatchSize];

    private static int ParseDiagnosticBatchSize()
    {
        string? raw = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_BATCH_SIZE");
        return int.TryParse(raw, out int size) ? Math.Clamp(size, 1, 64) : 32;
    }
    private static volatile bool _forceSharedReceiveFastPathForTests;
    private long _batchReceiveCalls, _batchReceiveEmptyCalls, _batchReceivePackets;
    private int _batchReceiveMaxBatch;
    private readonly ReportAuthentication _reportAuth = new();
    private bool _reportsBlockedUntilAuthentication;
    private int _pendingReportLength;
    private bool _reportPending;
    private long _lastReportBuildUs;
    private bool _keepAlivePending;
    private int _pendingWarmupPackets;
    private uint _keepAliveSeq;
    private readonly ulong _v3Tag;
    private int _peerSupportsV3;
    private int _v3AnnouncementsRemaining;
    private long _lastV3AnnounceUs;
    private long _v3PacketsSent;
    private long _v3PacketsReceived;
    private int _stopping;
    private Task? _disposeTask;
    private long _datagramsSent, _datagramsReceived, _rejectedVersion, _rejectedForeign, _rejectedWrongDirection;
    private long _reportsSent, _sendErrors, _receiveErrors, _invalidPackets, _warmupPacketsSent, _keepAlivePacketsSent, _keepAlivePacketsReceived, _handshakeIgnored;

    public StreamCoreDuplexSession(Socket connectedSocket, StreamCoreSessionContext context, ProtocolConfig? config = null, bool leaveOpen = false)
        : this(new SocketDatagramTransport(connectedSocket ?? throw new ArgumentNullException(nameof(connectedSocket)), leaveOpen), context, config, leaveTransportOpen: leaveOpen)
    {
        if (connectedSocket.SocketType != SocketType.Dgram || !connectedSocket.Connected)
            throw new ArgumentException("A connected UDP socket is required; use the transport constructor for shared listeners.", nameof(connectedSocket));
    }

    internal StreamCoreDuplexSession(Socket connectedSocket, StreamCoreSessionContext context, ProtocolConfig? config,
        bool leaveOpen, bool requireReportAuthentication)
        : this(new SocketDatagramTransport(connectedSocket ?? throw new ArgumentNullException(nameof(connectedSocket)), leaveOpen),
            context, config, leaveOpen, requireReportAuthentication)
    {
        if (connectedSocket.SocketType != SocketType.Dgram || !connectedSocket.Connected)
            throw new ArgumentException("A connected UDP socket is required; use the transport constructor for shared listeners.", nameof(connectedSocket));
    }

    public StreamCoreDuplexSession(IStreamCoreDatagramTransport transport, StreamCoreSessionContext context, ProtocolConfig? config = null, bool leaveTransportOpen = false)
        : this(transport, context, config, leaveTransportOpen, requireReportAuthentication: false)
    {
    }

    /// <summary>When <paramref name="requireReportAuthentication"/> is true no REPORT is built or sent until
    /// <see cref="EnableReportAuthentication"/> installs the post-TLS key. Used by the TLS/TS1Q security layer so
    /// bootstrap reports never race the local key transition.</summary>
    internal StreamCoreDuplexSession(IStreamCoreDatagramTransport transport, StreamCoreSessionContext context, ProtocolConfig? config,
        bool leaveTransportOpen, bool requireReportAuthentication)
    {
        ArgumentNullException.ThrowIfNull(transport);
        context.Validate();
        _cfg = config ?? new ProtocolConfig();
        _cfg.Validate();
        if (transport is IStreamCoreFairRateRequiredTransport)
            StreamCoreFairRatePolicy.EnsureFairCapacity(_cfg);
        _context = context;
        _reportsBlockedUntilAuthentication = requireReportAuthentication;
        _v3Tag = StreamCoreWire.DeriveSessionTag(context.SessionId);
        _v3AnnouncementsRemaining = _cfg.EnableWireV3 && _v3Tag != 0 ? 8 : 0;
        _transport = transport;
        _ownsTransport = !leaveTransportOpen;
        _writeQueue = new ByteRingBuffer(_cfg.MaxSendBufferBytes);
        _readQueue = new ByteRingBuffer(_cfg.MaxReceiveBufferBytes);
        _controller = RateControllerFactory.Create(_cfg);
        _sender = new StreamSender(_cfg, _writeQueue, _controller, context, _reportAuth);
        _receiver = new StreamReceiver(_cfg, _readQueue, context);
        _stream = new StreamCoreStream(this, _writeQueue, _readQueue);
        _recvBuffer = new byte[Math.Max(2048, _cfg.PacketWireBytes + StreamCoreWire.ReportFixedBytes + StreamCoreWire.MaxReportEntries * StreamCoreWire.ReportEntryBytes + 64)];
        if (_cfg.EnableLinuxBatchIo && _transport is SocketDatagramTransport socketTransport && !socketTransport.LeaveOpen)
        {
            int maxBatch = Math.Clamp(_cfg.BurstPackets + 2, 8, 256);
            int reportSlotBytes = Math.Max(2048, _cfg.PacketWireBytes + StreamCoreWire.ReportFixedBytes + StreamCoreWire.MaxReportEntries * StreamCoreWire.ReportEntryBytes + 64);
            // Send slots must hold both full data packets and the largest diagnostic report (reports can be
            // larger than a data packet for small-symbol test configurations).
            _batchIo = socketTransport.TryCreateBatchIo(maxBatch, reportSlotBytes, reportSlotBytes, _cfg.EnableLinuxUdpOffload);
            if (_batchIo is not null) _batchSocketTransport = socketTransport;
        }
        // The Linux batch path writes each wire packet straight into its native send slot; only the managed
        // per-datagram path needs the contiguous managed staging buffer.
        _sendBuffer = _batchIo is null ? new byte[_cfg.BurstPackets * _cfg.PacketWireBytes] : Array.Empty<byte>();
        _pendingReport = new byte[StreamCoreWire.ReportLength(_cfg.MaxReportEntries) + StreamCoreWire.ReportAuthTagBytes];
        _sendReportBuffer = new byte[_pendingReport.Length];
        _startTicks = Stopwatch.GetTimestamp();
        _lastReportBuildUs = NowUs();
        _reportTimer = new Timer(static state => ((StreamCoreDuplexSession)state!).OnReportTimer(), this, _cfg.ReportIntervalMs, _cfg.ReportIntervalMs);
        if (_cfg.KeepAliveIntervalMs > 0 && _cfg.WarmupDurationMs > 0)
            _warmupTimer = new Timer(static state => ((StreamCoreDuplexSession)state!).OnWarmupTimer(), this, _cfg.KeepAliveIntervalMs, _cfg.KeepAliveIntervalMs);
        _receiveThread = new Thread(ReceiveLoop) { IsBackground = true, Name = "StreamCore-receive" };
        _sendThread = new Thread(SendLoop) { IsBackground = true, Name = "StreamCore-send" };
        _receiveThread.Start();
        _sendThread.Start();
        if (StreamCoreDiagnostics.TimelineEnabled)
        {
            StreamCoreDiagnostics.Emit("session_start", TimelineRole, NowUs(), ("sid", _diagSessionId),
                ("burstPackets", _cfg.BurstPackets), ("prequeuePackets", _cfg.PrequeuePackets),
                ("maxSendBuffer", _cfg.MaxSendBufferBytes), ("flowWindow", _cfg.FlowWindowBytes),
                ("flowWindowMin", _cfg.FlowWindowMinBytes), ("flowWindowRttFactor", _cfg.FlowWindowRttFactor),
                ("initialRateMbps", _cfg.InitialRateMbps), ("reportIntervalMs", _cfg.ReportIntervalMs),
                ("loopDrivenReports", _cfg.LoopDrivenReports), ("ioMode", _cfg.EnableLinuxBatchIo ? "batch" : "managed"));
        }
    }

    public StreamCoreStream Stream => _stream;
    public StreamCoreSessionId SessionId => _context.SessionId;
    public StreamCoreRole LocalRole => _context.LocalRole;
    public ProtocolConfig Config => _cfg;
    public StreamCoreSessionContext Context => _context;

    internal void SignalSend()
    {
        if (Volatile.Read(ref _stopping) == 0) _sendSignal.Set();
    }

    /// <summary>Waits until the local sender has sealed any buffered tail and queued the END announcement; this is local completion, not peer acknowledgement.</summary>
    internal async Task WaitForLocalEndAnnouncedAsync(CancellationToken cancellationToken)
    {
        while (!_sender.EndAnnounced)
        {
            if (Volatile.Read(ref _stopping) != 0) throw new ObjectDisposedException(nameof(StreamCoreDuplexSession));
            cancellationToken.ThrowIfCancellationRequested();
            await Task.Delay(1, cancellationToken).ConfigureAwait(false);
        }
    }

    internal void NotifyReceiveConsumed()
    {
        if (Volatile.Read(ref _stopping) != 0) return;
        lock (_gate)
        {
            if (_stopping != 0) return;
            _receiver.RetryDeliver();
        }
        SignalSend();
    }

    private long NowUs() => (long)((Stopwatch.GetTimestamp() - _startTicks) * (1_000_000.0 / Stopwatch.Frequency));

    private string TimelineRole => _context.LocalRole == StreamCoreRole.Initiator ? "client" : "server";

    private static bool DiagTrySample(long nowUs, ref long lastUs)
    {
        long intervalUs = nowUs < 1_500_000 ? 10_000 : 250_000;
        if (lastUs >= 0 && nowUs - lastUs < intervalUs) return false;
        lastUs = nowUs;
        return true;
    }

    internal void DiagAppWrite(int bytes)
    {
        long total = Interlocked.Add(ref _diagAppWritten, bytes);
        if (!StreamCoreDiagnostics.TimelineEnabled) return;
        long now = NowUs();
        if (StreamCoreDiagnostics.VerboseEnabled)
        {
            if (!DiagTrySample(now, ref _diagLastWriteUs)) return;
        }
        else
        {
            long bucket = total >> 20;
            if (bucket == _diagLastWriteBucket) return;
            _diagLastWriteBucket = bucket;
        }
        StreamCoreDiagnostics.Emit("app_write", TimelineRole, now, ("sid", _diagSessionId),
            ("bytes", bytes), ("totalWritten", total), ("writeQueueAvailable", _writeQueue.Available),
            ("receiverDeliveredAppBytes", _receiver.DeliveredAppBytes));
    }

    internal void DiagAppRead(int bytes)
    {
        long total = Interlocked.Add(ref _diagAppRead, bytes);
        if (!StreamCoreDiagnostics.TimelineEnabled) return;
        long now = NowUs();
        if (StreamCoreDiagnostics.VerboseEnabled)
        {
            if (!DiagTrySample(now, ref _diagLastReadUs)) return;
        }
        else
        {
            long bucket = total >> 20;
            if (bucket == _diagLastReadBucket) return;
            _diagLastReadBucket = bucket;
        }
        StreamCoreDiagnostics.Emit("app_read", TimelineRole, now, ("sid", _diagSessionId),
            ("bytes", bytes), ("totalRead", total), ("readQueueAvailable", _readQueue.Available),
            ("receiverDeliveredAppBytes", _receiver.DeliveredAppBytes));
    }

    private void CaptureDiagSendLocked(long nowUs, int packetCount, int reportLength, bool keepAlive, bool sendV3)
    {
        string reason = _controller is FateRateController fate ? fate.LastTransitionReason : _controller.State.ToString();
        bool forced = !string.Equals(reason, _diagLastReason, StringComparison.Ordinal);
        if (!forced && !StreamCoreDiagnostics.VerboseEnabled) return;
        if (!forced && !DiagTrySample(nowUs, ref _diagLastSendUs)) return;
        int data = 0, parity = 0, repairData = 0, end = 0;
        foreach (OutgoingPacket packet in _batch)
        {
            switch (packet.Kind)
            {
                case StreamCorePacketKind.Data: data++; break;
                case StreamCorePacketKind.Parity: parity++; break;
                case StreamCorePacketKind.RepairData: repairData++; break;
                case StreamCorePacketKind.End: end++; break;
            }
        }
        _diagLastSendUs = nowUs;
        _diagLastReason = reason;
        StreamCoreDiagnostics.Emit(forced ? "state" : "send", TimelineRole, nowUs, ("sid", _diagSessionId),
            ("packets", packetCount), ("data", data), ("parity", parity), ("repairData", repairData), ("end", end),
            ("reportBytes", reportLength), ("keepAlive", keepAlive), ("sendV3", sendV3),
            ("pacingMbps", Math.Round(_controller.PacingRateBps / 1e6, 3)),
            ("state", _controller.State.ToString()), ("reason", reason),
            ("srttMs", Math.Round(_controller.SrttMs, 2)),
            ("baseRows", _sender.CurrentBaseParityRows), ("lossEwma", Math.Round(_sender.AdaptiveLossEwma, 4)),
            ("extraRepairSent", _sender.ExtraRepairRowsSent), ("harqSent", _sender.HarqRepairPacketsSent),
            ("repairQueue", _sender.RepairQueueCount), ("sealed", _sender.SealedBlocks),
            ("generatedBytes", _sender.GeneratedAppBytes), ("writeQueueAvailable", _writeQueue.Available),
            ("flowBlocked", _sender.FlowWindowBlockedCount));
    }

    private void CaptureDiagRecvLocked(long nowUs, bool isReport)
    {
        if (!StreamCoreDiagnostics.TimelineEnabled) return;
        if (StreamCoreDiagnostics.VerboseEnabled)
        {
            if (!DiagTrySample(nowUs, ref _diagLastRecvUs)) return;
        }
        else
        {
            long bucket = _receiver.ReceivedPackets >> 9;
            if (bucket == _diagLastRecvBucket) return;
            _diagLastRecvBucket = bucket;
        }
        StreamCoreDiagnostics.Emit("recv", TimelineRole, nowUs, ("sid", _diagSessionId),
            ("isReport", isReport), ("receivedPackets", _receiver.ReceivedPackets),
            ("deliveredAppBytes", _receiver.DeliveredAppBytes), ("deliveredBlocks", _receiver.DeliveredBlocks),
            ("recovered", _receiver.BlocksRecoveredWithFec), ("decodeFailures", _receiver.DecodeFailures),
            ("duplicates", _receiver.DuplicatePackets), ("readQueueAvailable", _readQueue.Available),
            ("largestSeq", _receiver.LargestPacketSeq), ("endKnown", _receiver.EndKnown));
    }

    public Task CompleteWritingAsync(CancellationToken cancellationToken = default) => _stream.CompleteWritingAsync(cancellationToken);
    public void CompleteWriting() => _stream.CompleteWriting();

    private void OnReportTimer()
    {
        QueueReportIfDue(force: !_cfg.LoopDrivenReports);
    }

    /// <summary>Builds a fresh report when the configured report interval elapsed. Called from the paced send loop and
    /// the packet receive loops so the 5 ms cadence does not degrade to the ~15.6 ms Windows timer tick.</summary>
    private void QueueReportIfDue(bool force)
    {
        if (Volatile.Read(ref _stopping) != 0) return;
        if (_reportsBlockedUntilAuthentication) return;
        long nowUs = NowUs();
        if (!force && nowUs - _lastReportBuildUs < (long)_cfg.ReportIntervalMs * 1000L) return;
        bool built = false;
        lock (_gate)
        {
            if (_stopping != 0) return;
            if (_reportsBlockedUntilAuthentication) return;
            nowUs = NowUs();
            if (!force && nowUs - _lastReportBuildUs < (long)_cfg.ReportIntervalMs * 1000L) return;
            BuildPendingReportLocked(nowUs);
            built = true;
        }
        if (built) SignalSend();
    }

    private void BuildPendingReportLocked(long nowUs)
    {
        if (_reportsBlockedUntilAuthentication) return;
        byte version = _v3Tag != 0 && Volatile.Read(ref _peerSupportsV3) != 0 ? StreamCoreWire.Version3 : StreamCoreWire.Version;
        _pendingReportLength = _receiver.BuildReport(_pendingReport, version, _v3Tag);
        if (_reportAuth.IsEnabled)
        {
            byte[]? authKey = _reportAuth.KeySnapshot;
            if (authKey is null) throw new InvalidOperationException("Report authentication key disappeared while enabled.");
            ReportAuthentication.SignReport(_pendingReport, _pendingReportLength, authKey);
            _pendingReportLength += StreamCoreWire.ReportAuthTagBytes;
        }
        _reportPending = true;
        _lastReportBuildUs = nowUs;
    }

    /// <summary>Enables HMAC-SHA256 authentication of the REPORT control plane using a 32-byte key. Called by the
    /// TLS 1.3/TS1Q security layer after the authenticated nonce exchange; also usable by engine tests. Resets all
    /// report-derived bootstrap state and discards any pending untagged report so no pre-enable state survives.</summary>
    internal void EnableReportAuthentication(ReadOnlySpan<byte> key)
    {
        if (key.Length != StreamCoreWire.ReportAuthKeyBytes)
            throw new ArgumentException($"Report authentication key must be exactly {StreamCoreWire.ReportAuthKeyBytes} bytes.", nameof(key));
        lock (_gate)
        {
            if (Volatile.Read(ref _stopping) != 0) throw new ObjectDisposedException(nameof(StreamCoreDuplexSession));
            _sender.EnableReportAuthentication(key);
            _reportsBlockedUntilAuthentication = false;
            _reportPending = false;
            _pendingReportLength = 0;
        }
        SignalSend();
    }

    internal bool IsReportAuthenticationEnabled => _reportAuth.IsEnabled;

    private void OnWarmupTimer()
    {
        if (Volatile.Read(ref _stopping) != 0) return;
        double elapsedMs = (Stopwatch.GetTimestamp() - _startTicks) * (1000.0 / Stopwatch.Frequency);
        if (elapsedMs >= _cfg.WarmupDurationMs) return;
        lock (_gate)
        {
            if (_stopping != 0 || _keepAlivePending) return;
            _keepAlivePending = true;
            _pendingWarmupPackets++;
        }
        SignalSend();
    }

    private void SendLoop()
    {
        int loops = 0;
        while (Volatile.Read(ref _stopping) == 0 && !_cts.IsCancellationRequested)
        {
            int packetCount = 0;
            int reportLength = 0;
            int keepAliveLength = 0;
            bool sendV3;
            _sendLengths.Clear();
            lock (_gate)
            {
                if (_stopping != 0) break;
                long nowUs = NowUs();
                sendV3 = _cfg.EnableWireV3 && _v3Tag != 0 && Volatile.Read(ref _peerSupportsV3) != 0;
                byte sendVersion = sendV3 ? StreamCoreWire.Version3 : StreamCoreWire.Version;
                int headerBytes = sendV3 ? StreamCoreWire.CompactHeaderBytes : StreamCoreWire.HeaderBytes;
                if (_cfg.LoopDrivenReports && !_reportsBlockedUntilAuthentication && !_reportPending
                    && nowUs - _lastReportBuildUs >= (long)_cfg.ReportIntervalMs * 1000L)
                    BuildPendingReportLocked(nowUs);
                _batch.Clear();
                int collectMax = _batchIo is null ? _cfg.BurstPackets : Math.Min(_cfg.BurstPackets, _batchIo.MaxBatch - 2);
                _sender.CollectSendBatch(nowUs, collectMax, _batch);
                foreach (OutgoingPacket packet in _batch)
                {
                    int length = headerBytes + packet.PayloadLength;
                    if (_batchIo is not null)
                    {
                        // Batch path: build the wire packet directly in its native send slot (no staging copy).
                        _sender.WritePacket(packet, _batchIo.SendSlot(packetCount, length), sendVersion, _v3Tag);
                    }
                    else
                    {
                        _sender.WritePacket(packet, _sendBuffer.AsSpan(packetCount * _cfg.PacketWireBytes, _cfg.PacketWireBytes), sendVersion, _v3Tag);
                        _sendLengths.Add(length);
                    }
                    packetCount++;
                }
                if (_reportPending)
                {
                    reportLength = _pendingReportLength;
                    _pendingReport.AsSpan(0, reportLength).CopyTo(_sendReportBuffer);
                    _reportPending = false;
                }
                // v3 capability announcement: v2 KeepAlive frames with a reserved sequence value. Old v2 peers accept
                // and ignore them (KeepAlive never validates Seq); new peers switch their send direction to v3. Each
                // side announces independently until it hears the peer, spaced >= 20 ms, and receivers accept both
                // versions forever, so a lost announcement only costs compact framing in one direction.
                bool needAnnounce = _v3Tag != 0 && Volatile.Read(ref _peerSupportsV3) == 0 && _v3AnnouncementsRemaining > 0
                    && (_lastV3AnnounceUs == 0 || nowUs - _lastV3AnnounceUs >= 20_000);
                if (_keepAlivePending || needAnnounce)
                {
                    if (needAnnounce)
                    {
                        _lastV3AnnounceUs = nowUs;
                        _v3AnnouncementsRemaining--;
                        WireFormat.WriteHeader(_keepAliveBuffer, StreamCorePacketKind.KeepAlive, _context, 0, 0, StreamCoreWire.V3AnnounceSequence, 0, 0, 0, 0, 0);
                        keepAliveLength = StreamCoreWire.HeaderBytes;
                        if (_keepAlivePending)
                        {
                            _keepAlivePending = false;
                            if (_pendingWarmupPackets > 0) _pendingWarmupPackets--;
                        }
                    }
                    else
                    {
                        _keepAlivePending = false;
                        WireFormat.WriteHeaderForVersion(_keepAliveBuffer, sendVersion, StreamCorePacketKind.KeepAlive, _context, _v3Tag, 0, 0, ++_keepAliveSeq, 0, 0, 0, 0, 0);
                        keepAliveLength = headerBytes;
                        if (_pendingWarmupPackets > 0) { _pendingWarmupPackets--; _warmupPacketsSent++; }
                        else _keepAlivePacketsSent++;
                    }
                }
                if (StreamCoreDiagnostics.TimelineEnabled)
                    CaptureDiagSendLocked(nowUs, packetCount, reportLength, keepAliveLength > 0, sendV3);
            }
            bool keepAlive = keepAliveLength > 0;
            if (sendV3 && packetCount > 0) Interlocked.Add(ref _v3PacketsSent, packetCount);
            bool any = packetCount > 0 || reportLength > 0 || keepAlive;
            if (any)
            {
                try
                {
                    if (_batchIo is not null)
                    {
                        int slot = packetCount;
                        bool reportIncluded = reportLength > 0;
                        if (reportLength > 0)
                            _sendReportBuffer.AsSpan(0, reportLength).CopyTo(_batchIo.SendSlot(slot++, reportLength));
                        if (keepAlive)
                            _keepAliveBuffer.AsSpan(0, keepAliveLength).CopyTo(_batchIo.SendSlot(slot++, keepAliveLength));
                        int totalSlots = slot;
                        int sentSlots;
                        int sentDatagrams;
                        int sentReports;
                        try
                        {
                            sentSlots = _batchIo.SendBatch(totalSlots, () => Volatile.Read(ref _stopping) != 0);
                            (sentDatagrams, sentReports) = BatchSendAccounting.FromProgress(totalSlots, sentSlots, packetCount, reportIncluded);
                        }
                        catch (BatchSendException ex)
                        {
                            // Account exactly the datagrams handed to the kernel before backpressure timeout,
                            // error or stop abort. Remaining collected slots are treated as dropped (recoverable
                            // through reports/FEC/HARQ) rather than retried after the sender state advanced.
                            (sentDatagrams, sentReports) = BatchSendAccounting.FromProgress(totalSlots, ex.DatagramsSent, packetCount, reportIncluded);
                            Interlocked.Add(ref _datagramsSent, sentDatagrams);
                            if (sentReports != 0) Interlocked.Increment(ref _reportsSent);
                            if (Volatile.Read(ref _stopping) != 0 || ex.Aborted) break;
                            Interlocked.Increment(ref _sendErrors);
                            Thread.Sleep(1);
                            continue;
                        }
                        Interlocked.Add(ref _datagramsSent, sentDatagrams);
                        if (sentReports != 0) Interlocked.Increment(ref _reportsSent);
                    }
                    else
                    {
                        for (int i = 0; i < packetCount; i++)
                        {
                            SendDatagram(_sendBuffer.AsSpan(i * _cfg.PacketWireBytes, _sendLengths[i]));
                            Interlocked.Increment(ref _datagramsSent);
                        }
                        if (reportLength > 0)
                        {
                            SendDatagram(_sendReportBuffer.AsSpan(0, reportLength));
                            Interlocked.Increment(ref _datagramsSent);
                            Interlocked.Increment(ref _reportsSent);
                        }
                        if (keepAlive)
                        {
                            SendDatagram(_keepAliveBuffer.AsSpan(0, keepAliveLength));
                            Interlocked.Increment(ref _datagramsSent);
                        }
                    }
                }
                catch (Exception ex) when (ex is SocketException or ObjectDisposedException or OperationCanceledException or IOException or InvalidOperationException)
                {
                    if (Volatile.Read(ref _stopping) != 0 || _cts.IsCancellationRequested) break;
                    Interlocked.Increment(ref _sendErrors);
                    if (IsTransportClosed()) { FailTransport(ex); break; }
                    Thread.Sleep(1);
                    continue;
                }
                if ((++loops & 63) == 0) Thread.Sleep(0);
                continue;
            }
            int waitUs = 2000;
            bool spinForTokens = false;
            bool pending;
            lock (_gate)
            {
                pending = _sender.HasPendingWork || _writeQueue.Available > 0;
                if (pending)
                {
                    waitUs = 1000;
                    if (_sender.HasPendingWork)
                    {
                        double delayMs = _sender.GetPacingWaitMs(NowUs());
                        if (delayMs > 0)
                        {
                            waitUs = Math.Clamp((int)Math.Ceiling(delayMs * 1000.0), 50, 64_000);
                            // Windows' waitable timer has roughly 1 ms wake overhead at high rates, so sub-750 us
                            // token deficits spin briefly there. Linux uses nanosleep deadlines with sub-millisecond
                            // accuracy, so only tiny deficits spin instead of burning a core for most of each quantum.
                            spinForTokens = waitUs < (OperatingSystem.IsWindows() ? 750 : 50);
                        }
                    }
                }
            }
            if (spinForTokens)
            {
                Thread.SpinWait(32);
                continue;
            }
            _sendSignal.WaitMicroseconds(waitUs);
        }
    }

    private void SendDatagram(ReadOnlySpan<byte> datagram)
    {
        if (_transport is IStreamCoreSyncSendTransport syncTransport)
        {
            syncTransport.Send(datagram);
            return;
        }
        // Transports without a synchronous fast path still avoid a per-datagram GC allocation.
        byte[] rented = ArrayPool<byte>.Shared.Rent(datagram.Length);
        try
        {
            datagram.CopyTo(rented);
            _transport.SendAsync(rented.AsMemory(0, datagram.Length), _cts.Token).GetAwaiter().GetResult();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private bool IsTransportClosed() =>
        _transport is IStreamCoreClosedAwareTransport closed && closed.IsClosed;

    /// <summary>
    /// Terminal carrier failure (peer reset or closed appearance session): wake both loops and fail every pending
    /// stream operation with an IOException. Transient errors on transports without the closed-aware capability keep
    /// their existing retry path, so connected-UDP error bursts do not tear the session down.
    /// </summary>
    private void FailTransport(Exception failure)
    {
        if (Interlocked.CompareExchange(ref _stopping, 1, 0) != 0) return;
        IOException error = failure as IOException ?? new IOException("The StreamCore transport closed.", failure);
        _writeQueue.Abort(error);
        _readQueue.Abort(error);
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        _sendSignal.Set();
    }

    private void ReceiveLoop()
    {
        if (_batchIo is not null)
        {
            ReceiveLoopBatch(_batchIo, _batchSocketTransport!);
            return;
        }
        if (UseSharedReceiveFastPath && _transport is IStreamCoreSyncBatchReceiveTransport batchTransport)
        {
            ReceiveLoopSharedBatches(batchTransport);
            return;
        }
        // Synchronous queued receive is deliberately NOT used on any product path: with it the full product stack
        // dropped from ~83 to ~50 Mbps with ~2.1 s p95 on both A1 Linux and Windows, server CPU fell ~40% and the
        // receive thread stalled in Monitor.Wait. Use ReceiveBlocking only for owned connected sockets, else ReceiveAsync.
        while (Volatile.Read(ref _stopping) == 0 && !_cts.IsCancellationRequested)
        {
            int length;
            try
            {
                if (_transport is SocketDatagramTransport socketTransport && !socketTransport.LeaveOpen)
                {
                    length = socketTransport.ReceiveBlocking(_recvBuffer);
                }
                else
                {
                    length = _transport.ReceiveAsync(_recvBuffer, _cts.Token).GetAwaiter().GetResult();
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException || Volatile.Read(ref _stopping) != 0)
            {
                if (Volatile.Read(ref _stopping) == 0 && ex is not OperationCanceledException && IsTransportClosed())
                {
                    Interlocked.Increment(ref _receiveErrors);
                    FailTransport(ex);
                }
                break;
            }
            catch (Exception ex) when (ex is SocketException or IOException)
            {
                if (Volatile.Read(ref _stopping) != 0) break;
                Interlocked.Increment(ref _receiveErrors);
                if (IsTransportClosed()) { FailTransport(ex); break; }
                Thread.Sleep(1);
                continue;
            }
            catch (Exception)
            {
                if (Volatile.Read(ref _stopping) != 0) break;
                Interlocked.Increment(ref _receiveErrors);
                if (IsTransportClosed()) { FailTransport(new IOException("The StreamCore transport closed.")); break; }
                Thread.Sleep(1);
                continue;
            }
            if (length <= 0) continue;
            Interlocked.Increment(ref _datagramsReceived);
            HandleDatagram(_recvBuffer.AsSpan(0, length));
            if (_cfg.LoopDrivenReports) QueueReportIfDue(force: false);
        }
    }

    /// <summary>Test seam: forces the shared-listener batch receive path for fake transports in engine tests. Production
    /// enablement is the per-session <see cref="ProtocolConfig.EnableSharedBatchReceive"/> flag plus the transport
    /// interface check in ReceiveLoop.</summary>
    internal static bool EnableSharedReceiveFastPathForTests
    {
        get => _forceSharedReceiveFastPathForTests;
        set => _forceSharedReceiveFastPathForTests = value;
    }

    private bool UseSharedReceiveFastPath => _forceSharedReceiveFastPathForTests || _cfg.EnableSharedBatchReceive;

    private void UpdateMaxBatchReceived(int count)
    {
        int current = Volatile.Read(ref _batchReceiveMaxBatch);
        while (count > current)
        {
            int seen = Interlocked.CompareExchange(ref _batchReceiveMaxBatch, count, current);
            if (seen == current) break;
            current = seen;
        }
    }

    /// <summary>Shared-listener batch receive path: one synchronous wait drains up to 32 queued datagrams as pooled-buffer
    /// leases (no copy into _recvBuffer, no per-datagram async wait). Dispatch of the whole batch takes the session
    /// gate and timestamp once; each lease is released back to the carrier after dispatch. A single Monitor.Wait per
    /// empty queue avoids the per-packet PulseAll/futex wakeup stall measured with the old synchronous single-packet
    /// receive path (A1 Linux and Windows product A dropped ~83->50 Mbps with p95 ~2.1 s).</summary>
    private void ReceiveLoopSharedBatches(IStreamCoreSyncBatchReceiveTransport transport)
    {
        while (Volatile.Read(ref _stopping) == 0 && !_cts.IsCancellationRequested)
        {
            int count;
            Interlocked.Increment(ref _batchReceiveCalls);
            try { count = transport.ReceiveBatch(_inboundScratch, _cts.Token); }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException || Volatile.Read(ref _stopping) != 0)
            {
                // A closed-aware carrier can wake a blocked batch receive with cancellation/disposal when its peer
                // resets or its own lifetime ends. Tear the session down instead of silently leaving streams pending.
                if (Volatile.Read(ref _stopping) == 0 && IsTransportClosed())
                {
                    Interlocked.Increment(ref _receiveErrors);
                    FailTransport(ex);
                }
                break;
            }
            catch (Exception ex) when (ex is SocketException or IOException)
            {
                if (Volatile.Read(ref _stopping) != 0) break;
                Interlocked.Increment(ref _receiveErrors);
                if (IsTransportClosed()) { FailTransport(ex); break; }
                Thread.Sleep(1);
                continue;
            }
            catch (Exception)
            {
                if (Volatile.Read(ref _stopping) != 0) break;
                Interlocked.Increment(ref _receiveErrors);
                if (IsTransportClosed()) { FailTransport(new IOException("The StreamCore transport closed.")); break; }
                Thread.Sleep(1);
                continue;
            }
            if (count <= 0) { Interlocked.Increment(ref _batchReceiveEmptyCalls); continue; }
            Interlocked.Add(ref _batchReceivePackets, count);
            UpdateMaxBatchReceived(count);
            try
            {
                bool signal = false;
                lock (_gate)
                {
                    if (Volatile.Read(ref _stopping) == 0)
                    {
                        long nowUs = NowUs();
                        for (int i = 0; i < count; i++)
                        {
                            StreamCoreInboundDatagram lease = _inboundScratch[i];
                            _inboundScratch[i] = default;
                            try
                            {
                                if (lease.Length <= 0) continue;
                                ReadOnlySpan<byte> datagram = lease.Span;
                                bool dispatch = TryPrepareDatagram(datagram, out PacketHeader header, out bool isReport, out bool packetSignal);
                                signal |= packetSignal;
                                if (!dispatch) continue;
                                Interlocked.Increment(ref _datagramsReceived);
                                DispatchLocked(datagram, header, isReport, nowUs);
                                if (isReport || header.Kind == StreamCorePacketKind.End) signal = true;
                            }
                            finally
                            {
                                // The lease is only needed for this datagram: return it to the pool as soon as its
                                // synchronous dispatch (which copies payloads/HMAC-verifies) returns, never after the
                                // whole batch or on a later wakeup.
                                transport.Release(lease);
                            }
                        }
                    }
                }
                if (signal) SignalSend();
            }
            finally
            {
                // Only leases left over after an abort/exception (stopping or dispatch failure) reach this loop.
                for (int i = 0; i < count; i++)
                {
                    StreamCoreInboundDatagram lease = _inboundScratch[i];
                    _inboundScratch[i] = default;
                    if (lease.Buffer is not null || lease.Length > 0) transport.Release(lease);
                }
            }
            if (_cfg.LoopDrivenReports) QueueReportIfDue(force: false);
        }
    }

    private void ReceiveLoopBatch(LinuxUdpBatchSocket batchIo, SocketDatagramTransport socketTransport)
    {
        while (Volatile.Read(ref _stopping) == 0 && !_cts.IsCancellationRequested)
        {
            int received;
            try { received = batchIo.ReceiveBatch(batchIo.MaxReceiveBatch); }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException || Volatile.Read(ref _stopping) != 0) { break; }
            catch (Exception ex) when (ex is SocketException or IOException)
            {
                if (Volatile.Read(ref _stopping) != 0) break;
                Interlocked.Increment(ref _receiveErrors);
                Thread.Sleep(1);
                continue;
            }
            catch (Exception)
            {
                if (Volatile.Read(ref _stopping) != 0) break;
                Interlocked.Increment(ref _receiveErrors);
                Thread.Sleep(1);
                continue;
            }
            if (received > 0)
            {
                for (int i = 0; i < received; i++)
                {
                    if (batchIo.ReceivedTruncated(i))
                    {
                        Interlocked.Increment(ref _receiveErrors);
                        continue;
                    }
                    int segments = batchIo.ReceivedSegmentCount(i);
                    for (int segment = 0; segment < segments; segment++)
                    {
                        ReadOnlySpan<byte> datagram = batchIo.ReceivedSegmentSpan(i, segment, out int length);
                        if (length <= 0) continue;
                        Interlocked.Increment(ref _datagramsReceived);
                        HandleDatagram(datagram);
                    }
                }
                continue;
            }
            if (_cfg.LoopDrivenReports) QueueReportIfDue(force: false);
            // recvmmsg is non-blocking; wait for readability without a busy spin and wake promptly on disposal.
            try
            {
                if (!socketTransport.PollRead(1000)) Thread.Sleep(0);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException || Volatile.Read(ref _stopping) != 0) { break; }
            catch (Exception ex) when (ex is SocketException or IOException)
            {
                if (Volatile.Read(ref _stopping) != 0) break;
                Interlocked.Increment(ref _receiveErrors);
                Thread.Sleep(1);
            }
            catch (Exception)
            {
                if (Volatile.Read(ref _stopping) != 0) break;
                Interlocked.Increment(ref _receiveErrors);
                Thread.Sleep(1);
            }
        }
    }

    private void HandleDatagram(ReadOnlySpan<byte> datagram)
    {
        bool dispatch = TryPrepareDatagram(datagram, out PacketHeader header, out bool isReport, out bool signal);
        if (!dispatch)
        {
            if (signal) SignalSend();
            return;
        }
        lock (_gate)
        {
            if (_stopping != 0) return;
            DispatchLocked(datagram, header, isReport, NowUs());
        }
        if (isReport || header.Kind == StreamCorePacketKind.End) SignalSend();
    }

    /// <summary>Validates one datagram outside the session gate. Returns true when it must be dispatched under the gate;
    /// otherwise it was dropped/ignored/counted as keepalive, with <paramref name="signal"/> set when the send loop must
    /// be poked (v2 v3-capability announcement). Shared by the per-datagram and batch receive paths so both enforce the
    /// exact same v2/v3 tag, direction, kind and length rules.</summary>
    private bool TryPrepareDatagram(ReadOnlySpan<byte> datagram, out PacketHeader header, out bool isReport, out bool signal)
    {
        header = default;
        isReport = false;
        signal = false;
        if (datagram.Length < StreamCoreWire.CompactHeaderBytes) { Interlocked.Increment(ref _invalidPackets); return false; }
        if (datagram[0] != (byte)'T' || datagram[1] != (byte)'S') { Interlocked.Increment(ref _invalidPackets); return false; }
        byte version = datagram[2];
        if (version != StreamCoreWire.Version && version != StreamCoreWire.Version3) { Interlocked.Increment(ref _rejectedVersion); return false; }
        if (version == StreamCoreWire.Version && datagram.Length < StreamCoreWire.HeaderBytes) { Interlocked.Increment(ref _invalidPackets); return false; }
        if (!WireFormat.TryParseHeader(datagram, out header)) { Interlocked.Increment(ref _invalidPackets); return false; }
        if (header.Kind is StreamCorePacketKind.Hello or StreamCorePacketKind.Retry or StreamCorePacketKind.Accept)
        {
            Interlocked.Increment(ref _handshakeIgnored);
            return false;
        }
        if (header.Version == StreamCoreWire.Version3)
        {
            if (_v3Tag == 0 || header.SessionTag != _v3Tag) { Interlocked.Increment(ref _rejectedForeign); return false; }
            // v3 has no direction byte: the remote-endpoint + derived-tag session binding supplies the peer role.
            header.Direction = _context.PeerRole;
            Interlocked.Increment(ref _v3PacketsReceived);
            // Receiving any valid v3 frame proves the peer speaks v3; switch our send direction without waiting for
            // its announcement (which may have been lost or queued behind data).
            if (_cfg.EnableWireV3)
            {
                Volatile.Write(ref _peerSupportsV3, 1);
                Interlocked.Exchange(ref _v3AnnouncementsRemaining, 0);
            }
        }
        else
        {
            if (header.SessionId != _context.SessionId) { Interlocked.Increment(ref _rejectedForeign); return false; }
            if (header.Direction != _context.PeerRole) { Interlocked.Increment(ref _rejectedWrongDirection); return false; }
        }
        if (header.Kind == StreamCorePacketKind.KeepAlive)
        {
            if (header.PayloadLength != 0 || header.Flags != 0 || header.BlockId != 0 || header.Aux != 0 || header.Index != 0 || header.DataCount != 0 || header.BaseParityRows != 0)
            {
                Interlocked.Increment(ref _invalidPackets);
                return false;
            }
            if (header.Version == StreamCoreWire.Version && header.Seq == StreamCoreWire.V3AnnounceSequence && _v3Tag != 0 && _cfg.EnableWireV3)
            {
                Volatile.Write(ref _peerSupportsV3, 1);
                Interlocked.Exchange(ref _v3AnnouncementsRemaining, 0);
                signal = true;
            }
            Interlocked.Increment(ref _keepAlivePacketsReceived);
            return false;
        }
        isReport = header.Kind == StreamCorePacketKind.Report;
        return true;
    }

    private void DispatchLocked(ReadOnlySpan<byte> datagram, in PacketHeader header, bool isReport, long nowUs)
    {
        if (isReport) _sender.ProcessReport(nowUs, datagram);
        else _receiver.OnPacket(datagram, header, nowUs);
        if (StreamCoreDiagnostics.TimelineEnabled) CaptureDiagRecvLocked(nowUs, isReport);
    }

    public StreamCoreSessionStats GetStats()
    {
        lock (_gate)
        {
            return new StreamCoreSessionStats
            {
                AppBytesSent = _sender.GeneratedAppBytes,
                AppBytesReceived = _receiver.DeliveredAppBytes,
                DatagramsSent = Interlocked.Read(ref _datagramsSent),
                DatagramsReceived = Interlocked.Read(ref _datagramsReceived),
                ReportsBuilt = _receiver.ReportsBuilt,
                ReportsReceived = _sender.ReportsReceived,
                InvalidReports = _sender.InvalidReports,
                ReplayReports = _sender.ReplayReports,
                RejectedForeignPackets = Interlocked.Read(ref _rejectedForeign) + _receiver.RejectedForeignPackets,
                RejectedWrongDirection = Interlocked.Read(ref _rejectedWrongDirection) + _receiver.RejectedWrongDirection,
                RejectedVersion = Interlocked.Read(ref _rejectedVersion),
                RepairBytesQueued = _sender.RepairBytesQueued,
                RepairBytesRateLimited = _sender.RepairBytesRateLimited,
                RepairBytesReportLimited = _sender.RepairBytesReportLimited,
                RepairQueueDropped = _sender.RepairQueueDropped,
                RepairQueueCount = _sender.RepairQueueCount,
                RepairQueueBytes = _sender.RepairQueueBytes,
                RepairQueueHighWatermarkBytes = _sender.RepairQueueHighWatermarkBytes,
                BlocksSent = _sender.BlocksSealed,
                BlocksReceived = _receiver.DeliveredBlocks,
                BlocksRecoveredWithFec = _receiver.BlocksRecoveredWithFec,
                BlocksCompletedDirect = _receiver.BlocksCompletedDirect,
                DecodeFailures = _receiver.DecodeFailures,
                HarqRedundantRepairs = _receiver.HarqRedundantRepairs,
                ExtraRepairRowsSent = _sender.ExtraRepairRowsSent,
                HarqRepairPacketsSent = _sender.HarqRepairPacketsSent,
                DuplicatePackets = _receiver.DuplicatePackets,
                InvalidPackets = _receiver.InvalidPackets + Interlocked.Read(ref _invalidPackets),
                WindowEvictions = _receiver.WindowEvictions,
                EndAnnounced = _sender.EndAnnounced,
                PeerEndAcknowledged = _sender.PeerEndAcknowledged,
                EndReceived = _receiver.EndKnown,
                // Outbound is fully delivered once our END is acknowledged; inbound is fully delivered once the peer's
                // END is known and every receive block through the END boundary has been delivered to the byte stream.
                IsFullyDelivered = _sender.IsFullyDelivered || (_receiver.EndKnown && _receiver.EndAcknowledged),
                WarmupPacketsSent = _warmupPacketsSent,
                WarmupPacketsReceived = Interlocked.Read(ref _keepAlivePacketsReceived),
                KeepAlivePacketsSent = _keepAlivePacketsSent,
                KeepAlivePacketsReceived = Interlocked.Read(ref _keepAlivePacketsReceived),
                SendErrors = Interlocked.Read(ref _sendErrors),
                ReceiveErrors = Interlocked.Read(ref _receiveErrors),
                HandshakePacketsIgnored = Interlocked.Read(ref _handshakeIgnored),
                PacingRateMbps = _controller.PacingRateBps / 1_000_000.0,
                RttP50Ms = _sender.RttPercentileMs(0.5),
                ControlState = _controller.State.ToString(),
                ControlReason = _controller switch
                {
                    FateRateController fate => fate.LastTransitionReason,
                    BbrRateController bbr => bbr.LastTransitionReason,
                    _ => "fixed",
                },
                ControlDeliveredMaxMbps = _controller switch
                {
                    FateRateController fate => fate.DeliveredRateMaxBps / 1_000_000.0,
                    BrutalRateController brutal => brutal.DeliveredRateMaxBps / 1_000_000.0,
                    BbrRateController bbr => bbr.DeliveredRateMaxBps / 1_000_000.0,
                    _ => 0,
                },
                ControlSrttMs = _controller.SrttMs,
                ControlMinSrttMs = _controller switch
                {
                    BbrRateController bbr => bbr.MinSrttUs / 1000.0,
                    _ => 0,
                },
                ControlLossEwma = _controller is BbrRateController bbr2 ? bbr2.LossEwma : 0,
                ControlLossBaseline = _controller is BbrRateController bbr3 ? bbr3.LossBaseline : 0,
                ControlLossFactor = _controller is FateRateController fateLoss ? fateLoss.LossFactor : _controller is BbrRateController bbrLoss ? bbrLoss.LossFactor : 1.0,
                ControlLowLoss = _controller is FateRateController fateLow ? fateLow.LowLoss : 0,
                ControlHighLoss = _controller is FateRateController fateHigh ? fateHigh.HighLoss : 0,
                ControlCongested = _controller is FateRateController fateCong ? fateCong.Congested : false,
                ControlCongestionEvents = _controller is BbrRateController bbr4 ? bbr4.CongestionEvents : 0,
                ControlProbes = _controller switch
                {
                    FateRateController fate => fate.ProbeCount,
                    BbrRateController bbr => bbr.ProbeCount,
                    _ => 0,
                },
                CurrentBaseParityRows = _sender.CurrentBaseParityRows,
                BlocksSealedWithZeroParity = _sender.BlocksSealedWithZeroParity,
                BlocksSealedPartial = _sender.BlocksSealedPartial,
                AdaptiveLossEwma = _sender.AdaptiveLossEwma,
                ExtraRepairPacketsReceived = _receiver.ExtraRepairPacketsReceived,
                HarqRepairPacketsReceived = _receiver.HarqRepairPacketsReceived,
                IoMode = _batchIo is null ? "managed" : "linux-sendmmsg-recvmmsg",
                BatchSendmmsgCalls = _batchIo?.SendmmsgCalls ?? 0,
                BatchRecvmmsgCalls = _batchIo?.RecvmmsgCalls ?? 0,
                BatchPartialSends = _batchIo?.PartialSends ?? 0,
                BatchGsoEnabled = _batchIo?.GsoEnabled ?? false,
                BatchGroEnabled = _batchIo?.GroEnabled ?? false,
                BatchGsoSendmsgCalls = _batchIo?.GsoSendmsgCalls ?? 0,
                BatchGroDatagrams = _batchIo?.GroDatagrams ?? 0,
                PlanCacheHits = _receiver.PlanCacheHits,
                PlanCacheMisses = _receiver.PlanCacheMisses,
                PlanCacheCount = _receiver.PlanCacheCount,
                ReportAuthenticationEnabled = _reportAuth.IsEnabled,
                ReportAuthenticationFailures = _sender.ReportAuthenticationFailures,
                ReportAuthenticationPreKeyRejections = _sender.ReportAuthenticationPreKeyRejections,
                PeerSupportsWireV3 = Volatile.Read(ref _peerSupportsV3) != 0,
                BatchReceiveCalls = Interlocked.Read(ref _batchReceiveCalls),
                BatchReceiveEmptyCalls = Interlocked.Read(ref _batchReceiveEmptyCalls),
                BatchReceivePackets = Interlocked.Read(ref _batchReceivePackets),
                BatchReceiveMaxBatch = Volatile.Read(ref _batchReceiveMaxBatch),
                V3PacketsSent = Interlocked.Read(ref _v3PacketsSent),
                V3PacketsReceived = Interlocked.Read(ref _v3PacketsReceived),
            };
        }
    }

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

    public ValueTask DisposeAsync()
    {
        Task task;
        lock (_disposeLock)
        {
            _disposeTask ??= CloseCoreAsync();
            task = _disposeTask;
        }
        return new ValueTask(task);
    }

    private async Task CloseCoreAsync()
    {
        var disposed = new ObjectDisposedException(nameof(StreamCoreDuplexSession));
        _stream.MarkDisposed();
        // Complete pending application Read/Write waiters immediately with ObjectDisposedException, even before
        // graceful outbound draining and regardless of whether a later bounded thread Join times out. AbortWaiters
        // only pulses waiters and records the disposed marker; it never clears storage or marks the data path aborted
        // while a live engine loop might still use this ring.
        _writeQueue.AbortWaiters(disposed);
        _readQueue.AbortWaiters(disposed);
        try
        {
            _writeQueue.CompleteWriting();
            SignalSend();
            long deadline = Stopwatch.GetTimestamp() + (long)(_cfg.CloseTimeoutMs * (Stopwatch.Frequency / 1000.0));
            while (!_sender.IsFullyDelivered && Volatile.Read(ref _stopping) == 0 && Stopwatch.GetTimestamp() < deadline)
            {
                long remaining = deadline - Stopwatch.GetTimestamp();
                long delayMs = Math.Clamp((long)(remaining * 1000.0 / Stopwatch.Frequency), 1, 10);
                await Task.Delay((int)delayMs).ConfigureAwait(false);
            }
        }
        finally
        {
            Interlocked.Exchange(ref _stopping, 1);
            _sendSignal.Set();
            if (_ownsTransport)
            {
                try { await _transport.DisposeAsync().ConfigureAwait(false); } catch { }
            }
            try { _cts.Cancel(); } catch (ObjectDisposedException) { }
            _reportTimer?.Dispose();
            _warmupTimer?.Dispose();
            bool receiveStopped = Thread.CurrentThread == _receiveThread || _receiveThread.Join(2000);
            bool sendStopped = Thread.CurrentThread == _sendThread || _sendThread.Join(2000);
            if (receiveStopped && sendStopped)
            {
                _writeQueue.Abort(disposed);
                _readQueue.Abort(disposed);
                // Both loops are joined; drop session-sized transport buffers and native batch slots for prompt GC.
                _recvBuffer = Array.Empty<byte>();
                _pendingReport = Array.Empty<byte>();
                _sendBuffer = Array.Empty<byte>();
                _sendReportBuffer = Array.Empty<byte>();
                _batchIo?.Dispose();
                _cts.Dispose();
                _sendSignal.Dispose();
                try
                {
                    string? diagnosticLine = FormatDiagnosticSessionStats(GetStats(), DiagnosticSessionStats);
                    if (diagnosticLine is not null) Console.Error.WriteLine(diagnosticLine);
                }
                catch { }
                StreamCoreDiagnostics.Flush();
            }
            // On a bounded join timeout keep every object a live loop can still touch (rings, buffers, CTS,
            // wait handle, native batch slots) allocated; the loop sees _stopping/_cts at its next check and exits.
            // This intentionally trades a rare bounded leak for avoiding use-after-free against a running thread.
        }
    }
}
