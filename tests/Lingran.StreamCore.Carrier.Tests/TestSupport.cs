using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Lingran.StreamCore.Carrier.Tests;

internal sealed record SentDatagram(IPEndPoint RemoteEndPoint, byte[] Bytes);

internal sealed record HandlerCall(
    IStreamCoreDatagramTransport Transport,
    StreamCoreSessionContext Context,
    IPEndPoint RemoteEndPoint,
    CancellationToken CancellationToken);

internal static class TestWire
{
    public static StreamCoreSessionId SessionId(byte seed)
    {
        byte[] bytes = new byte[StreamCoreWire.SessionIdBytes];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = (byte)(seed + i + 1);
        return new StreamCoreSessionId(bytes);
    }

    public static byte[] Packet(
        StreamCorePacketKind kind,
        StreamCoreSessionId sessionId,
        StreamCoreRole direction = StreamCoreRole.Initiator,
        int payloadLength = 0,
        byte flags = 0,
        uint sequence = 0,
        uint blockId = 0,
        uint aux = 0,
        ushort index = 0,
        byte dataCount = 0,
        byte baseParityRows = 0,
        byte fill = 0xAB)
    {
        byte[] payload = new byte[payloadLength];
        payload.AsSpan().Fill(fill);
        return PacketWithPayload(kind, sessionId, direction, payload, flags, sequence, blockId, aux, index, dataCount, baseParityRows);
    }

    public static byte[] PacketWithPayload(
        StreamCorePacketKind kind,
        StreamCoreSessionId sessionId,
        StreamCoreRole direction,
        ReadOnlySpan<byte> payload,
        byte flags = 0,
        uint sequence = 0,
        uint blockId = 0,
        uint aux = 0,
        ushort index = 0,
        byte dataCount = 0,
        byte baseParityRows = 0)
    {
        byte[] datagram = new byte[StreamCoreWire.HeaderBytes + payload.Length];
        datagram[0] = (byte)'T';
        datagram[1] = (byte)'S';
        datagram[2] = StreamCoreWire.Version;
        datagram[3] = (byte)kind;
        sessionId.WriteTo(datagram.AsSpan(4, StreamCoreWire.SessionIdBytes));
        datagram[20] = (byte)direction;
        datagram[21] = flags;
        BinaryPrimitives.WriteUInt16LittleEndian(datagram.AsSpan(22, 2), checked((ushort)payload.Length));
        BinaryPrimitives.WriteUInt32LittleEndian(datagram.AsSpan(24, 4), sequence);
        BinaryPrimitives.WriteUInt32LittleEndian(datagram.AsSpan(28, 4), blockId);
        BinaryPrimitives.WriteUInt32LittleEndian(datagram.AsSpan(32, 4), aux);
        BinaryPrimitives.WriteUInt16LittleEndian(datagram.AsSpan(36, 2), index);
        datagram[38] = dataCount;
        datagram[39] = baseParityRows;
        payload.CopyTo(datagram.AsSpan(StreamCoreWire.HeaderBytes));
        return datagram;
    }

    public static byte[] Response(StreamCorePacketKind kind, StreamCoreSessionId sessionId, StreamCoreRole role, int payloadLength)
        => Packet(kind, sessionId, role, payloadLength, fill: 0);
}

internal sealed class FakeHandshakeProcessor : IStreamCoreHandshakeProcessor
{
    private readonly object _gate = new();
    private readonly Dictionary<StreamCoreSessionId, StreamCoreSessionContext> _pending = new();
    private int _processCalls;
    private int _tryTakeCalls;
    private int _disposeCalls;
    private int _retryResponses;
    private int _acceptResponses;
    private int _acceptReplayResponses;

    public int ProcessCalls => Volatile.Read(ref _processCalls);
    public int TryTakeCalls => Volatile.Read(ref _tryTakeCalls);
    public int DisposeCalls => Volatile.Read(ref _disposeCalls);
    public int RetryResponses => Volatile.Read(ref _retryResponses);
    public int AcceptResponses => Volatile.Read(ref _acceptResponses);
    public int AcceptReplayResponses => Volatile.Read(ref _acceptReplayResponses);
    public IPEndPoint? LastRemoteEndPoint { get; private set; }
    public long LastNowMs { get; private set; }
    public Exception? ProcessException { get; set; }
    public int? RetryResponseLengthOverride { get; set; }
    public bool DropNextAccept { get; set; }
    /// <summary>When set, the next valid-cookie Hello returns a response-only SendAccept replay (null context) without allocating pending state.</summary>
    public bool ReplayNextAccept { get; set; }
    public int PendingHandshakes { get { lock (_gate) return _pending.Count; } }

    public StreamCoreHandshakeDecision ProcessDatagram(ReadOnlySpan<byte> datagram, IPEndPoint remoteEndPoint, long nowMs, Span<byte> response)
    {
        Interlocked.Increment(ref _processCalls);
        LastRemoteEndPoint = new IPEndPoint(remoteEndPoint.Address, remoteEndPoint.Port);
        LastNowMs = nowMs;
        if (ProcessException is not null) throw ProcessException;
        if (!StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info)
            || info.Kind != StreamCorePacketKind.Hello
            || info.Direction != StreamCoreRole.Initiator)
        {
            return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.Drop, 0, null);
        }
        ReadOnlySpan<byte> payload = datagram.Slice(StreamCoreWire.HeaderBytes);
        if (payload.Length == 16)
        {
            byte[] retry = TestWire.Response(StreamCorePacketKind.Retry, info.SessionId, StreamCoreRole.Responder, 16);
            retry.CopyTo(response);
            Interlocked.Increment(ref _retryResponses);
            return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.SendRetry, RetryResponseLengthOverride ?? retry.Length, null);
        }
        if (payload.Length == 32)
        {
            if (DropNextAccept)
            {
                DropNextAccept = false;
                return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.Drop, 0, null);
            }
            if (ReplayNextAccept)
            {
                ReplayNextAccept = false;
                byte[] replay = TestWire.Response(StreamCorePacketKind.Accept, info.SessionId, StreamCoreRole.Responder, 48);
                replay.CopyTo(response);
                Interlocked.Increment(ref _acceptReplayResponses);
                return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.SendAccept, replay.Length, null);
            }
            var context = new StreamCoreSessionContext(info.SessionId, StreamCoreRole.Responder);
            lock (_gate) _pending[info.SessionId] = context;
            byte[] accept = TestWire.Response(StreamCorePacketKind.Accept, info.SessionId, StreamCoreRole.Responder, 48);
            accept.CopyTo(response);
            Interlocked.Increment(ref _acceptResponses);
            return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.SendAccept, accept.Length, context);
        }
        return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.Drop, 0, null);
    }

    public bool TryTakePending(StreamCoreSessionId sessionId, out StreamCoreSessionContext context)
    {
        Interlocked.Increment(ref _tryTakeCalls);
        lock (_gate) return _pending.Remove(sessionId, out context);
    }

    public void Dispose() => Interlocked.Increment(ref _disposeCalls);
}

internal static class TestOptions
{
    public static StreamCoreUdpServerOptions Create(
        StreamCoreSessionHandler handler,
        int maxSessions = 64,
        int maxPendingSessions = 256,
        int maxSessionsPerIp = 16,
        int maxPendingPerIp = 16,
        int pendingHandshakeTimeoutMs = 5000,
        int inboundQueueMaxDatagrams = 256,
        int inboundQueueMaxBytes = 1 << 20,
        int shutdownTimeoutMs = 10_000,
        IPAddress? bindAddress = null,
        int port = 0,
        IStreamCoreHandshakeProcessor? handshakeProcessor = null)
        => new()
        {
            SessionHandler = handler,
            MaxSessions = maxSessions,
            MaxPendingSessions = maxPendingSessions,
            MaxSessionsPerIp = maxSessionsPerIp,
            MaxPendingPerIp = maxPendingPerIp,
            PendingHandshakeTimeoutMs = pendingHandshakeTimeoutMs,
            InboundQueueMaxDatagrams = inboundQueueMaxDatagrams,
            InboundQueueMaxBytes = inboundQueueMaxBytes,
            ShutdownTimeoutMs = shutdownTimeoutMs,
            BindAddress = bindAddress ?? IPAddress.Loopback,
            Port = port,
            HandshakeProcessor = handshakeProcessor,
        };
}

internal sealed class SessionProbe
{
    private readonly ConcurrentDictionary<(StreamCoreSessionId SessionId, int Port), TaskCompletionSource<HandlerCall>> _starts = new();
    private readonly ConcurrentQueue<HandlerCall> _calls = new();

    public Func<HandlerCall, CancellationToken, Task>? Behavior { get; set; }
    public IReadOnlyCollection<HandlerCall> Calls => _calls;

    public StreamCoreSessionHandler Handler => async (transport, context, remoteEndPoint, cancellationToken) =>
    {
        var call = new HandlerCall(transport, context, remoteEndPoint, cancellationToken);
        _calls.Enqueue(call);
        _starts.GetOrAdd((context.SessionId, remoteEndPoint.Port), _ => new TaskCompletionSource<HandlerCall>(TaskCreationOptions.RunContinuationsAsynchronously))
            .TrySetResult(call);
        if (Behavior is not null) await Behavior(call, cancellationToken).ConfigureAwait(false);
    };

    public Task<HandlerCall> WaitStartedAsync(StreamCoreSessionId sessionId, IPEndPoint remoteEndPoint, int timeoutMs = 5000)
        => _starts.GetOrAdd((sessionId, remoteEndPoint.Port), _ => new TaskCompletionSource<HandlerCall>(TaskCreationOptions.RunContinuationsAsynchronously))
            .Task.WaitAsync(TimeSpan.FromMilliseconds(timeoutMs));
}

internal sealed class DemuxHarness : IAsyncDisposable
{
    private readonly object _sentGate = new();
    private readonly List<SentDatagram> _sent = new();

    public FakeHandshakeProcessor Handshake { get; } = new();
    public StreamCoreUdpCounters Counters { get; } = new();
    public CancellationTokenSource ShutdownCts { get; } = new();
    public StreamCoreUdpDemux Demux { get; }
    public StreamCoreUdpServerOptions Options { get; }
    public Func<IPEndPoint, ReadOnlyMemory<byte>, CancellationToken, ValueTask>? SendInterceptor { get; set; }

    public DemuxHarness(StreamCoreUdpServerOptions options)
    {
        Options = options;
        Demux = new StreamCoreUdpDemux(options, Handshake, Counters, CaptureSendAsync, ShutdownCts.Token);
    }

    public IReadOnlyList<SentDatagram> SentSnapshot()
    {
        lock (_sentGate) return _sent.ToList();
    }

    public int SentCount { get { lock (_sentGate) return _sent.Count; } }

    private ValueTask CaptureSendAsync(IPEndPoint remoteEndPoint, ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        if (SendInterceptor is not null) return SendInterceptor(remoteEndPoint, datagram, cancellationToken);
        lock (_sentGate) _sent.Add(new SentDatagram(new IPEndPoint(remoteEndPoint.Address, remoteEndPoint.Port), datagram.ToArray()));
        return ValueTask.CompletedTask;
    }

    public ValueTask SendAsync(byte[] datagram, IPEndPoint remoteEndPoint, long? nowMs = null)
        => Demux.ProcessDatagramAsync(datagram, remoteEndPoint, nowMs ?? 10_000);

    public async Task<HandlerCall> HandshakeAsync(SessionProbe probe, StreamCoreSessionId sessionId, IPEndPoint remoteEndPoint, long? nowMs = null)
    {
        await SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, 16), remoteEndPoint, nowMs).ConfigureAwait(false);
        await SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, 32), remoteEndPoint, nowMs).ConfigureAwait(false);
        return await probe.WaitStartedAsync(sessionId, remoteEndPoint).ConfigureAwait(false);
    }

    public ValueTask DisposeAsync()
    {
        Demux.BeginShutdown();
        Demux.AbortAllSessions();
        ShutdownCts.Cancel();
        ShutdownCts.Dispose();
        return ValueTask.CompletedTask;
    }
}

internal static class TestWait
{
    public static async Task UntilAsync(Func<bool> condition, int timeoutMs = 5000, string? because = null)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(timeoutMs));
        while (!condition())
        {
            if (timeout.IsCancellationRequested) throw new Xunit.Sdk.XunitException("Timed out waiting for condition: " + (because ?? "unspecified"));
            try { await Task.Delay(5, timeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { throw new Xunit.Sdk.XunitException("Timed out waiting for condition: " + (because ?? "unspecified")); }
        }
    }
}
