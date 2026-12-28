using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit.Tests;

/// <summary>
/// Test-only in-process carrier. It has no TLS, HTTP/2 or socket code and is never used by production code.
/// </summary>
internal sealed class TestCarrierConnection : ITs1CarrierConnection
{
    private readonly object _deliveryGate = new();
    private ITs1CarrierObserver? _observer;
    private int _closed;

    public TestCarrierConnection? Peer { get; set; }
    // Test-only send barrier. When set, the next outbound frame announces SendEntered and waits for SendGate.
    public TaskCompletionSource? SendGate { get; set; }
    public TaskCompletionSource? SendEntered { get; set; }
    public Ts1CarrierKind Kind => Ts1CarrierKind.T1TlsHttp2;
    public int Mps => 256;
    public Ts1CarrierSecurityEvidence Security => Ts1CarrierSecurityEvidence.Tls13Authenticated;

    public void Attach(ITs1CarrierObserver observer)
    {
        ArgumentNullException.ThrowIfNull(observer);
        if (Interlocked.CompareExchange(ref _observer, observer, null) is not null)
            throw new InvalidOperationException("A carrier connection accepts exactly one observer.");
    }

    public int GetTxAllowanceBytes() => int.MaxValue;

    public async ValueTask<Ts1CarrierSendResult> SendPacketAsync(
        ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TaskCompletionSource? sendGate = SendGate;
        if (sendGate is not null)
        {
            SendEntered?.TrySetResult();
            await sendGate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        TestCarrierConnection? peer = Peer;
        ITs1CarrierObserver? observer = peer is null ? null : Volatile.Read(ref peer._observer);
        if (IsClosed || peer is null || observer is null || peer.IsClosed)
            return Ts1CarrierSendResult.Closed;
        byte[] copy = packet.ToArray();
        lock (peer._deliveryGate)
        {
            if (peer.IsClosed)
                return Ts1CarrierSendResult.Closed;
            observer.OnPacket(copy);
        }
        return Ts1CarrierSendResult.Accepted;
    }

    public ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.CompletedTask;
    }

    public void Abort() => Interlocked.Exchange(ref _closed, 1);

    public ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _closed, 1);
        return ValueTask.CompletedTask;
    }

    private bool IsClosed => Volatile.Read(ref _closed) != 0;
}

internal sealed class ExitTestPair : IAsyncDisposable
{
    private int _disposed;

    private ExitTestPair(TestCarrierConnection clientCarrier, TestCarrierConnection serverCarrier, Ts1Session client, Ts1Session server)
    {
        ClientCarrier = clientCarrier;
        ServerCarrier = serverCarrier;
        ClientSession = client;
        ServerSession = server;
    }

    public TestCarrierConnection ClientCarrier { get; }
    public TestCarrierConnection ServerCarrier { get; }
    public Ts1Session ClientSession { get; }
    public Ts1Session ServerSession { get; }

    public static ExitTestPair Create(Ts1SessionOptions? options = null, int tickIntervalMs = 5)
    {
        var clientCarrier = new TestCarrierConnection();
        var serverCarrier = new TestCarrierConnection { Peer = clientCarrier };
        clientCarrier.Peer = serverCarrier;
        options ??= new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 };
        var client = new Ts1Session(clientCarrier, options, tickIntervalMs: tickIntervalMs);
        var server = new Ts1Session(serverCarrier, options with { IsInitiator = false }, tickIntervalMs: tickIntervalMs);
        return new ExitTestPair(clientCarrier, serverCarrier, client, server);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        try
        {
            await ClientSession.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally
        {
            await ServerSession.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        }
    }
}

internal sealed class RecordingTcpExitAuthorizer : ITcpExitAuthorizer
{
    private readonly object _sync = new();
    private readonly List<TcpExitAuthorizationContext> _calls = new();

    public Func<TcpExitAuthorizationContext, CancellationToken, ValueTask<bool>> Policy { get; set; } =
        static (_, _) => ValueTask.FromResult(false);

    public IReadOnlyList<TcpExitAuthorizationContext> Calls
    {
        get
        {
            lock (_sync)
                return _calls.ToArray();
        }
    }

    public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
            _calls.Add(context);
        return Policy(context, cancellationToken);
    }
}

internal sealed class FakeTcpExitConnector : ITcpExitConnector
{
    private readonly object _sync = new();
    private readonly List<TcpExitRequest> _requests = new();
    private Func<TcpExitRequest, CancellationToken, ValueTask<ITcpExitConnection>> _handler =
        static (_, _) => throw new InvalidOperationException("No fake connector handler was configured.");
    private int _calls;

    public Func<TcpExitRequest, CancellationToken, ValueTask<ITcpExitConnection>> Handler
    {
        get
        {
            lock (_sync)
                return _handler;
        }
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            lock (_sync)
                _handler = value;
        }
    }

    public int Calls => Volatile.Read(ref _calls);

    public IReadOnlyList<TcpExitRequest> Requests
    {
        get
        {
            lock (_sync)
                return _requests.ToArray();
        }
    }

    public ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _calls);
        Func<TcpExitRequest, CancellationToken, ValueTask<ITcpExitConnection>> handler;
        lock (_sync)
        {
            _requests.Add(request);
            handler = _handler;
        }
        return handler(request, cancellationToken);
    }
}

internal sealed class HoldingExitConnection : ITcpExitConnection
{
    private long _writtenBytes;
    private int _completeWritesCount;
    private int _disposed;

    public long WrittenBytes => Interlocked.Read(ref _writtenBytes);
    public int CompleteWritesCount => Volatile.Read(ref _completeWritesCount);
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
        return 0;
    }

    public ValueTask<int> WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (IsDisposed)
            throw new ObjectDisposedException(nameof(HoldingExitConnection));
        Interlocked.Add(ref _writtenBytes, buffer.Length);
        return ValueTask.FromResult(buffer.Length);
    }

    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _completeWritesCount);
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _disposed, 1);
        return ValueTask.CompletedTask;
    }
}

internal sealed class FlowReader
{
    private readonly Ts1Flow _flow;

    public FlowReader(Ts1Flow flow) => _flow = flow;

    public long Consumed { get; private set; }

    public async Task<byte[]> ReadExactlyAsync(int count, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        byte[] result = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int read = await _flow.ReadAsync(result.AsMemory(offset), cancellationToken);
            if (read > 0)
            {
                offset += read;
                Consumed += read;
                continue;
            }
            if (AtPeerEndOfStream)
                throw new EndOfStreamException($"The TS1 flow ended after {Consumed} bytes while {count} were expected.");
            if (_flow.IsClosed)
                throw new IOException("The TS1 flow closed without a peer FIN.");
            await Task.Delay(FlowTestHelpers.PollDelay, cancellationToken);
        }
        return result;
    }

    public async Task<byte[]> ReadToEndAsync(CancellationToken cancellationToken = default)
    {
        using var collected = new MemoryStream();
        byte[] buffer = new byte[4096];
        while (true)
        {
            int read = await _flow.ReadAsync(buffer, cancellationToken);
            if (read > 0)
            {
                collected.Write(buffer, 0, read);
                Consumed += read;
                continue;
            }
            if (AtPeerEndOfStream)
                return collected.ToArray();
            if (_flow.IsClosed)
                throw new IOException("The TS1 flow closed without a peer FIN.");
            await Task.Delay(FlowTestHelpers.PollDelay, cancellationToken);
        }
    }

    private bool AtPeerEndOfStream => _flow.PeerFinReceived && (ulong)Consumed >= _flow.PeerFinalBytes;
}

internal static class FlowTestHelpers
{
    public static readonly TimeSpan PollDelay = TimeSpan.FromMilliseconds(5);
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);

    public static async Task<bool> PollUntilAsync(Func<bool> condition, TimeSpan? timeout = null)
    {
        var stopwatch = Stopwatch.StartNew();
        TimeSpan limit = timeout ?? DefaultTimeout;
        while (stopwatch.Elapsed < limit)
        {
            if (condition())
                return true;
            await Task.Delay(PollDelay);
        }
        return condition();
    }

    public static async Task AssertEventuallyAsync(Func<bool> condition, string because, TimeSpan? timeout = null)
    {
        Assert.True(await PollUntilAsync(condition, timeout), because);
    }

    public static async Task<Ts1Flow> OpenFlowAsync(ExitTestPair pair, CancellationToken cancellationToken = default)
    {
        Ts1Flow flow = await pair.ClientSession.OpenReliableBytesAsync(cancellationToken: cancellationToken);
        await flow.WaitUntilEstablishedAsync(cancellationToken);
        return flow;
    }

    public static async Task<(Ts1Flow Flow, FlowReader Reader)> OpenRequestAsync(
        ExitTestPair pair, TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        Ts1Flow flow = await OpenFlowAsync(pair, cancellationToken);
        var reader = new FlowReader(flow);
        await WriteAllAsync(flow, TcpExitProtocol.EncodeRequest(request), cancellationToken);
        return (flow, reader);
    }

    public static async Task WriteAllAsync(Ts1Flow flow, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            int written = await flow.WriteAsync(data[offset..], cancellationToken);
            if (written > 0)
            {
                offset += written;
                continue;
            }
            if (flow.IsClosed)
                throw new IOException("The TS1 flow closed before all bytes were written.");
            await Task.Delay(PollDelay, cancellationToken);
        }
    }

    public static async Task<TcpExitStatus> ReadStatusAsync(FlowReader reader, CancellationToken cancellationToken = default)
    {
        byte[] response = await reader.ReadExactlyAsync(TcpExitProtocol.ResponseLength, cancellationToken);
        bool decoded = TcpExitProtocol.TryDecodeResponse(response, out TcpExitStatus status, out TcpExitProtocolError error);
        Assert.True(decoded, $"TcpExit response did not decode: {error}.");
        Assert.Equal(TcpExitProtocolError.None, error);
        return status;
    }

    public static async Task WaitForFlowClosedAsync(Ts1Flow flow, CancellationToken cancellationToken = default)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        linked.CancelAfter(TimeSpan.FromSeconds(5));
        await flow.WaitUntilClosedAsync(linked.Token);
        Assert.True(flow.IsClosed);
    }
}

internal sealed class TestServiceRun : IAsyncDisposable
{
    private int _disposed;

    private TestServiceRun(ExitTestPair pair, TcpExitService service, CancellationTokenSource lifetime, Task runTask)
    {
        Pair = pair;
        Service = service;
        Lifetime = lifetime;
        RunTask = runTask;
    }

    public ExitTestPair Pair { get; }
    public TcpExitService Service { get; }
    public CancellationTokenSource Lifetime { get; }
    public Task RunTask { get; }

    public static TestServiceRun Start(
        ExitTestPair pair, ITcpExitAuthorizer authorizer, ITcpExitConnector connector, TcpExitServiceOptions? options = null)
    {
        var service = new TcpExitService(pair.ServerSession, authorizer, connector, options);
        var lifetime = new CancellationTokenSource();
        Task runTask = service.RunAsync(lifetime.Token);
        return new TestServiceRun(pair, service, lifetime, runTask);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        Lifetime.Cancel();
        Exception? runFailure = null;
        try
        {
            await RunTask.WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception exception)
        {
            runFailure = exception;
        }
        try
        {
            await Service.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            await Pair.DisposeAsync();
        }
        finally
        {
            Lifetime.Dispose();
        }
        if (runFailure is not null)
            throw new InvalidOperationException("The exit service loop failed during test teardown.", runFailure);
    }
}
