using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit.Tests;

internal static class UdpExitTestHelpers
{
    public static readonly TimeSpan PollDelay = TimeSpan.FromMilliseconds(5);

    public static async Task<Ts1Flow> OpenFlowAsync(
        ExitTestPair pair, CancellationToken cancellationToken, int maxMessageSize = 65536, ushort ttlMs = 60_000)
    {
        Ts1Flow flow = await pair.ClientSession.OpenUnreliableMessagesAsync(
            receiveParameters: new FlowReceiveParameters(0, 0, 0, 0, (uint)maxMessageSize, ttlMs),
            cancellationToken: cancellationToken);
        await flow.WaitUntilEstablishedAsync(cancellationToken);
        return flow;
    }

    public static async Task SendAsync(Ts1Flow flow, byte[] message, CancellationToken cancellationToken)
    {
        bool queued = await flow.TrySendMessageAsync(message, cancellationToken);
        Assert.True(queued, "The test peer could not queue an unreliable TS1 message.");
    }

    public static async Task<byte[]> ReceiveRawAsync(Ts1Flow flow, CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            byte[]? message = await flow.ReceiveMessageAsync(cancellationToken);
            if (message is not null)
                return message;
            if (flow.IsClosed)
                throw new IOException("The TS1 flow closed before the expected unreliable message arrived.");
            await Task.Delay(PollDelay, cancellationToken);
        }
    }

    public static async Task<UdpExitServerMessage> ReceiveServerMessageAsync(Ts1Flow flow, CancellationToken cancellationToken)
    {
        byte[] raw = await ReceiveRawAsync(flow, cancellationToken);
        bool decoded = UdpExitProtocol.TryDecodeServerMessage(raw, out UdpExitServerMessage? message, out UdpExitProtocolError error);
        Assert.True(decoded, $"The server sent an invalid UDP exit message: {error}.");
        Assert.NotNull(message);
        return message!;
    }

    public static async Task<UdpExitStatus> ReadTerminalStatusAsync(Ts1Flow flow, CancellationToken cancellationToken)
    {
        UdpExitServerMessage message = await ReceiveServerMessageAsync(flow, cancellationToken);
        UdpExitServerMessage.StatusMessage statusMessage = Assert.IsType<UdpExitServerMessage.StatusMessage>(message);
        Assert.NotEqual(UdpExitStatus.Success, statusMessage.Status);
        // The UDP service sends terminal STATUS but no TS1 FIN; close our side after reading it.
        await flow.FinishAsync(cancellationToken);
        await WaitClosedAsync(flow, cancellationToken);
        return statusMessage.Status;
    }

    public static async Task WaitClosedAsync(Ts1Flow flow, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        await flow.WaitUntilClosedAsync(timeout.Token);
        Assert.True(flow.IsClosed);
    }

    public static async Task WaitUntilAsync(Func<bool> condition, string because, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.Elapsed < TimeSpan.FromSeconds(8))
        {
            if (condition())
                return;
            await Task.Delay(PollDelay, cancellationToken);
        }
        Assert.True(condition(), because);
    }

    public static UdpExitServiceOptions FastOptions(Action<UdpExitOptionsBuilder>? configure = null)
    {
        var builder = new UdpExitOptionsBuilder();
        configure?.Invoke(builder);
        return builder.Build();
    }
}

// A tiny mutable builder keeps each test's options readable without touching service defaults.
internal sealed class UdpExitOptionsBuilder
{
    public int MaxConcurrentFlows { get; set; } = 64;
    public int MaxDatagramPayloadBytes { get; set; } = UdpExitProtocol.MaxDatagramPayloadBytes;
    public int MaxPendingDatagramsPerFlow { get; set; } = 16;
    public TimeSpan OpenTimeout { get; set; } = TimeSpan.FromMilliseconds(500);
    public TimeSpan AuthorizationTimeout { get; set; } = TimeSpan.FromMilliseconds(500);
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromMilliseconds(500);
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromSeconds(5);
    public TimeSpan MaxFlowLifetime { get; set; } = TimeSpan.FromSeconds(30);
    public TimeSpan CleanupTimeout { get; set; } = TimeSpan.FromSeconds(1);
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromMilliseconds(2);

    public UdpExitServiceOptions Build() => new()
    {
        MaxConcurrentFlows = MaxConcurrentFlows,
        MaxDatagramPayloadBytes = MaxDatagramPayloadBytes,
        MaxPendingDatagramsPerFlow = MaxPendingDatagramsPerFlow,
        OpenTimeout = OpenTimeout,
        AuthorizationTimeout = AuthorizationTimeout,
        ConnectTimeout = ConnectTimeout,
        IdleTimeout = IdleTimeout,
        MaxFlowLifetime = MaxFlowLifetime,
        CleanupTimeout = CleanupTimeout,
        PollInterval = PollInterval,
    };
}

internal sealed class UdpExitTestRun : IAsyncDisposable
{
    private int _disposed;

    private UdpExitTestRun(ExitTestPair pair, UdpExitService service, CancellationTokenSource lifetime, Task runTask)
    {
        Pair = pair;
        Service = service;
        Lifetime = lifetime;
        RunTask = runTask;
    }

    public ExitTestPair Pair { get; }
    public UdpExitService Service { get; }
    public CancellationTokenSource Lifetime { get; }
    public Task RunTask { get; }

    public static UdpExitTestRun Start(
        ExitTestPair pair, IUdpExitAuthorizer authorizer, IUdpExitConnector connector, UdpExitServiceOptions? options = null)
    {
        var service = new UdpExitService(pair.ServerSession, authorizer, connector, options);
        var lifetime = new CancellationTokenSource();
        Task runTask = service.RunAsync(lifetime.Token);
        return new UdpExitTestRun(pair, service, lifetime, runTask);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        Lifetime.Cancel();
        Exception? failure = null;
        try
        {
            await RunTask.WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception exception)
        {
            failure = exception;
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
        if (failure is not null)
            throw new InvalidOperationException("The UDP exit service loop failed during test teardown.", failure);
    }
}

internal sealed class RecordingUdpExitAuthorizer : IUdpExitAuthorizer
{
    private readonly object _sync = new();
    private readonly List<UdpExitAuthorizationContext> _calls = new();
    private int _callCount;

    public Func<UdpExitAuthorizationContext, CancellationToken, ValueTask<bool>> Policy { get; set; } =
        static (_, _) => ValueTask.FromResult(false);

    public int Calls => Volatile.Read(ref _callCount);

    public IReadOnlyList<UdpExitAuthorizationContext> CallList
    {
        get
        {
            lock (_sync)
                return _calls.ToArray();
        }
    }

    public ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
            _calls.Add(context);
        Interlocked.Increment(ref _callCount);
        return Policy(context, cancellationToken);
    }
}

internal sealed class FakeUdpExitConnector : IUdpExitConnector
{
    private readonly object _sync = new();
    private readonly List<UdpExitRequest> _requests = new();
    private Func<UdpExitRequest, CancellationToken, ValueTask<IUdpExitConnection>> _handler =
        static (_, _) => throw new InvalidOperationException("No fake UDP connector handler was configured.");
    private int _calls;

    public Func<UdpExitRequest, CancellationToken, ValueTask<IUdpExitConnection>> Handler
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

    public IReadOnlyList<UdpExitRequest> Requests
    {
        get
        {
            lock (_sync)
                return _requests.ToArray();
        }
    }

    public ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _calls);
        Func<UdpExitRequest, CancellationToken, ValueTask<IUdpExitConnection>> handler;
        lock (_sync)
        {
            _requests.Add(request);
            handler = _handler;
        }
        return handler(request, cancellationToken);
    }
}

internal sealed class FakeUdpExitConnection : IUdpExitConnection
{
    private readonly Channel<FakeReceive> _incoming = Channel.CreateUnbounded<FakeReceive>(
        new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
    private readonly object _sync = new();
    private readonly List<byte[]> _sent = new();
    private int _disposed;
    private int _activeReceiveCalls;

    private readonly record struct FakeReceive(byte[]? Payload, bool Oversized, Exception? Error);

    public EndPoint LocalEndPoint { get; init; } = new IPEndPoint(IPAddress.Loopback, 49152);
    public int PendingReceiveCount => _incoming.Reader.Count;
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;
    public int ActiveReceiveCalls => Volatile.Read(ref _activeReceiveCalls);
    public Exception? NextSendFailure { get; set; }

    public IReadOnlyList<byte[]> Sent
    {
        get
        {
            lock (_sync)
                return _sent.ToArray();
        }
    }

    public void Enqueue(byte[] payload) => Assert.True(_incoming.Writer.TryWrite(new FakeReceive(payload, false, null)));
    public void EnqueueOversized() => Assert.True(_incoming.Writer.TryWrite(new FakeReceive(null, true, null)));
    public void FailNextReceive(Exception error) => Assert.True(_incoming.Writer.TryWrite(new FakeReceive(null, false, error)));

    public async ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _activeReceiveCalls);
        try
        {
            FakeReceive received = await _incoming.Reader.ReadAsync(cancellationToken);
            if (received.Error is not null)
                throw received.Error;
            if (received.Oversized)
                return new UdpExitReceiveResult(0, true);
            byte[] payload = received.Payload!;
            if (payload.Length > buffer.Length)
                return new UdpExitReceiveResult(0, true);
            payload.CopyTo(buffer);
            return new UdpExitReceiveResult(payload.Length, false);
        }
        finally
        {
            Interlocked.Decrement(ref _activeReceiveCalls);
        }
    }

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (NextSendFailure is { } failure)
            throw failure;
        lock (_sync)
            _sent.Add(datagram.ToArray());
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _disposed, 1);
        return ValueTask.CompletedTask;
    }
}

internal sealed class LoopbackUdpEchoServer : IAsyncDisposable
{
    private readonly Socket _socket;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Task _echoTask;
    private int _disposed;

    private LoopbackUdpEchoServer(Socket socket)
    {
        _socket = socket;
        EndPoint = (IPEndPoint)socket.LocalEndPoint!;
        _echoTask = Task.Run(EchoLoopAsync);
    }

    public IPEndPoint EndPoint { get; }

    public static LoopbackUdpEchoServer Start(IPAddress loopback)
    {
        var socket = new Socket(loopback.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (loopback.AddressFamily == AddressFamily.InterNetworkV6)
                socket.DualMode = false;
            socket.Bind(new IPEndPoint(loopback, 0));
            return new LoopbackUdpEchoServer(socket);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private async Task EchoLoopAsync()
    {
        byte[] buffer = new byte[65536];
        IPAddress any = _socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any;
        try
        {
            while (true)
            {
                var received = await _socket.ReceiveFromAsync(
                    buffer, SocketFlags.None, new IPEndPoint(any, 0), _lifetime.Token).ConfigureAwait(false);
                await _socket.SendToAsync(
                    buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None, received.RemoteEndPoint, _lifetime.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (SocketException) when (_lifetime.IsCancellationRequested)
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        _lifetime.Cancel();
        _socket.Dispose();
        try
        {
            await _echoTask.WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally
        {
            _lifetime.Dispose();
        }
    }
}
