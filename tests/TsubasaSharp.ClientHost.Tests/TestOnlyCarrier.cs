using System.Collections.Concurrent;
using TsubasaSharp.TS1;
using TsubasaSharp.Config;
using TsubasaSharp.Exit;
using TsubasaSharp.Nodes;
using TsubasaSharp.Session;

namespace TsubasaSharp.ClientHost.Tests;

/// <summary>
/// Test-only in-process carrier. It is deliberately not a production adapter: it has no TLS,
/// QUIC, HTTP/2 or socket code and is never registered by the ClientHost.
/// </summary>
internal sealed class TestOnlyCarrierConnection : ITs1CarrierConnection
{
    private readonly object _deliveryGate = new();
    private ITs1CarrierObserver? _observer;
    private int _allowance = int.MaxValue;
    private int _allowanceWaitCalls;
    private int _sendCount;
    private int _abortCount;
    private int _aborted;
    private int _disposed;

    public TestOnlyCarrierConnection(Ts1CarrierKind kind)
    {
        Kind = kind;
    }

    public Ts1CarrierKind Kind { get; }
    public int Mps => 256;
    public Ts1CarrierSecurityEvidence Security { get; set; } = Ts1CarrierSecurityEvidence.Tls13Authenticated;
    public TestOnlyCarrierConnection? Peer { get; set; }

    /// <summary>Test-only delivery filter: returning false holds the packet for a later <see cref="Deliver"/>.</summary>
    public Func<ReadOnlyMemory<byte>, bool>? InterceptDelivery { get; set; }

    public int Allowance
    {
        get => Volatile.Read(ref _allowance);
        set => Volatile.Write(ref _allowance, value);
    }

    public int SendCount => Volatile.Read(ref _sendCount);
    public int AllowanceWaitCalls => Volatile.Read(ref _allowanceWaitCalls);
    public int AbortCount => Volatile.Read(ref _abortCount);
    public bool IsClosed => Volatile.Read(ref _aborted) != 0 || Volatile.Read(ref _disposed) != 0;

    public void Attach(ITs1CarrierObserver observer)
    {
        ArgumentNullException.ThrowIfNull(observer);
        if (Interlocked.CompareExchange(ref _observer, observer, null) is not null)
            throw new InvalidOperationException("A carrier connection accepts exactly one observer.");
    }

    public int GetTxAllowanceBytes() => Math.Max(0, Volatile.Read(ref _allowance));

    public async ValueTask<Ts1CarrierSendResult> SendPacketAsync(
        ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        while (GetTxAllowanceBytes() < packet.Length)
        {
            if (IsClosed)
                return Ts1CarrierSendResult.Closed;
            if (GetTxAllowanceBytes() <= 0)
                await WaitForTxAllowanceAsync(cancellationToken).ConfigureAwait(false);
            else
                await Task.Delay(5, cancellationToken).ConfigureAwait(false);
        }

        if (IsClosed)
            return Ts1CarrierSendResult.Closed;
        TestOnlyCarrierConnection? peer = Peer;
        if (peer is null || peer.IsClosed)
            return Ts1CarrierSendResult.Closed;
        Func<ReadOnlyMemory<byte>, bool>? intercept = InterceptDelivery;
        if (intercept is not null && !intercept(packet))
        {
            Interlocked.Increment(ref _sendCount);
            return Ts1CarrierSendResult.Accepted;
        }
        if (!peer.TryDeliver(packet))
            return Ts1CarrierSendResult.Closed;
        Interlocked.Increment(ref _sendCount);
        return Ts1CarrierSendResult.Accepted;
    }

    public async ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _allowanceWaitCalls);
        cancellationToken.ThrowIfCancellationRequested();
        while (!IsClosed && GetTxAllowanceBytes() <= 0)
            await Task.Delay(5, cancellationToken).ConfigureAwait(false);
    }

    public void Abort()
    {
        if (Interlocked.Exchange(ref _aborted, 1) == 0)
            Interlocked.Increment(ref _abortCount);
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _aborted, 1);
        Interlocked.Exchange(ref _disposed, 1);
        return ValueTask.CompletedTask;
    }

    public bool Deliver(ReadOnlyMemory<byte> packet) => TryDeliver(packet);

    private bool TryDeliver(ReadOnlyMemory<byte> packet)
    {
        ITs1CarrierObserver? observer = Volatile.Read(ref _observer);
        if (observer is null)
            return false;
        byte[] copy = packet.ToArray();
        lock (_deliveryGate)
            observer.OnPacket(copy);
        return true;
    }
}

internal sealed class TestOnlyCarrierFactory : ITs1CarrierFactory, IAsyncDisposable
{
    private readonly object _sync = new();
    private readonly CancellationTokenSource _lifetime = new();
    private readonly List<Ts1Session> _sessions = new();
    private readonly List<Task> _tasks = new();
    private readonly ConcurrentQueue<Exception> _errors = new();
    private readonly List<TestOnlyCarrierConnection> _clientConnections = new();
    private TestOnlyCarrierConnection? _lastClientConnection;
    private Ts1Session? _lastServerSession;
    private Ts1Flow? _lastAcceptedFlow;
    private int _healthCalls;
    private int _connectCalls;
    private int _acceptedFlowCount;
    private int _healthy = 1;
    private TaskCompletionSource? _healthGate;
    private int _disposed;
    private long _echoedBytes;
    private TcpExitRequest? _lastExitRequest;
    private int _invalidExitHeaders;
    private int _prematurePayloadBeforeStatus;

    public TestOnlyCarrierFactory(Ts1SessionOptions? serverOptions = null)
    {
        ServerOptions = serverOptions ?? new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 };
    }

    public Ts1CarrierKind Kind => Ts1CarrierKind.T1TlsHttp2;
    public Ts1SessionOptions ServerOptions { get; }
    public bool Healthy
    {
        get => Volatile.Read(ref _healthy) != 0;
        set => Volatile.Write(ref _healthy, value ? 1 : 0);
    }
    public Exception? HealthException { get; set; }
    /// <summary>Test-only gate that holds a real runtime reconnect in IsHealthyAsync.</summary>
    public TaskCompletionSource? HealthGate
    {
        get => Volatile.Read(ref _healthGate);
        set => Volatile.Write(ref _healthGate, value);
    }
    public Action<TestOnlyCarrierConnection>? ConfigureClientConnection { get; set; }
    public int HealthCalls => Volatile.Read(ref _healthCalls);
    public int ConnectCalls => Volatile.Read(ref _connectCalls);
    public int AcceptedFlowCount => Volatile.Read(ref _acceptedFlowCount);
    public long EchoedBytes => Interlocked.Read(ref _echoedBytes);
    public TcpExitStatus ExitStatus { get; set; } = TcpExitStatus.Success;
    public TaskCompletionSource? ExitStatusGate { get; set; }
    public TcpExitRequest? LastExitRequest
    {
        get { lock (_sync) return _lastExitRequest; }
    }
    public int InvalidExitHeaderCount => Volatile.Read(ref _invalidExitHeaders);
    public bool SawPrematurePayloadBeforeStatus => Volatile.Read(ref _prematurePayloadBeforeStatus) != 0;
    public IReadOnlyList<Exception> ServerErrors => _errors.ToArray();

    public TestOnlyCarrierConnection? LastClientConnection
    {
        get { lock (_sync) return _lastClientConnection; }
    }

    public Ts1Session? LastServerSession
    {
        get { lock (_sync) return _lastServerSession; }
    }

    public Ts1Flow? LastAcceptedFlow
    {
        get { lock (_sync) return _lastAcceptedFlow; }
    }

    public IReadOnlyList<TestOnlyCarrierConnection> ClientConnections
    {
        get { lock (_sync) return _clientConnections.ToArray(); }
    }

    public async ValueTask<bool> IsHealthyAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _healthCalls);
        TaskCompletionSource? gate = HealthGate;
        if (gate is not null)
            await gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        if (HealthException is not null)
            throw HealthException;
        return Healthy;
    }

    public ValueTask<ITs1CarrierConnection> ConnectAsync(
        Ts1CarrierConnectContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _connectCalls);

        var client = new TestOnlyCarrierConnection(Kind);
        var server = new TestOnlyCarrierConnection(Kind);
        client.Peer = server;
        server.Peer = client;
        ConfigureClientConnection?.Invoke(client);
        Ts1Session serverSession = Ts1ServerSession.Create(server, ServerOptions, null, tickIntervalMs: 10);

        lock (_sync)
        {
            _clientConnections.Add(client);
            _lastClientConnection = client;
            _lastServerSession = serverSession;
            _sessions.Add(serverSession);
        }

        Task serverLoop = Task.Run(() => RunServerAsync(serverSession));
        lock (_sync)
            _tasks.Add(serverLoop);
        return ValueTask.FromResult<ITs1CarrierConnection>(client);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        _lifetime.Cancel();
        Ts1Session[] sessions;
        Task[] tasks;
        lock (_sync)
        {
            sessions = _sessions.ToArray();
            tasks = _tasks.ToArray();
        }
        foreach (Ts1Session session in sessions)
        {
            try
            {
                await session.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            }
            catch
            {
            }
        }
        try
        {
            await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
        }
        catch
        {
        }
        _lifetime.Dispose();
    }

    private async Task RunServerAsync(Ts1Session session)
    {
        var flows = new List<Task>();
        var acceptedIds = new HashSet<uint>();
        try
        {
            while (!_lifetime.IsCancellationRequested && !session.IsClosed)
            {
                foreach (uint flowId in session.PendingAcceptFlowIds)
                {
                    if (acceptedIds.Add(flowId))
                        flows.Add(HandleFlowAsync(session, flowId));
                }
                await Task.Delay(5, _lifetime.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            _errors.Enqueue(ex);
        }
        finally
        {
            if (flows.Count > 0)
            {
                try
                {
                    await Task.WhenAll(flows).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }
    }

    private async Task HandleFlowAsync(Ts1Session session, uint flowId)
    {
        try
        {
            Ts1Flow flow = await session.AcceptFlowAsync(flowId, cancellationToken: _lifetime.Token).ConfigureAwait(false);
            lock (_sync)
                _lastAcceptedFlow = flow;
            Interlocked.Increment(ref _acceptedFlowCount);
            try
            {
                int headerLength = await ReadExitRequestAsync(flow).ConfigureAwait(false);
                if (headerLength < 0)
                    return;
                Task? gate = ExitStatusGate?.Task;
                if (gate is not null)
                {
                    while (!gate.IsCompleted)
                    {
                        RecordPrematurePayload(flow);
                        await Task.Delay(5, _lifetime.Token).ConfigureAwait(false);
                    }
                    await gate.ConfigureAwait(false);
                }
                RecordPrematurePayload(flow);
                TcpExitStatus status = ExitStatus;
                await WriteAllAsync(flow, TcpExitProtocol.EncodeResponse(status)).ConfigureAwait(false);
                if (status != TcpExitStatus.Success)
                {
                    if (!flow.IsClosed)
                        await flow.FinishAsync(_lifetime.Token).ConfigureAwait(false);
                    await flow.WaitUntilClosedAsync(_lifetime.Token).ConfigureAwait(false);
                    return;
                }
                await EchoAsync(flow, headerLength).ConfigureAwait(false);
                if (!flow.IsClosed)
                    await flow.FinishAsync(_lifetime.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Ts1SessionException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
            catch (IOException)
            {
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Ts1SessionException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (Exception ex)
        {
            _errors.Enqueue(ex);
        }
    }

    private async Task<int> ReadExitRequestAsync(Ts1Flow flow)
    {
        byte[] prefix = new byte[TcpExitProtocol.RequestPrefixLength];
        (bool prefixRead, long consumed) = await TryReadExactAsync(flow, prefix, 0).ConfigureAwait(false);
        if (!prefixRead)
            return -1;
        int expectedLength = prefix[0] == TcpExitProtocol.Version && prefix[1] == TcpExitProtocol.ConnectKind
            ? prefix[2] switch
            {
                4 => TcpExitProtocol.MinRequestLength,
                6 => TcpExitProtocol.MaxRequestLength,
                _ => 0,
            }
            : 0;
        if (expectedLength == 0 || (prefix[3] == 0 && prefix[4] == 0))
        {
            await RejectExitRequestAsync(flow).ConfigureAwait(false);
            return -1;
        }
        byte[] header = new byte[expectedLength];
        prefix.CopyTo(header, 0);
        if (!(await TryReadExactAsync(flow, header.AsMemory(prefix.Length), consumed).ConfigureAwait(false)).Success)
            return -1;
        if (!TcpExitProtocol.TryDecodeRequest(header, out TcpExitRequest? request, out _) || request is null)
        {
            await RejectExitRequestAsync(flow).ConfigureAwait(false);
            return -1;
        }
        lock (_sync)
            _lastExitRequest = request;
        return expectedLength;
    }

    private async Task<(bool Success, long Consumed)> TryReadExactAsync(
        Ts1Flow flow, Memory<byte> destination, long consumed)
    {
        int got = 0;
        while (got < destination.Length)
        {
            int read = await flow.ReadAsync(destination[got..], _lifetime.Token).ConfigureAwait(false);
            if (read > 0)
            {
                got += read;
                consumed += read;
                continue;
            }
            if (flow.IsClosed)
                return (false, consumed);
            if (flow.PeerFinReceived && (ulong)consumed >= flow.PeerFinalBytes)
                return (false, consumed);
            await Task.Delay(5, _lifetime.Token).ConfigureAwait(false);
        }
        return (true, consumed);
    }

    private async Task RejectExitRequestAsync(Ts1Flow flow)
    {
        Interlocked.Increment(ref _invalidExitHeaders);
        await WriteAllAsync(flow, TcpExitProtocol.EncodeResponse(TcpExitStatus.InvalidRequest)).ConfigureAwait(false);
        if (!flow.IsClosed)
            await flow.FinishAsync(_lifetime.Token).ConfigureAwait(false);
        await flow.WaitUntilClosedAsync(_lifetime.Token).ConfigureAwait(false);
    }

    private void RecordPrematurePayload(Ts1Flow flow)
    {
        if (flow.ReadableBytes > 0)
            Volatile.Write(ref _prematurePayloadBeforeStatus, 1);
    }

    private async Task EchoAsync(Ts1Flow flow, long consumedBeforeEcho)
    {
        byte[] buffer = new byte[4096];
        long consumed = consumedBeforeEcho;
        while (true)
        {
            int read = await flow.ReadAsync(buffer, _lifetime.Token).ConfigureAwait(false);
            if (read > 0)
            {
                consumed += read;
                await WriteAllAsync(flow, buffer.AsMemory(0, read)).ConfigureAwait(false);
                Interlocked.Add(ref _echoedBytes, read);
                continue;
            }
            if (flow.IsClosed)
                break;
            if (flow.PeerFinReceived && (ulong)consumed >= flow.PeerFinalBytes)
                break;
            await Task.Delay(5, _lifetime.Token).ConfigureAwait(false);
        }
    }

    private async Task WriteAllAsync(Ts1Flow flow, ReadOnlyMemory<byte> data)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            int written = await flow.WriteAsync(data[offset..], _lifetime.Token).ConfigureAwait(false);
            if (written > 0)
            {
                offset += written;
                continue;
            }
            if (flow.IsClosed)
                throw new IOException("The echo flow closed before all bytes were written.");
            await Task.Delay(5, _lifetime.Token).ConfigureAwait(false);
        }
    }
}

internal sealed class TestOnlyAuthenticationGate : ITs1AuthenticationGate
{
    private int _calls;
    public Exception? Failure { get; set; }
    public int Calls => Volatile.Read(ref _calls);

    public ValueTask AuthorizeAsync(Ts1AuthenticationContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _calls);
        if (Failure is not null)
            throw Failure;
        return ValueTask.CompletedTask;
    }
}

internal sealed class TestOnlySecretResolver : IClientSecretResolver
{
    private readonly object _sync = new();
    private readonly List<SecretReference> _references = new();
    private int _calls;

    public string Token { get; set; } = ClientHostTestData.CreateSyntheticToken();
    public bool ReturnNull { get; set; }
    public bool ReturnInvalidToken { get; set; }
    public Exception? Failure { get; set; }
    public int Calls => Volatile.Read(ref _calls);

    public IReadOnlyList<SecretReference> References
    {
        get { lock (_sync) return _references.ToArray(); }
    }

    public ValueTask<Secret?> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _calls);
        lock (_sync)
            _references.Add(reference);
        if (Failure is not null)
            throw Failure;
        if (ReturnNull)
            return ValueTask.FromResult<Secret?>(null);
        if (ReturnInvalidToken)
            return ValueTask.FromResult<Secret?>(Secret.FromUtf8("synthetic-invalid-token"u8));
        return ValueTask.FromResult<Secret?>(Secret.FromString(Token));
    }
}
