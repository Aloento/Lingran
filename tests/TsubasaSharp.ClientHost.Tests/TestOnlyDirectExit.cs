using System.Collections.Concurrent;
using System.Net;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Config;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.Nodes;

namespace TsubasaSharp.ClientHost.Tests;

/// <summary>
/// In-process fake of the thin direct TCP-exit seam. It has no carrier, socket or TS1 runtime;
/// it only records requests and echoes bytes through the Entry relay.
/// </summary>
internal sealed class TestOnlyDirectExit : IClientHostDirectTcpExit, IClientHostDirectExitEndpoint
{
    private readonly object _sync = new();
    private readonly List<TcpExitRequest> _requests = [];
    private readonly List<EchoFlow> _flows = [];
    private int _startCalls;
    private int _closeCalls;
    private int _acceptedFlowCount;
    private long _echoedBytes;
    private int _state = (int)ClientRuntimeState.Idle;

    public TestOnlyDirectExit(string nodeId = ClientHostTestData.NodeId) => NodeId = nodeId;

    public string NodeId { get; }
    public IPEndPoint? ConnectedRemoteEndPoint { get; set; } = new(IPAddress.Parse("198.51.100.10"), 4433);
    public ClientCarrierKind CarrierKind => ClientCarrierKind.QuicStream;
    public ClientRuntimeState State
    {
        get => (ClientRuntimeState)Volatile.Read(ref _state);
        set => Volatile.Write(ref _state, (int)value);
    }

    public bool Healthy
    {
        get => State == ClientRuntimeState.Connected;
        set => State = value ? ClientRuntimeState.Connected : ClientRuntimeState.Unavailable;
    }

    public TcpExitStatus ExitStatus { get; set; } = TcpExitStatus.Success;
    public TaskCompletionSource? ExitStatusGate { get; set; }
    public int StartCalls => Volatile.Read(ref _startCalls);
    public int CloseCalls => Volatile.Read(ref _closeCalls);
    public int ConnectCalls => StartCalls;
    public int HealthCalls => StartCalls;
    public int AcceptedFlowCount => Volatile.Read(ref _acceptedFlowCount);
    public long EchoedBytes => Interlocked.Read(ref _echoedBytes);
    public ConcurrentQueue<Exception> ServerErrors { get; } = new();

    public TcpExitRequest? LastExitRequest
    {
        get { lock (_sync) return _requests.Count == 0 ? null : _requests[^1]; }
    }

    public EchoFlow? LastAcceptedFlow
    {
        get { lock (_sync) return _flows.Count == 0 ? null : _flows[^1]; }
    }

    public ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _startCalls);
        if (State == ClientRuntimeState.Idle)
            State = ClientRuntimeState.Connected;
        return ValueTask.CompletedTask;
    }

    public async ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TaskCompletionSource? gate = ExitStatusGate;
        if (gate is not null)
            await gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        lock (_sync)
            _requests.Add(request);
        Interlocked.Increment(ref _acceptedFlowCount);
        if (State != ClientRuntimeState.Connected)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct exit is not connected.");
        TcpExitStatus status = ExitStatus;
        if (status != TcpExitStatus.Success)
            throw Map(status);
        EchoFlow flow;
        lock (_sync)
        {
            flow = new EchoFlow(this, _flows.Count + 1);
            _flows.Add(flow);
        }
        return flow;
    }

    internal void AddEchoed(long count) => Interlocked.Add(ref _echoedBytes, count);

    public ValueTask CloseAsync()
    {
        Interlocked.Increment(ref _closeCalls);
        if (State != ClientRuntimeState.Closed)
            State = ClientRuntimeState.Closed;
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    private static EntryFlowDispatchException Map(TcpExitStatus status) => status switch
    {
        TcpExitStatus.Denied => new EntryFlowDispatchException(EntryFlowFailure.Denied, "The direct exit denied this TCP destination."),
        TcpExitStatus.ConnectionRefused => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct exit could not connect: connection refused."),
        TcpExitStatus.Timeout => new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The direct exit timed out while connecting."),
        TcpExitStatus.ConnectFailed => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct exit could not connect."),
        TcpExitStatus.LimitExceeded => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct exit cannot admit this TCP flow right now."),
        TcpExitStatus.InvalidRequest => new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The direct exit rejected this TCP destination as invalid."),
        TcpExitStatus.Unavailable => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct exit is not available for this TCP flow."),
        _ => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct exit returned an unsupported TCP exit status."),
    };
}

internal sealed class EchoFlow : IEntryTcpFlow
{
    private readonly TestOnlyDirectExit _owner;
    private readonly object _sync = new();
    private readonly MemoryStream _buffer = new();
    private TaskCompletionSource _signal = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _readOffset;
    private bool _writesCompleted;
    private bool _disposed;

    public EchoFlow(TestOnlyDirectExit owner, int flowId)
    {
        _owner = owner;
        FlowId = flowId;
    }

    public int FlowId { get; }
    public bool IsClosed { get { lock (_sync) return _disposed; } }

    public ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _buffer.Write(source.Span);
        }
        _owner.AddEchoed(source.Length);
        Signal();
        return ValueTask.CompletedTask;
    }

    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        while (true)
        {
            Task wait;
            lock (_sync)
            {
                if (_disposed)
                    return 0;
                int available = (int)_buffer.Length - _readOffset;
                if (available > 0)
                {
                    byte[] all = _buffer.GetBuffer();
                    int count = Math.Min(available, destination.Length);
                    all.AsSpan(_readOffset, count).CopyTo(destination.Span);
                    _readOffset += count;
                    return count;
                }
                if (_writesCompleted)
                    return 0;
                wait = _signal.Task;
            }
            await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
            _writesCompleted = true;
        Signal();
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        lock (_sync)
            _disposed = true;
        Signal();
        return ValueTask.CompletedTask;
    }

    private void Signal()
    {
        TaskCompletionSource previous;
        lock (_sync)
        {
            previous = _signal;
            _signal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        previous.TrySetResult();
    }
}

internal sealed class TestOnlySecretResolver : IClientSecretResolver
{
    private readonly object _sync = new();
    private readonly List<SecretReference> _references = [];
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
