using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using TsubasaSharp.V1.Entry.Authentication;

namespace TsubasaSharp.V1.Entry.Tests;

internal sealed class TestDispatcher : IEntryFlowDispatcher
{
    private int _tcpCalls;
    private int _udpCalls;

    public ConcurrentQueue<EntryFlowRequest> TcpRequests { get; } = new();
    public ConcurrentQueue<EntryFlowRequest> UdpRequests { get; } = new();
    public Func<EntryFlowRequest, CancellationToken, ValueTask<IEntryTcpFlow?>>? OnTcp { get; set; }
    public Func<EntryFlowRequest, CancellationToken, ValueTask<IEntryUdpFlow?>>? OnUdp { get; set; }
    public int TcpCallCount => Volatile.Read(ref _tcpCalls);
    public int UdpCallCount => Volatile.Read(ref _udpCalls);

    public async ValueTask<IEntryTcpFlow> DispatchTcpAsync(EntryFlowRequest request, CancellationToken cancellationToken)
    {
        TcpRequests.Enqueue(request);
        Interlocked.Increment(ref _tcpCalls);
        Func<EntryFlowRequest, CancellationToken, ValueTask<IEntryTcpFlow?>>? handler = OnTcp;
        if (handler is null)
            throw new InvalidOperationException("Unexpected TCP dispatch in this test.");
        IEntryTcpFlow? flow = await handler(request, cancellationToken);
        return flow!;
    }

    public async ValueTask<IEntryUdpFlow> DispatchUdpAsync(EntryFlowRequest request, CancellationToken cancellationToken)
    {
        UdpRequests.Enqueue(request);
        Interlocked.Increment(ref _udpCalls);
        Func<EntryFlowRequest, CancellationToken, ValueTask<IEntryUdpFlow?>>? handler = OnUdp;
        if (handler is null)
            throw new InvalidOperationException("Unexpected UDP dispatch in this test.");
        IEntryUdpFlow? flow = await handler(request, cancellationToken);
        return flow!;
    }
}

internal sealed class ChannelTcpFlow : IEntryTcpFlow
{
    private readonly Channel<byte[]> _written = Channel.CreateUnbounded<byte[]>();
    private readonly Channel<byte[]> _responses = Channel.CreateUnbounded<byte[]>();
    private readonly TaskCompletionSource _writesCompleted = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private byte[]? _pending;
    private int _pendingOffset;
    private int _disposeCount;
    private int _completeWritesCount;

    public ChannelReader<byte[]> Written => _written.Reader;
    public ChannelWriter<byte[]> Responses => _responses.Writer;
    public Task WritesCompleted => _writesCompleted.Task;
    public int DisposeCount => Volatile.Read(ref _disposeCount);
    public int CompleteWritesCount => Volatile.Read(ref _completeWritesCount);

    public ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!source.IsEmpty && !_written.Writer.TryWrite(source.ToArray()))
            throw new ChannelClosedException();
        return ValueTask.CompletedTask;
    }

    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _completeWritesCount);
        _writesCompleted.TrySetResult();
        _written.Writer.TryComplete();
        return ValueTask.CompletedTask;
    }

    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        if (_pending is not null)
        {
            int pendingRemaining = _pending.Length - _pendingOffset;
            if (pendingRemaining > 0)
                return CopyPending(destination.Span);
            _pending = null;
            _pendingOffset = 0;
        }

        while (await _responses.Reader.WaitToReadAsync(cancellationToken))
        {
            if (!_responses.Reader.TryRead(out byte[]? chunk) || chunk.Length == 0)
                continue;
            _pending = chunk;
            _pendingOffset = 0;
            return CopyPending(destination.Span);
        }

        return 0;
    }

    private int CopyPending(Span<byte> destination)
    {
        byte[] pending = _pending!;
        int count = Math.Min(pending.Length - _pendingOffset, destination.Length);
        pending.AsSpan(_pendingOffset, count).CopyTo(destination);
        _pendingOffset += count;
        if (_pendingOffset == pending.Length)
        {
            _pending = null;
            _pendingOffset = 0;
        }

        return count;
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Increment(ref _disposeCount);
        _written.Writer.TryComplete();
        _responses.Writer.TryComplete();
        return ValueTask.CompletedTask;
    }
}

internal sealed class ChannelUdpFlow : IEntryUdpFlow
{
    private readonly Channel<byte[]> _sent = Channel.CreateUnbounded<byte[]>();
    private readonly Channel<byte[]?> _responses = Channel.CreateUnbounded<byte[]?>();
    private int _disposeCount;

    public ChannelReader<byte[]> Sent => _sent.Reader;
    public ChannelWriter<byte[]?> Responses => _responses.Writer;
    public int DisposeCount => Volatile.Read(ref _disposeCount);

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!_sent.Writer.TryWrite(datagram.ToArray()))
            throw new ChannelClosedException();
        return ValueTask.CompletedTask;
    }

    public async ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        while (await _responses.Reader.WaitToReadAsync(cancellationToken))
        {
            if (_responses.Reader.TryRead(out byte[]? datagram))
                return datagram is null ? null : new EntryDatagram(datagram);
        }

        return null;
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Increment(ref _disposeCount);
        _responses.Writer.TryComplete();
        _sent.Writer.TryComplete();
        return ValueTask.CompletedTask;
    }
}

internal sealed class TestVerifier : IEntryCredentialVerifier
{
    public const string UserName = "example-user";
    public const string ProofText = "example-proof-0001";
    private static readonly byte[] ExpectedUserName = Encoding.UTF8.GetBytes(UserName);
    private static readonly byte[] ExpectedProof = Encoding.UTF8.GetBytes(ProofText);
    private int _calls;

    public int Calls => Volatile.Read(ref _calls);
    public bool Throw { get; set; }

    public ValueTask<bool> VerifyAsync(
        ReadOnlyMemory<byte> username,
        ReadOnlyMemory<byte> offeredProof,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _calls);
        if (Throw)
            throw new InvalidOperationException("Synthetic verifier failure.");
        bool accepted = CryptographicOperations.FixedTimeEquals(username.Span, ExpectedUserName)
            & CryptographicOperations.FixedTimeEquals(offeredProof.Span, ExpectedProof);
        return ValueTask.FromResult(accepted);
    }
}
