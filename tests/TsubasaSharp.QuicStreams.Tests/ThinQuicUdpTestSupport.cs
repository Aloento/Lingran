using System.Collections.Concurrent;
using System.Net;
using System.Threading.Channels;
using TsubasaSharp.Exit;

namespace TsubasaSharp.QuicStreams.Tests;

internal sealed class TestUdpAuthorizer : IUdpExitAuthorizer
{
    private int _calls;

    public int Calls => Volatile.Read(ref _calls);
    public ConcurrentQueue<UdpExitAuthorizationContext> Contexts { get; } = new();
    public Func<UdpExitAuthorizationContext, CancellationToken, ValueTask<bool>> Handler { get; set; } =
        static (_, ct) => { ct.ThrowIfCancellationRequested(); return ValueTask.FromResult(true); };

    public async ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _calls);
        Contexts.Enqueue(context);
        return await Handler(context, cancellationToken);
    }
}

internal sealed class TestUdpExitConnector : IUdpExitConnector
{
    private int _calls;

    public int Calls => Volatile.Read(ref _calls);
    public ConcurrentQueue<UdpExitRequest> Requests { get; } = new();
    public Func<UdpExitRequest, CancellationToken, ValueTask<IUdpExitConnection>>? Handler { get; set; }
    public Func<UdpExitRequest, CancellationToken, ValueTask<IUdpExitConnection>> DefaultHandler { get; set; } =
        static (_, _) => ValueTask.FromResult<IUdpExitConnection>(new ScriptedUdpExitConnection(echo: true));

    public async ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _calls);
        Requests.Enqueue(request);
        Func<UdpExitRequest, CancellationToken, ValueTask<IUdpExitConnection>> handler = Handler ?? DefaultHandler;
        return await handler(request, cancellationToken);
    }
}

/// <summary>In-memory upstream UDP stand-in with echo, scripted receives, oversized/error injection and teardown tracking.</summary>
internal sealed class ScriptedUdpExitConnection : IUdpExitConnection
{
    private sealed record Item(byte[]? Data, Exception? Error, bool Oversized);

    private readonly Channel<Item> _reads = Channel.CreateUnbounded<Item>();
    private readonly Channel<byte[]> _sent = Channel.CreateUnbounded<byte[]>();
    private readonly bool _echo;
    private int _disposed;
    private int _sendCalls;
    private int _receivedCount;

    public ScriptedUdpExitConnection(bool echo = false) => _echo = echo;

    public EndPoint LocalEndPoint { get; } = new IPEndPoint(IPAddress.Loopback, 40000);
    public Exception? SendFailure { get; set; }
    public TaskCompletionSource Disposed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;
    public int SendCalls => Volatile.Read(ref _sendCalls);
    public int ReceivedCount => Volatile.Read(ref _receivedCount);
    public ChannelReader<byte[]> SentReader => _sent.Reader;

    public void EnqueueUpstream(byte[] data) => _reads.Writer.TryWrite(new Item(data, null, false));
    public void EnqueueOversized() => _reads.Writer.TryWrite(new Item(null, null, true));
    public void EnqueueError(Exception error) => _reads.Writer.TryWrite(new Item(null, error, false));

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        if (IsDisposed) throw new ObjectDisposedException(nameof(ScriptedUdpExitConnection));
        cancellationToken.ThrowIfCancellationRequested();
        if (SendFailure is { } failure) throw failure;
        Interlocked.Increment(ref _sendCalls);
        byte[] copy = datagram.ToArray();
        Interlocked.Increment(ref _receivedCount);
        _sent.Writer.TryWrite(copy);
        if (_echo) _reads.Writer.TryWrite(new Item(copy, null, false));
        return ValueTask.CompletedTask;
    }

    public async ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (IsDisposed) throw new ObjectDisposedException(nameof(ScriptedUdpExitConnection));
        while (await _reads.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (!_reads.Reader.TryRead(out Item? item)) continue;
            if (item.Error is not null) throw item.Error;
            if (item.Oversized) return new UdpExitReceiveResult(0, true);
            byte[] data = item.Data!;
            if (data.Length > buffer.Length) return new UdpExitReceiveResult(0, true);
            data.CopyTo(buffer);
            return new UdpExitReceiveResult(data.Length, false);
        }
        throw new ObjectDisposedException(nameof(ScriptedUdpExitConnection));
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            Disposed.TrySetResult();
            _reads.Writer.TryComplete(new ObjectDisposedException(nameof(ScriptedUdpExitConnection)));
        }
        return ValueTask.CompletedTask;
    }
}
