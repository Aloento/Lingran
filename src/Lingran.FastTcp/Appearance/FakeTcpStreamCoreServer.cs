using System.Net;
using System.Threading.Channels;
using Lingran.StreamCore;

namespace Lingran.FastTcp.Appearance;

public sealed record FakeTcpStreamCoreAcceptedSession(
    FakeTcpAppearanceSessionTransport Transport, StreamCoreSessionContext Context,
    IPEndPoint RemoteEndPoint, IPEndPoint LocalEndPoint);

/// <summary>
/// Glue between the fake-TCP appearance server and the existing StreamCore cookie-handshake server. Accepted
/// pseudo-TCP transports remain owned by this server until the caller takes them; the caller then passes the transport
/// and session context to StreamCore.Security (CreateServerAsync) and the existing TLS 1.3 / TS1Q / TcpExit path.
/// </summary>
public sealed class FakeTcpStreamCoreServer : IAsyncDisposable
{
    private readonly FakeTcpAppearanceServer _appearance;
    private readonly StreamCoreHandshakeServer _handshake;
    private readonly Channel<FakeTcpStreamCoreAcceptedSession> _accepted = Channel.CreateUnbounded<FakeTcpStreamCoreAcceptedSession>();
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Task _acceptLoop;
    private readonly List<Task> _handshakeTasks = [];
    private readonly object _tasksGate = new();
    private int _disposed;
    private long _handshakeDrops;
    private Exception? _lastHandshakeError;

    public FakeTcpStreamCoreServer(FakeTcpAppearanceServerOptions options, Action<byte[]> sendPacket,
        StreamCoreHandshakeServerOptions? handshakeOptions = null)
    {
        _appearance = new FakeTcpAppearanceServer(options, sendPacket);
        _handshake = new StreamCoreHandshakeServer(handshakeOptions);
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    public FakeTcpAppearanceServer Appearance => _appearance;
    public StreamCoreHandshakeServer HandshakeServer => _handshake;
    public long HandshakeDroppedDatagrams => Interlocked.Read(ref _handshakeDrops);
    public Exception? LastHandshakeError => Volatile.Read(ref _lastHandshakeError);

    public void ProcessIncomingPacket(ReadOnlyMemory<byte> raw, bool loopbackHint = false)
        => _appearance.ProcessIncomingPacket(raw, loopbackHint);

    public async ValueTask<FakeTcpStreamCoreAcceptedSession> AcceptAsync(CancellationToken cancellationToken = default)
        => await _accepted.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_lifetime.IsCancellationRequested)
            {
                FakeTcpAppearanceAcceptedClient client = await _appearance.AcceptAsync(_lifetime.Token).ConfigureAwait(false);
                Task task = HandleHandshakeAsync(client);
                lock (_tasksGate) _handshakeTasks.Add(task);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception exception) { _accepted.Writer.TryComplete(exception); }
    }

    private async Task HandleHandshakeAsync(FakeTcpAppearanceAcceptedClient client)
    {
        bool handedOff = false;
        try
        {
            byte[] buffer = new byte[2048];
            byte[] response = new byte[256];
            while (!_lifetime.IsCancellationRequested)
            {
                int length = await client.Transport.ReceiveAsync(buffer, _lifetime.Token).ConfigureAwait(false);
                StreamCoreHandshakeDecision decision = _handshake.ProcessDatagram(buffer.AsSpan(0, length), client.RemoteEndPoint, Environment.TickCount64, response);
                if (decision.Action == StreamCoreHandshakeAction.Drop)
                {
                    Interlocked.Increment(ref _handshakeDrops);
                    continue;
                }
                await client.Transport.SendAsync(response.AsMemory(0, decision.ResponseLength), _lifetime.Token).ConfigureAwait(false);
                if (decision.Action == StreamCoreHandshakeAction.SendAccept && decision.AcceptedContext is { } context)
                {
                    var accepted = new FakeTcpStreamCoreAcceptedSession(client.Transport, context, client.RemoteEndPoint, client.LocalEndPoint);
                    if (_accepted.Writer.TryWrite(accepted)) { handedOff = true; return; }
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

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _lifetime.Cancel();
        _accepted.Writer.TryComplete();
        try { await _appearance.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        try { await _acceptLoop.ConfigureAwait(false); } catch (Exception) { }
        Task[] tasks;
        lock (_tasksGate) tasks = [.. _handshakeTasks];
        foreach (Task task in tasks) { try { await task.ConfigureAwait(false); } catch (Exception) { } }
        while (_accepted.Reader.TryRead(out FakeTcpStreamCoreAcceptedSession? pending))
            try { await pending.Transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        _handshake.Dispose();
        _lifetime.Dispose();
    }
}