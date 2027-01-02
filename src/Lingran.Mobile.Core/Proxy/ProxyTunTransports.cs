using System.Net;
using System.Threading.Channels;
using Lingran.Client.Net;
using Lingran.Entry;
using Lingran.TcpStack;

namespace Lingran.Mobile.Core.Proxy;

/// <summary>
/// UDP adapter for the mobile TUN pipeline. Each NAT local port owns one entry flow opened through
/// the client host; replies are copied into a bounded queue for the shared pipeline. A full table,
/// a full queue or a failed flow retires only that adapter and never faults the pipeline.
/// </summary>
internal sealed class ProxyDatagramTransport : IDatagramTransport
{
    private readonly Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryUdpFlow>> _open;
    private readonly int _maxSessions;
    private readonly object _sessionsGate = new();
    private readonly Dictionary<int, UdpSession> _sessions = new();
    private readonly SemaphoreSlim _sendGate = new(1, 1);
    private readonly Channel<UpstreamDatagram> _replies;
    private readonly CancellationTokenSource _disposeCts = new();
    private int _disposed;
    private long _sessionsOpened;
    private long _sessionsRetired;
    private long _datagramsSent;
    private long _repliesForwarded;
    private long _repliesDropped;
    private long _tableFullRejections;
    private long _transportFailures;

    public ProxyDatagramTransport(
        Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryUdpFlow>> open,
        MobileProxyTunClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(open);
        ArgumentNullException.ThrowIfNull(options);
        _open = open;
        _maxSessions = options.MaxUdpSessions;
        _replies = Channel.CreateBounded<UpstreamDatagram>(new BoundedChannelOptions(options.MaxQueuedReplies)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
    }

    public int ActiveSessions
    {
        get
        {
            lock (_sessionsGate)
            {
                return _sessions.Count;
            }
        }
    }

    public long SessionsOpened => Volatile.Read(ref _sessionsOpened);
    public long SessionsRetired => Volatile.Read(ref _sessionsRetired);
    public long DatagramsSent => Volatile.Read(ref _datagramsSent);
    public long RepliesForwarded => Volatile.Read(ref _repliesForwarded);
    public long RepliesDropped => Volatile.Read(ref _repliesDropped);
    public long TableFullRejections => Volatile.Read(ref _tableFullRejections);
    public long TransportFailures => Volatile.Read(ref _transportFailures);

    public ValueTask SendAsync(int localPort, DatagramEndpoint remote, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("UDP forwarding needs the full flow identity provided by the TUN pipeline.");

    public async ValueTask SendAsync(int localPort, FlowKey flow, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if ((uint)localPort > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(localPort));
        cancellationToken.ThrowIfCancellationRequested();
        await _sendGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            UdpSession? session;
            bool created = false;
            lock (_sessionsGate)
            {
                if (_sessions.TryGetValue(localPort, out UdpSession? existing))
                {
                    if (!existing.Flow.Equals(flow))
                        throw new InvalidOperationException("The UDP local port is already bound to a different flow.");
                    session = existing;
                }
                else
                {
                    if (_sessions.Count >= _maxSessions)
                    {
                        Interlocked.Increment(ref _tableFullRejections);
                        throw new InvalidOperationException("The UDP flow table is full.");
                    }

                    session = null;
                }
            }

            if (session is null)
            {
                IEntryUdpFlow entry;
                try
                {
                    IPEndPoint source = new(new System.Net.IPAddress(flow.SourceAddress.GetAddressBytes()), flow.SourcePort);
                    IPEndPoint destination = new(new System.Net.IPAddress(flow.DestinationAddress.GetAddressBytes()), flow.DestinationPort);
                    using var openCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
                    entry = await _open(source, destination, openCts.Token).ConfigureAwait(false);
                    if (entry is null)
                        throw new InvalidOperationException("The UDP flow opener returned no flow.");
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception)
                {
                    Interlocked.Increment(ref _transportFailures);
                    throw;
                }

                var candidate = new UdpSession(localPort, flow, entry);
                bool added = false;
                try
                {
                    lock (_sessionsGate)
                    {
                        if (Volatile.Read(ref _disposed) == 0 && !_sessions.ContainsKey(localPort))
                        {
                            _sessions.Add(localPort, candidate);
                            Interlocked.Increment(ref _sessionsOpened);
                            created = true;
                            added = true;
                            candidate.PumpTask = PumpAsync(candidate);
                        }
                    }
                }
                finally
                {
                    if (!added)
                    {
                        await candidate.DisposeFlowAsync().ConfigureAwait(false);
                        candidate.DisposeCts();
                    }
                }

                if (!added)
                    throw new InvalidOperationException("The UDP session could not be registered.");
                session = candidate;
            }

            try
            {
                await session.Entry.SendAsync(payload, cancellationToken).ConfigureAwait(false);
                Interlocked.Increment(ref _datagramsSent);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                if (created)
                {
                    Retire(session);
                }

                throw;
            }
            catch
            {
                Interlocked.Increment(ref _transportFailures);
                Retire(session);
                throw;
            }
        }
        finally
        {
            _sendGate.Release();
        }
    }

    public void Release(int localPort)
    {
        UdpSession? session;
        lock (_sessionsGate)
        {
            if (!_sessions.Remove(localPort, out session))
            {
                return;
            }

            Interlocked.Increment(ref _sessionsRetired);
        }

        session.Cancel();
        Task? pump = session.PumpTask;
        if (pump is null || pump.IsCompleted)
        {
            _ = session.DisposeFlowAsync();
        }
    }

    public async ValueTask<UpstreamDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            while (await _replies.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                if (_replies.Reader.TryRead(out UpstreamDatagram item))
                {
                    return item;
                }
            }

            return null;
        }
        catch (ChannelClosedException)
        {
            return null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try { _disposeCts.Cancel(); } catch (ObjectDisposedException) { }
        _replies.Writer.TryComplete();
        UdpSession[] sessions;
        lock (_sessionsGate)
        {
            sessions = _sessions.Values.ToArray();
            _sessions.Clear();
            if (sessions.Length != 0)
            {
                Interlocked.Add(ref _sessionsRetired, sessions.Length);
            }
        }

        foreach (UdpSession session in sessions)
        {
            session.Cancel();
        }

        try
        {
            await Task.WhenAll(sessions.Select(static session => session.PumpTask ?? Task.CompletedTask)).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }

        foreach (UdpSession session in sessions)
        {
            await session.DisposeFlowAsync().ConfigureAwait(false);
            session.DisposeCts();
        }
    }

    private async Task PumpAsync(UdpSession session)
    {
        CancellationToken token = session.Cts.Token;
        try
        {
            while (!token.IsCancellationRequested)
            {
                EntryDatagram? datagram;
                try
                {
                    datagram = await session.Entry.ReceiveAsync(token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception)
                {
                    Interlocked.Increment(ref _transportFailures);
                    break;
                }

                if (datagram is null)
                {
                    break;
                }

                byte[] payload = datagram.Value.Payload.ToArray();
                var item = new UpstreamDatagram(
                    session.LocalPort,
                    new DatagramEndpoint(session.Flow.DestinationAddress, session.Flow.DestinationPort),
                    payload);
                if (!_replies.Writer.TryWrite(item))
                {
                    Interlocked.Increment(ref _repliesDropped);
                    break;
                }

                Interlocked.Increment(ref _repliesForwarded);
            }
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _transportFailures);
        }
        finally
        {
            Retire(session);
            await session.DisposeFlowAsync().ConfigureAwait(false);
            session.DisposeCts();
        }
    }

    private void Retire(UdpSession session)
    {
        bool removed = false;
        lock (_sessionsGate)
        {
            if (_sessions.TryGetValue(session.LocalPort, out UdpSession? current) && ReferenceEquals(current, session))
            {
                _sessions.Remove(session.LocalPort);
                removed = true;
                Interlocked.Increment(ref _sessionsRetired);
            }
        }

        session.Cancel();
        _ = removed;
    }

    private sealed class UdpSession
    {
        private int _flowDisposed;
        private int _ctsDisposed;

        public UdpSession(int localPort, FlowKey flow, IEntryUdpFlow entry)
        {
            LocalPort = localPort;
            Flow = flow;
            Entry = entry;
        }

        public int LocalPort { get; }
        public FlowKey Flow { get; }
        public IEntryUdpFlow Entry { get; }
        public CancellationTokenSource Cts { get; } = new();
        public Task? PumpTask { get; set; }

        public void Cancel()
        {
            try
            {
                Cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        public async ValueTask DisposeFlowAsync()
        {
            if (Interlocked.Exchange(ref _flowDisposed, 1) != 0)
            {
                return;
            }

            try
            {
                await Entry.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }

        public void DisposeCts()
        {
            if (Interlocked.Exchange(ref _ctsDisposed, 1) != 0)
            {
                return;
            }

            Cts.Dispose();
        }
    }
}

/// <summary>
/// ICMP echo adapter for the mobile TUN pipeline. Echo requests are bounded and time-limited;
/// dispatch failures, timeouts and an exhausted concurrency budget are reported as no reply.
/// </summary>
internal sealed class ProxyIcmpTransport : IIcmpEchoTransport
{
    private readonly Func<IPEndPoint, IPAddress, CancellationToken, ValueTask<IEntryIcmpFlow>> _open;
    private readonly SemaphoreSlim _gate;
    private readonly TimeSpan _timeout;
    private int _disposed;
    private int _active;
    private long _requests;
    private long _replies;
    private long _emptyReplies;
    private long _timedOut;
    private long _busy;
    private long _failures;

    public ProxyIcmpTransport(
        Func<IPEndPoint, IPAddress, CancellationToken, ValueTask<IEntryIcmpFlow>> open,
        MobileProxyTunClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(open);
        ArgumentNullException.ThrowIfNull(options);
        _open = open;
        _gate = new SemaphoreSlim(options.MaxConcurrentIcmp, options.MaxConcurrentIcmp);
        _timeout = options.IcmpTimeout;
    }

    public long Requests => Volatile.Read(ref _requests);
    public long Replies => Volatile.Read(ref _replies);
    public long EmptyReplies => Volatile.Read(ref _emptyReplies);
    public long TimedOut => Volatile.Read(ref _timedOut);
    public long Busy => Volatile.Read(ref _busy);
    public long Failures => Volatile.Read(ref _failures);
    public int Active => Volatile.Read(ref _active);

    public async ValueTask<ReadOnlyMemory<byte>?> EchoAsync(
        FlowKey flow, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            Interlocked.Increment(ref _busy);
            return null;
        }

        try
        {
            if (!_gate.Wait(0))
            {
                Interlocked.Increment(ref _busy);
                return null;
            }
        }
        catch (ObjectDisposedException)
        {
            return null;
        }

        Interlocked.Increment(ref _requests);
        Interlocked.Increment(ref _active);
        IEntryIcmpFlow? entry = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_timeout);
            try
            {
                IPEndPoint source = new(new System.Net.IPAddress(flow.SourceAddress.GetAddressBytes()), 0);
                IPAddress destination = new(flow.DestinationAddress.GetAddressBytes());
                entry = await _open(source, destination, timeout.Token).ConfigureAwait(false);
                if (entry is null)
                {
                    Interlocked.Increment(ref _failures);
                    return null;
                }

                ReadOnlyMemory<byte>? reply = await entry.EchoAsync(payload, timeout.Token).ConfigureAwait(false);
                if (reply is { Length: > 0 } memory)
                {
                    byte[] copy = memory.ToArray();
                    Interlocked.Increment(ref _replies);
                    return copy;
                }

                if (cancellationToken.IsCancellationRequested)
                {
                    Interlocked.Increment(ref _timedOut);
                }
                else if (timeout.IsCancellationRequested)
                {
                    Interlocked.Increment(ref _timedOut);
                }
                else
                {
                    Interlocked.Increment(ref _emptyReplies);
                }

                return null;
            }
            catch (OperationCanceledException)
            {
                Interlocked.Increment(ref _timedOut);
                return null;
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _failures);
                return null;
            }
        }
        finally
        {
            if (entry is not null)
            {
                try { await entry.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }

            Interlocked.Decrement(ref _active);
            _gate.Release();
        }
    }

    public void Dispose()
    {
        Interlocked.Exchange(ref _disposed, 1);
    }
}

/// <summary>Opens each accepted TUN TCP flow through the client host and wraps it as a stream.</summary>
internal sealed class ProxyTcpHandler : ITcpConnectionHandler
{
    private readonly Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryTcpFlow>> _open;
    private long _flowsOpened;
    private long _flowsFailed;
    private int _flowsActive;

    public ProxyTcpHandler(Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryTcpFlow>> open)
    {
        ArgumentNullException.ThrowIfNull(open);
        _open = open;
    }

    public long FlowsOpened => Volatile.Read(ref _flowsOpened);
    public long FlowsFailed => Volatile.Read(ref _flowsFailed);
    public int FlowsActive => Volatile.Read(ref _flowsActive);

    public async ValueTask<Stream> HandleAsync(TcpFlowContext context, CancellationToken cancellationToken)
    {
        IEntryTcpFlow? flow = null;
        try
        {
            flow = await _open(context.Source, context.Destination, cancellationToken).ConfigureAwait(false);
            if (flow is null)
                throw new InvalidOperationException("The TUN TCP flow opener returned no flow.");
            Interlocked.Increment(ref _flowsOpened);
            Interlocked.Increment(ref _flowsActive);
            return new EntryTcpFlowStream(flow, () => Interlocked.Decrement(ref _flowsActive));
        }
        catch
        {
            Interlocked.Increment(ref _flowsFailed);
            if (flow is not null)
            {
                try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }

            throw;
        }
    }
}

internal sealed class EntryTcpFlowStream : Stream, IHalfCloseableStream
{
    private readonly IEntryTcpFlow _flow;
    private readonly Action _onDisposed;
    private int _disposed;

    public EntryTcpFlowStream(IEntryTcpFlow flow, Action onDisposed)
    {
        _flow = flow;
        _onDisposed = onDisposed;
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Flush() { }
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        _flow.ReadAsync(buffer, cancellationToken);

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        _flow.WriteAsync(buffer, cancellationToken);

    public ValueTask CompleteWritingAsync(CancellationToken cancellationToken = default) =>
        _flow.CompleteWritesAsync(cancellationToken);

    public override ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return ValueTask.CompletedTask;
        GC.SuppressFinalize(this);
        _onDisposed();
        return _flow.DisposeAsync();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _onDisposed();
            try { _flow.DisposeAsync().AsTask().GetAwaiter().GetResult(); } catch (Exception) { }
        }

        base.Dispose(disposing);
    }
}