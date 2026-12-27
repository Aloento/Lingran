using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.FakeTcp;

namespace TsubasaSharp.DatagramCarrier.Tests;

internal sealed class TestCarrierWire : IFakeTcpCarrierWire
{
    private readonly Channel<byte[]> _incoming = Channel.CreateUnbounded<byte[]>();
    private readonly object _gate = new();
    private readonly List<byte[]> _sent = new();
    private readonly List<bool> _capCalls = new();
    private int _closeCalls;

    public AddressFamily AddressFamily { get; init; } = AddressFamily.InterNetwork;
    public IPEndPoint LocalEndPoint { get; init; } = new(IPAddress.Loopback, 41000);
    public IPEndPoint RemoteEndPoint { get; init; } = new(IPAddress.Loopback, 42000);
    public Exception? ReceiveError { get; set; }
    public Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask>? SendHandler { get; set; }
    public bool IsOpen => Volatile.Read(ref _closeCalls) == 0;

    public IReadOnlyList<byte[]> Sent
    {
        get { lock (_gate) return _sent.Select(static bytes => bytes.ToArray()).ToArray(); }
    }

    public IReadOnlyList<bool> Cap312Calls
    {
        get { lock (_gate) return _capCalls.ToArray(); }
    }

    public int CloseCalls => Volatile.Read(ref _closeCalls);

    public void Push(ReadOnlySpan<byte> payload) => _incoming.Writer.TryWrite(payload.ToArray());
    public void Complete() => _incoming.Writer.TryComplete();

    public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
    {
        if (ReceiveError is { } error)
            return await Task.FromException<byte[]?>(error).ConfigureAwait(false);
        try
        {
            return await _incoming.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException)
        {
            return null;
        }
    }

    public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
            _sent.Add(datagram.ToArray());
        if (SendHandler is { } handler)
            await handler(datagram, cancellationToken).ConfigureAwait(false);
    }

    public bool TrySend(ReadOnlyMemory<byte> datagram)
    {
        if (Volatile.Read(ref _closeCalls) != 0 || SendHandler is not null) return false;
        lock (_gate) _sent.Add(datagram.ToArray());
        return true;
    }

    public void SetUsesCap312(bool value)
    {
        lock (_gate) _capCalls.Add(value);
    }

    public void Close()
    {
        Interlocked.Increment(ref _closeCalls);
        _incoming.Writer.TryComplete();
    }
}

internal sealed record TestListenerSend(IPEndPoint RemoteEndPoint, byte[] Payload);

internal sealed class TestListenerWire : IFakeTcpListenerWire
{
    private readonly Channel<DatagramTcpDatagram> _incoming = Channel.CreateUnbounded<DatagramTcpDatagram>();
    private readonly object _gate = new();
    private readonly List<TestListenerSend> _sent = new();
    private readonly List<IPEndPoint> _closedPeers = new();
    private readonly List<(IPEndPoint Remote, bool Value)> _capCalls = new();
    private int _closeCalls;

    public AddressFamily AddressFamily { get; init; } = AddressFamily.InterNetwork;
    public IPEndPoint LocalEndPoint { get; init; } = new(IPAddress.Loopback, 43000);
    public int Port => LocalEndPoint.Port;
    public int PeerCount { get; set; } = 1;
    public bool SendResult { get; set; } = true;
    public bool ClosePeerResult { get; set; } = true;
    public Func<IPEndPoint, ReadOnlyMemory<byte>, bool>? SendHandler { get; set; }
    public Func<IPEndPoint, bool>? IsPeerEstablishedHandler { get; set; }

    public IReadOnlyList<TestListenerSend> Sent
    {
        get { lock (_gate) return _sent.Select(static s => new TestListenerSend(s.RemoteEndPoint, s.Payload.ToArray())).ToArray(); }
    }

    public IReadOnlyList<IPEndPoint> ClosedPeers
    {
        get { lock (_gate) return _closedPeers.ToArray(); }
    }

    public IReadOnlyList<(IPEndPoint Remote, bool Value)> Cap312Calls
    {
        get { lock (_gate) return _capCalls.ToArray(); }
    }

    public int CloseCalls => Volatile.Read(ref _closeCalls);

    public void Push(IPEndPoint remote, ReadOnlySpan<byte> payload, bool push = true)
    {
        byte[] copy = payload.ToArray();
        DatagramTcpDatagram datagram = remote.AddressFamily == AddressFamily.InterNetworkV6
            ? new DatagramTcpDatagram(new Ipv6EndPoint(Ipv6Address.FromIPAddress(remote.Address), (ushort)remote.Port), copy, push)
            : new DatagramTcpDatagram(new Ipv4EndPoint(Ipv4Address.FromIPAddress(remote.Address), (ushort)remote.Port), copy, push);
        _incoming.Writer.TryWrite(datagram);
    }

    public void Complete() => _incoming.Writer.TryComplete();
    public void Fail(Exception error) => _incoming.Writer.TryComplete(error);

    public async ValueTask<DatagramTcpDatagram?> ReceiveAsync(CancellationToken cancellationToken)
    {
        while (await _incoming.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (_incoming.Reader.TryRead(out DatagramTcpDatagram? datagram))
                return datagram;
        }
        return null;
    }

    public bool Send(IPEndPoint remote, ReadOnlyMemory<byte> datagram)
    {
        lock (_gate)
            _sent.Add(new TestListenerSend(remote, datagram.ToArray()));
        if (SendHandler is { } handler)
            return handler(remote, datagram);
        return SendResult;
    }

    public bool SetUsesCap312(IPEndPoint remote, bool value)
    {
        lock (_gate) _capCalls.Add((remote, value));
        return true;
    }

    public bool ClosePeer(IPEndPoint remote)
    {
        lock (_gate) _closedPeers.Add(remote);
        return ClosePeerResult;
    }

    public bool IsPeerEstablished(IPEndPoint remote) => IsPeerEstablishedHandler?.Invoke(remote) ?? true;

    public void Close()
    {
        Interlocked.Increment(ref _closeCalls);
        _incoming.Writer.TryComplete();
    }
}

internal static class TestWait
{
    public static async Task UntilAsync(Func<bool> condition, string description, int timeoutMs = 5000)
    {
        Stopwatch watch = Stopwatch.StartNew();
        while (!condition())
        {
            if (watch.ElapsedMilliseconds > timeoutMs)
                throw new Xunit.Sdk.XunitException("Timed out waiting for " + description);
            await Task.Delay(10).ConfigureAwait(false);
        }
    }
}
