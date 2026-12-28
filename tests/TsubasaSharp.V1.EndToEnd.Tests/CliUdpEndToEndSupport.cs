using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.Exit;

namespace TsubasaSharp.V1.EndToEnd.Tests;

/// <summary>Documentation-only numeric UDP destinations used by the compiled CLI tests.</summary>
internal static class CliUdpTargets
{
    public static readonly IPAddress Ipv4 = IPAddress.Parse("203.0.113.20");
    public static readonly IPAddress Ipv6 = IPAddress.Parse("2001:db8::20");
}

/// <summary>Test-only loopback UDP echo upstream. The exit connector maps the documentation target to it.</summary>
internal sealed class CliUdpEchoServer : IAsyncDisposable
{
    private readonly Socket _socket;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Task _echoTask;
    private int _disposed;
    private long _receivedDatagrams;
    private Exception? _unexpectedError;

    private CliUdpEchoServer(Socket socket)
    {
        _socket = socket;
        EndPoint = (IPEndPoint)socket.LocalEndPoint!;
        _echoTask = Task.Run(EchoLoopAsync);
    }

    public IPEndPoint EndPoint { get; }
    public int Port => EndPoint.Port;
    public long ReceivedDatagrams => Volatile.Read(ref _receivedDatagrams);
    public Exception? UnexpectedError => Volatile.Read(ref _unexpectedError);

    public static CliUdpEchoServer Start(IPAddress loopback)
    {
        var socket = new Socket(loopback.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (loopback.AddressFamily == AddressFamily.InterNetworkV6)
                socket.DualMode = false;
            socket.Bind(new IPEndPoint(loopback, 0));
            return new CliUdpEchoServer(socket);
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
                SocketReceiveFromResult received = await _socket.ReceiveFromAsync(
                    buffer, SocketFlags.None, new IPEndPoint(any, 0), _lifetime.Token).ConfigureAwait(false);
                Interlocked.Increment(ref _receivedDatagrams);
                await _socket.SendToAsync(
                    buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None,
                    received.RemoteEndPoint, _lifetime.Token).ConfigureAwait(false);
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
        catch (Exception exception)
        {
            Volatile.Write(ref _unexpectedError, exception);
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

/// <summary>Test-only mutable server-side UDP authorizer. It defaults to deny.</summary>
internal sealed class MutableUdpExitAuthorizer : IUdpExitAuthorizer
{
    private readonly ConcurrentQueue<UdpExitAuthorizationContext> _calls = new();
    private Func<UdpExitAuthorizationContext, bool> _policy = static _ => false;

    public int Calls => _calls.Count;
    public IReadOnlyList<UdpExitAuthorizationContext> CallLog => _calls.ToArray();

    public void SetPolicy(Func<UdpExitAuthorizationContext, bool> policy)
        => Volatile.Write(ref _policy, policy ?? throw new ArgumentNullException(nameof(policy)));

    public ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        _calls.Enqueue(context);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(Volatile.Read(ref _policy)(context));
    }
}

/// <summary>Observing wrapper around the real UDP socket connector; mapping is test-only.</summary>
internal sealed class ObservingUdpExitConnector : IUdpExitConnector
{
    private readonly IUdpExitConnector _inner;
    private readonly ConcurrentQueue<UdpExitRequest> _requests = new();
    private readonly ConcurrentQueue<ObservedUdpExitConnection> _connections = new();
    private int _calls;

    public ObservingUdpExitConnector(IUdpExitConnector inner) => _inner = inner;

    public Func<UdpExitRequest, UdpExitRequest>? MapRequest { get; set; }
    public int Calls => Volatile.Read(ref _calls);
    public IReadOnlyList<UdpExitRequest> Requests => _requests.ToArray();
    public IReadOnlyList<ObservedUdpExitConnection> Connections => _connections.ToArray();
    public int OpenConnections => Connections.Count(connection => !connection.IsDisposed);
    public int DisposedConnections => Connections.Count(connection => connection.IsDisposed);

    public async ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _calls);
        _requests.Enqueue(request);
        UdpExitRequest mapped = MapRequest is null ? request : MapRequest(request);
        IUdpExitConnection connection = await _inner.ConnectAsync(mapped, cancellationToken).ConfigureAwait(false);
        var observed = new ObservedUdpExitConnection(connection);
        _connections.Enqueue(observed);
        return observed;
    }
}

internal sealed class ObservedUdpExitConnection : IUdpExitConnection
{
    private readonly IUdpExitConnection _inner;
    private int _disposed;
    private long _sentDatagrams;
    private long _receivedDatagrams;

    public ObservedUdpExitConnection(IUdpExitConnection inner) => _inner = inner;

    public EndPoint LocalEndPoint => _inner.LocalEndPoint;
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;
    public long SentDatagrams => Interlocked.Read(ref _sentDatagrams);
    public long ReceivedDatagrams => Interlocked.Read(ref _receivedDatagrams);

    public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        await _inner.SendAsync(datagram, cancellationToken).ConfigureAwait(false);
        Interlocked.Increment(ref _sentDatagrams);
    }

    public async ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        UdpExitReceiveResult result = await _inner.ReceiveAsync(buffer, cancellationToken).ConfigureAwait(false);
        if (result.Length > 0)
            Interlocked.Increment(ref _receivedDatagrams);
        return result;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        await _inner.DisposeAsync().ConfigureAwait(false);
    }
}

internal sealed record CliSocks5UdpReply(IPAddress? Address, int Port, byte[] Payload, string? Domain = null);

/// <summary>Test-only SOCKS5 UDP ASSOCIATE client using a real loopback control TCP connection and UDP socket.</summary>
internal sealed class CliSocks5UdpAssociation : IDisposable
{
    private readonly TcpClient _control;
    private readonly Socket _datagram;

    private CliSocks5UdpAssociation(TcpClient control, Socket datagram, IPEndPoint relay)
    {
        _control = control;
        _datagram = datagram;
        Relay = relay;
    }

    public IPEndPoint Relay { get; }

    public static async Task<CliSocks5UdpAssociation> CreateAsync(int proxyPort, CancellationToken cancellationToken = default)
    {
        TcpClient? control = null;
        Socket? datagram = null;
        try
        {
            control = await EndToEndWireClient.ConnectSocks5Async(proxyPort, cancellationToken).ConfigureAwait(false);
            NetworkStream stream = control.GetStream();
            await stream.WriteAsync(new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 }, cancellationToken).ConfigureAwait(false);
            IPEndPoint relay = await ReadBoundEndpointAsync(stream, cancellationToken).ConfigureAwait(false);
            if (relay.Address.Equals(IPAddress.Any) || relay.Address.Equals(IPAddress.IPv6Any) || relay.Port == 0)
                throw new InvalidDataException("The SOCKS5 UDP ASSOCIATE reply did not contain a bound endpoint.");
            datagram = new Socket(relay.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            if (relay.AddressFamily == AddressFamily.InterNetworkV6)
                datagram.DualMode = false;
            datagram.Bind(new IPEndPoint(relay.Address, 0));
            datagram.Connect(relay);
            return new CliSocks5UdpAssociation(control, datagram, relay);
        }
        catch
        {
            datagram?.Dispose();
            control?.Dispose();
            throw;
        }
    }

    private static async Task<IPEndPoint> ReadBoundEndpointAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        byte[] head = new byte[4];
        await EndToEndWireClient.ReadExactlyAsync(stream, head, cancellationToken).ConfigureAwait(false);
        if (head[0] != 5)
            throw new InvalidDataException($"Unexpected SOCKS5 reply version: {head[0]}.");
        if (head[1] != 0)
            throw new InvalidDataException($"SOCKS5 UDP ASSOCIATE was refused with reply {head[1]}.");
        int trailerLength = head[3] switch
        {
            1 => 6,
            4 => 18,
            _ => throw new InvalidDataException($"Unexpected SOCKS5 bound address type: {head[3]}."),
        };
        byte[] trailer = new byte[trailerLength];
        await EndToEndWireClient.ReadExactlyAsync(stream, trailer, cancellationToken).ConfigureAwait(false);
        IPAddress address = new(trailer.AsSpan(0, trailerLength - 2));
        int port = (trailer[^2] << 8) | trailer[^1];
        return new IPEndPoint(address, port);
    }

    public static byte[] BuildDatagram(IPAddress destination, int port, ReadOnlySpan<byte> payload)
    {
        if (destination.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("The numeric test destination must be IPv4 or IPv6.", nameof(destination));
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        byte[] header = new byte[4 + (destination.AddressFamily == AddressFamily.InterNetwork ? 4 : 16) + 2];
        header[3] = destination.AddressFamily == AddressFamily.InterNetwork ? (byte)1 : (byte)4;
        destination.GetAddressBytes().CopyTo(header, 4);
        header[^2] = (byte)(port >> 8);
        header[^1] = (byte)port;
        byte[] datagram = new byte[header.Length + payload.Length];
        header.CopyTo(datagram, 0);
        payload.CopyTo(datagram.AsSpan(header.Length));
        return datagram;
    }

    public static byte[] BuildDomainDatagram(string domain, int port, ReadOnlySpan<byte> payload)
    {
        byte[] name = System.Text.Encoding.ASCII.GetBytes(domain);
        if (name.Length is < 1 or > 255) throw new ArgumentOutOfRangeException(nameof(domain));
        byte[] datagram = new byte[4 + 1 + name.Length + 2 + payload.Length];
        datagram[3] = 3;
        datagram[4] = (byte)name.Length;
        name.CopyTo(datagram, 5);
        int portOffset = 5 + name.Length;
        datagram[portOffset] = (byte)(port >> 8);
        datagram[portOffset + 1] = (byte)port;
        payload.CopyTo(datagram.AsSpan(portOffset + 2));
        return datagram;
    }

    public async ValueTask SendAsync(IPAddress destination, int port, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        byte[] datagram = BuildDatagram(destination, port, payload.Span);
        await _datagram.SendAsync(datagram, SocketFlags.None, cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask SendDomainAsync(string domain, int port, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        byte[] datagram = BuildDomainDatagram(domain, port, payload.Span);
        await _datagram.SendAsync(datagram, SocketFlags.None, cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<CliSocks5UdpReply> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        byte[] buffer = new byte[65536];
        int received = await _datagram.ReceiveAsync(buffer, SocketFlags.None, cancellationToken).ConfigureAwait(false);
        return ParseReply(buffer.AsSpan(0, received));
    }

    public async Task<CliSocks5UdpReply?> TryReceiveAsync(TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);
        try
        {
            return await ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }

    private static CliSocks5UdpReply ParseReply(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length < 4 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0)
            throw new InvalidDataException("The SOCKS5 UDP reply header was malformed.");
        int offset;
        IPAddress? address = null;
        string? domain = null;
        switch (datagram[3])
        {
            case 1:
                if (datagram.Length < 10) throw new InvalidDataException("The SOCKS5 UDP IPv4 reply was truncated.");
                address = new IPAddress(datagram.Slice(4, 4));
                offset = 8;
                break;
            case 4:
                if (datagram.Length < 22) throw new InvalidDataException("The SOCKS5 UDP IPv6 reply was truncated.");
                address = new IPAddress(datagram.Slice(4, 16));
                offset = 20;
                break;
            case 3:
                if (datagram.Length < 5) throw new InvalidDataException("The SOCKS5 UDP domain reply was truncated.");
                int nameLength = datagram[4];
                if (nameLength < 1 || datagram.Length < 5 + nameLength + 2)
                    throw new InvalidDataException("The SOCKS5 UDP domain reply was truncated.");
                domain = System.Text.Encoding.ASCII.GetString(datagram.Slice(5, nameLength));
                offset = 5 + nameLength;
                break;
            default:
                throw new InvalidDataException("Unexpected SOCKS5 UDP reply address type: " + datagram[3] + ".");
        }
        int port = (datagram[offset] << 8) | datagram[offset + 1];
        return new CliSocks5UdpReply(address, port, datagram[(offset + 2)..].ToArray(), domain);
    }

    public void Dispose()
    {
        _control.Dispose();
        _datagram.Dispose();
    }
}
