using System.Net;
using System.Net.Sockets;
using Lingran.StreamCore;
using Xunit.Sdk;

namespace Lingran.StreamCore.Blackbox.Tests;

internal sealed class HandshakeUdpClient : IDisposable
{
    private readonly CancellationTokenSource _cts = new();
    private Task<StreamCoreSessionContext>? _connectTask;

    public HandshakeUdpClient(IPEndPoint serverEndPoint, int handshakeTimeoutMs = 5000, int retransmitMs = 20)
    {
        ServerEndPoint = serverEndPoint;
        Socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        Socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        Socket.Connect(serverEndPoint);
        Options = new StreamCoreHandshakeOptions { HandshakeTimeoutMs = handshakeTimeoutMs, RetransmitMs = retransmitMs };
    }

    public IPEndPoint ServerEndPoint { get; }
    public Socket Socket { get; }
    public StreamCoreHandshakeOptions Options { get; }
    public Task<StreamCoreSessionContext>? ConnectTask => _connectTask;

    public IPEndPoint LocalEndPoint => (IPEndPoint)Socket.LocalEndPoint!;

    public void StartConnect()
    {
        _connectTask = StreamCoreHandshake.ConnectAsync(Socket, Options, _cts.Token);
    }

    public async Task StopAsync()
    {
        _cts.Cancel();
        if (_connectTask is not null)
        {
            try
            {
                await _connectTask;
            }
            catch (OperationCanceledException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
            catch (SocketException)
            {
            }
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        _cts.Dispose();
        Socket.Dispose();
    }
}

internal sealed class CapturedHandshake : IAsyncDisposable
{
    public CapturedHandshake(HandshakeUdpClient? client, IPEndPoint remote, byte[] initialHello, byte[] cookieHello, StreamCorePacketInfo info)
    {
        Client = client;
        Remote = remote;
        InitialHello = initialHello;
        CookieHello = cookieHello;
        Info = info;
    }

    public HandshakeUdpClient? Client { get; }
    public IPEndPoint Remote { get; }
    public byte[] InitialHello { get; }
    public byte[] CookieHello { get; }
    public StreamCorePacketInfo Info { get; }

    public async ValueTask DisposeAsync()
    {
        if (Client is { } client)
        {
            await client.StopAsync();
            client.Dispose();
        }
    }
}

internal static class HandshakeHarness
{
    public static Socket CreateServerSocket(out IPEndPoint endpoint)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        endpoint = (IPEndPoint)socket.LocalEndPoint!;
        return socket;
    }

    public static async Task<(byte[] Datagram, IPEndPoint Remote)> ReceiveAsync(Socket socket, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        byte[] buffer = new byte[4096];
        EndPoint any = new IPEndPoint(IPAddress.Any, 0);
        try
        {
            SocketReceiveFromResult result = await socket.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, any, cts.Token);
            return (buffer.AsSpan(0, result.ReceivedBytes).ToArray(), (IPEndPoint)result.RemoteEndPoint);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new XunitException($"Timed out after {timeout.TotalMilliseconds:0} ms waiting for a handshake UDP datagram.");
        }
    }

    public static async Task<(byte[] Hello, IPEndPoint Remote)> CaptureInitialHelloAsync(TimeSpan timeout)
    {
        using Socket serverSocket = CreateServerSocket(out IPEndPoint endpoint);
        var client = new HandshakeUdpClient(endpoint);
        try
        {
            client.StartConnect();
            return await ReceiveAsync(serverSocket, timeout);
        }
        finally
        {
            await client.StopAsync();
            client.Dispose();
        }
    }

    /// <summary>
    /// Drives a real ConnectAsync client through Hello -> Retry -> cookie-bearing Hello, and returns the second
    /// datagram. keepClientAlive=false cancels and closes the client before returning so only the bytes remain.
    /// </summary>
    public static async Task<CapturedHandshake> CaptureCookieHelloAsync(
        StreamCoreHandshakeServer server,
        Socket serverSocket,
        long nowMs,
        TimeSpan timeout,
        bool keepClientAlive,
        CancellationToken cancellationToken = default)
    {
        var client = new HandshakeUdpClient((IPEndPoint)serverSocket.LocalEndPoint!);
        try
        {
            client.StartConnect();
            (byte[] hello1, IPEndPoint remote) = await ReceiveAsync(serverSocket, timeout, cancellationToken);
            if (!StreamCoreWire.TryParsePacketInfo(hello1, out StreamCorePacketInfo info1))
            {
                throw new XunitException("Initial client datagram is not a valid wire-v2 packet.");
            }
            Assert.Equal(StreamCorePacketKind.Hello, info1.Kind);
            Assert.Equal(StreamCoreRole.Initiator, info1.Direction);
            Assert.False(info1.SessionId.IsZero);

            byte[] responseBuffer = new byte[4096];
            StreamCoreHandshakeDecision retryDecision = server.ProcessDatagram(hello1, remote, nowMs, responseBuffer);
            Assert.Equal(StreamCoreHandshakeAction.SendRetry, retryDecision.Action);
            Assert.True(retryDecision.ResponseLength > 0, "SendRetry must serialize a Retry datagram.");
            Assert.True(retryDecision.ResponseLength <= hello1.Length * 3, $"Retry response {retryDecision.ResponseLength} B exceeds 3x Hello {hello1.Length} B.");
            Assert.True(StreamCoreWire.TryParsePacketInfo(responseBuffer.AsSpan(0, retryDecision.ResponseLength), out StreamCorePacketInfo retryInfo), "Retry response must be a valid wire-v2 packet.");
            Assert.Equal(StreamCorePacketKind.Retry, retryInfo.Kind);
            Assert.Equal(StreamCoreRole.Responder, retryInfo.Direction);
            Assert.Equal(info1.SessionId, retryInfo.SessionId);
            await serverSocket.SendToAsync(responseBuffer.AsMemory(0, retryDecision.ResponseLength), SocketFlags.None, remote, cancellationToken);

            for (int attempt = 0; attempt < 12; attempt++)
            {
                (byte[] next, IPEndPoint remote2) = await ReceiveAsync(serverSocket, timeout, cancellationToken);
                if (next.AsSpan().SequenceEqual(hello1))
                {
                    StreamCoreHandshakeDecision duplicateDecision = server.ProcessDatagram(next, remote2, nowMs, responseBuffer);
                    if (duplicateDecision.ResponseLength > 0)
                    {
                        await serverSocket.SendToAsync(responseBuffer.AsMemory(0, duplicateDecision.ResponseLength), SocketFlags.None, remote2, cancellationToken);
                    }
                    continue;
                }
                Assert.True(StreamCoreWire.TryParsePacketInfo(next, out StreamCorePacketInfo info2), "Cookie-bearing client datagram is not a valid wire-v2 packet.");
                Assert.Equal(StreamCorePacketKind.Hello, info2.Kind);
                Assert.Equal(StreamCoreRole.Initiator, info2.Direction);
                Assert.Equal(info1.SessionId, info2.SessionId);
                Assert.True(info2.PayloadLength > 0, "Cookie-bearing Hello must carry a payload.");
                if (keepClientAlive)
                {
                    return new CapturedHandshake(client, remote2, hello1, next, info2);
                }
                await client.StopAsync();
                client.Dispose();
                return new CapturedHandshake(null, remote2, hello1, next, info2);
            }
            throw new XunitException("Client did not send a cookie-bearing Hello after Retry.");
        }
        catch
        {
            await client.StopAsync();
            client.Dispose();
            throw;
        }
    }

    public static async Task SendToAsync(Socket socket, byte[] buffer, int length, IPEndPoint remote, CancellationToken cancellationToken = default)
    {
        await socket.SendToAsync(buffer.AsMemory(0, length), SocketFlags.None, remote, cancellationToken);
    }
}
