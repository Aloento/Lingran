using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Transport.Tests;

/// <summary>A real loopback UDP relay that can stop forwarding without closing either socket.</summary>
internal sealed class LoopbackUdpBlackholeProxy : IAsyncDisposable
{
    private readonly Socket _front;
    private readonly Socket _back;
    private readonly IPEndPoint _server;
    private readonly CancellationTokenSource _cancel = new();
    private readonly Task _forward;
    private readonly Task _reverse;
    private volatile bool _blocked;
    private volatile IPEndPoint? _client;

    public LoopbackUdpBlackholeProxy(IPEndPoint server)
    {
        _server = server;
        _front = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _back = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _front.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        _back.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        _forward = PumpAsync(_front, _back, fromClient: true);
        _reverse = PumpAsync(_back, _front, fromClient: false);
    }

    public IPEndPoint ListenEndPoint => (IPEndPoint)_front.LocalEndPoint!;
    public bool Blocked { get => _blocked; set => _blocked = value; }
    public int Forwarded { get; private set; }

    private async Task PumpAsync(Socket receiver, Socket sender, bool fromClient)
    {
        byte[] buffer = new byte[65536];
        EndPoint fromAny = new IPEndPoint(IPAddress.Any, 0);
        try
        {
            while (!_cancel.IsCancellationRequested)
            {
                SocketReceiveFromResult got = await receiver.ReceiveFromAsync(buffer, SocketFlags.None, fromAny, _cancel.Token).ConfigureAwait(false);
                if (fromClient) _client = (IPEndPoint)got.RemoteEndPoint;
                if (_blocked) continue;
                EndPoint target = fromClient ? _server : _client ?? throw new IOException("proxy received a reply before a client datagram");
                await sender.SendToAsync(buffer.AsMemory(0, got.ReceivedBytes), SocketFlags.None, target, _cancel.Token).ConfigureAwait(false);
                Forwarded++;
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted) { }
    }

    public async ValueTask DisposeAsync()
    {
        _cancel.Cancel();
        _front.Dispose();
        _back.Dispose();
        try { await Task.WhenAll(_forward, _reverse).ConfigureAwait(false); }
        catch { }
        _cancel.Dispose();
    }
}
