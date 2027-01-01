using System.Threading.Channels;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

/// <summary>Regression coverage for the synchronous send fast path of <see cref="StreamCoreDuplexSession"/>.</summary>
public sealed class SynchronousSendTransportTests
{
    private sealed class SyncChannelTransport : IStreamCoreDatagramTransport, IStreamCoreSyncSendTransport
    {
        private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
        public SyncChannelTransport? Peer;
        public int SyncSent;
        public int AsyncSent;

        public void Inject(byte[] datagram) => _inbound.Writer.TryWrite(datagram);

        public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            byte[] datagram = await _inbound.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            if (datagram.Length > buffer.Length) throw new IOException("test transport datagram too large");
            datagram.CopyTo(buffer);
            return datagram.Length;
        }

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref AsyncSent);
            Peer!.Inject(datagram.ToArray());
            return ValueTask.CompletedTask;
        }

        public void Send(ReadOnlySpan<byte> datagram)
        {
            Interlocked.Increment(ref SyncSent);
            Peer!.Inject(datagram.ToArray());
        }

        public ValueTask DisposeAsync()
        {
            _inbound.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }

    [Fact]
    public async Task Session_prefers_sync_send_transport_and_never_falls_back_to_async_send()
    {
        ProtocolConfig cfg = TestSupport.LoopbackConfig();
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        var clientT = new SyncChannelTransport();
        var serverT = new SyncChannelTransport();
        clientT.Peer = serverT;
        serverT.Peer = clientT;
        await using var client = new StreamCoreDuplexSession(clientT, new StreamCoreSessionContext(id, StreamCoreRole.Initiator), cfg);
        await using var server = new StreamCoreDuplexSession(serverT, new StreamCoreSessionContext(id, StreamCoreRole.Responder), cfg);

        byte[] request = TestSupport.MakePattern(5, 300_000);
        byte[] response = TestSupport.MakePattern(6, 120_000);
        Task<byte[]> atServer = TestSupport.ReadToEndAsync(server.Stream);
        Task<byte[]> atClient = TestSupport.ReadToEndAsync(client.Stream);
        await client.Stream.WriteAsync(request);
        await client.Stream.CompleteWritingAsync();
        await server.Stream.WriteAsync(response);
        await server.Stream.CompleteWritingAsync();
        Assert.Equal(request, await atServer.WaitAsync(TimeSpan.FromSeconds(15)));
        Assert.Equal(response, await atClient.WaitAsync(TimeSpan.FromSeconds(15)));
        Assert.True(Volatile.Read(ref clientT.SyncSent) > 0, "client session must use the synchronous send fast path");
        Assert.True(Volatile.Read(ref serverT.SyncSent) > 0, "server session must use the synchronous send fast path");
        Assert.Equal(0, Volatile.Read(ref clientT.AsyncSent));
        Assert.Equal(0, Volatile.Read(ref serverT.AsyncSent));
    }
}
