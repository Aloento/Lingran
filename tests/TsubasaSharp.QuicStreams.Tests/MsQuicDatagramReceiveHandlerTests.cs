using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Threading.Channels;
using Meziantou.Framework.MsQuic;

namespace TsubasaSharp.QuicStreams.Tests;

[Collection(QuicStreamCollection.Name)]
public sealed class MsQuicDatagramReceiveHandlerTests
{
    [ThinQuicFact]
    public async Task Installing_a_direct_handler_drains_queued_datagrams_and_preserves_order_during_drain()
    {
        using SyntheticCertFixture certificates = SyntheticCertFixture.Create();
        const string alpn = "test-datagram";
        var connectionOptions = new MsQuicServerConnectionOptions
        {
            MaxInboundBidirectionalStreams = 2,
            MaxInboundUnidirectionalStreams = 0,
            EnableDatagrams = true,
            ReceivedDatagramQueueCapacity = 32,
            IdleTimeout = TimeSpan.FromSeconds(30),
            HandshakeTimeout = TimeSpan.FromSeconds(5),
            CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic,
            ServerAuthenticationOptions = new SslServerAuthenticationOptions
            {
                ServerCertificate = certificates.Leaf,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol(alpn)],
            },
        };
        var listenerOptions = new MsQuicListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            ListenBacklog = 8,
            ConnectionOptionsCallback = (_, _) => ValueTask.FromResult(connectionOptions),
        };
        listenerOptions.ApplicationProtocols.Add(new SslApplicationProtocol(alpn));
        await using MsQuicListener listener = await MsQuicListener.ListenAsync(listenerOptions);
        await using RawThinClient client = await RawThinClient.ConnectAsync(
            listener.LocalEndPoint,
            "localhost",
            certificates.Root,
            alpn,
            enableDatagrams: true);
        await using MsQuicConnection server = await listener.AcceptConnectionAsync();

        FieldInfo channelField = typeof(MsQuicConnection)
            .GetField("_receivedDatagrams", BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("The queued datagram channel field was not found.");
        Channel<byte[]> queuedDatagrams = Assert.IsAssignableFrom<Channel<byte[]>>(channelField.GetValue(server));
        FieldInfo backlogField = typeof(MsQuicConnection)
            .GetField("_datagramHandlerBacklog", BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("The datagram handler backlog field was not found.");
        Queue<byte[]> backlog = Assert.IsType<Queue<byte[]>>(backlogField.GetValue(server));

        byte[] first = "queued-first"u8.ToArray();
        byte[] second = "queued-second"u8.ToArray();
        await client.Connection.SendDatagramAsync(first);
        await client.Connection.SendDatagramAsync(second);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => queuedDatagrams.Reader.Count == 2, TimeSpan.FromSeconds(5)));

        using var firstEntered = new ManualResetEventSlim();
        using var releaseFirst = new ManualResetEventSlim();
        var received = new ConcurrentQueue<byte[]>();
        Task installTask = Task.Run(() => server.SetDatagramReceiveHandler(payload =>
        {
            if (received.IsEmpty)
            {
                firstEntered.Set();
                releaseFirst.Wait(TimeSpan.FromSeconds(10));
            }
            received.Enqueue(payload.ToArray());
        }));
        Assert.True(firstEntered.Wait(TimeSpan.FromSeconds(5)));

        // A datagram received while the queued backlog is being drained must stay behind it.
        byte[] duringDrain = "during-drain"u8.ToArray();
        await client.Connection.SendDatagramAsync(duringDrain);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => backlog.Count == 2, TimeSpan.FromSeconds(5)));
        releaseFirst.Set();
        await installTask;
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => received.Count == 3, TimeSpan.FromSeconds(5)));
        Assert.Equal([first, second, duringDrain], received.ToArray());
        Assert.Equal(0, queuedDatagrams.Reader.Count);

        byte[] afterHandler = "after-handler"u8.ToArray();
        await client.Connection.SendDatagramAsync(afterHandler);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => received.Count == 4, TimeSpan.FromSeconds(5)));
        Assert.Equal([first, second, duringDrain, afterHandler], received.ToArray());
    }
}
