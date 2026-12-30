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
    private const string TestAlpn = "test-datagram";

    [ThinQuicFact]
    public async Task Installing_a_direct_handler_drains_queued_datagrams_and_preserves_order_during_drain()
    {
        await using RawDatagramPair pair = await RawDatagramPair.ConnectAsync();
        Channel<byte[]> queuedDatagrams = GetPrivateField<Channel<byte[]>>(pair.Server, "_receivedDatagrams");
        Queue<byte[]> backlog = GetPrivateField<Queue<byte[]>>(pair.Server, "_datagramHandlerBacklog");

        byte[] first = "queued-first"u8.ToArray();
        byte[] second = "queued-second"u8.ToArray();
        await pair.Client.Connection.SendDatagramAsync(first);
        await pair.Client.Connection.SendDatagramAsync(second);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => queuedDatagrams.Reader.Count == 2, TimeSpan.FromSeconds(5)));

        using var firstEntered = new ManualResetEventSlim();
        using var releaseFirst = new ManualResetEventSlim();
        var received = new ConcurrentQueue<byte[]>();
        Task installTask = Task.Run(() => pair.Server.SetDatagramReceiveHandler(payload =>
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
        await pair.Client.Connection.SendDatagramAsync(duringDrain);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => backlog.Count == 2, TimeSpan.FromSeconds(5)));
        releaseFirst.Set();
        await installTask;
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => received.Count == 3, TimeSpan.FromSeconds(5)));
        Assert.Equal([first, second, duringDrain], received.ToArray());
        Assert.Equal(0, queuedDatagrams.Reader.Count);

        byte[] afterHandler = "after-handler"u8.ToArray();
        await pair.Client.Connection.SendDatagramAsync(afterHandler);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => received.Count == 4, TimeSpan.FromSeconds(5)));
        Assert.Equal([first, second, duringDrain, afterHandler], received.ToArray());
    }

    [ThinQuicFact]
    public async Task Dispose_waits_for_an_active_handler_drain_before_completing()
    {
        await using RawDatagramPair pair = await RawDatagramPair.ConnectAsync();
        Channel<byte[]> queuedDatagrams = GetPrivateField<Channel<byte[]>>(pair.Server, "_receivedDatagrams");

        byte[] payload = "queued-before-dispose"u8.ToArray();
        await pair.Client.Connection.SendDatagramAsync(payload);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => queuedDatagrams.Reader.Count == 1, TimeSpan.FromSeconds(5)));

        var handlerEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseHandler = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handlerCompleted = 0;
        Task installTask = Task.Run(() => pair.Server.SetDatagramReceiveHandler(_ =>
        {
            handlerEntered.TrySetResult();
            releaseHandler.Task.GetAwaiter().GetResult();
            Interlocked.Increment(ref handlerCompleted);
        }));
        try
        {
            await handlerEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            FieldInfo handlerField = typeof(MsQuicConnection)
                .GetField("_datagramReceiveHandler", BindingFlags.Instance | BindingFlags.NonPublic)
                ?? throw new InvalidOperationException("The datagram receive handler field was not found.");

            Task disposeTask = pair.Server.DisposeAsync().AsTask();
            Assert.True(await ThinQuicTestData.WaitUntilAsync(() => handlerField.GetValue(pair.Server) is null, TimeSpan.FromSeconds(5)));
            Assert.False(disposeTask.IsCompleted);
            Assert.Equal(0, Volatile.Read(ref handlerCompleted));

            releaseHandler.TrySetResult();
            await installTask.WaitAsync(TimeSpan.FromSeconds(5));
            await disposeTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(1, Volatile.Read(ref handlerCompleted));
        }
        finally
        {
            releaseHandler.TrySetResult();
            try
            {
                await installTask.WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch (Exception)
            {
            }
        }
    }

    [ThinQuicFact]
    public async Task Dispose_after_shutdown_complete_does_not_block_the_calling_thread_during_an_active_handler_drain()
    {
        await using RawDatagramPair pair = await RawDatagramPair.ConnectAsync();
        Channel<byte[]> queuedDatagrams = GetPrivateField<Channel<byte[]>>(pair.Server, "_receivedDatagrams");

        byte[] payload = "queued-before-shutdown"u8.ToArray();
        await pair.Client.Connection.SendDatagramAsync(payload);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => queuedDatagrams.Reader.Count == 1, TimeSpan.FromSeconds(5)));

        var handlerEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseHandler = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handlerCompleted = 0;
        Task installTask = Task.Run(() => pair.Server.SetDatagramReceiveHandler(_ =>
        {
            handlerEntered.TrySetResult();
            releaseHandler.Task.GetAwaiter().GetResult();
            Interlocked.Increment(ref handlerCompleted);
        }));
        var invocationReturned = new ManualResetEventSlim();
        Thread? invocationThread = null;
        Task? disposeTask = null;
        try
        {
            await handlerEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            // Satisfy the shutdown wait while the handler is still blocked. DisposeAsync then runs the
            // code after its shutdown await synchronously on the thread that invokes it.
            await pair.Server.CloseAsync(0).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            invocationThread = new Thread(() =>
            {
                disposeTask = pair.Server.DisposeAsync().AsTask();
                invocationReturned.Set();
            });
            invocationThread.Start();
            Assert.True(
                invocationReturned.Wait(TimeSpan.FromSeconds(5)),
                "DisposeAsync blocked the calling thread while an active handler drain was waiting for release.");
            FieldInfo handlerField = typeof(MsQuicConnection)
                .GetField("_datagramReceiveHandler", BindingFlags.Instance | BindingFlags.NonPublic)
                ?? throw new InvalidOperationException("The datagram receive handler field was not found.");
            Assert.True(await ThinQuicTestData.WaitUntilAsync(() => handlerField.GetValue(pair.Server) is null, TimeSpan.FromSeconds(5)));
            Assert.NotNull(disposeTask);
            Assert.False(disposeTask!.IsCompleted);
            Assert.Equal(0, Volatile.Read(ref handlerCompleted));

            releaseHandler.TrySetResult();
            await installTask.WaitAsync(TimeSpan.FromSeconds(5));
            await disposeTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(1, Volatile.Read(ref handlerCompleted));
        }
        finally
        {
            releaseHandler.TrySetResult();
            try
            {
                await installTask.WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch (Exception)
            {
            }
            if (invocationThread is not null)
            {
                invocationReturned.Wait(TimeSpan.FromSeconds(5));
                invocationThread.Join(TimeSpan.FromSeconds(5));
                if (disposeTask is not null)
                {
                    try
                    {
                        await disposeTask.WaitAsync(TimeSpan.FromSeconds(5));
                    }
                    catch (Exception)
                    {
                    }
                }
            }
        }
    }

    private static T GetPrivateField<T>(MsQuicConnection connection, string name)
    {
        FieldInfo field = typeof(MsQuicConnection).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException($"The {name} field was not found.");
        return Assert.IsAssignableFrom<T>(field.GetValue(connection));
    }

    private sealed class RawDatagramPair : IAsyncDisposable
    {
        private readonly SyntheticCertFixture _certificates;
        private readonly MsQuicListener _listener;
        private readonly RawThinClient _client;

        private RawDatagramPair(SyntheticCertFixture certificates, MsQuicListener listener, RawThinClient client, MsQuicConnection server)
        {
            _certificates = certificates;
            _listener = listener;
            _client = client;
            Server = server;
        }

        public RawThinClient Client => _client;

        public MsQuicConnection Server { get; }

        public static async Task<RawDatagramPair> ConnectAsync()
        {
            SyntheticCertFixture certificates = SyntheticCertFixture.Create();
            MsQuicListener? listener = null;
            RawThinClient? client = null;
            try
            {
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
                        ApplicationProtocols = [new SslApplicationProtocol(TestAlpn)],
                    },
                };
                var listenerOptions = new MsQuicListenerOptions
                {
                    ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                    ListenBacklog = 8,
                    ConnectionOptionsCallback = (_, _) => ValueTask.FromResult(connectionOptions),
                };
                listenerOptions.ApplicationProtocols.Add(new SslApplicationProtocol(TestAlpn));
                listener = await MsQuicListener.ListenAsync(listenerOptions);
                client = await RawThinClient.ConnectAsync(
                    listener.LocalEndPoint,
                    "localhost",
                    certificates.Root,
                    TestAlpn,
                    enableDatagrams: true);
                MsQuicConnection server = await listener.AcceptConnectionAsync();
                return new RawDatagramPair(certificates, listener, client, server);
            }
            catch
            {
                if (client is not null)
                    await client.DisposeAsync();
                if (listener is not null)
                    await listener.DisposeAsync();
                certificates.Dispose();
                throw;
            }
        }

        public async ValueTask DisposeAsync()
        {
            try
            {
                await Server.DisposeAsync();
                await _client.DisposeAsync();
                await _listener.DisposeAsync();
            }
            finally
            {
                _certificates.Dispose();
            }
        }
    }
}
