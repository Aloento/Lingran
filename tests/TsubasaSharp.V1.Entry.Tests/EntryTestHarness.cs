using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Entry.Tests;

internal sealed class EntryTestHarness : IAsyncDisposable
{
    private EntryTestHarness(TestDispatcher dispatcher, EntryServer server)
    {
        Dispatcher = dispatcher;
        Server = server;
    }

    public TestDispatcher Dispatcher { get; }
    public EntryServer Server { get; }

    public static EntryServerOptions LoopbackOptions() => new()
    {
        ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
    };

    public static async Task<EntryTestHarness> StartAsync(
        EntryServerOptions? options = null,
        TestDispatcher? dispatcher = null)
    {
        dispatcher ??= new TestDispatcher();
        options ??= LoopbackOptions();
        var server = new EntryServer(options, dispatcher);
        await server.StartAsync();
        return new EntryTestHarness(dispatcher, server);
    }

    public async Task<TcpClient> ConnectAsync() => await TestIo.ConnectAsync(Server);

    public ValueTask DisposeAsync() => Server.DisposeAsync();
}