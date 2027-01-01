using System.Net;
using System.Net.Sockets;

namespace Lingran.StreamCore.Carrier.Tests;

public sealed class CarrierSmokeTests
{
    [Fact]
    public async Task Udp_server_binds_with_injected_handshake_and_disposes_idempotently()
    {
        var handshake = new FakeHandshakeProcessor();
        var options = new StreamCoreUdpServerOptions
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            SessionHandler = (_, _, _, _) => Task.CompletedTask,
            HandshakeProcessor = handshake,
        };
        await using var server = new StreamCoreUdpServer(options);
        Assert.Equal(AddressFamily.InterNetwork, server.LocalEndPoint.AddressFamily);
        Assert.NotEqual(0, server.LocalEndPoint.Port);
        await server.DisposeAsync();
        await server.DisposeAsync();
        Assert.Equal(1, handshake.DisposeCalls);
    }
}
