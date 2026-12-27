using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.Look;
using TsubasaSharp.Protocol;

namespace TsubasaSharp.Protocol.Tests;

public sealed class RelayUdpIngressTests
{
    [Fact]
    public async Task RelayUdpIngress_SurvivesConnectionResetAfterReplyToClosedLoopbackPeer()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        byte[] psk = PasswordKeyDerivation.DerivePsk("relay-udp-ingress-reset-regression");
        using var lookSite = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        await using var host = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null,
            lookSite: (IPEndPoint)lookSite.Client.LocalEndPoint!);
        await host.StartAsync(timeout.Token);

        // A valid look Initial sent from a socket that closes before consuming its reply makes
        // the relay send to a closed loopback UDP port. Windows reports the resulting ICMP
        // port-unreachable on a later ReceiveFromAsync as WSAECONNRESET. That per-peer report
        // must not terminate the shared relay ingress and prevent unrelated clients connecting.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            using var abandoned = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            abandoned.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            using QuicLookClientHandshake handshake = new(psk, "www.example.test",
                ProtocolV2.UpstreamImplementedCapabilities, shortHeaders: true);
            foreach (byte[] datagram in handshake.Resend())
                abandoned.SendTo(datagram, SocketFlags.None, host.LocalEndPoint);
            abandoned.Dispose();
            await Task.Delay(100, timeout.Token);

            await using RelayStreamClient client = await RelayStreamClient.ConnectAsync(host.LocalEndPoint, psk,
                options: new RelayStreamClientOptions { HandshakeTimeout = TimeSpan.FromSeconds(3) }, ct: timeout.Token);
            Assert.Equal(ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapDatagramPacket, client.NegotiatedCapabilities);
        }
    }
}
