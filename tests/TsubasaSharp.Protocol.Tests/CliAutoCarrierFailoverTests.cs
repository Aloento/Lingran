using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using TsubasaSharp.Cli;
using TsubasaSharp.Crypto;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Protocol.Tests;

public sealed partial class CliServerProductTests
{
    [Fact]
    public async Task Gateway_AutoCarrier_AcceptsExistingSessionFakeTcpPath_AndCarriesTrafficAfterUdpGoesSilent()
    {
        if (!FakeTcpCapabilities.Probe(AddressFamily.InterNetwork).Supported) return;
        int port = GetUnusedUdpPort();
        ServerConfigFile config = LatestTestConfig(transport: "auto", listenPort: port);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        await using var gateway = new LatestLayer3Gateway(config.ListenEndpoint, config, credentials);
        await gateway.StartAsync(timeout.Token);
        byte[] psk = PasswordKeyDerivation.DerivePsk(LatestTestPassword);
        IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
        IPAddress clientV6 = IPAddress.Parse("fd74:7375:6261::1");
        IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
        IPAddress gatewayV6 = IPAddress.Parse("fd74:7375:6261::2");
        try
        {
            await using var proxy = new LoopbackUdpBlockingRelay(gateway.LocalEndPoint);
            await using var client = new UdpTransportClient(proxy.ListenEndPoint,
                RawClientOptions(psk, config, new InnerPrefix(clientV4, 32), new InnerPrefix(clientV6, 128)));
            await client.StartAsync(timeout.Token);
            await WaitUntilCliAsync(() => gateway.ActiveSessionCount == 1 && gateway.Sessions.Count == 1,
                "gateway UDP session through the blocking relay");
            await AssertIdentifiedEchoRoundTripAsync(client, clientV4, gatewayV4, "auto-pre-block-v4", timeout.Token);
            await AssertIdentifiedEchoRoundTripAsync(client, clientV6, gatewayV6, "auto-pre-block-v6", timeout.Token);

            // The established session's path-one datagram starts with its nonzero session id.
            // The auto fake-TCP front must recognize that id and hand the carrier to Transport.
            FakeTcpDatagramCarrier fakeCarrier = await ConnectFakeTcpAsync(gateway.LocalEndPoint, psk, timeout.Token);
            byte fakePath = await client.AddCarrierAsync(fakeCarrier, TransportCarrierKind.FakeTcp, timeout.Token);
            Assert.Equal((byte)1, fakePath);
            Assert.NotEqual(0u, client.SessionId);
            await WaitUntilCliAsync(() =>
                client.PathStatistics.Any(p => p.Path == fakePath && p.HasReport && p.HasLoss) &&
                gateway.Sessions.Count == 1 && gateway.Sessions[0].SessionId == client.SessionId,
                "auto gateway accepted existing-session fake-TCP carrier and measured its reports", 12000);
            client.EnableCarrierAutoSelection(0, fakePath);
            Assert.Equal((byte)0, client.CarrierAutoSelectedPath);

            proxy.Blocked = true; // Open UDP sockets stop forwarding in both directions.
            DateTime deadline = DateTime.UtcNow.AddSeconds(20);
            byte fill = 0x31;
            while (DateTime.UtcNow < deadline &&
                   !(client.CarrierAutoSelectedPath == fakePath && client.CarrierAutoWireState?.UsesFakeTcp == true))
            {
                await client.SendAsync(RawIpTestPackets.IcmpEcho(clientV4, gatewayV4, 0x7100, (ushort)fill++, new byte[] { fill }), timeout.Token);
                await Task.Delay(50, timeout.Token);
            }
            Assert.True(client.CarrierAutoSelectedPath == fakePath && client.CarrierAutoWireState?.UsesFakeTcp == true,
                $"auto gateway did not switch away from silent UDP: selected={client.CarrierAutoSelectedPath} state={client.CarrierAutoWireState} paths={string.Join(",", client.PathStatistics.Select(p => $"{p.Path}:enabled={p.Enabled},dead={p.Dead},report={p.HasReport},recv={p.ReceivedPackets}"))}");
            Assert.True(client.PathStatistics.Single(p => p.Path == 0).Dead);
            Assert.Equal(TransportCarrierKind.Udp, client.GetCarrierKind(0));

            long clientFakeSentBefore = client.PathStatistics.Single(p => p.Path == fakePath).SentPackets;
            long clientFakeReceivedBefore = client.PathStatistics.Single(p => p.Path == fakePath).ReceivedPackets;
            await AssertIdentifiedEchoRoundTripAsync(client, clientV4, gatewayV4, "auto-after-block-v4", timeout.Token);
            await AssertIdentifiedEchoRoundTripAsync(client, clientV6, gatewayV6, "auto-after-block-v6", timeout.Token);
            Assert.True(client.PathStatistics.Single(p => p.Path == fakePath).SentPackets > clientFakeSentBefore);
            Assert.True(client.PathStatistics.Single(p => p.Path == fakePath).ReceivedPackets > clientFakeReceivedBefore);
            Assert.Single(gateway.Sessions);
            Assert.True(gateway.Sessions[0].Statistics?.PathReportsReceived > 0);
            client.DisableCarrierAutoSelection();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    private static async Task AssertIdentifiedEchoRoundTripAsync(
        UdpTransportClient client, IPAddress source, IPAddress destination, string text, CancellationToken cancellationToken)
    {
        byte[] marker = Encoding.UTF8.GetBytes(text);
        var received = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        Action<RawIpDatagram> handler = datagram =>
        {
            if (datagram.Source.Equals(destination) && datagram.Destination.Equals(source) &&
                datagram.Payload.AsSpan().IndexOf(marker) >= 0)
                received.TrySetResult(datagram);
        };
        client.DatagramReceived += handler;
        try
        {
            await client.SendAsync(RawIpTestPackets.IcmpEcho(source, destination, 0x6200, 1, marker), cancellationToken);
            RawIpDatagram reply = await received.Task.WaitAsync(TimeSpan.FromSeconds(8), cancellationToken);
            AssertIcmpEchoReply(reply.Payload, destination, source);
        }
        finally { client.DatagramReceived -= handler; }
    }

    /// <summary>Real IPv4 loopback relay whose forwarding can be blackholed without closing sockets.</summary>
    private sealed class LoopbackUdpBlockingRelay : IAsyncDisposable
    {
        private readonly Socket _front;
        private readonly Socket _back;
        private readonly IPEndPoint _server;
        private readonly CancellationTokenSource _cancel = new();
        private readonly Task _forward;
        private readonly Task _reverse;
        private volatile bool _blocked;
        private volatile IPEndPoint? _client;

        public LoopbackUdpBlockingRelay(IPEndPoint server)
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
                    EndPoint target = fromClient ? _server : _client ?? throw new IOException("reply before client datagram");
                    await sender.SendToAsync(buffer.AsMemory(0, got.ReceivedBytes), SocketFlags.None, target, _cancel.Token).ConfigureAwait(false);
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
}
