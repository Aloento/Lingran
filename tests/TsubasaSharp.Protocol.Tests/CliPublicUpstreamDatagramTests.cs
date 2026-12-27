using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.Protocol;

namespace TsubasaSharp.Protocol.Tests;

/// <summary>
/// Covers the ordinary public relay client's UDP target streams: no private RelayDatagram
/// capability, no TSMS/1, and datagrams carried only by stream channels with udp: targets.
/// </summary>
public sealed class CliPublicUpstreamDatagramTests
{
    private const string SamplePassword = "public-upstream-datagram-test-password-0123456789";

    [Fact]
    public async Task PublicClientEchoesDatagramsOverUpstreamUdpTargetAndReleasesFlow()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        int relayPort = GetFreeUdpPort();
        await using var echo = new UdpEchoServer();
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<int> relayTask = Task.Run(() => StreamRelayRuntime.RunRelayAsync(
            new IPEndPoint(IPAddress.Loopback, relayPort), psk, cts.Token,
            transport: CarrierSelectionMode.Udp, onReady: () => ready.TrySetResult()));
        try
        {
            // Wait for the socket and ready line instead of guessing how long a loaded runner needs.
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(30), cts.Token);
            await using RelayStreamClient client = await RelayStreamClient.ConnectAsync(
                new IPEndPoint(IPAddress.Loopback, relayPort), psk,
                options: new RelayStreamClientOptions
                {
                    Carrier = CarrierSelectionMode.Udp,
                    HandshakeTimeout = TimeSpan.FromSeconds(30),
                }, ct: cts.Token);

            Assert.True(client.UsesUpstreamStreams);
            Assert.True(client.SupportsCapDatagram);
            Assert.False(client.SupportsRelayDatagram);
            Assert.Equal(ProtocolV2.CapStream | ProtocolV2.CapDatagram,
                client.NegotiatedCapabilities & (ProtocolV2.CapStream | ProtocolV2.CapDatagram));
            Assert.Equal(0UL, client.NegotiatedCapabilities & ProtocolV2.CapTsm);

            await using (RelayUdpFlow flow = await client.OpenUdpAsync("127.0.0.1", echo.Port, cts.Token))
            {
                Assert.NotEqual(0u, flow.FlowId);
                Assert.True(flow.MaximumDatagramPayload > 512);
                Assert.Equal(65000, RelayUdpFlow.MaxDatagramPayload);
                byte[] payload = new byte[512];
                new Random(17).NextBytes(payload);
                await flow.SendAsync(payload);
                Assert.Equal(payload, await ReceiveAsync(flow, cts.Token));
                ArgumentException oversize = await Assert.ThrowsAsync<ArgumentException>(() =>
                    flow.SendAsync(new byte[flow.MaximumDatagramPayload + 1]).AsTask());
                Assert.Contains("exceeds", oversize.Message, StringComparison.OrdinalIgnoreCase);
                Assert.Equal(1, flow.SentDatagrams);
                Assert.Equal(1, flow.ReceivedDatagrams);
                Assert.Equal(0, flow.DroppedDatagrams);
            }

            Assert.True(client.IsAlive);
            // Releasing one datagram stream resets only its channel; the session can open another.
            await using (RelayUdpFlow next = await client.OpenUdpAsync("127.0.0.1", echo.Port, cts.Token))
            {
                byte[] again = "second flow after stream reset"u8.ToArray();
                await next.SendAsync(again);
                Assert.Equal(again, await ReceiveAsync(next, cts.Token));
            }
        }
        finally
        {
            cts.Cancel();
            Assert.Equal(0, await relayTask.WaitAsync(TimeSpan.FromSeconds(15)));
        }
    }

    [Fact]
    public async Task PublicClientPacketDatagramsCarryLargePayloadsAndDropQuicLongHeadersAboveThePathMtu()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        int relayPort = GetFreeUdpPort();
        await using var echo = new UdpEchoServer();
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<int> relayTask = Task.Run(() => StreamRelayRuntime.RunRelayAsync(
            new IPEndPoint(IPAddress.Loopback, relayPort), psk, cts.Token,
            transport: CarrierSelectionMode.Udp, onReady: () => ready.TrySetResult()));
        try
        {
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(30), cts.Token);
            await using RelayStreamClient client = await RelayStreamClient.ConnectAsync(
                new IPEndPoint(IPAddress.Loopback, relayPort), psk,
                options: new RelayStreamClientOptions { Carrier = CarrierSelectionMode.Udp, HandshakeTimeout = TimeSpan.FromSeconds(30) }, ct: cts.Token);
            Assert.True(client.SupportsCapDatagramPacket);
            Assert.NotEqual(0UL, client.NegotiatedCapabilities & ProtocolV2.CapDatagramPacket);

            await using RelayUdpFlow flow = await client.OpenUdpAsync("127.0.0.1", echo.Port, cts.Token);
            Assert.Equal(65507, flow.MaximumDatagramPayload);
            byte[] large = new byte[4096];
            new Random(23).NextBytes(large);
            large[0] &= 0xbf; // clear QUIC's long-header bit 6
            await flow.SendAsync(large);
            Assert.Equal(large, await ReceiveAsync(flow, cts.Token));

            byte[] quic = new byte[4096];
            new Random(29).NextBytes(quic);
            quic[0] |= 0x40;
            await flow.SendAsync(quic); // must be dropped, never fragmented
            byte[] marker = [0x11, 0x22, 0x33, 0x44];
            await flow.SendAsync(marker);
            Assert.Equal(marker, await ReceiveAsync(flow, cts.Token));
        }
        finally
        {
            cts.Cancel();
            Assert.Equal(0, await relayTask.WaitAsync(TimeSpan.FromSeconds(15)));
        }
    }

    private static async Task<byte[]> ReceiveAsync(RelayUdpFlow flow, CancellationToken ct)
    {
        RelayUdpDatagram? received = await flow.ReceiveAsync(TimeSpan.FromSeconds(10));
        ct.ThrowIfCancellationRequested();
        Assert.True(received.HasValue, "Timed out waiting for the public upstream UDP echo.");
        return received.Value.Payload.ToArray();
    }

    private static int GetFreeUdpPort()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    private sealed class UdpEchoServer : IAsyncDisposable
    {
        private readonly UdpClient _socket = new(new IPEndPoint(IPAddress.Loopback, 0));
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public UdpEchoServer()
        {
            Port = ((IPEndPoint)_socket.Client.LocalEndPoint!).Port;
            _loop = Task.Run(LoopAsync);
        }

        public int Port { get; }

        private async Task LoopAsync()
        {
            try
            {
                while (true)
                {
                    UdpReceiveResult received = await _socket.ReceiveAsync(_cts.Token);
                    await _socket.SendAsync(received.Buffer, received.RemoteEndPoint, _cts.Token);
                }
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
            }
            catch (ObjectDisposedException) when (_cts.IsCancellationRequested)
            {
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _socket.Dispose();
            try { await _loop; } catch (OperationCanceledException) { } catch (ObjectDisposedException) { }
            _cts.Dispose();
        }
    }
}
