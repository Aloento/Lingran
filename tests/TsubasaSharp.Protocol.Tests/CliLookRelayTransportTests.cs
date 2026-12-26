using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.Look;
using TsubasaSharp.Obfs;
using TsubasaSharp.Protocol;

namespace TsubasaSharp.Protocol.Tests;

public sealed class CliLookRelayTransportTests
{
    private const string SamplePassword = "look-relay-extra-transport-password-0123456789";
    private const ulong PublicCapabilities = ProtocolV2.CapPq | ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap310 | ProtocolV2.Cap312;

    [Fact]
    public async Task QuicLookRelay_UdpTargetEchoesAndKeepsSessionAfterFlowClose()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        var relayEndPoint = new IPEndPoint(IPAddress.Loopback, GetFreeUdpPort());
        using var lookSite = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var lookSiteEndPoint = (IPEndPoint)lookSite.Client.LocalEndPoint!;
        using var relayCts = new CancellationTokenSource();
        Task<int> relayTask = Task.Run(() => StreamRelayRuntime.RunRelayAsync(
            relayEndPoint, psk, relayCts.Token, lookSite: lookSiteEndPoint));
        await using var echo = new UdpEchoServer();
        RelayStreamClient? client = null;
        try
        {
            await Task.Delay(150, timeout.Token);
            client = await ConnectWithRetryAsync(relayTask, relayEndPoint, psk, look: true, timeout.Token);
            Assert.Equal(PublicCapabilities, client.NegotiatedCapabilities);

            await using (RelayUdpFlow flow = await client.OpenUdpAsync("127.0.0.1", echo.Port, timeout.Token))
            {
                byte[] payload = new byte[512];
                new Random(312).NextBytes(payload);
                await flow.SendAsync(payload, timeout.Token);
                RelayUdpDatagram? received = await flow.ReceiveAsync(TimeSpan.FromSeconds(10));
                Assert.True(received.HasValue, "Timed out waiting for UDP echo through the QUIC look relay.");
                Assert.Equal(payload, received.Value.Payload.ToArray());
            }

            Assert.True(client.IsAlive);
            await using (RelayUdpFlow next = await client.OpenUdpAsync("127.0.0.1", echo.Port, timeout.Token))
            {
                byte[] again = "second UDP flow after reset"u8.ToArray();
                await next.SendAsync(again, timeout.Token);
                RelayUdpDatagram? received = await next.ReceiveAsync(TimeSpan.FromSeconds(10));
                Assert.True(received.HasValue, "The relay session did not accept a second QUIC look UDP flow.");
                Assert.Equal(again, received.Value.Payload.ToArray());
            }
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
            relayCts.Cancel();
            Assert.Equal(0, await relayTask.WaitAsync(TimeSpan.FromSeconds(20)));
        }
    }

    [Fact]
    public async Task MixedWrappers_PlainObfsAndLookClientsShareOneAutoDetectingRelay()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(120));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        var relayEndPoint = new IPEndPoint(IPAddress.Loopback, GetFreeUdpPort());
        using var obfs = new ObfsCodec(psk, ObfsPrefixStyle.Random);
        using var lookSite = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var lookSiteEndPoint = (IPEndPoint)lookSite.Client.LocalEndPoint!;
        using var relayCts = new CancellationTokenSource();
        Task<int> relayTask = Task.Run(() => StreamRelayRuntime.RunRelayAsync(
            relayEndPoint, psk, relayCts.Token, obfs: obfs, lookSite: lookSiteEndPoint));
        await using var echo = new TcpEchoServer();
        try
        {
            await Task.Delay(150, timeout.Token);
            foreach ((string name, ObfsCodec? codec, bool look) in new[]
            {
                ("plain", (ObfsCodec?)null, false),
                ("obfs", obfs, false),
                ("look", null, true),
            })
            {
                RelayStreamClient client = await ConnectWithRetryAsync(relayTask, relayEndPoint, psk, look, timeout.Token, codec);
                try
                {
                    Assert.Equal(PublicCapabilities, client.NegotiatedCapabilities);
                    byte[] payload = new byte[16_384];
                    new Random(name.GetHashCode(StringComparison.Ordinal)).NextBytes(payload);
                    await using Stream stream = await client.OpenStreamAsync("127.0.0.1", echo.Port, timeout.Token);
                    await stream.WriteAsync(payload, timeout.Token);
                    byte[] echoed = new byte[payload.Length];
                    await stream.ReadExactlyAsync(echoed, timeout.Token);
                    Assert.Equal(payload, echoed);
                }
                finally
                {
                    await client.DisposeAsync();
                }
            }
        }
        finally
        {
            relayCts.Cancel();
            await ObserveStoppedAsync(relayTask);
        }
    }

    private static async Task<RelayStreamClient> ConnectWithRetryAsync(
        Task<int> relayTask, IPEndPoint relayEndPoint, byte[] psk, bool look, CancellationToken ct, ObfsCodec? obfs = null)
    {
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(45);
        Exception? last = null;
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            if (relayTask.IsCompleted) throw new Xunit.Sdk.XunitException($"relay stopped before the client connected: {await relayTask}");
            try
            {
                return await RelayStreamClient.ConnectAsync(
                    relayEndPoint, psk, obfs: obfs,
                    options: new RelayStreamClientOptions
                    {
                        LookName = look ? "www.example.test" : null,
                        HandshakeTimeout = TimeSpan.FromSeconds(10),
                    }, ct: ct);
            }
            catch (Exception ex) when (ex is TimeoutException or SocketException or IOException or InvalidOperationException)
            {
                last = ex;
                await Task.Delay(100, ct);
            }
        }
        throw new TimeoutException($"could not connect to the relay within 45 seconds: {last?.Message}");
    }

    private static async Task ObserveStoppedAsync(Task<int> task)
    {
        Assert.Equal(0, await task.WaitAsync(TimeSpan.FromSeconds(20)));
    }

    private static int GetFreeUdpPort()
    {
        using var socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.Client.LocalEndPoint!).Port;
    }

    private sealed class TcpEchoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public TcpEchoServer()
        {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(LoopAsync);
        }

        public int Port { get; }

        private async Task LoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_cts.Token); }
                catch (Exception) when (_cts.IsCancellationRequested) { return; }
                catch (ObjectDisposedException) { return; }
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        NetworkStream stream = client.GetStream();
                        byte[] buffer = new byte[16 * 1024];
                        try
                        {
                            while (true)
                            {
                                int read = await stream.ReadAsync(buffer, _cts.Token);
                                if (read == 0) break;
                                await stream.WriteAsync(buffer.AsMemory(0, read), _cts.Token);
                            }
                        }
                        catch (Exception) { }
                    }
                });
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _loop; } catch (Exception) { }
            _cts.Dispose();
        }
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
            catch (OperationCanceledException) when (_cts.IsCancellationRequested) { }
            catch (ObjectDisposedException) when (_cts.IsCancellationRequested) { }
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
