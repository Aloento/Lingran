using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Transport;
using Xunit;

namespace TsubasaSharp.DatagramCarrier.Tests;

/// <summary>
/// Real raw-socket loopback coverage for the carrier adapter. Like the FakeTcp raw tests,
/// each case returns without doing anything when the platform capability probe says this
/// process cannot open the required raw transport (for example unprivileged WinDivert).
/// </summary>
public sealed class FakeTcpCarrierRawLoopbackTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    private static ushort ReservePort(AddressFamily family)
    {
        using TcpListener reservation = new(
            family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback,
            0);
        reservation.Start();
        return (ushort)((IPEndPoint)reservation.LocalEndpoint).Port;
    }

    private static ChannelReader<byte[]> Subscribe(ITransportDatagramCarrier carrier)
    {
        Channel<byte[]> channel = Channel.CreateUnbounded<byte[]>();
        carrier.DatagramReceived += payload => channel.Writer.TryWrite(payload.ToArray());
        return channel.Reader;
    }

    private static async Task<byte[]> ReadAsync(ChannelReader<byte[]> reader)
    {
        return await reader.ReadAsync().AsTask().WaitAsync(Timeout);
    }

    private static byte[] Pattern(int length, int seed)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < data.Length; i++)
            data[i] = unchecked((byte)(seed + i * 31));
        return data;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RawLoopback_CarrierRoundTrip_AndPeerResetClosesServerCarrier(bool ipv6)
    {
        AddressFamily family = ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
        if (!FakeTcpCapabilities.Probe(family).Supported)
            return;

        byte[] psk = Pattern(32, 7);
        FakeTcpSynGate gate = new(psk);
        IPAddress loopback = ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        ConcurrentQueue<IPEndPoint> callbackPeers = new();
        DatagramTcpListenerOptions listenerOptions = new()
        {
            PeerClosed = endpoint => callbackPeers.Enqueue(endpoint),
        };
        FakeTcpDatagramCarrierListenerOptions carrierOptions = new() { Listener = listenerOptions };

        FakeTcpDatagramCarrierListener? bound = null;
        ushort port = 0;
        for (int attempt = 0; attempt < 5 && bound is null; attempt++)
        {
            port = ReservePort(family);
            try
            {
                bound = FakeTcpDatagramCarrierListener.Bind(
                    port,
                    0x12340000,
                    gate,
                    carrierOptions,
                    loopback);
            }
            catch (Exception ex) when (attempt < 4 && ex is IOException or SocketException)
            {
                // A just-released ephemeral port can still be raced by the kernel.
            }
        }
        Assert.NotNull(bound);
        await using FakeTcpDatagramCarrierListener listener = bound!;
        Assert.Equal(family, listener.AddressFamily);
        Assert.Equal(loopback, listener.LocalEndPoint.Address);

        FakeTcpDatagramCarrierOptions dialOptions = new()
        {
            DialTimeout = TimeSpan.FromSeconds(5),
            Connection = ipv6
                ? new DatagramTcpConnectionOptions { LocalIPAddress = IPAddress.IPv6Loopback }
                : new DatagramTcpConnectionOptions { LocalAddress = Ipv4Address.FromIPAddress(IPAddress.Loopback) },
        };
        IPEndPoint serverEndPoint = new(loopback, listener.Port);
        await using FakeTcpDatagramCarrier client = await FakeTcpDatagramCarrier.ConnectAsync(serverEndPoint, psk, dialOptions).AsTask().WaitAsync(Timeout);
        Assert.True(client.IsOpen);
        Assert.Equal(ipv6 ? "faketcp-ipv6" : "faketcp-ipv4", client.Name);
        Assert.Equal(family, client.AddressFamily);
        Assert.Equal(serverEndPoint, client.RemoteEndPoint);
        Assert.Equal(loopback, client.LocalEndPoint.Address);

        ChannelReader<byte[]> clientIncoming = Subscribe(client);
        byte[] first = Pattern(37, 11);
        byte[] second = Pattern(1, 22);
        await client.SendAsync(first);
        await client.SendAsync(second);
        await using FakeTcpDatagramCarrier serverCarrier = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        Assert.Equal(family, serverCarrier.AddressFamily);
        Assert.Equal(client.Name, serverCarrier.Name);
        Assert.Equal(listener.LocalEndPoint, serverCarrier.LocalEndPoint);
        Assert.Equal(client.LocalEndPoint, serverCarrier.RemoteEndPoint);
        ChannelReader<byte[]> serverIncoming = Subscribe(serverCarrier);
        Assert.Equal(first, await ReadAsync(serverIncoming));
        Assert.Equal(second, await ReadAsync(serverIncoming));

        byte[] reply = Pattern(1200, 33);
        await serverCarrier.SendAsync(reply);
        Assert.Equal(reply, await ReadAsync(clientIncoming));

        client.UsesCap312 = true;
        serverCarrier.UsesCap312 = true;
        byte[] third = Pattern(700, 44);
        await client.SendAsync(third);
        Assert.Equal(third, await ReadAsync(serverIncoming));

        TaskCompletionSource<bool> serverClosed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Exception? serverCloseError = null;
        serverCarrier.Closed += error => { serverCloseError = error; serverClosed.TrySetResult(true); };
        await client.DisposeAsync();
        await serverClosed.Task.WaitAsync(Timeout);
        Assert.IsType<IOException>(serverCloseError);
        Assert.False(serverCarrier.IsOpen);
        Assert.True(SpinWait.SpinUntil(() => listener.PeerCount == 0, TimeSpan.FromSeconds(5)), "listener did not remove the closed peer");
        Assert.True(SpinWait.SpinUntil(() => listener.ActiveFlows == 0, TimeSpan.FromSeconds(5)), "adapter did not remove the closed flow");
        Assert.True(SpinWait.SpinUntil(() => callbackPeers.Contains(client.LocalEndPoint), TimeSpan.FromSeconds(5)), "listener PeerClosed callback did not receive the remote endpoint");
    }
}
