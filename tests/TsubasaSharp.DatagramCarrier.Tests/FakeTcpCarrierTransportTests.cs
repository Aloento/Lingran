using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Transport;
using Xunit;

namespace TsubasaSharp.DatagramCarrier.Tests;

/// <summary>Raw fake-TCP socket coverage for a strict no-UDP Transport server and explicit carrier primary.</summary>
public sealed class FakeTcpCarrierTransportTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    private static ushort ReservePort(AddressFamily family)
    {
        using TcpListener reservation = new(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, 0);
        reservation.Start();
        return (ushort)((IPEndPoint)reservation.LocalEndpoint).Port;
    }

    private static byte[] Pattern(int length, int seed)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < data.Length; i++) data[i] = unchecked((byte)(seed + i * 31));
        return data;
    }

    private static byte[] IPv4Packet(byte fill)
    {
        byte[] packet = new byte[28];
        packet[0] = 0x45; packet[3] = 28; packet[8] = 64; packet[9] = 17;
        IPAddress.Parse("192.0.2.10").GetAddressBytes().CopyTo(packet, 12);
        IPAddress.Parse("198.51.100.7").GetAddressBytes().CopyTo(packet, 16);
        Array.Fill(packet, fill, 20, 8);
        return packet;
    }

    private static byte[] IPv6Packet(byte fill)
    {
        byte[] packet = new byte[48];
        packet[0] = 0x60; packet[5] = 8; packet[6] = 17; packet[7] = 64;
        IPAddress.Parse("2001:db8:9::10").GetAddressBytes().CopyTo(packet, 8);
        IPAddress.Parse("2001:4860:4860::8888").GetAddressBytes().CopyTo(packet, 24);
        Array.Fill(packet, fill, 40, 8);
        return packet;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ExplicitFakeTcpPrimary_StrictCarrierOnlyServer_EchoesIPv4AndIPv6(bool ipv6)
    {
        AddressFamily family = ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
        if (!FakeTcpCapabilities.Probe(family).Supported) return;
        byte[] psk = Pattern(32, 9);
        FakeTcpSynGate gate = new(psk);
        IPAddress loopback = ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        FakeTcpDatagramCarrierListenerOptions carrierOptions = new() { Listener = new DatagramTcpListenerOptions() };
        FakeTcpDatagramCarrierListener? bound = null;
        for (int attempt = 0; attempt < 5 && bound is null; attempt++)
        {
            ushort port = ReservePort(family);
            try { bound = FakeTcpDatagramCarrierListener.Bind(port, 0x12340000, gate, carrierOptions, loopback); }
            catch (Exception ex) when (attempt < 4 && ex is IOException or SocketException) { }
        }
        Assert.NotNull(bound);
        await using FakeTcpDatagramCarrierListener listener = bound!;

        await using UdpTransportServer server = new(new TransportOptions
        {
            Psk = psk,
            ReorderHold = TimeSpan.FromMilliseconds(10),
        });
        Assert.False(server.UdpListenerEnabled);
        var serverEchoes = new ConcurrentQueue<ServerDatagram>();
        server.DatagramReceived += d => { serverEchoes.Enqueue(d); _ = server.SendAsync(d.SessionId, d.Datagram.Payload); };
        await server.StartAsync();
        using var acceptCts = new CancellationTokenSource();
        Task accepting = listener.AcceptIntoAsync(server, acceptCts.Token);

        FakeTcpDatagramCarrierOptions dialOptions = new()
        {
            DialTimeout = TimeSpan.FromSeconds(5),
            Connection = ipv6
                ? new DatagramTcpConnectionOptions { LocalIPAddress = IPAddress.IPv6Loopback }
                : new DatagramTcpConnectionOptions { LocalAddress = Ipv4Address.FromIPAddress(IPAddress.Loopback) },
        };
        IPEndPoint serverEndPoint = new(loopback, listener.Port);
        FakeTcpDatagramCarrier carrier = await FakeTcpDatagramCarrier.ConnectAsync(serverEndPoint, psk, dialOptions).AsTask().WaitAsync(Timeout);
        await using var client = new UdpTransportClient(carrier, serverEndPoint, new TransportOptions
        {
            Psk = psk,
            InnerPrefixes = new[]
            {
                new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32),
                new InnerPrefix(IPAddress.Parse("2001:db8:9::10"), 128),
            },
            ReorderHold = TimeSpan.FromMilliseconds(10),
        });
        var echoes = new ConcurrentQueue<RawIpDatagram>();
        client.DatagramReceived += d => echoes.Enqueue(d);
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(30));
        Assert.True(client.IsEstablished);
        Assert.Equal(TransportCarrierKind.FakeTcp, client.GetCarrierKind(0));
        Assert.Equal(carrier.LocalEndPoint, client.LocalEndPoint);
        WaitUntil(() => server.Sessions.Count == 1, "fake-TCP carrier session");
        uint sessionId = client.SessionId;
        Assert.Equal(TransportCarrierKind.FakeTcp, server.GetCarrierKind(sessionId, 0));
        Assert.Equal(carrier.LocalEndPoint, server.Sessions[0].RemoteEndPoint);

        byte[] v4 = IPv4Packet(0x41);
        byte[] v6 = IPv6Packet(0x62);
        await client.SendAsync(v4);
        await client.SendAsync(v6);
        WaitUntil(() => echoes.Count == 2 && serverEchoes.Count == 2, "raw IPv4/IPv6 echoes over fake TCP");
        Assert.Equal(new[] { v4, v6 }, echoes.Select(d => d.Payload).ToArray());
        Assert.Equal(new[] { v4, v6 }, serverEchoes.Select(d => d.Datagram.Payload).ToArray());

        await client.DisposeAsync();
        acceptCts.Cancel();
        await accepting.WaitAsync(Timeout);
        await server.DisposeAsync();
    }

    private static void WaitUntil(Func<bool> condition, string what)
    {
        if (!SpinWait.SpinUntil(condition, TimeSpan.FromSeconds(10))) throw new Xunit.Sdk.XunitException("timed out waiting for " + what);
    }
}
