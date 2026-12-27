using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class MeshSeamTests
{
    private static byte[] MapFrame(byte[] message)
    {
        var frame = new byte[3 + message.Length];
        frame[0] = 0x11;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(1), (ushort)message.Length);
        message.CopyTo(frame, 3);
        return frame;
    }

    private static byte[] ViaFrame(byte[] nodeId, byte how, byte[] datagram)
    {
        var frame = new byte[12 + datagram.Length];
        frame[0] = 0x12;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(1), (ushort)(9 + datagram.Length));
        nodeId.CopyTo(frame, 3);
        frame[11] = how;
        datagram.CopyTo(frame, 12);
        return frame;
    }

    [Fact]
    public async Task MeshFramesAndDeclarations_RoundTripOnlyWhenBothSidesOptIn()
    {
        var serverMeshFrames = new ConcurrentQueue<ServerMeshFrame>();
        var serverMeshFields = new ConcurrentQueue<ServerFields>();
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0),
            new TransportOptions { Psk = TestSupport.Psk, MeshEnabled = true, CapHopsEnabled = true });
        server.MeshFrameReceived += message =>
        {
            serverMeshFrames.Enqueue(message);
            try { _ = server.SendMeshFrameAsync(message.SessionId, message.Frame, message.PathId); }
            catch { }
        };
        server.MeshFieldsReceived += message =>
        {
            serverMeshFields.Enqueue(message);
            try { _ = server.SendMeshFieldsAsync(message.SessionId, message.Fields, message.PathId); }
            catch { }
        };
        await server.StartAsync();
        var options = new TransportOptions { Psk = TestSupport.Psk, MeshEnabled = true, CapHopsEnabled = true, ConnectTimeout = TimeSpan.FromSeconds(10) };
        await using var client = new UdpTransportClient(server.LocalEndPoint, options);
        var clientMeshFrames = new ConcurrentQueue<TransportMeshFrame>();
        var clientMeshFields = new ConcurrentQueue<TransportFields>();
        client.MeshFrameReceived += message => clientMeshFrames.Enqueue(message);
        client.MeshFieldsReceived += message => clientMeshFields.Enqueue(message);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);

        ulong negotiated = LatestCapabilities.Offered | LatestCapabilities.CapProbed | LatestCapabilities.CapMesh | LatestCapabilities.CapHops;
        Assert.Equal(negotiated, client.NegotiatedCapabilities);
        Assert.Equal(negotiated, server.GetNegotiatedCapabilities(client.SessionId));
        Assert.True(client.SupportsMesh);

        await Assert.ThrowsAsync<ArgumentException>(async () => await client.SendMeshFrameAsync(new byte[] { 0x0E, 0, 0 }));
        await Assert.ThrowsAsync<ArgumentException>(async () => await client.SendMeshFrameAsync(new byte[65536]));

        byte[] map = MapFrame(new byte[] { 0x01, 0x02, 0x03, 0xAA, 0xBB, 0xCC, 0xDD });
        await client.SendMeshFrameAsync(map);
        await TestSupport.WaitUntilAsync(() => serverMeshFrames.Count == 1 && clientMeshFrames.Count == 1,
            TimeSpan.FromSeconds(10), "MAP frame round trip");
        Assert.True(serverMeshFrames.TryDequeue(out ServerMeshFrame? gotMap));
        Assert.Equal(client.SessionId, gotMap!.SessionId);
        Assert.Equal((byte)0x11, gotMap.RawType);
        Assert.Equal((byte)0, gotMap.PathId);
        Assert.Equal(map, gotMap.Frame);
        Assert.True(clientMeshFrames.TryDequeue(out TransportMeshFrame? echoMap));
        Assert.Equal((byte)0x11, echoMap!.RawType);
        Assert.Equal((byte)0, echoMap.PathId);
        Assert.Equal(map, echoMap.Frame);

        byte[] nodeId = { 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17 };
        byte[] datagram = { 0x45, 0x00, 0x00, 0x14, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04 };
        byte[] via = ViaFrame(nodeId, 0x02, datagram);
        await client.SendMeshFrameAsync(via, path: 0);
        await TestSupport.WaitUntilAsync(() => serverMeshFrames.Count == 1 && clientMeshFrames.Count == 1,
            TimeSpan.FromSeconds(10), "VIA frame round trip");
        Assert.True(serverMeshFrames.TryDequeue(out ServerMeshFrame? gotVia));
        Assert.Equal(client.SessionId, gotVia!.SessionId);
        Assert.Equal((byte)0x12, gotVia.RawType);
        Assert.Equal(via, gotVia.Frame);
        Assert.True(clientMeshFrames.TryDequeue(out TransportMeshFrame? echoVia));
        Assert.Equal((byte)0x12, echoVia!.RawType);
        Assert.Equal(via, echoVia.Frame);

        byte[] held = new byte[14];
        BinaryPrimitives.WriteUInt16BigEndian(held, 7);
        for (int i = 2; i < held.Length; i++) held[i] = (byte)(0x30 + i);
        byte[] seenFrom = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(seenFrom, 9);
        nodeId.CopyTo(seenFrom, 2);
        BinaryPrimitives.WriteUInt16BigEndian(seenFrom.AsSpan(10), 51820);
        TransportField[] meshFields = { new TransportField(0x19, seenFrom), new TransportField(0x18, held) };
        await client.SendMeshFieldsAsync(meshFields);
        await TestSupport.WaitUntilAsync(() => serverMeshFields.Count == 1 && clientMeshFields.Count == 1,
            TimeSpan.FromSeconds(10), "held and seen-from declarations round trip");
        Assert.True(serverMeshFields.TryDequeue(out ServerFields? gotFields));
        Assert.Equal(client.SessionId, gotFields!.SessionId);
        Assert.Equal(new byte[] { 0x19, 0x18 }, gotFields.Fields.Select(f => f.Tag).ToArray());
        Assert.Equal(seenFrom, gotFields.Fields[0].Value);
        Assert.Equal(held, gotFields.Fields[1].Value);
        Assert.True(clientMeshFields.TryDequeue(out TransportFields? echoFields));
        Assert.Equal(new byte[] { 0x19, 0x18 }, echoFields!.Fields.Select(f => f.Tag).ToArray());
        Assert.Equal(seenFrom, echoFields.Fields[0].Value);
        Assert.Equal(held, echoFields.Fields[1].Value);
        Assert.Empty(serverMeshFrames);
        Assert.Empty(clientMeshFrames);
    }

    [Fact]
    public async Task MeshIsAbsentWhenOnlyOneSideOptsIn_AndFallbackIsUnchanged()
    {
        var serverFields = new ConcurrentQueue<ServerFields>();
        var serverMeshFields = new ConcurrentQueue<ServerFields>();
        var serverMeshFrames = new ConcurrentQueue<ServerMeshFrame>();
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0),
            new TransportOptions { Psk = TestSupport.Psk, MeshEnabled = true, CapHopsEnabled = true });
        server.FieldsReceived += message => serverFields.Enqueue(message);
        server.MeshFieldsReceived += message => serverMeshFields.Enqueue(message);
        server.MeshFrameReceived += message => serverMeshFrames.Enqueue(message);
        await server.StartAsync();
        var options = new TransportOptions { Psk = TestSupport.Psk, CapHopsEnabled = true, ConnectTimeout = TimeSpan.FromSeconds(10) };
        await using var client = new UdpTransportClient(server.LocalEndPoint, options);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);

        ulong negotiated = LatestCapabilities.Offered | LatestCapabilities.CapProbed | LatestCapabilities.CapHops;
        Assert.Equal(negotiated, client.NegotiatedCapabilities);
        Assert.Equal(negotiated, server.GetNegotiatedCapabilities(client.SessionId));
        Assert.Equal(0UL, client.NegotiatedCapabilities & LatestCapabilities.CapMesh);
        Assert.False(client.SupportsMesh);
        byte[] map = MapFrame(new byte[] { 1, 2, 3 });
        await Assert.ThrowsAsync<NotSupportedException>(async () => await client.SendMeshFrameAsync(map));
        await Assert.ThrowsAsync<NotSupportedException>(() => server.SendMeshFrameAsync(client.SessionId, map));

        byte[] ignoredHeld = new byte[14];
        BinaryPrimitives.WriteUInt16BigEndian(ignoredHeld, 1);
        await Assert.ThrowsAsync<NotSupportedException>(() => client.SendMeshFieldsAsync(new[] { new TransportField(0x18, ignoredHeld) }));
        await Assert.ThrowsAsync<NotSupportedException>(() => server.SendMeshFieldsAsync(client.SessionId, new[] { new TransportField(0x18, ignoredHeld) }));
        await client.SendFieldsAsync(new[] { new TransportField(0x03, Array.Empty<byte>()) });
        await TestSupport.WaitUntilAsync(() => serverFields.Count == 1, TimeSpan.FromSeconds(10), "relay fields without mesh");
        Assert.True(serverFields.TryDequeue(out ServerFields? fields));
        Assert.Equal(new byte[] { 0x03 }, fields!.Fields.Select(f => f.Tag).ToArray());
        await Task.Delay(150);
        Assert.Empty(serverMeshFields);
        Assert.Empty(serverMeshFrames);
    }
}
