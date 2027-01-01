using System.Buffers.Binary;
using System.Text;
using Lingran.QuicLook;
using Lingran.QuicLook.Probe;

namespace Lingran.QuicLook.Tests;

/// <summary>Regression coverage for spoofed or invalid long-header datagrams on an established u2Look QUIC connection.</summary>
public sealed class SpoofedLongHeaderTests
{
    private static SyntheticServerOptions StreamOptions => new(
        InitialMaxStreamsBidi: 10,
        InitialMaxStreamsUni: 3,
        InitialMaxData: 1_048_576,
        InitialMaxStreamDataBidiRemote: 65_536,
        InitialMaxStreamDataUni: 65_536);

    [Fact]
    public async Task SpoofedRetryPacket_IsDiscardedWithoutClosingConnection()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        long before = connection.DroppedInvalidDatagramsForTests;
        server.SendRawToClient(BuildRetryLikePacket());
        await WaitUntilAsync(() => connection.DroppedInvalidDatagramsForTests == before + 1, cts.Token);
        server.SendServerOneRttPacket(new byte[] { 0x01 });
        await Task.Delay(100, cts.Token);
        Assert.False(connection.IsClosed);
        Assert.Equal(before + 1, connection.DroppedInvalidDatagramsForTests);
        await using LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        Assert.Equal(0UL, stream.Id);
    }

    [Fact]
    public async Task SpoofedZeroRttPacket_IsDiscardedWhileCoalescedOneRttStreamIsDelivered()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        await using LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        long before = connection.DroppedInvalidDatagramsForTests;
        byte[] spoofedZeroRtt = BuildLongHeaderLikePacket(0xD0, version: 1, payloadLength: 32);
        byte[] streamFrame = QuicFrameParser.BuildStreamFrame(stream.Id, 0, false, Encoding.ASCII.GetBytes("after-0rtt"));
        server.SendCoalescedSpoofedLongHeaderAndOneRttFrames(spoofedZeroRtt, streamFrame);
        byte[] buffer = new byte[32];
        int read = await stream.ReadAsync(buffer, cts.Token);
        Assert.Equal("after-0rtt", Encoding.ASCII.GetString(buffer, 0, read));
        await WaitUntilAsync(() => connection.DroppedInvalidDatagramsForTests == before + 1, cts.Token);
        Assert.False(connection.IsClosed);
    }

    [Theory]
    [InlineData((byte)0x80)] // Type bits 00: previously reached initial-key version checks.
    [InlineData((byte)0x90)] // Type bits 01: previously misread as a server 0-RTT packet.
    [InlineData((byte)0xA0)] // Type bits 10.
    [InlineData((byte)0xB0)] // Type bits 11: previously misread as a Retry packet.
    public async Task SpoofedVersionNegotiation_IsDiscardedForEveryFirstByteShape(byte firstByte)
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        long before = connection.DroppedInvalidDatagramsForTests;
        server.SendRawToClient(BuildVersionNegotiation(firstByte, 0x00000001, 0x6b3343cf));
        await WaitUntilAsync(() => connection.DroppedInvalidDatagramsForTests == before + 1, cts.Token);
        server.SendServerOneRttPacket(new byte[] { 0x01 });
        await Task.Delay(100, cts.Token);
        Assert.False(connection.IsClosed);
        await using LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        Assert.Equal(0UL, stream.Id);
    }

    [Fact]
    public async Task UnsupportedVersionLongHeader_IsCountedAsDroppedNotFatal()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        long before = connection.DroppedInvalidDatagramsForTests;
        server.SendRawToClient(BuildLongHeaderLikePacket(0xE0, version: 0x1a2a3a4a, payloadLength: 32));
        await WaitUntilAsync(() => connection.DroppedInvalidDatagramsForTests == before + 1, cts.Token);
        server.SendServerOneRttPacket(new byte[] { 0x01 });
        await Task.Delay(100, cts.Token);
        Assert.False(connection.IsClosed);
        await using LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        Assert.Equal(0UL, stream.Id);
    }

    private static byte[] BuildRetryLikePacket()
    {
        // Retry: long header with type bits 11, version 1, empty DCID, the server CID, then an unauthenticated token/tag.
        byte[] packet = new byte[7 + 8 + 24];
        packet[0] = 0xF0;
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(1, 4), 1);
        packet[5] = 0;
        packet[6] = 8;
        Convert.FromHexString("a1a2a3a4a5a6a7a8").CopyTo(packet, 7);
        return packet;
    }

    private static byte[] BuildLongHeaderLikePacket(byte firstByte, uint version, int payloadLength)
    {
        const int headerLength = 15; // 1 flags + 4 version + 1 DCID length (0) + 1 SCID length (8) + 8 CID
        byte[] length = QuicVarInt.Encode((ulong)payloadLength);
        byte[] packet = new byte[headerLength + length.Length + payloadLength];
        packet[0] = firstByte;
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(1, 4), version);
        packet[5] = 0;
        packet[6] = 8;
        Convert.FromHexString("a1a2a3a4a5a6a7a8").CopyTo(packet, 7);
        length.CopyTo(packet, headerLength);
        for (int i = headerLength + length.Length; i < packet.Length; i++) packet[i] = 0x5a;
        return packet;
    }

    private static byte[] BuildVersionNegotiation(byte firstByte, params uint[] versions)
    {
        const int headerLength = 15;
        byte[] packet = new byte[headerLength + versions.Length * 4];
        packet[0] = firstByte;
        // Version field stays zero for Version Negotiation.
        packet[5] = 0;
        packet[6] = 8;
        Convert.FromHexString("a1a2a3a4a5a6a7a8").CopyTo(packet, 7);
        for (int i = 0; i < versions.Length; i++)
            BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(headerLength + i * 4, 4), versions[i]);
        return packet;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, CancellationToken cancellationToken)
    {
        while (!condition()) await Task.Delay(10, cancellationToken);
    }
}
