using System.Buffers.Binary;
using System.Net;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class StreamDatagramCodecTests
{
    [Theory]
    [InlineData(0UL)]
    [InlineData(127UL)]
    [InlineData(128UL)]
    [InlineData(16_383UL)]
    [InlineData(16_384UL)]
    [InlineData(ulong.MaxValue)]
    public void Codec_RoundTripsVersionTokenStreamIdAndPayload(ulong streamId)
    {
        byte[] payload = [0x41, 0x00, 0x80, 0xff];
        byte[] framed = StreamDatagramCodec.Build(0x1234abcd, streamId, payload);
        Assert.Equal(1, framed[0]);
        Assert.Equal(0x1234abcdU, BinaryPrimitives.ReadUInt32BigEndian(framed.AsSpan(1, 4)));
        Assert.True(StreamDatagramCodec.TryParse(framed, out StreamPacketDatagram parsed));
        Assert.Equal(0x1234abcdU, parsed.Token);
        Assert.Equal(streamId, parsed.StreamId);
        Assert.Equal(payload, parsed.Datagram);
    }

    [Fact]
    public void Codec_AcceptsEmptyAndLargestPayload_AndRejectsMalformedPrefixes()
    {
        byte[] empty = StreamDatagramCodec.Build(1, 2, []);
        Assert.True(StreamDatagramCodec.TryParse(empty, out StreamPacketDatagram parsed));
        Assert.Empty(parsed.Datagram);
        byte[] largest = new byte[StreamDatagramCodec.MaxDatagramLength];
        byte[] framed = StreamDatagramCodec.Build(uint.MaxValue, ulong.MaxValue, largest);
        Assert.Equal(ushort.MaxValue, framed.Length);
        Assert.True(StreamDatagramCodec.TryParse(framed, out parsed));
        Assert.Equal(largest.Length, parsed.Datagram.Length);
        Assert.Throws<ArgumentOutOfRangeException>(() => StreamDatagramCodec.Build(0, 1, []));
        Assert.Throws<ArgumentOutOfRangeException>(() => StreamDatagramCodec.Build(1, 1, new byte[StreamDatagramCodec.MaxDatagramLength + 1]));
        Assert.False(StreamDatagramCodec.TryParse(framed.AsSpan(0, 4), out _));
        Assert.False(StreamDatagramCodec.TryParse(new byte[] { 2, 0, 0, 0, 1, 1 }, out _));
        Assert.False(StreamDatagramCodec.TryParse(new byte[] { 1, 0, 0, 0, 0, 1 }, out _));
        // Truncated LEB128 and a ten-byte value beyond ulong.
        Assert.False(StreamDatagramCodec.TryParse(new byte[] { 1, 0, 0, 0, 1, 0x80 }, out _));
        byte[] overflow = new byte[16]; overflow[0] = 1; overflow[4] = 1;
        for (int i = 5; i < 14; i++) overflow[i] = 0x80;
        overflow[14] = 2;
        Assert.False(StreamDatagramCodec.TryParse(overflow, out _));
    }

    [Fact]
    public async Task LatestSession_NegotiatesCap19_AndNoFragmentDropsOversizeInsteadOfSplitting()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), new TransportOptions
        {
            Psk = TestSupport.Psk,
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            ReorderHold = TimeSpan.FromMilliseconds(5),
            PathMtuCalibrationEnabled = false,
            PathMtuDiscoveryEnabled = false,
        });
        await server.StartAsync();
        var options = new TransportOptions
        {
            Psk = TestSupport.Psk,
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            ReorderHold = TimeSpan.FromMilliseconds(5),
            PathMtuCalibrationEnabled = false,
            PathMtuDiscoveryEnabled = false,
        };
        await using var client = new UdpTransportClient(server.LocalEndPoint, options);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(timeout.Token);
        Assert.True(client.SupportsCapDatagramPacket);
        Assert.True(server.SupportsCapDatagramPacket(client.SessionId));
        byte[] large = new byte[4000]; large[0] = 0x44;
        long droppedBefore = client.Statistics.PolicyDropped;
        Assert.False(await client.TrySendPayloadAsync(large, 0, noFragment: true));
        Assert.Equal(droppedBefore + 1, client.Statistics.PolicyDropped);
        await client.SendPayloadAsync(large, 0, timeout.Token); // ordinary app data may be fragmented
        Assert.Equal(droppedBefore + 1, client.Statistics.PolicyDropped);
        byte[] quic = new byte[4000]; quic[0] = 0x40;
        Assert.False(await client.TrySendPayloadAsync(quic, 0, noFragment: true));
        Assert.True(await client.TrySendPayloadAsync(new byte[] { 0x40, 1, 2 }, 0, noFragment: true));
        byte[] small = [1, 2, 3];
        Assert.True(await client.TrySendPayloadAsync(small, 0, noFragment: true));
        Assert.False(await client.TrySendPayloadAsync(large, 0, noFragment: true));
    }
}
