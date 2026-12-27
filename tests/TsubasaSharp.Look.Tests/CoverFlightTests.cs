using System.Net;
using System.Net.Sockets;
using Xunit;

namespace TsubasaSharp.Look.Tests;

public sealed class CoverFlightTests
{
    private static LookCoverFlightContext Context(
        ushort suite = 0x1301,
        int datagramSize = QuicClientFirstFlight.DefaultDatagramSize,
        ulong clientPacketNumber = 2,
        int originalDcidLength = 8,
        int serverScidLength = 8,
        int hpKeyLength = 16,
        ulong acknowledged = 1,
        bool offeredTicket = false) => new()
    {
        OriginalDestinationConnectionId = Enumerable.Range(1, originalDcidLength).Select(i => (byte)i).ToArray(),
        ServerSourceConnectionId = Enumerable.Range(0xa1, serverScidLength).Select(i => (byte)i).ToArray(),
        HandshakeProtectionKey = Enumerable.Range(0x10, hpKeyLength).Select(i => (byte)i).ToArray(),
        CipherSuite = suite,
        AcknowledgedServerPacketNumber = acknowledged,
        ClientPacketNumber = clientPacketNumber,
        DatagramSize = datagramSize,
        OfferedTicket = offeredTicket,
    };

    [Fact]
    public void Build_FreshSession_SendsInitialAckAndTwoSeparateHandshakeDatagrams()
    {
        LookCoverFlightContext context = Context();
        IReadOnlyList<byte[]> datagrams = QuicCoverFlight.Build(context, new SequenceRandom(), handshakeAckExtraBytes: 0);
        Assert.Equal(3, datagrams.Count);
        Assert.Equal(1250, datagrams[0].Length);
        Assert.Equal(39, datagrams[1].Length);
        Assert.Equal(73, datagrams[2].Length);

        (QuicInitialKeys clientKeys, _) = QuicInitialKeys.Derive(context.OriginalDestinationConnectionId);
        long largest = -1;
        OpenedInitial initial = TestWire.OpenInitial(clientKeys, datagrams[0], ref largest);
        Assert.Equal(2UL, initial.PacketNumber);
        Assert.Equal(1250, initial.PacketLength);
        Assert.Equal(context.ServerSourceConnectionId, initial.DestinationConnectionId);
        Assert.Empty(initial.SourceConnectionId);

        var ranges = new List<CryptoRange>();
        var data = new List<(int Offset, byte[] Data)>();
        Assert.True(QuicFrameParser.TryParse(initial.Payload, ranges, data, out bool acknowledges));
        Assert.True(acknowledges);
        Assert.Empty(ranges);
        Assert.Empty(data);
        Assert.Equal(new byte[] { 0x02, 0x01, 0x00, 0x00, 0x00 }, initial.Payload.Take(5).ToArray());
        Assert.All(initial.Payload.Skip(5), b => Assert.Equal((byte)0, b));
        Assert.Equal(1215, initial.Payload.Length);

        byte[] handshakeAck = datagrams[1];
        Assert.True(QuicHandshakePacket.TryOpen(context.HandshakeProtectionKey, handshakeAck, out uint ackPn, out byte[] ackBody));
        Assert.Equal(0u, ackPn);
        Assert.Equal(22, ackBody.Length);
        Assert.Equal(0x02, ackBody[0]); // ACK-shaped first frame

        Assert.True(QuicHandshakePacket.TryOpen(context.HandshakeProtectionKey, datagrams[2], out uint finishedPn, out byte[] finishedBody));
        Assert.Equal(1u, finishedPn);
        Assert.Equal(56, finishedBody.Length);
    }

    [Fact]
    public void Build_Sha384FinishedShape_Is89Bytes()
    {
        LookCoverFlightContext context = Context(suite: 0x1302);
        IReadOnlyList<byte[]> datagrams = QuicCoverFlight.Build(context, new SequenceRandom(), handshakeAckExtraBytes: 0);
        Assert.Equal(3, datagrams.Count);
        Assert.Equal(1250, datagrams[0].Length);
        Assert.Equal(39, datagrams[1].Length);
        Assert.Equal(89, datagrams[2].Length);
        Assert.True(QuicHandshakePacket.TryOpen(context.HandshakeProtectionKey, datagrams[2], out uint pn, out byte[] body));
        Assert.Equal(1u, pn);
        Assert.Equal(71, body.Length);
        Assert.Equal(89, QuicCoverFlight.FinishedLikeSize(0x1302, 8));
        Assert.Equal(73, QuicCoverFlight.FinishedLikeSize(0x1301, 8));
        Assert.Equal(73, QuicCoverFlight.FinishedLikeSize(0x1303, 8));
        Assert.Equal(81, QuicCoverFlight.FinishedLikeSize(0x1301, 12, 4));
        Assert.Equal(48, QuicCoverFlight.HashLengthForSuite(0x1302));
        Assert.Equal(32, QuicCoverFlight.HashLengthForSuite(0x1301));
        Assert.Equal(32, QuicCoverFlight.HashLengthForSuite(0x1303));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicCoverFlight.HashLengthForSuite(0x1304));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicCoverFlight.FinishedLikeSize(0x1301, 21));
    }

    [Theory]
    [InlineData(0x1301, 78, 61)]
    [InlineData(0x1302, 94, 76)]
    public void Build_OfferedTicket_UsesSingleDatagramWithReturningHandshake(ushort suite, int returningSize, int bodyLength)
    {
        LookCoverFlightContext context = Context(suite: suite, offeredTicket: true);
        IReadOnlyList<byte[]> datagrams = QuicCoverFlight.Build(context, new SequenceRandom(), handshakeAckExtraBytes: 0);
        byte[] datagram = Assert.Single(datagrams);
        Assert.Equal(1250, datagram.Length);
        (QuicInitialKeys clientKeys, _) = QuicInitialKeys.Derive(context.OriginalDestinationConnectionId);
        long largest = -1;
        OpenedInitial initial = TestWire.OpenInitial(clientKeys, datagram, ref largest);
        Assert.Equal(2UL, initial.PacketNumber);
        Assert.Equal(1250 - returningSize, initial.PacketLength);
        Assert.Equal(new byte[] { 0x02, 0x01, 0x00, 0x00, 0x00 }, initial.Payload.Take(5).ToArray());
        Assert.All(initial.Payload.Skip(5), b => Assert.Equal((byte)0, b));
        byte[] returning = datagram.AsSpan(initial.PacketLength).ToArray();
        Assert.Equal(returningSize, returning.Length);
        Assert.True(QuicHandshakePacket.TryOpen(context.HandshakeProtectionKey, returning, out uint pn, out byte[] body));
        Assert.Equal(1u, pn);
        Assert.Equal(bodyLength, body.Length);
    }

    [Fact]
    public void Build_LegacyExtraBytesDoNotChangeBrowserSizes()
    {
        LookCoverFlightContext context = Context();
        IReadOnlyList<byte[]> datagrams = QuicCoverFlight.Build(context, new SequenceRandom(), handshakeAckExtraBytes: 11);
        Assert.Equal(3, datagrams.Count);
        Assert.Equal(1250, datagrams[0].Length);
        Assert.Equal(39, datagrams[1].Length);
        Assert.Equal(73, datagrams[2].Length);
        (QuicInitialKeys clientKeys, _) = QuicInitialKeys.Derive(context.OriginalDestinationConnectionId);
        long largest = -1;
        OpenedInitial initial = TestWire.OpenInitial(clientKeys, datagrams[0], ref largest);
        Assert.Equal(1250, initial.PacketLength);
        Assert.True(QuicHandshakePacket.TryOpen(context.HandshakeProtectionKey, datagrams[1], out uint pn, out byte[] body));
        Assert.Equal(0u, pn);
        Assert.Equal(22, body.Length);

        Assert.Throws<ArgumentOutOfRangeException>(() => QuicCoverFlight.Build(context, new SequenceRandom(), handshakeAckExtraBytes: 12));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicCoverFlight.Build(context, new SequenceRandom(), handshakeAckExtraBytes: 256));
    }

    [Fact]
    public void Build_CustomDatagramSizeAndPacketNumber_AreHonored()
    {
        LookCoverFlightContext context = Context(datagramSize: 1400, clientPacketNumber: 7, acknowledged: 9);
        IReadOnlyList<byte[]> datagrams = QuicCoverFlight.Build(context, new SequenceRandom(), handshakeAckExtraBytes: 0);
        Assert.Equal(3, datagrams.Count);
        Assert.Equal(1400, datagrams[0].Length);
        Assert.Equal(39, datagrams[1].Length);
        Assert.Equal(73, datagrams[2].Length);
        (QuicInitialKeys clientKeys, _) = QuicInitialKeys.Derive(context.OriginalDestinationConnectionId);
        long largest = -1;
        OpenedInitial initial = TestWire.OpenInitial(clientKeys, datagrams[0], ref largest);
        Assert.Equal(7UL, initial.PacketNumber);
        Assert.Equal(1400, initial.PacketLength);
        Assert.Equal(new byte[] { 0x02, 0x09, 0x00, 0x00, 0x00 }, initial.Payload.Take(5).ToArray());
    }

    [Fact]
    public void Build_IsDeterministicForSameSeedAndChangesWithSeed()
    {
        LookCoverFlightContext context = Context();
        IReadOnlyList<byte[]> a = QuicCoverFlight.Build(context, new SequenceRandom(0x33), 5);
        IReadOnlyList<byte[]> b = QuicCoverFlight.Build(context, new SequenceRandom(0x33), 5);
        IReadOnlyList<byte[]> c = QuicCoverFlight.Build(context, new SequenceRandom(0x44), 5);
        Assert.Equal(a[0], b[0]);
        Assert.Equal(a[1], b[1]);
        Assert.Equal(a[2], b[2]);
        Assert.NotEqual(a[1], c[1]);
        Assert.NotEqual(a[2], c[2]);
    }

    [Fact]
    public void Build_InvalidContexts_ThrowClearExceptions()
    {
        Assert.Throws<ArgumentNullException>(() => QuicCoverFlight.Build(null!));
        Assert.Throws<ArgumentException>(() => QuicCoverFlight.Build(Context(originalDcidLength: 7)));
        Assert.Throws<ArgumentException>(() => QuicCoverFlight.Build(Context(originalDcidLength: 21)));
        Assert.Throws<ArgumentException>(() => QuicCoverFlight.Build(Context(serverScidLength: 21)));
        Assert.Throws<ArgumentException>(() => QuicCoverFlight.Build(Context(hpKeyLength: 15)));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicCoverFlight.Build(Context(datagramSize: 1199)));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicCoverFlight.Build(Context(datagramSize: 16385)));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicCoverFlight.Build(Context(suite: 0x1304)));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicCoverFlight.Build(Context(clientPacketNumber: 256)));
    }

    [Fact]
    public async Task Sender_BuildFailure_ReturnsFalse()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        var sender = new SocketLookCoverFlightSender(new SequenceRandom());
        bool sent = await sender.TrySendAfterHandshakeAsync(new QuicLookSessionContext
        {
            Socket = socket,
            Flight = Context(datagramSize: 1199),
        });
        Assert.False(sent);
    }

    [Fact]
    public async Task Sender_DisposedOrCancelledSocket_ReturnsFalse()
    {
        var sender = new SocketLookCoverFlightSender(new SequenceRandom());
        var disposed = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        disposed.Dispose();
        bool afterDispose = await sender.TrySendAfterHandshakeAsync(new QuicLookSessionContext
        {
            Socket = disposed,
            Flight = Context(),
            HandshakeAckExtraBytes = 0,
        });
        Assert.False(afterDispose);

        using var receiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        receiver.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var receiverEndPoint = (IPEndPoint)receiver.LocalEndPoint!;
        using var connected = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        connected.Connect(receiverEndPoint);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        bool cancelled = await sender.TrySendAfterHandshakeAsync(new QuicLookSessionContext
        {
            Socket = connected,
            Flight = Context(),
            HandshakeAckExtraBytes = 0,
        }, cts.Token);
        Assert.False(cancelled);
    }

    [Fact]
    public async Task Sender_SendsAllCoverDatagramsOnLoopback()
    {
        using var receiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        receiver.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var receiverEndPoint = (IPEndPoint)receiver.LocalEndPoint!;
        using var connected = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        connected.Connect(receiverEndPoint);

        LookCoverFlightContext context = Context();
        IReadOnlyList<byte[]> expected = QuicCoverFlight.Build(context, new SequenceRandom(0x77), 0);
        var sender = new SocketLookCoverFlightSender(new SequenceRandom(0x77));
        bool sent = await sender.TrySendAfterHandshakeAsync(new QuicLookSessionContext
        {
            Socket = connected,
            Flight = context,
            HandshakeAckExtraBytes = 0,
        });
        Assert.True(sent);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var buffer = new byte[2048];
        var received = new List<byte[]>();
        for (int i = 0; i < 3; i++)
        {
            SocketReceiveFromResult result = await receiver.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token);
            received.Add(buffer.AsSpan(0, result.ReceivedBytes).ToArray());
        }
        Assert.Equal(3, received.Count);
        Assert.Equal(expected[0], received[0]);
        Assert.Equal(expected[1], received[1]);
        Assert.Equal(expected[2], received[2]);
        Assert.Equal(1250, received[0].Length);
        Assert.Equal(39, received[1].Length);
        Assert.Equal(73, received[2].Length);
    }

    [Fact]
    public async Task Sender_InterfaceSwallowsInvalidContext()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        IClientCoverFlightSender sender = new SocketLookCoverFlightSender(new SequenceRandom());
        await sender.SendAfterHandshakeAsync(new QuicLookSessionContext
        {
            Socket = socket,
            Flight = Context(datagramSize: 1199),
        }, CancellationToken.None);
    }
}
