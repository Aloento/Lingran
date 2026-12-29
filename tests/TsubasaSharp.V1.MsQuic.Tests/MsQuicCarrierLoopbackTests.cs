using Meziantou.Framework.MsQuic;
using TsubasaSharp.TS1;
using TsubasaSharp.Session;

namespace TsubasaSharp.V1.MsQuic.Tests;

[Collection(MsQuicNativeCollection.Name)]
public sealed class MsQuicCarrierLoopbackTests
{
    private static readonly Ts1CarrierSecurityEvidence Evidence = Ts1CarrierSecurityEvidence.Tls13Authenticated;

    private static byte[] MakePacket(int length, int seed)
    {
        var packet = new byte[length];
        for (int i = 0; i < packet.Length; i++) packet[i] = (byte)((i * 31) + seed);
        return packet;
    }

    [MsQuicFact]
    public async Task DatagramCarrier_RoundTripsExactMaximum_RejectsOversize_AndCloses()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        MsQuicTestTransport.AssertRuntime();
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        await using MsQuicListener listener = await MsQuicTestTransport.StartListenerAsync(fixture.Leaf, ct);
        MsQuicConnectionPair pair = await MsQuicTestTransport.ConnectPairAsync(listener, fixture, ct);
        await using MsQuicConnection client = pair.Client;
        await using MsQuicConnection server = pair.Server;

        int mps = Math.Min(1200, Math.Min(client.MaxDatagramSendSize, server.MaxDatagramSendSize));
        Assert.InRange(mps, 8, 1200);

        await using MsQuicTs1Carrier clientCarrier = MsQuicTs1Carrier.CreateDatagram(client, mps, Evidence);
        await using MsQuicTs1Carrier serverCarrier = MsQuicTs1Carrier.CreateDatagram(server, mps, Evidence);
        var clientObserver = new RecordingObserver();
        var serverObserver = new RecordingObserver();
        clientCarrier.Attach(clientObserver);
        serverCarrier.Attach(serverObserver);
        clientCarrier.StartReceiving();
        serverCarrier.StartReceiving();

        Assert.Equal(Ts1CarrierKind.QuicNative, clientCarrier.Kind);
        Assert.Equal(mps, clientCarrier.Mps);
        Assert.Equal(mps, clientCarrier.GetTxAllowanceBytes());
        Assert.Equal(MsQuicTs1CarrierTransport.Datagram, clientCarrier.Transport);
        Assert.Equal(Evidence, clientCarrier.Security);

        byte[] maximum = MakePacket(mps, 1);
        Assert.Equal(Ts1CarrierSendResult.Accepted, await clientCarrier.SendPacketAsync(maximum, ct));
        Assert.Equal(maximum, await serverObserver.ReadPacketAsync(ct));

        byte[] back = MakePacket(mps, 2);
        Assert.Equal(Ts1CarrierSendResult.Accepted, await serverCarrier.SendPacketAsync(back, ct));
        Assert.Equal(back, await clientObserver.ReadPacketAsync(ct));

        byte[] minimum = MakePacket(8, 3);
        Assert.Equal(Ts1CarrierSendResult.Accepted, await clientCarrier.SendPacketAsync(minimum, ct));
        Assert.Equal(minimum, await serverObserver.ReadPacketAsync(ct));

        // These fail the carrier's own packet bounds before entering MsQuic: no truncation and no stream fallback.
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            async () => await clientCarrier.SendPacketAsync(MakePacket(mps + 1, 4), ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            async () => await clientCarrier.SendPacketAsync(new byte[7], ct));

        using (var quiet = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            quiet.CancelAfter(TimeSpan.FromMilliseconds(250));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                async () => await serverObserver.ReadPacketAsync(quiet.Token));
        }

        Assert.False(serverObserver.TryReadPacket(out _));
        Assert.False(clientCarrier.IsClosed);
        Assert.Equal(2, clientCarrier.SentPackets);
        MsQuicConnectionStatistics stats = client.GetStatistics();
        Assert.True(stats.StreamBytesSent == 0, "Oversize datagram attempts must not use a stream.");
        Assert.True(stats.StreamBytesReceived == 0, "Datagram carrier must not receive stream bytes.");
        Assert.Equal(0L, clientCarrier.OversizeRejected);
        Assert.Equal(0L, clientCarrier.DeniedPackets);

        Assert.Throws<InvalidOperationException>(
            () => MsQuicTs1Carrier.CreateDatagram(client, client.MaxDatagramSendSize + 1, Evidence));
        Assert.Throws<ArgumentException>(() => MsQuicTs1Carrier.CreateDatagram(client, mps, default));
        Assert.Throws<ArgumentNullException>(() => MsQuicTs1Carrier.CreateDatagram(null!, mps, Evidence));
        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicTs1Carrier.CreateDatagram(client, 63, Evidence));
        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicTs1Carrier.CreateDatagram(client, 65536, Evidence));

        using (var cancelled = new CancellationTokenSource())
        {
            cancelled.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                async () => await clientCarrier.SendPacketAsync(maximum, cancelled.Token));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                async () => await clientCarrier.WaitForTxAllowanceAsync(cancelled.Token));
        }

        Assert.False(clientCarrier.IsClosed);

        await clientCarrier.DisposeAsync();
        Assert.True(clientCarrier.IsClosed);
        Assert.Equal(0, clientCarrier.GetTxAllowanceBytes());
        Ts1CarrierClosure closure = await clientObserver.Closed.WaitAsync(ct);
        Assert.Equal(Ts1CarrierCloseReason.LocalClose, closure.Reason);
        Assert.Equal(1, clientObserver.ClosedCalls);
        Assert.Equal(Ts1CarrierSendResult.Closed, await clientCarrier.SendPacketAsync(minimum, ct));
        Assert.Throws<InvalidOperationException>(() => clientCarrier.Attach(new RecordingObserver()));
    }

    [MsQuicFact]
    public async Task ReliableStreamCarrier_PreservesFrameBoundaries_AndFailsClosedOnMalformedStream()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        MsQuicTestTransport.AssertRuntime();
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        await using MsQuicListener listener = await MsQuicTestTransport.StartListenerAsync(fixture.Leaf, ct);
        MsQuicConnectionPair pair = await MsQuicTestTransport.ConnectPairAsync(listener, fixture, ct);
        await using MsQuicConnection client = pair.Client;
        await using MsQuicConnection server = pair.Server;

        await using MsQuicStream clientStream = await client.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, ct);
        await using MsQuicTs1Carrier clientCarrier =
            MsQuicTs1Carrier.CreateReliableStream(client, clientStream, 1200, Evidence);
        var clientObserver = new RecordingObserver();
        clientCarrier.Attach(clientObserver);
        clientCarrier.StartReceiving();
        Assert.Equal(Ts1CarrierKind.QuicNative, clientCarrier.Kind);
        Assert.Equal(MsQuicTs1CarrierTransport.ReliableStream, clientCarrier.Transport);

        Task<MsQuicStream> acceptTask = server.AcceptInboundStreamAsync(ct).AsTask();
        byte[] first = MakePacket(8, 11);
        Assert.Equal(Ts1CarrierSendResult.Accepted, await clientCarrier.SendPacketAsync(first, ct));

        await using MsQuicStream serverStream = await acceptTask.WaitAsync(TimeSpan.FromSeconds(15), ct);
        await using MsQuicTs1Carrier serverCarrier =
            MsQuicTs1Carrier.CreateReliableStream(server, serverStream, 1200, Evidence);
        var serverObserver = new RecordingObserver();
        serverCarrier.Attach(serverObserver);
        serverCarrier.StartReceiving();
        Assert.Equal(first, await serverObserver.ReadPacketAsync(ct));

        foreach (int size in new[] { 1000, 1200 })
        {
            byte[] packet = MakePacket(size, 20 + size);
            Assert.Equal(Ts1CarrierSendResult.Accepted, await clientCarrier.SendPacketAsync(packet, ct));
            Assert.Equal(packet, await serverObserver.ReadPacketAsync(ct));

            Assert.Equal(Ts1CarrierSendResult.Accepted, await serverCarrier.SendPacketAsync(packet, ct));
            Assert.Equal(packet, await clientObserver.ReadPacketAsync(ct));
        }

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            async () => await clientCarrier.SendPacketAsync(MakePacket(1201, 7), ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            async () => await clientCarrier.SendPacketAsync(new byte[7], ct));

        // Bypass the carrier and end the peer's read side in the middle of a T1 frame header.
        await clientStream.WriteAsync(new byte[] { 0x00, 0x00 }, false, ct);
        clientStream.CompleteWrites();
        Ts1CarrierClosure serverClosure = await serverObserver.Closed.WaitAsync(TimeSpan.FromSeconds(15), ct);
        Assert.Equal(Ts1CarrierCloseReason.ProtocolError, serverClosure.Reason);
        Assert.Equal(1, serverObserver.ClosedCalls);

        serverStream.CompleteWrites();
        Ts1CarrierClosure clientClosure = await clientObserver.Closed.WaitAsync(TimeSpan.FromSeconds(15), ct);
        Assert.Equal(Ts1CarrierCloseReason.PeerClose, clientClosure.Reason);
        Assert.Equal(1, clientObserver.ClosedCalls);
    }

    [MsQuicFact]
    public async Task Carrier_Contract_SingleObserver_SingleReceiveLoop_AndIdempotentClose()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        MsQuicTestTransport.AssertRuntime();
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        await using MsQuicListener listener = await MsQuicTestTransport.StartListenerAsync(fixture.Leaf, ct);
        MsQuicConnectionPair pair = await MsQuicTestTransport.ConnectPairAsync(listener, fixture, ct);
        await using MsQuicConnection client = pair.Client;
        await using MsQuicConnection server = pair.Server;

        int mps = Math.Min(1200, Math.Min(client.MaxDatagramSendSize, server.MaxDatagramSendSize));
        await using MsQuicTs1Carrier carrier = MsQuicTs1Carrier.CreateDatagram(client, mps, Evidence);
        var observer = new RecordingObserver();
        carrier.Attach(observer);
        Assert.Throws<InvalidOperationException>(() => carrier.Attach(new RecordingObserver()));
        carrier.StartReceiving();
        Assert.Throws<InvalidOperationException>(carrier.StartReceiving);
        Assert.Equal(mps, carrier.GetTxAllowanceBytes());
        await carrier.WaitForTxAllowanceAsync(ct);

        await carrier.DisposeAsync();
        Assert.True(carrier.IsClosed);
        Assert.Equal(0, carrier.GetTxAllowanceBytes());
        Assert.Equal(1, observer.ClosedCalls);
        Ts1CarrierClosure closure = await observer.Closed.WaitAsync(ct);
        Assert.Equal(Ts1CarrierCloseReason.LocalClose, closure.Reason);
        Assert.Equal(Ts1CarrierSendResult.Closed, await carrier.SendPacketAsync(MakePacket(8, 5), ct));
        Assert.Equal(1L, carrier.DeniedPackets);
        Assert.Equal(0L, carrier.SentPackets);

        carrier.Abort();
        await carrier.DisposeAsync();
        Assert.Equal(1, observer.ClosedCalls);
    }
}
