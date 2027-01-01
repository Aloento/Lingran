using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using Lingran.Auth;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;

namespace Lingran.FastTcp.Tests;

internal sealed class AppearanceWirePump
{
    private readonly ConcurrentQueue<byte[]> _toServer = new();
    private readonly ConcurrentQueue<byte[]> _toClient = new();
    private int _symbolPacketsSeen, _droppedSymbolPackets, _deliveredToServer, _deliveredToClient;
    public int DropEveryNthSymbol { get; init; }
    public int SymbolPayloadBytes { get; init; }
    /// <summary>Optional targeted drop after symbol-loss filtering; return true to drop the packet.</summary>
    public Func<byte[], bool>? DropToServer { get; set; }
    public Func<byte[], bool>? DropToClient { get; set; }
    /// <summary>Observes each downstream packet before delivery (e.g. to arm a loss scenario).</summary>
    public Action<byte[]>? ObserveToClient { get; set; }
    /// <summary>Number of additional copies delivered downstream (duplicate packet scenarios).</summary>
    public Func<byte[], int>? ExtraDeliveriesToClient { get; set; }
    public Action<ReadOnlyMemory<byte>>? DeliverToServer { get; set; }
    public Action<ReadOnlyMemory<byte>>? DeliverToClient { get; set; }
    public int DroppedSymbolPackets => Volatile.Read(ref _droppedSymbolPackets);
    private int _droppedByHook;
    public int DroppedByHook => Volatile.Read(ref _droppedByHook);
    public int DeliveredToServer => Volatile.Read(ref _deliveredToServer);
    public int DeliveredToClient => Volatile.Read(ref _deliveredToClient);
    public void ClientSend(byte[] packet) => _toServer.Enqueue(packet);
    public void ServerSend(byte[] packet) => _toClient.Enqueue(packet);

    private bool ShouldDropForward(byte[] raw)
    {
        if (DropEveryNthSymbol <= 0 || SymbolPayloadBytes <= 0) return false;
        if (!FakeTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out _)) return false;
        if (!FakeTcpAppearanceCodec.IsAppearanceData(packet)) return false;
        ReadOnlySpan<byte> streamCore = packet.Payload.Span;
        if (streamCore.Length < 4 || streamCore[0] != (byte)'T' || streamCore[1] != (byte)'S') return false;
        int headerBytes = streamCore[2] switch
        {
            StreamCoreWire.Version => StreamCoreWire.HeaderBytes,
            StreamCoreWire.Version3 => StreamCoreWire.CompactHeaderBytes,
            _ => 0,
        };
        if (headerBytes == 0) return false;
        byte kind = streamCore[3];
        if (kind is not ((byte)StreamCorePacketKind.Data or (byte)StreamCorePacketKind.Parity or (byte)StreamCorePacketKind.RepairData))
            return false;
        if (streamCore.Length - headerBytes != SymbolPayloadBytes) return false;
        int seen = Interlocked.Increment(ref _symbolPacketsSeen);
        if (seen % DropEveryNthSymbol != 0) return false;
        Interlocked.Increment(ref _droppedSymbolPackets);
        return true;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            bool did = false;
            while (_toClient.TryDequeue(out byte[]? downstream))
            {
                did = true;
                ObserveToClient?.Invoke(downstream);
                if (DropToClient?.Invoke(downstream) == true)
                {
                    Interlocked.Increment(ref _droppedByHook);
                    continue;
                }
                Interlocked.Increment(ref _deliveredToClient);
                DeliverToClient?.Invoke(downstream);
                int extra = ExtraDeliveriesToClient?.Invoke(downstream) ?? 0;
                for (int copy = 0; copy < extra; copy++)
                {
                    Interlocked.Increment(ref _deliveredToClient);
                    DeliverToClient?.Invoke(downstream);
                }
            }
            while (_toServer.TryDequeue(out byte[]? upstream))
            {
                did = true;
                if (ShouldDropForward(upstream)) continue;
                if (DropToServer?.Invoke(upstream) == true)
                {
                    Interlocked.Increment(ref _droppedByHook);
                    continue;
                }
                Interlocked.Increment(ref _deliveredToServer);
                DeliverToServer?.Invoke(upstream);
            }
            if (!did) await Task.Delay(1, cancellationToken).ConfigureAwait(false);
        }
    }
}

public sealed class FakeTcpAppearanceTests
{
    private static readonly IPEndPoint ServerV4 = new(IPAddress.Parse("10.77.0.2"), 18080);
    private static readonly IPEndPoint ServerV6 = new(IPAddress.Parse("fd00::2"), 18080);
    private static readonly IPAddress ClientV4 = IPAddress.Parse("10.77.0.1");
    private static readonly IPAddress ClientV6 = IPAddress.Parse("fd00::1");

    private sealed class CollectingPacketSink : IFakeTcpPacketSink
    {
        public readonly List<byte[]> Packets = new();
        public TaskCompletionSource? Entered;
        public ManualResetEventSlim? Release;

        public void Send(ReadOnlySpan<byte> packet)
        {
            if (Release is not null && Packets.Count == 0)
            {
                Entered?.TrySetResult();
                Release.Wait(TimeSpan.FromSeconds(5));
            }
            lock (Packets) Packets.Add(packet.ToArray());
        }
    }

    private sealed class ForwardingPacketSink : IFakeTcpPacketSink
    {
        public Action<ReadOnlyMemory<byte>>? Target;
        public void Send(ReadOnlySpan<byte> packet) => Target?.Invoke(packet.ToArray());
    }

    [Fact]
    public void Codec_RoundTripsGenericPayloadLengths_AndDetectsChecksumCorruption()
    {
        var client = new IPEndPoint(ClientV4, 41000);
        foreach (int length in new[] { 56, 88, 1437, 1440, 1234, 2048 })
        {
            byte[] payload = RandomNumberGenerator.GetBytes(length);
            byte[] packet = FakeTcpAppearanceCodec.BuildData(client, ServerV4, 1000, 2000, payload);
            Assert.Equal(20 + 20 + length, packet.Length);
            Assert.True(FakeTcpAppearanceCodec.TryParse(packet, out FastTcpPacket parsed, out FastTcpParseError error), error.ToString());
            Assert.Equal(FastTcpFlags.Ack | FastTcpFlags.Psh, parsed.Flags);
            Assert.Equal(1000u, parsed.SequenceNumber);
            Assert.Equal(2000u, parsed.AcknowledgmentNumber);
            Assert.Equal(payload, parsed.Payload.ToArray());
            Assert.Equal(client.Address, parsed.SourceAddress);
            Assert.Equal(ServerV4.Port, parsed.DestinationPort);
        }
        var client6 = new IPEndPoint(IPAddress.Parse("fd00::1"), 41000);
        var server6 = new IPEndPoint(IPAddress.Parse("fd00::2"), 18080);
        byte[] payload1440 = RandomNumberGenerator.GetBytes(1440);
        byte[] v4 = FakeTcpAppearanceCodec.BuildData(client, ServerV4, 1, 2, payload1440);
        byte[] v6 = FakeTcpAppearanceCodec.BuildData(client6, server6, 1, 2, payload1440);
        Assert.Equal(1480, v4.Length);
        Assert.Equal(1500, v6.Length);
        byte[] corrupted = (byte[])v4.Clone();
        corrupted[corrupted.Length - 5] ^= 0x5A;
        Assert.False(FakeTcpAppearanceCodec.TryParse(corrupted, out _, out FastTcpParseError bad));
        Assert.Equal(FastTcpParseError.BadTcpChecksum, bad);
        byte[] ipCorrupted = (byte[])v4.Clone();
        ipCorrupted[8] ^= 0x01; // TTL is covered by the IPv4 header checksum only.
        Assert.False(FakeTcpAppearanceCodec.TryParse(ipCorrupted, out _, out FastTcpParseError badIp));
        Assert.Equal(FastTcpParseError.BadIpChecksum, badIp);
        byte[] synOptions = FakeTcpAppearanceCodec.BuildSynOptions();
        Assert.Equal(12, synOptions.Length);
        Assert.Equal((byte)2, synOptions[0]);
        Assert.Equal((byte)5, synOptions[2]);
        Assert.Equal((byte)0xB4, synOptions[3]);
    }

    [Fact]
    public async Task Transport_OneDatagramPerSegment_GenericSizes_NoRetransmissionAndBoundedQueues()
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var wire = new AppearanceWirePump();
        await using var server = new FakeTcpAppearanceServer(new FakeTcpAppearanceServerOptions { ListenEndPoint = ServerV4, AdmissionKey = admissionKey, RequireAdmission = false }, wire.ServerSend);
        await using var client = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions { LocalAddress = ClientV4, ServerEndPoint = ServerV4, AdmissionKey = admissionKey }, wire.ClientSend);
        wire.DeliverToServer = raw => server.ProcessIncomingPacket(raw);
        wire.DeliverToClient = raw => client.ProcessIncomingPacket(raw);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task pump = wire.RunAsync(cts.Token);
        Task<FakeTcpAppearanceAcceptedClient> acceptTask = server.AcceptAsync(cts.Token).AsTask();
        FakeTcpAppearanceSessionTransport clientTransport = await client.ConnectAsync(41001, cts.Token);
        // Feed a StreamCore-size datagram directly without a StreamCore handshake: this checks the raw v2 transport.
        byte[] hello = new byte[56];
        hello[0] = (byte)'T'; hello[1] = (byte)'S'; hello[2] = 2;
        clientTransport.Send(hello);
        FakeTcpAppearanceAcceptedClient accepted = await acceptTask.WaitAsync(cts.Token);
        Assert.Equal(clientTransport.LocalEndPoint, accepted.RemoteEndPoint);
        byte[] helloBuffer = new byte[2048];
        int helloLength = await accepted.Transport.ReceiveAsync(helloBuffer, cts.Token);
        Assert.Equal(56, helloLength);
        Assert.Equal(hello, helloBuffer.AsSpan(0, helloLength).ToArray());
        // Non-standard datagram lengths must round-trip without assuming 1400/1440 bytes.
        foreach (int length in new[] { 77, 1234, 1437, 1440, 1455 })
        {
            byte[] payload = RandomNumberGenerator.GetBytes(length);
            await clientTransport.SendAsync(payload, cts.Token);
            byte[] buffer = new byte[4096];
            int got = await accepted.Transport.ReceiveAsync(buffer, cts.Token);
            Assert.Equal(length, got);
            Assert.Equal(payload, buffer.AsSpan(0, got).ToArray());
        }
        FakeTcpAppearanceTransportStats stats = clientTransport.GetStats();
        Assert.Equal(1 + 5, stats.DatagramsSent);
        Assert.Equal(0L, stats.DiscardedAcceptedDatagrams);
        await accepted.Transport.DisposeAsync();
        await clientTransport.DisposeAsync();
        cts.Cancel();
        try { await pump; } catch (OperationCanceledException) { }

        // Bounded outbound queue: the pump is held in the callback, queue capacity 1, next Send must fail closed.
        using var release = new ManualResetEventSlim(false);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sentPackets = new ConcurrentQueue<byte[]>();
        var blocked = new FakeTcpAppearanceSessionTransport(new FakeTcpAppearanceSessionOptions
        {
            LocalEndPoint = new IPEndPoint(ClientV4, 41111), RemoteEndPoint = ServerV4, MaxSendQueueDatagrams = 1,
        }, packet =>
        {
            if (sentPackets.IsEmpty) { entered.TrySetResult(); release.Wait(TimeSpan.FromSeconds(5)); }
            sentPackets.Enqueue(packet);
        });
        blocked.Send(new byte[] { 1, 2, 3 });
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        blocked.Send(new byte[] { 4, 5 });
        Assert.Throws<InvalidOperationException>(() => blocked.Send(new byte[] { 6 }));
        Assert.True(blocked.GetStats().RejectedSendQueueFull >= 1);
        release.Set();
        using (var wait = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
        {
            while (sentPackets.Count < 2) await Task.Delay(5, wait.Token);
        }
        await blocked.DisposeAsync();
        Assert.Equal(2, sentPackets.Count);
        await Task.Delay(30);
        Assert.Equal(2, blocked.GetStats().DatagramsSent);
    }

    [Fact]
    public async Task Transport_InboundQueueDropsNewestAndCloseAccountsDiscardedAcceptedDatagrams()
    {
        var options = new FakeTcpAppearanceSessionOptions { LocalEndPoint = new IPEndPoint(ClientV4, 41222), RemoteEndPoint = ServerV4, MaxInboundDatagrams = 2 };
        var transport = new FakeTcpAppearanceSessionTransport(options, _ => { });
        Assert.True(transport.DeliverPayload(new byte[] { 1, 2, 3 }, 100));
        Assert.True(transport.DeliverPayload(new byte[] { 4, 5 }, 103));
        Assert.False(transport.DeliverPayload(new byte[] { 6 }, 105));
        Assert.Equal(1, transport.GetStats().DroppedInboundQueueFull);
        Assert.Equal(106u, transport.AcknowledgmentSequence);
        byte[] buffer = new byte[16];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Assert.Equal(3, await transport.ReceiveAsync(buffer, cts.Token));
        Assert.Equal(new byte[] { 1, 2, 3 }, buffer.AsSpan(0, 3).ToArray());
        Assert.Equal(2, await transport.ReceiveAsync(buffer, cts.Token));
        Assert.True(transport.DeliverPayload(new byte[] { 6, 7, 8 }, 105));
        await Assert.ThrowsAsync<InvalidOperationException>(() => transport.ReceiveAsync(new byte[1], cts.Token).AsTask());
        await transport.DisposeAsync();

        using var release = new ManualResetEventSlim(false);
        var outbound = new FakeTcpAppearanceSessionTransport(new FakeTcpAppearanceSessionOptions { LocalEndPoint = options.LocalEndPoint, RemoteEndPoint = options.RemoteEndPoint, MaxSendQueueDatagrams = 16 }, packet => release.Wait(TimeSpan.FromSeconds(5)));
        // Dispose while two accepted datagrams are still queued behind the blocked callback.
        outbound.Send(new byte[] { 9, 9 });
        outbound.Send(new byte[] { 8 });
        outbound.Send(new byte[] { 7, 7, 7 });
        Task disposeTask = Task.Run(async () => await outbound.DisposeAsync());
        await Task.Delay(30);
        release.Set();
        await disposeTask.WaitAsync(TimeSpan.FromSeconds(5));
        FakeTcpAppearanceTransportStats stats = outbound.GetStats();
        Assert.True(stats.DiscardedAcceptedDatagrams >= 1);
        Assert.Equal(3L, stats.DatagramsSent + stats.DiscardedAcceptedDatagrams);
        Assert.Equal(6L, stats.BytesSent + stats.DiscardedAcceptedBytes);
    }

    [Fact]
    public async Task PooledSink_ProducesExactWireBytes_AndBoundedQueueAccountsAcceptedDatagrams()
    {
        var local = new IPEndPoint(ClientV4, 41333);
        var options = new FakeTcpAppearanceSessionOptions
        {
            LocalEndPoint = local, RemoteEndPoint = ServerV4, InitialSendSequence = 1000, InitialAcknowledgmentSequence = 2000,
            MaxSendQueueDatagrams = 64,
        };
        var sink = new CollectingPacketSink();
        var transport = new FakeTcpAppearanceSessionTransport(options, sink);
        try
        {
            byte[][] payloads =
            [
                RandomNumberGenerator.GetBytes(1439),
                RandomNumberGenerator.GetBytes(77),
                RandomNumberGenerator.GetBytes(1024),
            ];
            transport.Send(payloads[0]);
            await transport.SendAsync(payloads[1]);
            transport.Send(payloads[2]);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            while (true)
            {
                lock (sink.Packets) if (sink.Packets.Count == 3) break;
                await Task.Delay(5, cts.Token);
            }
            uint sequence = 1000;
            for (int i = 0; i < payloads.Length; i++)
            {
                byte[] expected = FakeTcpAppearanceCodec.BuildData(local, ServerV4, sequence, 2000, payloads[i]);
                Assert.Equal(expected, sink.Packets[i]);
                sequence = unchecked(sequence + (uint)payloads[i].Length);
            }
            Assert.Equal(3, transport.GetStats().DatagramsSent);
            Assert.Equal(sequence, transport.SendSequence);
            Assert.True(transport.DeliverPayload(payloads[0], 5000));
            Assert.True(transport.DeliverPayload(payloads[1], unchecked(5000u + (uint)payloads[0].Length)));
            Assert.Equal(unchecked(5000u + (uint)payloads[0].Length + (uint)payloads[1].Length), transport.AcknowledgmentSequence);
            var batch = new StreamCoreInboundDatagram[4];
            Assert.Equal(2, transport.ReceiveBatch(batch, cts.Token));
            Assert.Equal(payloads[0], batch[0].Span.ToArray());
            Assert.Equal(payloads[1], batch[1].Span.ToArray());
            batch[0].Release();
            batch[1].Release();
        }
        finally
        {
            await transport.DisposeAsync();
        }

        using var release = new ManualResetEventSlim(false);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var blockedSink = new CollectingPacketSink { Entered = entered, Release = release };
        var blocked = new FakeTcpAppearanceSessionTransport(new FakeTcpAppearanceSessionOptions
        {
            LocalEndPoint = new IPEndPoint(ClientV4, 41334), RemoteEndPoint = ServerV4, MaxSendQueueDatagrams = 1,
        }, blockedSink);
        blocked.Send(new byte[] { 1, 2, 3 });
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        blocked.Send(new byte[] { 4, 5 });
        Assert.Throws<InvalidOperationException>(() => blocked.Send(new byte[] { 6 }));
        Assert.True(blocked.GetStats().RejectedSendQueueFull >= 1);
        release.Set();
        using (var wait = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
        {
            while (blockedSink.Packets.Count < 2) await Task.Delay(5, wait.Token);
        }
        await blocked.DisposeAsync();
        Assert.Equal(2, blockedSink.Packets.Count);
        Assert.Equal(2, blocked.GetStats().DatagramsSent);
    }

    [Fact]
    public async Task ClientServer_HandshakeAndData_RoundTripOverIPv6()
    {
        var wire = new AppearanceWirePump();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        await using var server = new FakeTcpAppearanceServer(new FakeTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV6, AdmissionKey = admissionKey, RequireAdmission = true, EnableTlsRecordLook = false,
        }, wire.ServerSend);
        await using var client = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions
        {
            LocalAddress = ClientV6, ServerEndPoint = ServerV6, AdmissionKey = admissionKey,
            EnableTlsRecordLook = false, SendSynAdmissionToken = true,
        }, wire.ClientSend);
        wire.DeliverToServer = raw => server.ProcessIncomingPacket(raw);
        wire.DeliverToClient = raw => client.ProcessIncomingPacket(raw);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task pump = wire.RunAsync(cts.Token);
        Task<FakeTcpAppearanceAcceptedClient> acceptTask = server.AcceptAsync(cts.Token).AsTask();
        FakeTcpAppearanceSessionTransport clientTransport = await client.ConnectAsync(0, cts.Token);
        byte[] payload = RandomNumberGenerator.GetBytes(1439);
        await clientTransport.SendAsync(payload, cts.Token);
        FakeTcpAppearanceAcceptedClient accepted = await acceptTask.WaitAsync(cts.Token);
        var batch = new StreamCoreInboundDatagram[2];
        Assert.Equal(1, accepted.Transport.ReceiveBatch(batch, cts.Token));
        Assert.Equal(payload, batch[0].Span.ToArray());
        batch[0].Release();
        await accepted.Transport.DisposeAsync();
        await clientTransport.DisposeAsync();
        cts.Cancel();
        try { await pump; } catch (OperationCanceledException) { }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PooledSink_RecordLook_RecordLookSymbolFitsMtu_AndRoundTrips(bool ipv6)
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        IPEndPoint serverEndpoint = ipv6 ? ServerV6 : ServerV4;
        IPAddress clientAddress = ipv6 ? ClientV6 : ClientV4;
        var clientSink = new ForwardingPacketSink();
        var serverSink = new ForwardingPacketSink();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using var server = new FakeTcpAppearanceServer(new FakeTcpAppearanceServerOptions
        {
            ListenEndPoint = serverEndpoint, AdmissionKey = admissionKey, RequireAdmission = false, EnableCover = false, EnableTlsRecordLook = true,
        }, serverSink);
        await using var client = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions
        {
            LocalAddress = clientAddress, ServerEndPoint = serverEndpoint, AdmissionKey = admissionKey,
            EnableTlsRecordLook = true, SendSynAdmissionToken = false, SynRetryMs = 50, MaxSynAttempts = 10,
        }, clientSink);
        clientSink.Target = raw => server.ProcessIncomingPacket(raw);
        serverSink.Target = raw => client.ProcessIncomingPacket(raw);
        FakeTcpAppearanceSessionTransport clientTransport = await client.ConnectAsync(0, cts.Token);
        byte[] payload = new byte[StreamCoreWire.CompactHeaderBytes + FakeTcpStreamCoreGeometry.RecordLookSymbolBytes];
        RandomNumberGenerator.Fill(payload);
        payload[0] = (byte)'T'; payload[1] = (byte)'S'; payload[2] = StreamCoreWire.Version3; payload[3] = (byte)StreamCorePacketKind.Data;
        await clientTransport.SendAsync(payload, cts.Token);
        FakeTcpAppearanceAcceptedClient accepted = await server.AcceptAsync(cts.Token);
        var batch = new StreamCoreInboundDatagram[2];
        Assert.Equal(1, accepted.Transport.ReceiveBatch(batch, cts.Token));
        Assert.Equal(payload, batch[0].Span.ToArray());
        batch[0].Release();
        Assert.True(accepted.Transport.GetStats().RejectedRecordLookSegments == 0);
        await accepted.Transport.DisposeAsync();
        await clientTransport.DisposeAsync();
    }

    [Fact]
    public void RecordLook_MaskIsBoundToFlowKeyAndSequence_AndRoundTripsGeometryBudgets()
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        byte[] maskKey = FakeTcpTlsRecordLook.DeriveFlowMaskKey(admissionKey, 111, 222, new IPEndPoint(ClientV6, 41000), ServerV6);
        byte[] payload = new byte[StreamCoreWire.CompactHeaderBytes + FakeTcpStreamCoreGeometry.RecordLookSymbolBytes];
        RandomNumberGenerator.Fill(payload);
        payload[0] = (byte)'T'; payload[1] = (byte)'S'; payload[2] = StreamCoreWire.Version3; payload[3] = (byte)StreamCorePacketKind.Data;
        byte[] first = new byte[FakeTcpTlsRecordLook.GetEncodedLength(payload.Length)];
        byte[] second = new byte[first.Length];
        FakeTcpTlsRecordLook.EncodeInto(first, payload, maskKey, 1500, isIpv6: true, tcpTimestamps: false, sequence: 100);
        FakeTcpTlsRecordLook.EncodeInto(second, payload, maskKey, 1500, isIpv6: true, tcpTimestamps: false, sequence: 101);
        Assert.NotEqual(first.AsSpan(5, 27).ToArray(), second.AsSpan(5, 27).ToArray());
        Assert.Equal(payload.AsSpan(27).ToArray(), first.AsSpan(32).ToArray());
        Assert.Equal(payload.AsSpan(27).ToArray(), second.AsSpan(32).ToArray());
        byte[] decoded = new byte[payload.Length];
        Assert.True(FakeTcpTlsRecordLook.TryDecodeInto(first, maskKey, decoded, out int decodedLength, out _, sequence: 100));
        Assert.Equal(payload.Length, decodedLength);
        Assert.Equal(payload, decoded);
        Assert.True(FakeTcpTlsRecordLook.TryDecodeInto(first, maskKey, decoded, out _, out _, sequence: 101));
        Assert.NotEqual(payload.AsSpan(0, 27).ToArray(), decoded.AsSpan(0, 27).ToArray());
        Assert.Equal(payload.AsSpan(27).ToArray(), decoded.AsSpan(27).ToArray());

        byte[] timestampPayload = new byte[StreamCoreWire.CompactHeaderBytes + FakeTcpStreamCoreGeometry.RecordLookSymbolBytesWithTimestamps];
        RandomNumberGenerator.Fill(timestampPayload);
        byte[] timed = new byte[FakeTcpTlsRecordLook.GetEncodedLength(timestampPayload.Length)];
        FakeTcpTlsRecordLook.EncodeInto(timed, timestampPayload, maskKey, 1500, isIpv6: true, tcpTimestamps: true, sequence: 777);
        Assert.Equal(1423, timestampPayload.Length);
        Assert.True(FakeTcpTlsRecordLook.TryDecodeInto(timed, maskKey, decoded.AsSpan(0, timestampPayload.Length), out int timedLength, out _, sequence: 777));
        Assert.Equal(timestampPayload.Length, timedLength);
        Assert.Equal(timestampPayload, decoded.AsSpan(0, timedLength).ToArray());
    }

    private static async Task<(Task<StreamCoreTlsSession> ClientTask, Task<StreamCoreTlsSession> ServerTask, FakeTcpStreamCoreAcceptedSession Accepted)> StartTlsAsync(
        FakeTcpStreamCoreServer server, FakeTcpAppearanceClient client,
        StreamCoreTlsServerOptions serverOptions, StreamCoreTlsClientOptions clientOptions, ushort localPort, CancellationToken cancellationToken)
    {
        Task<FakeTcpStreamCoreAcceptedSession> serverAcceptTask = server.AcceptAsync(cancellationToken).AsTask();
        FakeTcpAppearanceSessionTransport transport = await client.ConnectAsync(localPort, cancellationToken);
        Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.CreateClientAsync(transport, clientOptions, cancellationToken);
        FakeTcpStreamCoreAcceptedSession accepted = await serverAcceptTask.WaitAsync(cancellationToken);
        Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.CreateServerAsync(accepted.Transport, accepted.Context, serverOptions, cancellationToken);
        return (clientTask, serverTask, accepted);
    }

    private static async Task<byte[]> ReadExactAsync(StreamCoreTlsSession session, int length, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[length];
        int offset = 0;
        while (offset < length)
        {
            int read = await session.ReadAsync(buffer.AsMemory(offset), cancellationToken);
            if (read <= 0) throw new EndOfStreamException($"Expected {length} bytes, received {offset}.");
            offset += read;
        }
        return buffer;
    }

    private static bool IsStreamCoreKind(FastTcpPacket packet, StreamCorePacketKind kind)
    {
        ReadOnlySpan<byte> payload = packet.Payload.Span;
        return payload.Length >= 4 && payload[0] == (byte)'T' && payload[1] == (byte)'S'
            && payload[2] is StreamCoreWire.Version or StreamCoreWire.Version3 && payload[3] == (byte)kind;
    }

    private static async Task RunAppearanceTlsEchoAsync(
        FakeTcpStreamCoreServer server, FakeTcpAppearanceClient client, AppearanceWirePump wire,
        StreamCoreTlsServerOptions serverOptions, StreamCoreTlsClientOptions clientOptions,
        ushort localPort, byte[] payload, CancellationTokenSource cts)
    {
        wire.DeliverToServer = raw => server.ProcessIncomingPacket(raw);
        wire.DeliverToClient = raw => client.ProcessIncomingPacket(raw);
        Task pump = wire.RunAsync(cts.Token);
        try
        {
            var (clientTlsTask, serverTlsTask, _) = await StartTlsAsync(server, client, serverOptions, clientOptions, localPort, cts.Token);
            await using StreamCoreTlsSession clientTls = await clientTlsTask.WaitAsync(cts.Token);
            await using StreamCoreTlsSession serverTls = await serverTlsTask.WaitAsync(cts.Token);
            Assert.Equal(SslProtocols.Tls13, clientTls.SslProtocol);
            Assert.Equal(SslProtocols.Tls13, serverTls.SslProtocol);
            Assert.Equal(StreamCoreTlsProtocol.AlpnText, clientTls.NegotiatedApplicationProtocol.ToString());
            Assert.Equal("fake-tcp-v2-device", serverTls.Identity!.Label);
            await clientTls.WriteAsync(payload, cts.Token);
            await clientTls.FlushAsync(cts.Token);
            byte[] received = await ReadExactAsync(serverTls, payload.Length, cts.Token);
            Assert.Equal(payload, received);
            await serverTls.WriteAsync(received, cts.Token);
            await serverTls.FlushAsync(cts.Token);
            byte[] echoed = await ReadExactAsync(clientTls, payload.Length, cts.Token);
            Assert.Equal(payload, echoed);
            Assert.True(clientTlsTask.IsCompletedSuccessfully);
            Assert.True(serverTlsTask.IsCompletedSuccessfully);
        }
        finally
        {
            cts.Cancel();
            try { await pump; } catch (OperationCanceledException) { }
        }
    }

    [Fact]
    public void CoverResponder_UnauthenticatedSynGetsStaticHttpCover_AndNoSession()
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var queue = new Queue<byte[]>();
        var options = new FakeTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = admissionKey, RequireAdmission = true, EnableCover = true, EnableTlsRecordLook = false,
            CoverBody = "listing-ok"u8.ToArray(),
        };
        var server = new FakeTcpAppearanceServer(options, queue.Enqueue);
        var client = new IPEndPoint(ClientV4, 45001);
        uint clientIsn = 12345;
        byte[] syn = FakeTcpAppearanceCodec.BuildPacket(client, ServerV4, clientIsn, 0, FastTcpFlags.Syn, default,
            FakeTcpAppearanceCodec.DefaultWindow, FakeTcpAppearanceCodec.BuildSynOptions());
        server.ProcessIncomingPacket(syn);
        Assert.Single(queue);
        byte[] synAck = queue.Dequeue();
        Assert.True(FakeTcpAppearanceCodec.TryParse(synAck, out FastTcpPacket synAckPacket, out _));
        Assert.Equal(FastTcpFlags.Syn | FastTcpFlags.Ack, synAckPacket.Flags);
        Assert.Equal(clientIsn + 1, synAckPacket.AcknowledgmentNumber);
        uint serverNext = synAckPacket.SequenceNumber + 1;
        // A retransmitted SYN resends the identical SYN-ACK and does not allocate another pending entry.
        server.ProcessIncomingPacket(syn);
        Assert.Single(queue);
        Assert.Equal(synAck, queue.Dequeue());
        Assert.Equal(1, server.CoverHandshakes);
        Assert.Equal(0, server.AcceptedSessions);
        Assert.Equal(1, server.RejectedSyns);
        byte[] request = "GET / HTTP/1.1\r\nHost: example\r\nConnection: close\r\n\r\n"u8.ToArray();
        byte[] getPacket = FakeTcpAppearanceCodec.BuildData(client, ServerV4, clientIsn + 1, serverNext, request);
        server.ProcessIncomingPacket(getPacket);
        Assert.NotEmpty(queue);
        var response = new List<byte>();
        bool sawFin = false;
        while (queue.Count > 0)
        {
            Assert.True(FakeTcpAppearanceCodec.TryParse(queue.Dequeue(), out FastTcpPacket part, out _));
            response.AddRange(part.Payload.Span);
            sawFin |= part.HasFlag(FastTcpFlags.Fin);
        }
        string http = System.Text.Encoding.ASCII.GetString(response.ToArray());
        Assert.StartsWith("HTTP/1.1 200 OK\r\n", http);
        Assert.Contains("Server: nginx\r\n", http);
        Assert.DoesNotContain("lingran", http, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Content-Length: 10\r\n", http);
        Assert.EndsWith("\r\n\r\nlisting-ok", http);
        Assert.True(sawFin);
        Assert.Equal(1, server.CoverResponses);
        Assert.Equal(0, server.AcceptedSessions);
        // A replayed request for the removed cover flow is an unknown flow: it gets a single RST and no HTTP response.
        server.ProcessIncomingPacket(getPacket);
        Assert.Single(queue);
        Assert.True(FakeTcpAppearanceCodec.TryParse(queue.Dequeue(), out FastTcpPacket unknownReply, out _));
        Assert.True(unknownReply.HasFlag(FastTcpFlags.Rst));
        Assert.Equal(1, server.CoverResponses);
        Assert.Equal(1, server.UnknownResets);

        var noCoverQueue = new Queue<byte[]>();
        var noCover = new FakeTcpAppearanceServer(new FakeTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = admissionKey, RequireAdmission = true, EnableCover = false, EnableTlsRecordLook = false,
        }, noCoverQueue.Enqueue);
        noCover.ProcessIncomingPacket(syn);
        Assert.Empty(noCoverQueue);
        Assert.Equal(1, noCover.RejectedSyns);
        Assert.Equal(0, noCover.CoverHandshakes);
        Assert.Equal(0, noCover.AcceptedSessions);
    }

    [Fact]
    public async Task Client_WithWrongSynTokenTag_IsRejectedAndTimesOutWhenCoverDisabled()
    {
        byte[] serverKey = RandomNumberGenerator.GetBytes(32);
        byte[] wrongKey = RandomNumberGenerator.GetBytes(32);
        var wire = new AppearanceWirePump();
        await using var server = new FakeTcpAppearanceServer(new FakeTcpAppearanceServerOptions { ListenEndPoint = ServerV4, AdmissionKey = serverKey, RequireAdmission = true, EnableCover = false, EnableTlsRecordLook = false }, wire.ServerSend);
        await using var client = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions { LocalAddress = ClientV4, ServerEndPoint = ServerV4, AdmissionKey = wrongKey, EnableTlsRecordLook = false, SendSynAdmissionToken = true, SynRetryMs = 30, MaxSynAttempts = 2 }, wire.ClientSend);
        wire.DeliverToServer = raw => server.ProcessIncomingPacket(raw);
        wire.DeliverToClient = raw => client.ProcessIncomingPacket(raw);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task pump = wire.RunAsync(cts.Token);
        Task<FakeTcpAppearanceAcceptedClient> acceptTask = server.AcceptAsync(cts.Token).AsTask();
        await Assert.ThrowsAsync<TimeoutException>(async () => await client.ConnectAsync(45555, cts.Token));
        Assert.Equal(2, server.SynReceived);
        Assert.Equal(2, server.RejectedSyns);
        Assert.Equal(0, server.AcceptedSessions);
        Assert.False(acceptTask.IsCompleted);
        cts.Cancel();
        try { await pump; } catch (OperationCanceledException) { }
    }

    [Fact]
    public async Task EndToEnd_StreamCoreTls13Ts1qTcpExit_OverFakeTcpAppearance_RecoversDeterministicLoss()
    {
        using var pki = new FastTcpTestPki("localhost");
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("fake-tcp-v2-device", TimeSpan.FromMinutes(10));
        string token = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var protocol = new ProtocolConfig
        {
            K = 16, SymbolBytes = 1200, MtuBytes = 1300, AdaptiveMaxBaseParityRows = 8,
            ReportIntervalMs = 5, InitialRateMbps = 50, TailFlushMs = 5,
        };
        protocol.Validate();
        var wire = new AppearanceWirePump { DropEveryNthSymbol = 13, SymbolPayloadBytes = protocol.SymbolBytes };
        await using var server = new FakeTcpStreamCoreServer(new FakeTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = admissionKey, RequireAdmission = true, EnableCover = true, EnableTlsRecordLook = false,
        }, wire.ServerSend);
        await using var client = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions { LocalAddress = ClientV4, ServerEndPoint = ServerV4, AdmissionKey = admissionKey, EnableTlsRecordLook = false, SendSynAdmissionToken = true }, wire.ClientSend);
        wire.DeliverToServer = raw => server.ProcessIncomingPacket(raw);
        wire.DeliverToClient = raw => client.ProcessIncomingPacket(raw);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Task pump = wire.RunAsync(cts.Token);
        var clientOptions = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost", TrustRoots = [pki.Root], BearerToken = token, ProtocolConfig = protocol,
            HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        var serverOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = pki.Leaf, Authenticator = tokens, ProtocolConfig = protocol,
            HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        var (clientTlsTask, serverTlsTask, accepted) = await StartTlsAsync(server, client, serverOptions, clientOptions, 42001, cts.Token);
        await using StreamCoreTlsSession clientTls = await clientTlsTask.WaitAsync(cts.Token);
        await using StreamCoreTlsSession serverTls = await serverTlsTask.WaitAsync(cts.Token);
        Assert.Equal(SslProtocols.Tls13, clientTls.SslProtocol);
        Assert.Equal(SslProtocols.Tls13, serverTls.SslProtocol);
        Assert.Equal(StreamCoreTlsProtocol.AlpnText, clientTls.NegotiatedApplicationProtocol.ToString());
        Assert.Equal(StreamCoreTlsProtocol.AlpnText, serverTls.NegotiatedApplicationProtocol.ToString());
        Assert.Equal("fake-tcp-v2-device", serverTls.Identity!.Label);
        byte[] openRequest = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, 19090));
        await clientTls.WriteAsync(openRequest, cts.Token);
        await clientTls.FlushAsync(cts.Token);
        byte[] openReceived = await ReadExactAsync(serverTls, openRequest.Length, cts.Token);
        Assert.True(TcpExitProtocol.TryDecodeRequest(openReceived, out TcpExitRequest? decoded, out TcpExitProtocolError openError), openError.ToString());
        Assert.Equal(19090, decoded!.DestinationPort);
        await serverTls.WriteAsync(TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), cts.Token);
        await serverTls.FlushAsync(cts.Token);
        byte[] statusBytes = await ReadExactAsync(clientTls, TcpExitProtocol.ResponseLength, cts.Token);
        Assert.True(TcpExitProtocol.TryDecodeResponse(statusBytes, out TcpExitStatus status, out _));
        Assert.Equal(TcpExitStatus.Success, status);
        byte[] payload = new byte[128 * 1024];
        for (int index = 0; index < payload.Length; index++) payload[index] = (byte)(index * 31 + 7);
        await clientTls.WriteAsync(payload, cts.Token);
        await clientTls.FlushAsync(cts.Token);
        byte[] received = await ReadExactAsync(serverTls, payload.Length, cts.Token);
        Assert.Equal(payload, received);
        await serverTls.WriteAsync(received, cts.Token);
        await serverTls.FlushAsync(cts.Token);
        byte[] echoed = await ReadExactAsync(clientTls, payload.Length, cts.Token);
        Assert.Equal(payload, echoed);
        Assert.True(wire.DroppedSymbolPackets > 0, "The deterministic loss injector did not drop any StreamCore symbol packets.");
        Assert.True(wire.DeliveredToServer > 0);
        Assert.True(clientTlsTask.IsCompletedSuccessfully);
        Assert.True(serverTlsTask.IsCompletedSuccessfully);
        cts.Cancel();
        try { await pump; } catch (OperationCanceledException) { }
    }

    [Fact]
    public async Task Handshake_FirstAcceptLost_ReplaysOnRetransmittedHelloAndCompletesTls()
    {
        using var pki = new FastTcpTestPki("localhost");
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("fake-tcp-v2-device", TimeSpan.FromMinutes(10));
        string token = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var protocol = new ProtocolConfig { K = 16, SymbolBytes = 1200, MtuBytes = 1300, AdaptiveMaxBaseParityRows = 8, ReportIntervalMs = 5, InitialRateMbps = 50, TailFlushMs = 5 };
        protocol.Validate();
        var wire = new AppearanceWirePump();
        int acceptsObserved = 0;
        wire.DropToClient = raw =>
        {
            if (!FakeTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out _)) return false;
            if (!FakeTcpAppearanceCodec.IsAppearanceData(packet) || !IsStreamCoreKind(packet, StreamCorePacketKind.Accept)) return false;
            return Interlocked.Increment(ref acceptsObserved) == 1;
        };
        await using var server = new FakeTcpStreamCoreServer(new FakeTcpAppearanceServerOptions { ListenEndPoint = ServerV4, AdmissionKey = admissionKey, RequireAdmission = true, EnableCover = true, EnableTlsRecordLook = false }, wire.ServerSend);
        await using var client = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions { LocalAddress = ClientV4, ServerEndPoint = ServerV4, AdmissionKey = admissionKey, EnableTlsRecordLook = false, SendSynAdmissionToken = true }, wire.ClientSend);
        var clientOptions = new StreamCoreTlsClientOptions { TargetHost = "localhost", TrustRoots = [pki.Root], BearerToken = token, ProtocolConfig = protocol, HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10) };
        var serverOptions = new StreamCoreTlsServerOptions { ServerCertificate = pki.Leaf, Authenticator = tokens, ProtocolConfig = protocol, HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10) };
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await RunAppearanceTlsEchoAsync(server, client, wire, serverOptions, clientOptions, 42011, RandomNumberGenerator.GetBytes(4096), cts);
        Assert.True(acceptsObserved >= 2, "Expected the lost Accept to be replayed on a retransmitted cookie Hello.");
        Assert.True(server.HandshakeAcceptReplays > 0);
        Assert.Equal(1, wire.DroppedByHook);
    }

    [Fact]
    public async Task Handshake_FirstPostAcceptDataLost_RecoversViaParityAndCompletesTls()
    {
        using var pki = new FastTcpTestPki("localhost");
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("fake-tcp-v2-device", TimeSpan.FromMinutes(10));
        string token = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var protocol = new ProtocolConfig { K = 16, SymbolBytes = 1200, MtuBytes = 1300, AdaptiveMaxBaseParityRows = 8, ReportIntervalMs = 5, InitialRateMbps = 50, TailFlushMs = 5 };
        protocol.Validate();
        var wire = new AppearanceWirePump();
        bool acceptDelivered = false;
        int droppedData = 0;
        wire.ObserveToClient = raw =>
        {
            if (FakeTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out _)
                && FakeTcpAppearanceCodec.IsAppearanceData(packet) && IsStreamCoreKind(packet, StreamCorePacketKind.Accept))
                acceptDelivered = true;
        };
        wire.DropToServer = raw =>
        {
            if (!acceptDelivered) return false;
            if (!FakeTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out _)) return false;
            if (!FakeTcpAppearanceCodec.IsAppearanceData(packet) || !IsStreamCoreKind(packet, StreamCorePacketKind.Data)) return false;
            if (droppedData != 0) return false;
            droppedData = 1;
            return true;
        };
        await using var server = new FakeTcpStreamCoreServer(new FakeTcpAppearanceServerOptions { ListenEndPoint = ServerV4, AdmissionKey = admissionKey, RequireAdmission = true, EnableCover = true, EnableTlsRecordLook = false }, wire.ServerSend);
        await using var client = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions { LocalAddress = ClientV4, ServerEndPoint = ServerV4, AdmissionKey = admissionKey, EnableTlsRecordLook = false, SendSynAdmissionToken = true }, wire.ClientSend);
        var clientOptions = new StreamCoreTlsClientOptions { TargetHost = "localhost", TrustRoots = [pki.Root], BearerToken = token, ProtocolConfig = protocol, HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10) };
        var serverOptions = new StreamCoreTlsServerOptions { ServerCertificate = pki.Leaf, Authenticator = tokens, ProtocolConfig = protocol, HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10) };
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await RunAppearanceTlsEchoAsync(server, client, wire, serverOptions, clientOptions, 42012, RandomNumberGenerator.GetBytes(4096), cts);
        Assert.Equal(1, droppedData);
        Assert.Equal(1, wire.DroppedByHook);
    }

    [Fact]
    public async Task Handshake_DuplicateAcceptDeliveredToClient_DoesNotBreakEstablishedSession()
    {
        using var pki = new FastTcpTestPki("localhost");
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("fake-tcp-v2-device", TimeSpan.FromMinutes(10));
        string token = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var protocol = new ProtocolConfig { K = 16, SymbolBytes = 1200, MtuBytes = 1300, AdaptiveMaxBaseParityRows = 8, ReportIntervalMs = 5, InitialRateMbps = 50, TailFlushMs = 5 };
        protocol.Validate();
        var wire = new AppearanceWirePump();
        int duplicated = 0;
        wire.ExtraDeliveriesToClient = raw =>
        {
            if (!FakeTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out _)) return 0;
            if (!FakeTcpAppearanceCodec.IsAppearanceData(packet) || !IsStreamCoreKind(packet, StreamCorePacketKind.Accept)) return 0;
            return Interlocked.Exchange(ref duplicated, 1) == 0 ? 1 : 0;
        };
        await using var server = new FakeTcpStreamCoreServer(new FakeTcpAppearanceServerOptions { ListenEndPoint = ServerV4, AdmissionKey = admissionKey, RequireAdmission = true, EnableCover = true, EnableTlsRecordLook = false }, wire.ServerSend);
        await using var client = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions { LocalAddress = ClientV4, ServerEndPoint = ServerV4, AdmissionKey = admissionKey, EnableTlsRecordLook = false, SendSynAdmissionToken = true }, wire.ClientSend);
        var clientOptions = new StreamCoreTlsClientOptions { TargetHost = "localhost", TrustRoots = [pki.Root], BearerToken = token, ProtocolConfig = protocol, HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10) };
        var serverOptions = new StreamCoreTlsServerOptions { ServerCertificate = pki.Leaf, Authenticator = tokens, ProtocolConfig = protocol, HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10) };
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await RunAppearanceTlsEchoAsync(server, client, wire, serverOptions, clientOptions, 42013, RandomNumberGenerator.GetBytes(4096), cts);
        Assert.Equal(1, duplicated);
        Assert.Equal(0, wire.DroppedByHook);
    }

    [Fact]
    public async Task Handshake_AllAcceptsLost_TimesOutBoundedlyAndResetsBothSides()
    {
        using var pki = new FastTcpTestPki("localhost");
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("fake-tcp-v2-device", TimeSpan.FromMinutes(10));
        string token = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var protocol = new ProtocolConfig { K = 16, SymbolBytes = 1200, MtuBytes = 1300, AdaptiveMaxBaseParityRows = 8, ReportIntervalMs = 5, InitialRateMbps = 50, TailFlushMs = 5 };
        protocol.Validate();
        var wire = new AppearanceWirePump();
        int acceptsObserved = 0;
        wire.DropToClient = raw =>
        {
            if (!FakeTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out _)) return false;
            if (!FakeTcpAppearanceCodec.IsAppearanceData(packet) || !IsStreamCoreKind(packet, StreamCorePacketKind.Accept)) return false;
            Interlocked.Increment(ref acceptsObserved);
            return true;
        };
        await using var server = new FakeTcpStreamCoreServer(new FakeTcpAppearanceServerOptions { ListenEndPoint = ServerV4, AdmissionKey = admissionKey, RequireAdmission = true, EnableCover = true, EnableTlsRecordLook = false }, wire.ServerSend,
            new StreamCoreHandshakeServerOptions { PendingHandshakeTimeoutMs = 250 });
        await using var client = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions { LocalAddress = ClientV4, ServerEndPoint = ServerV4, AdmissionKey = admissionKey, EnableTlsRecordLook = false, SendSynAdmissionToken = true }, wire.ClientSend);
        wire.DeliverToServer = raw => server.ProcessIncomingPacket(raw);
        wire.DeliverToClient = raw => client.ProcessIncomingPacket(raw);
        var clientOptions = new StreamCoreTlsClientOptions { TargetHost = "localhost", TrustRoots = [pki.Root], BearerToken = token, ProtocolConfig = protocol, HandshakeTimeout = TimeSpan.FromSeconds(5), AdmissionTimeout = TimeSpan.FromSeconds(5) };
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task pump = wire.RunAsync(cts.Token);
        Task<FakeTcpStreamCoreAcceptedSession> acceptTask = server.AcceptAsync(cts.Token).AsTask();
        FakeTcpAppearanceSessionTransport transport = await client.ConnectAsync(42014, cts.Token);
        var stopwatch = Stopwatch.StartNew();
        Exception? failure = await Record.ExceptionAsync(async () =>
        {
            await using StreamCoreTlsSession session = await StreamCoreTlsSecurity.CreateClientAsync(transport, clientOptions, cts.Token);
        });
        stopwatch.Stop();
        Assert.NotNull(failure);
        Assert.IsNotType<TimeoutException>(failure);
        Assert.True(stopwatch.ElapsedMilliseconds < 1500, $"Expected bounded reset within 1.5 s, took {stopwatch.ElapsedMilliseconds} ms: {failure!.Message}");
        for (int i = 0; i < 100 && server.HandshakeTimeouts == 0; i++) await Task.Delay(5);
        Assert.True(acceptsObserved >= 1);
        Assert.True(server.HandshakeTimeouts >= 1);
        Assert.True(client.Resets >= 1);
        Assert.True(acceptTask.IsCompletedSuccessfully);
        FakeTcpStreamCoreAcceptedSession accepted = await acceptTask;
        Assert.True(accepted.Transport.IsClosed);
        cts.Cancel();
        try { await pump; } catch (OperationCanceledException) { }
    }

    [Fact]
    public async Task Tls13OverAppearance_RejectsWrongTrustRootWrongHostAndWrongBearer()
    {
        foreach (string failure in new[] { "root", "host", "bearer" })
        {
            using var pki = new FastTcpTestPki("localhost");
            using var otherPki = new FastTcpTestPki("localhost");
            var store = new InMemoryBearerTokenStore();
            var tokens = new BearerTokenService(store);
            using IssuedBearerToken issued = await tokens.IssueAsync("device", TimeSpan.FromMinutes(10));
            byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
            var protocol = new ProtocolConfig { K = 16, SymbolBytes = 1200, MtuBytes = 1300, AdaptiveMaxBaseParityRows = 8 };
            var wire = new AppearanceWirePump();
            await using var server = new FakeTcpStreamCoreServer(new FakeTcpAppearanceServerOptions { ListenEndPoint = ServerV4, AdmissionKey = admissionKey }, wire.ServerSend);
            await using var client = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions { LocalAddress = ClientV4, ServerEndPoint = ServerV4, AdmissionKey = admissionKey }, wire.ClientSend);
            wire.DeliverToServer = raw => server.ProcessIncomingPacket(raw);
            wire.DeliverToClient = raw => client.ProcessIncomingPacket(raw);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            Task pump = wire.RunAsync(cts.Token);
            var clientOptions = new StreamCoreTlsClientOptions
            {
                TargetHost = failure == "host" ? "wrong.example" : "localhost",
                TrustRoots = [failure == "root" ? otherPki.Root : pki.Root],
                BearerToken = failure == "bearer" ? new string('A', 43) : issued.RevealSecret(),
                ProtocolConfig = protocol,
                HandshakeTimeout = TimeSpan.FromSeconds(8), AdmissionTimeout = TimeSpan.FromSeconds(8),
            };
            var serverOptions = new StreamCoreTlsServerOptions { ServerCertificate = pki.Leaf, Authenticator = tokens, ProtocolConfig = protocol };
            var (clientTask, serverTask, _) = await StartTlsAsync(server, client, serverOptions, clientOptions, (ushort)(43000 + failure[0]), cts.Token);
            await Assert.ThrowsAsync<StreamCoreTlsException>(() => clientTask.WaitAsync(cts.Token));
            try
            {
                StreamCoreTlsSession serverSession = await serverTask.WaitAsync(cts.Token);
                await serverSession.DisposeAsync();
            }
            catch (Exception) { }
            cts.Cancel();
            try { await pump; } catch (OperationCanceledException) { }
        }
    }

    [Fact]
    public async Task Tls13OverAppearance_RejectsWrongAlpn()
    {
        using var pki = new FastTcpTestPki("localhost");
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("device", TimeSpan.FromMinutes(10));
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var protocol = new ProtocolConfig { K = 16, SymbolBytes = 1200, MtuBytes = 1300, AdaptiveMaxBaseParityRows = 8 };
        var wire = new AppearanceWirePump();
        await using var server = new FakeTcpStreamCoreServer(new FakeTcpAppearanceServerOptions { ListenEndPoint = ServerV4, AdmissionKey = admissionKey }, wire.ServerSend);
        await using var client = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions { LocalAddress = ClientV4, ServerEndPoint = ServerV4, AdmissionKey = admissionKey }, wire.ClientSend);
        wire.DeliverToServer = raw => server.ProcessIncomingPacket(raw);
        wire.DeliverToClient = raw => client.ProcessIncomingPacket(raw);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task pump = wire.RunAsync(cts.Token);
        Task<FakeTcpStreamCoreAcceptedSession> acceptTask = server.AcceptAsync(cts.Token).AsTask();
        FakeTcpAppearanceSessionTransport transport = await client.ConnectAsync(43210, cts.Token);
        StreamCoreSessionContext context = await StreamCoreHandshake.ConnectAsync(transport, null, cts.Token);
        FakeTcpStreamCoreAcceptedSession accepted = await acceptTask.WaitAsync(cts.Token);
        var serverOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = pki.Leaf, Authenticator = tokens, ProtocolConfig = protocol,
            TlsBackend = StreamCoreTlsBackend.Portable, HandshakeTimeout = TimeSpan.FromSeconds(3),
        };
        Task<StreamCoreTlsSession> serverTlsTask = StreamCoreTlsSecurity.CreateServerAsync(accepted.Transport, accepted.Context, serverOptions, cts.Token);
        await using var session = new StreamCoreDuplexSession(transport, context, protocol);
        using var ssl = new SslStream(session.Stream, leaveInnerStreamOpen: false);
        var sslOptions = new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            EnabledSslProtocols = SslProtocols.Tls13,
            ApplicationProtocols = [new SslApplicationProtocol("wrong-alpn/1")],
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
            AllowRenegotiation = false, AllowTlsResume = false,
        };
        await Assert.ThrowsAnyAsync<Exception>(() => ssl.AuthenticateAsClientAsync(sslOptions, cts.Token));
        StreamCoreTlsException serverFailure = await Assert.ThrowsAsync<StreamCoreTlsException>(() => serverTlsTask.WaitAsync(cts.Token));
        Assert.Contains(serverFailure.Kind, new[] { StreamCoreTlsFailureKind.AlpnMismatch, StreamCoreTlsFailureKind.Timeout, StreamCoreTlsFailureKind.TlsHandshakeFailed });
        cts.Cancel();
        try { await pump; } catch (OperationCanceledException) { }
    }

    [Fact]
    public void AppearanceTransport_RequiresFairRateControlAndReportsClosure()
    {
        Assert.True(typeof(IStreamCoreFairRateRequiredTransport).IsAssignableFrom(typeof(FakeTcpAppearanceSessionTransport)));
        Assert.True(typeof(IStreamCoreClosedAwareTransport).IsAssignableFrom(typeof(FakeTcpAppearanceSessionTransport)));
        Assert.True(StreamCoreFairRatePolicy.IsFairRateControlMode(RateControlMode.Bbr));
        Assert.True(StreamCoreFairRatePolicy.IsFairRateControlMode(RateControlMode.Fate));
        Assert.Throws<ArgumentException>(() => StreamCoreFairRatePolicy.EnsureFairCapacity(new ProtocolConfig
        {
            RateControlMode = RateControlMode.Brutal, BrutalRateMbps = 10,
        }));
    }
}
