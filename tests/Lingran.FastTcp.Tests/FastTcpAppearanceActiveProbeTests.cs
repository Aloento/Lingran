using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using Lingran.Auth;
using Lingran.FastTcp.Appearance;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;

namespace Lingran.FastTcp.Tests;

public sealed class FastTcpAppearanceActiveProbeTests
{
    private static readonly IPEndPoint ServerV4 = new(IPAddress.Parse("10.77.0.2"), 18443);
    private static readonly IPAddress ClientV4 = IPAddress.Parse("10.77.0.1");
    private static readonly IPEndPoint Client6 = new(IPAddress.Parse("fd00::1"), 46000);
    private static readonly IPEndPoint Server6 = new(IPAddress.Parse("fd00::2"), 18443);

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    private static byte[] StandardSyn(IPEndPoint client, IPEndPoint server, uint clientIsn)
        => FastTcpAppearanceCodec.BuildPacket(client, server, clientIsn, 0, FastTcpFlags.Syn, default,
            FastTcpAppearanceCodec.DefaultWindow, FastTcpAppearanceCodec.BuildSynOptions());

    private static FastTcpPacket Parse(byte[] raw)
    {
        Assert.True(FastTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out FastTcpParseError error), error.ToString());
        return packet;
    }

    private static (uint ClientIsn, uint ServerIsn, FastTcpPacket SynAck) Handshake(FastTcpAppearanceServer server, Queue<byte[]> queue, IPEndPoint client, uint clientIsn = 1000)
    {
        server.ProcessIncomingPacket(StandardSyn(client, ServerV4, clientIsn));
        FastTcpPacket synAck = Parse(queue.Dequeue());
        Assert.Equal(FastTcpFlags.Syn | FastTcpFlags.Ack, synAck.Flags);
        Assert.Equal(unchecked(clientIsn + 1), synAck.AcknowledgmentNumber);
        return (clientIsn, synAck.SequenceNumber, synAck);
    }

    private static byte[] BuildData(IPEndPoint client, uint clientSeq, uint serverSeq, byte[] payload)
        => FastTcpAppearanceCodec.BuildData(client, ServerV4, clientSeq, serverSeq, payload);

    private static List<FastTcpPacket> CoverRoundTrip(FastTcpAppearanceServer server, Queue<byte[]> queue, ushort clientPort, string request, uint clientIsn = 4242)
    {
        var client = new IPEndPoint(ClientV4, clientPort);
        var (_, serverIsn, _) = Handshake(server, queue, client, clientIsn);
        byte[] payload = System.Text.Encoding.ASCII.GetBytes(request);
        server.ProcessIncomingPacket(BuildData(client, unchecked(clientIsn + 1), unchecked(serverIsn + 1), payload));
        List<FastTcpPacket> result = [];
        while (queue.Count > 0) result.Add(Parse(queue.Dequeue()));
        return result;
    }

    private static List<(byte Kind, int Length)> ParseOptionKinds(ReadOnlySpan<byte> options)
    {
        List<(byte, int)> kinds = [];
        int index = 0;
        while (index < options.Length)
        {
            byte kind = options[index];
            if (kind == 0) break;
            if (kind == 1) { kinds.Add((1, 1)); index++; continue; }
            Assert.True(index + 1 < options.Length);
            int length = options[index + 1];
            Assert.True(length >= 2 && index + length <= options.Length);
            kinds.Add((kind, length));
            index += length;
        }
        return kinds;
    }

    private sealed record CapturedFlow(byte[] ClientSyn, FastTcpPacket Syn, FastTcpPacket SynAck, byte[] ServerSynAck);

    private static async Task<CapturedFlow> CaptureHandshakeAsync(FastTcpAppearanceOsTemplate template, bool token, byte[]? admissionKey = null)
    {
        byte[] key = admissionKey ?? RandomNumberGenerator.GetBytes(32);
        var wire = new AppearanceWirePump();
        ConcurrentQueue<byte[]> clientSent = new();
        ConcurrentQueue<byte[]> serverSent = new();
        await using var server = new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = key, RequireAdmission = token, EnableCover = true,
            EnableTlsRecordLook = !token, OsTemplate = template,
        }, packet => { serverSent.Enqueue(packet); wire.ServerSend(packet); });
        await using var client = new FastTcpAppearanceClient(new FastTcpAppearanceClientOptions
        {
            LocalAddress = ClientV4, ServerEndPoint = ServerV4, AdmissionKey = key, SendSynAdmissionToken = token,
            EnableTlsRecordLook = !token, OsTemplate = template, SynRetryMs = 50, MaxSynAttempts = 2,
        }, packet => { clientSent.Enqueue(packet); wire.ClientSend(packet); });
        wire.DeliverToServer = raw => server.ProcessIncomingPacket(raw);
        wire.DeliverToClient = raw => client.ProcessIncomingPacket(raw);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task pump = wire.RunAsync(cts.Token);
        try
        {
            FastTcpAppearanceSessionTransport transport = await client.ConnectAsync(45100, cts.Token);
            byte[] synRaw = clientSent.First();
            byte[] synAckRaw = serverSent.First();
            await transport.DisposeAsync();
            return new CapturedFlow(synRaw, Parse(synRaw), Parse(synAckRaw), synAckRaw);
        }
        finally
        {
            cts.Cancel();
            try { await pump; } catch (OperationCanceledException) { }
        }
    }

    [Theory]
    [InlineData(FastTcpAppearanceOsTemplate.Linux, 1440, 9, 43200)]
    [InlineData(FastTcpAppearanceOsTemplate.Windows, 1460, 8, 65535)]
    public async Task Handshake_DefaultTokenless_UsesStandardOsTemplate_WithoutCustomOptions(FastTcpAppearanceOsTemplate template, int serverMss, int serverScale, int serverWindow)
    {
        CapturedFlow flow = await CaptureHandshakeAsync(template, token: false);
        FastTcpPacket syn = flow.Syn;
        Assert.Equal(FastTcpFlags.Syn, syn.Flags);
        Assert.Equal(64240, syn.Window);
        Assert.Equal(1460, syn.Mss);
        Assert.Equal(8, syn.WindowScale);
        Assert.True(syn.SackPermitted);
        Assert.False(syn.HasTimestampOption);
        Assert.Equal([(byte)2, (byte)4, (byte)4, (byte)2, (byte)3, (byte)3, (byte)1, (byte)1, (byte)1, (byte)1, (byte)1, (byte)1], ParseOptionKinds(syn.Options.Span).SelectMany(pair => new[] { pair.Kind, (byte)pair.Length }));
        Assert.DoesNotContain(ParseOptionKinds(syn.Options.Span), pair => pair.Kind is 8 or 252 or 253 or 254);
        FastTcpPacket synAck = flow.SynAck;
        Assert.Equal(FastTcpFlags.Syn | FastTcpFlags.Ack, synAck.Flags);
        Assert.Equal(serverMss, synAck.Mss);
        Assert.Equal(serverScale, synAck.WindowScale);
        Assert.Equal(serverWindow, synAck.Window);
        Assert.True(synAck.SackPermitted);
        Assert.False(synAck.HasTimestampOption);
        Assert.DoesNotContain(ParseOptionKinds(synAck.Options.Span), pair => pair.Kind is 8 or 252 or 253 or 254);
        Assert.Equal(unchecked(flow.Syn.SequenceNumber + 1), synAck.AcknowledgmentNumber);
    }

    [Fact]
    public async Task Handshake_LegacyToken_IsOptIn_AndReplayedSynIsNotAdmitted()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        CapturedFlow tokenFlow = await CaptureHandshakeAsync(FastTcpAppearanceOsTemplate.Linux, token: true, admissionKey: key);
        byte[] tag = new byte[FastTcpSynToken.TagBytes];
        Assert.True(FastTcpSynToken.TryReadOption(tokenFlow.Syn.Options.Span, FastTcpSynToken.OptionKind, tag, out int tagLength));
        Assert.Equal(FastTcpSynToken.TagBytes, tagLength);
        Assert.Contains(ParseOptionKinds(tokenFlow.Syn.Options.Span), pair => pair.Kind == FastTcpSynToken.OptionKind && pair.Length == FastTcpSynToken.OptionLength);
        Assert.Equal(1460, tokenFlow.Syn.Mss);
        Assert.Equal(8, tokenFlow.Syn.WindowScale);
        Assert.Equal(64240, tokenFlow.Syn.Window);
        Assert.Equal(1440, tokenFlow.SynAck.Mss);
        Assert.Equal(9, tokenFlow.SynAck.WindowScale);
        Assert.Equal(43200, tokenFlow.SynAck.Window);

        var queue = new Queue<byte[]>();
        await using var server = new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = key, RequireAdmission = true, EnableCover = true,
            EnableTlsRecordLook = false, TimeProvider = TimeProvider.System,
        }, queue.Enqueue);
        var client = new IPEndPoint(ClientV4, 45100);
        server.ProcessIncomingPacket(tokenFlow.ClientSyn);
        FastTcpPacket firstSynAck = Parse(queue.Dequeue());
        Assert.Equal(1, server.PendingSessionCount);
        Assert.Equal(0, server.ReplayedSyns);
        uint clientNext = unchecked(tokenFlow.Syn.SequenceNumber + 1);
        uint serverNext = unchecked(firstSynAck.SequenceNumber + 1);
        byte[] rst = FastTcpAppearanceCodec.BuildPacket(client, ServerV4, clientNext, serverNext, FastTcpFlags.Rst | FastTcpFlags.Ack, default);
        server.ProcessIncomingPacket(rst);
        Assert.Equal(0, server.PendingSessionCount);
        server.ProcessIncomingPacket(tokenFlow.ClientSyn);
        Assert.Single(queue);
        _ = Parse(queue.Dequeue());
        Assert.Equal(1, server.ReplayedSyns);
        Assert.Equal(0, server.PendingSessionCount);
        Assert.Equal(1, server.PendingFlowCount);
        Assert.Equal(0, server.AcceptedSessions);
        byte[] lookLikeHello = new byte[64];
        lookLikeHello[0] = (byte)'T'; lookLikeHello[1] = (byte)'S'; lookLikeHello[2] = 3; lookLikeHello[3] = 1;
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, ServerV4, clientNext, serverNext, lookLikeHello));
        Assert.Single(queue);
        FastTcpPacket reset = Parse(queue.Dequeue());
        Assert.True(reset.HasFlag(FastTcpFlags.Rst));
        Assert.Equal(0, server.AcceptedSessions);
    }

    [Fact]
    public void PendingCover_HasTtlAndPerIpLimit_AndLruCapacity()
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var time = new ManualTimeProvider();
        var queue = new Queue<byte[]>();
        var server = new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = admissionKey, EnableCover = true, TimeProvider = time,
            MaxCoverSessions = 4, MaxPendingPerIp = 2, PendingFlowTimeout = TimeSpan.FromSeconds(5),
        }, queue.Enqueue);
        IPAddress ipA = ClientV4, ipB = IPAddress.Parse("10.77.0.9"), ipC = IPAddress.Parse("10.77.0.10"), ipD = IPAddress.Parse("10.77.0.11");
        server.ProcessIncomingPacket(StandardSyn(new IPEndPoint(ipA, 45710), ServerV4, 1));
        server.ProcessIncomingPacket(StandardSyn(new IPEndPoint(ipA, 45711), ServerV4, 2));
        Assert.Equal(2, server.PendingFlowCount);
        Assert.Equal(2, queue.Count);
        server.ProcessIncomingPacket(StandardSyn(new IPEndPoint(ipA, 45712), ServerV4, 3));
        Assert.Equal(1, server.PerIpLimitDrops);
        Assert.Equal(2, server.PendingFlowCount);
        Assert.Equal(2, queue.Count);
        server.ProcessIncomingPacket(StandardSyn(new IPEndPoint(ipB, 45713), ServerV4, 4));
        server.ProcessIncomingPacket(StandardSyn(new IPEndPoint(ipC, 45714), ServerV4, 5));
        Assert.Equal(4, server.PendingFlowCount);
        Assert.Equal(4, queue.Count);
        server.ProcessIncomingPacket(StandardSyn(new IPEndPoint(ipD, 45715), ServerV4, 6));
        Assert.Equal(4, server.PendingFlowCount);
        Assert.Equal(1, server.CoverEvictions);
        Assert.Equal(5, queue.Count);
        Assert.Equal(0, server.AcceptedSessions);
        queue.Clear();
        time.Advance(TimeSpan.FromSeconds(6));
        byte[] get = "GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n"u8.ToArray();
        server.ProcessIncomingPacket(BuildData(new IPEndPoint(ipA, 45711), 2, 3, get));
        Assert.Equal(4, server.ExpiredPendingFlows);
        Assert.Equal(0, server.PendingFlowCount);
        Assert.Equal(1, server.UnknownResets);
        Assert.Single(queue);
        Assert.True(Parse(queue.Dequeue()).HasFlag(FastTcpFlags.Rst));
        Assert.Equal(0, server.CoverResponses);
        Assert.Equal(0, server.AcceptedSessions);
    }
    [Fact]
    public async Task Geometry_FactoryChooses1408Or1396_AndRejectsInvalidConfigsFast()
    {
        Assert.Equal(1408, FastTcpStreamCoreGeometry.RecordLookSymbolBytes);
        Assert.Equal(1396, FastTcpStreamCoreGeometry.RecordLookSymbolBytesWithTimestamps);
        Assert.Equal(1408, FastTcpStreamCoreGeometry.GetAllowedSymbolBytes(isIpv6: true, tcpTimestamps: false, 1500, enableWireV3: true));
        Assert.Equal(1396, FastTcpStreamCoreGeometry.GetAllowedSymbolBytes(isIpv6: true, tcpTimestamps: true, 1500, enableWireV3: true));
        Assert.Equal(1395, FastTcpStreamCoreGeometry.GetAllowedSymbolBytes(isIpv6: true, tcpTimestamps: false, 1500, enableWireV3: false));
        Assert.Equal(1383, FastTcpStreamCoreGeometry.GetAllowedSymbolBytes(isIpv6: true, tcpTimestamps: true, 1500, enableWireV3: false));
        Assert.Equal(1308, FastTcpStreamCoreGeometry.GetAllowedSymbolBytes(isIpv6: true, tcpTimestamps: false, 1400, enableWireV3: true));
        Assert.Equal(1408, FastTcpStreamCoreGeometry.GetAllowedSymbolBytes(isIpv6: false, tcpTimestamps: false, 1500, enableWireV3: true));
        Assert.Equal(1396, FastTcpStreamCoreGeometry.GetAllowedSymbolBytes(isIpv6: false, tcpTimestamps: true, 1500, enableWireV3: true));
        static ProtocolConfig Build(int symbolBytes) => new() { K = 16, SymbolBytes = symbolBytes, MtuBytes = 1500 };
        ProtocolConfig config = FastTcpStreamCoreGeometry.CreateSessionProtocolConfig(Build, isIpv6: true, recordLook: true, tcpTimestamps: false, 1500);
        Assert.Equal(1408, config.SymbolBytes);
        config.Validate();
        ProtocolConfig timestampConfig = FastTcpStreamCoreGeometry.CreateSessionProtocolConfig(Build, isIpv6: true, recordLook: true, tcpTimestamps: true, 1500);
        Assert.Equal(1396, timestampConfig.SymbolBytes);
        timestampConfig.Validate();
        ProtocolConfig legacyConfig = FastTcpStreamCoreGeometry.CreateSessionProtocolConfig(Build, isIpv6: true, recordLook: false, tcpTimestamps: false, 1500);
        Assert.Equal(1412, legacyConfig.SymbolBytes);
        Assert.Throws<ArgumentException>(() => FastTcpStreamCoreGeometry.ValidateForRecordLook(new ProtocolConfig { K = 16, SymbolBytes = 1412, MtuBytes = 1500 }, isIpv6: true));
        Assert.Throws<ArgumentException>(() => FastTcpStreamCoreGeometry.ValidateForRecordLook(config, isIpv6: true, tcpTimestamps: true));
        Assert.Throws<ArgumentException>(() => FastTcpStreamCoreGeometry.CreateSessionProtocolConfig(_ => new ProtocolConfig { K = 16, SymbolBytes = 1412, MtuBytes = 1500 }, isIpv6: true, recordLook: true, tcpTimestamps: false, 1500));
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var v6Options = new FastTcpAppearanceServerOptions { ListenEndPoint = Server6, AdmissionKey = key, EnableTcpTimestamps = true };
        Assert.Equal(1396, v6Options.CreateSessionProtocolConfig(Build).SymbolBytes);
        var clientV6Options = new FastTcpAppearanceClientOptions { LocalAddress = Client6.Address, ServerEndPoint = Server6, AdmissionKey = key, EnableTcpTimestamps = true };
        Assert.Equal(1396, clientV6Options.CreateSessionProtocolConfig(Build).SymbolBytes);
        var lookEnabled = new FastTcpAppearanceServerOptions { ListenEndPoint = ServerV4, AdmissionKey = key };
        Assert.Throws<ArgumentException>(() => new FastTcpStreamCoreServer(lookEnabled, _ => { }, protocolConfig: new ProtocolConfig { K = 16, SymbolBytes = 1412, MtuBytes = 1500 }));
        await using var validServer = new FastTcpStreamCoreServer(lookEnabled, _ => { }, protocolConfig: config);
        Assert.Same(config, validServer.ProtocolConfig);
    }
    [Fact]
    public void SynReplayGuard_BoundedLifetimeAndCapacity()
    {
        var time = new ManualTimeProvider();
        var guard = new FastTcpSynReplayGuard(time, tokenSlotSeconds: 30, maxEntries: 2);
        byte[] first = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] second = [8, 7, 6, 5, 4, 3, 2, 1];
        byte[] third = [1, 1, 2, 2, 3, 3, 4, 4];
        Assert.True(guard.TryAccept(first));
        Assert.False(guard.TryAccept(first));
        Assert.Equal(1, guard.RejectedCount);
        Assert.True(guard.TryAccept(second));
        Assert.True(guard.TryAccept(third));
        Assert.Equal(1, guard.EvictedCapacityCount);
        Assert.True(guard.TryAccept(first));
        time.Advance(guard.Lifetime + TimeSpan.FromSeconds(1));
        Assert.True(guard.TryAccept(second));
        Assert.True(guard.EvictedExpiredCount >= 1);
        Assert.False(guard.TryAccept(new byte[7]));
    }

    [Fact]
    public void RecordLook_HidesInnerHeader_IsNotAnAuthenticator_AndEnforcesMtuBudgets()
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var client = new IPEndPoint(ClientV4, 45300);
        var server = new IPEndPoint(ServerV4.Address, ServerV4.Port);
        byte[] maskKey = FastTcpTlsRecordLook.DeriveFlowMaskKey(admissionKey, 111, 222, client, server);
        byte[] datagram = new byte[27 + 1408];
        datagram[0] = (byte)'T'; datagram[1] = (byte)'S'; datagram[2] = 3; datagram[3] = 2;
        RandomNumberGenerator.Fill(datagram.AsSpan(4));
        byte[] record = FastTcpTlsRecordLook.Encode(datagram, maskKey, 1500, isIpv6: true, tcpTimestamps: false);
        Assert.Equal(5 + datagram.Length, record.Length);
        Assert.Equal((byte)0x17, record[0]);
        Assert.Equal((byte)0x03, record[1]);
        Assert.Equal((byte)0x03, record[2]);
        Assert.Equal(datagram.Length, BinaryPrimitives.ReadUInt16BigEndian(record.AsSpan(3, 2)));
        Assert.NotEqual(datagram.AsSpan(0, 27).ToArray(), record.AsSpan(5, 27).ToArray());
        Assert.Equal(datagram.AsSpan(27).ToArray(), record.AsSpan(32).ToArray());
        Assert.True(FastTcpTlsRecordLook.TryDecode(record, maskKey, out byte[] decoded, out FastTcpRecordLookError error), error.ToString());
        Assert.Equal(datagram, decoded);
        byte[] otherKey = FastTcpTlsRecordLook.DeriveFlowMaskKey(admissionKey, 111, 223, client, server);
        Assert.True(FastTcpTlsRecordLook.TryDecode(record, otherKey, out byte[] wrongFlow, out _));
        Assert.NotEqual(datagram.AsSpan(0, 27).ToArray(), wrongFlow.AsSpan(0, 27).ToArray());
        Assert.Equal(datagram.AsSpan(27).ToArray(), wrongFlow.AsSpan(27).ToArray());
        Assert.Equal(1435, FastTcpTlsRecordLook.GetMaxDatagramBytes(1500, isIpv6: true, tcpTimestamps: false));
        Assert.Equal(1423, FastTcpTlsRecordLook.GetMaxDatagramBytes(1500, isIpv6: true, tcpTimestamps: true));
        Assert.Equal(1455, FastTcpTlsRecordLook.GetMaxDatagramBytes(1500, isIpv6: false, tcpTimestamps: false));
        Assert.Equal(1443, FastTcpTlsRecordLook.GetMaxDatagramBytes(1500, isIpv6: false, tcpTimestamps: true));
        Assert.Throws<ArgumentOutOfRangeException>(() => FastTcpTlsRecordLook.Encode(new byte[1436], maskKey, 1500, isIpv6: true));
        Assert.Throws<ArgumentOutOfRangeException>(() => FastTcpTlsRecordLook.Encode(new byte[1444], maskKey, 1500, isIpv6: false, tcpTimestamps: true));
        Assert.False(FastTcpTlsRecordLook.TryDecode(record.AsSpan(0, 4), maskKey, out _, out FastTcpRecordLookError shortError));
        Assert.Equal(FastTcpRecordLookError.TooShort, shortError);
        byte[] badType = (byte[])record.Clone(); badType[0] = 0x16;
        Assert.False(FastTcpTlsRecordLook.TryDecode(badType, maskKey, out _, out FastTcpRecordLookError typeError));
        Assert.Equal(FastTcpRecordLookError.NotApplicationData, typeError);
        byte[] badVersion = (byte[])record.Clone(); badVersion[2] = 0x01;
        Assert.False(FastTcpTlsRecordLook.TryDecode(badVersion, maskKey, out _, out FastTcpRecordLookError versionError));
        Assert.Equal(FastTcpRecordLookError.UnsupportedVersion, versionError);
        byte[] badLength = (byte[])record.Clone(); badLength[3] ^= 0x01;
        Assert.False(FastTcpTlsRecordLook.TryDecode(badLength, maskKey, out _, out FastTcpRecordLookError lengthError));
        Assert.Equal(FastTcpRecordLookError.LengthMismatch, lengthError);
        // Deployment coordination: StreamCore v3 with the legacy 1412-byte symbol is 1439 bytes > 1435 IPv6 budget.
        var config1408 = new ProtocolConfig { K = 16, SymbolBytes = 1408, MtuBytes = 1500 };
        config1408.Validate();
        Assert.Equal(1435, StreamCoreWire.CompactHeaderBytes + config1408.SymbolBytes);
        Assert.True(StreamCoreWire.CompactHeaderBytes + new ProtocolConfig { K = 16, SymbolBytes = 1412, MtuBytes = 1500 }.SymbolBytes > 1435);
    }

    [Fact]
    public async Task Transport_Ipv6RecordLook_MaxDatagramExactlyFillsMtu_AndAcknowledgesWireLength()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] maskKey = FastTcpTlsRecordLook.DeriveFlowMaskKey(key, 10, 20, Client6, Server6);
        ConcurrentQueue<byte[]> sent = new();
        await using var transport = new FastTcpAppearanceSessionTransport(new FastTcpAppearanceSessionOptions
        {
            LocalEndPoint = Client6, RemoteEndPoint = Server6, InitialSendSequence = 100, InitialAcknowledgmentSequence = 200,
            ReceiveWindow = 64240, TlsRecordLookMaskKey = maskKey, MtuBytes = 1500,
        }, sent.Enqueue);
        byte[] maxDatagram = new byte[1435];
        maxDatagram[0] = (byte)'T'; maxDatagram[1] = (byte)'S'; maxDatagram[2] = 3;
        RandomNumberGenerator.Fill(maxDatagram.AsSpan(3));
        transport.Send(maxDatagram);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (sent.IsEmpty) await Task.Delay(2, cts.Token);
        Assert.True(sent.TryDequeue(out byte[]? raw));
        Assert.Equal(1500, raw.Length);
        FastTcpPacket packet = Parse(raw);
        Assert.True(packet.IsIpv6);
        Assert.Equal(FastTcpFlags.Ack | FastTcpFlags.Psh, packet.Flags);
        Assert.Equal(64240, packet.Window);
        Assert.Equal(100u, packet.SequenceNumber);
        Assert.Equal(1440, packet.Payload.Length);
        Assert.Equal((byte)0x17, packet.Payload.Span[0]);
        Assert.Equal((byte)0x03, packet.Payload.Span[1]);
        Assert.Equal((byte)0x03, packet.Payload.Span[2]);
        Assert.Equal(1435, BinaryPrimitives.ReadUInt16BigEndian(packet.Payload.Span.Slice(3, 2)));
        Assert.NotEqual((byte)'T', packet.Payload.Span[5]);
        Assert.Equal(1540u, transport.SendSequence);
        Assert.Throws<ArgumentOutOfRangeException>(() => transport.Send(new byte[1436]));
        Assert.Equal(1540u, transport.SendSequence);
        await using var receiver = new FastTcpAppearanceSessionTransport(new FastTcpAppearanceSessionOptions
        {
            LocalEndPoint = Server6, RemoteEndPoint = Client6, InitialSendSequence = 500, InitialAcknowledgmentSequence = 100,
            TlsRecordLookMaskKey = maskKey, MtuBytes = 1500,
        }, _ => { });
        Assert.True(receiver.DeliverTcpPayload(packet.Payload.Span, 100));
        Assert.Equal(1540u, receiver.AcknowledgmentSequence);
        byte[] buffer = new byte[2048];
        int got = await receiver.ReceiveAsync(buffer, cts.Token);
        Assert.Equal(1435, got);
        Assert.Equal(maxDatagram, buffer.AsSpan(0, got).ToArray());
        Assert.Equal(0, receiver.GetStats().RejectedRecordLookSegments);
        Assert.False(receiver.DeliverTcpPayload((byte[])[0x17, 0x03, 0x03, 0x00, 0x03, 0x00, 0x00], 1540));
        Assert.Equal(1, receiver.GetStats().RejectedRecordLookSegments);
        Assert.Equal(7, receiver.GetStats().RejectedRecordLookBytes);

        // Timestamps consume 12 option bytes: the IPv6 budget drops to 1423 and the emitted packet is exactly 1500 bytes.
        ConcurrentQueue<byte[]> tsSent = new();
        await using var tsTransport = new FastTcpAppearanceSessionTransport(new FastTcpAppearanceSessionOptions
        {
            LocalEndPoint = Client6, RemoteEndPoint = Server6, InitialSendSequence = 1, InitialAcknowledgmentSequence = 2,
            TlsRecordLookMaskKey = maskKey, MtuBytes = 1500, EnableTimestamps = true,
        }, tsSent.Enqueue);
        Assert.Throws<ArgumentOutOfRangeException>(() => tsTransport.Send(new byte[1424]));
        tsTransport.Send(new byte[1423]);
        while (tsSent.IsEmpty) await Task.Delay(2, cts.Token);
        Assert.True(tsSent.TryDequeue(out byte[]? tsRaw));
        FastTcpPacket tsPacket = Parse(tsRaw);
        Assert.Equal(1500, tsRaw.Length);
        Assert.True(tsPacket.HasTimestampOption);
        Assert.Equal(1423, tsPacket.Payload.Length - 5);
    }

    [Fact]
    public async Task Transport_AcknowledgmentNeverRegresses_AndDataSegmentsCarryTimestampEcho()
    {
        await using var transport = new FastTcpAppearanceSessionTransport(new FastTcpAppearanceSessionOptions
        {
            LocalEndPoint = new IPEndPoint(ClientV4, 45350), RemoteEndPoint = ServerV4,
            InitialSendSequence = 100, InitialAcknowledgmentSequence = 100,
        }, _ => { });
        Assert.True(transport.DeliverTcpPayload(new byte[] { 1, 2, 3 }, 100));
        Assert.Equal(103u, transport.AcknowledgmentSequence);
        Assert.True(transport.DeliverTcpPayload(new byte[] { 9, 9 }, 90));
        Assert.Equal(103u, transport.AcknowledgmentSequence);
        Assert.True(transport.DeliverTcpPayload(new byte[] { 4, 5 }, 101));
        Assert.Equal(103u, transport.AcknowledgmentSequence);
        Assert.True(transport.DeliverTcpPayload(new byte[] { 6, 7, 8 }, 103));
        Assert.Equal(106u, transport.AcknowledgmentSequence);
        Assert.True(transport.DeliverTcpPayload([], 200));
        Assert.Equal(106u, transport.AcknowledgmentSequence);
        byte[] buffer = new byte[16];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Assert.Equal(3, await transport.ReceiveAsync(buffer, cts.Token));
        Assert.Equal(new byte[] { 1, 2, 3 }, buffer.AsSpan(0, 3).ToArray());
        byte[] timestampOptions = FastTcpAppearanceCodec.BuildTimestampOptions(0x11223344, 0x55667788);
        byte[] packet = FastTcpAppearanceCodec.BuildPacket(new IPEndPoint(ClientV4, 45351), ServerV4, 7, 8,
            FastTcpFlags.Ack, default, 64240, timestampOptions);
        FastTcpPacket parsed = Parse(packet);
        Assert.True(parsed.HasTimestampOption);
        Assert.Equal(0x11223344u, parsed.TimestampValue);
        Assert.Equal(0x55667788u, parsed.TimestampEcho);
        byte[] synOptions = FastTcpAppearanceCodec.BuildSynOptions(1460, 8, true, 111u, 222u);
        byte[] syn = FastTcpAppearanceCodec.BuildPacket(new IPEndPoint(ClientV4, 45352), ServerV4, 9, 0,
            FastTcpFlags.Syn, default, 64240, synOptions);
        FastTcpPacket synParsed = Parse(syn);
        Assert.Equal(1460, synParsed.Mss);
        Assert.Equal(8, synParsed.WindowScale);
        Assert.True(synParsed.SackPermitted);
        Assert.Equal(111u, synParsed.TimestampValue);
        Assert.Equal(222u, synParsed.TimestampEcho);
        Assert.Equal(20, synParsed.Options.Length);
        Assert.Equal(20 + 20 + 20, syn.Length);
    }

    [Fact]
    public void UnauthenticatedFlows_AreClassifiedAfterFirstPayload_AndNeverReachAcceptedSession()
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var queue = new Queue<byte[]>();
        var server = new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = admissionKey, EnableCover = true, EnableTlsRecordLook = true,
        }, queue.Enqueue);

        // TLS ClientHello is neither an HTTP request nor a valid record-look StreamCore datagram: cover sends RST.
        var tlsClient = new IPEndPoint(ClientV4, 45401);
        uint tlsIsn = 5001;
        var (_, tlsServerIsn, _) = Handshake(server, queue, tlsClient, tlsIsn);
        byte[] clientHello = new byte[64];
        clientHello[0] = 0x16; clientHello[1] = 0x03; clientHello[2] = 0x01; clientHello[3] = 0x00; clientHello[4] = 0x3C;
        RandomNumberGenerator.Fill(clientHello.AsSpan(5));
        clientHello.AsSpan(5).Replace((byte)0x0D, (byte)0x11);
        clientHello.AsSpan(5).Replace((byte)0x0A, (byte)0x12);
        server.ProcessIncomingPacket(BuildData(tlsClient, unchecked(tlsIsn + 1), unchecked(tlsServerIsn + 1), clientHello));
        Assert.Single(queue);
        FastTcpPacket reset = Parse(queue.Dequeue());
        Assert.Equal(FastTcpFlags.Rst | FastTcpFlags.Ack, reset.Flags);
        Assert.Equal(unchecked(tlsServerIsn + 1), reset.SequenceNumber);
        Assert.Equal(unchecked(tlsIsn + 1 + clientHello.Length), reset.AcknowledgmentNumber);
        Assert.Equal(1, server.CoverHandshakes);
        Assert.Equal(1, server.CoverProtocolResets);
        Assert.Equal(0, server.AcceptedSessions);
        Assert.Equal(0, server.PendingFlowCount);
        Assert.Equal(0, server.PendingSessionCount);
        Assert.Equal(0, server.ActiveTransportCount);

        // A raw StreamCore-looking payload without a valid record mask is also rejected from session admission.
        var rawClient = new IPEndPoint(ClientV4, 45402);
        uint rawIsn = 6002;
        var (_, rawServerIsn, _) = Handshake(server, queue, rawClient, rawIsn);
        byte[] rawLooking = new byte[64];
        rawLooking[0] = (byte)'T'; rawLooking[1] = (byte)'S'; rawLooking[2] = 3; rawLooking[3] = 1;
        RandomNumberGenerator.Fill(rawLooking.AsSpan(4));
        rawLooking.AsSpan(4).Replace((byte)0x0D, (byte)0x11);
        rawLooking.AsSpan(4).Replace((byte)0x0A, (byte)0x12);
        server.ProcessIncomingPacket(BuildData(rawClient, unchecked(rawIsn + 1), unchecked(rawServerIsn + 1), rawLooking));
        Assert.Single(queue);
        FastTcpPacket rawReset = Parse(queue.Dequeue());
        Assert.True(rawReset.HasFlag(FastTcpFlags.Rst));
        Assert.Equal(0, server.AcceptedSessions);
        Assert.Equal(2, server.CoverHandshakes);
        Assert.Equal(2, server.CoverProtocolResets);

        // An ACK-bearing packet for a flow that never completed a handshake gets an RFC 793 reset, not a new session.
        var unknownClient = new IPEndPoint(ClientV4, 45403);
        byte[] unknown = FastTcpAppearanceCodec.BuildPacket(unknownClient, ServerV4, 7000, 7777, FastTcpFlags.Ack | FastTcpFlags.Psh, new byte[] { 1, 2, 3 }, 64240);
        server.ProcessIncomingPacket(unknown);
        Assert.Single(queue);
        FastTcpPacket unknownReset = Parse(queue.Dequeue());
        Assert.Equal(FastTcpFlags.Rst, unknownReset.Flags);
        Assert.Equal(7777u, unknownReset.SequenceNumber);
        Assert.Equal(0u, unknownReset.AcknowledgmentNumber);
        Assert.Equal(1, server.UnknownResets);
        Assert.Equal(0, server.AcceptedSessions);

        // Cover disabled still answers SYN-ACK but resets any unclassified first payload instead of accepting it.
        var noCoverQueue = new Queue<byte[]>();
        var noCover = new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = admissionKey, EnableCover = false,
        }, noCoverQueue.Enqueue);
        var probe = new IPEndPoint(ClientV4, 45404);
        noCover.ProcessIncomingPacket(StandardSyn(probe, ServerV4, 8000));
        FastTcpPacket noCoverSynAck = Parse(noCoverQueue.Dequeue());
        noCover.ProcessIncomingPacket(BuildData(probe, 8001, unchecked(noCoverSynAck.SequenceNumber + 1), rawLooking));
        Assert.Single(noCoverQueue);
        Assert.True(Parse(noCoverQueue.Dequeue()).HasFlag(FastTcpFlags.Rst));
        Assert.Equal(0, noCover.AcceptedSessions);
        Assert.Equal(0, noCover.PendingFlowCount);
    }

    [Fact]
    public void CoverHttp_NoSoftwareWatermark_Head405Bad400_ChunkingAndFin()
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        byte[] body = new byte[3000];
        Array.Fill(body, (byte)'a');
        var queue = new Queue<byte[]>();
        var server = new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = admissionKey, EnableCover = true, CoverBody = body,
        }, queue.Enqueue);
        IPEndPoint client = new(ClientV4, 45501);
        const uint clientIsn = 9000;
        var (_, serverIsn, synAck) = Handshake(server, queue, client, clientIsn);
        Assert.Equal(43200, synAck.Window);
        byte[] request = System.Text.Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n");
        server.ProcessIncomingPacket(BuildData(client, clientIsn + 1, serverIsn + 1, request));
        List<FastTcpPacket> packets = [];
        while (queue.Count > 0) packets.Add(Parse(queue.Dequeue()));
        Assert.True(packets.Count >= 4);
        Assert.Equal(1, server.CoverHandshakes);
        Assert.Equal(1, server.CoverResponses);
        Assert.Equal(0, server.AcceptedSessions);
        Assert.Equal(0, server.PendingFlowCount);
        uint expectedSequence = serverIsn + 1;
        uint expectedAck = unchecked(clientIsn + 1u + (uint)request.Length);
        List<byte> responseBytes = [];
        for (int i = 0; i < packets.Count; i++)
        {
            FastTcpPacket part = packets[i];
            Assert.Equal(43200, part.Window);
            Assert.Equal(expectedSequence, part.SequenceNumber);
            Assert.Equal(expectedAck, part.AcknowledgmentNumber);
            Assert.True(part.Payload.Length <= 1400);
            responseBytes.AddRange(part.Payload.ToArray());
            expectedSequence = unchecked(expectedSequence + (uint)part.Payload.Length);
            if (i == packets.Count - 1) Assert.Equal(FastTcpFlags.Fin | FastTcpFlags.Ack, part.Flags);
            else Assert.Equal(FastTcpFlags.Ack | FastTcpFlags.Psh, part.Flags);
        }
        byte[] response = responseBytes.ToArray();
        string headerText = System.Text.Encoding.ASCII.GetString(response, 0, response.Length - body.Length);
        Assert.StartsWith("HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: ", headerText);
        Assert.Contains("\r\nContent-Type: text/html; charset=utf-8\r\n", headerText);
        Assert.Contains("Content-Length: 3000\r\n", headerText);
        Assert.Contains("\r\nConnection: close\r\n\r\n", headerText);
        Assert.DoesNotContain("lingran", headerText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("fasttcp", headerText, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(body, response.AsSpan(headerText.Length).ToArray());
        int dateLine = headerText.IndexOf("Date: ", StringComparison.Ordinal);
        int dateEnd = headerText.IndexOf("\r\n", dateLine, StringComparison.Ordinal);
        Assert.True(DateTimeOffset.TryParse(headerText.AsSpan(dateLine + 6, dateEnd - dateLine - 6), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out _));

        // HEAD returns headers only, preserving the GET Content-Length; 405 carries Allow; malformed returns 400.
        List<FastTcpPacket> headPackets = CoverRoundTrip(server, queue, 45502, "HEAD / HTTP/1.1\r\nHost: example.invalid\r\n\r\n");
        string head = System.Text.Encoding.ASCII.GetString(headPackets.Where(p => p.Payload.Length > 0).SelectMany(p => p.Payload.ToArray()).ToArray());
        Assert.StartsWith("HTTP/1.1 200 OK\r\n", head);
        Assert.Contains("Content-Length: 3000\r\n", head);
        Assert.EndsWith("\r\n\r\n", head);
        Assert.True(headPackets[^1].HasFlag(FastTcpFlags.Fin));
        Assert.Equal(2, server.CoverResponses);

        List<FastTcpPacket> putPackets = CoverRoundTrip(server, queue, 45503, "PUT /x HTTP/1.1\r\nHost: example.invalid\r\n\r\n");
        string put = System.Text.Encoding.ASCII.GetString(putPackets.Where(p => p.Payload.Length > 0).SelectMany(p => p.Payload.ToArray()).ToArray());
        Assert.StartsWith("HTTP/1.1 405 Method Not Allowed\r\n", put);
        Assert.Contains("Allow: GET, HEAD\r\n", put);
        Assert.DoesNotContain("lingran", put, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, server.CoverMethodNotAllowed);

        List<FastTcpPacket> badPackets = CoverRoundTrip(server, queue, 45504, "GET / HTTP/1.2\r\n\r\n");
        string bad = System.Text.Encoding.ASCII.GetString(badPackets.Where(p => p.Payload.Length > 0).SelectMany(p => p.Payload.ToArray()).ToArray());
        Assert.StartsWith("HTTP/1.1 400 Bad Request\r\n", bad);
        Assert.Equal(1, server.CoverBadRequests);

        // Unknown flow after cover FIN: a replayed GET gets one RST and never another HTTP response.
        var replayClient = new IPEndPoint(ClientV4, 45501);
        byte[] replayedGet = BuildData(replayClient, clientIsn + 1, serverIsn + 1, request);
        server.ProcessIncomingPacket(replayedGet);
        Assert.Single(queue);
        Assert.True(Parse(queue.Dequeue()).HasFlag(FastTcpFlags.Rst));
        Assert.Equal(4, server.CoverResponses);
        Assert.Equal(1, server.UnknownResets);
        Assert.Equal(0, server.AcceptedSessions);
    }

    [Fact]
    public void PortFilter_ServesOnlyConfiguredDestinationPorts_AndKeepsFlowsIsolated()
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var queue = new Queue<byte[]>();
        var server = new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = admissionKey, EnableCover = true,
            AllowedDestinationPorts = new HashSet<int> { ServerV4.Port, 18444 },
        }, queue.Enqueue);
        var client = new IPEndPoint(ClientV4, 45600);
        var wrongPort = new IPEndPoint(ServerV4.Address, 18445);
        server.ProcessIncomingPacket(StandardSyn(client, wrongPort, 100));
        Assert.Empty(queue);
        Assert.Equal(1, server.IgnoredPackets);
        Assert.Equal(0, server.SynReceived);
        var port18444 = new IPEndPoint(ServerV4.Address, 18444);
        server.ProcessIncomingPacket(StandardSyn(client, port18444, 100));
        server.ProcessIncomingPacket(StandardSyn(client, ServerV4, 100));
        Assert.Equal(2, queue.Count);
        FastTcpPacket replyA = Parse(queue.Dequeue());
        FastTcpPacket replyB = Parse(queue.Dequeue());
        Assert.Equal(new ushort[] { (ushort)18444, (ushort)ServerV4.Port }.OrderBy(port => port).ToArray(), new[] { replyA.SourcePort, replyB.SourcePort }.OrderBy(port => port).ToArray());
        Assert.Equal(2, server.PendingFlowCount);
        byte[] rst = FastTcpAppearanceCodec.BuildPacket(client, port18444, 101, replyA.SourcePort == 18444 ? unchecked(replyA.SequenceNumber + 1) : unchecked(replyB.SequenceNumber + 1), FastTcpFlags.Rst | FastTcpFlags.Ack, default);
        server.ProcessIncomingPacket(rst);
        Assert.Equal(1, server.PendingFlowCount);
        Assert.Equal(1, server.Resets);

        Assert.Throws<ArgumentException>(() => new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = admissionKey, AllowedDestinationPorts = new HashSet<int> { 18444 },
        }, _ => { }));
    }

    private static async Task<byte[]> RunTcpBackendOnceAsync(TcpListener listener, byte[] response)
    {
        using TcpClient backend = await listener.AcceptTcpClientAsync();
        using NetworkStream stream = backend.GetStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        while (total < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(total));
            if (read <= 0) break;
            total += read;
            if (System.Text.Encoding.ASCII.GetString(buffer, 0, total).Contains("\r\n\r\n", StringComparison.Ordinal)) break;
        }
        await stream.WriteAsync(response);
        await stream.FlushAsync();
        backend.Client.Shutdown(SocketShutdown.Send);
        return buffer.AsSpan(0, total).ToArray();
    }

    private static async Task<List<FastTcpPacket>> CollectUntilFinOrResetAsync(ConcurrentQueue<byte[]> queue, int timeoutMs = 5000)
    {
        List<FastTcpPacket> packets = [];
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < deadline)
        {
            while (queue.TryDequeue(out byte[]? raw))
            {
                FastTcpPacket packet = Parse(raw);
                packets.Add(packet);
                if (packet.HasFlag(FastTcpFlags.Fin) || packet.HasFlag(FastTcpFlags.Rst)) return packets;
            }
            await Task.Delay(5);
        }
        throw new TimeoutException("Timed out waiting for cover FIN/RST; packets=" + packets.Count);
    }

    private static void AssertContiguousServerData(List<FastTcpPacket> packets, uint startSequence, uint expectedAck, int expectedWindow, ref byte[] assembled)
    {
        uint sequence = startSequence;
        List<byte> all = [];
        for (int index = 0; index < packets.Count; index++)
        {
            FastTcpPacket packet = packets[index];
            Assert.False(packet.HasFlag(FastTcpFlags.Rst));
            Assert.Equal(expectedWindow, packet.Window);
            Assert.Equal(expectedAck, packet.AcknowledgmentNumber);
            Assert.True(packet.Payload.Length <= 1400);
            Assert.Equal(sequence, packet.SequenceNumber);
            all.AddRange(packet.Payload.ToArray());
            sequence = unchecked(sequence + (uint)packet.Payload.Length);
            if (index == packets.Count - 1) Assert.True(packet.HasFlag(FastTcpFlags.Fin));
            else Assert.Equal(FastTcpFlags.Ack | FastTcpFlags.Psh, packet.Flags);
        }
        assembled = all.ToArray();
    }

    [Fact]
    public async Task CoverBackend_RelaysUnauthenticatedHttpFlowThroughRealTcpBackend_NotStaticCover()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int backendPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            byte[] body = new byte[3000];
            Array.Fill(body, (byte)'b');
            byte[] response = [.. System.Text.Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nServer: real-cover/7\r\nContent-Length: 3000\r\nConnection: close\r\n\r\n"), .. body];
            Task<byte[]> backendTask = RunTcpBackendOnceAsync(listener, response);
            byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
            var queue = new ConcurrentQueue<byte[]>();
            await using var server = new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
            {
                ListenEndPoint = ServerV4, AdmissionKey = admissionKey, EnableCover = true,
                CoverServerHeader = "lingran-static-should-not-appear",
                CoverBackend = new TcpFastTcpCoverBackend("127.0.0.1", backendPort),
            }, raw => queue.Enqueue(raw));
            var client = new IPEndPoint(ClientV4, 45801);
            const uint clientIsn = 11000;
            server.ProcessIncomingPacket(StandardSyn(client, ServerV4, clientIsn));
            Assert.True(queue.TryDequeue(out byte[]? synAckRaw));
            FastTcpPacket synAck = Parse(synAckRaw);
            uint serverNext = unchecked(synAck.SequenceNumber + 1);
            byte[] request = System.Text.Encoding.ASCII.GetBytes("GET /cover HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n");
            server.ProcessIncomingPacket(BuildData(client, clientIsn + 1, serverNext, request));
            List<FastTcpPacket> packets = await CollectUntilFinOrResetAsync(queue);
            byte[] backendRequest = await backendTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Contains("GET /cover HTTP/1.1\r\n", System.Text.Encoding.ASCII.GetString(backendRequest));
            Assert.Contains("Host: example.invalid\r\n", System.Text.Encoding.ASCII.GetString(backendRequest));
            byte[] assembled = [];
            AssertContiguousServerData(packets, serverNext, unchecked(clientIsn + 1u + (uint)request.Length), 43200, ref assembled);
            Assert.Equal(response, assembled);
            string text = System.Text.Encoding.ASCII.GetString(assembled);
            Assert.Contains("Server: real-cover/7\r\n", text);
            Assert.DoesNotContain("lingran", text, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(1, server.CoverBackendConnections);
            Assert.Equal(1, server.CoverHandshakes);
            Assert.Equal(0, server.CoverResponses);
            Assert.Equal(0, server.AcceptedSessions);
            Assert.Equal(0, server.PendingFlowCount);
            DateTime deadline = DateTime.UtcNow.AddSeconds(3);
            while (server.CoverProxyCount != 0 && DateTime.UtcNow < deadline) await Task.Delay(5);
            Assert.Equal(0, server.CoverProxyCount);
            Assert.Equal(1, server.CoverBackendResponses);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task CoverBackend_Ipv6Relay_StaysWithinMtuAndHasNoSyntheticHeaders()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int backendPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            byte[] response = new byte[5000];
            RandomNumberGenerator.Fill(response);
            Task<byte[]> backendTask = RunTcpBackendOnceAsync(listener, response);
            byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
            var queue = new ConcurrentQueue<byte[]>();
            await using var server = new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
            {
                ListenEndPoint = Server6, AdmissionKey = admissionKey, EnableCover = true,
                CoverBackend = new TcpFastTcpCoverBackend("127.0.0.1", backendPort),
            }, raw => queue.Enqueue(raw));
            var client = new IPEndPoint(Client6.Address, 46001);
            const uint clientIsn = 12000;
            server.ProcessIncomingPacket(StandardSyn(client, Server6, clientIsn));
            Assert.True(queue.TryDequeue(out byte[]? synAckRaw));
            Assert.True(synAckRaw.Length <= 1500);
            FastTcpPacket synAck = Parse(synAckRaw);
            Assert.True(synAck.IsIpv6);
            Assert.Equal(18443, synAck.SourcePort);
            uint serverNext = unchecked(synAck.SequenceNumber + 1);
            byte[] request = System.Text.Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: v6.invalid\r\n\r\n");
            server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, Server6, clientIsn + 1, serverNext, request));
            List<FastTcpPacket> packets = await CollectUntilFinOrResetAsync(queue);
            _ = await backendTask.WaitAsync(TimeSpan.FromSeconds(5));
            byte[] assembled = [];
            AssertContiguousServerData(packets, serverNext, unchecked(clientIsn + 1u + (uint)request.Length), 43200, ref assembled);
            Assert.Equal(response, assembled);
            Assert.True(packets.Count >= 4);
            Assert.All(packets, packet => { Assert.True(packet.IsIpv6); Assert.True(packet.Payload.Length <= 1400); Assert.True(40 + 20 + packet.Payload.Length <= 1500); });
            Assert.Equal(1, server.CoverBackendConnections);
            Assert.Equal(1, server.CoverBackendResponses);
            Assert.Equal(0, server.CoverResponses);
            Assert.Equal(0, server.AcceptedSessions);
            Assert.Equal(0, server.UnknownResets);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task CoverBackend_ConnectFailure_ResetsFlowAndCountsFailure()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int closedPort = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var queue = new ConcurrentQueue<byte[]>();
        await using var server = new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = admissionKey, EnableCover = true,
            CoverBackend = new TcpFastTcpCoverBackend("127.0.0.1", closedPort),
        }, raw => queue.Enqueue(raw));
        var client = new IPEndPoint(ClientV4, 45803);
        const uint clientIsn = 13000;
        server.ProcessIncomingPacket(StandardSyn(client, ServerV4, clientIsn));
        Assert.True(queue.TryDequeue(out byte[]? synAckRaw));
        FastTcpPacket synAck = Parse(synAckRaw);
        byte[] request = System.Text.Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: down.invalid\r\n\r\n");
        server.ProcessIncomingPacket(BuildData(client, clientIsn + 1, unchecked(synAck.SequenceNumber + 1), request));
        List<FastTcpPacket> packets = await CollectUntilFinOrResetAsync(queue);
        Assert.Single(packets);
        Assert.Equal(FastTcpFlags.Rst | FastTcpFlags.Ack, packets[0].Flags);
        DateTime deadline = DateTime.UtcNow.AddSeconds(5);
        while (server.CoverBackendFailures == 0 && DateTime.UtcNow < deadline) await Task.Delay(5);
        Assert.True(server.CoverBackendFailures >= 1);
        Assert.Equal(0, server.CoverBackendConnections);
        Assert.Equal(0, server.CoverBackendResponses);
        Assert.Equal(0, server.CoverResponses);
        Assert.Equal(0, server.AcceptedSessions);
        while (server.CoverProxyCount != 0 && DateTime.UtcNow < deadline) await Task.Delay(5);
        Assert.Equal(0, server.CoverProxyCount);
    }
    [Fact]
    public async Task CoverBackend_ConcurrentFlows_WithRealTcpBackendStayIsolatedAndByteExact()
    {
        const int flowCount = 6;
        const int baseClientPort = 46300;
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int backendPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            Task<(int Index, string Request)>[] backendTasks = Enumerable.Range(0, flowCount).Select(_ => Task.Run(async () =>
            {
                using TcpClient backend = await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(10));
                using NetworkStream stream = backend.GetStream();
                byte[] buffer = new byte[8192];
                int total = 0;
                while (total < buffer.Length)
                {
                    int read = await stream.ReadAsync(buffer.AsMemory(total));
                    if (read <= 0) break;
                    total += read;
                    if (System.Text.Encoding.ASCII.GetString(buffer, 0, total).Contains("\r\n\r\n", StringComparison.Ordinal)) break;
                }
                string request = System.Text.Encoding.ASCII.GetString(buffer, 0, total);
                int marker = request.IndexOf("X-Flow: ", StringComparison.Ordinal);
                Assert.True(marker >= 0, request);
                int index = int.Parse(request.AsSpan(marker + 8, 1));
                byte[] body = CreateFlowBody(index);
                byte[] header = System.Text.Encoding.ASCII.GetBytes(
                    "HTTP/1.1 200 OK\r\nServer: concurrent-cover\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(header);
                await stream.WriteAsync(body);
                await stream.FlushAsync();
                backend.Client.Shutdown(SocketShutdown.Send);
                return (index, request);
            })).ToArray();

            byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
            var queues = Enumerable.Range(0, flowCount).Select(_ => new ConcurrentQueue<byte[]>()).ToArray();
            await using var server = new FastTcpAppearanceServer(
                FastTcpAppearancePublicProfile.CreateServerOptions(ServerV4, admissionKey,
                    new TcpFastTcpCoverBackend("127.0.0.1", backendPort), osTemplate: FastTcpAppearanceOsTemplate.Linux,
                    maxPendingSessions: 16, maxCoverSessions: 16),
                raw =>
                {
                    Assert.True(FastTcpAppearanceCodec.TryParse(raw, out FastTcpPacket outbound, out _));
                    Assert.Equal(ServerV4.Port, outbound.SourcePort);
                    int index = outbound.DestinationPort - baseClientPort;
                    Assert.InRange(index, 0, flowCount - 1);
                    queues[index].Enqueue(raw);
                });

            Task<(int Index, byte[] Response, byte[] Request)>[] clients = Enumerable.Range(0, flowCount).Select(index => Task.Run(async () =>
            {
                var client = new IPEndPoint(ClientV4, baseClientPort + index);
                uint clientIsn = 20000u + (uint)index * 1000u;
                server.ProcessIncomingPacket(StandardSyn(client, ServerV4, clientIsn));
                Assert.True(queues[index].TryDequeue(out byte[]? synAckRaw));
                FastTcpPacket synAck = Parse(synAckRaw);
                Assert.Equal(FastTcpFlags.Syn | FastTcpFlags.Ack, synAck.Flags);
                uint serverNext = unchecked(synAck.SequenceNumber + 1);
                byte[] request = System.Text.Encoding.ASCII.GetBytes(
                    "GET /flow/" + index + " HTTP/1.1\r\nHost: cover.invalid\r\nX-Flow: " + index + "\r\nConnection: close\r\n\r\n");
                server.ProcessIncomingPacket(BuildData(client, unchecked(clientIsn + 1), serverNext, request));
                List<FastTcpPacket> packets = await CollectUntilFinOrResetAsync(queues[index], 15000);
                byte[] assembled = [];
                AssertContiguousServerData(packets, serverNext, unchecked(clientIsn + 1u + (uint)request.Length), 43200, ref assembled);
                return (index, assembled, request);
            })).ToArray();

            var clientResults = await Task.WhenAll(clients).WaitAsync(TimeSpan.FromSeconds(20));
            var backendResults = await Task.WhenAll(backendTasks).WaitAsync(TimeSpan.FromSeconds(20));
            Assert.Equal(flowCount, backendResults.Length);
            Assert.Equal(flowCount, backendResults.Select(result => result.Index).Distinct().Count());
            foreach (var clientResult in clientResults)
            {
                var backendResult = Assert.Single(backendResults, result => result.Index == clientResult.Index);
                Assert.Equal(System.Text.Encoding.ASCII.GetString(clientResult.Request), backendResult.Request);
                byte[] body = CreateFlowBody(clientResult.Index);
                byte[] expected = [.. System.Text.Encoding.ASCII.GetBytes(
                    "HTTP/1.1 200 OK\r\nServer: concurrent-cover\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n"), .. body];
                Assert.Equal(expected, clientResult.Response);
            }

            Assert.Equal(flowCount, server.CoverBackendConnections);
            Assert.Equal(flowCount, server.CoverBackendResponses);
            Assert.Equal(0, server.CoverBackendFailures);
            Assert.Equal(flowCount, server.CoverHandshakes);
            Assert.Equal(0, server.CoverResponses);
            Assert.Equal(0, server.AcceptedSessions);
            Assert.Equal(0, server.PendingFlowCount);
            DateTime deadline = DateTime.UtcNow.AddSeconds(5);
            while (server.CoverProxyCount != 0 && DateTime.UtcNow < deadline) await Task.Delay(5);
            Assert.Equal(0, server.CoverProxyCount);
        }
        finally
        {
            listener.Stop();
        }
    }

    private static byte[] CreateFlowBody(int index)
    {
        byte[] body = new byte[4000 + index * 317];
        for (int i = 0; i < body.Length; i++) body[i] = (byte)((index * 53 + i * 17 + 11) & 0xFF);
        return body;
    }

    [Fact]
    public async Task CoverBackend_OutOfOrderOverlappingAndDuplicateSegments_AreReassembledWithoutDuplication()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int backendPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            byte[] responseBody = new byte[6000];
            for (int i = 0; i < responseBody.Length; i++) responseBody[i] = (byte)((i * 7 + 3) & 0xFF);
            byte[] response = [.. System.Text.Encoding.ASCII.GetBytes(
                "HTTP/1.1 200 OK\r\nServer: fragmented-cover\r\nContent-Length: 6000\r\nConnection: close\r\n\r\n"), .. responseBody];
            Task<string> backendTask = Task.Run(async () =>
            {
                using TcpClient backend = await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(10));
                using NetworkStream stream = backend.GetStream();
                byte[] buffer = new byte[8192];
                int total = 0;
                while (total < buffer.Length)
                {
                    int read = await stream.ReadAsync(buffer.AsMemory(total));
                    if (read <= 0) break;
                    total += read;
                    if (System.Text.Encoding.ASCII.GetString(buffer, 0, total).Contains("\r\n\r\n", StringComparison.Ordinal)) break;
                }
                await stream.WriteAsync(response);
                await stream.FlushAsync();
                backend.Client.Shutdown(SocketShutdown.Send);
                return System.Text.Encoding.ASCII.GetString(buffer, 0, total);
            });

            byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
            var queue = new ConcurrentQueue<byte[]>();
            await using var server = new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
            {
                ListenEndPoint = ServerV4, AdmissionKey = admissionKey, EnableCover = true,
                CoverBackend = new TcpFastTcpCoverBackend("127.0.0.1", backendPort),
            }, raw => queue.Enqueue(raw));
            var client = new IPEndPoint(ClientV4, 46401);
            const uint clientIsn = 31000;
            server.ProcessIncomingPacket(StandardSyn(client, ServerV4, clientIsn));
            Assert.True(queue.TryDequeue(out byte[]? synAckRawFrag));
            FastTcpPacket synAckFrag = Parse(synAckRawFrag);
            Assert.Equal(FastTcpFlags.Syn | FastTcpFlags.Ack, synAckFrag.Flags);
            uint serverNext = unchecked(synAckFrag.SequenceNumber + 1);
            uint clientNext = unchecked(clientIsn + 1);
            const string requestText = "GET /frag HTTP/1.1\r\nHost: frag.invalid\r\nX-Seq: 1\r\nX-Pad: " + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "\r\nConnection: close\r\n\r\n";
            byte[] request = System.Text.Encoding.ASCII.GetBytes(requestText);

            void SendSegment(int offset, int length)
            {
                byte[] segment = request.AsSpan(offset, length).ToArray();
                server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, ServerV4,
                    unchecked(clientNext + (uint)offset), serverNext, segment));
            }

            // Start with a future chunk, then fill holes out of order, overlap already delivered bytes,
            // and finally retransmit a corrupted duplicate of an already acknowledged prefix.
            SendSegment(70, 28);
            SendSegment(100, request.Length - 100);
            SendSegment(0, 48);
            byte[] corruptedPrefix = request.AsSpan(10, 28).ToArray();
            corruptedPrefix[0] ^= 0xFF;
            server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, ServerV4,
                unchecked(clientNext + 10), serverNext, corruptedPrefix));
            SendSegment(48, 22);
            SendSegment(95, 5);
            SendSegment(0, 10);
            byte[] fin = FastTcpAppearanceCodec.BuildPacket(client, ServerV4,
                unchecked(clientNext + (uint)request.Length), serverNext, FastTcpFlags.Ack | FastTcpFlags.Psh | FastTcpFlags.Fin);
            server.ProcessIncomingPacket(fin);

            List<FastTcpPacket> all = [];
            DateTime deadline = DateTime.UtcNow.AddSeconds(10);
            while (DateTime.UtcNow < deadline)
            {
                while (queue.TryDequeue(out byte[]? raw))
                {
                    FastTcpPacket packet = Parse(raw);
                    all.Add(packet);
                    if (packet.HasFlag(FastTcpFlags.Fin)) goto Collected;
                }
                await Task.Delay(5);
            }
        Collected:
            Assert.Contains(all, packet => packet.HasFlag(FastTcpFlags.Fin));
            Assert.DoesNotContain(all, packet => packet.HasFlag(FastTcpFlags.Rst));
            List<FastTcpPacket> dataAndFin = [.. all.Where(packet => packet.Payload.Length > 0 || packet.HasFlag(FastTcpFlags.Fin))];
            byte[] assembled = [];
            AssertContiguousServerData(dataAndFin, serverNext, unchecked(clientNext + (uint)request.Length), 43200, ref assembled);
            Assert.Equal(response, assembled);
            string backendRequest = await backendTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(requestText, backendRequest);
            Assert.Equal(1, server.CoverBackendConnections);
            Assert.Equal(1, server.CoverBackendResponses);
            Assert.Equal(0, server.CoverBackendFailures);
            Assert.Equal(0, server.AcceptedSessions);
            DateTime drainDeadline = DateTime.UtcNow.AddSeconds(5);
            while (server.CoverProxyCount != 0 && DateTime.UtcNow < drainDeadline) await Task.Delay(5);
            Assert.Equal(0, server.CoverProxyCount);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task CoverProxy_IdleTimeoutReleasesHeldBackendAndLateDataGetsReset()
    {
        var time = new ManualTimeProvider();
        var backend = new HoldingCoverBackend();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var queue = new ConcurrentQueue<byte[]>();
        await using var server = new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = admissionKey, EnableCover = true, CoverBackend = backend,
            TimeProvider = time, CoverProxyIdleTimeout = TimeSpan.FromSeconds(2), MaxCoverSessions = 2,
        }, raw => queue.Enqueue(raw));
        var client = new IPEndPoint(ClientV4, 46501);
        const uint clientIsn = 41000;
        server.ProcessIncomingPacket(StandardSyn(client, ServerV4, clientIsn));
        Assert.True(queue.TryDequeue(out byte[]? synAckRawHeld));
        FastTcpPacket synAckHeld = Parse(synAckRawHeld);
        Assert.Equal(FastTcpFlags.Syn | FastTcpFlags.Ack, synAckHeld.Flags);
        uint serverNext = unchecked(synAckHeld.SequenceNumber + 1);
        byte[] request = System.Text.Encoding.ASCII.GetBytes("GET /held HTTP/1.1\r\nHost: held.invalid\r\n\r\n");
        server.ProcessIncomingPacket(BuildData(client, unchecked(clientIsn + 1), serverNext, request));
        DateTime deadline = DateTime.UtcNow.AddSeconds(5);
        // CoverBackendConnections is incremented once the backend connection is established, before the
        // background writer has drained the initial request from Outbound. Wait for both the connection/pending
        // proxy state and the backend-observed bytes; otherwise a poll on another core can observe the counter
        // between those two steps and see SentBytes == 0.
        while ((server.CoverBackendConnections == 0 || server.CoverProxyCount == 0 || backend.SentBytes < request.Length)
               && DateTime.UtcNow < deadline) await Task.Delay(5);
        Assert.Equal(1, server.CoverBackendConnections);
        Assert.Equal(1, server.CoverProxyCount);
        Assert.Equal(1, backend.ConnectCount);
        Assert.Equal(request.Length, backend.SentBytes);

        time.Advance(TimeSpan.FromSeconds(3));
        byte[] late = System.Text.Encoding.ASCII.GetBytes("GET /late HTTP/1.1\r\nHost: late.invalid\r\n\r\n");
        server.ProcessIncomingPacket(BuildData(client, unchecked(clientIsn + 1 + (uint)request.Length), serverNext, late));
        Assert.True(queue.TryDequeue(out byte[]? resetRaw));
        FastTcpPacket reset = Parse(resetRaw);
        Assert.Equal(FastTcpFlags.Rst, reset.Flags);
        Assert.Equal(serverNext, reset.SequenceNumber);
        Assert.Equal(0u, reset.AcknowledgmentNumber);
        Assert.Equal(1, server.UnknownResets);
        deadline = DateTime.UtcNow.AddSeconds(5);
        while ((server.CoverProxyCount != 0 || backend.DisposedCount == 0) && DateTime.UtcNow < deadline) await Task.Delay(5);
        Assert.Equal(0, server.CoverProxyCount);
        Assert.Equal(1, server.ExpiredCoverProxies);
        Assert.Equal(1, backend.DisposedCount);
        Assert.Equal(1, server.CoverBackendConnections);
        Assert.Equal(1, backend.ConnectCount);
        Assert.Equal(0, server.AcceptedSessions);
    }

    private static async Task<(Task<StreamCoreTlsSession> ClientTask, Task<StreamCoreTlsSession> ServerTask)> StartDefaultTlsAsync(
        FastTcpStreamCoreServer server, FastTcpAppearanceClient client, StreamCoreTlsServerOptions serverOptions,
        StreamCoreTlsClientOptions clientOptions, ushort localPort, CancellationToken cancellationToken)
    {
        Task<FastTcpStreamCoreAcceptedSession> acceptTask = server.AcceptAsync(cancellationToken).AsTask();
        FastTcpAppearanceSessionTransport transport = await client.ConnectAsync(localPort, cancellationToken);
        Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.CreateClientAsync(transport, clientOptions, cancellationToken);
        FastTcpStreamCoreAcceptedSession accepted = await acceptTask.WaitAsync(cancellationToken);
        Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.CreateServerAsync(accepted.Transport, accepted.Context, serverOptions, cancellationToken);
        return (clientTask, serverTask);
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

    [Fact]
    public async Task EndToEnd_DefaultTokenlessRecordLook_Tls13Admission_Echo_With1408Symbols()
    {
        using var pki = new FastTcpTestPki("localhost");
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("fasttcp-v2-device", TimeSpan.FromMinutes(10));
        string token = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var appearanceServerOptions = new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = admissionKey, EnableCover = true,
        };
        var appearanceClientOptions = new FastTcpAppearanceClientOptions
        {
            LocalAddress = ClientV4, ServerEndPoint = ServerV4, AdmissionKey = admissionKey,
        };
        ProtocolConfig BuildProtocol(int symbolBytes) => new()
        {
            K = 16, SymbolBytes = symbolBytes, MtuBytes = 1500, AdaptiveMaxBaseParityRows = 8,
            ReportIntervalMs = 5, InitialRateMbps = 50, TailFlushMs = 5,
        };
        var protocol = appearanceServerOptions.CreateSessionProtocolConfig(BuildProtocol);
        ProtocolConfig clientProtocol = appearanceClientOptions.CreateSessionProtocolConfig(BuildProtocol);
        Assert.Equal(1408, protocol.SymbolBytes);
        Assert.Equal(1408, clientProtocol.SymbolBytes);
        protocol.Validate();
        var wire = new AppearanceWirePump();
        int clientRecords = 0, serverRecords = 0, rawDataPayloads = 0;
        void Observe(byte[] raw, bool fromClient)
        {
            if (!FastTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out _) || !FastTcpAppearanceCodec.IsAppearanceData(packet)) return;
            ReadOnlySpan<byte> payload = packet.Payload.Span;
            bool isRecord = payload.Length >= 6 && payload[0] == 0x17 && payload[1] == 0x03 && payload[2] == 0x03
                && BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(3, 2)) == payload.Length - 5;
            if (!isRecord) { Interlocked.Increment(ref rawDataPayloads); return; }
            if (fromClient) Interlocked.Increment(ref clientRecords); else Interlocked.Increment(ref serverRecords);
        }
        await using var server = new FastTcpStreamCoreServer(appearanceServerOptions, wire.ServerSend, protocolConfig: protocol);
        await using var client = new FastTcpAppearanceClient(appearanceClientOptions, wire.ClientSend);
        Assert.Same(protocol, server.ProtocolConfig);
        wire.DeliverToServer = raw => { Observe(raw.ToArray(), true); server.ProcessIncomingPacket(raw); };
        wire.DeliverToClient = raw => { Observe(raw.ToArray(), false); client.ProcessIncomingPacket(raw); };
        var clientOptions = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost", TrustRoots = [pki.Root], BearerToken = token, ProtocolConfig = clientProtocol,
            HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        var serverOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = pki.Leaf, Authenticator = tokens, ProtocolConfig = protocol,
            HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Task pump = wire.RunAsync(cts.Token);
        try
        {
            var (clientTlsTask, serverTlsTask) = await StartDefaultTlsAsync(server, client, serverOptions, clientOptions, 45701, cts.Token);
            await using StreamCoreTlsSession clientTls = await clientTlsTask.WaitAsync(cts.Token);
            await using StreamCoreTlsSession serverTls = await serverTlsTask.WaitAsync(cts.Token);
            Assert.Equal(SslProtocols.Tls13, clientTls.SslProtocol);
            Assert.Equal(SslProtocols.Tls13, serverTls.SslProtocol);
            Assert.Equal(StreamCoreTlsProtocol.AlpnText, clientTls.NegotiatedApplicationProtocol.ToString());
            Assert.Equal("fasttcp-v2-device", serverTls.Identity!.Label);
            byte[] payload = RandomNumberGenerator.GetBytes(4096);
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
            Assert.True(server.Appearance.SynReceived >= 1);
            Assert.True(server.Appearance.AcceptedSessions >= 1);
            Assert.Equal(0, server.Appearance.RejectedSyns);
            Assert.Equal(0, server.Appearance.CoverResponses);
            Assert.True(Volatile.Read(ref clientRecords) > 0);
            Assert.True(Volatile.Read(ref serverRecords) > 0);
            Assert.Equal(0, Volatile.Read(ref rawDataPayloads));
        }
        finally
        {
            cts.Cancel();
            try { await pump; } catch (OperationCanceledException) { }
        }
    }
}

internal sealed class HoldingCoverBackend : IFastTcpCoverBackend
{
    private int _connectCount;
    private int _disposedCount;
    private long _sentBytes;
    public int ConnectCount => Volatile.Read(ref _connectCount);
    public int DisposedCount => Volatile.Read(ref _disposedCount);
    public long SentBytes => Interlocked.Read(ref _sentBytes);

    public ValueTask<IFastTcpCoverConnection> ConnectAsync(FastTcpCoverConnectRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _connectCount);
        return new ValueTask<IFastTcpCoverConnection>(new Connection(this));
    }

    private sealed class Connection(HoldingCoverBackend owner) : IFastTcpCoverConnection
    {
        public ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Add(ref owner._sentBytes, data.Length);
            return ValueTask.CompletedTask;
        }

        public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            return 0;
        }

        public ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref owner._disposedCount);
            return ValueTask.CompletedTask;
        }
    }
}
