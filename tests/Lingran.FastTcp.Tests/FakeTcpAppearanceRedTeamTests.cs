using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Lingran.FastTcp.Appearance;

namespace Lingran.FastTcp.Tests;

/// <summary>
/// Local red-team matrix for the public FastTCP appearance profile: bounded half-open/cover state,
/// reassembly and unacknowledged-output flood caps, byte-exact cover relay for malformed/active probes,
/// and static response hygiene. These tests deliberately exercise attacker-shaped input and assert
/// that nothing reaches an accepted StreamCore session.
/// </summary>
public sealed class FakeTcpAppearanceRedTeamTests
{
    private static readonly IPEndPoint ServerV4 = new(IPAddress.Parse("10.77.0.2"), 18443);
    private static readonly IPAddress ClientV4 = IPAddress.Parse("10.77.0.1");

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = new(2027, 1, 2, 1, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    private static byte[] Syn(IPEndPoint client, IPEndPoint server, uint clientIsn)
        => FakeTcpAppearanceCodec.BuildPacket(client, server, clientIsn, 0, FastTcpFlags.Syn, default,
            FakeTcpAppearanceCodec.DefaultWindow, FakeTcpAppearanceCodec.BuildSynOptions());

    private static FastTcpPacket Parse(byte[] raw)
    {
        Assert.True(FakeTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out FastTcpParseError error), error.ToString());
        return packet;
    }

    private static FastTcpPacket Handshake(FakeTcpAppearanceServer server, Queue<byte[]> sent, IPEndPoint client, uint clientIsn)
    {
        server.ProcessIncomingPacket(Syn(client, ServerV4, clientIsn));
        FastTcpPacket synAck = Parse(sent.Dequeue());
        Assert.Equal(FastTcpFlags.Syn | FastTcpFlags.Ack, synAck.Flags);
        Assert.Equal(unchecked(clientIsn + 1), synAck.AcknowledgmentNumber);
        return synAck;
    }

    private static void SendData(FakeTcpAppearanceServer server, IPEndPoint client, uint clientSeq, uint serverSeq, byte[] payload)
        => server.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildData(client, ServerV4, clientSeq, serverSeq, payload));

    private static async Task WaitUntilAsync(Func<bool> condition, string message, int seconds = 10)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(seconds);
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, message);
            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    private static string Hex(byte[] value) => Convert.ToHexString(value);

    private sealed class BlockingCoverBackend : IFakeTcpCoverBackend
    {
        private readonly object _gate = new();
        private readonly List<Connection> _connections = [];
        public int ConnectionCount { get { lock (_gate) return _connections.Count; } }
        public Connection[] Snapshot() { lock (_gate) return _connections.ToArray(); }
        public ValueTask<IFakeTcpCoverConnection> ConnectAsync(FakeTcpCoverConnectRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var connection = new Connection();
            lock (_gate) _connections.Add(connection);
            return ValueTask.FromResult<IFakeTcpCoverConnection>(connection);
        }
        public sealed class Connection : IFakeTcpCoverConnection
        {
            private readonly MemoryStream _received = new();
            private readonly TaskCompletionSource _sent = new(TaskCreationOptions.RunContinuationsAsynchronously);
            private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public Task Sent => _sent.Task;
            public Task Disposed => _disposed.Task;
            public byte[] Received { get { lock (_received) return _received.ToArray(); } }
            public ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
            {
                cancellationToken.ThrowIfCancellationRequested();
                lock (_received) _received.Write(data.Span);
                _sent.TrySetResult();
                return ValueTask.CompletedTask;
            }
            public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                await _sent.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
                return 0;
            }
            public ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
            public ValueTask DisposeAsync()
            {
                _disposed.TrySetResult();
                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class FloodCoverBackend : IFakeTcpCoverBackend
    {
        private int _disposed;
        public int DisposedCount => Volatile.Read(ref _disposed);
        public ValueTask<IFakeTcpCoverConnection> ConnectAsync(FakeTcpCoverConnectRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<IFakeTcpCoverConnection>(new Connection(this));
        }
        private sealed class Connection(FloodCoverBackend owner) : IFakeTcpCoverConnection
        {
            private readonly TaskCompletionSource _writerDone = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
            public ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default)
            {
                _writerDone.TrySetResult();
                return ValueTask.CompletedTask;
            }
            public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                await Task.Yield();
                cancellationToken.ThrowIfCancellationRequested();
                buffer.Span.Fill(0x5A);
                return buffer.Length;
            }
            public ValueTask DisposeAsync()
            {
                Interlocked.Increment(ref owner._disposed);
                return ValueTask.CompletedTask;
            }
        }
    }

    [Fact]
    public async Task Dos_BoundedCoverTable_Enforces64SlotsPerIpLimit_AndHalfOpenExpiry()
    {
        var time = new ManualTimeProvider();
        var backend = new BlockingCoverBackend();
        var queue = new Queue<byte[]>();
        byte[] key = RandomNumberGenerator.GetBytes(32);
        FakeTcpAppearanceServerOptions options = FakeTcpAppearancePublicProfile.CreateServerOptions(
            ServerV4, key, backend, timeProvider: time, pendingFlowTimeout: TimeSpan.FromSeconds(5));
        await using var server = new FakeTcpAppearanceServer(options, packet => queue.Enqueue(packet));

        // 80 distinct spoofed client IPs bypass the per-IP limit and exercise the 64-slot LRU bound.
        for (int i = 0; i < 80; i++)
        {
            var client = new IPEndPoint(new IPAddress([10, 77, 1, (byte)(i + 1)]), (ushort)(20000 + i));
            server.ProcessIncomingPacket(Syn(client, ServerV4, (uint)(1000 + i)));
        }
        Assert.Equal(64, server.PendingFlowCount);
        Assert.Equal(16, server.CoverEvictions);
        Assert.Equal(80, queue.Count);
        Assert.Equal(0, server.AcceptedSessions);
        Assert.Equal(0, backend.ConnectionCount);

        // One IP may hold at most 8 pending flows even while older entries from other IPs are evicted.
        var limitedClient = new IPEndPoint(new IPAddress([10, 77, 9, 9]), 0);
        int sentBefore = queue.Count;
        for (int i = 0; i < 20; i++)
        {
            // Distinct timestamps keep LRU ordering deterministic when the table is full.
            time.Advance(TimeSpan.FromMilliseconds(1));
            limitedClient = new IPEndPoint(limitedClient.Address, (ushort)(30000 + i));
            server.ProcessIncomingPacket(Syn(limitedClient, ServerV4, (uint)(2000 + i)));
        }
        Assert.Equal(12, server.PerIpLimitDrops);
        Assert.Equal(8, queue.Count - sentBefore);
        Assert.Equal(64, server.PendingFlowCount);

        // Half-open flows expire by their bounded idle lifetime and release every slot.
        time.Advance(TimeSpan.FromSeconds(6));
        var probe = new IPEndPoint(new IPAddress([10, 77, 10, 10]), 40000);
        server.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildPacket(probe, ServerV4, 9000, 0, FastTcpFlags.Ack, default, 64240));
        Assert.Equal(64, server.ExpiredPendingFlows);
        Assert.Equal(0, server.PendingFlowCount);
        FastTcpPacket reset = Parse(queue.Last());
        Assert.Equal(FastTcpFlags.Rst, reset.Flags);
        Assert.Equal(1, server.UnknownResets);
        Assert.Equal(0, server.AcceptedSessions);
    }

    [Fact]
    public async Task Dos_CoverProxyRejectsOutOfOrderFlood_WithResetAndBoundedState()
    {
        var backend = new BlockingCoverBackend();
        var queue = new Queue<byte[]>();
        byte[] key = RandomNumberGenerator.GetBytes(32);
        FakeTcpAppearanceServerOptions options = FakeTcpAppearancePublicProfile.CreateServerOptions(
            ServerV4, key, backend, pendingFlowTimeout: TimeSpan.FromSeconds(15));
        await using var server = new FakeTcpAppearanceServer(options, packet => queue.Enqueue(packet));
        var client = new IPEndPoint(ClientV4, 47000);
        const uint clientIsn = 5000;
        FastTcpPacket synAck = Handshake(server, queue, client, clientIsn);
        byte[] initial = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: cover.test\r\n\r\n");
        SendData(server, client, clientIsn + 1, synAck.SequenceNumber + 1, initial);
        await WaitUntilAsync(() => backend.ConnectionCount == 1 && server.CoverProxyCount == 1, "cover proxy did not start");
        queue.Clear();
        long nextOffset = initial.Length + 10000;
        for (int i = 0; i < 257; i++)
        {
            byte[] segment = new byte[100];
            Array.Fill(segment, (byte)(i & 0xFF));
            SendData(server, client, unchecked(clientIsn + 1 + (uint)(nextOffset + i * segment.Length)), synAck.SequenceNumber + 1, segment);
        }
        await WaitUntilAsync(() => server.CoverProxyCount == 0 && backend.Snapshot()[0].Disposed.IsCompleted, "overflowed cover proxy was not released");
        List<FastTcpPacket> responses = [.. queue.Select(Parse)];
        Assert.Contains(responses, packet => (packet.Flags & FastTcpFlags.Rst) == FastTcpFlags.Rst);
        Assert.Equal(0, server.AcceptedSessions);
        Assert.Equal(1, backend.ConnectionCount);
        Assert.Equal(0, server.BootstrapTokensAccepted);
    }

    [Fact]
    public async Task Dos_CoverProxyCapsUnacknowledgedBackendOutput_AndResetsTheFlow()
    {
        var backend = new FloodCoverBackend();
        var queue = new Queue<byte[]>();
        byte[] key = RandomNumberGenerator.GetBytes(32);
        FakeTcpAppearanceServerOptions options = FakeTcpAppearancePublicProfile.CreateServerOptions(ServerV4, key, backend);
        await using var server = new FakeTcpAppearanceServer(options, packet => queue.Enqueue(packet));
        var client = new IPEndPoint(ClientV4, 47100);
        const uint clientIsn = 9000;
        FastTcpPacket synAck = Handshake(server, queue, client, clientIsn);
        SendData(server, client, clientIsn + 1, synAck.SequenceNumber + 1, Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\n\r\n"));
        await WaitUntilAsync(() => backend.DisposedCount == 1 && server.CoverProxyCount == 0, "flooding cover proxy was not released", 15);
        int dataPackets = 0;
        int resets = 0;
        while (queue.Count > 0)
        {
            FastTcpPacket packet = Parse(queue.Dequeue());
            if ((packet.Flags & FastTcpFlags.Rst) != 0) resets++;
            else if (packet.Payload.Length > 0) dataPackets++;
        }
        Assert.InRange(dataPackets, 1, 512);
        Assert.True(resets >= 1);
        Assert.Equal(1, backend.DisposedCount);
        Assert.Equal(0, server.AcceptedSessions);
        Assert.Equal(0, server.PendingFlowCount);
    }

    [Fact]
    public async Task ActiveProbes_MalformedRecordsPlaintextAndInvalidBootstrap_StayByteExactOnCover()
    {
        var backend = new BlockingCoverBackend();
        var queue = new Queue<byte[]>();
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var authority = new FakeTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        FakeTcpAppearanceServerOptions options = FakeTcpAppearancePublicProfile.CreateServerOptions(
            ServerV4, key, backend, bootstrapTokens: authority);
        await using var server = new FakeTcpAppearanceServer(options, packet => queue.Enqueue(packet));
        List<byte[]> probes =
        [
            [0x17, 0x03],
            [0x16, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4],
            [0x17, 0x03, 0x03, 0x00, 0x00],
            [0x17, 0x03, 0x03, 0x00, 0x20, 1, 2, 3, 4, 5],
            [0x17, 0x03, 0x03, 0x40, 0x01, 1, 2, 3, 4],
            [0x54, 0x53, 0x03, 0x00, 0x01, 0x02, 0x03, 0x04],
            [0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00],
        ];
        // A correctly record-look-masked frame carrying an unknown bootstrap token must be rejected and
        // then relayed byte-for-byte in its original masked form to the real cover backend.
        const uint maskedClientIsn = 88000;
        var maskedClient = new IPEndPoint(ClientV4, 46099);
        FastTcpPacket maskedSynAck = Handshake(server, queue, maskedClient, maskedClientIsn);
        byte[] flowMaskKey = FakeTcpTlsRecordLook.DeriveFlowMaskKey(key, maskedClientIsn, maskedSynAck.SequenceNumber, maskedClient, ServerV4);
        byte[] invalidTokenDatagram = FakeTcpBootstrapWire.Encode(new string('A', 43));
        uint maskedSeq = maskedClientIsn + 1;
        byte[] maskedRecord = new byte[FakeTcpTlsRecordLook.GetEncodedLength(invalidTokenDatagram.Length)];
        _ = FakeTcpTlsRecordLook.EncodeInto(maskedRecord, invalidTokenDatagram, flowMaskKey, 1500, isIpv6: false, tcpTimestamps: false, maskedSeq);
        SendData(server, maskedClient, maskedSeq, maskedSynAck.SequenceNumber + 1, maskedRecord);
        probes.Add(maskedRecord);

        for (int i = 0; i < 7; i++)
        {
            var client = new IPEndPoint(ClientV4, (ushort)(46000 + i));
            uint clientIsn = (uint)(70000 + i * 1000);
            FastTcpPacket synAck = Handshake(server, queue, client, clientIsn);
            SendData(server, client, clientIsn + 1, synAck.SequenceNumber + 1, probes[i]);
        }

        await WaitUntilAsync(() => backend.ConnectionCount == probes.Count
            && backend.Snapshot().All(connection => connection.Sent.IsCompleted)
            && server.PendingFlowCount == 0, "all active probes should be handed to the cover backend");
        Assert.Equal(probes.Count, backend.ConnectionCount);
        Assert.Equal(1, server.BootstrapTokenRejections);
        Assert.Equal(0, server.BootstrapTokensAccepted);
        Assert.Equal(0, server.AcceptedSessions);
        Assert.Equal(0, server.PendingSessionCount);
        string[] expected = [.. probes.Select(Hex).OrderBy(static value => value, StringComparer.Ordinal)];
        string[] captured = [.. backend.Snapshot().Select(connection => Hex(connection.Received)).OrderBy(static value => value, StringComparer.Ordinal)];
        Assert.Equal(expected, captured);
    }

    [Fact]
    public async Task StaticHttpCover_AllErrorPaths_AreUniformWatermarkFree_AndUseNoCustomSynOptions()
    {
        var queue = new Queue<byte[]>();
        var server = new FakeTcpAppearanceServer(new FakeTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4,
            EnableCover = true,
            EnableTlsRecordLook = false,
            CoverServerHeader = "nginx",
        }, packet => queue.Enqueue(packet));
        await using var owned = server;
        var client = new IPEndPoint(ClientV4, 48000);
        FastTcpPacket synAck = Handshake(server, queue, client, 1111);
        Assert.DoesNotContain(253, ParseOption(synAck.Options.ToArray()));
        Assert.Equal(43200, synAck.Window);

        List<FastTcpPacket> sent = [synAck];
        CaptureFlow(server, queue, sent, 48001, 1112, Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: cover.test\r\nConnection: close\r\n\r\n"));
        CaptureFlow(server, queue, sent, 48002, 1113, Encoding.ASCII.GetBytes("GET / HTTP/1.2\r\n\r\n"));
        CaptureFlow(server, queue, sent, 48003, 1114, Encoding.ASCII.GetBytes("PUT / HTTP/1.1\r\n\r\n"));
        CaptureFlow(server, queue, sent, 48004, 1115, Encoding.ASCII.GetBytes("BROKEN\r\n\r\n"));
        server.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildPacket(new IPEndPoint(ClientV4, 48005), ServerV4, 3333, 0, FastTcpFlags.Ack, default, 64240));
        while (queue.Count > 0) sent.Add(Parse(queue.Dequeue()));
        Assert.Equal(1, server.CoverBadRequests);
        Assert.Equal(1, server.CoverMethodNotAllowed);
        Assert.Equal(1, server.CoverProtocolResets);
        Assert.Equal(1, server.UnknownResets);
        foreach (FastTcpPacket packet in sent)
        {
            Assert.DoesNotContain(253, ParseOption(packet.Options.ToArray()));
            string ascii = Encoding.Latin1.GetString(packet.Payload.Span);
            Assert.DoesNotContain("lingran", ascii, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("tsubasa", ascii, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("FTB1", ascii, StringComparison.Ordinal);
            Assert.DoesNotContain("faketcp", ascii, StringComparison.OrdinalIgnoreCase);
        }
        string coverResponse = string.Concat(sent.Where(packet => packet.Payload.Length > 0 && Encoding.Latin1.GetString(packet.Payload.Span).StartsWith("HTTP/1.1 200", StringComparison.Ordinal)).Select(packet => Encoding.Latin1.GetString(packet.Payload.Span)));
        Assert.Contains("Server: nginx\r\n", coverResponse, StringComparison.Ordinal);
        Assert.Contains("Allow: GET, HEAD", string.Concat(sent.Where(packet => packet.Payload.Length > 0).Select(packet => Encoding.Latin1.GetString(packet.Payload.Span))), StringComparison.Ordinal);
    }

    private static void CaptureFlow(FakeTcpAppearanceServer server, Queue<byte[]> queue, List<FastTcpPacket> sent,
        ushort clientPort, uint clientIsn, byte[] payload)
    {
        var client = new IPEndPoint(ClientV4, clientPort);
        FastTcpPacket synAck = Handshake(server, queue, client, clientIsn);
        sent.Add(synAck);
        SendData(server, client, clientIsn + 1, synAck.SequenceNumber + 1, payload);
        while (queue.Count > 0) sent.Add(Parse(queue.Dequeue()));
    }

    private static List<int> ParseOption(byte[] options)
    {
        List<int> kinds = [];
        int index = 0;
        while (index < options.Length)
        {
            byte kind = options[index];
            if (kind == 0) break;
            if (kind == 1) { kinds.Add(1); index++; continue; }
            if (index + 1 >= options.Length) break;
            int length = options[index + 1];
            if (length < 2 || index + length > options.Length) break;
            kinds.Add(kind);
            index += length;
        }
        return kinds;
    }
}

