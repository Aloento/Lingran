using System.Net;
using System.Text;
using TsubasaSharp.QuicLook;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook.Tests;

public sealed class M4HardeningTests
{
    private static SyntheticServerOptions StreamOptions => new(
        InitialMaxStreamsBidi: 10,
        InitialMaxStreamsUni: 3,
        InitialMaxData: 1_048_576,
        InitialMaxStreamDataBidiRemote: 65_536,
        InitialMaxStreamDataUni: 65_536);

    [Fact]
    public async Task HandshakeKeyContext_IsErasedAfterHandshakeDone()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        Assert.True(connection.InitialKeysDiscardedForTests);
        Assert.True(connection.HandshakeKeysDiscardedForTests);
        Assert.True(connection.TlsHandshakeContextClearedForTests);
        Assert.False(connection.IsClosed);
    }

    [Fact]
    public void RandomUntrustedFrameAndQpackInputs_FailOnlyWithProtocolExceptions()
    {
        var random = new Random(20261231);
        for (int i = 0; i < 2000; i++)
        {
            byte[] input = new byte[random.Next(0, 160)];
            random.NextBytes(input);
            try { _ = QuicFrameParser.Parse(input); }
            catch (Exception exception)
            {
                Assert.True(exception is QuicProtocolException or InvalidDataException, "Unexpected frame parser exception: " + exception.GetType().Name + ": " + exception.Message);
            }
            try { _ = QpackCodec.DecodeFieldSection(input); }
            catch (Exception exception)
            {
                Assert.True(exception is QuicProtocolException or InvalidDataException, "Unexpected QPACK exception: " + exception.GetType().Name + ": " + exception.Message);
            }
        }
    }

    [Fact]
    public void PacketProtectionKeys_ClearZeroesAllKeyMaterial()
    {
        var keys = new QuicPacketProtectionKeys(Enumerable.Repeat((byte)0x11, 16).ToArray(), Enumerable.Repeat((byte)0x22, 12).ToArray(), Enumerable.Repeat((byte)0x33, 16).ToArray());
        keys.Clear();
        Assert.All(keys.Key, static b => Assert.Equal(0, b));
        Assert.All(keys.Iv, static b => Assert.Equal(0, b));
        Assert.All(keys.HeaderProtectionKey, static b => Assert.Equal(0, b));
    }

    [Fact]
    public async Task SpoofedAndMalformedOneRttPackets_AreDiscardedWithoutClosingConnection()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        var random = new Random(20261230);
        const int packetCount = 200;
        for (int i = 0; i < packetCount; i++)
        {
            int length = random.Next(1, 129);
            byte[] forged = new byte[length];
            random.NextBytes(forged);
            // Half look like short-header packets (fixed bit set), the rest are malformed non-QUIC or zero fixed-bit datagrams.
            forged[0] = i % 2 == 0 ? (byte)(0x40 | (forged[0] & 0x3f)) : (byte)(forged[0] & 0x3f);
            server.SendRawToClient(forged);
        }
        await WaitUntilAsync(() => connection.DroppedInvalidDatagramsForTests == packetCount, cts.Token);
        server.SendServerOneRttPacket(new byte[] { 0x01 }); // Valid PING after the spoof burst.
        await Task.Delay(100, cts.Token);
        Assert.False(connection.IsClosed);
        Assert.Equal(packetCount, connection.DroppedInvalidDatagramsForTests);
        await using LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        Assert.Equal(0UL, stream.Id);
    }

    [Fact]
    public async Task IncomingDatagramFrames_AreDeliveredOrCountedExplicitly()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        byte[] first = BuildDatagramFrame(Encoding.ASCII.GetBytes("datagram-one"));
        byte[] second = BuildDatagramFrame(Encoding.ASCII.GetBytes("datagram-two"));
        server.SendServerOneRttPacket(first);
        server.SendServerOneRttPacket(second);
        Assert.Equal("datagram-one", Encoding.ASCII.GetString(await connection.IncomingDatagramPayloads.ReadAsync(cts.Token)));
        Assert.Equal("datagram-two", Encoding.ASCII.GetString(await connection.IncomingDatagramPayloads.ReadAsync(cts.Token)));
        Assert.Equal(2UL, connection.ReceivedDatagramFrameCount);
        Assert.Equal(2UL, connection.QueuedDatagramFrameCount);
        Assert.False(connection.IsClosed);
    }

    [Fact]
    public async Task IncomingDatagramQueue_OverflowIsCountedNotSilent()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        for (int i = 0; i < 70; i++) server.SendServerOneRttPacket(BuildDatagramFrame(Encoding.ASCII.GetBytes("d" + i)));
        await WaitUntilAsync(() => connection.ReceivedDatagramFrameCount == 70, cts.Token);
        Assert.Equal(70UL, connection.ReceivedDatagramFrameCount);
        Assert.Equal(64UL, connection.QueuedDatagramFrameCount);
        Assert.Equal(6UL, connection.DroppedDatagramFrameCount);
        Assert.False(connection.IsClosed);
    }

    [Theory]
    [InlineData(SyntheticHttp3Mode.DuplicateControlStream, Http3ErrorCode.StreamCreationError)]
    [InlineData(SyntheticHttp3Mode.CloseControlStream, Http3ErrorCode.ClosedCriticalStream)]
    [InlineData(SyntheticHttp3Mode.DuplicateQpackEncoderStream, Http3ErrorCode.StreamCreationError)]
    [InlineData(SyntheticHttp3Mode.CloseQpackEncoderStream, Http3ErrorCode.ClosedCriticalStream)]
    [InlineData(SyntheticHttp3Mode.OversizedResponseHeaders, Http3ErrorCode.ExcessiveLoad)]
    [InlineData(SyntheticHttp3Mode.ServerBidiStream, Http3ErrorCode.StreamCreationError)]
    [InlineData(SyntheticHttp3Mode.ServerPushStream, Http3ErrorCode.IdError)]
    public async Task Http3CriticalStreamAndHeaderViolations_FailConnectionWithRfcErrorCode(SyntheticHttp3Mode mode, ulong expectedErrorCode)
    {
        using var server = new SyntheticQuicServer(StreamOptions with { Http3Mode = mode });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookHttp3Client client = await LookHttp3Client.ConnectAsync(
            IPAddress.Loopback, server.Port, server.CreateClientOptions(), new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(10) }, cts.Token);
        await using LookHttp3Request request = await client.OpenRequestAsync("GET", "localhost", "/", cancellationToken: cts.Token);
        Http3Exception error = await Assert.ThrowsAsync<Http3Exception>(() => request.ResponseHeaders.WaitAsync(cts.Token));
        Assert.Equal(expectedErrorCode, error.ErrorCode);
        Assert.IsType<Http3Exception>(client.FatalError);
        Assert.True(client.Connection.IsClosed);
    }

    [Fact]
    public async Task Http3FatalError_IsNeverVisibleBeforeConnectionClosed()
    {
        using var server = new SyntheticQuicServer(StreamOptions with { Http3Mode = SyntheticHttp3Mode.CloseQpackEncoderStream });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookHttp3Client client = await LookHttp3Client.ConnectAsync(
            IPAddress.Loopback, server.Port, server.CreateClientOptions(), new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(10) }, cts.Token);
        await using LookHttp3Request request = await client.OpenRequestAsync("GET", "localhost", "/", cancellationToken: cts.Token);
        Task<(Exception Error, bool WasClosed)> observer = Task.Run(async () =>
        {
            while (true)
            {
                Exception? fatal = client.FatalError;
                if (fatal is not null) return (fatal, client.Connection.IsClosed);
                await Task.Yield();
            }
        });
        Http3Exception error = await Assert.ThrowsAsync<Http3Exception>(() => request.ResponseHeaders.WaitAsync(cts.Token));
        (Exception observed, bool wasClosed) = await observer.WaitAsync(cts.Token);
        Assert.IsType<Http3Exception>(observed);
        Assert.Equal(Http3ErrorCode.ClosedCriticalStream, ((Http3Exception)observed).ErrorCode);
        Assert.Equal(Http3ErrorCode.ClosedCriticalStream, error.ErrorCode);
        Assert.True(wasClosed, "A fatal HTTP/3 error must not be observable before the connection is closed.");
        Assert.True(client.Connection.IsClosed);
    }

    [Fact]
    public async Task Http3FatalError_ConcurrentReadersAndCloseDoNotDeadlock()
    {
        for (int iteration = 0; iteration < 4; iteration++)
        {
            using var server = new SyntheticQuicServer(StreamOptions with { Http3Mode = SyntheticHttp3Mode.CloseQpackEncoderStream });
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await using LookHttp3Client client = await LookHttp3Client.ConnectAsync(
                IPAddress.Loopback, server.Port, server.CreateClientOptions(), new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(10) }, cts.Token);
            await using LookHttp3Request request = await client.OpenRequestAsync("GET", "localhost", "/", cancellationToken: cts.Token);
            Task[] readers = Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
            {
                while (!client.Connection.IsClosed)
                {
                    if (client.FatalError is not null && !client.Connection.IsClosed)
                        throw new InvalidOperationException("A fatal HTTP/3 error was visible while the connection was still open.");
                    await Task.Yield();
                }
            })).ToArray();
            Task closeTask = Task.Run(async () => { try { await client.CloseAsync(); } catch (Exception) { } });
            Exception? outcome = await Record.ExceptionAsync(async () => await request.ResponseHeaders.WaitAsync(cts.Token));
            Assert.NotNull(outcome);
            if (outcome is Http3Exception http3) Assert.Equal(Http3ErrorCode.ClosedCriticalStream, http3.ErrorCode);
            await Task.WhenAll(readers).WaitAsync(cts.Token);
            await closeTask.WaitAsync(cts.Token);
            Assert.True(client.Connection.IsClosed);
            if (client.FatalError is not null) Assert.True(client.Connection.IsClosed);
        }
    }

    [Fact]
    public async Task Http3NormalSyntheticResponse_StillWorksAfterHardening()
    {
        using var server = new SyntheticQuicServer(StreamOptions with { Http3Mode = SyntheticHttp3Mode.Normal });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookHttp3Client client = await LookHttp3Client.ConnectAsync(
            IPAddress.Loopback, server.Port, server.CreateClientOptions(), new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(10) }, cts.Token);
        await using LookHttp3Request request = await client.OpenRequestAsync("GET", "localhost", "/", cancellationToken: cts.Token);
        LookHttp3ResponseHeaders headers = await request.ResponseHeaders.WaitAsync(cts.Token);
        Assert.Equal(200, headers.StatusCode);
        byte[] buffer = new byte[16];
        int read = await request.ReadDataAsync(buffer, cts.Token);
        Assert.Equal("ok", Encoding.ASCII.GetString(buffer, 0, read));
        Assert.Equal(0, await request.ReadDataAsync(buffer, cts.Token));
        Assert.Null(client.FatalError);
    }

    [Fact]
    public void BoundedAckFrame_RespectsPacketBudgetAndRetainsNewestRanges()
    {
        var ranges = new List<QuicAckRange>();
        ulong largest = 100_000;
        for (int i = 0; i < 800; i++)
        {
            ranges.Add(new QuicAckRange(largest - 5, largest));
            largest -= 20;
        }
        byte[] frame = QuicFrameParser.BuildBoundedAckFrame(ranges, 1174);
        Assert.True(frame.Length <= 1174, "Bounded ACK frame length " + frame.Length + " exceeded the plaintext budget.");
        var parsed = Assert.IsType<QuicAckFrame>(Assert.Single(QuicFrameParser.Parse(frame)));
        Assert.Equal(ranges[0].Largest, parsed.LargestAcknowledged);
        Assert.NotNull(parsed.Ranges);
        Assert.InRange(parsed.Ranges!.Count, 300, 799);
        Assert.Equal(ranges[0], parsed.Ranges[0]);
        for (int i = 1; i < parsed.Ranges.Count; i++) Assert.True(parsed.Ranges[i].Largest + 1 < parsed.Ranges[i - 1].Smallest);
        byte[] tiny = QuicFrameParser.BuildBoundedAckFrame(ranges, 32);
        Assert.True(tiny.Length <= 32);
        var tinyRanges = Assert.IsType<QuicAckFrame>(Assert.Single(QuicFrameParser.Parse(tiny))).Ranges!;
        Assert.InRange(tinyRanges.Count, 1, parsed.Ranges.Count - 1);
        Assert.Equal(ranges[0], tinyRanges[0]);
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicFrameParser.BuildBoundedAckFrame(ranges, 31));
    }

    [Fact]
    public void CubicController_CapsWindowAndBacksOffOnRetransmissionTimeout()
    {
        var controller = new QuicCubicCongestionController();
        for (int i = 0; i < 50_000; i++)
        {
            controller.OnPacketSent(1200);
            controller.OnPacketAcked(1200, i);
        }
        Assert.Equal(QuicCubicCongestionController.MaximumCongestionWindow, controller.CongestionWindow);
        controller.OnTimeout(60_000);
        Assert.Equal(2400UL, controller.CongestionWindow);
        Assert.True(controller.SlowStartThreshold <= (ulong)(QuicCubicCongestionController.MaximumCongestionWindow * 0.7));
        Assert.True(controller.InRecovery);
    }

    [Fact]
    public void StreamSendBufferCompaction_PreservesAllBytesAcrossLargeMessages()
    {
        var expected = new byte[2 * 1024 * 1024 + 777];
        new Random(20261230).NextBytes(expected);
        var buffer = new List<byte>();
        int offset = 0, written = 0, read = 0, maxBuffered = 0;
        while (read < expected.Length)
        {
            int buffered = buffer.Count - offset;
            if (written < expected.Length && buffered < 1024 * 1024)
            {
                int append = Math.Min(Math.Min(1024 * 1024 - buffered, 65_536), expected.Length - written);
                buffer.AddRange(expected.AsSpan(written, append));
                written += append;
                buffered += append;
            }
            int take = Math.Min(1000, buffered);
            Assert.True(take > 0);
            Assert.True(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(buffer).Slice(offset, take).SequenceEqual(expected.AsSpan(read, take)));
            read += take;
            LookQuicStream.AdvanceWriteBufferCore(buffer, ref offset, take);
            maxBuffered = Math.Max(maxBuffered, buffer.Count);
        }
        Assert.Equal(expected.Length, written);
        Assert.True(maxBuffered <= 2112 * 1024);
        Assert.Empty(buffer);
        Assert.Equal(0, offset);
    }

    [Fact]
    public async Task DisposingBidirectionalStreams_ReclaimsStateAndIgnoresLateFrames()
    {
        using var server = new SyntheticQuicServer(StreamOptions with { InitialMaxStreamsBidi = 100 });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        var streams = new List<LookQuicStream>();
        for (int i = 0; i < 20; i++) streams.Add(await connection.OpenBidirectionalStreamAsync(cts.Token));
        Assert.Equal(20, connection.ActiveStreamCountForTests);
        foreach (LookQuicStream stream in streams) await stream.DisposeAsync();
        Assert.Equal(0, connection.ActiveStreamCountForTests);
        byte[] lateFrames = [.. QuicFrameParser.BuildStreamFrame(0, 0, false, new byte[64]), .. QuicFrameParser.BuildResetStreamFrame(0, 0, 64)];
        server.SendServerOneRttPacket(lateFrames);
        await Task.Delay(150, cts.Token);
        Assert.False(connection.IsClosed);
        Assert.Equal(0, connection.ActiveStreamCountForTests);
    }

    [Fact]
    public async Task DisposingHttp3Request_ReclaimsRequestStream()
    {
        using var server = new SyntheticQuicServer(StreamOptions with { Http3Mode = SyntheticHttp3Mode.Normal });
        using var cts = new CancellationTokenSource();
        cts.CancelAfter(TimeSpan.FromSeconds(15));
        var client = await LookHttp3Client.ConnectAsync(
            IPAddress.Loopback, server.Port, server.CreateClientOptions(), new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(10) }, cts.Token);
        try
        {
            // ConnectAsync returns once SETTINGS arrives, which can be before the server's QPACK
            // unidirectional streams (7 and 11) are registered. Wait for all three client-initiated
            // and three server-initiated H3 unidirectional streams before taking the idle baseline,
            // otherwise the baseline can grow later and a correctly reclaimed request stream can
            // never make the count equal the stale baseline.
            const int expectedIdleStreams = 6;
            cts.CancelAfter(TimeSpan.FromSeconds(15));
            await WaitUntilAsync(() => client.Connection.ActiveStreamCountForTests == expectedIdleStreams, cts.Token);
            int baseline = client.Connection.ActiveStreamCountForTests;
            Assert.Equal(expectedIdleStreams, baseline);
            cts.CancelAfter(TimeSpan.FromSeconds(15));
            LookHttp3Request request = await client.OpenRequestAsync("GET", "localhost", "/", cancellationToken: cts.Token);
            Assert.Equal(baseline + 1, client.Connection.ActiveStreamCountForTests);
            cts.CancelAfter(TimeSpan.FromSeconds(15));
            Assert.Equal(200, (await request.ResponseHeaders.WaitAsync(cts.Token)).StatusCode);
            byte[] buffer = new byte[16];
            while (await request.ReadDataAsync(buffer, cts.Token) > 0) { }
            cts.CancelAfter(TimeSpan.FromSeconds(15));
            await request.DisposeAsync();
            cts.CancelAfter(TimeSpan.FromSeconds(15));
            await WaitUntilAsync(() => client.Connection.ActiveStreamCountForTests == baseline, cts.Token);
            Assert.Equal(baseline, client.Connection.ActiveStreamCountForTests);
        }
        finally { await client.DisposeAsync(); }
        Assert.Equal(0, client.Connection.ActiveStreamCountForTests);
    }

    [Fact]
    public async Task RetiredStreamLateFrames_AreCountedInConnectionFlowControlAndEmitMaxData()
    {
        using var server = new SyntheticQuicServer(StreamOptions with { InitialMaxStreamsBidi = 100 });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        byte[] hello = Encoding.ASCII.GetBytes("hello");
        server.SendServerStreamData(0, 0, false, hello);
        byte[] buffer = new byte[16];
        int read = 0;
        while (read < hello.Length)
        {
            int count = await stream.ReadAsync(buffer.AsMemory(0, hello.Length - read), cts.Token);
            Assert.True(count > 0);
            read += count;
        }
        Assert.Equal(5UL, connection.LocalConnectionConsumedBytesForTests);
        await stream.DisposeAsync();
        Assert.Equal(0, connection.ActiveStreamCountForTests);
        Assert.Equal(1, connection.RetiredReceiveStateCountForTests);
        const int lateBytes = 4_000_000;
        ulong expected = 5UL + (ulong)lateBytes;
        // The synthetic server sends UDP without retransmission. A single 4 MB burst can overflow
        // a small OS receive queue (for example when Linux clamps SO_RCVBUF) and silently drop
        // the final datagram, leaving the highest-offset wait stuck forever. Send small batches and
        // wait for each batch to be accounted before sending the next; a batch is only ~29 KB, well
        // below even a clamped socket receive queue, so this exercises flow control deterministically.
        byte[] lateData = new byte[lateBytes];
        const int packetsPerBatch = 32;
        const int streamChunkBytes = 900; // matches SyntheticQuicServer.SendServerStreamData
        const int batchBytes = packetsPerBatch * streamChunkBytes;
        for (int sent = 0; sent < lateBytes;)
        {
            int take = Math.Min(batchBytes, lateBytes - sent);
            server.SendServerStreamData(0, 5UL + (ulong)sent, false, lateData.AsSpan(sent, take).ToArray());
            sent += take;
            ulong batchEnd = 5UL + (ulong)sent;
            await WaitUntilAsync(() => connection.IsClosed || connection.LocalConnectionHighestReceivedForTests >= batchEnd, cts.Token);
            Assert.False(connection.IsClosed, "Connection closed while accounting late retired-stream data.");
        }
        Assert.Equal(expected, connection.LocalConnectionHighestReceivedForTests);
        Assert.Equal(expected, connection.LocalConnectionConsumedBytesForTests);
        ulong maxData = (ulong)U2LookSpec.InitialMaxData;
        Assert.InRange(connection.LocalConnectionFlowLimitForTests, expected + maxData - maxData / 4, expected + maxData);
        Assert.Equal(0, connection.ActiveStreamCountForTests);
        Assert.Equal(1, connection.RetiredReceiveStateCountForTests);
        ulong finalSize = expected + 10;
        server.SendServerOneRttPacket(QuicFrameParser.BuildResetStreamFrame(0, 7, finalSize));
        await WaitUntilAsync(() => connection.LocalConnectionHighestReceivedForTests == finalSize, cts.Token);
        Assert.Equal(finalSize, connection.LocalConnectionConsumedBytesForTests);
        Assert.Equal(0, connection.RetiredReceiveStateCountForTests);
        Assert.Equal(0, connection.ActiveStreamCountForTests);
        Assert.False(connection.IsClosed);
    }

    [Fact]
    public async Task StoppedActiveStream_LateStreamDataIsAccountedInsteadOfDropped()
    {
        using var server = new SyntheticQuicServer(StreamOptions with { InitialMaxStreamsBidi = 100 });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        byte[] hello = Encoding.ASCII.GetBytes("hello");
        server.SendServerStreamData(0, 0, false, hello);
        byte[] buffer = new byte[16];
        int read = 0;
        while (read < hello.Length)
        {
            int count = await stream.ReadAsync(buffer.AsMemory(0, hello.Length - read), cts.Token);
            Assert.True(count > 0);
            read += count;
        }
        stream.Abort(0x010c);
        server.SendServerStreamData(0, 5, true, new byte[128]);
        await WaitUntilAsync(() => connection.LocalConnectionHighestReceivedForTests == 133UL && connection.LocalConnectionConsumedBytesForTests == 133UL, cts.Token);
        Assert.Equal(1, connection.ActiveStreamCountForTests);
        Assert.Equal(0, connection.RetiredReceiveStateCountForTests);
        await stream.DisposeAsync();
        Assert.Equal(0, connection.ActiveStreamCountForTests);
        Assert.Equal(133UL, connection.LocalConnectionConsumedBytesForTests);
        Assert.Equal(0, connection.RetiredReceiveStateCountForTests);
        Assert.False(connection.IsClosed);
    }

    [Fact]
    public async Task RetiredReceiveStates_AreBoundedAndClearedOnConnectionClose()
    {
        using var server = new SyntheticQuicServer(StreamOptions with { InitialMaxStreamsBidi = 4096 });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        int cap = connection.RetiredReceiveStateLimitForTests;
        for (int i = 0; i < cap + 16; i++)
        {
            LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
            await stream.DisposeAsync();
        }
        Assert.Equal(cap, connection.RetiredReceiveStateCountForTests);
        Assert.Equal(0, connection.ActiveStreamCountForTests);
        await connection.CloseAsync();
        Assert.Equal(0, connection.RetiredReceiveStateCountForTests);
    }

    private static byte[] BuildDatagramFrame(byte[] payload)
    {
        byte[] length = QuicVarInt.Encode((ulong)payload.Length);
        byte[] frame = new byte[1 + length.Length + payload.Length];
        frame[0] = 0x31;
        length.CopyTo(frame, 1);
        payload.CopyTo(frame, 1 + length.Length);
        return frame;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, CancellationToken cancellationToken)
    {
        while (!condition()) await Task.Delay(10, cancellationToken);
    }
}
