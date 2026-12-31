using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using TsubasaSharp.QuicLook;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook.Tests;

public sealed class M5RegressionTests
{
    private static SyntheticServerOptions StreamOptions => new(
        InitialMaxStreamsBidi: 10,
        InitialMaxStreamsUni: 3,
        InitialMaxData: 1_048_576,
        InitialMaxStreamDataBidiRemote: 65_536,
        InitialMaxStreamDataUni: 65_536);

    [Fact]
    public async Task PeerMaxUdpPayloadSize_ClampsPostHandshakeDatagrams()
    {
        using var server = new SyntheticQuicServer(StreamOptions with { MaxUdpPayloadSize = 1200 });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), new LookQuicConnectionOptions { RecordTrace = true }, cts.Token);
        Assert.Equal(1200UL, connection.ServerTransportParameters.MaxUdpPayloadSize);
        Assert.Equal(1200, connection.EffectiveMaxUdpPayloadSizeForTests);
        await using LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        await stream.WriteAsync(new byte[5000], cts.Token);
        byte[][] datagrams = ClientShortHeaderDatagrams(connection);
        Assert.NotEmpty(datagrams);
        Assert.All(datagrams, d => Assert.True(d.Length <= 1200, "Post-handshake datagram was " + d.Length + " bytes although peer max_udp_payload_size is 1200."));
        Assert.Contains(datagrams, d => d.Length >= 1000);
    }

    [Fact]
    public async Task ExplicitClientMaxUdpPayloadSize_ClampsPostHandshakeDatagrams()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(),
            new LookQuicConnectionOptions { RecordTrace = true, MaxUdpPayloadSize = 1200 }, cts.Token);
        Assert.Equal(1200, connection.EffectiveMaxUdpPayloadSizeForTests);
        await using LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        await stream.WriteAsync(new byte[4000], cts.Token);
        byte[][] datagrams = ClientShortHeaderDatagrams(connection);
        Assert.NotEmpty(datagrams);
        Assert.All(datagrams, d => Assert.True(d.Length <= 1200, "Post-handshake datagram was " + d.Length + " bytes although the client option is 1200."));
    }

    [Fact]
    public async Task DefaultMaxUdpPayloadSize_Uses1472WhenPeerAllowsIt()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), new LookQuicConnectionOptions { RecordTrace = true }, cts.Token);
        Assert.Equal(1472, connection.EffectiveMaxUdpPayloadSizeForTests);
        await using LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        await stream.WriteAsync(new byte[5000], cts.Token);
        byte[][] datagrams = ClientShortHeaderDatagrams(connection);
        Assert.NotEmpty(datagrams);
        Assert.All(datagrams, d => Assert.True(d.Length <= 1472, "Post-handshake datagram was " + d.Length + " bytes although the effective limit is 1472."));
        Assert.Contains(datagrams, d => d.Length > 1200);
    }

    [Fact]
    public async Task ImmediateClose_AfterWrite_FlushesStreamBeforeConnectionClose()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        for (int iteration = 0; iteration < 40; iteration++)
        {
            // This test deliberately opens 40 fresh handshakes in a loop. Do not let the
            // synthetic server's short receive timeout turn CI scheduling jitter into a
            // silent incomplete server handshake; the client still has a bounded timeout.
            using var server = new SyntheticQuicServer(StreamOptions with { ReceiveTimeoutMs = 0 });
            using var proxy = new CapturingUdpProxy(server.Port);
            LookQuicConnection connection;
            try
            {
                connection = await LookQuicConnection.ConnectAsync(
                    "127.0.0.1", proxy.Port, server.CreateClientOptions(),
                    new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(30) },
                    cancellationToken: cts.Token);
            }
            catch (Exception exception)
            {
                throw new InvalidOperationException(
                    $"Iteration {iteration}: QUIC handshake failed before close-ordering checks. Client error: {exception.Message} Server state: {DescribeServerCompletion(server)}", exception);
            }
            try
            {
                LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
                proxy.ResetCapture();
                await stream.WriteAsync(new byte[1400], cts.Token);
                await connection.CloseAsync(0x100, "probe-close");
                List<string> events = [];
                await WaitUntilAsync(() =>
                {
                    events = DecodeProxyEvents(proxy, server);
                    return events.Contains("close");
                }, cts.Token);
                Assert.True(events.SequenceEqual(["stream", "close"]),
                    "Iteration " + iteration + " on-wire c2s application events were [" + string.Join(", ", events) + "].");
                byte[][] captured = proxy.ClientDatagrams.ToArray();
                Assert.True(captured.Any(d => d.Length == 1430),
                    $"Iteration {iteration}: expected a 1430-byte stream datagram; captured lengths=[{string.Join(", ", captured.Select(d => d.Length))}].");
                Assert.True(captured.Length > 0 && captured[^1].Length == 41,
                    $"Iteration {iteration}: expected the 41-byte CONNECTION_CLOSE datagram last; captured lengths=[{string.Join(", ", captured.Select(d => d.Length))}].");
            }
            finally
            {
                await connection.DisposeAsync();
            }
        }
    }

    private static string DescribeServerCompletion(SyntheticQuicServer server)
    {
        Task<SyntheticServerOutcome> completion = server.Completion;
        if (completion.IsCompletedSuccessfully)
        {
            SyntheticServerOutcome outcome = completion.Result;
            return $"completed (clientHello={outcome.ClientHelloLength}, initialAck={outcome.ClientInitialAckReceived}, finishedValid={outcome.ClientFinishedValid}, handshakeDoneSent={outcome.HandshakeDoneSent})";
        }
        if (completion.IsFaulted) return "faulted: " + completion.Exception?.GetBaseException().Message;
        return completion.Status.ToString();
    }

    [Fact]
    public async Task FastApplicationPath_StreamAndPingInOnePacket()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        byte[] frames = [.. QuicFrameParser.BuildStreamFrame(0, 0, false, Encoding.ASCII.GetBytes("hello")),
                         .. QuicFrameParser.BuildStreamFrame(0, 5, true, Encoding.ASCII.GetBytes(" world")),
                         0x01, 0x00, 0x00];
        server.SendServerOneRttPacket(frames);
        byte[] buffer = new byte[16];
        int read = 0;
        while (read < 11)
        {
            int count = await stream.ReadAsync(buffer.AsMemory(read, 11 - read), cts.Token);
            Assert.True(count > 0);
            read += count;
        }
        Assert.Equal("hello world", Encoding.ASCII.GetString(buffer, 0, 11));
        Assert.Equal(0, await stream.ReadAsync(buffer, cts.Token));
        Assert.False(connection.IsClosed);
    }

    [Fact]
    public async Task ApplicationPacket_FallsBackToFullParserForUnsupportedFrame()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        byte[] frames = [.. QuicFrameParser.BuildMaxDataFrame(2_000_000),
                         .. QuicFrameParser.BuildStreamFrame(0, 0, true, Encoding.ASCII.GetBytes("fallback"))];
        server.SendServerOneRttPacket(frames);
        byte[] buffer = new byte[16];
        int read = 0;
        while (read < 8)
        {
            int count = await stream.ReadAsync(buffer.AsMemory(read, 8 - read), cts.Token);
            Assert.True(count > 0);
            read += count;
        }
        Assert.Equal("fallback", Encoding.ASCII.GetString(buffer, 0, 8));
        Assert.Equal(2_000_000UL, connection.PeerMaxDataForTests);
        Assert.False(connection.IsClosed);
    }

    [Fact]
    public void StreamChunk_ReturnData_IsIdempotent()
    {
        byte[] data = ArrayPool<byte>.Shared.Rent(64);
        var chunk = new LookQuicStream.StreamChunk
        {
            Stream = null!,
            Offset = 0,
            Data = data,
            Length = 32,
            Fin = false,
            Pooled = true,
        };
        chunk.ReturnData();
        Assert.True(chunk.ReturnedForTests);
        chunk.ReturnData();
        Assert.True(chunk.ReturnedForTests);
    }

    [Fact]
    public void CubicController_TimeoutFloorTracksConfiguredMaximumDatagramSize()
    {
        var controller = new QuicCubicCongestionController(1472);
        controller.OnTimeout(1000);
        Assert.Equal(2944UL, controller.CongestionWindow);
        Assert.True(controller.CanSend(1472));
        var defaultController = new QuicCubicCongestionController();
        defaultController.OnTimeout(1000);
        Assert.Equal(2400UL, defaultController.CongestionWindow);
    }

    [Fact]
    public async Task Http3FatalErrorWhileRequestIsOpening_FailsReturnedRequest()
    {
        using var server = new SyntheticQuicServer(StreamOptions with { Http3Mode = SyntheticHttp3Mode.CloseQpackEncoderStream });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookHttp3Client client = await LookHttp3Client.ConnectAsync(
            IPAddress.Loopback, server.Port, server.CreateClientOptions(),
            new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(10) }, cts.Token);
        // Let the synthetic server's critical-stream close become a fatal client error after
        // the HEADERS frame has been written but before OpenRequestAsync returns to the caller.
        client.AfterRequestHeadersWrittenForTests = async ct =>
        {
            while (client.FatalError is null) await Task.Delay(5, ct);
        };
        await using LookHttp3Request request = await client.OpenRequestAsync("GET", "localhost", "/", cancellationToken: cts.Token);
        Http3Exception error = await Assert.ThrowsAsync<Http3Exception>(() => request.ResponseHeaders.WaitAsync(cts.Token));
        Assert.Equal(Http3ErrorCode.ClosedCriticalStream, error.ErrorCode);
        Assert.IsType<Http3Exception>(client.FatalError);
        Assert.Equal(Http3ErrorCode.ClosedCriticalStream, ((Http3Exception)client.FatalError!).ErrorCode);
        Assert.True(client.Connection.IsClosed);
    }

    private static byte[][] ClientShortHeaderDatagrams(LookQuicConnection connection) =>
        connection.GetTrace()
            .Where(d => d.Direction == "c2s")
            .Select(d => d.ToBytes())
            .Where(d => d.Length > 0 && (d[0] & 0x80) == 0)
            .ToArray();

    private static List<string> DecodeProxyEvents(CapturingUdpProxy proxy, SyntheticQuicServer server)
    {
        var keys = server.StoredClientApplicationKeysForTests;
        var suite = server.StoredSuiteForTests;
        var events = new List<string>();
        if (keys is null || suite is null) return events;
        long largest = -1;
        foreach (byte[] datagram in proxy.ClientDatagrams.ToArray())
        {
            if (datagram.Length == 0 || (datagram[0] & 0x80) != 0) continue;
            try
            {
                QuicDecryptedShortHeaderPacket packet = QuicPacketProtection.UnprotectShortHeader(datagram, 8, keys, suite, largest);
                largest = Math.Max(largest, (long)packet.PacketNumber);
                foreach (QuicFrame frame in QuicFrameParser.Parse(packet.Plaintext))
                {
                    if (frame is QuicStreamFrame sf && sf.StreamId == 0 && sf.Data.Length == 1400) events.Add("stream");
                    else if (frame is QuicConnectionCloseFrame close && close.IsApplication && close.ErrorCode == 0x100) events.Add("close");
                }
            }
            catch (Exception)
            {
                events.Add("undecryptable");
            }
        }
        return events;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, CancellationToken cancellationToken)
    {
        while (!condition()) await Task.Delay(5, cancellationToken);
    }

    private sealed class CapturingUdpProxy : IDisposable
    {
        private readonly Socket _socket;
        private readonly IPEndPoint _server;
        private readonly Task _loop;
        private volatile bool _disposed;

        internal int Port { get; }
        internal ConcurrentQueue<byte[]> ClientDatagrams { get; } = new();

        internal CapturingUdpProxy(int serverPort)
        {
            _server = new IPEndPoint(IPAddress.Loopback, serverPort);
            _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            _socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            _socket.ReceiveTimeout = 100;
            Port = ((IPEndPoint)_socket.LocalEndPoint!).Port;
            _loop = Task.Run(Loop);
        }

        internal void ResetCapture()
        {
            while (ClientDatagrams.TryDequeue(out _)) { }
        }

        private void Loop()
        {
            byte[] buffer = new byte[65535];
            IPEndPoint? client = null;
            while (!_disposed)
            {
                EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                int received;
                try { received = _socket.ReceiveFrom(buffer, ref remote); }
                catch (SocketException ex) when (ex.SocketErrorCode is SocketError.TimedOut or SocketError.Interrupted or SocketError.WouldBlock) { continue; }
                catch (ObjectDisposedException) { break; }
                catch (SocketException) { break; }
                byte[] datagram = buffer.AsSpan(0, received).ToArray();
                var endpoint = (IPEndPoint)remote;
                if (endpoint.Port == _server.Port)
                {
                    if (client is not null)
                    {
                        try { _socket.SendTo(datagram, client); } catch (Exception) { }
                    }
                }
                else
                {
                    client = new IPEndPoint(endpoint.Address, endpoint.Port);
                    ClientDatagrams.Enqueue(datagram);
                    try { _socket.SendTo(datagram, _server); } catch (Exception) { }
                }
            }
        }

        public void Dispose()
        {
            _disposed = true;
            try { _socket.Dispose(); } catch (Exception) { }
            try { _loop.Wait(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        }
    }
}
