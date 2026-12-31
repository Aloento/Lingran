using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using ClientHostType = TsubasaSharp.ClientHost.ClientHost;

namespace TsubasaSharp.QuicStreams.Tests;

[Collection(QuicStreamCollection.Name)]
public sealed class ThinQuicUdpLoopbackTests
{
    private static QuicStreamUdpOptions FastUdp() => new()
    {
        OpenTimeout = TimeSpan.FromSeconds(2),
        AuthorizationTimeout = TimeSpan.FromSeconds(2),
        ConnectTimeout = TimeSpan.FromSeconds(2),
        IdleTimeout = TimeSpan.FromSeconds(5),
        MaxFlowLifetime = TimeSpan.FromSeconds(30),
        CleanupTimeout = TimeSpan.FromSeconds(2),
    };

    private static UdpExitRequest LoopbackRequest(int port = 5353) => new(IPAddress.Loopback, port);

    private static async Task<QuicStreamClientStatistics> WaitForClientDatagramStatisticsAsync(
        QuicStreamExitSession session, long received)
    {
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => session.Statistics.DatagramsReceived == received,
            TimeSpan.FromSeconds(5)),
            $"Timed out waiting for client DatagramsReceived={received}.");
        return session.Statistics;
    }

    private static async Task<QuicStreamServerStatistics> WaitForServerDatagramStatisticsAsync(
        ThinServerHarness harness, long received)
    {
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.DatagramsReceived == received,
            TimeSpan.FromSeconds(5)),
            $"Timed out waiting for server DatagramsReceived={received}.");
        return harness.Server.Statistics;
    }

    private static readonly IPAddress SocksDestination = IPAddress.Parse("203.0.113.10");

    private static TestUdpExitConnector EchoConnector(ConcurrentQueue<ScriptedUdpExitConnection> created)
    {
        var connector = new TestUdpExitConnector();
        connector.DefaultHandler = (_, _) =>
        {
            var connection = new ScriptedUdpExitConnection(echo: true);
            created.Enqueue(connection);
            return ValueTask.FromResult<IUdpExitConnection>(connection);
        };
        return connector;
    }

    private static async Task<(MsQuicStream Stream, uint FlowId, UdpExitStatus Status)> OpenRawUdpFlowAsync(
        RawThinClient client,
        UdpExitRequest request,
        CancellationToken cancellationToken,
        bool completeWrites = false)
    {
        MsQuicStream stream = await client.OpenBidiAsync(cancellationToken);
        try
        {
            await stream.WriteAsync(QuicStreamDatagramProtocol.EncodeControlOpen(request), completeWrites: false, cancellationToken);
            if (completeWrites) stream.CompleteWrites();
            byte[] response = await RawIo.ReadExactlyAsync(stream, UdpExitProtocol.StatusMessageLength, cancellationToken);
            Assert.True(UdpExitProtocol.TryDecodeServerMessage(response, out UdpExitServerMessage? message, out _));
            UdpExitStatus status = Assert.IsType<UdpExitServerMessage.StatusMessage>(message).Status;
            return (stream, checked((uint)stream.Id), status);
        }
        catch
        {
            try { await stream.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)); } catch (Exception) { }
            throw;
        }
    }

    private static Task SendRawDatagramAsync(RawThinClient client, uint flowId, byte[] payload, CancellationToken cancellationToken = default) =>
        client.Connection.SendDatagramAsync(QuicStreamDatagramProtocol.EncodeDatagram(flowId, payload), cancellationToken);

    private static async Task<(uint FlowId, byte[] Payload)> ReceiveDecodedDatagramAsync(RawThinClient client, CancellationToken cancellationToken)
    {
        byte[] datagram = await client.Connection.ReceiveDatagramAsync(cancellationToken);
        Assert.True(QuicStreamDatagramProtocol.TryDecodeDatagram(datagram, out uint flowId, out int offset), "Received a DATAGRAM with an invalid header.");
        return (flowId, datagram.AsSpan(offset).ToArray());
    }

    private static byte[] BuildSocks5UdpPacket(IPAddress address, int port, byte[] payload)
    {
        byte[] addressBytes = address.GetAddressBytes();
        byte[] packet = new byte[3 + 1 + addressBytes.Length + 2 + payload.Length];
        packet[3] = (byte)(address.AddressFamily == AddressFamily.InterNetwork ? 1 : 4);
        addressBytes.CopyTo(packet, 4);
        int portOffset = 4 + addressBytes.Length;
        packet[portOffset] = (byte)(port >> 8);
        packet[portOffset + 1] = (byte)port;
        payload.CopyTo(packet, portOffset + 2);
        return packet;
    }

    private static async Task<IPEndPoint> ReadSocks5ReplyAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        byte[] head = new byte[4];
        await stream.ReadExactlyAsync(head, cancellationToken);
        Assert.Equal((byte)5, head[0]);
        Assert.Equal((byte)0, head[1]);
        Assert.Equal((byte)0, head[2]);
        int addressLength = head[3] switch
        {
            1 => 4,
            4 => 16,
            _ => throw new Xunit.Sdk.XunitException("Unexpected SOCKS5 reply ATYP: " + head[3]),
        };
        byte[] rest = new byte[addressLength + 2];
        await stream.ReadExactlyAsync(rest, cancellationToken);
        int port = (rest[addressLength] << 8) | rest[addressLength + 1];
        return new IPEndPoint(new IPAddress(rest.AsSpan(0, addressLength)), port);
    }

    [ThinQuicFact]
    public async Task Udp_echo_roundtrips_over_tagged_control_stream_and_sibling_datagrams()
    {
        var connection = new ScriptedUdpExitConnection(echo: true);
        var connector = new TestUdpExitConnector
        {
            DefaultHandler = (_, _) => ValueTask.FromResult<IUdpExitConnection>(connection),
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = FastUdp() },
            udpConnector: connector);
        var options = harness.ClientOptions(enableDatagrams: true, udpOptions: FastUdp());
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: options);
        await session.StartAsync();
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        Assert.True(session.IsUdpEnabled);

        await using IEntryUdpFlow flow = await session.OpenUdpExitAsync(LoopbackRequest());
        UdpExitAuthorizationContext context = Assert.Single(harness.UdpAuthorizer.Contexts);
        Assert.Equal(4u, context.FlowId);
        Assert.Equal(IPAddress.Loopback, context.Request.DestinationAddress);
        Assert.Equal(5353, context.Request.DestinationPort);
        Assert.Equal(1, harness.UdpConnector.Calls);

        byte[] payload = ThinQuicTestData.Payload(257);
        await flow.SendAsync(payload);
        EntryDatagram? reply = await flow.ReceiveAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.NotNull(reply);
        Assert.Equal(payload, reply!.Value.Payload.ToArray());
        QuicStreamClientStatistics clientStats = await WaitForClientDatagramStatisticsAsync(session, 1);
        Assert.Equal(1, clientStats.DatagramsReceived);
        Assert.Equal(0, clientStats.DatagramIngressDropped);
        Assert.Equal(0, clientStats.DatagramQueueDropped);

        byte[] sent = await connection.SentReader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(payload, sent);

        await flow.SendAsync(ReadOnlyMemory<byte>.Empty);
        EntryDatagram? empty = await flow.ReceiveAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.NotNull(empty);
        Assert.Empty(empty!.Value.Payload.ToArray());
        clientStats = await WaitForClientDatagramStatisticsAsync(session, 2);
        Assert.Equal(2, clientStats.DatagramsReceived);
        Assert.Equal(0, clientStats.DatagramIngressDropped);
        Assert.Equal(0, clientStats.DatagramQueueDropped);

        await flow.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => connection.IsDisposed, TimeSpan.FromSeconds(5)));
        Assert.Equal(ClientRuntimeState.Connected, session.State);
    }

    [ThinQuicFact]
    public async Task Udp_open_fails_closed_without_datagram_negotiation_on_client_or_server()
    {
        // Server offers DATAGRAM, client does not opt in: local Unavailable with no control stream or authorizer call.
        var created = new ConcurrentQueue<ScriptedUdpExitConnection>();
        var connector = new TestUdpExitConnector();
        connector.DefaultHandler = (_, _) =>
        {
            var c = new ScriptedUdpExitConnection(echo: true);
            created.Enqueue(c);
            return ValueTask.FromResult<IUdpExitConnection>(c);
        };
        await using (ThinServerHarness enabledServer = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = FastUdp() }, udpConnector: connector))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var clientOptions = enabledServer.ClientOptions(enableDatagrams: false);
            await using QuicStreamExitSession session = enabledServer.CreateSession(enabledServer.Token, options: clientOptions);
            await session.StartAsync(timeout.Token);
            Assert.Equal(ClientRuntimeState.Connected, session.State);
            Assert.False(session.IsUdpEnabled);
            EntryFlowDispatchException failure = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await session.OpenUdpExitAsync(LoopbackRequest(), timeout.Token));
            Assert.Equal(EntryFlowFailure.Unavailable, failure.Failure);
            Assert.Equal(0, enabledServer.UdpAuthorizer.Calls);
            Assert.Equal(0, enabledServer.UdpConnector.Calls);
            Assert.Equal(0, enabledServer.Server.Statistics.AcceptedFlows);
            Assert.Empty(created);
        }

        // Client opts in, server does not enable DATAGRAM: peer negotiation fails closed as Unavailable, no control stream.
        await using (ThinServerHarness disabledServer = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = false, UdpOptions = FastUdp() }))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var clientOptions = disabledServer.ClientOptions(enableDatagrams: true, udpOptions: FastUdp());
            await using QuicStreamExitSession session = disabledServer.CreateSession(disabledServer.Token, options: clientOptions);
            await session.StartAsync(timeout.Token);
            Assert.Equal(ClientRuntimeState.Connected, session.State);
            Assert.True(session.IsUdpEnabled);
            EntryFlowDispatchException failure = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await session.OpenUdpExitAsync(LoopbackRequest(), timeout.Token));
            Assert.Equal(EntryFlowFailure.Unavailable, failure.Failure);
            Assert.Equal(0, disabledServer.UdpAuthorizer.Calls);
            Assert.Equal(0, disabledServer.UdpConnector.Calls);
            Assert.Equal(0, disabledServer.Server.Statistics.AcceptedFlows);
            Assert.Equal(ClientRuntimeState.Connected, session.State);
        }

        // Raw peer without DATAGRAM negotiation sending a valid tagged UDP open gets InvalidRequest + FIN, no association.
        await using (ThinServerHarness server = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = FastUdp() }))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await using RawThinClient raw = await server.ConnectRawAsync(enableDatagrams: false, cancellationToken: timeout.Token);
            await using MsQuicStream admission = await raw.AdmitAsync(server.Token, timeout.Token);
            (MsQuicStream control, uint _, UdpExitStatus status) = await OpenRawUdpFlowAsync(
                raw, LoopbackRequest(), timeout.Token, completeWrites: true);
            using (control)
            {
                Assert.Equal(UdpExitStatus.InvalidRequest, status);
                Assert.Empty(await RawIo.ReadToEndAsync(control, timeout.Token));
            }
            Assert.Equal(0, server.UdpAuthorizer.Calls);
            Assert.Equal(0, server.UdpConnector.Calls);
            Assert.Equal(0, server.Server.Statistics.AcceptedFlows);
            Assert.False(raw.Connection.Closed.IsCompleted);
        }
    }

    [ThinQuicFact]
    public async Task Udp_open_maps_denied_connect_failure_and_timeouts()
    {
        await using (ThinServerHarness deniedServer = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = FastUdp() }))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var options = deniedServer.ClientOptions(enableDatagrams: true, udpOptions: FastUdp());
            await using QuicStreamExitSession session = deniedServer.CreateSession(deniedServer.Token, options: options);
            await session.StartAsync(timeout.Token);

            deniedServer.UdpAuthorizer.Handler = static (_, _) => ValueTask.FromResult(false);
            EntryFlowDispatchException denied = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await session.OpenUdpExitAsync(LoopbackRequest(), timeout.Token));
            Assert.Equal(EntryFlowFailure.Denied, denied.Failure);
            Assert.Equal(0, deniedServer.UdpConnector.Calls);

            deniedServer.UdpAuthorizer.Handler = static (_, _) => throw new InvalidOperationException("authorizer failed");
            EntryFlowDispatchException thrown = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await session.OpenUdpExitAsync(LoopbackRequest(), timeout.Token));
            Assert.Equal(EntryFlowFailure.Denied, thrown.Failure);
            Assert.Equal(0, deniedServer.UdpConnector.Calls);

            deniedServer.UdpAuthorizer.Handler = static (_, _) => ValueTask.FromResult(true);
            deniedServer.UdpConnector.Handler = static (_, _) => throw new SocketException((int)SocketError.ConnectionRefused);
            EntryFlowDispatchException connectFailed = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await session.OpenUdpExitAsync(LoopbackRequest(), timeout.Token));
            Assert.Equal(EntryFlowFailure.Unavailable, connectFailed.Failure);
            Assert.Equal(0, deniedServer.Server.Statistics.ActiveFlows);
            Assert.Equal(ClientRuntimeState.Connected, session.State);
        }

        var slowOptions = FastUdp() with { ConnectTimeout = TimeSpan.FromMilliseconds(150), AuthorizationTimeout = TimeSpan.FromMilliseconds(150) };
        await using (ThinServerHarness timeoutServer = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = slowOptions }))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var options = timeoutServer.ClientOptions(enableDatagrams: true, udpOptions: FastUdp());
            await using QuicStreamExitSession session = timeoutServer.CreateSession(timeoutServer.Token, options: options);
            await session.StartAsync(timeout.Token);

            timeoutServer.UdpAuthorizer.Handler = async (_, ct) =>
            {
                await Task.Delay(TimeSpan.FromSeconds(5), ct);
                return true;
            };
            EntryFlowDispatchException authorizationTimeout = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await session.OpenUdpExitAsync(LoopbackRequest(), timeout.Token));
            Assert.Equal(EntryFlowFailure.Denied, authorizationTimeout.Failure);
            Assert.Equal(0, timeoutServer.UdpConnector.Calls);

            timeoutServer.UdpAuthorizer.Handler = static (_, ct) => { ct.ThrowIfCancellationRequested(); return ValueTask.FromResult(true); };
            timeoutServer.UdpConnector.Handler = async (_, ct) =>
            {
                await Task.Delay(TimeSpan.FromSeconds(5), ct);
                return new ScriptedUdpExitConnection(echo: true);
            };
            EntryFlowDispatchException connectTimeout = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await session.OpenUdpExitAsync(LoopbackRequest(), timeout.Token));
            Assert.Equal(EntryFlowFailure.Timeout, connectTimeout.Failure);
            Assert.Equal(0, timeoutServer.Server.Statistics.ActiveFlows);
            Assert.Equal(ClientRuntimeState.Connected, session.State);
        }
    }

    [ThinQuicFact]
    public async Task Udp_associations_share_per_connection_flow_cap_with_tcp_and_release_on_close()
    {
        var created = new ConcurrentQueue<ScriptedUdpExitConnection>();
        TestUdpExitConnector udpConnector = EchoConnector(created);
        var spec = new ThinServerSpec
        {
            EnableDatagrams = true,
            UdpOptions = FastUdp(),
            MaxConcurrentFlowsPerConnection = 1,
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(spec, udpConnector: udpConnector);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var options = harness.ClientOptions(enableDatagrams: true, udpOptions: FastUdp());
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: options);
        await session.StartAsync(timeout.Token);

        IEntryUdpFlow first = await session.OpenUdpExitAsync(LoopbackRequest(), timeout.Token);
        Assert.Equal(1, udpConnector.Calls);
        Assert.Equal(1, harness.Server.Statistics.ActiveFlows);

        EntryFlowDispatchException secondUdp = await Assert.ThrowsAsync<EntryFlowDispatchException>(
            async () => await session.OpenUdpExitAsync(LoopbackRequest(5354), timeout.Token));
        Assert.Equal(EntryFlowFailure.Unavailable, secondUdp.Failure);
        Assert.Equal(1, udpConnector.Calls);
        Assert.Equal(1, harness.Server.Statistics.RefusedFlows);

        EntryFlowDispatchException tcp = await Assert.ThrowsAsync<EntryFlowDispatchException>(
            async () => await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 443), timeout.Token));
        Assert.Equal(EntryFlowFailure.Unavailable, tcp.Failure);
        Assert.Equal(0, harness.Connector.Calls);
        Assert.Equal(2, harness.Server.Statistics.RefusedFlows);

        await first.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
        Assert.Equal(1, harness.Server.Statistics.CompletedFlows);

        await using IEntryTcpFlow tcpFlow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 443), timeout.Token);
        Assert.Equal(1, harness.Connector.Calls);
        Assert.Equal(1, harness.Server.Statistics.ActiveFlows);
        await tcpFlow.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
    }

    [ThinQuicFact]
    public async Task Raw_datagrams_before_admission_or_open_unknown_flows_and_malformed_headers_are_dropped()
    {
        var created = new ConcurrentQueue<ScriptedUdpExitConnection>();
        TestUdpExitConnector connector = EchoConnector(created);
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = FastUdp() },
            udpConnector: connector);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        CancellationToken ct = timeout.Token;
        await using RawThinClient raw = await harness.ConnectRawAsync(enableDatagrams: true, cancellationToken: ct);

        // DATAGRAM before admission must be drained/discarded, never queued or relayed.
        await SendRawDatagramAsync(raw, 4, "pre-admission"u8.ToArray(), ct);
        await Task.Delay(100, ct);
        await using MsQuicStream admission = await raw.AdmitAsync(harness.Token, ct);
        Assert.Equal(0, harness.UdpAuthorizer.Calls);
        Assert.Equal(0, connector.Calls);
        Assert.Equal(0, harness.Server.Statistics.ActiveFlows);

        // A flow id with no successfully established association is dropped too.
        await SendRawDatagramAsync(raw, 4, "before-open"u8.ToArray(), ct);
        await Task.Delay(100, ct);
        Assert.Equal(0, connector.Calls);
        Assert.Equal(0, harness.Server.Statistics.ActiveFlows);

        (MsQuicStream control, uint flowId, UdpExitStatus status) = await OpenRawUdpFlowAsync(raw, LoopbackRequest(5555), ct);
        using (control)
        {
            Assert.Equal(UdpExitStatus.Success, status);
            Assert.Equal(1, connector.Calls);
            ScriptedUdpExitConnection connection = Assert.Single(created);
            Assert.Equal(0, connection.ReceivedCount);

            byte[] payload = ThinQuicTestData.Payload(120);
            await SendRawDatagramAsync(raw, flowId, payload, ct);
            (uint echoedFlowId, byte[] echoedPayload) = await ReceiveDecodedDatagramAsync(raw, ct);
            Assert.Equal(flowId, echoedFlowId);
            Assert.Equal(payload, echoedPayload);
            Assert.Equal(1, connection.ReceivedCount);

            // Malformed headers, unknown flow ids, and short frames are dropped silently.
            byte[] invalidVersion = QuicStreamDatagramProtocol.EncodeDatagram(flowId, "bad-version"u8.ToArray());
            invalidVersion[4] = 2;
            await raw.Connection.SendDatagramAsync(invalidVersion, ct);
            byte[] invalidKind = QuicStreamDatagramProtocol.EncodeDatagram(flowId, "bad-kind"u8.ToArray());
            invalidKind[5] = 3;
            await raw.Connection.SendDatagramAsync(invalidKind, ct);
            await raw.Connection.SendDatagramAsync(new byte[] { 0, 0, 0, (byte)flowId }, ct);
            await raw.Connection.SendDatagramAsync(ReadOnlyMemory<byte>.Empty, ct);
            await SendRawDatagramAsync(raw, flowId + 16, "unknown-flow"u8.ToArray(), ct);
            await SendRawDatagramAsync(raw, 0xFFFF_FFFF, "unknown-high-flow"u8.ToArray(), ct);
            await Task.Delay(150, ct);
            Assert.Equal(1, connection.ReceivedCount);
            Assert.False(raw.Connection.Closed.IsCompleted);
            Assert.Equal(1, harness.Server.Statistics.ActiveFlows);

            // The association and connection still work after the noise.
            await SendRawDatagramAsync(raw, flowId, "after-noise"u8.ToArray(), ct);
            (uint secondFlowId, byte[] secondPayload) = await ReceiveDecodedDatagramAsync(raw, ct);
            Assert.Equal(flowId, secondFlowId);
            Assert.Equal("after-noise"u8.ToArray(), secondPayload);
            Assert.Equal(2, connection.ReceivedCount);
            Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.DatagramIngressDropped >= 8, TimeSpan.FromSeconds(5)));
            QuicStreamServerStatistics datagramStats = await WaitForServerDatagramStatisticsAsync(harness, 2);
            Assert.Equal(2, datagramStats.DatagramsReceived);
            Assert.Equal(0, datagramStats.DatagramQueueDropped);

            // The TCP thin path on the same connection is unaffected.
            await using MsQuicStream tcp = await raw.OpenBidiAsync(ct);
            await tcp.WriteAsync(RawIo.OpenIpv4, completeWrites: false, ct);
            byte[] tcpStatus = await RawIo.ReadExactlyAsync(tcp, 2, ct);
            Assert.True(TcpExitProtocol.TryDecodeResponse(tcpStatus, out TcpExitStatus exitStatus, out _));
            Assert.Equal(TcpExitStatus.Success, exitStatus);
            byte[] tcpPayload = "tcp-after-udp-noise"u8.ToArray();
            await tcp.WriteAsync(tcpPayload, completeWrites: false, ct);
            Assert.Equal(tcpPayload, await RawIo.ReadExactlyAsync(tcp, tcpPayload.Length, ct));
            Assert.Equal(1, harness.Connector.Calls);
        }
    }

    [ThinQuicFact]
    public async Task Raw_control_stream_fin_reset_and_extra_bytes_retire_only_the_udp_association()
    {
        var created = new ConcurrentQueue<ScriptedUdpExitConnection>();
        TestUdpExitConnector connector = EchoConnector(created);
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = FastUdp() },
            udpConnector: connector);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        await using RawThinClient raw = await harness.ConnectRawAsync(enableDatagrams: true, cancellationToken: ct);
        await using MsQuicStream admission = await raw.AdmitAsync(harness.Token, ct);

        // FIN closes the association gracefully: server finishes the control stream and disposes the upstream.
        (MsQuicStream finControl, uint finFlowId, UdpExitStatus finStatus) = await OpenRawUdpFlowAsync(raw, LoopbackRequest(5301), ct);
        Assert.Equal(UdpExitStatus.Success, finStatus);
        await SendRawDatagramAsync(raw, finFlowId, "before-fin"u8.ToArray(), ct);
        Assert.Equal("before-fin"u8.ToArray(), (await ReceiveDecodedDatagramAsync(raw, ct)).Payload);
        ScriptedUdpExitConnection finConnection = Assert.Single(created);
        finControl.CompleteWrites();
        Assert.Empty(await RawIo.ReadToEndAsync(finControl, ct));
        await finControl.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => finConnection.IsDisposed, TimeSpan.FromSeconds(5)));
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
        int finReceived = finConnection.ReceivedCount;
        await SendRawDatagramAsync(raw, finFlowId, "after-fin"u8.ToArray(), ct);
        await Task.Delay(150, ct);
        Assert.Equal(finReceived, finConnection.ReceivedCount);
        Assert.False(raw.Connection.Closed.IsCompleted);

        // RESET with the client-abort code closes without server-side failure accounting.
        (MsQuicStream resetControl, uint resetFlowId, UdpExitStatus resetStatus) = await OpenRawUdpFlowAsync(raw, LoopbackRequest(5302), ct);
        Assert.Equal(UdpExitStatus.Success, resetStatus);
        await SendRawDatagramAsync(raw, resetFlowId, "before-reset"u8.ToArray(), ct);
        Assert.Equal("before-reset"u8.ToArray(), (await ReceiveDecodedDatagramAsync(raw, ct)).Payload);
        ScriptedUdpExitConnection resetConnection = created.ToArray()[1];
        resetControl.Abort(MsQuicAbortDirection.Both, (long)QuicStreamProtocol.ClientAbortCode);
        await resetControl.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => resetConnection.IsDisposed, TimeSpan.FromSeconds(5)));
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
        Assert.Equal(1u, harness.Server.Statistics.ClientAborts);
        int resetReceived = resetConnection.ReceivedCount;
        await SendRawDatagramAsync(raw, resetFlowId, "after-reset"u8.ToArray(), ct);
        await Task.Delay(150, ct);
        Assert.Equal(resetReceived, resetConnection.ReceivedCount);
        Assert.False(raw.Connection.Closed.IsCompleted);

        // Any application byte on the control stream after OPEN is a protocol failure: reset 0x2003, no connection close.
        (MsQuicStream extraControl, uint extraFlowId, UdpExitStatus extraStatus) = await OpenRawUdpFlowAsync(raw, LoopbackRequest(5303), ct);
        using (extraControl)
        {
            Assert.Equal(UdpExitStatus.Success, extraStatus);
            await SendRawDatagramAsync(raw, extraFlowId, "before-extra"u8.ToArray(), ct);
            Assert.Equal("before-extra"u8.ToArray(), (await ReceiveDecodedDatagramAsync(raw, ct)).Payload);
            ScriptedUdpExitConnection extraConnection = created.ToArray()[2];
            await extraControl.WriteAsync(new byte[] { 0x7F }, completeWrites: false, ct);
            await RawIo.ExpectResetCodeAsync(extraControl, QuicStreamProtocol.FlowOpenMalformedCode, ct);
            Assert.True(await ThinQuicTestData.WaitUntilAsync(() => extraConnection.IsDisposed, TimeSpan.FromSeconds(5)));
            Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
            int extraReceived = extraConnection.ReceivedCount;
            await SendRawDatagramAsync(raw, extraFlowId, "after-extra"u8.ToArray(), ct);
            await Task.Delay(150, ct);
            Assert.Equal(extraReceived, extraConnection.ReceivedCount);
        }
        Assert.False(raw.Connection.Closed.IsCompleted);
        Assert.Equal(3u, harness.Server.Statistics.CompletedFlows);
    }

    [ThinQuicFact]
    public async Task Raw_malformed_udp_opens_use_existing_accounting_and_timeout_resets_without_closing_connection()
    {
        await using (ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = FastUdp() }))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            CancellationToken ct = timeout.Token;
            await using RawThinClient raw = await harness.ConnectRawAsync(enableDatagrams: true, cancellationToken: ct);
            await using MsQuicStream admission = await raw.AdmitAsync(harness.Token, ct);

            // 0x02 followed by a truncated IPv4 open: one malformed open, reset 0x2003, connection stays up.
            using (MsQuicStream truncated = await raw.OpenBidiAsync(ct))
            {
                await RawIo.WriteAsync(truncated, new byte[] { 0x02, 0x01, 0x01, 0x04, 0x00, 0x35 }, completeWrites: true, cancellationToken: ct);
                await RawIo.ExpectResetCodeAsync(truncated, QuicStreamProtocol.FlowOpenMalformedCode, ct);
            }
            Assert.Equal(1, harness.Server.Statistics.MalformedOpenHeaders);
            Assert.False(raw.Connection.Closed.IsCompleted);

            // Unknown discriminator falls into the existing malformed-open path too.
            using (MsQuicStream unknownTag = await raw.OpenBidiAsync(ct))
            {
                await RawIo.WriteAsync(unknownTag, new byte[] { 0x09, 0x01, 0x01, 0x04, 0x00, 0x35 }, completeWrites: true, cancellationToken: ct);
                await RawIo.ExpectResetCodeAsync(unknownTag, QuicStreamProtocol.FlowOpenMalformedCode, ct);
            }
            Assert.Equal(2, harness.Server.Statistics.MalformedOpenHeaders);
            Assert.False(raw.Connection.Closed.IsCompleted);
            Assert.Equal(0, harness.UdpAuthorizer.Calls);
            Assert.Equal(0, harness.UdpConnector.Calls);

            // Third malformed open reaches the configured threshold and closes the connection with 0x1003.
            using (MsQuicStream badPort = await raw.OpenBidiAsync(ct))
            {
                byte[] open = QuicStreamDatagramProtocol.EncodeControlOpen(LoopbackRequest());
                open[4] = 0;
                open[5] = 0;
                await RawIo.WriteAsync(badPort, open, completeWrites: true, cancellationToken: ct);
            }
            MsQuicException closed = await raw.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
            Assert.Equal(3, harness.Server.Statistics.MalformedOpenHeaders);
            Assert.Equal(0, harness.UdpAuthorizer.Calls);
            Assert.Equal(0, harness.UdpConnector.Calls);
        }

        var timeoutOptions = FastUdp() with { OpenTimeout = TimeSpan.FromMilliseconds(200) };
        await using (ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = timeoutOptions }))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            CancellationToken ct = timeout.Token;
            await using RawThinClient raw = await harness.ConnectRawAsync(enableDatagrams: true, cancellationToken: ct);
            await using MsQuicStream admission = await raw.AdmitAsync(harness.Token, ct);
            using (MsQuicStream partial = await raw.OpenBidiAsync(ct))
            {
                await partial.WriteAsync(new byte[] { 0x02 }, completeWrites: false, ct);
                await RawIo.ExpectResetCodeAsync(partial, QuicStreamProtocol.FlowOpenTimeoutCode, ct);
            }
            Assert.Equal(1, harness.Server.Statistics.TimedOutOpenHeaders);
            Assert.False(raw.Connection.Closed.IsCompleted);
            Assert.Equal(0, harness.UdpAuthorizer.Calls);
            Assert.Equal(0, harness.UdpConnector.Calls);

            // A valid open on the same connection still succeeds after the timed-out header.
            (MsQuicStream control, uint flowId, UdpExitStatus status) = await OpenRawUdpFlowAsync(raw, LoopbackRequest(), ct);
            using (control)
            {
                Assert.Equal(UdpExitStatus.Success, status);
                Assert.Equal(8u, flowId); // stream id 4 was consumed by the timed-out control header.
                control.CompleteWrites();
                Assert.Empty(await RawIo.ReadToEndAsync(control, ct));
            }
            Assert.False(raw.Connection.Closed.IsCompleted);
        }
    }

    [ThinQuicFact]
    public async Task Raw_udp_association_is_closed_by_idle_timeout_and_by_max_lifetime_despite_activity()
    {
        var idleCreated = new ConcurrentQueue<ScriptedUdpExitConnection>();
        var idleOptions = FastUdp() with
        {
            IdleTimeout = TimeSpan.FromMilliseconds(250),
            MaxFlowLifetime = TimeSpan.FromSeconds(10),
        };
        await using (ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = idleOptions },
            udpConnector: EchoConnector(idleCreated)))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            CancellationToken ct = timeout.Token;
            await using RawThinClient raw = await harness.ConnectRawAsync(enableDatagrams: true, cancellationToken: ct);
            await using MsQuicStream admission = await raw.AdmitAsync(harness.Token, ct);
            (MsQuicStream control, uint flowId, UdpExitStatus status) = await OpenRawUdpFlowAsync(raw, LoopbackRequest(5311), ct);
            using (control)
            {
                Assert.Equal(UdpExitStatus.Success, status);
                ScriptedUdpExitConnection connection = Assert.Single(idleCreated);
                Assert.True(await ThinQuicTestData.WaitUntilAsync(() => connection.IsDisposed, TimeSpan.FromSeconds(5)));
                Assert.Empty(await RawIo.ReadToEndAsync(control, ct));
                int received = connection.ReceivedCount;
                await SendRawDatagramAsync(raw, flowId, "after-idle"u8.ToArray(), ct);
                await Task.Delay(100, ct);
                Assert.Equal(received, connection.ReceivedCount);
            }
            Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
            Assert.Equal(1u, harness.Server.Statistics.CompletedFlows);
            Assert.False(raw.Connection.Closed.IsCompleted);
        }

        var lifeCreated = new ConcurrentQueue<ScriptedUdpExitConnection>();
        var lifeOptions = FastUdp() with
        {
            IdleTimeout = TimeSpan.FromMilliseconds(400),
            MaxFlowLifetime = TimeSpan.FromMilliseconds(1200),
        };
        await using (ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = lifeOptions },
            udpConnector: EchoConnector(lifeCreated)))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            CancellationToken ct = timeout.Token;
            await using RawThinClient raw = await harness.ConnectRawAsync(enableDatagrams: true, cancellationToken: ct);
            await using MsQuicStream admission = await raw.AdmitAsync(harness.Token, ct);
            (MsQuicStream control, uint flowId, UdpExitStatus status) = await OpenRawUdpFlowAsync(raw, LoopbackRequest(5312), ct);
            using (control)
            {
                Assert.Equal(UdpExitStatus.Success, status);
                ScriptedUdpExitConnection connection = Assert.Single(lifeCreated);
                long started = Environment.TickCount64;
                byte[] payload = "keep-alive"u8.ToArray();
                while (!connection.IsDisposed && Environment.TickCount64 - started < 5000)
                {
                    await SendRawDatagramAsync(raw, flowId, payload, ct);
                    await Task.Delay(80, ct);
                }
                long elapsed = Environment.TickCount64 - started;
                Assert.True(connection.IsDisposed, "The association exceeded its maximum lifetime.");
                Assert.True(elapsed >= 800, "The association closed at the idle timeout even though datagrams were flowing; elapsed ms: " + elapsed);
                Assert.True(elapsed < 5000, "The association did not close within the expected lifetime window.");
                Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
                Assert.False(raw.Connection.Closed.IsCompleted);
            }
        }
    }

    [ThinQuicFact]
    public async Task Udp_payload_limits_drop_oversize_without_splitting_and_upstream_socket_errors_reset_with_0x2002()
    {
        // Client-side limit: 65 bytes is silently dropped, exact 64 bytes roundtrips.
        var created = new ConcurrentQueue<ScriptedUdpExitConnection>();
        await using (ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = FastUdp() },
            udpConnector: EchoConnector(created)))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            CancellationToken ct = timeout.Token;
            var clientOptions = harness.ClientOptions(
                enableDatagrams: true,
                udpOptions: FastUdp() with { MaxDatagramPayloadBytes = 64 });
            await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: clientOptions);
            await session.StartAsync(ct);
            await using IEntryUdpFlow flow = await session.OpenUdpExitAsync(LoopbackRequest(5321), ct);
            ScriptedUdpExitConnection connection = Assert.Single(created);
            await flow.SendAsync(new byte[65], ct);
            await Task.Delay(150, ct);
            Assert.Equal(0, connection.ReceivedCount);
            byte[] valid = ThinQuicTestData.Payload(64);
            await flow.SendAsync(valid, ct);
            EntryDatagram? reply = await flow.ReceiveAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct);
            Assert.NotNull(reply);
            Assert.Equal(valid, reply!.Value.Payload.ToArray());
            Assert.Equal(valid, await connection.SentReader.ReadAsync(ct));
            Assert.Equal(1, connection.ReceivedCount);
            await flow.DisposeAsync();
            Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
        }

        // Server-side limit: incoming oversize client datagrams and oversize upstream results are dropped, never split.
        var serverConnection = new ScriptedUdpExitConnection(echo: false);
        var connector = new TestUdpExitConnector
        {
            DefaultHandler = (_, _) => ValueTask.FromResult<IUdpExitConnection>(serverConnection),
        };
        var serverUdpOptions = FastUdp() with { MaxDatagramPayloadBytes = 64 };
        await using (ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = serverUdpOptions },
            udpConnector: connector))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            CancellationToken ct = timeout.Token;
            await using RawThinClient raw = await harness.ConnectRawAsync(enableDatagrams: true, cancellationToken: ct);
            await using MsQuicStream admission = await raw.AdmitAsync(harness.Token, ct);
            (MsQuicStream control, uint flowId, UdpExitStatus status) = await OpenRawUdpFlowAsync(raw, LoopbackRequest(5322), ct);
            using (control)
            {
                Assert.Equal(UdpExitStatus.Success, status);
                await SendRawDatagramAsync(raw, flowId, new byte[65], ct);
                await Task.Delay(150, ct);
                Assert.Equal(0, serverConnection.ReceivedCount);
                byte[] clientPayload = ThinQuicTestData.Payload(64);
                await SendRawDatagramAsync(raw, flowId, clientPayload, ct);
                Assert.True(await ThinQuicTestData.WaitUntilAsync(() => serverConnection.ReceivedCount == 1, TimeSpan.FromSeconds(5)));
                Assert.Equal(clientPayload, await serverConnection.SentReader.ReadAsync(ct));

                byte[] upstreamValid = ThinQuicTestData.Payload(64).Reverse().ToArray();
                serverConnection.EnqueueOversized();
                serverConnection.EnqueueUpstream(new byte[65]);
                serverConnection.EnqueueUpstream(upstreamValid);
                (uint replyFlowId, byte[] replyPayload) = await ReceiveDecodedDatagramAsync(raw, ct);
                Assert.Equal(flowId, replyFlowId);
                Assert.Equal(upstreamValid, replyPayload);
                await Task.Delay(100, ct);

                serverConnection.EnqueueError(new IOException("upstream UDP socket failed"));
                await RawIo.ExpectResetCodeAsync(control, QuicStreamProtocol.ExitIoErrorCode, ct);
                Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
                Assert.Equal(1u, harness.Server.Statistics.ExitIoErrors);
                Assert.True(serverConnection.IsDisposed);
                Assert.False(raw.Connection.Closed.IsCompleted);
            }
        }
    }

    [ThinQuicFact]
    public async Task Socks5_udp_associate_relays_datagrams_through_client_host_and_datagram_exit()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        var created = new ConcurrentQueue<ScriptedUdpExitConnection>();
        var udpOptions = FastUdp() with { IdleTimeout = TimeSpan.FromSeconds(20), MaxFlowLifetime = TimeSpan.FromSeconds(60) };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = udpOptions },
            udpConnector: EchoConnector(created));
        ClientHostPlan plan = ThinQuicTestData.Plan(
            ThinQuicTestData.Node(ThinQuicTestData.NodeA, harness.EndpointUri, ThinServerHarness.Hostname));
        ClientHostSecrets secrets = ThinQuicTestData.CreateSecrets((ThinQuicTestData.NodeA, harness.Token, null));
        await using ClientHostType host = QuicStreamClientHostComposer.CreateHost(
            plan,
            ThinQuicTestData.CompilePolicy(),
            secrets,
            harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(30), enableDatagrams: true, udpOptions: udpOptions),
            ThinQuicTestData.ClientHostOptions());
        await host.StartAsync(ct);
        Assert.Equal(ClientHostState.Running, host.Status.State);
        Assert.NotNull(host.Status.LocalProxyEndPoint);
        int proxyPort = host.Status.LocalProxyEndPoint!.Port;

        using TcpClient tcp = new();
        await tcp.ConnectAsync(IPAddress.Loopback, proxyPort, ct);
        NetworkStream stream = tcp.GetStream();
        await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, ct);
        byte[] greeting = new byte[2];
        await stream.ReadExactlyAsync(greeting, ct);
        Assert.Equal(new byte[] { 0x05, 0x00 }, greeting);
        await stream.WriteAsync(new byte[] { 0x05, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, ct);
        IPEndPoint relay = await ReadSocks5ReplyAsync(stream, ct);
        Assert.Equal(IPAddress.Loopback, relay.Address);
        Assert.NotEqual(0, relay.Port);

        using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));
        byte[] firstPayload = "socks5-udp-echo-payload"u8.ToArray();
        byte[] firstPacket = BuildSocks5UdpPacket(SocksDestination, 5353, firstPayload);
        await udp.SendAsync(firstPacket, firstPacket.Length, relay);
        using (var receiveTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            receiveTimeout.CancelAfter(TimeSpan.FromSeconds(5));
            UdpReceiveResult received = await udp.ReceiveAsync(receiveTimeout.Token);
            Assert.Equal(relay, received.RemoteEndPoint);
            Assert.Equal(firstPacket, received.Buffer);
        }

        // A second datagram to the same destination reuses the single UDP association/flow.
        byte[] secondPayload = "second-udp-datagram"u8.ToArray();
        byte[] secondPacket = BuildSocks5UdpPacket(SocksDestination, 5353, secondPayload);
        await udp.SendAsync(secondPacket, secondPacket.Length, relay);
        using (var receiveTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            receiveTimeout.CancelAfter(TimeSpan.FromSeconds(5));
            UdpReceiveResult received = await udp.ReceiveAsync(receiveTimeout.Token);
            Assert.Equal(relay, received.RemoteEndPoint);
            Assert.Equal(secondPacket, received.Buffer);
        }

        Assert.Equal(1, harness.UdpConnector.Calls);
        UdpExitRequest exitRequest = Assert.Single(harness.UdpConnector.Requests);
        Assert.Equal(SocksDestination, exitRequest.DestinationAddress);
        Assert.Equal(5353, exitRequest.DestinationPort);
        UdpExitAuthorizationContext context = Assert.Single(harness.UdpAuthorizer.Contexts);
        Assert.Equal(4u, context.FlowId);
        Assert.Equal(SocksDestination, context.Request.DestinationAddress);
        Assert.Equal(1, harness.Server.Statistics.AcceptedFlows);
        Assert.Equal(1, harness.Server.Statistics.ActiveFlows);
        Assert.Equal(0, harness.Connector.Calls);
        ScriptedUdpExitConnection connection = Assert.Single(created);
        Assert.Equal(2, connection.ReceivedCount);
        QuicStreamServerStatistics datagramStats = await WaitForServerDatagramStatisticsAsync(harness, 2);
        Assert.Equal(2, datagramStats.DatagramsReceived);
        Assert.Equal(0, datagramStats.DatagramIngressDropped);
        Assert.Equal(0, datagramStats.DatagramQueueDropped);
        Assert.Equal(0, datagramStats.DatagramPoolFullDropped);
        Assert.Equal(0, datagramStats.DatagramTooLargeDropped);
        Assert.Equal(0, datagramStats.DatagramExitDropped);

        // Closing the SOCKS TCP control connection tears down the datagram association on the exit.
        tcp.Close();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => connection.IsDisposed && harness.Server.Statistics.ActiveFlows == 0,
            TimeSpan.FromSeconds(10)), "Closing the SOCKS TCP connection did not dispose the UDP exit association.");
        Assert.Equal(1u, harness.Server.Statistics.CompletedFlows);

        await host.StopAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(ClientHostState.Stopped, host.Status.State);
        Assert.Null(host.Status.LocalProxyEndPoint);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(10)));
    }

    [ThinQuicFact]
    public async Task Socks5_udp_associate_is_rejected_when_datagram_exit_is_disabled()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        ClientHostPlan plan = ThinQuicTestData.Plan(
            ThinQuicTestData.Node(ThinQuicTestData.NodeA, harness.EndpointUri, ThinServerHarness.Hostname));
        ClientHostSecrets secrets = ThinQuicTestData.CreateSecrets((ThinQuicTestData.NodeA, harness.Token, null));
        await using ClientHostType host = QuicStreamClientHostComposer.CreateHost(
            plan,
            ThinQuicTestData.CompilePolicy(),
            secrets,
            harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(10)),
            ThinQuicTestData.ClientHostOptions());
        await host.StartAsync(ct);
        Assert.NotNull(host.Status.LocalProxyEndPoint);
        using TcpClient tcp = new();
        await tcp.ConnectAsync(IPAddress.Loopback, host.Status.LocalProxyEndPoint!.Port, ct);
        NetworkStream stream = tcp.GetStream();
        await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, ct);
        byte[] greeting = new byte[2];
        await stream.ReadExactlyAsync(greeting, ct);
        Assert.Equal(new byte[] { 0x05, 0x00 }, greeting);
        await stream.WriteAsync(new byte[] { 0x05, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, ct);
        byte[] reply = new byte[10];
        await stream.ReadExactlyAsync(reply, ct);
        Assert.Equal((byte)5, reply[0]);
        Assert.Equal((byte)7, reply[1]); // UDP ASSOCIATE is not advertised when the direct exit has no datagram capability.
        Assert.Equal(0, harness.UdpAuthorizer.Calls);
        Assert.Equal(0, harness.UdpConnector.Calls);
        Assert.Equal(0, harness.Server.Statistics.AcceptedFlows);
        Assert.Equal(ClientHostState.Running, host.Status.State);
    }
}
