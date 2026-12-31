using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Config;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams.Tests;

[Collection(QuicStreamCollection.Name)]
public sealed class UdpFecLoopbackTests
{
    private static readonly TimeSpan ScenarioTimeout = TimeSpan.FromSeconds(30);

    private static QuicStreamUdpOptions FastUdp() => new()
    {
        OpenTimeout = TimeSpan.FromSeconds(2),
        AuthorizationTimeout = TimeSpan.FromSeconds(2),
        ConnectTimeout = TimeSpan.FromSeconds(2),
        IdleTimeout = TimeSpan.FromSeconds(10),
        MaxFlowLifetime = TimeSpan.FromSeconds(60),
        CleanupTimeout = TimeSpan.FromSeconds(2),
    };

    private static UdpFecOptions TailOptions(bool allowFallback = false) => new()
    {
        Enabled = true,
        Mode = UdpFecMode.Tail,
        AllowPlainFallback = allowFallback,
    };

    private static UdpExitRequest LoopbackRequest(int port = 5353) => new(IPAddress.Loopback, port);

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

    private static FecCapabilities Cap(FecCapabilityFlags flags = FecCapabilityFlags.UdpFec) =>
        new(QuicFecProtocol.Version, flags, QuicFecProtocol.DefaultMaxBlockK, QuicFecProtocol.DefaultMaxParityR, QuicFecProtocol.DefaultMaxSymbolBytes);

    private static async Task<FecCapabilities> AdmitRawUdpFecAsync(RawThinClient client, string token, FecCapabilityFlags flags = FecCapabilityFlags.UdpFec, CancellationToken cancellationToken = default)
    {
        MsQuicStream stream = await client.OpenBidiAsync(cancellationToken);
        await MsQuicHostProtocol.WriteAdmissionRequestAsync(stream, token, cancellationToken).ConfigureAwait(false);
        byte[] hello = new byte[QuicFecProtocol.HelloLength];
        FecCapabilities offered = Cap(flags);
        Assert.True(offered.TryEncode(hello, out FecProtocolError error), error.ToString());
        await stream.WriteAsync(hello, completeWrites: true, cancellationToken).ConfigureAwait(false);
        byte[] reply = await RawIo.ReadExactlyAsync(stream, 1 + QuicFecProtocol.HelloLength, cancellationToken);
        Assert.Equal(MsQuicHostProtocol.Accepted, reply[0]);
        Assert.True(FecCapabilities.TryDecode(reply.AsSpan(1), out FecCapabilities negotiated, out FecProtocolError decodeError), decodeError.ToString());
        Assert.Equal(FecCapabilityFlags.UdpFec, negotiated.Flags);
        Assert.True(negotiated.SupportsUdp);
        Assert.False(negotiated.SupportsTcp);
        return negotiated;
    }

    [ThinQuicFact]
    public async Task Udp_fec_tail_replicates_both_directions_while_clean_and_large_traffic_stays_plain()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var created = new ConcurrentQueue<ScriptedUdpExitConnection>();
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpFec = TailOptions(), UdpOptions = FastUdp() },
            udpConnector: EchoConnector(created), cancellationToken: ct);
        var options = harness.ClientOptions(enableDatagrams: true, udpOptions: FastUdp(), udpFec: TailOptions());
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: options);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        Assert.True(session.IsUdpFecProfile);
        Assert.True(session.IsUdpEnabled);

        await using IEntryUdpFlow flow = await session.OpenUdpExitAsync(LoopbackRequest(), ct);
        UdpExitAuthorizationContext context = Assert.Single(harness.UdpAuthorizer.Contexts);
        uint flowTag = context.FlowId;
        Assert.Equal(4u, flowTag);
        Assert.True(session.TryGetUdpFecFlowForTesting(flowTag, out QuicStreamUdpFlow? internalFlow));
        Assert.NotNull(internalFlow!.UdpFecSender);
        Assert.NotNull(internalFlow.UdpFecReceiver);

        byte[] small = ThinQuicTestData.Payload(64);
        await flow.SendAsync(small, ct);
        EntryDatagram? reply = await flow.ReceiveAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.NotNull(reply);
        Assert.Equal(small, reply!.Value.Payload.ToArray());
        Assert.Equal(1, internalFlow.UdpFecSender!.PlainSent);
        Assert.Equal(0, internalFlow.UdpFecSender.TailEncoded);
        Assert.Equal(1, internalFlow.UdpFecReceiver!.PlainDelivered);
        Assert.Equal(0, internalFlow.UdpFecReceiver.DirectDelivered + internalFlow.UdpFecReceiver.RecoveredDelivered);
        Assert.NotNull(harness.Server.GetUdpFecDiagnosticsForTesting(flowTag));
        Assert.Equal(1, harness.Server.GetUdpFecDiagnosticsForTesting(flowTag)!.Value.PlainSent);

        // Arm both directional estimators with an observed loss sample; loopback carries both copies.
        internalFlow.UdpFecSender.ObserveLossBlock(5, 100);
        Assert.True(harness.Server.ObserveUdpFecLossForTesting(flowTag, 5, 100));
        await flow.SendAsync(small, ct);
        reply = await flow.ReceiveAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.NotNull(reply);
        Assert.Equal(small, reply!.Value.Payload.ToArray());
        Assert.Equal(1, internalFlow.UdpFecSender.TailEncoded);
        Assert.Equal(1, internalFlow.UdpFecSender.DataSymbolsSent);
        Assert.Equal(1, internalFlow.UdpFecSender.RepairSymbolsSent);
        Assert.Equal(1, internalFlow.UdpFecReceiver.PlainDelivered);
        Assert.Equal(1, internalFlow.UdpFecReceiver.DirectDelivered + internalFlow.UdpFecReceiver.RecoveredDelivered);
        // ReceiveAsync completes when the first copy is delivered; the independent replicated copy can
        // still be in the QUIC receive path. Wait for both receivers to process it before inspecting
        // the counters, otherwise the duplicate-drop assertions race the second datagram.
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => internalFlow.UdpFecReceiver.DuplicateDrops >= 1
                && harness.Server.GetUdpFecDiagnosticsForTesting(flowTag)?.DuplicateDrops >= 1,
            TimeSpan.FromSeconds(5)),
            "Both receivers did not process the replicated tail copy in time.");
        Assert.Equal(1, internalFlow.UdpFecReceiver.DuplicateDrops);
        Assert.Equal(0, internalFlow.UdpFecReceiver.MalformedDrops);
        QuicStreamSessionServer.UdpFecFlowDiagnostics server = harness.Server.GetUdpFecDiagnosticsForTesting(flowTag)!.Value;
        Assert.Equal(1, server.TailEncoded);
        Assert.Equal(1, server.DataSymbolsSent);
        Assert.Equal(1, server.RepairSymbolsSent);
        Assert.Equal(1, server.DirectDelivered + server.RecoveredDelivered);
        Assert.Equal(1, server.DuplicateDrops);
        Assert.Equal(0, server.MalformedDrops);

        // Datagrams above the small threshold must not pay the FEC header or tail quota even under loss.
        byte[] large = ThinQuicTestData.Payload(500);
        long plainBefore = internalFlow.UdpFecSender.PlainSent;
        long tailBefore = internalFlow.UdpFecSender.TailEncoded;
        await flow.SendAsync(large, ct);
        reply = await flow.ReceiveAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.NotNull(reply);
        Assert.Equal(large, reply!.Value.Payload.ToArray());
        Assert.Equal(plainBefore + 1, internalFlow.UdpFecSender.PlainSent);
        Assert.Equal(tailBefore, internalFlow.UdpFecSender.TailEncoded);

        // Second flow in the same connection uses its own tag and sender/receiver state.
        await using IEntryUdpFlow second = await session.OpenUdpExitAsync(LoopbackRequest(5354), ct);
        UdpExitAuthorizationContext secondContext = harness.UdpAuthorizer.Contexts.Last();
        uint secondTag = secondContext.FlowId;
        Assert.NotEqual(flowTag, secondTag);
        Assert.True(session.TryGetUdpFecFlowForTesting(secondTag, out QuicStreamUdpFlow? secondInternal));
        byte[] secondPayload = ThinQuicTestData.Payload(37);
        await second.SendAsync(secondPayload, ct);
        EntryDatagram? secondReply = await second.ReceiveAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.NotNull(secondReply);
        Assert.Equal(secondPayload, secondReply!.Value.Payload.ToArray());
        Assert.Equal(1, secondInternal!.UdpFecSender!.PlainSent);

        await flow.DisposeAsync();
        await second.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == 2, TimeSpan.FromSeconds(10)));
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        Assert.Equal(0, harness.Server.Statistics.DatagramQueueDropped);
        Assert.Equal(0, harness.Server.Statistics.DatagramPoolFullDropped);
    }

    [ThinQuicFact]
    public async Task Udp_fec_raw_peer_without_datagram_transport_is_closed_before_admission()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpFec = TailOptions() }, cancellationToken: ct);
        await using RawThinClient client = await RawThinClient.ConnectAsync(
            harness.EndPoint, ThinServerHarness.Hostname, harness.Certificates.Root,
            UdpFecProtocol.AlpnText, ct, enableDatagrams: false);
        MsQuicException closed = await client.WaitClosedAsync(ct);
        Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.DeniedConnections >= 1, TimeSpan.FromSeconds(10)));
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
        Assert.Equal(0, harness.Server.Statistics.AcceptedFlows);
        Assert.Equal(0, harness.Server.Statistics.AuthenticationRejections);
    }

    [ThinQuicFact]
    public async Task Udp_fec_raw_admission_authenticates_before_hello_and_rejects_tcp_flows_without_calling_exit()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpFec = TailOptions() }, cancellationToken: ct);

        // Wrong bearer: send only the admission preamble. The server must reject before reading a hello.
        await using (RawThinClient badBearer = await RawThinClient.ConnectAsync(
            harness.EndPoint, ThinServerHarness.Hostname, harness.Certificates.Root, UdpFecProtocol.AlpnText, ct, enableDatagrams: true))
        {
            MsQuicStream admission = await badBearer.OpenBidiAsync(ct);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, ThinQuicTestData.SyntheticToken(99), ct);
            byte[] response = await RawIo.ReadExactlyAsync(admission, 1, ct);
            Assert.Equal(MsQuicHostProtocol.Rejected, response[0]);
            MsQuicException closed = await badBearer.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.AuthenticationRejectedCloseCode, closed.ApplicationErrorCode);
            Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.AuthenticationRejections == 1, TimeSpan.FromSeconds(10)));
        }

        // Well-formed hello with a TCP-only capability flag is a capability mismatch for this UDP-only profile.
        await using (RawThinClient tcpHello = await RawThinClient.ConnectAsync(
            harness.EndPoint, ThinServerHarness.Hostname, harness.Certificates.Root, UdpFecProtocol.AlpnText, ct, enableDatagrams: true))
        {
            MsQuicStream admission = await tcpHello.OpenBidiAsync(ct);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, harness.Token, ct);
            byte[] hello = new byte[QuicFecProtocol.HelloLength];
            Assert.True(Cap(FecCapabilityFlags.TcpFec).TryEncode(hello, out _));
            await admission.WriteAsync(hello, completeWrites: true, ct);
            byte[] response = await RawIo.ReadExactlyAsync(admission, 1, ct);
            Assert.Equal(QuicFecProtocol.AdmissionCapabilityMismatch, response[0]);
            MsQuicException closed = await tcpHello.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
        }

        // Valid admission followed by a TCP open must be rejected as InvalidRequest before authorizer/connector.
        await using (RawThinClient valid = await RawThinClient.ConnectAsync(
            harness.EndPoint, ThinServerHarness.Hostname, harness.Certificates.Root, UdpFecProtocol.AlpnText, ct, enableDatagrams: true))
        {
            await AdmitRawUdpFecAsync(valid, harness.Token, cancellationToken: ct);
            MsQuicStream tcp = await valid.OpenBidiAsync(ct);
            await tcp.WriteAsync(RawIo.OpenIpv4, completeWrites: false, ct);
            byte[] statusBytes = await RawIo.ReadExactlyAsync(tcp, TcpExitProtocol.ResponseLength, ct);
            Assert.True(TcpExitProtocol.TryDecodeResponse(statusBytes, out TcpExitStatus status, out _));
            Assert.Equal(TcpExitStatus.InvalidRequest, status);
            Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.RefusedFlows >= 1, TimeSpan.FromSeconds(10)));
            Assert.Equal(0, harness.Authorizer.Calls);
            Assert.Equal(0, harness.Connector.Calls);
            Assert.Equal(0, harness.Server.Statistics.AcceptedFlows);
        }
    }

    [ThinQuicFact]
    public async Task Udp_fec_client_fallback_is_strict_alpn_only_and_never_after_bearer_rejection()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var created = new ConcurrentQueue<ScriptedUdpExitConnection>();
        await using ThinServerHarness v1Server = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpOptions = FastUdp() },
            udpConnector: EchoConnector(created), cancellationToken: ct);

        await using (QuicStreamExitSession strict = v1Server.CreateSession(
            v1Server.Token, options: v1Server.ClientOptions(enableDatagrams: true, udpOptions: FastUdp(), udpFec: TailOptions())))
        {
            await strict.StartAsync(ct);
            Assert.Equal(ClientRuntimeState.Unavailable, strict.State);
            Assert.False(strict.IsUdpFecProfile);
        }

        MsQuicException alpnFailure = await Assert.ThrowsAsync<MsQuicException>(async () =>
            await RawThinClient.ConnectAsync(v1Server.EndPoint, ThinServerHarness.Hostname, v1Server.Certificates.Root,
                UdpFecProtocol.AlpnText, ct, enableDatagrams: true));
        Assert.Equal(MsQuicError.HandshakeFailure, alpnFailure.Error);
        Assert.Equal(QuicStreamProtocol.NoApplicationProtocolTransportErrorCode, alpnFailure.TransportErrorCode);

        var options = v1Server.ClientOptions(enableDatagrams: true, udpOptions: FastUdp(), udpFec: TailOptions(allowFallback: true));
        await using (QuicStreamExitSession fallback = v1Server.CreateSession(v1Server.Token, options: options))
        {
            await fallback.StartAsync(ct);
            Assert.Equal(ClientRuntimeState.Connected, fallback.State);
            Assert.False(fallback.IsUdpFecProfile);
            await using IEntryUdpFlow flow = await fallback.OpenUdpExitAsync(LoopbackRequest(), ct);
            byte[] payload = ThinQuicTestData.Payload(123);
            await flow.SendAsync(payload, ct);
            EntryDatagram? reply = await flow.ReceiveAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct);
            Assert.NotNull(reply);
            Assert.Equal(payload, reply!.Value.Payload.ToArray());
        }

        // A live UDP-FEC peer that rejects the bearer must not be retried as plain v1.
        await using ThinServerHarness fecServer = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpFec = TailOptions(), UdpOptions = FastUdp() },
            udpConnector: EchoConnector(created), cancellationToken: ct);
        var fecOptions = fecServer.ClientOptions(enableDatagrams: true, udpOptions: FastUdp(), udpFec: TailOptions(allowFallback: true));
        await using (QuicStreamExitSession badToken = fecServer.CreateSession(ThinQuicTestData.SyntheticToken(99), options: fecOptions))
        {
            await badToken.StartAsync(ct);
            Assert.NotEqual(ClientRuntimeState.Connected, badToken.State);
            Assert.True(await ThinQuicTestData.WaitUntilAsync(() => fecServer.Server.Statistics.AuthenticationRejections >= 1, TimeSpan.FromSeconds(10)));
            Assert.Equal(0, fecServer.Server.Statistics.AcceptedConnections);
            Assert.Equal(0, fecServer.UdpAuthorizer.Calls);
            Assert.Equal(0, fecServer.UdpConnector.Calls);
        }
    }

    [ThinQuicFact]
    public async Task Udp_fec_block_mode_sends_cauchy_parity_and_completes_blocks_over_real_datagrams()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var created = new ConcurrentQueue<ScriptedUdpExitConnection>();
        var blockOptions = new UdpFecOptions
        {
            Enabled = true,
            Mode = UdpFecMode.Block,
            MaxBlockK = 8,
            MaxParityR = 12,
            MaxSymbolBytes = 1000,
            BlockFlushMs = 20,
            TargetResidual = 0.002,
            MaxOverheadRatio = 0.25,
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpFec = blockOptions, UdpOptions = FastUdp() },
            udpConnector: EchoConnector(created), cancellationToken: ct);
        var options = harness.ClientOptions(enableDatagrams: true, udpOptions: FastUdp(), udpFec: blockOptions);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: options);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        // Pin the server receiver clock so the 80 ms minimum block deadline cannot expire the block
        // before the parity datagrams are processed when CI scheduling stalls between callbacks.
        long receiverNowMs = Environment.TickCount64;
        harness.Server.SetUdpFecReceiverClockForTesting(receiverNowMs);
        await using IEntryUdpFlow flow = await session.OpenUdpExitAsync(LoopbackRequest(), ct);
        UdpExitAuthorizationContext context = Assert.Single(harness.UdpAuthorizer.Contexts);
        uint flowTag = context.FlowId;
        Assert.True(session.TryGetUdpFecFlowForTesting(flowTag, out QuicStreamUdpFlow? internalFlow));

        // Arm the sender's upper-bound loss estimator so block mode is eligible. Eight payloads fill
        // k=8 synchronously and close the block with systematic Cauchy parity rows.
        internalFlow!.UdpFecSender!.ObserveLossBlock(5, 100);
        byte[][] payloads = Enumerable.Range(0, 8).Select(i => ThinQuicTestData.Payload(400 + i)).ToArray();
        foreach (byte[] payload in payloads) await flow.SendAsync(payload, ct);
        for (int i = 0; i < payloads.Length; i++)
        {
            EntryDatagram? reply = await flow.ReceiveAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct);
            Assert.NotNull(reply);
            Assert.Equal(payloads[i], reply!.Value.Payload.ToArray());
        }

        Assert.Equal(0, internalFlow.UdpFecSender.PlainSent);
        Assert.Equal(8, internalFlow.UdpFecSender.BlockEncoded);
        Assert.Equal(1, internalFlow.UdpFecSender.BlocksClosed);
        Assert.Equal(8, internalFlow.UdpFecSender.DataSymbolsSent);
        Assert.True(internalFlow.UdpFecSender.RepairSymbolsSent >= 1);
        Assert.True(internalFlow.UdpFecSender.BlockParitySymbolsSent >= 1);
        Assert.True(internalFlow.UdpFecSender.MaxParitySentInBlock >= 1);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() =>
        {
            QuicStreamSessionServer.UdpFecFlowDiagnostics? d = harness.Server.GetUdpFecDiagnosticsForTesting(flowTag);
            return d is { BlocksCompleted: >= 1, ParitySymbolsReceived: >= 1, ActiveBlocks: 0 } && d.Value.MalformedDrops == 0;
        }, TimeSpan.FromSeconds(10)),
            "Server did not receive the block parity and complete the block: " + harness.Server.GetUdpFecDiagnosticsForTesting(flowTag));
        QuicStreamSessionServer.UdpFecFlowDiagnostics server = harness.Server.GetUdpFecDiagnosticsForTesting(flowTag)!.Value;
        Assert.Equal(8, server.DataSymbolsReceived);
        Assert.True(server.ParitySymbolsReceived >= 1);
        Assert.Equal(1, server.BlocksCompleted);
        // All eight DATA symbols arrive directly on clean loopback: no erasure decode is needed.
        Assert.Equal(0, server.BlocksDecoded);
        Assert.Equal(0, server.MalformedDrops);
        Assert.Equal(0, server.BlockConflicts);
        Assert.Equal(0, server.MemoryDrops);
        // With the receiver clock pinned the completed block is released immediately and only its
        // single bounded tombstone (32 bytes) remains charged until the deadline sweep.
        Assert.Equal(0, server.ActiveBlocks);
        Assert.Equal(32, server.RetainedBytes);
        harness.Server.SetUdpFecReceiverClockForTesting(receiverNowMs + 10_000);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() =>
        {
            QuicStreamSessionServer.UdpFecFlowDiagnostics? d = harness.Server.GetUdpFecDiagnosticsForTesting(flowTag);
            return d is { BlocksCompleted: 1, RetainedBytes: 0, ActiveBlocks: 0, TombstonesExpired: >= 1 };
        }, TimeSpan.FromSeconds(10)),
            "Server did not purge the block tombstone after its deadline: " + harness.Server.GetUdpFecDiagnosticsForTesting(flowTag));
        server = harness.Server.GetUdpFecDiagnosticsForTesting(flowTag)!.Value;
        Assert.Equal(0, server.BlocksExpired);
        Assert.Equal(0, server.OutOfWindowDrops);
        harness.Server.SetUdpFecReceiverClockForTesting(null);
        Assert.Equal(0, session.FecUdpReceiveCreditUsed);

        await flow.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == 1, TimeSpan.FromSeconds(10)));
    }

    [ThinQuicFact]
    public async Task Udp_fec_negotiates_the_minimum_block_capabilities_and_uses_them_end_to_end()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var created = new ConcurrentQueue<ScriptedUdpExitConnection>();
        var serverOptions = new UdpFecOptions
        {
            Enabled = true,
            Mode = UdpFecMode.Block,
            MaxBlockK = 8,
            MaxParityR = 5,
            MaxSymbolBytes = 800,
            BlockFlushMs = 20,
        };
        var clientOptions = new UdpFecOptions
        {
            Enabled = true,
            Mode = UdpFecMode.Block,
            MaxBlockK = 16,
            MaxParityR = 12,
            MaxSymbolBytes = 1000,
            BlockFlushMs = 20,
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpFec = serverOptions, UdpOptions = FastUdp() },
            udpConnector: EchoConnector(created), cancellationToken: ct);
        var options = harness.ClientOptions(enableDatagrams: true, udpOptions: FastUdp(), udpFec: clientOptions);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: options);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        // Pin the server receiver clock so the 80 ms minimum block deadline cannot expire the block
        // before the parity datagrams are processed when CI scheduling stalls between callbacks.
        long receiverNowMs = Environment.TickCount64;
        harness.Server.SetUdpFecReceiverClockForTesting(receiverNowMs);
        await using IEntryUdpFlow flow = await session.OpenUdpExitAsync(LoopbackRequest(), ct);
        UdpExitAuthorizationContext context = Assert.Single(harness.UdpAuthorizer.Contexts);
        uint flowTag = context.FlowId;
        Assert.True(session.TryGetUdpFecFlowForTesting(flowTag, out QuicStreamUdpFlow? internalFlow));
        UdpFecSender sender = internalFlow!.UdpFecSender!;
        Assert.Equal(8, sender.EffectiveMaxBlockK);
        Assert.Equal(5, sender.EffectiveMaxParityR);
        Assert.Equal(800, sender.EffectiveMaxSymbolBytes);

        // Eight 300-byte payloads fill the negotiated k=8 block; the smaller peer limits apply.
        sender.ObserveLossBlock(5, 100);
        byte[][] payloads = Enumerable.Range(0, 8).Select(i => ThinQuicTestData.Payload(300 + i)).ToArray();
        foreach (byte[] payload in payloads) await flow.SendAsync(payload, ct);
        for (int i = 0; i < payloads.Length; i++)
        {
            EntryDatagram? reply = await flow.ReceiveAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct);
            Assert.NotNull(reply);
            Assert.Equal(payloads[i], reply!.Value.Payload.ToArray());
        }
        Assert.Equal(1, sender.BlocksClosed);
        Assert.Equal(0, sender.PlainSent);
        Assert.InRange(sender.MaxParitySentInBlock, 1, 5);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() =>
        {
            QuicStreamSessionServer.UdpFecFlowDiagnostics? d = harness.Server.GetUdpFecDiagnosticsForTesting(flowTag);
            return d is { BlocksCompleted: 1, ActiveBlocks: 0 };
        }, TimeSpan.FromSeconds(10)),
            "Server did not complete the negotiated block: " + harness.Server.GetUdpFecDiagnosticsForTesting(flowTag));
        harness.Server.SetUdpFecReceiverClockForTesting(receiverNowMs + 10_000);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() =>
        {
            QuicStreamSessionServer.UdpFecFlowDiagnostics? d = harness.Server.GetUdpFecDiagnosticsForTesting(flowTag);
            return d is { BlocksCompleted: 1, RetainedBytes: 0, ActiveBlocks: 0, TombstonesExpired: >= 1 };
        }, TimeSpan.FromSeconds(10)),
            "Server did not purge the negotiated block tombstone after its deadline: " + harness.Server.GetUdpFecDiagnosticsForTesting(flowTag));
        QuicStreamSessionServer.UdpFecFlowDiagnostics server = harness.Server.GetUdpFecDiagnosticsForTesting(flowTag)!.Value;
        Assert.Equal(0, server.MalformedDrops);
        Assert.Equal(0, server.MemoryDrops);
        Assert.Equal(0, server.CapacityDrops);
        Assert.Equal(0, server.BlockConflicts);
        Assert.Equal(0, server.BlocksExpired);
        Assert.Equal(0, server.OutOfWindowDrops);
        harness.Server.SetUdpFecReceiverClockForTesting(null);
        await flow.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == 1, TimeSpan.FromSeconds(10)));
    }


    [ThinQuicFact]
    public async Task Udp_fec_listener_keeps_plain_v1_without_datagram_transport_or_plain_udp_exit()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var created = new ConcurrentQueue<ScriptedUdpExitConnection>();
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = false, UdpFec = TailOptions(), UdpOptions = FastUdp() },
            udpConnector: EchoConnector(created), cancellationToken: ct);

        // Even a plain v1 peer that requests DATAGRAM does not get it from a TCP-UDP-FEC-only listener.
        await using (RawThinClient rawPlain = await RawThinClient.ConnectAsync(
            harness.EndPoint, ThinServerHarness.Hostname, harness.Certificates.Root, QuicStreamProtocol.AlpnText, ct, enableDatagrams: true))
        {
            Assert.False(rawPlain.Connection.IsDatagramSendEnabled);
            Assert.Equal(0, rawPlain.Connection.MaxDatagramSendSize);
        }

        // Plain UDP exits stay disabled when only udpFec enabled the listener: no handler/transport on v1.
        var plainOptions = harness.ClientOptions(enableDatagrams: true, udpOptions: FastUdp());
        await using (QuicStreamExitSession plain = harness.CreateSession(harness.Token, options: plainOptions))
        {
            await plain.StartAsync(ct);
            Assert.Equal(ClientRuntimeState.Connected, plain.State);
            Assert.False(plain.IsUdpFecProfile);
            EntryFlowDispatchException failure = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await plain.OpenUdpExitAsync(LoopbackRequest(), ct));
            Assert.Equal(EntryFlowFailure.Unavailable, failure.Failure);
            Assert.Equal(0, harness.UdpAuthorizer.Calls);
            Assert.Equal(0, harness.UdpConnector.Calls);
        }

        // Options for each offered ALPN stay isolated: plain keeps configured policy and 32 slots; profiles opt in.
        var serverOptions = new QuicStreamServerOptions
        {
            ServerCertificate = harness.Certificates.Leaf,
            Authenticator = harness.Tokens,
            EnableDatagrams = false,
            UdpFec = TailOptions(),
            ReceiveWindowBudgetBytes = QuicStreamProtocol.DefaultReceiveWindowBudgetBytes,
        };
        MsQuicServerConnectionOptions plainConnection = QuicStreamSessionServer.CreateConnectionOptionsForOfferedProtocols(
            serverOptions, [QuicStreamProtocol.Alpn]);
        Assert.False(plainConnection.EnableDatagrams);
        Assert.Equal(32, plainConnection.ReceivedDatagramQueueCapacity);
        MsQuicServerConnectionOptions udpFecConnection = QuicStreamSessionServer.CreateConnectionOptionsForOfferedProtocols(
            serverOptions, [UdpFecProtocol.Alpn]);
        Assert.True(udpFecConnection.EnableDatagrams);
        Assert.Equal(UdpFecProtocol.ReceiveQueueCapacity, udpFecConnection.ReceivedDatagramQueueCapacity);
        MsQuicServerConnectionOptions mixedPlainConnection = QuicStreamSessionServer.CreateConnectionOptionsForOfferedProtocols(
            serverOptions, [UdpFecProtocol.Alpn, QuicStreamProtocol.Alpn]);
        Assert.False(mixedPlainConnection.EnableDatagrams);

        // The UDP-FEC profile itself still negotiates DATAGRAM on the same listener and carries traffic.
        var fecOptions = harness.ClientOptions(enableDatagrams: true, udpOptions: FastUdp(), udpFec: TailOptions());
        await using QuicStreamExitSession fec = harness.CreateSession(harness.Token, options: fecOptions);
        await fec.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, fec.State);
        Assert.True(fec.IsUdpFecProfile);
        await using IEntryUdpFlow flow = await fec.OpenUdpExitAsync(LoopbackRequest(), ct);
        byte[] payload = ThinQuicTestData.Payload(48);
        await flow.SendAsync(payload, ct);
        EntryDatagram? reply = await flow.ReceiveAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.NotNull(reply);
        Assert.Equal(payload, reply!.Value.Payload.ToArray());
        await flow.DisposeAsync();
    }

    [ThinQuicFact]
    public async Task Udp_fec_malformed_hello_records_get_no_capability_reply_and_close_with_protocol_violation()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { UdpFec = TailOptions() }, cancellationToken: ct);

        byte[][] malformed =
        [
            [99, 0x02, 64, 96, 0x05, 0x78],
            [1, 0x02, 64, 96, 0x05],
            [1, 0x02, 64, 96, 0x05, 0x78, 0x00],
        ];
        foreach (byte[] hello in malformed)
        {
            await using RawThinClient raw = await RawThinClient.ConnectAsync(
                harness.EndPoint, ThinServerHarness.Hostname, harness.Certificates.Root, UdpFecProtocol.AlpnText, ct, enableDatagrams: true);
            MsQuicStream admission = await raw.OpenBidiAsync(ct);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, harness.Token, ct);
            await admission.WriteAsync(hello, completeWrites: true, ct);
            byte[] first = new byte[1];
            int bytesRead = 0;
            try
            {
                bytesRead = await admission.ReadAsync(first, ct);
            }
            catch (MsQuicException)
            {
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
            }
            Assert.Equal(0, bytesRead);
            MsQuicException closed = await raw.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
        }
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.AcceptedConnections == 0, TimeSpan.FromSeconds(5)));
    }

    [ThinQuicFact]
    public async Task Udp_fec_quarantine_is_swept_bounded_and_flow_close_quarantines_atomically()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var created = new ConcurrentQueue<ScriptedUdpExitConnection>();
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { EnableDatagrams = true, UdpFec = TailOptions(), UdpOptions = FastUdp() },
            udpConnector: EchoConnector(created), cancellationToken: ct);
        var options = harness.ClientOptions(enableDatagrams: true, udpOptions: FastUdp(), udpFec: TailOptions());
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: options);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        long now = Environment.TickCount64;

        // Both pumps sweep expired quarantine entries without any new flow reserving that tag.
        session.SetUdpFecQuarantineForTesting(0x00F001, now - 1000);
        harness.Server.SetUdpFecQuarantineForTesting(0x00F001, now - 1000);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => session.UdpFecQuarantineCountForTesting == 0 && harness.Server.GetUdpFecQuarantineCountForTesting() == 0,
            TimeSpan.FromSeconds(5)));

        // Explicit expiry checks preserve unexpired tags and admit a tag once its quarantine elapsed.
        session.SetUdpFecQuarantineForTesting(0x00F002, now - 1000);
        session.SetUdpFecQuarantineForTesting(0x00F003, now + 60000);
        session.SweepUdpFecQuarantineForTesting(now);
        Assert.Equal(1, session.UdpFecQuarantineCountForTesting);
        Assert.True(session.TryReserveUdpFecTagForTesting(0x00F002));
        session.CancelUdpFecTagReservationForTesting(0x00F002);
        Assert.False(session.TryReserveUdpFecTagForTesting(0x00F003));

        // Filling the bounded map denies further reservations until expired entries are swept.
        for (uint i = 0; i < QuicUdpFecSupport.MaxUdpFecQuarantineEntries; i++)
        {
            session.SetUdpFecQuarantineForTesting(0x100000 + i, now + 60000);
            harness.Server.SetUdpFecQuarantineForTesting(0x100000 + i, now + 60000);
        }
        Assert.True(session.UdpFecQuarantineCountForTesting >= QuicUdpFecSupport.MaxUdpFecQuarantineEntries);
        Assert.True(harness.Server.GetUdpFecQuarantineCountForTesting() >= QuicUdpFecSupport.MaxUdpFecQuarantineEntries);
        Assert.False(session.TryReserveUdpFecTagForTesting(0x200000));
        Assert.False(harness.Server.TryReserveUdpFecTagForTesting(0x200000));
        session.SweepUdpFecQuarantineForTesting(now + 120000);
        harness.Server.SweepUdpFecQuarantineForTesting(now + 120000);
        Assert.Equal(0, session.UdpFecQuarantineCountForTesting);
        Assert.Equal(0, harness.Server.GetUdpFecQuarantineCountForTesting());
        Assert.True(session.TryReserveUdpFecTagForTesting(0x200000));
        session.CancelUdpFecTagReservationForTesting(0x200000);
        Assert.True(harness.Server.TryReserveUdpFecTagForTesting(0x200000));
        harness.Server.CancelUdpFecTagReservationForTesting(0x200000);

        // A live flow tag cannot be reserved while open, during close, or while quarantine
        // is active. A deterministic per-connection clock removes scheduler-delay flakiness:
        // without it, a delayed assertion after close can legitimately outlive the <=1s
        // production quarantine window and make reuse look like a race.
        long closeNow = Environment.TickCount64;
        session.SetUdpFecQuarantineClockForTesting(closeNow);
        harness.Server.SetUdpFecQuarantineClockForTesting(closeNow);
        await using IEntryUdpFlow flow = await session.OpenUdpExitAsync(LoopbackRequest(), ct);
        UdpExitAuthorizationContext context = Assert.Single(harness.UdpAuthorizer.Contexts);
        uint liveTag = context.FlowId;
        using var stop = new CancellationTokenSource();
        int races = 0;
        int attempts = 0;
        Task probe = Task.Run(() =>
        {
            while (!stop.IsCancellationRequested)
            {
                Interlocked.Increment(ref attempts);
                if (harness.Server.TryReserveUdpFecTagForTesting(liveTag))
                {
                    Interlocked.Increment(ref races);
                    harness.Server.CancelUdpFecTagReservationForTesting(liveTag);
                }
            }
        });
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => Volatile.Read(ref attempts) > 0, TimeSpan.FromSeconds(5)));
        Assert.False(harness.Server.TryReserveUdpFecTagForTesting(liveTag));
        Assert.False(session.TryReserveUdpFecTagForTesting(liveTag));
        await flow.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == 1, TimeSpan.FromSeconds(10)));
        stop.Cancel();
        await probe;
        Assert.Equal(0, races);
        Assert.False(harness.Server.TryReserveUdpFecTagForTesting(liveTag));
        Assert.False(session.TryReserveUdpFecTagForTesting(liveTag));
        Assert.True(harness.Server.GetUdpFecQuarantineCountForTesting() >= 1);
        Assert.True(session.UdpFecQuarantineCountForTesting >= 1);

        // Expiry uses the same clock: after advancing beyond the quarantine window the
        // tag is reusable again, while a pending reservation still blocks concurrent reuse.
        long afterExpiry = closeNow + 60_000;
        harness.Server.SetUdpFecQuarantineClockForTesting(afterExpiry);
        session.SetUdpFecQuarantineClockForTesting(afterExpiry);
        Assert.True(harness.Server.TryReserveUdpFecTagForTesting(liveTag));
        Assert.False(harness.Server.TryReserveUdpFecTagForTesting(liveTag));
        harness.Server.CancelUdpFecTagReservationForTesting(liveTag);
        Assert.True(session.TryReserveUdpFecTagForTesting(liveTag));
        Assert.False(session.TryReserveUdpFecTagForTesting(liveTag));
        session.CancelUdpFecTagReservationForTesting(liveTag);
        Assert.Equal(0, harness.Server.GetUdpFecQuarantineCountForTesting());
        Assert.Equal(0, session.UdpFecQuarantineCountForTesting);

        // Stress repeated live/close transitions with concurrent reservation attempts under
        // the frozen clock; any success while the flow or quarantine is active is a bug.
        for (int iteration = 0; iteration < 8; iteration++)
        {
            await using IEntryUdpFlow cycleFlow = await session.OpenUdpExitAsync(LoopbackRequest(), ct);
            uint cycleTag = harness.UdpAuthorizer.Contexts.Last().FlowId;
            int cycleRaces = 0;
            int cycleAttempts = 0;
            using var cycleStop = new CancellationTokenSource();
            Task cycleProbe = Task.Run(() =>
            {
                while (!cycleStop.IsCancellationRequested)
                {
                    Interlocked.Increment(ref cycleAttempts);
                    if (harness.Server.TryReserveUdpFecTagForTesting(cycleTag))
                    {
                        Interlocked.Increment(ref cycleRaces);
                        harness.Server.CancelUdpFecTagReservationForTesting(cycleTag);
                    }
                }
            });
            Assert.True(await ThinQuicTestData.WaitUntilAsync(() => Volatile.Read(ref cycleAttempts) > 0, TimeSpan.FromSeconds(5)));
            await cycleFlow.DisposeAsync();
            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == iteration + 2, TimeSpan.FromSeconds(10)));
            cycleStop.Cancel();
            await cycleProbe;
            Assert.Equal(0, cycleRaces);
            Assert.False(harness.Server.TryReserveUdpFecTagForTesting(cycleTag));
            Assert.False(session.TryReserveUdpFecTagForTesting(cycleTag));
        }
    }

    [Fact]
    public void Udp_fec_runtime_options_require_explicit_datagrams_and_validate_m2_modes_and_budgets()
    {
        QuicStreamClientOptions BaseClient() => new() { TrustRoots = [], EnableDatagrams = true };
        BaseClient().Validate();
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { UdpFec = TailOptions() }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { EnableDatagrams = true, Fec = new QuicFecOptions { Enabled = true }, UdpFec = TailOptions() }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { EnableDatagrams = true, Profile = QuicStreamProfile.Http3Exit, UdpFec = TailOptions() }.Validate());
        new QuicStreamClientOptions { EnableDatagrams = true, UdpFec = new UdpFecOptions { Enabled = true, Mode = UdpFecMode.Block } }.Validate();
        new QuicStreamClientOptions { EnableDatagrams = true, UdpFec = new UdpFecOptions { Enabled = true, Mode = UdpFecMode.Both } }.Validate();
        Assert.ThrowsAny<ArgumentException>(() => new QuicStreamClientOptions { EnableDatagrams = true, UdpFec = new UdpFecOptions { Enabled = true, FlowWindowBytes = 2 * 1024 * 1024, ConnectionWindowBytes = 1024 * 1024 } }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { UdpFec = null! }.Validate());
        BearerTokenService tokens = new(new InMemoryBearerTokenStore());
        var serverOnlyUdpFec = new QuicStreamServerOptions { Authenticator = tokens, UdpFec = TailOptions() };
        serverOnlyUdpFec.Validate(requireCertificate: false);
        Assert.False(serverOnlyUdpFec.EnableDatagrams);
        new QuicStreamServerOptions { Authenticator = tokens, EnableDatagrams = true, UdpFec = TailOptions() }.Validate(requireCertificate: false);
        Assert.Throws<ArgumentException>(() => new QuicStreamServerOptions { Authenticator = tokens, EnableDatagrams = true, Profile = QuicStreamProfile.Http3Exit, UdpFec = TailOptions() }.Validate(requireCertificate: false));
        Assert.Throws<ArgumentException>(() => new QuicStreamServerOptions { Authenticator = tokens, EnableDatagrams = true, Fec = new QuicFecOptions { Enabled = true }, UdpFec = TailOptions() }.Validate(requireCertificate: false));
        new QuicStreamServerOptions { Authenticator = tokens, EnableDatagrams = true, UdpFec = new UdpFecOptions { Enabled = true, Mode = UdpFecMode.Both } }.Validate(requireCertificate: false);
        Assert.Throws<ArgumentException>(() => new QuicStreamServerOptions { Authenticator = tokens, EnableDatagrams = true, MaxConcurrentSessions = 64, UdpFec = TailOptions() }.Validate(requireCertificate: false));

        // UDP FEC options are independent from the reserved TCP FEC UDP flag.
        Assert.False(new UdpFecOptions().Enabled);
        Assert.False(new QuicFecOptions().UdpFec);
    }
}
