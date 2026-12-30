using System.Net;
using System.Net.Sockets;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic.Hosting;
using Xunit.Sdk;

namespace TsubasaSharp.QuicStreams.Tests;

[Collection(QuicStreamCollection.Name)]
public sealed class QuicStreamLoopbackTests
{
    private static readonly TimeSpan ScenarioTimeout = TimeSpan.FromSeconds(90);
    private static readonly byte[] Ipv4Open = RawIo.OpenIpv4;
    private static readonly IPAddress DestinationAddress = IPAddress.Parse("203.0.113.10");

    [ThinQuicFact]
    public async Task Admitted_thin_flow_relays_echo_and_honors_half_close()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: true);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(connector: connector, cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        Assert.Equal(QuicStreamProtocol.AlpnText, client.NegotiatedAlpn);

        MsQuicStream admission = await client.AdmitAsync(harness.Token, ct);
        MsQuicStream flow = await client.OpenBidiAsync(ct);
        Assert.NotEqual(QuicStreamProtocol.AdmissionStreamId, flow.Id);
        Assert.Equal(MsQuicStreamType.Bidirectional, flow.Type);

        byte[] payload = ThinQuicTestData.Payload(64 * 1024 + 17);
        await RawIo.WriteAsync(flow, Ipv4Open, cancellationToken: ct);
        byte[] response = await RawIo.ReadExactlyAsync(flow, TcpExitProtocol.ResponseLength, ct);
        Assert.Equal(new byte[] { 1, 0 }, response);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => exit is not null, TimeSpan.FromSeconds(5)), "Connector was not called after a successful open.");
        Assert.Equal(1, harness.Authorizer.Calls);
        Assert.Equal(1, connector.Calls);
        TcpExitAuthorizationContext context = Assert.Single(harness.Authorizer.Contexts);
        Assert.Equal((uint)flow.Id, context.FlowId);
        Assert.Equal(DestinationAddress, context.Request.DestinationAddress);
        Assert.Equal(443, context.Request.DestinationPort);
        TcpExitRequest request = Assert.Single(connector.Requests);
        Assert.Equal(DestinationAddress, request.DestinationAddress);
        Assert.Equal(443, request.DestinationPort);

        await RawIo.WriteAsync(flow, payload, cancellationToken: ct);
        byte[] echoed = await RawIo.ReadExactlyAsync(flow, payload.Length, ct);
        Assert.True(payload.AsSpan().SequenceEqual(echoed), "Echoed payload does not match the sent bytes.");
        await exit!.Written.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal(payload.Length, exit.ReceivedBytes.Length);

        flow.CompleteWrites();
        await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        byte[] eof = new byte[1];
        Assert.Equal(0, await flow.ReadAsync(eof, ct));
        await exit.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.AcceptedConnections);
        Assert.Equal(1, stats.AcceptedFlows);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == 1, TimeSpan.FromSeconds(5)));
        stats = harness.Server.Statistics;
        Assert.Equal(1, stats.CompletedFlows);
        Assert.Equal(0, stats.ActiveFlows);
        Assert.Equal(0, stats.ClientAborts);
        Assert.Equal(0, stats.ExitIoErrors);
        Assert.Equal(0, stats.RefusedFlows);
        Assert.Equal(1, stats.ActiveConnections);
        Assert.NotEmpty(harness.Server.GetConnectionStatisticsSnapshots());
    }

    [ThinQuicFact]
    public async Task Pipelined_payload_is_forwarded_only_after_success_and_ipv6_header_is_decoded()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: false);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(connector: connector, cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.AdmitAsync(harness.Token, ct);
        MsQuicStream flow = await client.OpenBidiAsync(ct);

        var ipv6Destination = IPAddress.Parse("2001:db8::5");
        byte[] ipv6Open = TcpExitProtocol.EncodeRequest(new TcpExitRequest(ipv6Destination, 8443));
        Assert.Equal(21, ipv6Open.Length);
        byte[] payload = ThinQuicTestData.Payload(32 * 1024 + 3);
        byte[] pipelined = new byte[ipv6Open.Length + payload.Length];
        ipv6Open.CopyTo(pipelined, 0);
        payload.CopyTo(pipelined, ipv6Open.Length);
        await RawIo.WriteAsync(flow, pipelined, cancellationToken: ct);

        byte[] response = await RawIo.ReadExactlyAsync(flow, 2, ct);
        Assert.Equal(new byte[] { 1, 0 }, response);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => exit is not null, TimeSpan.FromSeconds(5)));
        await exit!.Written.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => exit.ReceivedBytes.Length == payload.Length, TimeSpan.FromSeconds(5)));
        Assert.True(payload.AsSpan().SequenceEqual(exit.ReceivedBytes), "Pipelined payload was not delivered intact after Success.");
        TcpExitRequest request = Assert.Single(connector.Requests);
        Assert.Equal(ipv6Destination, request.DestinationAddress);
        Assert.Equal(8443, request.DestinationPort);
        Assert.Equal((uint)flow.Id, Assert.Single(harness.Authorizer.Contexts).FlowId);

        byte[] fromTarget = ThinQuicTestData.Payload(4096);
        exit.EnqueueData(fromTarget);
        byte[] received = await RawIo.ReadExactlyAsync(flow, fromTarget.Length, ct);
        Assert.True(fromTarget.AsSpan().SequenceEqual(received));
        exit.CompleteTargetWrites();
        Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
        flow.CompleteWrites();
        await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await exit.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
    }

    [ThinQuicFact]
    public async Task Wrong_bearer_token_is_rejected_once_and_closes_with_authentication_rejected()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.OpenBidiAsync(ct);
        Assert.Equal(0, admission.Id);
        byte[] request = MsQuicHostProtocol.EncodeAdmission(ThinQuicTestData.SyntheticToken(19));
        await RawIo.WriteAsync(admission, request, cancellationToken: ct);
        byte[] response = await RawIo.ReadExactlyAsync(admission, 1, ct);
        Assert.Equal(new byte[] { 0x01 }, response);
        Assert.Equal(0, await admission.ReadAsync(new byte[1], ct));
        admission.CompleteWrites();
        MsQuicException closed = await client.WaitClosedAsync(ct);
        Assert.Equal(QuicStreamProtocol.AuthenticationRejectedCloseCode, closed.ApplicationErrorCode);

        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.DeniedConnections);
        Assert.Equal(1, stats.AuthenticationRejections);
        Assert.Equal(0, stats.AcceptedConnections);
        Assert.Equal(0, stats.AcceptedFlows);
        Assert.Equal(0, harness.Authorizer.Calls);
        Assert.Equal(0, harness.Connector.Calls);
    }

    [ThinQuicFact]
    public async Task Revoked_and_expired_tokens_are_rejected_like_unknown_tokens()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        using IssuedBearerToken revokedToken = await harness.Tokens.IssueAsync("revoked-later", cancellationToken: ct);
        Assert.True(await harness.Tokens.RevokeAsync(revokedToken.TokenId, ct));
        using IssuedBearerToken expiredToken = await harness.Tokens.IssueAsync("short-lived", TimeSpan.FromMilliseconds(150), ct);
        await Task.Delay(450, ct);

        foreach (string token in new[] { revokedToken.RevealSecret(), expiredToken.RevealSecret() })
        {
            await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
            MsQuicStream admission = await client.OpenBidiAsync(ct);
            await RawIo.WriteAsync(admission, MsQuicHostProtocol.EncodeAdmission(token), cancellationToken: ct);
            Assert.Equal(new byte[] { 0x01 }, await RawIo.ReadExactlyAsync(admission, 1, ct));
            Assert.Equal(0, await admission.ReadAsync(new byte[1], ct));
            admission.CompleteWrites();
            MsQuicException closed = await client.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.AuthenticationRejectedCloseCode, closed.ApplicationErrorCode);
        }

        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(2, stats.DeniedConnections);
        Assert.Equal(2, stats.AuthenticationRejections);
        Assert.Equal(0, stats.AcceptedConnections);
        Assert.Equal(0, harness.Connector.Calls);
    }

    [ThinQuicFact]
    public async Task Authentication_timeout_closes_with_authentication_rejected()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var spec = new ThinServerSpec { AuthenticationTimeout = TimeSpan.FromMilliseconds(350) };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(spec, cancellationToken: ct);
        await using (RawThinClient silent = await harness.ConnectRawAsync(cancellationToken: ct))
        {
            MsQuicStream admission = await silent.OpenBidiAsync(ct);
            MsQuicException closed = await silent.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.AuthenticationRejectedCloseCode, closed.ApplicationErrorCode);
        }
        await using (RawThinClient partial = await harness.ConnectRawAsync(cancellationToken: ct))
        {
            MsQuicStream admission = await partial.OpenBidiAsync(ct);
            await RawIo.WriteAsync(admission, new byte[] { (byte)'T', (byte)'S', (byte)'1' }, cancellationToken: ct);
            MsQuicException closed = await partial.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.AuthenticationRejectedCloseCode, closed.ApplicationErrorCode);
        }

        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(2, stats.DeniedConnections);
        Assert.Equal(2, stats.AuthenticationTimeouts);
        Assert.Equal(0, stats.AuthenticationRejections);
        Assert.Equal(0, stats.AcceptedConnections);
        Assert.Equal(0, harness.Connector.Calls);
    }

    [ThinQuicFact]
    public async Task Malformed_admission_preamble_closes_with_protocol_violation_and_no_rejection_byte()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.OpenBidiAsync(ct);
        byte[] bogus = new byte[8 + 43];
        System.Text.Encoding.ASCII.GetBytes("NOPE").CopyTo(bogus, 0);
        bogus[4] = 1;
        bogus[6] = 0;
        bogus[7] = 43;
        System.Text.Encoding.ASCII.GetBytes(ThinQuicTestData.SyntheticToken(23)).CopyTo(bogus, 8);
        await RawIo.WriteAsync(admission, bogus, cancellationToken: ct);
        MsQuicException closed = await client.WaitClosedAsync(ct);
        Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.DeniedConnections);
        Assert.Equal(0, stats.AcceptedConnections);
        Assert.Equal(0, stats.AuthenticationRejections);
        Assert.Equal(0, harness.Authorizer.Calls);
        Assert.Equal(0, harness.Connector.Calls);
    }

    [ThinQuicFact]
    public async Task Extra_admission_bytes_close_with_protocol_violation()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.OpenBidiAsync(ct);
        byte[] request = MsQuicHostProtocol.EncodeAdmission(harness.Token);
        byte[] withExtra = new byte[request.Length + 1];
        request.CopyTo(withExtra, 0);
        withExtra[^1] = 0x7F;
        await RawIo.WriteAsync(admission, withExtra, cancellationToken: ct);
        MsQuicException closed = await client.WaitClosedAsync(ct);
        Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.DeniedConnections);
        Assert.Equal(0, stats.AcceptedConnections);
        Assert.Equal(0, stats.AcceptedFlows);
        Assert.Equal(0, harness.Authorizer.Calls);
        Assert.Equal(0, harness.Connector.Calls);
    }

    [ThinQuicFact]
    public async Task Delayed_admission_fin_is_accepted_cleanly_and_the_connection_stays_usable()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.OpenBidiAsync(ct);
        Assert.Equal(QuicStreamProtocol.AdmissionStreamId, admission.Id);
        await RawIo.WriteAsync(admission, MsQuicHostProtocol.EncodeAdmission(harness.Token), cancellationToken: ct);
        byte response = await MsQuicHostProtocol.ReadAdmissionResponseAsync(admission, ct);
        Assert.Equal(MsQuicHostProtocol.Accepted, response);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.AcceptedConnections == 1, TimeSpan.FromSeconds(5)));

        // A conformant client waits for Accepted before FINing; keep the admission stream half-open
        // longer than the server's acknowledgement settle window so that a cancelled server-side
        // read (STOP_SENDING 0x2002) would be observable instead of a clean half-close.
        await Task.Delay(TimeSpan.FromMilliseconds(250), ct);
        admission.CompleteWrites();
        Assert.Equal(0, await admission.ReadAsync(new byte[1], ct));

        MsQuicStream flow = await client.OpenBidiAsync(ct);
        byte[] payload = ThinQuicTestData.Payload(1024);
        await RawIo.WriteAsync(flow, Ipv4Open, cancellationToken: ct);
        byte[] status = await RawIo.ReadExactlyAsync(flow, TcpExitProtocol.ResponseLength, ct);
        Assert.Equal(new byte[] { 1, 0 }, status);
        await RawIo.WriteAsync(flow, payload, completeWrites: true, cancellationToken: ct);
        Assert.Equal(payload, await RawIo.ReadToEndAsync(flow, ct));

        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.CompletedFlows == 1 && harness.Server.Statistics.ActiveFlows == 0,
            TimeSpan.FromSeconds(5)), "The plain QUIC-STREAM/1 flow did not finish completing on the server.");
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.AcceptedConnections);
        Assert.Equal(0, stats.DeniedConnections);
        Assert.Equal(1, stats.AcceptedFlows);
        Assert.Equal(1, stats.CompletedFlows);
    }

    [ThinQuicFact]
    public async Task Extra_admission_byte_after_acceptance_closes_with_protocol_violation()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(admission, MsQuicHostProtocol.EncodeAdmission(harness.Token), cancellationToken: ct);
        byte response = await MsQuicHostProtocol.ReadAdmissionResponseAsync(admission, ct);
        Assert.Equal(MsQuicHostProtocol.Accepted, response);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.AcceptedConnections == 1, TimeSpan.FromSeconds(5)));

        // The misbehaving client keeps the admission stream open and sends one more byte well after
        // the accepted response. Extra admission bytes are a connection-level protocol violation.
        await Task.Delay(TimeSpan.FromMilliseconds(250), ct);
        await admission.WriteAsync(new byte[] { 0x5A }, completeWrites: false, ct);
        MsQuicException closed = await client.WaitClosedAsync(ct);
        Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);

        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.AcceptedConnections);
        Assert.Equal(0, stats.DeniedConnections);
        Assert.Equal(0, stats.AcceptedFlows);
        Assert.Equal(0, harness.Authorizer.Calls);
        Assert.Equal(0, harness.Connector.Calls);
    }

    [ThinQuicFact]
    public async Task Flow_open_header_on_admission_stream_closes_with_protocol_violation()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(admission, Ipv4Open, cancellationToken: ct);
        MsQuicException closed = await client.WaitClosedAsync(ct);
        Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
        Assert.Equal(0, harness.Authorizer.Calls);
        Assert.Equal(0, harness.Connector.Calls);
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
    }

    [ThinQuicFact]
    public async Task Unidirectional_streams_are_rejected_and_do_not_disturb_admitted_flows()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.AdmitAsync(harness.Token, ct);

        bool unidirectionalRejected = false;
        using (var uniTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            uniTimeout.CancelAfter(TimeSpan.FromSeconds(2));
            try
            {
                await using MsQuicStream uni = await client.OpenUniAsync(uniTimeout.Token);
                byte[] payload = new byte[256];
                for (int attempt = 0; attempt < 64; attempt++) await uni.WriteAsync(payload, completeWrites: false, uniTimeout.Token);
            }
            catch (MsQuicException)
            {
                unidirectionalRejected = true;
            }
            catch (OperationCanceledException) when (uniTimeout.IsCancellationRequested)
            {
                unidirectionalRejected = true;
            }
        }
        Assert.True(unidirectionalRejected, "The server must advertise MAX_STREAMS(uni)=0 and reject client uni streams.");

        MsQuicStream flow = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(flow, Ipv4Open, cancellationToken: ct);
        Assert.Equal(new byte[] { 1, 0 }, await RawIo.ReadExactlyAsync(flow, 2, ct));
        byte[] probe = ThinQuicTestData.Payload(97);
        await RawIo.WriteAsync(flow, probe, cancellationToken: ct);
        byte[] echoed = await RawIo.ReadExactlyAsync(flow, probe.Length, ct);
        Assert.True(probe.AsSpan().SequenceEqual(echoed));
        flow.CompleteWrites();
        Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
        Assert.Equal(1, harness.Server.Statistics.AcceptedConnections);
        Assert.Equal(0, harness.Server.Statistics.DeniedConnections);
    }

    [ThinQuicFact]
    public async Task Pre_admission_flow_is_not_connected_or_relayed_before_acceptance()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: false);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(connector: connector, cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.OpenBidiAsync(ct);
        MsQuicStream flow = await client.OpenBidiAsync(ct);
        byte[] earlyPayload = ThinQuicTestData.Payload(2048);
        byte[] headerAndPayload = new byte[Ipv4Open.Length + earlyPayload.Length];
        Ipv4Open.CopyTo(headerAndPayload, 0);
        earlyPayload.CopyTo(headerAndPayload, Ipv4Open.Length);
        await RawIo.WriteAsync(flow, headerAndPayload, cancellationToken: ct);

        await Task.Delay(350, ct);
        Assert.Equal(0, harness.Authorizer.Calls);
        Assert.Equal(0, connector.Calls);
        Assert.Null(exit);
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);

        await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, harness.Token, ct);
        byte response = await MsQuicHostProtocol.ReadAdmissionResponseAsync(admission, ct);
        Assert.Equal(MsQuicHostProtocol.Accepted, response);
        admission.CompleteWrites();

        Assert.Equal(new byte[] { 1, 0 }, await RawIo.ReadExactlyAsync(flow, 2, ct));
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => exit is not null, TimeSpan.FromSeconds(5)));
        await exit!.Written.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.True(earlyPayload.AsSpan().SequenceEqual(exit.ReceivedBytes));
        Assert.Equal(1, harness.Authorizer.Calls);
        Assert.Equal(1, connector.Calls);
        flow.CompleteWrites();
        await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        exit.CompleteTargetWrites();
        Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
        await exit.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
    }

    [ThinQuicFact]
    public async Task Malformed_open_headers_reset_with_flow_open_malformed_and_three_close_with_protocol_violation()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.AdmitAsync(harness.Token, ct);

        // Bad prefix: unsupported address family 9.
        MsQuicStream first = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(first, new byte[] { 1, 1, 9, 0, 80 }, cancellationToken: ct);
        await RawIo.ExpectResetCodeAsync(first, QuicStreamProtocol.FlowOpenMalformedCode, ct);

        // Truncated IPv6 header: valid 5-byte prefix then FIN before the remaining 16 address bytes.
        MsQuicStream second = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(second, new byte[] { 1, 1, 6, 0x20, 0xFB }, completeWrites: true, cancellationToken: ct);
        await RawIo.ExpectResetCodeAsync(second, QuicStreamProtocol.FlowOpenMalformedCode, ct);
        Assert.Equal(2, harness.Server.Statistics.MalformedOpenHeaders);

        // Third malformed header on the same connection crosses the threshold and closes the connection.
        MsQuicStream third = await client.OpenBidiAsync(ct);
        Task<MsQuicException> closedTask = client.WaitClosedAsync(ct);
        await RawIo.WriteAsync(third, new byte[] { 2, 1, 4, 0, 80, 127, 0, 0, 1 }, cancellationToken: ct);
        try
        {
            await RawIo.ExpectResetCodeAsync(third, QuicStreamProtocol.FlowOpenMalformedCode, ct);
        }
        catch (MsQuicException exception) when (exception.ApplicationErrorCode == QuicStreamProtocol.ProtocolViolationCloseCode)
        {
        }
        MsQuicException closed = await closedTask;
        Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
        Assert.Equal(3, harness.Server.Statistics.MalformedOpenHeaders);
        Assert.Equal(0, harness.Authorizer.Calls);
        Assert.Equal(0, harness.Connector.Calls);
    }

    [ThinQuicFact]
    public async Task Incomplete_open_header_times_out_with_flow_open_timeout_and_other_flows_still_work()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var spec = new ThinServerSpec { HeaderReadTimeout = TimeSpan.FromMilliseconds(350) };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(spec, cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.AdmitAsync(harness.Token, ct);

        MsQuicStream slow = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(slow, Ipv4Open[..2], cancellationToken: ct);
        await RawIo.ExpectResetCodeAsync(slow, QuicStreamProtocol.FlowOpenTimeoutCode, ct);
        Assert.Equal(1, harness.Server.Statistics.TimedOutOpenHeaders);

        MsQuicStream flow = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(flow, Ipv4Open, cancellationToken: ct);
        Assert.Equal(new byte[] { 1, 0 }, await RawIo.ReadExactlyAsync(flow, 2, ct));
        byte[] probe = ThinQuicTestData.Payload(513);
        await RawIo.WriteAsync(flow, probe, cancellationToken: ct);
        byte[] echoedProbe = await RawIo.ReadExactlyAsync(flow, probe.Length, ct);
        Assert.True(probe.AsSpan().SequenceEqual(echoedProbe));
        flow.CompleteWrites();
        Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.CompletedFlows == 1, TimeSpan.FromSeconds(5)));
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.TimedOutOpenHeaders);
        Assert.Equal(1, stats.CompletedFlows);
        Assert.Equal(1, stats.AcceptedFlows);
        Assert.Equal(0, stats.ClientAborts);
        Assert.Equal(0, stats.ExitIoErrors);
    }

    [ThinQuicFact]
    public async Task Denied_destination_returns_denied_status_then_fin_and_stop_sending_without_connecting()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var authorizer = new TestAuthorizer();
        authorizer.Handler = static (_, _) => ValueTask.FromResult(false);
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(authorizer: authorizer, cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.AdmitAsync(harness.Token, ct);

        MsQuicStream flow = await client.OpenBidiAsync(ct);
        byte[] headerWithPayload = new byte[Ipv4Open.Length + 64];
        Ipv4Open.CopyTo(headerWithPayload, 0);
        Array.Fill(headerWithPayload, (byte)0x5A, Ipv4Open.Length, 64);
        await RawIo.WriteAsync(flow, headerWithPayload, cancellationToken: ct);
        byte[] response = await RawIo.ReadExactlyAsync(flow, 2, ct);
        Assert.Equal(new byte[] { 1, (byte)TcpExitStatus.Denied }, response);
        Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
        await RawIo.ExpectSendStoppedAsync(flow, QuicStreamProtocol.FlowOpenRejectedCode, ct);

        Assert.Equal(1, authorizer.Calls);
        Assert.Equal(0, harness.Connector.Calls);
        TcpExitAuthorizationContext context = Assert.Single(authorizer.Contexts);
        Assert.Equal(DestinationAddress, context.Request.DestinationAddress);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(0, stats.ActiveFlows);
        Assert.Equal(0, stats.AcceptedFlows);
    }

    [ThinQuicFact]
    public async Task Connector_failures_return_matching_status_bytes_and_never_forward_payload()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        connector.Handler = static async (request, token) =>
        {
            switch (request.DestinationPort)
            {
                case 1111:
                    throw new SocketException((int)SocketError.ConnectionRefused);
                case 2222:
                    await Task.Delay(Timeout.Infinite, token);
                    throw new InvalidOperationException("unreachable");
                case 3333:
                    throw new SocketException((int)SocketError.HostUnreachable);
                default:
                    throw new InvalidOperationException("synthetic connector failure");
            }
        };
        var spec = new ThinServerSpec { ConnectTimeout = TimeSpan.FromMilliseconds(400) };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(spec, connector: connector, cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.AdmitAsync(harness.Token, ct);

        (int Port, TcpExitStatus Expected)[] cases =
        [
            (1111, TcpExitStatus.ConnectionRefused),
            (2222, TcpExitStatus.Timeout),
            (3333, TcpExitStatus.ConnectFailed),
            (4444, TcpExitStatus.ConnectFailed),
        ];
        foreach ((int port, TcpExitStatus expected) in cases)
        {
            MsQuicStream flow = await client.OpenBidiAsync(ct);
            byte[] header = TcpExitProtocol.EncodeRequest(new TcpExitRequest(DestinationAddress, port));
            byte[] withPayload = new byte[header.Length + 128];
            header.CopyTo(withPayload, 0);
            Array.Fill(withPayload, (byte)0x6B, header.Length, 128);
            await RawIo.WriteAsync(flow, withPayload, cancellationToken: ct);
            byte[] response = await RawIo.ReadExactlyAsync(flow, 2, ct);
            Assert.Equal(new byte[] { 1, (byte)expected }, response);
            Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
            await RawIo.ExpectSendStoppedAsync(flow, QuicStreamProtocol.FlowOpenRejectedCode, ct);
        }

        Assert.Equal(4, connector.Calls);
        Assert.Equal(4, harness.Authorizer.Calls);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == 4, TimeSpan.FromSeconds(5)));
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(0, stats.AcceptedFlows);
        Assert.Equal(0, stats.ActiveFlows);
        Assert.Equal(0, stats.ExitIoErrors);
    }

    [ThinQuicFact]
    public async Task Sixty_four_live_flows_are_admitted_and_the_sixty_fifth_gets_limit_exceeded()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        connector.Handler = static (_, _) => ValueTask.FromResult<ITcpExitConnection>(new ScriptedExitConnection(echo: false));
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(connector: connector, cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.AdmitAsync(harness.Token, ct);

        const int cap = QuicStreamProtocol.DefaultMaxConcurrentFlowsPerConnection;
        MsQuicStream[] flows = new MsQuicStream[cap];
        byte[][] headers = new byte[cap][];
        for (int i = 0; i < cap; i++)
        {
            flows[i] = await client.OpenBidiAsync(ct);
            headers[i] = TcpExitProtocol.EncodeRequest(new TcpExitRequest(DestinationAddress, (ushort)(10000 + i)));
            await RawIo.WriteAsync(flows[i], headers[i], cancellationToken: ct);
        }
        for (int i = 0; i < cap; i++)
        {
            byte[] response = await RawIo.ReadExactlyAsync(flows[i], 2, ct);
            Assert.Equal(new byte[] { 1, 0 }, response);
        }
        Assert.Equal(cap, connector.Calls);
        Assert.Equal(cap, harness.Authorizer.Calls);
        Assert.Equal(cap, harness.Server.Statistics.ActiveFlows);

        MsQuicStream overflow = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(overflow, TcpExitProtocol.EncodeRequest(new TcpExitRequest(DestinationAddress, 65000)), cancellationToken: ct);
        byte[] limitResponse = await RawIo.ReadExactlyAsync(overflow, 2, ct);
        Assert.Equal(new byte[] { 1, (byte)TcpExitStatus.LimitExceeded }, limitResponse);
        Assert.Equal(0, await overflow.ReadAsync(new byte[1], ct));
        await RawIo.ExpectSendStoppedAsync(overflow, QuicStreamProtocol.FlowOpenRejectedCode, ct);

        Assert.Equal(cap, connector.Calls);
        Assert.Equal(cap, harness.Authorizer.Calls);
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(cap, stats.ActiveFlows);
        Assert.Equal(1, stats.RefusedFlows);

        // A live flow slot frees up once its stream is cancelled, and the next flow is admitted again.
        flows[0].Abort(MsQuicAbortDirection.Both, QuicStreamProtocol.ClientAbortCode);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == cap - 1, TimeSpan.FromSeconds(10)));
        MsQuicStream replacement = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(replacement, TcpExitProtocol.EncodeRequest(new TcpExitRequest(DestinationAddress, 65001)), cancellationToken: ct);
        Assert.Equal(new byte[] { 1, 0 }, await RawIo.ReadExactlyAsync(replacement, 2, ct));
        Assert.Equal(cap + 1, connector.Calls);
    }

    [ThinQuicFact]
    public async Task Global_flow_cap_returns_limit_exceeded_across_connections_and_releases_on_close()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        connector.Handler = static (_, _) => ValueTask.FromResult<ITcpExitConnection>(new ScriptedExitConnection(echo: false));
        var spec = new ThinServerSpec { MaxConcurrentFlows = 1, MaxConcurrentFlowsPerConnection = 64 };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(spec, connector: connector, cancellationToken: ct);
        await using RawThinClient first = await harness.ConnectRawAsync(cancellationToken: ct);
        await using RawThinClient second = await harness.ConnectRawAsync(cancellationToken: ct);
        await first.AdmitAsync(harness.Token, ct);
        await second.AdmitAsync(harness.Token, ct);

        MsQuicStream firstFlow = await first.OpenBidiAsync(ct);
        await RawIo.WriteAsync(firstFlow, Ipv4Open, cancellationToken: ct);
        Assert.Equal(new byte[] { 1, 0 }, await RawIo.ReadExactlyAsync(firstFlow, 2, ct));

        MsQuicStream blocked = await second.OpenBidiAsync(ct);
        await RawIo.WriteAsync(blocked, Ipv4Open, cancellationToken: ct);
        Assert.Equal(new byte[] { 1, (byte)TcpExitStatus.LimitExceeded }, await RawIo.ReadExactlyAsync(blocked, 2, ct));
        Assert.Equal(0, await blocked.ReadAsync(new byte[1], ct));
        await RawIo.ExpectSendStoppedAsync(blocked, QuicStreamProtocol.FlowOpenRejectedCode, ct);
        Assert.Equal(1, connector.Calls);
        Assert.Equal(1, harness.Server.Statistics.RefusedFlows);

        firstFlow.Abort(MsQuicAbortDirection.Both, QuicStreamProtocol.ClientAbortCode);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(10)));
        MsQuicStream retried = await second.OpenBidiAsync(ct);
        await RawIo.WriteAsync(retried, Ipv4Open, cancellationToken: ct);
        Assert.Equal(new byte[] { 1, 0 }, await RawIo.ReadExactlyAsync(retried, 2, ct));
        Assert.Equal(2, connector.Calls);
    }

    [ThinQuicFact]
    public async Task Client_abort_resets_with_client_abort_closes_exit_socket_and_keeps_other_flows_alive()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        var exits = new System.Collections.Concurrent.ConcurrentQueue<ScriptedExitConnection>();
        connector.Handler = (_, _) =>
        {
            var connection = new ScriptedExitConnection(echo: false);
            exits.Enqueue(connection);
            return ValueTask.FromResult<ITcpExitConnection>(connection);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(connector: connector, cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.AdmitAsync(harness.Token, ct);

        MsQuicStream cancelled = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(cancelled, Ipv4Open, cancellationToken: ct);
        Assert.Equal(new byte[] { 1, 0 }, await RawIo.ReadExactlyAsync(cancelled, 2, ct));
        Assert.True(exits.TryDequeue(out ScriptedExitConnection? cancelledExit));

        MsQuicStream alive = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(alive, Ipv4Open, cancellationToken: ct);
        Assert.Equal(new byte[] { 1, 0 }, await RawIo.ReadExactlyAsync(alive, 2, ct));
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => exits.Count == 1, TimeSpan.FromSeconds(5)));
        Assert.True(exits.TryDequeue(out ScriptedExitConnection? aliveExit));
        byte[] payload = ThinQuicTestData.Payload(257);
        await RawIo.WriteAsync(alive, payload, cancellationToken: ct);
        await aliveExit!.Written.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.True(payload.AsSpan().SequenceEqual(aliveExit.ReceivedBytes));

        cancelled.Abort(MsQuicAbortDirection.Both, QuicStreamProtocol.ClientAbortCode);
        await cancelledExit!.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 1 && harness.Server.Statistics.ClientAborts == 1, TimeSpan.FromSeconds(5)));
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.ClientAborts);
        Assert.Equal(1, stats.ActiveFlows);
        Assert.Equal(0, stats.ExitIoErrors);

        byte[] fromTarget = ThinQuicTestData.Payload(1025);
        aliveExit.EnqueueData(fromTarget);
        byte[] relayed = await RawIo.ReadExactlyAsync(alive, fromTarget.Length, ct);
        Assert.True(fromTarget.AsSpan().SequenceEqual(relayed));
        aliveExit.CompleteTargetWrites();
        Assert.Equal(0, await alive.ReadAsync(new byte[1], ct));
        alive.CompleteWrites();
        await aliveExit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await aliveExit.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == 2, TimeSpan.FromSeconds(5)));
        Assert.Equal(1, harness.Server.Statistics.ClientAborts);
        Assert.Equal(0, harness.Server.Statistics.ExitIoErrors);
    }

    [ThinQuicFact]
    public async Task Exit_socket_error_after_success_resets_with_exit_io_error_not_clean_eof()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: false);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(connector: connector, cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.AdmitAsync(harness.Token, ct);
        MsQuicStream flow = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(flow, Ipv4Open, cancellationToken: ct);
        Assert.Equal(new byte[] { 1, 0 }, await RawIo.ReadExactlyAsync(flow, 2, ct));
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => exit is not null, TimeSpan.FromSeconds(5)));
        byte[] payload = ThinQuicTestData.Payload(128);
        await RawIo.WriteAsync(flow, payload, cancellationToken: ct);
        await exit!.Written.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        exit.EnqueueError(new IOException("synthetic exit socket failure"));
        MsQuicException reset = await RawIo.ExpectResetCodeAsync(flow, QuicStreamProtocol.ExitIoErrorCode, ct);
        Assert.Equal(MsQuicError.StreamAborted, reset.Error);
        await exit.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await RawIo.ExpectSendStoppedAsync(flow, QuicStreamProtocol.ExitIoErrorCode, ct);

        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.ExitIoErrors);
        Assert.Equal(0, stats.ClientAborts);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
    }

    [ThinQuicFact]
    public async Task Client_to_exit_write_failure_after_success_resets_with_exit_io_error()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        connector.Handler = (_, _) => ValueTask.FromResult<ITcpExitConnection>(new ScriptedExitConnection(echo: false) { WriteFailure = new IOException("synthetic exit write failure") });
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(connector: connector, cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        MsQuicStream admission = await client.AdmitAsync(harness.Token, ct);
        MsQuicStream flow = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(flow, Ipv4Open, cancellationToken: ct);
        Assert.Equal(new byte[] { 1, 0 }, await RawIo.ReadExactlyAsync(flow, 2, ct));
        try
        {
            await RawIo.WriteAsync(flow, ThinQuicTestData.Payload(256), cancellationToken: ct);
        }
        catch (MsQuicException exception) when (exception.ApplicationErrorCode == QuicStreamProtocol.ExitIoErrorCode)
        {
        }
        await RawIo.ExpectResetCodeAsync(flow, QuicStreamProtocol.ExitIoErrorCode, ct);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.ExitIoErrors == 1, TimeSpan.FromSeconds(5)));
        Assert.Equal(0, harness.Server.Statistics.ClientAborts);
    }

    [ThinQuicFact]
    public async Task Server_shutdown_closes_established_thin_connection_with_server_shutdown_code()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        await client.AdmitAsync(harness.Token, ct);
        Task<MsQuicException> closedTask = client.WaitClosedAsync(ct);
        await harness.Server.DisposeAsync();
        MsQuicException closed = await closedTask;
        Assert.Equal(QuicStreamProtocol.ServerShutdownCloseCode, closed.ApplicationErrorCode);
    }

    [ThinQuicFact]
    public async Task Relay_backpressure_keeps_one_outstanding_write_and_preserves_byte_order()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var writerEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseWriter = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int writeCalls = 0;
        int attemptedBytes = 0;
        ScriptedExitConnection? exit = null;
        var connector = new TestConnector();
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: true)
            {
                OnWrite = async (data, token) =>
                {
                    Interlocked.Increment(ref writeCalls);
                    Interlocked.Add(ref attemptedBytes, data.Length);
                    writerEntered.TrySetResult();
                    await releaseWriter.Task.WaitAsync(token);
                },
            };
            return ValueTask.FromResult<ITcpExitConnection>(exit);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(connector: connector, cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        await client.AdmitAsync(harness.Token, ct);

        MsQuicStream flow = await client.OpenBidiAsync(ct);
        byte[] payload = ThinQuicTestData.Payload((128 * 1024) + 123);
        await RawIo.WriteAsync(flow, Ipv4Open, cancellationToken: ct);
        byte[] status = await RawIo.ReadExactlyAsync(flow, TcpExitProtocol.ResponseLength, ct);
        Assert.Equal(new byte[] { 1, 0 }, status);
        await RawIo.WriteAsync(flow, payload, cancellationToken: ct);

        await writerEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        int callsAtGate = Volatile.Read(ref writeCalls);
        int bytesAtGate = Volatile.Read(ref attemptedBytes);
        Assert.Equal(1, callsAtGate);
        Assert.InRange(bytesAtGate, 1, QuicStreamProtocol.DefaultStreamBufferSize);

        // While the exit socket has not accepted the first relay buffer, the pump must stay
        // parked in that single WriteAsync: no second buffer is read from the client stream and
        // no extra send queue or overlapping write is created.
        await Task.Delay(TimeSpan.FromMilliseconds(300), ct);
        Assert.Equal(1, Volatile.Read(ref writeCalls));
        Assert.Equal(bytesAtGate, Volatile.Read(ref attemptedBytes));

        releaseWriter.TrySetResult();
        await RawIo.WriteAsync(flow, ReadOnlyMemory<byte>.Empty, completeWrites: true, cancellationToken: ct);
        byte[] echoed = await RawIo.ReadToEndAsync(flow, ct);
        Assert.True(payload.AsSpan().SequenceEqual(echoed), "Echoed relay bytes differ from the client payload.");
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.CompletedFlows == 1, TimeSpan.FromSeconds(5)));
        Assert.True(payload.AsSpan().SequenceEqual(exit!.ReceivedBytes), "Exit socket received bytes differ from the client payload.");
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.AcceptedFlows);
        Assert.Equal(0, stats.ClientAborts);
        Assert.Equal(0, stats.ExitIoErrors);
    }

    [ThinQuicFact]
    public async Task Malformed_open_header_counter_is_not_reset_by_successful_flows()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        await client.AdmitAsync(harness.Token, ct);

        // First malformed open: bad address family 9 -> per-flow reset 0x2003, counter = 1.
        MsQuicStream firstBad = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(firstBad, new byte[] { 1, 1, 9, 0, 80 }, cancellationToken: ct);
        await RawIo.ExpectResetCodeAsync(firstBad, QuicStreamProtocol.FlowOpenMalformedCode, ct);
        Assert.Equal(1, harness.Server.Statistics.MalformedOpenHeaders);

        // Successful flows between malformed opens must not reset the per-connection counter.
        for (int round = 0; round < 2; round++)
        {
            MsQuicStream good = await client.OpenBidiAsync(ct);
            byte[] payload = ThinQuicTestData.Payload(257 + round);
            await RawIo.WriteAsync(good, Ipv4Open, cancellationToken: ct);
            Assert.Equal(new byte[] { 1, 0 }, await RawIo.ReadExactlyAsync(good, TcpExitProtocol.ResponseLength, ct));
            await RawIo.WriteAsync(good, payload, completeWrites: true, cancellationToken: ct);
            byte[] goodEchoed = await RawIo.ReadToEndAsync(good, ct);
            Assert.True(payload.AsSpan().SequenceEqual(goodEchoed), "Echoed relay bytes differ from the client payload.");
            Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.CompletedFlows == round + 1, TimeSpan.FromSeconds(5)));
            Assert.Equal(round + 1, harness.Server.Statistics.AcceptedFlows);
            Assert.Equal(round + 1, harness.Server.Statistics.MalformedOpenHeaders);
            if (round == 0)
            {
                // Second malformed open: truncated IPv6 header -> reset 0x2003, counter = 2.
                MsQuicStream secondBad = await client.OpenBidiAsync(ct);
                await RawIo.WriteAsync(secondBad, new byte[] { 1, 1, 6, 0x20, 0xFB }, completeWrites: true, cancellationToken: ct);
                await RawIo.ExpectResetCodeAsync(secondBad, QuicStreamProtocol.FlowOpenMalformedCode, ct);
                Assert.Equal(2, harness.Server.Statistics.MalformedOpenHeaders);
            }
        }

        // Third malformed open, after two successful flows, still crosses the per-connection threshold.
        MsQuicStream thirdBad = await client.OpenBidiAsync(ct);
        Task<MsQuicException> closedTask = client.WaitClosedAsync(ct);
        await RawIo.WriteAsync(thirdBad, new byte[] { 2, 1, 4, 0, 80, 127, 0, 0, 1 }, cancellationToken: ct);
        try
        {
            await RawIo.ExpectResetCodeAsync(thirdBad, QuicStreamProtocol.FlowOpenMalformedCode, ct);
        }
        catch (MsQuicException exception) when (exception.ApplicationErrorCode == QuicStreamProtocol.ProtocolViolationCloseCode)
        {
        }
        MsQuicException closed = await closedTask;
        Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(3, stats.MalformedOpenHeaders);
        Assert.Equal(2, stats.AcceptedFlows);
        Assert.Equal(2, stats.CompletedFlows);
        Assert.Equal(2, harness.Authorizer.Calls);
        Assert.Equal(2, harness.Connector.Calls);
    }

    [ThinQuicFact]
    public async Task Admission_capacity_returns_capacity_exceeded_close_and_recovers_after_release()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { MaxConcurrentSessions = 1 }, cancellationToken: ct);
        RawThinClient first = await harness.ConnectRawAsync(cancellationToken: ct);
        try
        {
            await first.AdmitAsync(harness.Token, ct);
            await using RawThinClient second = await harness.ConnectRawAsync(cancellationToken: ct);
            MsQuicException capacityClosed = await second.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.CapacityExceededCloseCode, capacityClosed.ApplicationErrorCode);
            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () => harness.Server.Statistics.CapacityDeniedConnections == 1, TimeSpan.FromSeconds(5)),
                "The server did not record the capacity-denied connection.");

            QuicStreamServerStatistics stats = harness.Server.Statistics;
            Assert.Equal(1, stats.AcceptedConnections);
            Assert.Equal(1, stats.ActiveConnections);
            Assert.Equal(1, stats.CapacityDeniedConnections);
            Assert.Equal(0, stats.DeniedConnections);
            Assert.Equal(0, stats.AuthenticationRejections);
            Assert.Equal(0, stats.AcceptedFlows);
            Assert.Equal(0, harness.Authorizer.Calls);
            Assert.Equal(0, harness.Connector.Calls);

            await first.DisposeAsync();
            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () => harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(10)),
                "Closing the admitted connection did not release its session slot.");

            await using RawThinClient third = await harness.ConnectRawAsync(cancellationToken: ct);
            await third.AdmitAsync(harness.Token, ct);
            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () => harness.Server.Statistics.AcceptedConnections == 2, TimeSpan.FromSeconds(5)),
                "The server did not record the admitted replacement connection.");
            stats = harness.Server.Statistics;
            Assert.Equal(2, stats.AcceptedConnections);
            Assert.Equal(1, stats.ActiveConnections);
            Assert.Equal(1, stats.CapacityDeniedConnections);
            Assert.Equal(0, stats.DeniedConnections);
        }
        finally
        {
            await first.DisposeAsync();
        }
    }

    [ThinQuicFact]
    public async Task Exit_to_client_backpressure_pauses_the_exit_reader_and_preserves_byte_order()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            var created = new ScriptedExitConnection(echo: false);
            exit = created;
            return ValueTask.FromResult<ITcpExitConnection>(created);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(
            harness.Token,
            options: harness.ClientOptions(
                streamWindow: 1 << 20,
                streamBuffer: 64 << 10,
                connectionWindow: 1 << 20,
                idleTimeout: TimeSpan.FromSeconds(30)));
        await session.StartAsync(ct);
        IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(DestinationAddress, 443), ct);
        Assert.NotNull(exit);

        byte[] payload = ThinQuicTestData.Payload(8 * 1024 * 1024);
        exit!.EnqueueData(payload);
        exit.CompleteTargetWrites();

        // The client deliberately does not read for now. The server fills the peer's receive
        // window and MsQuic's native send buffer until WriteAsync parks; it must then stop
        // reading the exit socket well before consuming the 8 MiB target payload.
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => exit.BytesReadFromTarget >= 1 << 20, TimeSpan.FromSeconds(10)),
            $"The server did not fill the client receive window (read {exit.BytesReadFromTarget} bytes).");
        long bytesAtGate = exit.BytesReadFromTarget;
        for (int sample = 0; sample < 20 && bytesAtGate < payload.Length / 2; sample++)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(500), ct);
            long current = exit.BytesReadFromTarget;
            if (current == bytesAtGate)
            {
                break;
            }

            bytesAtGate = current;
        }

        // MsQuic's native send buffering may accept more than the peer's advertised 1 MiB receive
        // window before WriteAsync parks; the application still holds one 16 KiB buffer and one
        // in-flight write, and stops reading the exit socket once that native send buffer is full.
        Assert.True(bytesAtGate < payload.Length / 2,
            $"The exit reader did not pause under backpressure (read {bytesAtGate} of {payload.Length} bytes).");
        int readsAtGate = exit.ReadCalls;
        await Task.Delay(TimeSpan.FromMilliseconds(500), ct);
        Assert.Equal(bytesAtGate, exit.BytesReadFromTarget);
        Assert.InRange(exit.ReadCalls, readsAtGate, readsAtGate + 1);

        byte[] received = await ReadFlowToEndAsync(flow, ct);
        Assert.True(payload.AsSpan().SequenceEqual(received), "The server-to-client relay changed or reordered bytes after backpressure released.");
        await flow.CompleteWritesAsync(ct);
        await flow.DisposeAsync();
        await exit.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.CompletedFlows == 1 && harness.Server.Statistics.ActiveFlows == 0,
            TimeSpan.FromSeconds(5)), "The flow was not accounted as completed.");
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.AcceptedFlows);
        Assert.Equal(1, stats.CompletedFlows);
        Assert.Equal(0, stats.ActiveFlows);
        Assert.Equal(0, stats.ClientAborts);
        Assert.Equal(0, stats.ExitIoErrors);
        Assert.Equal(0, stats.RefusedFlows);
        Assert.Equal(1, harness.Authorizer.Calls);
        Assert.Equal(1, harness.Connector.Calls);
    }

    [ThinQuicFact]
    public async Task Failed_success_status_write_counts_the_client_abort_and_releases_the_only_flow_slot()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connectorEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseConnector = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var exits = new System.Collections.Concurrent.ConcurrentQueue<ScriptedExitConnection>();
        var connector = new TestConnector();
        connector.Handler = async (_, token) =>
        {
            connectorEntered.TrySetResult();
            await releaseConnector.Task.WaitAsync(token);
            var created = new ScriptedExitConnection(echo: true);
            exits.Enqueue(created);
            return (ITcpExitConnection)created;
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { MaxConcurrentFlowsPerConnection = 1 }, connector: connector, cancellationToken: ct);
        await using RawThinClient client = await harness.ConnectRawAsync(cancellationToken: ct);
        await client.AdmitAsync(harness.Token, ct);

        MsQuicStream rejectedByClient = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(rejectedByClient, Ipv4Open, cancellationToken: ct);
        await connectorEntered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        // STOP_SENDING(0x2001) before the server writes the Success status makes that status write fail.
        rejectedByClient.Abort(MsQuicAbortDirection.Read, QuicStreamProtocol.ClientAbortCode);
        await Task.Delay(TimeSpan.FromMilliseconds(200), ct);
        releaseConnector.TrySetResult();

        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.CompletedFlows == 1 && harness.Server.Statistics.ActiveFlows == 0,
            TimeSpan.FromSeconds(10)), "A failed Success-status write did not complete and release the flow.");
        Assert.True(exits.TryDequeue(out ScriptedExitConnection? firstExit));
        await firstExit!.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        QuicStreamServerStatistics firstStats = harness.Server.Statistics;
        Assert.Equal(1, firstStats.AcceptedFlows);
        Assert.Equal(1, firstStats.CompletedFlows);
        Assert.Equal(0, firstStats.ActiveFlows);
        Assert.Equal(1, firstStats.ClientAborts);
        Assert.Equal(0, firstStats.ExitIoErrors);
        Assert.Equal(0, firstStats.RefusedFlows);
        Assert.Equal(0, firstStats.MalformedOpenHeaders);
        Assert.Equal(1, connector.Calls);

        // The single flow slot must be reusable immediately for an ordinary echoed flow.
        MsQuicStream next = await client.OpenBidiAsync(ct);
        await RawIo.WriteAsync(next, Ipv4Open, cancellationToken: ct);
        Assert.Equal(new byte[] { 1, (byte)TcpExitStatus.Success }, await RawIo.ReadExactlyAsync(next, 2, ct));
        byte[] payload = ThinQuicTestData.Payload(4096 + 17);
        await RawIo.WriteAsync(next, payload, completeWrites: true, cancellationToken: ct);
        byte[] echoed = await RawIo.ReadToEndAsync(next, ct);
        Assert.True(payload.AsSpan().SequenceEqual(echoed), "The flow opened after the failed status write did not echo intact.");

        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.CompletedFlows == 2 && harness.Server.Statistics.ActiveFlows == 0,
            TimeSpan.FromSeconds(5)), "The replacement flow did not complete.");
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(2, stats.AcceptedFlows);
        Assert.Equal(2, stats.CompletedFlows);
        Assert.Equal(0, stats.ActiveFlows);
        Assert.Equal(1, stats.ClientAborts);
        Assert.Equal(0, stats.ExitIoErrors);
        Assert.Equal(0, stats.RefusedFlows);
        Assert.Equal(2, connector.Calls);
    }

    private static async Task<byte[]> ReadFlowToEndAsync(IEntryTcpFlow flow, CancellationToken ct)
    {
        using var received = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        while (true)
        {
            int read = await flow.ReadAsync(buffer, ct);
            if (read == 0) return received.ToArray();
            received.Write(buffer, 0, read);
        }
    }
}
