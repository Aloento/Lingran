using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic;
using TsubasaSharp.ServerHost;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using ClientHostType = TsubasaSharp.ClientHost.ClientHost;

namespace TsubasaSharp.MsQuic.Hosting.Tests;

[Collection(MsQuicHostCollection.Name)]
public sealed class MsQuicHostLoopbackTests
{
    private static readonly TimeSpan ScenarioTimeout = TimeSpan.FromSeconds(90);
    private static readonly IPAddress DestinationAddress = IPAddress.Parse("203.0.113.10");
    private const int DestinationPort = 443;

    [MsQuicHostFact]
    public async Task Authenticated_direct_quic_hosts_roundtrip_ts1_tcp_exit_echo_and_half_close()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ServerHarness harness = await ServerHarness.StartAsync(ct);

        await using ClientHostType host = CreateClientHost(harness, harness.Token, ServerHarness.Hostname, harness.Certificates.Root);
        await host.StartAsync(ct);

        ClientHostStatus status = host.Status;
        Assert.Equal(ClientHostState.Running, status.State);
        ClientHostExitStatus exit = Assert.Single(status.Exits);
        Assert.Equal(MsQuicHostTestData.NodeA, exit.NodeId);
        Assert.Equal(ClientRuntimeState.Connected, exit.State);
        Assert.Equal(ClientCarrierKind.NativeQuic, exit.CurrentCarrier);
        Assert.NotNull(status.LocalProxyEndPoint);
        Assert.Equal(0, status.ActiveConnections);

        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => harness.Server.DirectServer.AcceptedSessions == 1 && harness.Server.DirectServer.ActiveSessions == 1,
            TimeSpan.FromSeconds(5)));
        Assert.Equal(0, harness.Server.DirectServer.DeniedConnections);
        Assert.Equal(1, Volatile.Read(ref harness.HandlerCalls));
        Ts1Session session = await harness.SessionSeen.Task.WaitAsync(ct);
        Assert.Equal(Ts1CarrierKind.QuicNative, session.CarrierKind);

        using TcpClient client = await ConnectSocks5Async(status.LocalProxyEndPoint!.Port, ct);
        byte[] payload = CreatePayload(1024 * 1024 + 257);
        NetworkStream stream = client.GetStream();
        await stream.WriteAsync(payload, ct);
        client.Client.Shutdown(SocketShutdown.Send);
        byte[] echoed = await ReadToEndAsync(stream, ct);

        Assert.Equal(payload.Length, echoed.Length);
        Assert.True(payload.AsSpan().SequenceEqual(echoed), "The direct MsQuic TS1 echo changed at least one byte.");
        TcpExitRequest request = await harness.LastRequest.Task.WaitAsync(ct);
        Assert.Equal(DestinationAddress, request.DestinationAddress);
        Assert.Equal(DestinationPort, request.DestinationPort);
        Assert.Equal(1, Volatile.Read(ref harness.AcceptedFlows));
        Assert.Equal(payload.Length, Volatile.Read(ref harness.EchoedBytes));
        Assert.Empty(harness.HandlerErrors);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => host.Status.ActiveConnections == 0, TimeSpan.FromSeconds(5)),
            "The client-host TCP entry did not observe the echoed half-close.");

        await host.StopAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(ClientHostState.Stopped, host.Status.State);
        Assert.Null(host.Status.LocalProxyEndPoint);
        Assert.Equal(0, host.Status.ActiveConnections);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => session.IsClosed && harness.Server.DirectServer.ActiveSessions == 0,
            TimeSpan.FromSeconds(10)));
        Assert.Equal(1, harness.Server.DirectServer.AcceptedSessions);
        Assert.Equal(0, harness.Server.DirectServer.DeniedConnections);
        Assert.Equal(1, Volatile.Read(ref harness.HandlerCalls));
        Assert.Equal(1, Volatile.Read(ref harness.AcceptedFlows));
        Assert.Empty(harness.HandlerErrors);

        await host.DisposeAsync();
    }

    [MsQuicHostFact]
    public async Task Direct_host_rejects_bad_bearer_token_and_wrong_server_name_before_any_ts1_admission()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ServerHarness harness = await ServerHarness.StartAsync(ct);

        await AssertClientStartFailsAsync(
            harness,
            "msquic-host-rejected-bearer",
            ServerHarness.Hostname,
            MsQuicHostTestData.SyntheticToken(seed: 9),
            harness.Certificates.Root,
            ct);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => harness.Server.DirectServer.DeniedConnections >= 1, TimeSpan.FromSeconds(5)),
            "The server did not account for a rejected bearer admission.");

        await AssertClientStartFailsAsync(
            harness,
            "msquic-host-wrong-server-name",
            "wrong." + ServerHarness.Hostname,
            harness.Token,
            harness.Certificates.Root,
            ct);

        Assert.Equal(0, Volatile.Read(ref harness.HandlerCalls));
        Assert.Equal(0, harness.Server.DirectServer.AcceptedSessions);
        Assert.Equal(0, harness.Server.DirectServer.ActiveSessions);
        Assert.Equal(0, Volatile.Read(ref harness.AcceptedFlows));
        Assert.Empty(harness.HandlerErrors);
        Assert.False(sessionSeen(harness));
    }

    [MsQuicHostFact]
    public async Task Optin_unreliable_messages_roundtrip_over_real_quic_datagram_after_bearer_admission()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var datagramOptions = new MsQuicDatagramOptions
        {
            SendWindowBytes = 16 * 1024,
            MaxOutstandingSends = 4,
            ReceiveQueueCapacity = 16,
        };
        await using ServerHarness harness = await ServerHarness.StartAsync(
            ct, enableUnreliableDatagrams: true, datagramOptions: datagramOptions);
        await using ClientHostType host = CreateClientHost(
            harness, harness.Token, ServerHarness.Hostname, harness.Certificates.Root,
            enableUnreliableDatagrams: true, datagramOptions: datagramOptions);

        await host.StartAsync(ct);
        Assert.Equal(ClientHostState.Running, host.Status.State);
        ClientHostExitStatus exit = Assert.Single(host.Status.Exits);
        Assert.Equal(ClientRuntimeState.Connected, exit.State);
        Assert.Equal(ClientCarrierKind.NativeQuic, exit.CurrentCarrier);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => harness.Server.DirectServer.AcceptedSessions == 1 && harness.Server.DirectServer.ActiveSessions == 1,
            TimeSpan.FromSeconds(10)));
        Assert.Equal(0, harness.Server.DirectServer.DeniedConnections);

        var runtimeField = typeof(ClientHostType).GetField("_orderedRuntimes", BindingFlags.Instance | BindingFlags.NonPublic);
        Assert.NotNull(runtimeField);
        Ts1SessionRuntime[] runtimes = Assert.IsType<Ts1SessionRuntime[]>(runtimeField!.GetValue(host));
        Ts1SessionRuntime runtime = Assert.Single(runtimes);
        Ts1Session clientSession = runtime.CurrentSession ?? throw new InvalidOperationException("The client host has no live TS1 session.");
        Ts1Session serverSession = await harness.SessionSeen.Task.WaitAsync(ct);
        MsQuicTs1Carrier clientCarrier = GetCarrier(clientSession);
        MsQuicTs1Carrier serverCarrier = GetCarrier(serverSession);
        Assert.Equal(MsQuicTs1CarrierTransport.UnreliableDatagram, clientCarrier.Transport);
        Assert.Equal(MsQuicTs1CarrierTransport.UnreliableDatagram, serverCarrier.Transport);
        Assert.Equal(clientCarrier.Mps, serverCarrier.Mps);
        Assert.Same(datagramOptions, clientCarrier.DatagramOptions);

        Ts1Flow flow = await runtime.OpenUnreliableMessagesAsync(cancellationToken: ct);
        Assert.Equal(FlowKind.UnreliableMessages, flow.Kind);
        await flow.WaitUntilEstablishedAsync(ct);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => Volatile.Read(ref harness.AcceptedMessageFlows) == 1, TimeSpan.FromSeconds(5)),
            "The server handler did not accept the TS1 UnreliableMessages flow.");
        Assert.Equal(0, clientCarrier.DatagramPacketsSent);
        Assert.Equal(0, serverCarrier.DatagramPacketsReceived);

        int[] sizes = [1, 8, 1000, 1200];
        foreach (int size in sizes)
        {
            byte[] message = CreatePayload(size);
            await SendUnreliableMessageAsync(flow, message, ct);
            byte[] echoed = await ReceiveUnreliableMessageAsync(flow, ct);
            Assert.Equal(message, echoed);
        }

        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => clientCarrier.DatagramSendsCompleted + clientCarrier.DatagramSendsFaulted >= clientCarrier.DatagramPacketsSent
                  && clientCarrier.DatagramOutstandingSends == 0 && clientCarrier.DatagramOutstandingBytes == 0,
            TimeSpan.FromSeconds(10)), "The wrapper datagram sends did not settle.");
        Assert.True(clientCarrier.DatagramPacketsSent >= sizes.Length, "The actual TS1 messages did not use QUIC DATAGRAM sends.");
        Assert.True(clientCarrier.DatagramPacketsReceived >= sizes.Length, "The client did not receive echoed TS1 records as QUIC DATAGRAMs.");
        Assert.True(serverCarrier.DatagramPacketsSent >= sizes.Length);
        Assert.True(serverCarrier.DatagramPacketsReceived >= sizes.Length);
        Assert.Equal(0, clientCarrier.DatagramSendsFaulted);
        Assert.Equal(0, serverCarrier.DatagramSendsFaulted);
        Assert.Equal(0, clientCarrier.DatagramProtocolViolations);
        Assert.Equal(0, serverCarrier.DatagramProtocolViolations);
        Assert.True(clientCarrier.DatagramSendsCompleted > 0);
        Assert.True(serverCarrier.DatagramSendsCompleted > 0);
        Assert.InRange(clientCarrier.DatagramOutstandingBytes, 0, datagramOptions.SendWindowBytes);
        Assert.InRange(clientCarrier.DatagramOutstandingSends, 0, datagramOptions.MaxOutstandingSends);
        Assert.Equal(sizes.Order(), harness.EchoedMessageSizes.Order());
        Assert.Equal(sizes.Length, Volatile.Read(ref harness.EchoedMessages));
        Assert.False(flow.IsClosed);
        Assert.Empty(harness.HandlerErrors);

        // The same opted-in hybrid connection must keep ordinary TS1 reliable flows on the
        // authenticated stream and remain interoperable with the real local proxy entry.
        using TcpClient reliableClient = await ConnectSocks5Async(host.Status.LocalProxyEndPoint!.Port, ct);
        byte[] reliablePayload = CreatePayload(4097);
        NetworkStream reliableStream = reliableClient.GetStream();
        await reliableStream.WriteAsync(reliablePayload, ct);
        reliableClient.Client.Shutdown(SocketShutdown.Send);
        byte[] reliableEcho = await ReadToEndAsync(reliableStream, ct);
        Assert.Equal(reliablePayload, reliableEcho);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => Volatile.Read(ref harness.AcceptedFlows) == 1
                  && Volatile.Read(ref harness.EchoedBytes) == reliablePayload.Length,
            TimeSpan.FromSeconds(10)));
        Assert.Empty(harness.HandlerErrors);

        await host.StopAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(ClientHostState.Stopped, host.Status.State);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => serverSession.IsClosed && harness.Server.DirectServer.ActiveSessions == 0,
            TimeSpan.FromSeconds(10)));
        Assert.Equal(1, harness.Server.DirectServer.AcceptedSessions);
        Assert.Equal(0, harness.Server.DirectServer.DeniedConnections);
        await host.DisposeAsync();
    }

    [MsQuicHostFact]
    public async Task Optin_datagram_client_rejects_an_unopted_server_without_stream_fallback()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ServerHarness harness = await ServerHarness.StartAsync(ct);
        await using ClientHostType host = CreateClientHost(
            harness, harness.Token, ServerHarness.Hostname, harness.Certificates.Root,
            enableUnreliableDatagrams: true);

        ClientHostStartException exception = await Assert.ThrowsAsync<ClientHostStartException>(
            () => host.StartAsync(ct));
        Assert.True(
            exception.Code is "client_host.no_eligible_carrier" or "client_host.authentication_or_security_fault",
            "Unexpected start refusal: " + exception.Code);
        Assert.Equal(ClientHostState.Faulted, host.Status.State);
        Assert.Null(host.Status.LocalProxyEndPoint);
        Assert.Equal(0, harness.Server.DirectServer.AcceptedSessions);
        Assert.Equal(0, Volatile.Read(ref harness.HandlerCalls));
        Assert.Empty(harness.HandlerErrors);
        await host.DisposeAsync();
    }

    [MsQuicHostFact]
    public async Task Optin_datagram_rejects_bad_bearer_token_before_any_ts1_session_admission()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ServerHarness harness = await ServerHarness.StartAsync(ct, enableUnreliableDatagrams: true);
        await AssertClientStartFailsAsync(
            harness,
            "msquic-host-datagram-rejected-bearer",
            ServerHarness.Hostname,
            MsQuicHostTestData.SyntheticToken(seed: 9),
            harness.Certificates.Root,
            ct,
            enableUnreliableDatagrams: true);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => harness.Server.DirectServer.DeniedConnections >= 1, TimeSpan.FromSeconds(5)));
        Assert.Equal(0, harness.Server.DirectServer.AcceptedSessions);
        Assert.Equal(0, Volatile.Read(ref harness.HandlerCalls));
        Assert.False(harness.SessionSeen.Task.IsCompleted);
        Assert.Empty(harness.HandlerErrors);
    }

    [MsQuicHostFact]
    public async Task Preadmission_datagrams_are_discarded_and_never_surface_in_the_ts1_session()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var datagramOptions = new MsQuicDatagramOptions
        {
            SendWindowBytes = 16 * 1024,
            ReceiveQueueCapacity = 16,
        };
        await using ServerHarness harness = await ServerHarness.StartAsync(
            ct, enableUnreliableDatagrams: true, datagramOptions: datagramOptions);
        MsQuicSessionServer server = harness.Server.DirectServer;
        var gateEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        server.BeforeAcceptedResponse = async token =>
        {
            gateEntered.TrySetResult();
            await releaseGate.Task.WaitAsync(token);
        };

        var validator = new MsQuicStrictCertificateValidator([harness.Certificates.Root], ServerHarness.Hostname, TimeProvider.System);
        var options = new MsQuicClientConnectionOptions
        {
            RemoteEndPoint = harness.Server.DirectEndPoint,
            IdleTimeout = TimeSpan.FromSeconds(30),
            EnableDatagrams = true,
            ReceivedDatagramQueueCapacity = datagramOptions.ReceiveQueueCapacity,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = ServerHarness.Hostname,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [MsQuicHostProtocol.DatagramAlpn],
                RemoteCertificateValidationCallback = validator.Callback,
            },
        };

        MsQuicConnection? connection = null;
        MsQuicStream? stream = null;
        Ts1Session? session = null;
        try
        {
            connection = await MsQuicConnection.ConnectAsync(options, ct);
            Assert.Equal(MsQuicHostProtocol.DatagramAlpnText, connection.NegotiatedApplicationProtocol.ToString());
            Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                () => connection.IsDatagramSendEnabled && connection.MaxDatagramSendSize >= 64,
                TimeSpan.FromSeconds(5)), "The raw hybrid test connection did not negotiate QUIC DATAGRAM.");
            stream = await connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, ct);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(stream, harness.Token, ct);
            int offered = Math.Min(16 * 1024, connection.MaxDatagramSendSize);
            await MsQuicHostProtocol.WriteDatagramRequestOfferAsync(stream, offered, ct);
            await gateEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

            byte[] preadmission = new byte[64];
            Array.Fill(preadmission, (byte)0xEE);
            await connection.SendDatagramAsync(preadmission, ct);
            await Task.Delay(500, ct);
            releaseGate.TrySetResult();

            (byte response, int chosenMps, byte[] admissionTag) = await MsQuicHostProtocol.ReadDatagramAdmissionResponseAsync(stream, ct);
            Assert.Equal(MsQuicHostProtocol.Accepted, response);
            Assert.InRange(chosenMps, 64, offered);
            Assert.Equal(MsQuicHostProtocol.DatagramAdmissionTagLength, admissionTag.Length);
            Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                () => Volatile.Read(ref harness.HandlerCalls) == 1, TimeSpan.FromSeconds(10)));
            session = await harness.SessionSeen.Task.WaitAsync(ct);
            Assert.True(
                server.PreAdmissionDatagramsDiscarded >= 1,
                $"The server did not account for the discarded pre-admission datagram. Discarded={server.PreAdmissionDatagramsDiscarded}; accepted={server.AcceptedSessions}; denied={server.DeniedConnections}.");
            await Task.Delay(150, ct);

            MsQuicTs1Carrier carrier = GetCarrier(session);
            Assert.False(session.IsClosed);
            Assert.Equal(0, carrier.DatagramPacketsReceived);
            Assert.Equal(0, carrier.DatagramPacketsSent);
            Assert.Equal(0, carrier.DatagramProtocolViolations);
            Assert.Equal(1, server.AcceptedSessions);
            Assert.Equal(0, server.DeniedConnections);
            Assert.Empty(harness.HandlerErrors);

            // A datagram that arrives after admission but was sent before the server issued its
            // random tag must not reach TS1. Tag validation fails closed on that connection.
            await connection.SendDatagramAsync(preadmission, ct);
            Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                () => carrier.DatagramProtocolViolations == 1 && session.IsClosed,
                TimeSpan.FromSeconds(10)), "An untagged late datagram was not rejected.");
            Assert.Equal(0, carrier.DatagramPacketsReceived);
            Assert.Equal(1, server.AcceptedSessions);
            Assert.Equal(0, server.DeniedConnections);
        }
        finally
        {
            releaseGate.TrySetResult();
            if (stream is not null) await stream.DisposeAsync();
            if (connection is not null) await connection.DisposeAsync();
        }

        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => session!.IsClosed && server.ActiveSessions == 0, TimeSpan.FromSeconds(10)));
    }

    [MsQuicHostFact]
    public async Task Accepted_response_is_written_before_the_authenticated_ts1_session_is_created()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ServerHarness harness = await ServerHarness.StartAsync(ct);
        MsQuicSessionServer server = harness.Server.DirectServer;
        var gateEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        server.BeforeAcceptedResponse = async token =>
        {
            gateEntered.TrySetResult();
            await releaseGate.Task.WaitAsync(token);
        };

        var validator = new MsQuicStrictCertificateValidator([harness.Certificates.Root], ServerHarness.Hostname, TimeProvider.System);
        var options = new MsQuicClientConnectionOptions
        {
            RemoteEndPoint = harness.Server.DirectEndPoint,
            IdleTimeout = TimeSpan.FromSeconds(30),
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = ServerHarness.Hostname,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [MsQuicHostProtocol.Alpn],
                RemoteCertificateValidationCallback = validator.Callback,
            },
        };

        MsQuicConnection? connection = null;
        MsQuicStream? stream = null;
        try
        {
            connection = await MsQuicConnection.ConnectAsync(options, ct);
            Assert.Equal(MsQuicHostProtocol.AlpnText, connection.NegotiatedApplicationProtocol.ToString());
            stream = await connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, ct);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(stream, harness.Token, ct);
            await gateEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

            // Authentication succeeded, but the Accepted byte has not been handed to the
            // stream writer yet. No Ts1ServerSession/carrier/receive loop may exist.
            Assert.Equal(0, server.AcceptedSessions);
            Assert.Equal(0, server.ActiveSessions);
            Assert.Equal(0, Volatile.Read(ref harness.HandlerCalls));
            Assert.False(harness.SessionSeen.Task.IsCompleted);

            releaseGate.TrySetResult();
            Assert.Equal(MsQuicHostProtocol.Accepted, await MsQuicHostProtocol.ReadAdmissionResponseAsync(stream, ct));
            Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                () => server.AcceptedSessions == 1 && Volatile.Read(ref harness.HandlerCalls) == 1,
                TimeSpan.FromSeconds(10)), "The server did not create the TS1 session after writing Accepted.");
            Assert.Equal(0, server.DeniedConnections);
        }
        finally
        {
            releaseGate.TrySetResult();
            if (stream is not null) await stream.DisposeAsync();
            if (connection is not null) await connection.DisposeAsync();
        }
    }

    [MsQuicHostFact]
    public async Task Disposing_server_with_a_live_peer_escalates_to_native_silent_shutdown()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ServerHarness harness = await ServerHarness.StartAsync(ct);
        MsQuicSessionServer server = harness.Server.DirectServer;
        await using ClientHostType host = CreateClientHost(harness, harness.Token, ServerHarness.Hostname, harness.Certificates.Root);
        await host.StartAsync(ct);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => server.AcceptedSessions == 1 && server.ActiveSessions == 1,
            TimeSpan.FromSeconds(10)));

        Stopwatch clock = Stopwatch.StartNew();
        await server.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(15), ct);
        clock.Stop();
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), "Server disposal with a live direct peer exceeded the bounded test window.");
        Assert.True(server.SilentEscalations >= 1,
            "The server closed a live direct peer without using the native SILENT escalation. " +
            $"escalations={server.SilentEscalations}, fallbacks={server.SilentEscalationFallbacks}.");
        Assert.Equal(0, server.SilentEscalationFallbacks);
        Assert.Equal(0, server.ActiveAdmissionSlots);
        Assert.Equal(0, server.WaitingForDrain);
        Assert.Equal(0, server.ConnectionRunCount);
        Assert.Equal(0, server.TrackedTaskCount);
    }

    [MsQuicHostFact]
    public async Task Stalled_teardown_does_not_block_recovered_admission_capacity_and_dispose_reports_timeout()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ServerHarness harness = await ServerHarness.StartAsync(
            ct, maxConcurrentSessions: 1, shutdownTimeout: TimeSpan.FromSeconds(5));
        harness.TolerateDisposalFailure = true;
        MsQuicSessionServer server = harness.Server.DirectServer;
        Task? disposalTask = null;
        var firstTeardownEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseTeardown = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int interceptions = 0;
        server.CloseConnectionInterceptor = async (connection, closeCode, proceed) =>
        {
            Interlocked.Increment(ref interceptions);
            firstTeardownEntered.TrySetResult();
            await releaseTeardown.Task.WaitAsync(ct);
            await proceed();
        };

        try
        {
            await using (ClientHostType host1 = CreateClientHost(harness, harness.Token, ServerHarness.Hostname, harness.Certificates.Root))
            {
                await host1.StartAsync(ct);
                Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                    () => server.AcceptedSessions == 1 && server.ActiveSessions == 1,
                    TimeSpan.FromSeconds(10)));
                await host1.StopAsync().WaitAsync(TimeSpan.FromSeconds(15), ct);
            }

            await firstTeardownEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                () => server.ActiveAdmissionSlots == 0 && server.ActiveSessions == 0 && server.AvailableDrainSlots == 0,
                TimeSpan.FromSeconds(5)));
            Assert.Equal(0, server.ActiveAdmissionSlots);
            Assert.Equal(0, server.AvailableDrainSlots);

            // The first teardown slot is pinned by the interceptor. The admission slot was
            // already released, so a fresh authenticated TS1 session can still connect and echo.
            await using (ClientHostType host2 = CreateClientHost(harness, harness.Token, ServerHarness.Hostname, harness.Certificates.Root))
            {
                await host2.StartAsync(ct);
                Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                    () => server.AcceptedSessions == 2 && Volatile.Read(ref harness.HandlerCalls) == 2,
                    TimeSpan.FromSeconds(10)), "Stalled teardown prevented capacity recovery for a valid direct session.");
                Assert.Equal(0, server.AvailableDrainSlots);

                using (TcpClient tcp = await ConnectSocks5Async(host2.Status.LocalProxyEndPoint!.Port, ct))
                {
                    byte[] payload = CreatePayload(4096 + 11);
                    NetworkStream stream = tcp.GetStream();
                    await stream.WriteAsync(payload, ct);
                    tcp.Client.Shutdown(SocketShutdown.Send);
                    byte[] echoed = await ReadToEndAsync(stream, ct);
                    Assert.True(payload.AsSpan().SequenceEqual(echoed), "The recovered direct session could not carry the TS1 echo.");
                }
                Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                    () => host2.Status.ActiveConnections == 0, TimeSpan.FromSeconds(5)));
                await host2.StopAsync().WaitAsync(TimeSpan.FromSeconds(15), ct);
            }

            Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                () => server.WaitingForDrain == 1 && server.ActiveAdmissionSlots == 0 && server.ActiveSessions == 0,
                TimeSpan.FromSeconds(10)), "The second completed handler did not enter the bounded teardown wait.");
            Assert.Equal(0, server.AvailableDrainSlots);
            Assert.Equal(1, server.WaitingForDrain);
            Assert.Equal(0, server.ActiveAdmissionSlots);
            Assert.Equal(2, server.AcceptedSessions);
            Assert.Equal(2, Volatile.Read(ref harness.HandlerCalls));
            Assert.Equal(0, server.DeniedConnections);
            Assert.Equal(2, server.ConnectionRunCount);
            Assert.Equal(2, server.TrackedTaskCount);
            Assert.True(Volatile.Read(ref interceptions) >= 1);

            // Shutdown must return at its deadline with a report, not wait forever for the
            // gated teardown or silently claim success while owned state remains.
            Stopwatch clock = Stopwatch.StartNew();
            disposalTask = server.DisposeAsync().AsTask();
            Assert.Same(disposalTask, server.DisposeAsync().AsTask());
            TimeoutException expired = await Assert.ThrowsAsync<TimeoutException>(() => disposalTask);
            clock.Stop();
            Assert.InRange(clock.Elapsed, TimeSpan.FromSeconds(4), TimeSpan.FromSeconds(20));
            Assert.Contains("ShutdownTimeout", expired.Message, StringComparison.Ordinal);
            Assert.Contains("tracked task", expired.Message, StringComparison.Ordinal);
            Assert.Equal(0, server.ActiveAdmissionSlots);
            Assert.Equal(1, server.WaitingForDrain);
            Assert.Equal(0, server.AvailableDrainSlots);

            // A second DisposeAsync (also what await using issues) must re-observe the same
            // faulted disposal task instead of reporting success while tasks remain.
            Task repeatedDisposal = server.DisposeAsync().AsTask();
            Assert.Same(disposalTask, repeatedDisposal);
            TimeoutException repeated = await Assert.ThrowsAsync<TimeoutException>(() => repeatedDisposal);
            Assert.Same(expired, repeated);
            Assert.Equal(1, server.WaitingForDrain);
            Assert.Equal(0, server.AvailableDrainSlots);
        }
        finally
        {
            releaseTeardown.TrySetResult();
        }

        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => server.WaitingForDrain == 0 && server.AvailableDrainSlots == 1 &&
                  server.ActiveAdmissionSlots == 0 && server.ConnectionRunCount == 0 && server.TrackedTaskCount == 0,
            TimeSpan.FromSeconds(20)), "Owned teardown did not finish after its gate was released.");

        // The cached outcome remains the same after background cleanup finishes.
        Task cachedDisposal = server.DisposeAsync().AsTask();
        Assert.Same(disposalTask, cachedDisposal);
        await Assert.ThrowsAsync<TimeoutException>(() => cachedDisposal);
    }

    private static bool sessionSeen(ServerHarness harness) => harness.SessionSeen.Task.IsCompleted;

    private static MsQuicTs1Carrier GetCarrier(Ts1Session session)
    {
        FieldInfo? field = typeof(Ts1Session).GetField("_connection", BindingFlags.Instance | BindingFlags.NonPublic);
        Assert.NotNull(field);
        object connection = field!.GetValue(session) ?? throw new InvalidOperationException("The session has no carrier.");
        return Assert.IsType<MsQuicHostConnection>(connection).Carrier;
    }

    private static async Task SendUnreliableMessageAsync(Ts1Flow flow, byte[] message, CancellationToken ct)
    {
        while (!await flow.TrySendMessageAsync(message, ct))
        {
            if (flow.IsClosed) throw new IOException("The TS1 flow closed before the unreliable message was queued.");
            await Task.Delay(2, ct);
        }
    }

    private static async Task<byte[]> ReceiveUnreliableMessageAsync(Ts1Flow flow, CancellationToken ct)
    {
        while (true)
        {
            byte[]? message = await flow.ReceiveMessageAsync(ct);
            if (message is not null) return message;
            if (flow.IsClosed) throw new IOException("The TS1 flow closed before its unreliable echo arrived.");
            await Task.Delay(2, ct);
        }
    }

    private static async Task AssertClientStartFailsAsync(
        ServerHarness harness,
        string context,
        string serverName,
        string token,
        X509Certificate2 trustRoot,
        CancellationToken ct,
        bool enableUnreliableDatagrams = false)
    {
        await using ClientHostType host = CreateClientHost(
            harness, token, serverName, trustRoot, enableUnreliableDatagrams: enableUnreliableDatagrams);
        ClientHostStartException exception = await Assert.ThrowsAsync<ClientHostStartException>(() => host.StartAsync(ct));
        Assert.Equal("client_host.authentication_or_security_fault", exception.Code);
        Assert.DoesNotContain(token, exception.ToString(), StringComparison.Ordinal);
        Assert.Equal(ClientHostState.Faulted, host.Status.State);
        Assert.Null(host.Status.LocalProxyEndPoint);
        Assert.Equal(0, host.Status.ActiveConnections);
        await host.DisposeAsync();
    }

    private static ClientHostType CreateClientHost(
        ServerHarness harness,
        string token,
        string serverName,
        X509Certificate2 trustRoot,
        bool enableUnreliableDatagrams = false,
        MsQuicDatagramOptions? datagramOptions = null)
    {
        int proxyPort = MsQuicHostTestData.ReserveLoopbackPort();
        var node = new ClientHostNode(
            MsQuicHostTestData.NodeA,
            "Synthetic direct node",
            new Uri("https://127.0.0.1:" + harness.Server.DirectEndPoint.Port + "/", UriKind.Absolute),
            serverName,
            MsQuicHostTestData.Reference(MsQuicHostTestData.NodeA));
        ClientHostPlan template = MsQuicHostTestData.Plan(node);
        var plan = new ClientHostPlan(
            new IPEndPoint(IPAddress.Loopback, proxyPort),
            template.Nodes,
            template.Pools,
            template.DefaultPoolId,
            template.RuleSetIds,
            template.Rules);
        ClientHostSecrets secrets = MsQuicHostTestData.CreateSecrets((MsQuicHostTestData.NodeA, token, null));
        return MsQuicClientHostComposer.CreateHost(
            plan,
            MsQuicHostTestData.CompilePolicy(),
            secrets,
            new MsQuicClientHostOptions
            {
                MaxPacketSize = MsQuicClientHostOptions.DefaultMaxPacketSize,
                HandshakeTimeout = TimeSpan.FromSeconds(10),
                IdleTimeout = TimeSpan.FromSeconds(30),
                TrustRoots = [trustRoot],
                EnableUnreliableDatagrams = enableUnreliableDatagrams,
                DatagramOptions = datagramOptions ?? new MsQuicDatagramOptions(),
            },
            MsQuicHostTestData.ClientHostOptions());
    }

    private static async Task<TcpClient> ConnectSocks5Async(int proxyPort, CancellationToken ct)
    {
        var client = new TcpClient(AddressFamily.InterNetwork);
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, proxyPort, ct);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, ct);
            byte[] selected = new byte[2];
            await ReadExactlyAsync(stream, selected, ct);
            Assert.Equal(new byte[] { 5, 0 }, selected);

            byte[] address = DestinationAddress.GetAddressBytes();
            byte[] request = new byte[10];
            request[0] = 5;
            request[1] = 1;
            request[2] = 0;
            request[3] = 1;
            address.CopyTo(request, 4);
            request[8] = (byte)(DestinationPort >> 8);
            request[9] = unchecked((byte)DestinationPort);
            await stream.WriteAsync(request, ct);

            byte[] head = new byte[4];
            await ReadExactlyAsync(stream, head, ct);
            Assert.Equal((byte)5, head[0]);
            Assert.Equal((byte)1, head[3]);
            byte[] trailer = new byte[6];
            await ReadExactlyAsync(stream, trailer, ct);
            Assert.Equal((byte)0, head[1]);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static async Task ReadExactlyAsync(NetworkStream stream, Memory<byte> buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], ct);
            if (read == 0)
                throw new EndOfStreamException("The local proxy closed before sending the expected bytes.");
            offset += read;
        }
    }

    private static async Task<byte[]> ReadToEndAsync(NetworkStream stream, CancellationToken ct)
    {
        using var received = new MemoryStream();
        byte[] buffer = new byte[8192];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, ct);
            if (read == 0) return received.ToArray();
            received.Write(buffer, 0, read);
        }
    }

    private static byte[] CreatePayload(int length)
    {
        byte[] payload = new byte[length];
        for (int i = 0; i < payload.Length; i++)
            payload[i] = (byte)((i * 31 + 7) % 251);
        return payload;
    }

    private sealed class ServerHarness : IAsyncDisposable
    {
        public const string Hostname = "direct.test";
        public required SyntheticCertFixture Certificates { get; init; }
        public required string PfxDirectory { get; init; }
        public required InMemoryBearerTokenStore TokenStore { get; init; }
        public required BearerTokenService Tokens { get; init; }
        public required IssuedBearerToken Issued { get; init; }
        public MsQuicServerHost Server { get; set; } = null!;
        public bool TolerateDisposalFailure { get; set; }
        public int HandlerCalls;
        public int AcceptedFlows;
        public int AcceptedMessageFlows;
        public int EchoedMessages;
        public int EchoedBytes;
        public readonly ConcurrentQueue<int> EchoedMessageSizes = new();
        public readonly ConcurrentQueue<Exception> HandlerErrors = new();
        public readonly TaskCompletionSource<Ts1Session> SessionSeen = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly TaskCompletionSource<TcpExitRequest> LastRequest = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _disposed;
        public string Token => Issued.RevealSecret();

        public static async Task<ServerHarness> StartAsync(
            CancellationToken ct,
            int maxConcurrentSessions = 4,
            TimeSpan? shutdownTimeout = null,
            bool enableUnreliableDatagrams = false,
            MsQuicDatagramOptions? datagramOptions = null)
        {
            SyntheticCertFixture certificates = SyntheticCertFixture.Create(Hostname);
            string directory = Path.Combine(Path.GetTempPath(), "tsubasa-msquic-host-" + Guid.NewGuid().ToString("N"));
            string pfxPath = Path.Combine(directory, "direct.pfx");
            var harness = new ServerHarness
            {
                Certificates = certificates,
                PfxDirectory = directory,
                TokenStore = new InMemoryBearerTokenStore(),
                Tokens = null!,
                Issued = null!,
            };
            try
            {
                Directory.CreateDirectory(directory);
                File.WriteAllBytes(pfxPath, certificates.Leaf.Export(X509ContentType.Pkcs12));
                var tokens = new BearerTokenService(harness.TokenStore);
                IssuedBearerToken issued = await tokens.IssueAsync("msquic-host-integration", cancellationToken: ct);
                harness = new ServerHarness
                {
                    Certificates = certificates,
                    PfxDirectory = directory,
                    TokenStore = harness.TokenStore,
                    Tokens = tokens,
                    Issued = issued,
                };
                var options = new MsQuicServerOptions
                {
                    ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                    Authenticator = tokens,
                    Handler = harness.HandleSessionAsync,
                    MaxPacketSize = 16384,
                    MaxConcurrentSessions = maxConcurrentSessions,
                    AuthenticationTimeout = TimeSpan.FromSeconds(10),
                    IdleTimeout = TimeSpan.FromSeconds(30),
                    ShutdownTimeout = shutdownTimeout ?? TimeSpan.FromSeconds(10),
                    EnableUnreliableDatagrams = enableUnreliableDatagrams,
                    DatagramOptions = datagramOptions ?? new MsQuicDatagramOptions(),
                    TickIntervalMs = 10,
                    SessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 },
                };
                harness.Server = await MsQuicServerHost.StartAsync(
                    MsQuicHostTestData.ServerConfig(pfxPath, Hostname),
                    options,
                    new ServerHostOptions
                    {
                        AllowExternalCertificateFiles = true,
                        UseEphemeralPortsForTesting = true,
                    },
                    ct);
                return harness;
            }
            catch
            {
                try { await harness.DisposeAsync(); } catch { }
                certificates.Dispose();
                throw;
            }
        }

        private async ValueTask HandleSessionAsync(Ts1Session session, CancellationToken ct)
        {
            Interlocked.Increment(ref HandlerCalls);
            SessionSeen.TrySetResult(session);
            try
            {
                while (!ct.IsCancellationRequested && !session.IsClosed)
                {
                    foreach (Ts1PendingFlow pending in session.PendingAcceptFlows)
                    {
                        if (pending.Kind == FlowKind.UnreliableMessages)
                        {
                            Ts1Flow? messageFlow = await session.TryAcceptFlowAsync(
                                pending.FlowId, FlowKind.UnreliableMessages, cancellationToken: ct);
                            if (messageFlow is null) continue;
                            Interlocked.Increment(ref AcceptedMessageFlows);
                            _ = Task.Run(async () =>
                            {
                                try { await EchoUnreliableFlowAsync(messageFlow, ct); }
                                catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
                                catch (Exception exception) { HandlerErrors.Enqueue(exception); }
                            }, CancellationToken.None);
                        }
                        else if (pending.Kind == FlowKind.ReliableBytes)
                        {
                            Ts1Flow? flow = await session.TryAcceptFlowAsync(
                                pending.FlowId, FlowKind.ReliableBytes, cancellationToken: ct);
                            if (flow is null) continue;
                            Interlocked.Increment(ref AcceptedFlows);
                            _ = Task.Run(async () =>
                            {
                                try { await EchoFlowAsync(flow, ct); }
                                catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
                                catch (Exception exception) { HandlerErrors.Enqueue(exception); }
                            }, CancellationToken.None);
                        }
                    }
                    await Task.Delay(5, ct);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        }

        private async Task EchoFlowAsync(Ts1Flow flow, CancellationToken ct)
        {
            byte[] request = new byte[TcpExitProtocol.MinRequestLength];
            int received = 0;
            while (received < request.Length)
            {
                int read = await flow.ReadAsync(request.AsMemory(received), ct);
                if (read > 0) { received += read; continue; }
                if (flow.IsClosed)
                    throw new EndOfStreamException("The TS1 flow closed before its TcpExit request was complete.");
                await Task.Delay(5, ct);
            }
            if (!TcpExitProtocol.TryDecodeRequest(request, out TcpExitRequest? decoded, out TcpExitProtocolError error) || decoded is null)
                throw new InvalidDataException("The TS1 flow carried an invalid TcpExit request: " + error + ".");
            LastRequest.TrySetResult(decoded);

            await WriteAllAsync(flow, TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), ct);
            byte[] buffer = new byte[64 * 1024];
            while (true)
            {
                int read = await flow.ReadAsync(buffer, ct);
                if (read > 0)
                {
                    await WriteAllAsync(flow, buffer.AsMemory(0, read), ct);
                    Interlocked.Add(ref EchoedBytes, read);
                    continue;
                }
                if (flow.PeerFinReceived)
                {
                    await flow.FinishAsync(ct);
                    return;
                }
                if (flow.IsClosed) return;
                await Task.Delay(5, ct);
            }
        }

        private async Task EchoUnreliableFlowAsync(Ts1Flow flow, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested && !flow.IsClosed)
            {
                byte[]? message = await flow.ReceiveMessageAsync(ct);
                if (message is null)
                {
                    await Task.Delay(2, ct);
                    continue;
                }
                while (!await flow.TrySendMessageAsync(message, ct))
                {
                    if (flow.IsClosed) return;
                    await Task.Delay(2, ct);
                }
                Interlocked.Increment(ref EchoedMessages);
                EchoedMessageSizes.Enqueue(message.Length);
            }
        }

        private static async Task WriteAllAsync(Ts1Flow flow, ReadOnlyMemory<byte> data, CancellationToken ct)
        {
            int offset = 0;
            while (offset < data.Length)
            {
                int written = await flow.WriteAsync(data[offset..], ct);
                if (written > 0) { offset += written; continue; }
                if (flow.IsClosed)
                    throw new IOException("The TS1 flow closed before the echo data was written.");
                await Task.Delay(5, ct);
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try
            {
                if (Server is not null) await Server.DisposeAsync();
            }
            catch (TimeoutException) when (TolerateDisposalFailure)
            {
                // The stalled-teardown regression asserts and retains the cached timeout on
                // the direct server; harness cleanup still releases its owned fixtures.
            }
            finally
            {
                Issued.Dispose();
                Certificates.Dispose();
                try { Directory.Delete(PfxDirectory, recursive: true); } catch { }
            }
        }
    }
}
