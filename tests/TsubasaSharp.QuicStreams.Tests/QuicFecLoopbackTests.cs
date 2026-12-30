using System.Net;
using System.Net.Sockets;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.Nodes;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams.Tests;

[Collection(QuicStreamCollection.Name)]
public sealed class QuicFecLoopbackTests
{
    private static readonly TimeSpan ScenarioTimeout = TimeSpan.FromSeconds(60);
    private static readonly IPAddress DestinationAddress = IPAddress.Parse("203.0.113.10");

    private static QuicFecOptions FecOptions(int maxBlockK = 16, int maxSymbolBytes = 1200) => new()
    {
        Enabled = true,
        TcpFec = true,
        MaxBlockK = (byte)maxBlockK,
        MaxSymbolBytes = (ushort)maxSymbolBytes,
        BlockFlushMs = 5,
        ReportIntervalMs = 10,
    };

    private static TcpExitRequest Request() => new(DestinationAddress, 443);

    private static async Task<byte[]> ReadExactlyFlowAsync(IEntryTcpFlow flow, int count, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int read = await flow.ReadAsync(buffer.AsMemory(offset), cancellationToken);
            if (read == 0) throw new EndOfStreamException("FEC flow ended early at " + offset + " of " + count + " bytes.");
            offset += read;
        }
        return buffer;
    }

    private static async Task WriteChunkedAsync(IEntryTcpFlow flow, byte[] payload, CancellationToken cancellationToken)
    {
        const int chunk = 12_345;
        for (int offset = 0; offset < payload.Length; offset += chunk)
        {
            int take = Math.Min(chunk, payload.Length - offset);
            await flow.WriteAsync(payload.AsMemory(offset, take), cancellationToken);
        }
    }

    [ThinQuicFact]
    public async Task Fec_profile_relays_echo_over_real_msquic_datagrams_and_control_stream()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        QuicFecOptions fec = FecOptions();
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: true);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = fec }, connector: connector, cancellationToken: ct);
        QuicStreamClientOptions options = harness.ClientOptions(fec: FecOptions());
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: options);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        Assert.False(session.IsUdpEnabled);

        IEntryTcpFlow raw = await session.OpenTcpExitAsync(Request(), ct);
        QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
        byte[] payload = ThinQuicTestData.Payload(200_000 + 37);
        await WriteChunkedAsync(flow, payload, ct);
        byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ct);
        Assert.True(payload.AsSpan().SequenceEqual(echoed), "The FEC echo payload differs from the sent bytes.");
        await exit!.Written.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.True(flow.Flow.DataSymbolsSent > 0);
        Assert.True(flow.Flow.DataSymbolsReceived > 0);
        Assert.True(flow.Flow.BlocksCompleted > 0);
        Assert.Equal(0, flow.Flow.DirectRetransmits);

        await flow.CompleteWritesAsync(ct);
        await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        byte[] eof = new byte[1];
        Assert.Equal(0, await flow.ReadAsync(eof, ct));
        Assert.True(flow.Flow.IsSendingCompleted);
        Assert.True(flow.Flow.IsReceiveCompleted);
        await flow.DisposeAsync();

        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == 1, TimeSpan.FromSeconds(10)));
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.AcceptedConnections);
        Assert.Equal(1, stats.AcceptedFlows);
        Assert.Equal(0, stats.ClientAborts);
        Assert.Equal(0, stats.ExitIoErrors);
        await session.CloseAsync();
        Assert.Equal(ClientRuntimeState.Closed, session.State);
    }

    [ThinQuicFact]
    public async Task Fec_flow_supports_empty_half_close_in_both_directions()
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
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = FecOptions() }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: FecOptions()));
        await session.StartAsync(ct);
        IEntryTcpFlow flow = await session.OpenTcpExitAsync(Request(), ct);
        await exit!.ReadStarted.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        await flow.CompleteWritesAsync(ct);
        await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        exit.CompleteTargetWrites();
        byte[] eof = new byte[1];
        using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readCts.CancelAfter(TimeSpan.FromSeconds(10));
        Assert.Equal(0, await flow.ReadAsync(eof, readCts.Token));
        await flow.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.CompletedFlows == 1, TimeSpan.FromSeconds(10)));
        Assert.Equal(0, harness.Server.Statistics.ExitIoErrors);
    }

    [ThinQuicFact]
    public async Task Fec_enabled_server_still_accepts_unchanged_plain_v1_sessions()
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
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = FecOptions() }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        IEntryTcpFlow flow = await session.OpenTcpExitAsync(Request(), ct);
        Assert.IsType<QuicStreamTcpFlow>(flow);
        byte[] payload = ThinQuicTestData.Payload(64 * 1024 + 5);
        await flow.WriteAsync(payload, ct);
        byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ct);
        Assert.True(payload.AsSpan().SequenceEqual(echoed));
        await flow.CompleteWritesAsync(ct);
        await exit!.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
        await flow.DisposeAsync();
        await session.CloseAsync();
    }

    [ThinQuicFact]
    public async Task Fec_client_requires_explicit_plain_fallback_when_peer_refuses_fec_alpn()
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
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec(), connector: connector, cancellationToken: ct);

        QuicFecOptions strict = FecOptions();
        await using (QuicStreamExitSession rejected = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: strict)))
        {
            await rejected.StartAsync(ct);
            Assert.Equal(ClientRuntimeState.Unavailable, rejected.State);
        }

        MsQuicException alpnFailure = await Assert.ThrowsAsync<MsQuicException>(async () =>
            await RawThinClient.ConnectAsync(harness.EndPoint, ThinServerHarness.Hostname, harness.Certificates.Root,
                QuicFecProtocol.AlpnText, ct, enableDatagrams: true));
        Assert.Equal(MsQuicError.HandshakeFailure, alpnFailure.Error);
        Assert.Equal(QuicStreamProtocol.NoApplicationProtocolTransportErrorCode, alpnFailure.TransportErrorCode);

        QuicFecOptions fallback = FecOptions();
        fallback.AllowPlainFallback = true;
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: fallback));
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        IEntryTcpFlow flow = await session.OpenTcpExitAsync(Request(), ct);
        Assert.IsType<QuicStreamTcpFlow>(flow);
        byte[] payload = ThinQuicTestData.Payload(20_000);
        await flow.WriteAsync(payload, ct);
        byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ct);
        Assert.True(payload.AsSpan().SequenceEqual(echoed));
        await flow.CompleteWritesAsync(ct);
        await exit!.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
        await flow.DisposeAsync();
        Assert.Equal(1, harness.Server.Statistics.AcceptedFlows);
    }

    [ThinQuicFact]
    public async Task Fec_admission_rejects_wrong_bearer_and_incompatible_capabilities()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = FecOptions() }, cancellationToken: ct);

        await using (RawThinClient wrongToken = await harness.ConnectRawAsync(
            alpn: QuicFecProtocol.AlpnText, enableDatagrams: true, cancellationToken: ct))
        {
            Assert.Equal(QuicFecProtocol.AlpnText, wrongToken.NegotiatedAlpn);
            MsQuicStream admission = await wrongToken.OpenBidiAsync(ct);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, ThinQuicTestData.SyntheticToken(77), ct);
            byte[] hello = new byte[6];
            Assert.True(FecOptions().ToCapabilities().TryEncode(hello, out _));
            await admission.WriteAsync(hello, completeWrites: true, ct);
            Assert.Equal(MsQuicHostProtocol.Rejected, Assert.Single(await RawIo.ReadExactlyAsync(admission, 1, ct)));
            MsQuicException closed = await wrongToken.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.AuthenticationRejectedCloseCode, closed.ApplicationErrorCode);
        }

        await using (RawThinClient incompatible = await harness.ConnectRawAsync(
            alpn: QuicFecProtocol.AlpnText, enableDatagrams: true, cancellationToken: ct))
        {
            MsQuicStream admission = await incompatible.OpenBidiAsync(ct);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, harness.Token, ct);
            byte[] hello = new byte[6];
            Assert.True(new FecCapabilities(QuicFecProtocol.Version, FecCapabilityFlags.UdpFec, 64, 96, 1400).TryEncode(hello, out _));
            await admission.WriteAsync(hello, completeWrites: true, ct);
            Assert.Equal(QuicFecProtocol.AdmissionCapabilityMismatch, Assert.Single(await RawIo.ReadExactlyAsync(admission, 1, ct)));
            MsQuicException closed = await incompatible.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
        }
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
    }

    [ThinQuicFact]
    public async Task Fec_profile_fails_closed_for_udp_associations_without_authorizer_calls()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = FecOptions() }, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: FecOptions()));
        await session.StartAsync(ct);
        EntryFlowDispatchException failure = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await session.OpenUdpExitAsync(new UdpExitRequest(DestinationAddress, 5353), ct));
        Assert.Equal(EntryFlowFailure.Unavailable, failure.Failure);
        Assert.Equal(0, harness.UdpAuthorizer.Calls);
    }

    [ThinQuicFact]
    public async Task Fec_options_reject_udp_fec_and_missing_datagram_opt_in()
    {
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { Fec = new QuicFecOptions { Enabled = true } }.Validate());
        Assert.Throws<NotSupportedException>(() => new QuicStreamClientOptions
        {
            EnableDatagrams = true,
            Fec = new QuicFecOptions { Enabled = true, UdpFec = true },
        }.Validate());
        Assert.Throws<NotSupportedException>(() => new QuicStreamClientOptions
        {
            EnableDatagrams = true,
            Fec = new QuicFecOptions { Enabled = true, TcpFec = false, UdpFec = true },
        }.Validate());
        var disabled = new QuicStreamClientOptions();
        disabled.Validate();
        Assert.False(disabled.Fec.Enabled);
        await Task.CompletedTask;
    }

    [ThinQuicFact]
    public async Task Fec_recovers_bulk_echo_under_real_directional_packet_loss()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        QuicFecOptions fec = FecOptions(maxBlockK: 16, maxSymbolBytes: 1200);
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: true);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = fec }, connector: connector, cancellationToken: ct);
        await using var proxy = new LossyUdpProxy(harness.Server.LocalEndPoint);
        var endpoint = new Uri("https://127.0.0.1:" + proxy.FrontEndPoint.Port + "/", UriKind.Absolute);
        QuicStreamClientOptions options = harness.ClientOptions(fec: FecOptions(maxBlockK: 16, maxSymbolBytes: 1200));
        await using var session = new QuicStreamExitSession(
            ThinQuicTestData.NodeA, endpoint, ThinServerHarness.Hostname,
            Ts1Credential.FromToken(ThinQuicTestData.NodeA, harness.Token), options);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);

        // Drop every 17th client->server UDP packet (~6%) only after the handshake/admission completed.
        proxy.SetDropEveryNth(17);
        IEntryTcpFlow raw = await session.OpenTcpExitAsync(Request(), ct);
        QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
        byte[] payload = ThinQuicTestData.Payload(400_000 + 91);
        using var ioCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        ioCts.CancelAfter(TimeSpan.FromSeconds(30));
        await WriteChunkedAsync(flow, payload, ioCts.Token);
        byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ioCts.Token);
        Assert.True(payload.AsSpan().SequenceEqual(echoed), "The FEC payload differs after lossy recovery.");
        await exit!.Written.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.True(proxy.Dropped > 0, "The loss proxy did not drop any client->server packets.");
        Assert.True(flow.Flow.RepairSymbolsSent > 0 || flow.Flow.DirectRetransmits > 0,
            "No FEC repair or direct retransmission occurred under loss.");
        Assert.True(flow.Flow.DataSymbolsSent > 0 && flow.Flow.DataSymbolsReceived > 0);
        Assert.True(flow.Flow.BlocksCompleted > 0);

        await flow.CompleteWritesAsync(ioCts.Token);
        await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        byte[] eof = new byte[1];
        Assert.Equal(0, await flow.ReadAsync(eof, ioCts.Token));
        await flow.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.CompletedFlows == 1 && harness.Server.Statistics.ActiveFlows == 0,
            TimeSpan.FromSeconds(15)), "The FEC flow did not complete after loss recovery.");
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(0, stats.ExitIoErrors);
        Assert.Equal(0, stats.ClientAborts);
    }
}

/// <summary>Loopback UDP relay that drops every Nth client->server packet after arming.</summary>
internal sealed class LossyUdpProxy : IAsyncDisposable
{
    private readonly Socket _front;
    private readonly Socket _back;
    private readonly IPEndPoint _server;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _toServer;
    private readonly Task _toClient;
    private EndPoint? _client;
    private int _dropEveryNth;
    private long _clientPackets;
    private int _dropped;

    internal LossyUdpProxy(IPEndPoint server)
    {
        _server = server;
        _front = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _back = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _front.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        _back.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        FrontEndPoint = (IPEndPoint)_front.LocalEndPoint!;
        _toServer = Task.Run(ClientToServerAsync);
        _toClient = Task.Run(ServerToClientAsync);
    }

    internal IPEndPoint FrontEndPoint { get; }
    internal int Dropped => Volatile.Read(ref _dropped);
    internal void SetDropEveryNth(int n) => Volatile.Write(ref _dropEveryNth, n);

    private async Task ClientToServerAsync()
    {
        byte[] buffer = new byte[65_535];
        EndPoint any = new IPEndPoint(IPAddress.Any, 0);
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                SocketReceiveFromResult received = await _front.ReceiveFromAsync(buffer, SocketFlags.None, any, _cts.Token);
                _client = received.RemoteEndPoint;
                int n = Volatile.Read(ref _dropEveryNth);
                if (n > 0 && Interlocked.Increment(ref _clientPackets) % n == 0)
                {
                    Interlocked.Increment(ref _dropped);
                    continue;
                }
                await _back.SendToAsync(buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None, _server, _cts.Token);
            }
        }
        catch (Exception)
        {
        }
    }

    private async Task ServerToClientAsync()
    {
        byte[] buffer = new byte[65_535];
        EndPoint any = new IPEndPoint(IPAddress.Any, 0);
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                SocketReceiveFromResult received = await _back.ReceiveFromAsync(buffer, SocketFlags.None, any, _cts.Token);
                while (_client is null && !_cts.IsCancellationRequested) await Task.Delay(1, _cts.Token);
                EndPoint? client = _client;
                if (client is null) continue;
                await _front.SendToAsync(buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None, client, _cts.Token);
            }
        }
        catch (Exception)
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _front.Dispose();
        _back.Dispose();
        try { await Task.WhenAll(_toServer, _toClient).WaitAsync(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        _cts.Dispose();
    }
}
