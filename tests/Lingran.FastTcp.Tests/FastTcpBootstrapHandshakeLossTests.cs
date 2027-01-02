using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using Lingran.Auth;
using Lingran.FastTcp.Appearance;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;

namespace Lingran.FastTcp.Tests;

/// <summary>
/// In-process appearance packet pump with deterministic per-direction loss injection and optional constant one-way
/// delay. Packets stay in send order. Loss decisions are made at send time from a caller supplied predicate, so a
/// test can drop an exact appearance frame (for example only the first bootstrap-token record) and remain repeatable.
/// </summary>
internal sealed class DeterministicLossAppearancePump
{
    private readonly record struct Scheduled(long DueTimestamp, byte[] Packet);
    private readonly ConcurrentQueue<Scheduled> _toServer = new();
    private readonly ConcurrentQueue<Scheduled> _toClient = new();
    private readonly long _delayTicks;
    private int _sentToServer, _sentToClient, _droppedToServer, _droppedToClient, _deliveredToServer, _deliveredToClient;

    public DeterministicLossAppearancePump(int oneWayDelayMs = 0)
    {
        _delayTicks = (long)(oneWayDelayMs * (double)Stopwatch.Frequency / 1000.0);
    }

    /// <summary>Returns true to drop the packet. The second argument is the direction-local send index.</summary>
    public Func<byte[], int, bool>? DropToServer { get; set; }
    public Func<byte[], int, bool>? DropToClient { get; set; }
    public Action<ReadOnlyMemory<byte>>? DeliverToServer { get; set; }
    public Action<ReadOnlyMemory<byte>>? DeliverToClient { get; set; }
    /// <summary>Observes every client packet at send time before any loss decision is applied.</summary>
    public Action<byte[]>? ObserveToServer { get; set; }
    public int SentToServer => Volatile.Read(ref _sentToServer);
    public int SentToClient => Volatile.Read(ref _sentToClient);
    public int DroppedToServer => Volatile.Read(ref _droppedToServer);
    public int DroppedToClient => Volatile.Read(ref _droppedToClient);
    public int DeliveredToServer => Volatile.Read(ref _deliveredToServer);
    public int DeliveredToClient => Volatile.Read(ref _deliveredToClient);

    public void ClientSend(byte[] packet)
    {
        ObserveToServer?.Invoke(packet);
        int index = Interlocked.Increment(ref _sentToServer);
        if (DropToServer?.Invoke(packet, index) == true)
        {
            Interlocked.Increment(ref _droppedToServer);
            return;
        }
        _toServer.Enqueue(new Scheduled(Stopwatch.GetTimestamp() + _delayTicks, packet));
    }

    public void ServerSend(byte[] packet)
    {
        int index = Interlocked.Increment(ref _sentToClient);
        if (DropToClient?.Invoke(packet, index) == true)
        {
            Interlocked.Increment(ref _droppedToClient);
            return;
        }
        _toClient.Enqueue(new Scheduled(Stopwatch.GetTimestamp() + _delayTicks, packet));
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            bool did = Drain(_toServer, DeliverToServer, ref _deliveredToServer);
            did |= Drain(_toClient, DeliverToClient, ref _deliveredToClient);
            if (!did) await Task.Delay(1, cancellationToken).ConfigureAwait(false);
        }
    }

    private bool Drain(ConcurrentQueue<Scheduled> queue, Action<ReadOnlyMemory<byte>>? deliver, ref int delivered)
    {
        bool did = false;
        while (queue.TryPeek(out Scheduled head))
        {
            if (head.DueTimestamp > Stopwatch.GetTimestamp()) break;
            if (!queue.TryDequeue(out Scheduled item)) break;
            deliver?.Invoke(item.Packet);
            Interlocked.Increment(ref delivered);
            did = true;
        }
        return did;
    }
}

/// <summary>Seeded 64-bit LCG decision stream: exact, reproducible, and independent per direction/trial.</summary>
internal sealed class DeterministicPercentDrop(ulong seed, int percent)
{
    private ulong _state = seed == 0 ? 0x9E3779B97F4A7C15UL : seed;

    public bool Next()
    {
        _state = unchecked(_state * 6364136223846793005UL + 1442695040888963407UL);
        return (_state >> 33) % 100UL < (ulong)percent;
    }
}

/// <summary>Records the TCP sequence/payload geometry of every client appearance data frame sent on the wire.</summary>
internal sealed class ClientAppearanceFrameRecorder
{
    private readonly ConcurrentQueue<(uint Sequence, int PayloadLength)> _dataFrames = new();

    public void Observe(byte[] packet)
    {
        if (FastTcpAppearanceCodec.TryParse(packet, out FastTcpPacket parsed, out _)
            && FastTcpAppearanceCodec.IsAppearanceData(parsed))
        {
            _dataFrames.Enqueue((parsed.SequenceNumber, parsed.Payload.Length));
        }
    }

    /// <summary>Counts frames carrying the exact same sequence range as the first client data frame (the token record).</summary>
    public int CountBootstrapTokenTransmissions()
    {
        if (!_dataFrames.TryPeek(out (uint Sequence, int PayloadLength) first)) return 0;
        int count = 0;
        foreach ((uint sequence, int payloadLength) in _dataFrames)
            if (sequence == first.Sequence && payloadLength == first.PayloadLength) count++;
        return count;
    }
}

internal sealed class RecordingPassiveCoverBackend : IFastTcpCoverBackend
{
    private int _connections;
    public int Connections => Volatile.Read(ref _connections);

    public ValueTask<IFastTcpCoverConnection> ConnectAsync(FastTcpCoverConnectRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _connections);
        return ValueTask.FromResult<IFastTcpCoverConnection>(new PassiveConnection());
    }

    private sealed class PassiveConnection : IFastTcpCoverConnection
    {
        public ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            return 0;
        }
        public ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}

public sealed class FastTcpBootstrapHandshakeLossTests
{
    private static readonly IPEndPoint ServerV4 = new(IPAddress.Parse("10.77.0.2"), 18443);
    private static readonly IPAddress ClientV4 = IPAddress.Parse("10.77.0.1");
    private static int s_nextLocalPort = Random.Shared.Next(0, 1000);
    // Matches the real lossyWan raw product configuration (FastTcpRawExitOptions / raw server lossyWan: 30 s cookie
    // handshake, TLS and StreamCore admission admission deadlines). A 10 s admission budget is too tight for the seeded 15-20%
    // bidirectional-loss matrix when the full FastTcp suite competes for CPU; permanent-token-loss still asserts its
    // own 1500 ms deadline separately.
    private static readonly TimeSpan LossyWanProtocolTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan LossyWanTestDeadline = TimeSpan.FromSeconds(45);

    public static IEnumerable<object[]> SeededLossMatrix()
    {
        foreach (int loss in new[] { 10, 15, 20 })
            for (int seed = 1; seed <= 3; seed++)
                yield return [loss, seed];
    }

    // Mirrors the product lossyWan profile fields selected by FastTcpRawExitSession/FastTcpAppearancePublicProfile
    // (BBR, 100 Mbps initial rate, adaptive partial-block parity scaling, 2% block failure target, 5% initial loss
    // estimate), which is the profile the lossy smoke runs use.
    private static ProtocolConfig BuildProtocol(int symbolBytes) => new()
    {
        K = 64, SymbolBytes = symbolBytes, MtuBytes = 1500, RateControlMode = RateControlMode.Bbr,
        InitialRateMbps = 100.0, AdaptiveMidLossMaxBaseRows = 20, AdaptiveBlockFailureTarget = 0.02,
        AdaptiveInitialLossEstimate = 0.05, AdaptiveLossEwmaAlpha = 0.10, AdaptivePartialBlockParityScaling = true,
        AdaptiveParitySuppressCongestionExpansion = false, BbrStartupRateGuardMbps = 0.0,
        BbrIgnoreCongestedLossBaseline = true, ReportIntervalMs = 5, TailFlushMs = 5,
    };

    private static async Task<byte[]> ReadExactAsync(StreamCoreTlsSession session, int length, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[length];
        int offset = 0;
        while (offset < length)
        {
            int read = await session.ReadAsync(buffer.AsMemory(offset), cancellationToken).ConfigureAwait(false);
            Assert.True(read > 0, "The TLS session ended before the expected bytes arrived.");
            offset += read;
        }
        return buffer;
    }

    private static bool IsClientAppearanceData(byte[] packet) =>
        FastTcpAppearanceCodec.TryParse(packet, out FastTcpPacket parsed, out _)
        && FastTcpAppearanceCodec.IsAppearanceData(parsed);

    [Fact]
    public async Task BootstrapTokenFrameLost_IsRetransmittedAndHandshakeCompletes()
    {
        int clientDataFrames = 0;
        var recorder = new ClientAppearanceFrameRecorder();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        BootstrapTlsEchoResult result = await RunBootstrapTlsEchoAsync(wire =>
        {
            wire.ObserveToServer = recorder.Observe;
            // Frame #1 is the bootstrap token; frame #2 is the first StreamCore cookie Hello.
            wire.DropToServer = (packet, _) => IsClientAppearanceData(packet) && Interlocked.Increment(ref clientDataFrames) == 1;
        }, cts.Token);

        Assert.Equal(1, result.Wire.DroppedToServer);
        Assert.True(recorder.CountBootstrapTokenTransmissions() >= 2,
            "The lost bootstrap token was never retransmitted with the same sequence range.");
        Assert.Equal(1, result.Authority.RedeemedTokenCount);
        Assert.Equal(1, result.Server.Appearance.BootstrapTokensAccepted);
        Assert.Equal(0, result.Server.Appearance.BootstrapTokenRejections);
        Assert.Equal(0, result.Server.Appearance.CoverResponses);
        Assert.Equal(0, result.Server.Appearance.CoverBackendConnections);
        Assert.Equal(0, result.CoverBackend.Connections);
        Assert.Equal(SslProtocols.Tls13, result.ClientTls.SslProtocol);
        Assert.Equal(SslProtocols.Tls13, result.ServerTls.SslProtocol);
        Assert.Equal(StreamCoreTlsProtocol.AlpnText, result.ServerTls.NegotiatedApplicationProtocol.ToString());
        Assert.Equal("bootstrap-loss-client", result.ServerTls.Identity!.Label);
        Assert.Equal(result.Payload, result.Echoed);
    }

    [Fact]
    public async Task FirstStreamCoreHelloLostAfterTokenAcceptance_HandshakeCompletes()
    {
        int clientDataFrames = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        BootstrapTlsEchoResult result = await RunBootstrapTlsEchoAsync(wire =>
        {
            wire.DropToServer = (packet, _) => IsClientAppearanceData(packet) && Interlocked.Increment(ref clientDataFrames) == 2;
        }, cts.Token);

        Assert.Equal(1, result.Wire.DroppedToServer);
        Assert.Equal(1, result.Authority.RedeemedTokenCount);
        Assert.Equal(1, result.Server.Appearance.BootstrapTokensAccepted);
        Assert.Equal(0, result.Server.Appearance.CoverResponses);
        Assert.Equal(0, result.Server.Appearance.CoverBackendConnections);
        Assert.Equal(0, result.CoverBackend.Connections);
        Assert.Equal(SslProtocols.Tls13, result.ClientTls.SslProtocol);
        Assert.Equal("bootstrap-loss-client", result.ServerTls.Identity!.Label);
        Assert.Equal(result.Payload, result.Echoed);
    }

    [Theory]
    [MemberData(nameof(SeededLossMatrix))]
    public async Task SeededTenToTwentyPercentBidirectionalLoss_EstablishesTls13StreamCoreAndEchoes(int lossPercent, int seed)
    {
        var toServer = new DeterministicPercentDrop((ulong)seed * 7919UL + (ulong)lossPercent, lossPercent);
        var toClient = new DeterministicPercentDrop((ulong)seed * 104729UL + 17UL + (ulong)lossPercent, lossPercent);
        using var cts = new CancellationTokenSource(LossyWanTestDeadline);
        BootstrapTlsEchoResult result = await RunBootstrapTlsEchoAsync(wire =>
        {
            wire.DropToServer = (_, _) => toServer.Next();
            wire.DropToClient = (_, _) => toClient.Next();
        }, cts.Token, oneWayDelayMs: 5, handshakeTimeout: LossyWanProtocolTimeout);

        Assert.True(result.Wire.DroppedToServer > 0 && result.Wire.DroppedToClient > 0,
            "The deterministic loss rule did not drop packets in both directions.");
        Assert.Equal(1, result.Authority.RedeemedTokenCount);
        Assert.Equal(1, result.Server.Appearance.BootstrapTokensAccepted);
        Assert.Equal(0, result.Server.Appearance.CoverResponses);
        Assert.Equal(0, result.Server.Appearance.CoverBackendConnections);
        Assert.Equal(SslProtocols.Tls13, result.ClientTls.SslProtocol);
        Assert.Equal(SslProtocols.Tls13, result.ServerTls.SslProtocol);
        Assert.Equal(StreamCoreTlsProtocol.AlpnText, result.ServerTls.NegotiatedApplicationProtocol.ToString());
        Assert.Equal("bootstrap-loss-client", result.ServerTls.Identity!.Label);
        Assert.Equal(result.Payload, result.Echoed);
    }

    [Theory]
    [InlineData(20, 3)]
    [InlineData(20, 1)]
    [InlineData(20, 2)]
    [InlineData(15, 2)]
    public async Task TokenlessSeededLoss_Control(int lossPercent, int seed)
    {
        var toServer = new DeterministicPercentDrop((ulong)seed * 7919UL + (ulong)lossPercent, lossPercent);
        var toClient = new DeterministicPercentDrop((ulong)seed * 104729UL + 17UL + (ulong)lossPercent, lossPercent);
        using var cts = new CancellationTokenSource(LossyWanTestDeadline);
        BootstrapTlsEchoResult result = await RunBootstrapTlsEchoAsync(wire =>
        {
            wire.DropToServer = (_, _) => toServer.Next();
            wire.DropToClient = (_, _) => toClient.Next();
        }, cts.Token, oneWayDelayMs: 5, handshakeTimeout: LossyWanProtocolTimeout, useBootstrap: false);
        Assert.Equal(result.Payload, result.Echoed);
        Assert.Equal(0, result.Server.Appearance.CoverBackendConnections);
    }

    [Fact]
    public async Task PermanentTokenLoss_IsRetriedBoundedNeverReachesCoverAndFailsClosedWithinDeadline()
    {
        RecordingPassiveCoverBackend? cover = null;
        var recorder = new ClientAppearanceFrameRecorder();
        Exception? failure = null;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var stopwatch = Stopwatch.StartNew();
        try
        {
            await RunBootstrapTlsEchoAsync(wire =>
            {
                wire.ObserveToServer = recorder.Observe;
                wire.DropToServer = (packet, _) => IsClientAppearanceData(packet);
            }, cts.Token, handshakeTimeout: TimeSpan.FromMilliseconds(1500), onCreated: backend => cover = backend);
            Assert.Fail("Expected the cookie handshake to time out when every bootstrap token record is lost.");
        }
        catch (Exception exception) when (exception is not Xunit.Sdk.XunitException)
        {
            failure = exception;
        }
        stopwatch.Stop();

        StreamCoreTlsException tlsFailure = Assert.IsType<StreamCoreTlsException>(failure);
        // The cookie deadline derived from the 1500 ms budget (1475 ms inner, 1500 ms outer) can settle as either
        // the inner StreamCore timeout or the outer operation deadline under load; both fail closed as a cookie error.
        Assert.True(tlsFailure.Kind is StreamCoreTlsFailureKind.StreamCoreError or StreamCoreTlsFailureKind.Timeout, tlsFailure.ToString());
        Assert.Contains("The StreamCore cookie handshake", tlsFailure.Message, StringComparison.Ordinal);
        Assert.True(tlsFailure.InnerException is TimeoutException or OperationCanceledException, tlsFailure.ToString());
        Assert.NotNull(cover);
        Assert.Equal(0, cover.Connections);
        // Default MaxSynAttempts is 5: one initial token transmission plus four bounded retransmissions, then stop.
        Assert.Equal(5, recorder.CountBootstrapTokenTransmissions());
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4),
            $"Permanent token loss took {stopwatch.ElapsedMilliseconds} ms to fail closed.");
    }

    private sealed record BootstrapTlsEchoResult(
        DeterministicLossAppearancePump Wire,
        FastTcpBootstrapTokenAuthority Authority,
        FastTcpStreamCoreServer Server,
        StreamCoreTlsSession ClientTls,
        StreamCoreTlsSession ServerTls,
        byte[] Payload,
        byte[] Echoed,
        RecordingPassiveCoverBackend CoverBackend);

    private static async Task<BootstrapTlsEchoResult> RunBootstrapTlsEchoAsync(
        Action<DeterministicLossAppearancePump> configureWire,
        CancellationToken cancellationToken,
        int oneWayDelayMs = 0,
        TimeSpan? handshakeTimeout = null,
        Action<RecordingPassiveCoverBackend>? onCreated = null,
        bool useBootstrap = true)
    {
        using var pki = new FastTcpTestPki("localhost");
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("bootstrap-loss-client", TimeSpan.FromMinutes(10));
        string bearer = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        FastTcpBootstrapTokenIssueResult? ticket = null;
        if (useBootstrap)
        {
            ticket = authority.Issue(ClientV4, ServerV4.Port);
            Assert.Equal(FastTcpBootstrapTokenIssueStatus.Issued, ticket.Status);
        }
        var coverBackend = new RecordingPassiveCoverBackend();
        onCreated?.Invoke(coverBackend);
        FastTcpAppearanceServerOptions appearanceServer = FastTcpAppearancePublicProfile.CreateServerOptions(
            ServerV4, admissionKey, coverBackend, FastTcpAppearanceOsTemplate.Linux, bootstrapTokens: useBootstrap ? authority : null);
        FastTcpAppearanceClientOptions appearanceClient = FastTcpAppearancePublicProfile.CreateClientOptions(
            ClientV4, ServerV4, admissionKey, FastTcpAppearanceOsTemplate.Linux, bootstrapToken: ticket?.Ticket!.Token);
        ProtocolConfig serverProtocol = appearanceServer.CreateSessionProtocolConfig(BuildProtocol);
        ProtocolConfig clientProtocol = appearanceClient.CreateSessionProtocolConfig(BuildProtocol);
        var wire = new DeterministicLossAppearancePump(oneWayDelayMs);
        configureWire(wire);
        await using var server = new FastTcpStreamCoreServer(appearanceServer, wire.ServerSend, protocolConfig: serverProtocol);
        await using var client = new FastTcpAppearanceClient(appearanceClient, wire.ClientSend);
        wire.DeliverToServer = raw => server.ProcessIncomingPacket(raw);
        wire.DeliverToClient = raw => client.ProcessIncomingPacket(raw);
        TimeSpan timeout = handshakeTimeout ?? TimeSpan.FromSeconds(10);
        var clientOptions = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost", TrustRoots = [pki.Root], BearerToken = bearer, ProtocolConfig = clientProtocol,
            HandshakeTimeout = timeout, AdmissionTimeout = timeout, TlsBackend = StreamCoreTlsBackend.Portable,
        };
        var serverOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = pki.Leaf, Authenticator = tokens, ProtocolConfig = serverProtocol,
            HandshakeTimeout = timeout, AdmissionTimeout = timeout, TlsBackend = StreamCoreTlsBackend.Portable,
        };
        using var runCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task pump = wire.RunAsync(runCts.Token);
        Task<FastTcpStreamCoreAcceptedSession>? acceptTask = null;
        try
        {
            acceptTask = server.AcceptAsync(runCts.Token).AsTask();
            ushort localPort = (ushort)(44000 + (Interlocked.Increment(ref s_nextLocalPort) % 2000));
            FastTcpAppearanceSessionTransport transport = await client.ConnectAsync(localPort, runCts.Token).ConfigureAwait(false);
            Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.CreateClientAsync(transport, clientOptions, runCts.Token);
            Task firstCompleted = await Task.WhenAny(acceptTask, clientTask).WaitAsync(runCts.Token).ConfigureAwait(false);
            if (ReferenceEquals(firstCompleted, clientTask) && clientTask.IsFaulted)
            {
                // Surface the cookie-handshake/TLS failure directly; the server side never accepted the flow.
                await clientTask.ConfigureAwait(false);
            }
            FastTcpStreamCoreAcceptedSession accepted = await acceptTask.WaitAsync(runCts.Token).ConfigureAwait(false);
            Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.CreateServerAsync(accepted.Transport, accepted.Context, serverOptions, runCts.Token);
            StreamCoreTlsSession clientTls = await clientTask.WaitAsync(runCts.Token).ConfigureAwait(false);
            StreamCoreTlsSession serverTls = await serverTask.WaitAsync(runCts.Token).ConfigureAwait(false);
            byte[] payload = RandomNumberGenerator.GetBytes(4096);
            await clientTls.WriteAsync(payload, runCts.Token).ConfigureAwait(false);
            await clientTls.FlushAsync(runCts.Token).ConfigureAwait(false);
            byte[] received = await ReadExactAsync(serverTls, payload.Length, runCts.Token).ConfigureAwait(false);
            Assert.Equal(payload, received);
            await serverTls.WriteAsync(received, runCts.Token).ConfigureAwait(false);
            await serverTls.FlushAsync(runCts.Token).ConfigureAwait(false);
            byte[] echoed = await ReadExactAsync(clientTls, payload.Length, runCts.Token).ConfigureAwait(false);
            await clientTls.DisposeAsync().ConfigureAwait(false);
            await serverTls.DisposeAsync().ConfigureAwait(false);
            return new BootstrapTlsEchoResult(wire, authority, server, clientTls, serverTls, payload, echoed, coverBackend);
        }
        finally
        {
            runCts.Cancel();
            try { await pump.ConfigureAwait(false); } catch (OperationCanceledException) { }
            if (acceptTask is not null && !acceptTask.IsCompleted)
            {
                try { await acceptTask.ConfigureAwait(false); } catch (Exception) { }
            }
        }
    }
}
