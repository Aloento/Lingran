using System.Collections.Concurrent;
using System.Net;
using System.Threading.Channels;
using TsubasaSharp.Carrier;
using TsubasaSharp.Crypto;
using TsubasaSharp.Transport;
using Xunit;
using AutoWirePhase = TsubasaSharp.Transport.AutoWirePhase;
using AutoWireSnapshot = TsubasaSharp.Transport.AutoWireSnapshot;

namespace TsubasaSharp.Client.Relay.Tests;

/// <summary>In-memory carrier used to exercise RelayStreamClient automatic-carrier wiring without raw-TCP privileges.</summary>
internal sealed class RelayMemoryCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
{
    private readonly Channel<byte[]> _incoming = Channel.CreateUnbounded<byte[]>();
    private readonly object _gate = new();
    private Action<ReadOnlyMemory<byte>>? _handler;
    private RelayMemoryCarrier? _peer;
    private bool _open = true;
    private bool _pumpStarted;
    private long _sendCount;

    public RelayMemoryCarrier(string name, IPEndPoint local, IPEndPoint remote, TransportCarrierKind kind)
    {
        Name = name; LocalEndPoint = local; RemoteEndPoint = remote; Kind = kind;
    }

    public string Name { get; }
    public IPEndPoint LocalEndPoint { get; }
    public IPEndPoint? RemoteEndPoint { get; }
    public TransportCarrierKind Kind { get; }
    public bool IsOpen { get { lock (_gate) return _open; } }
    public int DropEveryNth { get; set; }

    public event Action<ReadOnlyMemory<byte>>? DatagramReceived
    {
        add
        {
            lock (_gate) _handler += value;
            bool start = false;
            lock (_gate) if (!_pumpStarted) { _pumpStarted = true; start = true; }
            if (start) _ = Task.Run(PumpAsync);
        }
        remove { lock (_gate) _handler -= value; }
    }

    public event Action<Exception?>? Closed;

    public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        RelayMemoryCarrier peer = _peer ?? throw new InvalidOperationException("memory carrier is not connected");
        if (!IsOpen) throw new ObjectDisposedException(Name);
        int nth = DropEveryNth;
        if (nth > 0 && Interlocked.Increment(ref _sendCount) % nth == 0) return ValueTask.CompletedTask;
        if (!peer.IsOpen) throw new IOException("peer memory carrier is closed");
        peer._incoming.Writer.TryWrite(wire.ToArray());
        return ValueTask.CompletedTask;
    }

    private async Task PumpAsync()
    {
        try
        {
            while (await _incoming.Reader.WaitToReadAsync().ConfigureAwait(false))
            {
                while (_incoming.Reader.TryRead(out byte[]? data))
                {
                    Action<ReadOnlyMemory<byte>>? handler;
                    lock (_gate) { if (!_open) return; handler = _handler; }
                    if (handler is null) continue;
                    try { handler(data); }
                    catch (Exception ex) { Close(ex); return; }
                }
            }
        }
        catch (Exception ex) { Close(ex); }
    }

    internal void Close(Exception? error = null)
    {
        lock (_gate) { if (!_open) return; _open = false; }
        _incoming.Writer.TryComplete();
        Closed?.Invoke(error);
    }

    public ValueTask DisposeAsync()
    {
        Close();
        return ValueTask.CompletedTask;
    }

    public static (RelayMemoryCarrier Client, RelayMemoryCarrier Server) CreatePair(TransportCarrierKind kind)
    {
        var clientEndPoint = new IPEndPoint(IPAddress.Loopback, 41100);
        var serverEndPoint = new IPEndPoint(IPAddress.Loopback, 41200);
        var client = new RelayMemoryCarrier("memory-client-" + kind, clientEndPoint, serverEndPoint, kind);
        var server = new RelayMemoryCarrier("memory-server-" + kind, serverEndPoint, clientEndPoint, kind);
        client._peer = server; server._peer = client;
        return (client, server);
    }
}

public sealed class RelayAutoCarrierTests
{
    private static readonly byte[] Psk = PasswordKeyDerivation.DerivePsk("relay-auto-carrier-memory-tests");

    private static TransportOptions Transport(bool server) => new()
    {
        Psk = Psk,
        StreamLaneEnabled = true,
        StreamDatagramEnabled = true,
        StreamCap310Enabled = true,
        FecEnabled = false,
        ReorderEnabled = false,
        ReorderHold = TimeSpan.FromMilliseconds(5),
        KeepaliveInterval = TimeSpan.FromMilliseconds(200),
        SessionIdleTimeout = TimeSpan.FromSeconds(60),
    };

    [Fact]
    public async Task AutoFakeCarrier_MeasuredLossSwitchesDeliveredTraffic_AndSurvivesConfirm()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(180));
        CancellationToken ct = timeout.Token;
        await using var server = new UdpTransportServer(Transport(server: true));
        await server.StartAsync(ct);
        var serverPackets = new ConcurrentQueue<ServerStreamPacket>();
        server.StreamPacketReceived += packet =>
        {
            serverPackets.Enqueue(packet);
            _ = server.SendStreamPacketAsync(packet.SessionId, packet.Token, packet.Payload, packet.PathId);
        };
        (RelayMemoryCarrier clientUdp, RelayMemoryCarrier serverUdp) = RelayMemoryCarrier.CreatePair(TransportCarrierKind.Udp);
        await server.AcceptCarrierAsync(serverUdp, TransportCarrierKind.Udp, ct);
        var serverEndPoint = new IPEndPoint(IPAddress.Loopback, 4600);
        var transport = new UdpTransportClient(clientUdp, serverEndPoint, Transport(server: false));
        await using var client = new RelayStreamClient(transport, 0x80000001, serverEndPoint, TimeProvider.System);
        await client.StartAsync(ct);
        Assert.Equal(RelayStreamClient.PublicStreamCapabilities, client.NegotiatedCapabilities);

        var echoed = new ConcurrentQueue<TransportStreamPacket>();
        client.Transport.StreamPacketReceived += packet => echoed.Enqueue(packet);
        (RelayMemoryCarrier clientFake, RelayMemoryCarrier serverFake) = RelayMemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp);
        await server.AcceptCarrierAsync(serverFake, TransportCarrierKind.FakeTcp, ct);
        Assert.True(await client.AttachAutoFakeCarrierAsync(clientFake, ct));
        Assert.True(client.CarrierAutoSelectionEnabled);
        Assert.Equal((byte)0, client.CarrierAutoSelectedPath);
        Assert.Equal(CarrierKind.Udp, client.SelectedCarrier);
        Assert.Equal(TransportCarrierKind.FakeTcp, client.Transport.GetCarrierKind(1));
        await WaitUntilAsync(() => client.Transport.PathStatistics.Any(p => p.Path == 1 && p.HasReport) &&
            server.GetCarrierKind(client.SessionId, 1) == TransportCarrierKind.FakeTcp, TimeSpan.FromSeconds(15), ct);

        const uint probeToken = 0x80001234;
        byte[] payload = new byte[1024];
        new Random(312).NextBytes(payload);
        using var trafficCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task traffic = Task.Run(async () =>
        {
            try
            {
                while (!trafficCts.IsCancellationRequested)
                {
                    AutoWireSnapshot? state = client.CarrierAutoWireState;
                    // Confirm probes the old wire; pause user traffic there so the measured bytes drop.
                    if (state is not null && state.Phase == AutoWirePhase.Confirm)
                    {
                        await Task.Delay(20, trafficCts.Token).ConfigureAwait(false);
                        continue;
                    }
                    byte path = client.CarrierAutoSelectedPath ?? 0;
                    await client.Transport.SendStreamPacketAsync(probeToken, payload, path, trafficCts.Token).ConfigureAwait(false);
                    await Task.Delay(70, trafficCts.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
        });
        try
        {
            // Establish measured UDP traffic and a non-empty judge history, then drop half of its datagrams.
            // Real 2 s judge windows plus four trial and two confirmation windows can take about 30 s;
            // allow host scheduling delays on shared CI runners without changing the production clock.
            await WaitUntilAsync(() => echoed.Count >= 6, TimeSpan.FromSeconds(30), ct);
            clientUdp.DropEveryNth = 2;
            await WaitUntilAsync(() => client.CarrierAutoSelectionEnabled && client.CarrierAutoSelectedPath == 1 &&
                client.CarrierAutoSelectedPath == 1 && client.CarrierAutoWireState is { UsesFakeTcp: true, Phase: AutoWirePhase.Steady } &&
                client.SelectedCarrier == CarrierKind.FakeTcp, TimeSpan.FromSeconds(120), ct);
            Assert.Equal(CarrierKind.FakeTcp, client.SelectedCarrier);
            AutoWireSnapshot final = Assert.IsType<AutoWireSnapshot>(client.CarrierAutoWireState);
            Assert.True(final.UsesFakeTcp);
            Assert.True(final.TrialTicks.Count + final.ObservedTicks.Count > 0);
            int before = echoed.Count;
            await client.Transport.SendStreamPacketAsync(probeToken, payload, path: 1, ct);
            await WaitUntilAsync(() => echoed.Count > before, TimeSpan.FromSeconds(10), ct);
            Assert.Contains(echoed, p => p.PathId == 1 && p.Token == probeToken && p.Payload.SequenceEqual(payload));
            Assert.True(client.Transport.PathStatistics.Single(p => p.Path == 1).SentPackets > 0);
            Assert.True((server.GetPathStatistics(client.SessionId, 1)?.SentPackets ?? 0) > 0);
            Assert.Contains(serverPackets, p => p.PathId == 1 && p.Token == probeToken);
        }
        finally
        {
            trafficCts.Cancel();
            try { await traffic; } catch { }
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, CancellationToken ct)
    {
        DateTime end = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= end) throw new TimeoutException("automatic carrier condition was not reached within " + timeout);
            await Task.Delay(20, ct).ConfigureAwait(false);
        }
    }
}
