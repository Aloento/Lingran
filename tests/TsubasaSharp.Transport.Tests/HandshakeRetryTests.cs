using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

/// <summary>
/// A real loopback UDP relay for handshake-loss tests. It records every client init (bytes and
/// arrival time), can drop the first N server answers and can hold the first server answer
/// until a retry has been forwarded.
/// </summary>
internal sealed class HandshakeScriptProxy : IAsyncDisposable
{
    private readonly Socket _front;
    private readonly Socket _back;
    private readonly IPEndPoint _server;
    private readonly CancellationTokenSource _cancel = new();
    private readonly Task _forward;
    private readonly Task _reverse;
    private readonly object _gate = new();
    private readonly List<(byte[] Data, DateTime At)> _clientDatagrams = new();
    private readonly HashSet<string> _clientEndpoints = new();
    private readonly TaskCompletionSource _retrySent = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private volatile IPEndPoint? _client;
    private byte[]? _heldResponse;
    private volatile bool _released;
    private int _answersSeen;

    public HandshakeScriptProxy(IPEndPoint server)
    {
        _server = server;
        _front = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _back = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _front.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        _back.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        _forward = ForwardAsync();
        _reverse = ReverseAsync();
    }

    public IPEndPoint ListenEndPoint => (IPEndPoint)_front.LocalEndPoint!;
    /// <summary>Number of the first server answers to discard, so the client must retry while the server already answered.</summary>
    public int AnswersToDrop { get; init; }
    public bool HoldFirstResponseUntilRetry { get; init; }
    public IReadOnlyList<(byte[] Data, DateTime At)> ClientDatagrams
    {
        get { lock (_gate) return _clientDatagrams.ToArray(); }
    }
    /// <summary>Distinct client addresses and ports observed by the relay, so tests can see several local ports of one in-pieces handshake.</summary>
    public IReadOnlyList<string> ClientEndpoints
    {
        get { lock (_gate) return _clientEndpoints.ToArray(); }
    }
    public byte[]? HeldResponse => _heldResponse;

    private async Task ForwardAsync()
    {
        byte[] buffer = new byte[65536];
        EndPoint fromAny = new IPEndPoint(IPAddress.Any, 0);
        try
        {
            while (!_cancel.IsCancellationRequested)
            {
                SocketReceiveFromResult got = await _front.ReceiveFromAsync(buffer, SocketFlags.None, fromAny, _cancel.Token).ConfigureAwait(false);
                byte[] data = buffer.AsSpan(0, got.ReceivedBytes).ToArray();
                _client = (IPEndPoint)got.RemoteEndPoint;
                int seen;
                lock (_gate)
                {
                    _clientDatagrams.Add((data, DateTime.UtcNow));
                    _clientEndpoints.Add(got.RemoteEndPoint!.ToString()!);
                    seen = _clientDatagrams.Count;
                }
                if (seen >= 2) _retrySent.TrySetResult();
                await _back.SendToAsync(data, SocketFlags.None, _server, _cancel.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted) { }
    }

    private async Task ReverseAsync()
    {
        byte[] buffer = new byte[65536];
        EndPoint fromAny = new IPEndPoint(IPAddress.Any, 0);
        try
        {
            while (!_cancel.IsCancellationRequested)
            {
                SocketReceiveFromResult got = await _back.ReceiveFromAsync(buffer, SocketFlags.None, fromAny, _cancel.Token).ConfigureAwait(false);
                byte[] data = buffer.AsSpan(0, got.ReceivedBytes).ToArray();
                if (AnswersToDrop > 0 && _answersSeen++ < AnswersToDrop) continue;
                if (HoldFirstResponseUntilRetry && _heldResponse == null && !_released)
                {
                    _heldResponse = data;
                    await _retrySent.Task.WaitAsync(_cancel.Token).ConfigureAwait(false);
                    IPEndPoint? heldTarget = _client;
                    if (heldTarget == null) continue;
                    _released = true;
                    await _front.SendToAsync(data, SocketFlags.None, heldTarget, _cancel.Token).ConfigureAwait(false);
                    continue;
                }
                IPEndPoint? target = _client;
                if (target == null) continue;
                await _front.SendToAsync(data, SocketFlags.None, target, _cancel.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted) { }
    }

    public async ValueTask DisposeAsync()
    {
        _cancel.Cancel();
        _front.Dispose();
        _back.Dispose();
        _retrySent.TrySetCanceled();
        try { await Task.WhenAll(_forward, _reverse).ConfigureAwait(false); } catch { }
        _cancel.Dispose();
    }
}

public sealed class HandshakeRetryTests
{
    private static TransportOptions ClientOptions() => new()
    {
        Psk = TestSupport.Psk,
        ReorderHold = TimeSpan.FromMilliseconds(10),
        ConnectTimeout = TimeSpan.FromSeconds(10),
        // These tests exercise the plain single-handshake retry of §3.6; the in-pieces
        // handshake (§3.7) has its own file and tests.
        HandshakeInPiecesEnabled = false,
    };

    private static string EphemeralOf(byte[] handshake) => Convert.ToHexString(handshake, 4, 32);

    [Fact]
    public async Task UdpClient_RetriesWithFreshHandshakes_WhenFirstAnswersAreLost()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), new TransportOptions { Psk = TestSupport.Psk });
        await server.StartAsync();
        await using var proxy = new HandshakeScriptProxy(server.LocalEndPoint) { AnswersToDrop = 2 };
        await using var client = new UdpTransportClient(proxy.ListenEndPoint, ClientOptions());
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);

        Assert.True(client.IsEstablished);
        IReadOnlyList<(byte[] Data, DateTime At)> hellos = proxy.ClientDatagrams;
        Assert.True(hellos.Count >= 3, "expected the initial init and two retries, saw " + hellos.Count);
        var attempts = hellos.Take(3).ToArray();
        Assert.All(attempts, h => Assert.Equal(0u, BinaryPrimitives.ReadUInt32BigEndian(h.Data)));
        Assert.Equal(3, attempts.Select(h => EphemeralOf(h.Data)).Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(3, attempts.Select(h => Convert.ToHexString(h.Data)).Distinct(StringComparer.Ordinal).Count());
        // The reference backoff: 250 ms, then 500 ms.
        Assert.True(attempts[1].At - attempts[0].At >= TimeSpan.FromMilliseconds(180), "first retry came too early: " + (attempts[1].At - attempts[0].At));
        Assert.True(attempts[2].At - attempts[1].At >= TimeSpan.FromMilliseconds(400), "second retry came too early: " + (attempts[2].At - attempts[1].At));
        TransportCounters clientStats = client.Statistics;
        Assert.Equal(1, clientStats.HandshakeInitiations);
        Assert.True(clientStats.HandshakeRetransmits >= 2);
        Assert.Equal(1, clientStats.HandshakesCompleted);
        TransportCounters serverStats = server.Statistics;
        Assert.True(serverStats.HandshakesCompleted >= 3, "server should have answered each fresh init, saw " + serverStats.HandshakesCompleted);
        Assert.Equal(0, serverStats.HandshakeRetransmits);
        await TestSupport.WaitUntilAsync(() => server.Sessions.Any(s => s.SessionId == client.SessionId && s.IsEstablished), TimeSpan.FromSeconds(5), "retried session established");
    }

    [Fact]
    public async Task UdpClient_FinishesWithTheAnswerToAnEarlierOutstandingAttempt()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), new TransportOptions { Psk = TestSupport.Psk });
        await server.StartAsync();
        await using var proxy = new HandshakeScriptProxy(server.LocalEndPoint) { HoldFirstResponseUntilRetry = true };
        await using var client = new UdpTransportClient(proxy.ListenEndPoint, ClientOptions());
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);

        Assert.True(client.IsEstablished);
        IReadOnlyList<(byte[] Data, DateTime At)> hellos = proxy.ClientDatagrams;
        Assert.True(hellos.Count >= 2);
        Assert.NotEqual(EphemeralOf(hellos[0].Data), EphemeralOf(hellos[1].Data));
        byte[] firstAnswer = Assert.IsType<byte[]>(proxy.HeldResponse);
        Assert.Equal(HandshakeError.None, HandshakeCodec.TryParseResponse(firstAnswer, TestSupport.Psk, hellos[0].Data.AsSpan(4, 32), out HandshakeResponseMessage? parsed));
        Assert.NotNull(parsed);
        Assert.Equal(parsed!.SessionId, client.SessionId);
        Assert.Equal(1, client.Statistics.HandshakeInitiations);
        Assert.True(client.Statistics.HandshakeRetransmits >= 1);
        Assert.True(server.Statistics.HandshakesCompleted >= 2);
        await TestSupport.WaitUntilAsync(() => server.Sessions.Any(s => s.SessionId == client.SessionId && s.IsEstablished), TimeSpan.FromSeconds(5), "earlier-attempt session established");
    }

    [Fact]
    public async Task Server_ResendsAnswerToSameRouteDuplicate_ButRejectsReplayFromAnotherPort()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), new TransportOptions { Psk = TestSupport.Psk });
        await server.StartAsync();
        using var first = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using var other = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        first.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        other.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        first.ReceiveTimeout = 3000;
        byte[] ephemeral = new byte[32];
        for (int i = 0; i < ephemeral.Length; i++) ephemeral[i] = (byte)(0x40 + i);
        byte[] init = HandshakeCodec.BuildInit(TestSupport.Psk, ephemeral, DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            LatestCapabilities.Version, LatestCapabilities.Version, LatestCapabilities.Offered);
        byte[] buffer = new byte[2048];

        first.SendTo(init, server.LocalEndPoint);
        EndPoint fromAny = new IPEndPoint(IPAddress.Any, 0);
        int firstLength = first.ReceiveFrom(buffer, ref fromAny);
        byte[] firstAnswer = buffer.AsSpan(0, firstLength).ToArray();
        Assert.True(firstLength > 0);
        Assert.Equal(1, server.Statistics.HandshakesCompleted);

        // Same socket and same ephC: the old-style retransmit gets the cached answer again.
        first.SendTo(init, server.LocalEndPoint);
        int duplicateLength = first.ReceiveFrom(buffer, ref fromAny);
        Assert.Equal(firstAnswer, buffer.AsSpan(0, duplicateLength).ToArray());
        Assert.Equal(1, server.Statistics.HandshakesCompleted);
        Assert.True(server.Statistics.HandshakeRetransmits >= 1);

        // The same handshake from another source port is a replay: never a new session, never answered.
        long replaysBefore = server.Statistics.ReplayRejected;
        other.Blocking = false;
        other.SendTo(init, server.LocalEndPoint);
        await TestSupport.WaitUntilAsync(() => server.Statistics.ReplayRejected > replaysBefore, TimeSpan.FromSeconds(5), "replay rejected");
        Assert.Equal(1, server.Statistics.HandshakesCompleted);
        SocketException refused = Assert.Throws<SocketException>(() => other.Receive(buffer));
        Assert.True(refused.SocketErrorCode is SocketError.WouldBlock or SocketError.TimedOut, "unexpected " + refused.SocketErrorCode);
    }

    [Fact]
    public async Task CarrierRetry_WithFreshHandshake_IsAnswered_AndLaterBindsToTheChosenSession()
    {
        await using var server = new UdpTransportServer(new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(10) });
        var received = new ConcurrentQueue<ServerDatagram>();
        server.DatagramReceived += d => { received.Enqueue(d); _ = server.SendAsync(d.SessionId, d.Datagram.Payload); };
        await server.StartAsync();
        (MemoryCarrier clientCarrier, MemoryCarrier serverCarrier) = MemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp, TransportCarrierKind.FakeTcp);
        await server.AcceptCarrierAsync(serverCarrier, TransportCarrierKind.FakeTcp);
        serverCarrier.DropOutbound = 1; // lose the answer to the first init on this persistent carrier
        var options = new TransportOptions
        {
            Psk = TestSupport.Psk,
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(10),
        };
        await using var client = new UdpTransportClient(clientCarrier, new IPEndPoint(IPAddress.Parse("203.0.113.1"), 4444), options);
        var echoed = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.DatagramReceived += d => echoed.TrySetResult(d);
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(20));

        Assert.True(client.IsEstablished);
        Assert.True(client.Statistics.HandshakeRetransmits >= 1);
        Assert.Equal(2, server.Statistics.HandshakesCompleted);
        Assert.Equal(0, server.Statistics.HandshakeRetransmits);
        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 80);
        await client.SendAsync(packet);
        RawIpDatagram got = await TestSupport.WithTimeout(echoed.Task);
        Assert.Equal(packet, got.Payload);
        Assert.Single(received);
        await TestSupport.WaitUntilAsync(() => server.Sessions.Any(s => s.SessionId == client.SessionId && s.IsEstablished), TimeSpan.FromSeconds(5), "retried carrier session established");
    }
}
