using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Protocol;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Protocol.Tests;

public sealed class CliTlsLookTransportTests
{
    private const string SamplePassword = "tls-look-relay-carrier-password-0123456789";

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void TlsLookOptions_OfferTicketForReturningPrimaryAndEveryPathJoin(bool returning, bool pathJoin)
    {
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        var transport = new TransportOptions { Psk = psk };
        TlsLookClientOptions options = TlsLookClientConnector.CreateClientOptions(transport, null,
            pathJoin ? new TlsLookPathJoin(0x12345678, 3) : null, returning);
        Assert.Equal(pathJoin || returning, options.Returns);
        Assert.Equal(pathJoin, options.Path is not null);
        Assert.Equal(LatestCapabilities.OfferedBy(transport), options.Capabilities);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TlsLook_OverInMemoryFakeTcp_AdoptsSessionJoinsSecondPathAndCarriesStreamPackets(bool returning)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        var options = new TransportOptions
        {
            Psk = psk.ToArray(),
            UdpListenerEnabled = false,
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            FecEnabled = false,
            ReorderEnabled = false,
            MaxSessions = 8,
            RequireDeclaredSource = false,
        };
        await using var server = new UdpTransportServer(options);
        await server.StartAsync(timeout.Token);
        var tlsServer = new TlsLookServer(new TlsLookServerOptions
        {
            PreSharedKeys = [psk.ToArray()],
            Capabilities = LatestCapabilities.OfferedBy(options),
        });
        var acceptor = new TlsLookSegmentAcceptor(tlsServer);
        var serverEndpoint = new IPEndPoint(IPAddress.Loopback, 45000);
        var remote = new IPEndPoint(IPAddress.Loopback, 45002);
        (MemoryCarrier clientCarrier, MemoryCarrier serverCarrier) = MemoryCarrier.Pair("primary", 45001, 45002);
        await using MemoryCarrier clientMemory = clientCarrier;
        Task accept = Task.Run(() => TlsLookCarrierAcceptor.AcceptAsync(
            serverCarrier, remote, server, psk, acceptor, LatestCapabilities.OfferedBy(options), timeout.Token));
        UdpTransportClient client = await TlsLookClientConnector.AdoptAsync(
            clientCarrier, serverEndpoint, psk, options, "www.example.test", null, TimeSpan.FromSeconds(5), returning, timeout.Token);
        await client.StartAsync(timeout.Token);
        await accept.WaitAsync(timeout.Token);
        await using UdpTransportClient ownedClient = client;

        Assert.Equal(LatestCapabilities.OfferedBy(options), client.NegotiatedCapabilities);
        ServerSessionInfo primary = Assert.Single(server.Sessions);
        Assert.True(primary.IsEstablished);
        Assert.Equal(client.SessionId, primary.SessionId);
        Assert.Equal(LatestCapabilities.OfferedBy(options), primary.NegotiatedCapabilities);
        Assert.False((primary.NegotiatedCapabilities & ProtocolV2.PrivateCapabilitiesMask) != 0);

        const uint token = 0x80000031u;
        var serverReceived = new TaskCompletionSource<(byte Path, byte[] Payload)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var clientReceived = new TaskCompletionSource<(byte Path, byte[] Payload)>(TaskCreationOptions.RunContinuationsAsynchronously);
        server.StreamPacketReceived += packet =>
        {
            if (packet.SessionId == client.SessionId && packet.Token == token)
                serverReceived.TrySetResult((packet.PathId, packet.Payload.ToArray()));
        };
        client.StreamPacketReceived += packet =>
        {
            if (packet.Token == token)
                clientReceived.TrySetResult((packet.PathId, packet.Payload.ToArray()));
        };

        byte[] request = [1, 4, 2, 8, 5, 16, 7, 32];
        await client.SendStreamPacketAsync(token, request, 0, timeout.Token);
        (byte serverPath, byte[] serverPayload) = await serverReceived.Task.WaitAsync(timeout.Token);
        Assert.Equal((byte)0, serverPath);
        Assert.Equal(request, serverPayload);

        byte[] reply = [9, 9, 4, 4, 7, 7, 1, 1];
        await server.SendStreamPacketAsync(client.SessionId, token, reply, 0, timeout.Token);
        (byte clientPath, byte[] clientPayload) = await clientReceived.Task.WaitAsync(timeout.Token);
        Assert.Equal((byte)0, clientPath);
        Assert.Equal(reply, clientPayload);

        (MemoryCarrier pathClient, MemoryCarrier pathServer) = MemoryCarrier.Pair("path1", 45011, 45012);
        await using MemoryCarrier pathClientMemory = pathClient;
        Task pathAccept = Task.Run(() => TlsLookCarrierAcceptor.AcceptAsync(
            pathServer, new IPEndPoint(IPAddress.Loopback, 45012), server, psk, acceptor,
            LatestCapabilities.OfferedBy(options), timeout.Token));
        TlsRecordDatagramCarrier pathCarrier = await TlsLookClientConnector.AdoptPathAsync(
            pathClient, serverEndpoint, psk, options, "www.example.test", client.SessionId, 1,
            null, TimeSpan.FromSeconds(5), timeout.Token);
        await client.AttachCarrierAsync(1, pathCarrier, TransportCarrierKind.FakeTcp, timeout.Token);
        await pathAccept.WaitAsync(timeout.Token);
        Assert.Equal(new byte[] { 0, 1 }, client.GetActivePaths().Order());

        serverReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);
        clientReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);
        await server.SendStreamPacketAsync(client.SessionId, token, reply, 1, timeout.Token);
        (byte replyPath, byte[] replyPayload) = await clientReceived.Task.WaitAsync(timeout.Token);
        Assert.Equal((byte)1, replyPath);
        Assert.Equal(reply, replyPayload);
        byte[] pathRequest = [6, 6, 6, 7, 7, 7, 8, 8, 8, 9];
        await client.SendStreamPacketAsync(token, pathRequest, 1, timeout.Token);
        (byte requestPath, byte[] requestPayload) = await serverReceived.Task.WaitAsync(timeout.Token);
        Assert.Equal((byte)1, requestPath);
        Assert.Equal(pathRequest, requestPayload);

        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (DateTime.UtcNow < deadline && !server.GetPathStatistics(client.SessionId).Any(s => s.Path == 1 && s.ReceivedPackets > 0 && s.SentPackets > 0))
            await Task.Delay(20, timeout.Token);
        Assert.Contains(server.GetPathStatistics(client.SessionId), s => s.Path == 1 && s.ReceivedPackets > 0 && s.SentPackets > 0);
    }

    /// <summary>Serialized in-memory byte carrier with per-endpoint receive pumps and early-datagram buffering.</summary>
    [Fact]
    public async Task TlsLook_BackFlowResumesRestingTransportWithSameSessionAndKeys()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        ulong lookCapabilities = ProtocolV2.LookImplementedCapabilities | ProtocolV2.CapDatagramPacket;
        var options = new TransportOptions
        {
            Psk = psk.ToArray(),
            UdpListenerEnabled = false,
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            FecEnabled = false,
            ReorderEnabled = false,
            MaxSessions = 8,
            RequireDeclaredSource = false,
            // Real fake-TCP carriers report closure when the client releases the flow for rest.
            RestOnCarrierLoss = true,
        };
        await using var server = new UdpTransportServer(options);
        await server.StartAsync(timeout.Token);
        var tlsServer = new TlsLookServer(new TlsLookServerOptions
        {
            PreSharedKeys = [psk.ToArray()],
            Capabilities = lookCapabilities,
            Here = sessionId => server.HasSession(sessionId),
        });
        var acceptor = new TlsLookSegmentAcceptor(tlsServer);
        var serverEndpoint = new IPEndPoint(IPAddress.Loopback, 45100);
        bool? negotiatedComeBack = null;
        (MemoryCarrier clientCarrier, MemoryCarrier serverCarrier) = MemoryCarrier.Pair("rest-primary", 45101, 45102);
        Task accept = Task.Run(() => TlsLookCarrierAcceptor.AcceptAsync(
            serverCarrier, new IPEndPoint(IPAddress.Loopback, 45102), server, psk, acceptor, lookCapabilities,
            timeout.Token, (_, comesBack) => negotiatedComeBack = comesBack));
        LookClientConnection look = await TlsLookClientConnector.AdoptLookAsync(
            clientCarrier, serverEndpoint, psk, options, lookCapabilities, "www.example.test", null,
            TimeSpan.FromSeconds(5), returning: true, timeout.Token);
        UdpTransportClient client = look.Transport;
        bool success = false;
        try
        {
            await client.StartAsync(timeout.Token);
            await accept.WaitAsync(timeout.Token);
            // First contact with a server uses the compatibility key-share style and does not negotiate CapTwoKeys yet.
            Assert.Equal(lookCapabilities & ~ProtocolV2.CapTwoKeys, look.NegotiatedCapabilities & ~ProtocolV2.CapTwoKeys);
            Assert.True(negotiatedComeBack);
            Assert.Equal(LatestCapabilities.OfferedBy(options), client.NegotiatedCapabilities);
            ServerSessionInfo primary = Assert.Single(server.Sessions);
            uint sessionId = primary.SessionId;
            Assert.Equal(client.SessionId, sessionId);
            Assert.Equal(ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapDatagramPacket, primary.NegotiatedCapabilities);

            const uint token = 0x80000051u;
            var received = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            server.StreamPacketReceived += packet =>
            {
                if (packet.SessionId == sessionId && packet.Token == token) received.TrySetResult(packet.Payload.ToArray());
            };
            byte[] request = [1, 3, 3, 7, 12, 18, 29, 47];
            await client.SendStreamPacketAsync(token, request, 0, timeout.Token);
            Assert.Equal(request, await received.Task.WaitAsync(timeout.Token));

            TransportRestStatus clientRest = await client.SuspendAsync(TimeSpan.FromSeconds(30), timeout.Token);
            Assert.Equal(TransportRestState.Resting, clientRest.State);
            ServerRestStatus serverRest = await server.RetainSessionAsync(sessionId, TimeSpan.FromSeconds(30), timeout.Token);
            Assert.Equal(TransportRestState.Resting, serverRest.State);
            Assert.Equal(sessionId, client.SessionId);

            (MemoryCarrier backClient, MemoryCarrier backServer) = MemoryCarrier.Pair("rest-back", 45111, 45112);
            Task backAccept = Task.Run(() => TlsLookCarrierAcceptor.AcceptAsync(
                backServer, new IPEndPoint(IPAddress.Loopback, 45112), server, psk, acceptor, lookCapabilities,
                timeout.Token));
            TlsRecordDatagramCarrier shaped = await TlsLookClientConnector.AdoptPathAsync(
                backClient, serverEndpoint, psk, options, "www.example.test", sessionId, 0, null,
                TimeSpan.FromSeconds(5), timeout.Token, lookOfferedCapabilities: lookCapabilities, back: true);
            await client.ResumeCarrierAsync(0, shaped, TransportCarrierKind.FakeTcp, timeout.Token);
            await backAccept.WaitAsync(timeout.Token);
            Assert.False(client.IsResting);
            Assert.False(server.IsSessionResting(sessionId));
            Assert.Equal(sessionId, client.SessionId);
            Assert.Equal(LatestCapabilities.OfferedBy(options), client.NegotiatedCapabilities);

            (MemoryCarrier backPathClient, MemoryCarrier backPathServer) = MemoryCarrier.Pair("rest-back-path1", 45121, 45122);
            Task backPathAccept = Task.Run(() => TlsLookCarrierAcceptor.AcceptAsync(
                backPathServer, new IPEndPoint(IPAddress.Loopback, 45122), server, psk, acceptor, lookCapabilities,
                timeout.Token));
            TlsRecordDatagramCarrier shapedPath = await TlsLookClientConnector.AdoptPathAsync(
                backPathClient, serverEndpoint, psk, options, "www.example.test", sessionId, 1, null,
                TimeSpan.FromSeconds(5), timeout.Token, lookOfferedCapabilities: lookCapabilities, back: true);
            await client.AttachCarrierAsync(1, shapedPath, TransportCarrierKind.FakeTcp, timeout.Token);
            await backPathAccept.WaitAsync(timeout.Token);
            Assert.Equal(new byte[] { 0, 1 }, server.GetActivePaths(sessionId).Order());

            received = new(TaskCreationOptions.RunContinuationsAsynchronously);
            var clientReceived = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.StreamPacketReceived += packet =>
            {
                if (packet.Token == token) clientReceived.TrySetResult(packet.Payload.ToArray());
            };
            byte[] afterBack = [89, 55, 34, 21, 13, 8, 5, 3];
            await client.SendStreamPacketAsync(token, afterBack, 1, timeout.Token);
            Assert.Equal(afterBack, await received.Task.WaitAsync(timeout.Token));
            await server.SendStreamPacketAsync(sessionId, token, request, 1, timeout.Token);
            Assert.Equal(request, await clientReceived.Task.WaitAsync(timeout.Token));
            success = true;
        }
        finally
        {
            if (!success) await client.DisposeAsync();
        }
        await client.DisposeAsync();
    }

    /// <summary>Serialized in-memory byte carrier with per-endpoint receive pumps and early-datagram buffering.</summary>
    private sealed class MemoryCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
    {
        private readonly object _gate = new();
        private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
        private readonly List<byte[]> _pending = new();
        private readonly Task _pump;
        private MemoryCarrier? _peer;
        private Action<ReadOnlyMemory<byte>>? _received;
        private Action<Exception?>? _closed;
        private bool _open = true;

        private MemoryCarrier(string name, IPEndPoint local, IPEndPoint remote)
        {
            Name = name;
            LocalEndPoint = local;
            RemoteEndPoint = remote;
            _pump = Task.Run(PumpAsync);
        }

        public static (MemoryCarrier Client, MemoryCarrier Server) Pair(string name, int clientPort, int serverPort)
        {
            var client = new MemoryCarrier("memory-" + name + "-client", new IPEndPoint(IPAddress.Loopback, clientPort), new IPEndPoint(IPAddress.Loopback, serverPort));
            var server = new MemoryCarrier("memory-" + name + "-server", new IPEndPoint(IPAddress.Loopback, serverPort), new IPEndPoint(IPAddress.Loopback, clientPort));
            client._peer = server;
            server._peer = client;
            return (client, server);
        }

        public string Name { get; }
        public IPEndPoint LocalEndPoint { get; }
        public IPEndPoint? RemoteEndPoint { get; }
        public TransportCarrierKind Kind => TransportCarrierKind.FakeTcp;
        public bool IsOpen { get { lock (_gate) return _open; } }

        public event Action<ReadOnlyMemory<byte>>? DatagramReceived
        {
            add
            {
                if (value is null) return;
                lock (_gate)
                {
                    _received += value;
                    if (_pending.Count == 0) return;
                    byte[][] replay = _pending.ToArray();
                    _pending.Clear();
                    foreach (byte[] datagram in replay) _received?.Invoke(datagram);
                }
            }
            remove { lock (_gate) _received -= value; }
        }

        public event Action<Exception?>? Closed { add { lock (_gate) _closed += value; } remove { lock (_gate) _closed -= value; } }

        public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            MemoryCarrier peer;
            lock (_gate) peer = _peer ?? throw new InvalidOperationException("memory carrier has no peer");
            if (!IsOpen) throw new ObjectDisposedException(Name);
            if (!peer.Enqueue(wire.ToArray())) throw new IOException("memory carrier peer is closed");
            return ValueTask.CompletedTask;
        }

        private bool Enqueue(byte[] data)
        {
            lock (_gate) return _open && _inbound.Writer.TryWrite(data);
        }

        private async Task PumpAsync()
        {
            try
            {
                while (await _inbound.Reader.WaitToReadAsync().ConfigureAwait(false))
                {
                    while (_inbound.Reader.TryRead(out byte[]? data))
                    {
                        Action<ReadOnlyMemory<byte>>? handlers;
                        lock (_gate)
                        {
                            if (!_open) return;
                            if (_received is null) { _pending.Add(data); continue; }
                            handlers = _received;
                        }
                        try { handlers(data); }
                        catch (Exception ex) { Close(ex); return; }
                    }
                }
            }
            catch (Exception ex) { Close(ex); }
        }

        private void Close(Exception? error)
        {
            Action<Exception?>? handlers;
            MemoryCarrier? peer;
            lock (_gate)
            {
                if (!_open) return;
                _open = false;
                _inbound.Writer.TryComplete();
                handlers = _closed;
                peer = _peer;
            }
            try { handlers?.Invoke(error); } catch { }
            peer?.PeerClosed(error ?? new IOException("memory carrier peer closed"));
        }

        private void PeerClosed(Exception error)
        {
            Action<Exception?>? handlers;
            lock (_gate)
            {
                if (!_open) return;
                _open = false;
                _inbound.Writer.TryComplete();
                handlers = _closed;
            }
            try { handlers?.Invoke(error); } catch { }
        }

        public async ValueTask DisposeAsync()
        {
            Close(null);
            try { await _pump.ConfigureAwait(false); } catch { }
        }
    }
}
