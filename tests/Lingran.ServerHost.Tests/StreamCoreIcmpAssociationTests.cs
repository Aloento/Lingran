using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.Config;
using Lingran.Exit;

namespace Lingran.ServerHost.Tests;

public sealed class StreamCoreIcmpAssociationTests
{
    private const int TagBytes = 8;

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, string message)
    {
        long start = Stopwatch.GetTimestamp();
        while (!condition())
        {
            if (Stopwatch.GetElapsedTime(start) >= timeout) throw new TimeoutException(message);
            await Task.Delay(10);
        }
    }

    private static byte[] ClientPacket(UdpAssociationCipher cipher, ulong id, ulong counter, ReadOnlySpan<byte> plaintext)
    {
        byte[] packet = new byte[UdpAssociationProtocol.DatagramHeaderLength + plaintext.Length + UdpAssociationProtocol.AuthenticationTagBytes];
        int length = cipher.Encrypt(packet, id, UdpDatagramDirection.ClientToServer, counter, plaintext);
        return packet.AsSpan(0, length).ToArray();
    }

    private static byte[] Tagged(ulong tag, ReadOnlySpan<byte> payload)
    {
        byte[] plaintext = new byte[TagBytes + payload.Length];
        BinaryPrimitives.WriteUInt64BigEndian(plaintext.AsSpan(0, TagBytes), tag);
        payload.CopyTo(plaintext.AsSpan(TagBytes));
        return plaintext;
    }

    private sealed class AllowAllUdpAuthorizer : IUdpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(true);
    }

    private sealed class AllowAllIcmpAuthorizer : IIcmpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(IcmpExitAuthorizationContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(true);
    }

    private sealed class FixedIcmpConnector(IIcmpExitConnection connection) : IIcmpExitConnector
    {
        private readonly List<IIcmpExitConnection> _connections = [];
        public int ConnectCount => _connections.Count;
        public IReadOnlyList<IIcmpExitConnection> Connections => _connections;
        public ValueTask<IIcmpExitConnection> ConnectAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _connections.Add(connection);
            return ValueTask.FromResult(connection);
        }
    }

    private sealed class FactoryIcmpConnector(Func<IIcmpExitConnection> factory) : IIcmpExitConnector
    {
        private readonly List<IIcmpExitConnection> _connections = [];
        public IReadOnlyList<IIcmpExitConnection> Connections => _connections;
        public ValueTask<IIcmpExitConnection> ConnectAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            IIcmpExitConnection connection = factory();
            _connections.Add(connection);
            return ValueTask.FromResult(connection);
        }
    }

    private sealed class FakeIcmpConnection : IIcmpExitConnection
    {
        private readonly Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<IcmpEchoReply>> _handler;
        private int _echoCount;
        private int _disposeCount;
        public FakeIcmpConnection(Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<IcmpEchoReply>> handler) => _handler = handler;
        public int EchoCount => Volatile.Read(ref _echoCount);
        public int DisposeCount => Volatile.Read(ref _disposeCount);
        public ValueTask<IcmpEchoReply> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _echoCount);
            return _handler(payload, cancellationToken);
        }
        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref _disposeCount);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeUdpConnection : IUdpExitConnection
    {
        private readonly Channel<byte[]> _fromExit = Channel.CreateUnbounded<byte[]>();
        private readonly List<byte[]> _sent = [];
        private readonly object _gate = new();
        private int _disposeCount;
        public EndPoint LocalEndPoint { get; } = new IPEndPoint(IPAddress.Loopback, 50000);
        public int DisposeCount => Volatile.Read(ref _disposeCount);
        public int SentCount { get { lock (_gate) return _sent.Count; } }
        public byte[] SentAt(int index) { lock (_gate) return _sent[index]; }
        public void PushFromExit(byte[] payload) => _fromExit.Writer.TryWrite(payload);
        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_gate) _sent.Add(datagram.ToArray());
            return ValueTask.CompletedTask;
        }
        public async ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            byte[] payload = await _fromExit.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            if (payload.Length > buffer.Length) return new UdpExitReceiveResult(0, true);
            payload.CopyTo(buffer);
            return new UdpExitReceiveResult(payload.Length, false);
        }
        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref _disposeCount);
            _fromExit.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FixedUdpConnector(Func<IUdpExitConnection> factory) : IUdpExitConnector
    {
        private readonly List<IUdpExitConnection> _connections = [];
        public IReadOnlyList<IUdpExitConnection> Connections => _connections;
        public ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            IUdpExitConnection connection = factory();
            _connections.Add(connection);
            return ValueTask.FromResult(connection);
        }
    }

    [Fact]
    public async Task Icmp_association_roundtrips_authenticated_echo_and_drops_forgery_replay_wrong_endpoint_and_oversize()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var outbound = Channel.CreateUnbounded<(IPEndPoint EndPoint, byte[] Packet)>();
        var connection = new FakeIcmpConnection((payload, _) => ValueTask.FromResult(new IcmpEchoReply(true, payload.ToArray())));
        var connector = new FixedIcmpConnector(connection);
        await using var server = new StreamCoreUdpAssociationServer(
            new AllowAllUdpAuthorizer(), null, new AllowAllIcmpAuthorizer(), connector, TimeSpan.FromSeconds(2),
            new StreamCoreUdpAssociationServerOptions { MaxPacketsPerSecond = 10000 });
        ValueTask SendAsync(IPEndPoint endpoint, ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
        {
            outbound.Writer.TryWrite((endpoint, packet.ToArray()));
            return ValueTask.CompletedTask;
        }
        StreamCoreUdpOpenResult opened = await server.OpenIcmpAsync(7, new IcmpExitRequest(IPAddress.Loopback), IPAddress.Loopback, cts.Token);
        Assert.Equal(UdpExitStatus.Success, opened.Status);
        StreamCoreUdpAssociationHandle handle = Assert.IsType<StreamCoreUdpAssociationHandle>(opened.Handle);
        StreamCoreUdpAssociation association = Assert.IsType<StreamCoreUdpAssociation>(opened.Association);
        association.Start(CancellationToken.None);
        using var clientCipher = new UdpAssociationCipher(handle.ClientToServerKey, handle.ServerToClientKey);
        var firstEndpoint = new IPEndPoint(IPAddress.Loopback, 41000);
        var secondEndpoint = new IPEndPoint(IPAddress.Loopback, 41001);
        byte[] first = ClientPacket(clientCipher, handle.Id, 1, Tagged(0x0102030405060708UL, "ping-1"u8));

        // A forged datagram must not bind the client endpoint or reach the connector.
        byte[] forged = (byte[])first.Clone();
        forged[^1] ^= 0x40;
        server.HandleDatagram(forged, secondEndpoint, SendAsync);
        await WaitUntilAsync(() => server.GetStats().DroppedAuthFailed >= 1, TimeSpan.FromSeconds(5), "forged datagram counter");
        Assert.Equal(0, connection.EchoCount);
        Assert.False(outbound.Reader.TryRead(out _));

        server.HandleDatagram(first, firstEndpoint, SendAsync);
        var (replyEndpoint, replyPacket) = await outbound.Reader.ReadAsync(cts.Token);
        Assert.Equal(firstEndpoint, replyEndpoint);
        byte[] plaintext = new byte[UdpAssociationProtocol.MaxPlaintextPayloadBytes];
        Assert.True(clientCipher.TryDecrypt(replyPacket, UdpDatagramDirection.ServerToClient, plaintext,
            out ulong replyId, out ulong replyCounter, out int replyLength, out UdpAssociationProtocolError error), error.ToString());
        Assert.Equal(handle.Id, replyId);
        Assert.Equal(1UL, replyCounter);
        Assert.Equal(0x0102030405060708UL, BinaryPrimitives.ReadUInt64BigEndian(plaintext.AsSpan(0, TagBytes)));
        Assert.Equal("ping-1"u8.ToArray(), plaintext.AsSpan(TagBytes, replyLength - TagBytes).ToArray());
        await WaitUntilAsync(() => server.GetStats() is { EchoRequests: 1, EchoReplies: 1, DatagramsFromExit: 1 }, TimeSpan.FromSeconds(5), "echo reply counters");

        server.HandleDatagram(first, firstEndpoint, SendAsync);
        await WaitUntilAsync(() => server.GetStats().DroppedReplay >= 1, TimeSpan.FromSeconds(5), "replay counter");
        byte[] second = ClientPacket(clientCipher, handle.Id, 2, Tagged(2, "ping-2"u8));
        server.HandleDatagram(second, secondEndpoint, SendAsync);
        await WaitUntilAsync(() => server.GetStats().DroppedWrongEndpoint >= 1, TimeSpan.FromSeconds(5), "wrong endpoint counter");
        byte[] shortTag = ClientPacket(clientCipher, handle.Id, 3, new byte[] { 1, 2, 3, 4 });
        server.HandleDatagram(shortTag, firstEndpoint, SendAsync);
        await WaitUntilAsync(() => server.GetStats().DroppedMalformed >= 1, TimeSpan.FromSeconds(5), "short tag counter");

        byte[] oversized = new byte[UdpAssociationProtocol.DatagramHeaderLength + 65500 + UdpAssociationProtocol.AuthenticationTagBytes];
        UdpAssociationProtocol.DatagramMagic.CopyTo(oversized);
        oversized[4] = (byte)UdpDatagramDirection.ClientToServer;
        BinaryPrimitives.WriteUInt64BigEndian(oversized.AsSpan(5, UdpAssociationProtocol.AssociationIdBytes), handle.Id);
        BinaryPrimitives.WriteUInt64BigEndian(oversized.AsSpan(13, UdpAssociationProtocol.CounterBytes), 4);
        BinaryPrimitives.WriteUInt16BigEndian(oversized.AsSpan(21, 2), 65500);
        server.HandleDatagram(oversized, firstEndpoint, SendAsync);
        await WaitUntilAsync(() => server.GetStats().DroppedOversized >= 1, TimeSpan.FromSeconds(5), "oversized counter");

        byte[] unknown = (byte[])second.Clone();
        unknown[5] ^= 0x7f;
        server.HandleDatagram(unknown, firstEndpoint, SendAsync);
        await WaitUntilAsync(() => server.GetStats().DroppedUnknownAssociation >= 1, TimeSpan.FromSeconds(5), "unknown association counter");

        Assert.Equal(1, connection.EchoCount);
        Assert.False(outbound.Reader.TryRead(out _));
        StreamCoreUdpAssociationStats stats = server.GetStats();
        Assert.Equal(1, stats.ActiveAssociations);
        Assert.Equal(1, stats.AcceptedAssociations);
        Assert.Equal(0, stats.DeniedAssociations);
        Assert.Equal(1, stats.DatagramsFromClient);
        await association.CloseAsync();
        Assert.Equal(1, connection.DisposeCount);
        StreamCoreUdpAssociationStats closed = server.GetStats();
        Assert.Equal(0, closed.ActiveAssociations);
        Assert.Equal(1, closed.ClosedAssociations);
        Assert.Equal(1, closed.EchoRequests);
        Assert.Equal(1, closed.EchoReplies);
        Assert.Equal(0, closed.EchoTimeouts);
    }

    [Fact]
    public async Task Icmp_association_enforces_bounded_queue_rate_idle_cleanup_and_admission_limits()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        async ValueTask<IcmpEchoReply> Handler(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
        {
            int call = Interlocked.Increment(ref calls);
            if (call > 1) return new IcmpEchoReply(false, ReadOnlyMemory<byte>.Empty);
            started.TrySetResult();
            await release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            return new IcmpEchoReply(true, payload.ToArray());
        }
        var connections = new List<FakeIcmpConnection>();
        var connector = new FactoryIcmpConnector(() =>
        {
            var created = new FakeIcmpConnection(Handler);
            connections.Add(created);
            return created;
        });
        await using var server = new StreamCoreUdpAssociationServer(
            new AllowAllUdpAuthorizer(), null, new AllowAllIcmpAuthorizer(), connector, TimeSpan.FromSeconds(2),
            new StreamCoreUdpAssociationServerOptions
            {
                MaxAssociations = 1,
                MaxAssociationsPerIp = 1,
                MaxPacketsPerSecond = 2,
                MaxQueuedDatagrams = 1,
                IdleTimeout = TimeSpan.FromMinutes(1),
            });
        ValueTask SendAsync(IPEndPoint endpoint, ReadOnlyMemory<byte> packet, CancellationToken cancellationToken) => ValueTask.CompletedTask;
        StreamCoreUdpOpenResult opened = await server.OpenIcmpAsync(1, new IcmpExitRequest(IPAddress.Loopback), IPAddress.Loopback, cts.Token);
        Assert.Equal(UdpExitStatus.Success, opened.Status);
        FakeIcmpConnection connection = connections[0];
        StreamCoreUdpAssociationHandle handle = opened.Handle!;
        StreamCoreUdpAssociation association = opened.Association!;
        association.Start(CancellationToken.None);
        using var clientCipher = new UdpAssociationCipher(handle.ClientToServerKey, handle.ServerToClientKey);
        var endpoint = new IPEndPoint(IPAddress.Loopback, 42000);
        server.HandleDatagram(ClientPacket(clientCipher, handle.Id, 1, Tagged(1, "one"u8)), endpoint, SendAsync);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        server.HandleDatagram(ClientPacket(clientCipher, handle.Id, 2, Tagged(2, "two"u8)), endpoint, SendAsync);
        server.HandleDatagram(ClientPacket(clientCipher, handle.Id, 3, Tagged(3, "three"u8)), endpoint, SendAsync);
        await WaitUntilAsync(() => server.GetStats().DroppedRateLimited >= 1, TimeSpan.FromSeconds(5), "rate drop");
        await Task.Delay(1100, cts.Token);
        server.HandleDatagram(ClientPacket(clientCipher, handle.Id, 4, Tagged(4, "four"u8)), endpoint, SendAsync);
        await WaitUntilAsync(() => server.GetStats().DroppedQueueFull >= 1, TimeSpan.FromSeconds(5), "queue drop");
        StreamCoreUdpOpenResult limited = await server.OpenIcmpAsync(2, new IcmpExitRequest(IPAddress.Loopback), IPAddress.Loopback, cts.Token);
        Assert.Equal(UdpExitStatus.LimitExceeded, limited.Status);
        Assert.Equal(2, connections.Count);
        Assert.Equal(1, connections[1].DisposeCount);
        Assert.Equal(0, connection.DisposeCount);
        release.TrySetResult();
        await WaitUntilAsync(() => server.GetStats() is { EchoReplies: >= 1, EchoTimeouts: >= 1 }, TimeSpan.FromSeconds(5), "echo counters");
        await association.CloseAsync();
        StreamCoreUdpAssociationStats stats = server.GetStats();
        Assert.Equal(0, stats.ActiveAssociations);
        Assert.Equal(1, stats.ClosedAssociations);
        Assert.Equal(1, stats.AcceptedAssociations);
        Assert.Equal(1, stats.DeniedAssociations);
        Assert.True(stats.PeakQueuedDatagrams >= 1);
        Assert.Equal(2, stats.EchoRequests);
        Assert.Equal(1, stats.EchoReplies);
        Assert.Equal(1, stats.EchoTimeouts);
        Assert.Equal(1, connection.DisposeCount);
        server.HandleDatagram(ClientPacket(clientCipher, handle.Id, 5, Tagged(5, "after-close"u8)), endpoint, SendAsync);
        await WaitUntilAsync(() => server.GetStats().DroppedUnknownAssociation >= 1, TimeSpan.FromSeconds(5), "closed association removed");
        Assert.Equal(2, connection.EchoCount);
    }

    [Fact]
    public async Task Icmp_denial_and_missing_connector_fail_closed_without_connecting()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var connector = new FactoryIcmpConnector(() => new FakeIcmpConnection((payload, _) => ValueTask.FromResult(new IcmpEchoReply(true, payload.ToArray()))));
        await using var denied = new StreamCoreUdpAssociationServer(
            new AllowAllUdpAuthorizer(), null, DenyAllIcmpExitAuthorizer.Instance, connector, TimeSpan.FromSeconds(2));
        StreamCoreUdpOpenResult deniedResult = await denied.OpenIcmpAsync(1, new IcmpExitRequest(IPAddress.Loopback), IPAddress.Loopback, cts.Token);
        Assert.Equal(UdpExitStatus.Denied, deniedResult.Status);
        Assert.Empty(connector.Connections);
        Assert.Equal(1, denied.GetStats().DeniedAssociations);
        await using var missing = new StreamCoreUdpAssociationServer(
            new AllowAllUdpAuthorizer(), null, new AllowAllIcmpAuthorizer(), null, TimeSpan.FromSeconds(2));
        StreamCoreUdpOpenResult missingResult = await missing.OpenIcmpAsync(2, new IcmpExitRequest(IPAddress.Loopback), IPAddress.Loopback, cts.Token);
        Assert.Equal(UdpExitStatus.Denied, missingResult.Status);
        Assert.Equal(1, missing.GetStats().DeniedAssociations);
    }

    [Fact]
    public async Task Udp_association_uses_pooled_authentication_for_forwarding_replies_and_replay_drops()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var connection = new FakeUdpConnection();
        var connector = new FixedUdpConnector(() => connection);
        await using var server = new StreamCoreUdpAssociationServer(
            new AllowAllUdpAuthorizer(), connector, TimeSpan.FromSeconds(2),
            new StreamCoreUdpAssociationServerOptions { MaxPacketsPerSecond = 10000 });
        var outbound = Channel.CreateUnbounded<(IPEndPoint EndPoint, byte[] Packet)>();
        ValueTask SendAsync(IPEndPoint endpoint, ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
        {
            outbound.Writer.TryWrite((endpoint, packet.ToArray()));
            return ValueTask.CompletedTask;
        }
        StreamCoreUdpOpenResult opened = await server.OpenAsync(1, new UdpExitRequest(IPAddress.Loopback, 53), IPAddress.Loopback, cts.Token);
        Assert.Equal(UdpExitStatus.Success, opened.Status);
        StreamCoreUdpAssociationHandle handle = opened.Handle!;
        StreamCoreUdpAssociation association = opened.Association!;
        association.Start(CancellationToken.None);
        using var clientCipher = new UdpAssociationCipher(handle.ClientToServerKey, handle.ServerToClientKey);
        var endpoint = new IPEndPoint(IPAddress.Loopback, 43000);
        server.HandleDatagram(ClientPacket(clientCipher, handle.Id, 1, "hello-udp"u8), endpoint, SendAsync);
        await WaitUntilAsync(() => connection.SentCount == 1, TimeSpan.FromSeconds(5), "udp forward to exit");
        Assert.Equal("hello-udp"u8.ToArray(), connection.SentAt(0));

        connection.PushFromExit("reply-udp"u8.ToArray());
        var (replyEndpoint, replyPacket) = await outbound.Reader.ReadAsync(cts.Token);
        Assert.Equal(endpoint, replyEndpoint);
        byte[] plaintext = new byte[128];
        Assert.True(clientCipher.TryDecrypt(replyPacket, UdpDatagramDirection.ServerToClient, plaintext,
            out ulong replyId, out ulong replyCounter, out int replyLength, out UdpAssociationProtocolError error), error.ToString());
        Assert.Equal(handle.Id, replyId);
        Assert.Equal(1UL, replyCounter);
        Assert.Equal("reply-udp"u8.ToArray(), plaintext.AsSpan(0, replyLength).ToArray());

        byte[] first = ClientPacket(clientCipher, handle.Id, 1, "hello-udp"u8);
        server.HandleDatagram(first, endpoint, SendAsync);
        await WaitUntilAsync(() => server.GetStats().DroppedReplay >= 1, TimeSpan.FromSeconds(5), "udp replay drop");
        server.HandleDatagram(ClientPacket(clientCipher, handle.Id, 2, "other-endpoint"u8), new IPEndPoint(IPAddress.Loopback, 43001), SendAsync);
        await WaitUntilAsync(() => server.GetStats().DroppedWrongEndpoint >= 1, TimeSpan.FromSeconds(5), "udp wrong endpoint drop");
        Assert.Equal(1, connection.SentCount);
        await association.CloseAsync();
        Assert.Equal(1, connection.DisposeCount);
        StreamCoreUdpAssociationStats stats = server.GetStats();
        Assert.Equal(1, stats.ClosedAssociations);
        Assert.Equal(0, stats.ActiveAssociations);
        Assert.True(stats.DatagramsToExit >= 1);
        Assert.True(stats.DatagramsFromExit >= 1);
    }

    [Fact]
    public async Task Exit_allowlist_is_port_bound_for_udp_and_prefix_bound_for_icmp()
    {
        var allowlist = new UdpExitAllowlistAuthorizer(
        [
            new ExitAllowRuleConfig { Cidr = "10.0.0.0/8", Ports = [53] },
            new ExitAllowRuleConfig { Cidr = "2001:db8::/32", Ports = [443] },
        ]);
        IPAddress v4Inside = IPAddress.Parse("10.20.30.40");
        IPAddress v4Outside = IPAddress.Parse("192.0.2.1");
        IPAddress v6Inside = IPAddress.Parse("2001:db8::1234");
        Assert.True(allowlist.IsAllowed(v4Inside, 53));
        Assert.False(allowlist.IsAllowed(v4Inside, 54));
        Assert.False(allowlist.IsAllowed(v4Outside, 53));
        Assert.True(allowlist.IsAddressAllowed(v4Inside));
        Assert.False(allowlist.IsAddressAllowed(v4Outside));
        Assert.True(await allowlist.AuthorizeAsync(new UdpExitAuthorizationContext(1, new UdpExitRequest(v4Inside, 53))));
        Assert.False(await allowlist.AuthorizeAsync(new UdpExitAuthorizationContext(2, new UdpExitRequest(v4Inside, 54))));
        Assert.True(await allowlist.AuthorizeAsync(new IcmpExitAuthorizationContext(3, new IcmpExitRequest(v4Inside))));
        Assert.True(await allowlist.AuthorizeAsync(new IcmpExitAuthorizationContext(4, new IcmpExitRequest(v6Inside))));
        Assert.False(await allowlist.AuthorizeAsync(new IcmpExitAuthorizationContext(5, new IcmpExitRequest(v4Outside))));
        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await allowlist.AuthorizeAsync(new IcmpExitAuthorizationContext(6, new IcmpExitRequest(v4Inside)), new CancellationToken(true)));
    }
}
