using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Lingran.Auth;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.NativeIo;
using Lingran.FastTcp.Raw;
using Lingran.FastTcp.Transparent;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;

namespace Lingran.FastTcp.Tests;

public sealed class FastTcpRawPacketTests
{
    private static readonly IPEndPoint ServerV4 = new(IPAddress.Parse("10.77.0.2"), 18443);
    private static readonly IPAddress ClientV4 = IPAddress.Parse("10.77.0.1");

    [Fact]
    public async Task MemoryPacketNetwork_BatchesRouteByIpVersionAndPreserveMetadata()
    {
        var network = new InMemoryFastTcpPacketNetwork();
        InMemoryFastTcpPacketDevice client = network.CreateDevice(ClientV4);
        InMemoryFastTcpPacketDevice server = network.CreateDevice(ServerV4.Address);
        byte[] first = FastTcpAppearanceCodec.BuildPacket(new IPEndPoint(ClientV4, 40100), ServerV4, 1, 0,
            FastTcpFlags.Ack, default, 64240);
        byte[] second = FastTcpAppearanceCodec.BuildPacket(new IPEndPoint(ClientV4, 40101), ServerV4, 2, 0,
            FastTcpFlags.Ack, default, 64240);
        var firstMetadata = new FastTcpRawPacketMetadata(Loopback: true, Outbound: true, IsIpv6: false, Truncated: false,
            InterfaceIndex: 7, OriginalLength: first.Length, ProviderTimestamp: 123456, ProviderFlags: 0x42);
        await client.SendBatchAsync(new FastTcpRawPacket[] { new(first, firstMetadata), new(second, new FastTcpRawPacketMetadata(IsIpv6: false, OriginalLength: second.Length)) });
        var destination = new FastTcpRawPacket[2];
        Assert.Equal(2, await server.ReceiveBatchAsync(destination));
        Assert.Equal(first, destination[0].Data.ToArray());
        Assert.Equal(firstMetadata, destination[0].Metadata);
        Assert.Equal(second, destination[1].Data.ToArray());
        Assert.Equal(1, client.BatchesSent);
        Assert.Equal(1, server.BatchesReceived);
        Assert.Equal(2, network.RoutedPackets);

        // A batch split across receive calls drains in order.
        await client.SendBatchAsync(new FastTcpRawPacket[] { new(first, default), new(second, default), new(first, default) });
        var two = new FastTcpRawPacket[2];
        var one = new FastTcpRawPacket[1];
        Assert.Equal(2, await server.ReceiveBatchAsync(two));
        Assert.Equal(1, await server.ReceiveBatchAsync(one));

        // IPv6 routing uses the IPv6 destination address, not the IPv4 table.
        var network6 = new InMemoryFastTcpPacketNetwork();
        IPAddress client6Address = IPAddress.Parse("fd00::1");
        IPAddress server6Address = IPAddress.Parse("fd00::2");
        InMemoryFastTcpPacketDevice client6 = network6.CreateDevice(client6Address);
        InMemoryFastTcpPacketDevice server6 = network6.CreateDevice(server6Address);
        byte[] v6 = FastTcpAppearanceCodec.BuildPacket(new IPEndPoint(client6Address, 40100),
            new IPEndPoint(server6Address, 18443), 3, 0, FastTcpFlags.Ack, default, 64240);
        await client6.SendBatchAsync(new FastTcpRawPacket[] { new(v6, FastTcpRawPacketMetadata.FromPacket(v6)) });
        var v6Destination = new FastTcpRawPacket[1];
        Assert.Equal(1, await server6.ReceiveBatchAsync(v6Destination));
        Assert.Equal(v6, v6Destination[0].Data.ToArray());
        Assert.True(v6Destination[0].Metadata.IsIpv6);

        // No matching destination is dropped, never delivered to a wrong endpoint.
        byte[] stranger = FastTcpAppearanceCodec.BuildPacket(new IPEndPoint(ClientV4, 40100),
            new IPEndPoint(IPAddress.Parse("10.77.0.99"), 18443), 4, 0, FastTcpFlags.Ack, default, 64240);
        await client.SendBatchAsync(new FastTcpRawPacket[] { new(stranger, default) });
        Assert.Equal(1, network.DroppedPackets);
        await client.DisposeAsync();
        await server.DisposeAsync();
        await client6.DisposeAsync();
        await server6.DisposeAsync();
    }

    [Fact]
    public async Task RawCarrierAndListener_InMemoryDevice_BootstrapTokenTls13AdmissionEchoUsesRecordLook()
    {
        using var pki = new FastTcpTestPki("localhost");
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("fasttcp-raw-device", TimeSpan.FromMinutes(10));
        string bearer = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        FastTcpBootstrapTokenIssueResult ticket = authority.Issue(ClientV4, ServerV4.Port);
        Assert.Equal(FastTcpBootstrapTokenIssueStatus.Issued, ticket.Status);
        var coverBackend = new HoldingCoverBackend();
        FastTcpAppearanceServerOptions appearanceServer = FastTcpAppearancePublicProfile.CreateServerOptions(
            ServerV4, admissionKey, coverBackend, FastTcpAppearanceOsTemplate.Windows, bootstrapTokens: authority);
        FastTcpAppearanceClientOptions appearanceClient = FastTcpAppearancePublicProfile.CreateClientOptions(
            ClientV4, ServerV4, admissionKey, FastTcpAppearanceOsTemplate.Windows, bootstrapToken: ticket.Ticket!.Token);
        ProtocolConfig BuildProtocol(int symbolBytes) => new()
        {
            K = 16, SymbolBytes = symbolBytes, MtuBytes = 1500, AdaptiveMaxBaseParityRows = 8,
            ReportIntervalMs = 5, InitialRateMbps = 50, TailFlushMs = 5,
        };
        ProtocolConfig serverProtocol = appearanceServer.CreateSessionProtocolConfig(BuildProtocol);
        ProtocolConfig clientProtocol = appearanceClient.CreateSessionProtocolConfig(BuildProtocol);
        Assert.Equal(1408, serverProtocol.SymbolBytes);
        Assert.Equal(1408, clientProtocol.SymbolBytes);

        var network = new InMemoryFastTcpPacketNetwork();
        InMemoryFastTcpPacketDevice clientDevice = network.CreateDevice(ClientV4);
        InMemoryFastTcpPacketDevice serverDevice = network.CreateDevice(ServerV4.Address);
        var observedClientOutbound = new ObservingPacketDevice(clientDevice);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var listener = new FastTcpRawListener(serverDevice, appearanceServer, protocolConfig: serverProtocol,
            receiveBatchSize: 8, sendBatchSize: 8);
        await using var carrier = new FastTcpRawCarrier(observedClientOutbound, appearanceClient,
            receiveBatchSize: 8, sendBatchSize: 8);
        var clientTlsOptions = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost", TrustRoots = [pki.Root], BearerToken = bearer, ProtocolConfig = clientProtocol,
            HandshakeTimeout = TimeSpan.FromSeconds(15), AdmissionTimeout = TimeSpan.FromSeconds(15),
            TlsBackend = StreamCoreTlsBackend.Portable,
        };
        var serverTlsOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = pki.Leaf, Authenticator = tokens, ProtocolConfig = serverProtocol,
            HandshakeTimeout = TimeSpan.FromSeconds(15), AdmissionTimeout = TimeSpan.FromSeconds(15),
            TlsBackend = StreamCoreTlsBackend.Portable,
        };

        Task<FastTcpRawTlsServerSession> acceptTask = listener.AcceptTlsAsync(serverTlsOptions, cts.Token);
        await using (FastTcpRawTlsClientSession clientTls = await carrier.ConnectTlsAsync(clientTlsOptions, localPort: 0, cts.Token))
        {
            await using FastTcpRawTlsServerSession serverTls = await acceptTask.WaitAsync(cts.Token);
            Assert.Equal(SslProtocols.Tls13, clientTls.Session.SslProtocol);
            Assert.Equal(SslProtocols.Tls13, serverTls.Session.SslProtocol);
            Assert.Equal(StreamCoreTlsProtocol.AlpnText, clientTls.Session.NegotiatedApplicationProtocol.ToString());
            Assert.Equal("fasttcp-raw-device", serverTls.Session.Identity!.Label);
            byte[] payload = RandomNumberGenerator.GetBytes(4096);
            await clientTls.Session.WriteAsync(payload, cts.Token);
            await clientTls.Session.FlushAsync(cts.Token);
            byte[] received = await ReadExactAsync(serverTls.Session, payload.Length, cts.Token);
            Assert.Equal(payload, received);
            await serverTls.Session.WriteAsync(received, cts.Token);
            await serverTls.Session.FlushAsync(cts.Token);
            byte[] echoed = await ReadExactAsync(clientTls.Session, payload.Length, cts.Token);
            Assert.Equal(payload, echoed);
        }

        Assert.Equal(1, listener.Appearance.BootstrapTokensAccepted);
        Assert.Equal(0, listener.Appearance.BootstrapTokenRejections);
        Assert.Equal(1, listener.Appearance.AcceptedSessions);
        Assert.Equal(0, listener.Appearance.CoverResponses);
        Assert.Equal(0, listener.Appearance.CoverBackendConnections);
        Assert.Equal(0, coverBackend.ConnectCount);
        Assert.True(carrier.PacketsSent > 0 && carrier.PacketsReceived > 0);
        Assert.True(listener.PacketsSent > 0 && listener.PacketsReceived > 0);
        Assert.True(carrier.SendBatches > 0 && carrier.ReceiveBatches > 0);
        Assert.True(listener.SendBatches > 0 && listener.ReceiveBatches > 0);
        Assert.Equal(0, carrier.OutboundDroppedPackets);
        Assert.Equal(0, listener.OutboundDroppedPackets);
        Assert.Null(carrier.LastPumpError);
        Assert.Null(listener.LastPumpError);
        Assert.True(network.RoutedPackets > 0);
        Assert.Equal(0, network.DroppedPackets);

        // The first client appearance data segment must be a masked TLS application-data look record
        // carrying the bootstrap frame, never plaintext token or FTB1 bytes transaction on the wire.
        List<FastTcpPacket> clientAppearance = [];
        foreach (FastTcpRawPacket raw in observedClientOutbound.SentSnapshot)
        {
            if (FastTcpAppearanceCodec.TryParse(raw.Data, out FastTcpPacket packet, out _)
                && FastTcpAppearanceCodec.IsAppearanceData(packet))
                clientAppearance.Add(packet);
        }
        Assert.NotEmpty(clientAppearance);
        byte[] firstRecord = clientAppearance[0].Payload.ToArray();
        Assert.Equal(0x17, firstRecord[0]);
        Assert.Equal(0x03, firstRecord[1]);
        Assert.Equal(0x03, firstRecord[2]);
        string visible = Encoding.Latin1.GetString(firstRecord);
        Assert.DoesNotContain(ticket.Ticket.Token, visible, StringComparison.Ordinal);
        Assert.DoesNotContain("FTB1", visible, StringComparison.Ordinal);
        Assert.Equal(1, authority.RedeemedTokenCount);
    }

    [Fact]
    public async Task RawCarrier_ReplayedBootstrapToken_IsRelayedToCoverInsteadOfAccepted()
    {
        using var pki = new FastTcpTestPki("localhost");
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("fasttcp-raw-replay", TimeSpan.FromMinutes(10));
        string bearer = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        FastTcpBootstrapTokenIssueResult ticket = authority.Issue(ClientV4, ServerV4.Port);
        var coverBackend = new HoldingCoverBackend();
        FastTcpAppearanceServerOptions appearanceServer = FastTcpAppearancePublicProfile.CreateServerOptions(
            ServerV4, admissionKey, coverBackend, FastTcpAppearanceOsTemplate.Linux, bootstrapTokens: authority);
        FastTcpAppearanceClientOptions appearanceClient = FastTcpAppearancePublicProfile.CreateClientOptions(
            ClientV4, ServerV4, admissionKey, FastTcpAppearanceOsTemplate.Linux, bootstrapToken: ticket.Ticket!.Token);
        ProtocolConfig BuildProtocol(int symbolBytes) => new()
        {
            K = 16, SymbolBytes = symbolBytes, MtuBytes = 1500, AdaptiveMaxBaseParityRows = 8,
            ReportIntervalMs = 5, InitialRateMbps = 50, TailFlushMs = 5,
        };
        ProtocolConfig serverProtocol = appearanceServer.CreateSessionProtocolConfig(BuildProtocol);
        ProtocolConfig clientProtocol = appearanceClient.CreateSessionProtocolConfig(BuildProtocol);
        var network = new InMemoryFastTcpPacketNetwork();
        await using var listener = new FastTcpRawListener(network.CreateDevice(ServerV4.Address), appearanceServer,
            protocolConfig: serverProtocol);
        await using var carrier = new FastTcpRawCarrier(network.CreateDevice(ClientV4), appearanceClient);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var clientTlsOptions = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost", TrustRoots = [pki.Root], BearerToken = bearer, ProtocolConfig = clientProtocol,
            HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10),
            TlsBackend = StreamCoreTlsBackend.Portable,
        };
        var serverTlsOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = pki.Leaf, Authenticator = tokens, ProtocolConfig = serverProtocol,
            HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10),
            TlsBackend = StreamCoreTlsBackend.Portable,
        };
        Task<FastTcpRawTlsServerSession> firstAccept = listener.AcceptTlsAsync(serverTlsOptions, cts.Token);
        await using (FastTcpRawTlsClientSession first = await carrier.ConnectTlsAsync(clientTlsOptions, localPort: 0, cts.Token))
        {
            await using FastTcpRawTlsServerSession firstServer = await firstAccept.WaitAsync(cts.Token);
            Assert.Equal(1, listener.Appearance.BootstrapTokensAccepted);
        }
        byte[] hello = new byte[64];
        hello[0] = (byte)'T'; hello[1] = (byte)'S'; hello[2] = 3; hello[3] = 1;
        RandomNumberGenerator.Fill(hello.AsSpan(4));
        FastTcpAppearanceSessionTransport replayTransport = await carrier.ConnectAsync(0, cts.Token);
        await replayTransport.SendAsync(hello, cts.Token);
        DateTime deadline = DateTime.UtcNow.AddSeconds(5);
        while ((listener.Appearance.CoverBackendConnections == 0 || coverBackend.SentBytes < FastTcpBootstrapWire.FrameBytes || listener.Appearance.BootstrapTokenRejections == 0)
            && DateTime.UtcNow < deadline) await Task.Delay(5);
        Assert.Equal(1, authority.RedeemedTokenCount);
        Assert.Equal(1, listener.Appearance.BootstrapTokensAccepted);
        Assert.True(listener.Appearance.BootstrapTokenRejections >= 1);
        Assert.True(listener.Appearance.CoverBackendConnections >= 1);
        Assert.True(coverBackend.ConnectCount >= 1);
        Assert.True(coverBackend.SentBytes >= FastTcpBootstrapWire.FrameBytes + hello.Length);
        Assert.Equal(1, listener.Appearance.AcceptedSessions);
        Assert.Equal(0, listener.Appearance.CoverResponses);
        await replayTransport.DisposeAsync();
        Assert.True(listener.Appearance.CoverBackendConnections >= 1);
    }

    [Fact]
    public async Task NativeProviderAdapter_PreservesMetadataAndForwardsBatches()
    {
        byte[] first = FastTcpAppearanceCodec.BuildPacket(new IPEndPoint(ClientV4, 40200), ServerV4, 1, 0,
            FastTcpFlags.Ack, default, 64240);
        byte[] second = FastTcpAppearanceCodec.BuildPacket(new IPEndPoint(ClientV4, 40201), ServerV4, 2, 0,
            FastTcpFlags.Ack, default, 64240);
        var nativeMetadata = new NativePacketMetadata
        {
            Loopback = true, Outbound = true, IsIpv6 = false, Truncated = false, InterfaceIndex = 9,
            OriginalLength = first.Length, ProviderTimestamp = 987654321, ProviderFlags = 0x55,
        };
        var provider = new FakeNativePacketProvider();
        provider.Enqueue(new NativePacketView(first, nativeMetadata));
        provider.Enqueue(new NativePacketView(second, NativePacketMetadata.FromPacket(second)));
        var device = new NativePacketProviderFastTcpDevice(provider, receiveBatchSize: 4, pollMilliseconds: 5);
        var destination = new FastTcpRawPacket[4];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        // The adapter forwards each packet to its channel as it is published, so a concurrent consumer
        // may observe the first packet before the second is written. Accumulate until both arrive.
        List<FastTcpRawPacket> received = [];
        while (received.Count < 2)
        {
            int count = await device.ReceiveBatchAsync(destination, cts.Token);
            Assert.True(count > 0, "provider closed before both packets arrived");
            for (int i = 0; i < count; i++) received.Add(destination[i]);
        }
        Assert.Equal(2, received.Count);
        Assert.Equal(first, received[0].Data.ToArray());
        Assert.True(received[0].Metadata.Loopback);
        Assert.True(received[0].Metadata.Outbound);
        Assert.Equal(9u, received[0].Metadata.InterfaceIndex);
        Assert.Equal(first.Length, received[0].Metadata.OriginalLength);
        Assert.Equal(987654321L, received[0].Metadata.ProviderTimestamp);
        Assert.Equal(0x55u, received[0].Metadata.ProviderFlags);
        Assert.False(received[0].Metadata.Truncated);
        Assert.Equal(second, received[1].Data.ToArray());

        var outgoingMetadata = new FastTcpRawPacketMetadata(Loopback: true, Outbound: false, IsIpv6: false, Truncated: true,
            InterfaceIndex: 3, OriginalLength: 1200, ProviderTimestamp: 42, ProviderFlags: 7);
        await device.SendBatchAsync(new FastTcpRawPacket[] { new(first, outgoingMetadata), new(second, default) });
        Assert.Equal(2, provider.Sent.Count);
        provider.Sent.TryDequeue(out NativePacketView firstSent);
        provider.Sent.TryDequeue(out NativePacketView secondSent);
        Assert.Equal(first, firstSent.Data.ToArray());
        Assert.True(firstSent.Metadata.Loopback);
        Assert.False(firstSent.Metadata.Outbound);
        Assert.True(firstSent.Metadata.Truncated);
        Assert.Equal(3u, firstSent.Metadata.InterfaceIndex);
        Assert.Equal(1200, firstSent.Metadata.OriginalLength);
        Assert.Equal(42L, firstSent.Metadata.ProviderTimestamp);
        Assert.Equal(7u, firstSent.Metadata.ProviderFlags);
        Assert.Equal(second, secondSent.Data.ToArray());
        Assert.False(secondSent.Metadata.Loopback);
        await device.DisposeAsync();
        Assert.True(provider.Disposed);
    }

    private static async Task<byte[]> ReadExactAsync(StreamCoreTlsSession session, int length, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[length];
        int offset = 0;
        while (offset < length)
        {
            int read = await session.ReadAsync(buffer.AsMemory(offset), cancellationToken);
            if (read <= 0) throw new EndOfStreamException($"Expected {length} bytes, received {offset}.");
            offset += read;
        }
        return buffer;
    }

    private sealed class ObservingPacketDevice(IFastTcpPacketDevice inner) : IFastTcpPacketDevice
    {
        private readonly ConcurrentQueue<FastTcpRawPacket> _sent = new();
        public FastTcpRawPacket[] SentSnapshot => _sent.ToArray();
        public ValueTask<int> ReceiveBatchAsync(FastTcpRawPacket[] destination, CancellationToken cancellationToken = default)
            => inner.ReceiveBatchAsync(destination, cancellationToken);
        public ValueTask SendBatchAsync(ReadOnlyMemory<FastTcpRawPacket> packets, CancellationToken cancellationToken = default)
        {
            for (int i = 0; i < packets.Length; i++)
            {
                FastTcpRawPacket packet = packets.Span[i];
                _sent.Enqueue(packet with { Data = packet.Data.ToArray() });
            }
            return inner.SendBatchAsync(packets, cancellationToken);
        }
        public ValueTask DisposeAsync() => inner.DisposeAsync();
    }

    private sealed class FakeNativePacketProvider : INativePacketProvider
    {
        private readonly ConcurrentQueue<NativePacketView> _received = new();
        private int _disposed;
        public ConcurrentQueue<NativePacketView> Sent { get; } = new();
        public string Name => "fake-native";
        public NativePacketProviderCapabilities Capabilities => NativePacketProviderCapabilities.Layer3 | NativePacketProviderCapabilities.Ipv4 | NativePacketProviderCapabilities.Ipv6;
        public int MaxPacketBytes => 2048;
        public bool Disposed => Volatile.Read(ref _disposed) != 0;
        public void Enqueue(NativePacketView packet) => _received.Enqueue(packet);
        public int ReceiveBatch(Span<NativePacketBuffer> destination, int timeoutMilliseconds, CancellationToken cancellationToken = default)
        {
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(Math.Max(1, timeoutMilliseconds));
            while (!Disposed)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int count = 0;
                while (count < destination.Length && _received.TryDequeue(out NativePacketView view))
                {
                    byte[] data = view.Data.ToArray();
                    data.CopyTo(destination[count].Storage.Span);
                    destination[count].Length = data.Length;
                    destination[count].Metadata = view.Metadata;
                    count++;
                }
                if (count > 0) return count;
                if (DateTime.UtcNow >= deadline) return 0;
                Thread.Sleep(2);
            }
            return 0;
        }
        public int SendBatch(ReadOnlySpan<NativePacketView> packets, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            for (int i = 0; i < packets.Length; i++) Sent.Enqueue(packets[i]);
            return packets.Length;
        }
        public void Dispose() => Interlocked.Exchange(ref _disposed, 1);
    }
}
