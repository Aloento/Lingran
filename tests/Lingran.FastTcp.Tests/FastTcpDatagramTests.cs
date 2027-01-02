using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using Lingran.Auth;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Datagram;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;
using Xunit.Abstractions;

namespace Lingran.FastTcp.Tests;

public sealed class FastTcpDatagramTests
{
    private readonly ITestOutputHelper _output;

    public FastTcpDatagramTests(ITestOutputHelper output) => _output = output;

    private static readonly IPEndPoint ServerV4 = new(IPAddress.Parse("10.77.0.2"), 18443);
    private static readonly IPAddress ClientV4 = IPAddress.Parse("10.77.0.1");
    private static readonly IPEndPoint ServerV6 = new(IPAddress.Parse("fd00::2"), 18443);
    private static readonly IPAddress ClientV6 = IPAddress.Parse("fd00::1");

    private sealed class AllowAllUdpAuthorizer : IUdpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(true);
        }
    }

    private sealed class AllowAllIcmpAuthorizer : IIcmpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(IcmpExitAuthorizationContext context, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(true);
        }
    }

    private sealed class FakeUdpExitConnection : IUdpExitConnection
    {
        private readonly Channel<byte[]> _toClient = Channel.CreateUnbounded<byte[]>();
        public ConcurrentQueue<byte[]> Sent { get; } = new();
        public int SentCount;
        public TaskCompletionSource SendStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource? SendGate { get; init; }
        public bool Echo { get; init; } = true;
        public int Disposed;
        public EndPoint LocalEndPoint { get; } = new IPEndPoint(IPAddress.Loopback, 40000);

        public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
        {
            SendStarted.TrySetResult();
            if (SendGate is { } gate) await gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            byte[] copy = datagram.ToArray();
            Sent.Enqueue(copy);
            Interlocked.Increment(ref SentCount);
            if (Echo) _toClient.Writer.TryWrite(copy);
        }

        public void Push(byte[] payload) => _toClient.Writer.TryWrite(payload);

        public async ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            byte[] payload;
            try
            {
                payload = await _toClient.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException)
            {
                throw new OperationCanceledException("The fake UDP connection was disposed.");
            }
            if (payload.Length > buffer.Length) return new UdpExitReceiveResult(0, Oversized: true);
            payload.CopyTo(buffer);
            return new UdpExitReceiveResult(payload.Length, Oversized: false);
        }

        public ValueTask DisposeAsync()
        {
            Interlocked.Exchange(ref Disposed, 1);
            _toClient.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeUdpExitConnector : IUdpExitConnector
    {
        public bool Echo { get; init; } = true;
        public TaskCompletionSource? SendGate { get; init; }
        public int ConnectCount;
        public FakeUdpExitConnection? Last;

        public ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref ConnectCount);
            Last = new FakeUdpExitConnection { Echo = Echo, SendGate = SendGate };
            return ValueTask.FromResult<IUdpExitConnection>(Last);
        }
    }

    private sealed class FakeIcmpExitConnection : IIcmpExitConnection
    {
        private readonly Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<IcmpEchoReply>> _handler;
        public int EchoCount;
        public int Disposed;

        public FakeIcmpExitConnection(Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<IcmpEchoReply>> handler) => _handler = handler;

        public ValueTask<IcmpEchoReply> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref EchoCount);
            return _handler(payload, cancellationToken);
        }

        public ValueTask DisposeAsync()
        {
            Interlocked.Exchange(ref Disposed, 1);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeIcmpExitConnector : IIcmpExitConnector
    {
        public required Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<IcmpEchoReply>> Handler { get; init; }
        public int ConnectCount;
        public FakeIcmpExitConnection? Last;

        public ValueTask<IIcmpExitConnection> ConnectAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref ConnectCount);
            Last = new FakeIcmpExitConnection(Handler);
            return ValueTask.FromResult<IIcmpExitConnection>(Last);
        }
    }

    private sealed class Harness : IAsyncDisposable
    {
        public required InMemoryFastTcpPacketNetwork Network { get; init; }
        public required FastTcpRawListener Listener { get; init; }
        public required FastTcpRawCarrier Carrier { get; init; }
        public required FastTcpDatagramServer Server { get; init; }
        public required FastTcpDatagramClientSession Client { get; init; }
        public required FastTcpAppearanceSessionTransport Transport { get; init; }
        public required byte[] AdmissionKey { get; init; }
        public required FastTcpAppearanceServerOptions AppearanceServer { get; init; }
        public required FastTcpAppearanceClientOptions AppearanceClient { get; init; }
        public required HoldingCoverBackend CoverBackend { get; init; }
        public required CancellationTokenSource Cts { get; init; }

        public async ValueTask DisposeAsync()
        {
            try { Cts.Cancel(); } catch (ObjectDisposedException) { }
            try { await Client.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { await Server.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { await Listener.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { await Carrier.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            Cts.Dispose();
        }
    }

    private static ProtocolConfig TestProtocol(int symbolBytes) => new()
    {
        K = 16, SymbolBytes = symbolBytes, MtuBytes = 1500, AdaptiveMaxBaseParityRows = 8,
        ReportIntervalMs = 5, InitialRateMbps = 50, TailFlushMs = 5,
    };

    private static async Task<Harness> StartAsync(
        FastTcpDatagramServerOptions serverOptions,
        bool ipv6 = false,
        FastTcpDatagramSessionOptions? clientOptions = null)
    {
        var network = new InMemoryFastTcpPacketNetwork();
        IPAddress clientAddress = ipv6 ? ClientV6 : ClientV4;
        IPEndPoint serverEndPoint = ipv6 ? ServerV6 : ServerV4;
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var coverBackend = new HoldingCoverBackend();
        const FastTcpAppearanceOsTemplate template = FastTcpAppearanceOsTemplate.Windows;
        FastTcpAppearanceServerOptions appearanceServer = FastTcpAppearancePublicProfile.CreateServerOptions(
            serverEndPoint, admissionKey, coverBackend, template);
        FastTcpAppearanceClientOptions appearanceClient = FastTcpAppearancePublicProfile.CreateClientOptions(
            clientAddress, serverEndPoint, admissionKey, template);
        ProtocolConfig serverProtocol = appearanceServer.CreateSessionProtocolConfig(TestProtocol);
        var cts = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        var listener = new FastTcpRawListener(network.CreateDevice(serverEndPoint.Address), appearanceServer,
            protocolConfig: serverProtocol, receiveBatchSize: 8, sendBatchSize: 8);
        var server = new FastTcpDatagramServer(appearanceServer, serverOptions);
        listener.Server.NativeDatagramHandler = server.Accept;
        var carrier = new FastTcpRawCarrier(network.CreateDevice(clientAddress), appearanceClient,
            receiveBatchSize: 8, sendBatchSize: 8);
        FastTcpAppearanceSessionTransport transport = await carrier.ConnectAsync(0, cts.Token);
        var client = new FastTcpDatagramClientSession(transport, admissionKey, clientOptions);
        return new Harness
        {
            Network = network, Listener = listener, Carrier = carrier, Server = server, Client = client,
            Transport = transport, AdmissionKey = admissionKey, AppearanceServer = appearanceServer,
            AppearanceClient = appearanceClient, CoverBackend = coverBackend, Cts = cts,
        };
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string because, int timeoutMs = 5000)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline) throw new TimeoutException("Condition was not met: " + because);
            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    private static async Task<byte[]?> ReceiveUdpAsync(FastTcpDatagramUdpFlow flow, CancellationToken token)
        => await flow.ReceiveAsync(token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), token).ConfigureAwait(false);

    [Fact]
    public async Task Udp_InMemoryRawLoopback_EchoesThroughRealLoopbackSocket()
    {
        using var destination = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        destination.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        int destinationPort = ((IPEndPoint)destination.LocalEndPoint!).Port;
        using var echoCts = new CancellationTokenSource();
        Task echoTask = Task.Run(async () =>
        {
            byte[] buffer = new byte[4096];
            var from = new IPEndPoint(IPAddress.Any, 0);
            try
            {
                while (!echoCts.IsCancellationRequested)
                {
                    SocketReceiveFromResult result = await destination.ReceiveFromAsync(buffer, SocketFlags.None, from, echoCts.Token);
                    await destination.SendToAsync(buffer.AsMemory(0, result.ReceivedBytes), SocketFlags.None, result.RemoteEndPoint, echoCts.Token);
                }
            }
            catch (OperationCanceledException) { }
            catch (SocketException) { }
        });
        try
        {
            await using Harness harness = await StartAsync(new FastTcpDatagramServerOptions
            {
                UdpAuthorizer = new AllowAllUdpAuthorizer(),
                UdpConnector = new SocketUdpExitConnector(),
            });
            CancellationToken token = harness.Cts.Token;
            FastTcpDatagramUdpFlow flow = await harness.Client.OpenUdpAsync(
                new UdpExitRequest(IPAddress.Loopback, destinationPort), token);
            Assert.Equal(harness.Client.MaxPayloadBytes, flow.MaxPayloadBytes);
            Assert.Equal(1413, flow.MaxPayloadBytes);
            Assert.Equal(1, harness.Server.GetStats().UdpAssociationsOpened);
            Assert.Equal(0, harness.Listener.Appearance.CoverResponses);
            Assert.Equal(0, harness.CoverBackend.ConnectCount);

            byte[] small = Encoding.ASCII.GetBytes("fasttcp-datagram-udp");
            await flow.SendAsync(small, token);
            Assert.Equal(small, await ReceiveUdpAsync(flow, token));

            byte[] zero = [];
            await flow.SendAsync(zero, token);
            byte[]? zeroReply = await ReceiveUdpAsync(flow, token);
            Assert.NotNull(zeroReply);
            Assert.Empty(zeroReply!);

            byte[] boundary = RandomNumberGenerator.GetBytes(flow.MaxPayloadBytes);
            await flow.SendAsync(boundary, token);
            Assert.Equal(boundary, await ReceiveUdpAsync(flow, token));

            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => flow.SendAsync(new byte[flow.MaxPayloadBytes + 1], token).AsTask());
            byte[] afterOversize = RandomNumberGenerator.GetBytes(64);
            await flow.SendAsync(afterOversize, token);
            Assert.Equal(afterOversize, await ReceiveUdpAsync(flow, token));

            FastTcpDatagramServerStats stats = harness.Server.GetStats();
            Assert.True(stats.DatagramsFromClient >= 4);
            Assert.True(stats.DatagramsFromExit >= 4);
            Assert.Equal(0, stats.DroppedOversized);
            Assert.True(harness.Listener.PacketsSent > 0 && harness.Listener.PacketsReceived > 0);
            Assert.True(harness.Carrier.PacketsSent > 0 && harness.Carrier.PacketsReceived > 0);
            Assert.Equal(1, harness.Listener.Appearance.AcceptedSessions);

            await flow.DisposeAsync();
            await WaitUntilAsync(() => harness.Server.GetStats().ActiveAssociations == 0, "UDP close frame releases the association");
            await WaitUntilAsync(() => harness.Server.GetStats().ClosedAssociations >= 1, "closed association counted");
        }
        finally
        {
            echoCts.Cancel();
            try { await echoTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        }
    }

    [Fact]
    public async Task Udp_PreservesBoundariesAndRejectsOversizeWithoutFragmentation()
    {
        var connector = new FakeUdpExitConnector { Echo = true };
        await using Harness harness = await StartAsync(new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = new AllowAllUdpAuthorizer(),
            UdpConnector = connector,
        });
        CancellationToken token = harness.Cts.Token;
        FastTcpDatagramUdpFlow flow = await harness.Client.OpenUdpAsync(new UdpExitRequest(IPAddress.Parse("198.51.100.7"), 5353), token);
        Assert.Equal(1, connector.ConnectCount);
        FakeUdpExitConnection connection = connector.Last!;

        byte[] one = [0x42];
        await flow.SendAsync(one, token);
        Assert.Equal(one, await ReceiveUdpAsync(flow, token));
        byte[] zero = [];
        await flow.SendAsync(zero, token);
        Assert.Empty((await ReceiveUdpAsync(flow, token))!);
        byte[] maximum = RandomNumberGenerator.GetBytes(flow.MaxPayloadBytes);
        await flow.SendAsync(maximum, token);
        Assert.Equal(maximum, await ReceiveUdpAsync(flow, token));

        byte[] payloads = new byte[3];
        await WaitUntilAsync(() => connection.Sent.Count == 3, "exit receives three datagrams");
        Assert.Contains(connection.Sent, item => item.AsSpan().SequenceEqual(one));
        Assert.Contains(connection.Sent, item => item.Length == 0);
        Assert.Contains(connection.Sent, item => item.AsSpan().SequenceEqual(maximum));

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => flow.SendAsync(new byte[flow.MaxPayloadBytes + 1], token).AsTask());
        Assert.Equal(3, connection.Sent.Count);

        // Exit-originated datagrams, including the exact payload boundary, travel server to client independently.
        byte[] pushed = RandomNumberGenerator.GetBytes(flow.MaxPayloadBytes);
        connection.Push(pushed);
        Assert.Equal(pushed, await ReceiveUdpAsync(flow, token));
        byte[] followUp = RandomNumberGenerator.GetBytes(32);
        await flow.SendAsync(followUp, token);
        byte[]? reply = await ReceiveUdpAsync(flow, token);
        Assert.Equal(followUp, reply);
        await WaitUntilAsync(() => connection.Sent.Count == 4, "small datagram still flows after oversized rejection");

        await flow.DisposeAsync();
        await WaitUntilAsync(() => Volatile.Read(ref connection.Disposed) == 1, "exit connection disposed on close");
        FastTcpDatagramServerStats stats = harness.Server.GetStats();
        Assert.Equal(0, stats.DroppedMalformed);
        Assert.Equal(0, stats.DroppedAuthentication);
        Assert.Equal(0, stats.DroppedReplay);
    }

    [Fact]
    public async Task Icmp_EchoReplyNoReplyTimeoutAndPayloadLimits()
    {
        var connector = new FakeIcmpExitConnector
        {
            Handler = (payload, ct) =>
            {
                if (payload.Length >= 4 && payload.Span[0] == (byte)'n' && payload.Span[1] == (byte)'o')
                    return ValueTask.FromResult(new IcmpEchoReply(false, default));
                return ValueTask.FromResult(new IcmpEchoReply(true, payload.ToArray()));
            },
        };
        await using Harness harness = await StartAsync(new FastTcpDatagramServerOptions
        {
            IcmpAuthorizer = new AllowAllIcmpAuthorizer(),
            IcmpConnector = connector,
            IcmpEchoTimeout = TimeSpan.FromMilliseconds(250),
        }, clientOptions: new FastTcpDatagramSessionOptions { EchoReplyTimeout = TimeSpan.FromSeconds(3) });
        CancellationToken token = harness.Cts.Token;
        FastTcpDatagramIcmpFlow flow = await harness.Client.OpenIcmpAsync(new IcmpExitRequest(IPAddress.Parse("203.0.113.9")), token);
        Assert.Equal(1, connector.ConnectCount);
        Assert.Equal(harness.Client.MaxPayloadBytes - FastTcpDatagramProtocol.CorrelationBytes, flow.MaxPayloadBytes);
        Assert.Equal(1409, flow.MaxPayloadBytes);

        byte[] probe = Encoding.ASCII.GetBytes("ping-fasttcp");
        Assert.Equal(probe, await flow.EchoAsync(probe, token));
        Assert.Equal(probe, await flow.EchoAsync(probe, token));

        byte[] maximum = RandomNumberGenerator.GetBytes(flow.MaxPayloadBytes);
        byte[]? maxReply = await flow.EchoAsync(maximum, token);
        Assert.Equal(maximum, maxReply);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => flow.EchoAsync(new byte[flow.MaxPayloadBytes + 1], token).AsTask());

        byte[] noReply = Encoding.ASCII.GetBytes("no-reply");
        byte[]? term = await flow.EchoAsync(noReply, token);
        Assert.Null(term);
        Assert.True(await flow.EchoAsync(probe, token) is not null, "association remains usable after a no-reply echo.");

        FakeIcmpExitConnection connection = connector.Last!;
        int before = Volatile.Read(ref connection.EchoCount);
        Assert.True(before >= 5);
        await flow.DisposeAsync();
        await WaitUntilAsync(() => Volatile.Read(ref connection.Disposed) == 1, "exit ICMP connection disposed on close");
        FastTcpDatagramServerStats stats = harness.Server.GetStats();
        Assert.Equal(1, stats.IcmpAssociationsOpened);
        Assert.Equal(0, stats.DroppedMalformed);
        Assert.Equal(0, stats.DroppedOversized);
    }

    [Fact]
    public async Task Icmp_ClientDeadlineReturnsNullWhenExitDoesNotAnswer()
    {
        var connector = new FakeIcmpExitConnector
        {
            Handler = async (payload, ct) =>
            {
                await Task.Delay(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
                return new IcmpEchoReply(true, payload.ToArray());
            },
        };
        await using Harness harness = await StartAsync(new FastTcpDatagramServerOptions
        {
            IcmpAuthorizer = new AllowAllIcmpAuthorizer(),
            IcmpConnector = connector,
            IcmpEchoTimeout = TimeSpan.FromSeconds(4),
        }, clientOptions: new FastTcpDatagramSessionOptions { EchoReplyTimeout = TimeSpan.FromMilliseconds(200) });
        CancellationToken token = harness.Cts.Token;
        FastTcpDatagramIcmpFlow flow = await harness.Client.OpenIcmpAsync(new IcmpExitRequest(IPAddress.Parse("203.0.113.10")), token);
        byte[] payload = RandomNumberGenerator.GetBytes(48);
        System.Diagnostics.Stopwatch stopwatch = System.Diagnostics.Stopwatch.StartNew();
        Assert.Null(await flow.EchoAsync(payload, token));
        stopwatch.Stop();
        Assert.InRange(stopwatch.ElapsedMilliseconds, 150, 2500);
        await flow.DisposeAsync();
    }

    [Fact]
    public async Task Ipv6_SessionUsesIpv6MtuBudgetAndCarriesUdpAndIcmp()
    {
        var udpConnector = new FakeUdpExitConnector { Echo = true };
        var icmpConnector = new FakeIcmpExitConnector
        {
            Handler = (payload, ct) => ValueTask.FromResult(new IcmpEchoReply(true, payload.ToArray())),
        };
        await using Harness harness = await StartAsync(new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = new AllowAllUdpAuthorizer(),
            UdpConnector = udpConnector,
            IcmpAuthorizer = new AllowAllIcmpAuthorizer(),
            IcmpConnector = icmpConnector,
        }, ipv6: true);
        CancellationToken token = harness.Cts.Token;
        Assert.Equal(1393, harness.Client.MaxPayloadBytes);
        FastTcpDatagramUdpFlow udp = await harness.Client.OpenUdpAsync(new UdpExitRequest(IPAddress.Parse("2001:db8::7"), 443), token);
        Assert.Equal(1393, udp.MaxPayloadBytes);
        byte[] maximum = RandomNumberGenerator.GetBytes(udp.MaxPayloadBytes);
        await udp.SendAsync(maximum, token);
        Assert.Equal(maximum, await ReceiveUdpAsync(udp, token));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => udp.SendAsync(new byte[udp.MaxPayloadBytes + 1], token).AsTask());

        FastTcpDatagramIcmpFlow icmp = await harness.Client.OpenIcmpAsync(new IcmpExitRequest(IPAddress.Parse("2001:db8::8")), token);
        Assert.Equal(1389, icmp.MaxPayloadBytes);
        byte[] echo = RandomNumberGenerator.GetBytes(icmp.MaxPayloadBytes);
        Assert.Equal(echo, await icmp.EchoAsync(echo, token));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => icmp.EchoAsync(new byte[icmp.MaxPayloadBytes + 1], token).AsTask());

        Assert.Equal(1, harness.Server.GetStats().UdpAssociationsOpened);
        Assert.Equal(1, harness.Server.GetStats().IcmpAssociationsOpened);
        await udp.DisposeAsync();
        await icmp.DisposeAsync();
        await WaitUntilAsync(() => harness.Server.GetStats().ActiveAssociations == 0, "IPv6 associations released");
    }

    [Fact]
    public async Task ExitHooks_DefaultFailClosedAndDeniedRequestsNeverConnect()
    {
        // Default options: deny-all policy and no connectors.
        await using (Harness harness = await StartAsync(new FastTcpDatagramServerOptions()))
        {
            CancellationToken token = harness.Cts.Token;
            FastTcpDatagramOpenException udp = await Assert.ThrowsAsync<FastTcpDatagramOpenException>(
                () => harness.Client.OpenUdpAsync(new UdpExitRequest(IPAddress.Parse("198.51.100.20"), 53), token).AsTask());
            Assert.Equal(FastTcpDatagramStatus.Denied, udp.Status);
            FastTcpDatagramOpenException icmp = await Assert.ThrowsAsync<FastTcpDatagramOpenException>(
                () => harness.Client.OpenIcmpAsync(new IcmpExitRequest(IPAddress.Parse("198.51.100.21")), token).AsTask());
            Assert.Equal(FastTcpDatagramStatus.Denied, icmp.Status);
            FastTcpDatagramServerStats stats = harness.Server.GetStats();
            Assert.Equal(2, stats.DeniedOpens);
            Assert.Equal(0, stats.ActiveAssociations);
            Assert.True(harness.Client.IsAlive, "a per-association denial keeps the datagram session alive.");
        }

        // Allow-all authorizer but missing connector still denies without opening an association.
        var icmpConnector = new FakeIcmpExitConnector { Handler = (p, ct) => ValueTask.FromResult(new IcmpEchoReply(true, p.ToArray())) };
        await using (Harness harness = await StartAsync(new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = new AllowAllUdpAuthorizer(),
            UdpConnector = null,
            IcmpAuthorizer = DenyAllIcmpExitAuthorizer.Instance,
            IcmpConnector = icmpConnector,
        }))
        {
            CancellationToken token = harness.Cts.Token;
            FastTcpDatagramOpenException udp = await Assert.ThrowsAsync<FastTcpDatagramOpenException>(
                () => harness.Client.OpenUdpAsync(new UdpExitRequest(IPAddress.Parse("198.51.100.22"), 53), token).AsTask());
            Assert.Equal(FastTcpDatagramStatus.Denied, udp.Status);
            FastTcpDatagramOpenException icmp = await Assert.ThrowsAsync<FastTcpDatagramOpenException>(
                () => harness.Client.OpenIcmpAsync(new IcmpExitRequest(IPAddress.Parse("198.51.100.23")), token).AsTask());
            Assert.Equal(FastTcpDatagramStatus.Denied, icmp.Status);
            Assert.Equal(0, icmpConnector.ConnectCount);
            Assert.Equal(0, harness.Server.GetStats().ActiveAssociations);
        }
    }

    [Fact]
    public async Task ServerSendQueue_IsBoundedAndDropsOldestWhileCounting()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var connector = new FakeUdpExitConnector { Echo = false, SendGate = gate };
        await using Harness harness = await StartAsync(new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = new AllowAllUdpAuthorizer(),
            UdpConnector = connector,
            MaxQueuedDatagramsPerAssociation = 2,
            MaxQueuedBytesPerAssociation = 1 << 20,
        });
        CancellationToken token = harness.Cts.Token;
        FastTcpDatagramUdpFlow flow = await harness.Client.OpenUdpAsync(new UdpExitRequest(IPAddress.Parse("198.51.100.30"), 7000), token);
        FakeUdpExitConnection connection = connector.Last!;

        await flow.SendAsync(BitConverter.GetBytes(0), token);
        await connection.SendStarted.Task.WaitAsync(TimeSpan.FromSeconds(5), token);
        for (int index = 1; index <= 10; index++) await flow.SendAsync(BitConverter.GetBytes(index), token);
        await WaitUntilAsync(() =>
        {
            FastTcpDatagramServerStats current = harness.Server.GetStats();
            return current.DatagramsFromClient == 11;
        }, "server received all eleven authenticated datagrams");
        gate.TrySetResult();
        await WaitUntilAsync(() => connection.Sent.Count == 3, "send loop drains the blocked datagram and the two newest queued datagrams");
        int[] delivered = connection.Sent.Select(item => BitConverter.ToInt32(item)).ToArray();
        Assert.Equal(new[] { 0, 9, 10 }, delivered);
        Assert.Equal(8, harness.Server.GetStats().DroppedQueueFull);
        await WaitUntilAsync(() => harness.Server.GetStats().DatagramsFromClient == 11, "all client datagrams accounted");
        await flow.DisposeAsync();
    }

    [Fact]
    public async Task TransportLoss_CleansUpSessionsAssociationsAndConnectorHooks()
    {
        var udpConnector = new FakeUdpExitConnector { Echo = true };
        var icmpConnector = new FakeIcmpExitConnector { Handler = (p, ct) => ValueTask.FromResult(new IcmpEchoReply(true, p.ToArray())) };
        Harness harness = await StartAsync(new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = new AllowAllUdpAuthorizer(),
            UdpConnector = udpConnector,
            IcmpAuthorizer = new AllowAllIcmpAuthorizer(),
            IcmpConnector = icmpConnector,
            IdleTimeout = TimeSpan.FromMilliseconds(300),
        });
        try
        {
            CancellationToken token = harness.Cts.Token;
            FastTcpDatagramUdpFlow udp = await harness.Client.OpenUdpAsync(new UdpExitRequest(IPAddress.Parse("198.51.100.40"), 7001), token);
            FastTcpDatagramIcmpFlow icmp = await harness.Client.OpenIcmpAsync(new IcmpExitRequest(IPAddress.Parse("198.51.100.41")), token);
            byte[] probe = Encoding.ASCII.GetBytes("alive");
            await udp.SendAsync(probe, token);
            Assert.Equal(probe, await ReceiveUdpAsync(udp, token));
            Assert.Equal(probe, await icmp.EchoAsync(probe, token));
            Assert.Equal(1, harness.Server.GetStats().ActiveSessions);
            Assert.Equal(2, harness.Server.GetStats().ActiveAssociations);

            // Abrupt carrier loss without per-association close frames must release everything server-side.
            await harness.Transport.DisposeAsync();
            await WaitUntilAsync(() => harness.Server.GetStats().ActiveAssociations == 0, "associations disposed after transport loss");
            await WaitUntilAsync(() => harness.Server.GetStats().ActiveSessions == 0, "server session cleaned after transport loss");
            await WaitUntilAsync(() => Volatile.Read(ref udpConnector.Last!.Disposed) == 1, "UDP exit connection disposed after transport loss");
            await WaitUntilAsync(() => Volatile.Read(ref icmpConnector.Last!.Disposed) == 1, "ICMP exit connection disposed after transport loss");
            Assert.False(harness.Client.IsAlive);

            // Pending receives observe closure instead of hanging.
            Assert.Null(await udp.ReceiveAsync(token).AsTask().WaitAsync(TimeSpan.FromSeconds(2)));
            Assert.Null(await icmp.EchoAsync(probe, token).AsTask().WaitAsync(TimeSpan.FromSeconds(2)));
        }
        finally
        {
            await harness.DisposeAsync();
        }
    }

    [Fact]
    public void Protocol_AuthenticatesHeadersRejectsTamperingAndSeparatesKeys()
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        IPEndPoint client = new(ClientV4, 41000);
        IPEndPoint server = new(ServerV4.Address, 18443);
        FastTcpDatagramKeys keys = FastTcpDatagramKeys.Derive(admissionKey, 100, 200, client, server);
        byte[][] parts =
        [
            keys.ClientToServerControl.ToArray(), keys.ServerToClientControl.ToArray(),
            keys.ClientToServerData.ToArray(), keys.ServerToClientData.ToArray(),
        ];
        Assert.All(parts, key => Assert.Equal(FastTcpDatagramProtocol.KeyBytes, key.Length));
        for (int i = 0; i < parts.Length; i++)
            for (int j = i + 1; j < parts.Length; j++) Assert.False(parts[i].AsSpan().SequenceEqual(parts[j]));
        FastTcpDatagramKeys same = FastTcpDatagramKeys.Derive(admissionKey, 100, 200, client, server);
        Assert.Equal(keys.ServerToClientData, same.ServerToClientData);
        Assert.NotEqual(keys.ServerToClientData, FastTcpDatagramKeys.Derive(admissionKey, 101, 200, client, server).ServerToClientData);
        Assert.NotEqual(keys.ServerToClientData, FastTcpDatagramKeys.Derive(admissionKey, 100, 201, client, server).ServerToClientData);
        Assert.NotEqual(keys.ServerToClientData, FastTcpDatagramKeys.Derive(admissionKey, 100, 200, new IPEndPoint(ClientV4, 41001), server).ServerToClientData);

        byte[] weak = new byte[40];
        Assert.False(FastTcpDatagramProtocol.IsAdmissionKeyUsable(weak));
        Assert.False(FastTcpDatagramProtocol.IsAdmissionKeyUsable(RandomNumberGenerator.GetBytes(31)));
        Assert.Throws<ArgumentException>(() => FastTcpDatagramKeys.Derive(weak, 1, 2, client, server));

        byte[] payload = Encoding.ASCII.GetBytes("authenticated-datagram");
        byte[] frame = FastTcpDatagramProtocol.Encode(FastTcpDatagramDirection.ClientToServer, FastTcpDatagramFrameType.Data,
            0, 77, 5, payload, keys.ClientToServerData.Span);
        Assert.True(FastTcpDatagramProtocol.TryOpen(frame, keys.ClientToServerData.Span, FastTcpDatagramDirection.ClientToServer,
            out FastTcpDatagramFrame decoded, out FastTcpDatagramProtocolError error));
        Assert.Equal(FastTcpDatagramProtocolError.None, error);
        Assert.Equal(FastTcpDatagramFrameType.Data, decoded.Type);
        Assert.Equal(77UL, decoded.AssociationId);
        Assert.Equal(5UL, decoded.Counter);
        Assert.Equal(payload, decoded.Payload);

        // Replay window rejects duplicates and stale counters but accepts newer or in-window counters.
        var replay = new FastTcpDatagramReplayWindow();
        Assert.True(replay.TryAccept(5));
        Assert.False(replay.TryAccept(5));
        Assert.True(replay.TryAccept(6));
        Assert.True(replay.TryAccept(4));
        Assert.True(replay.TryAccept(3));
        Assert.False(replay.TryAccept(3));
        Assert.True(replay.TryAccept(70));
        Assert.False(replay.TryAccept(5));
        Assert.False(replay.TryAccept(6));
        Assert.True(replay.TryAccept(69));
        Assert.False(replay.TryAccept(0));

        byte[] tampered = frame.ToArray();
        tampered[FastTcpDatagramProtocol.HeaderLength] ^= 0x01;
        Assert.False(FastTcpDatagramProtocol.TryOpen(tampered, keys.ClientToServerData.Span, FastTcpDatagramDirection.ClientToServer,
            out _, out error));
        Assert.Equal(FastTcpDatagramProtocolError.AuthenticationFailed, error);
        byte[] headerTampered = frame.ToArray();
        headerTampered[7] ^= 0x80;
        Assert.False(FastTcpDatagramProtocol.TryOpen(headerTampered, keys.ClientToServerData.Span, FastTcpDatagramDirection.ClientToServer,
            out _, out error));
        Assert.Equal(FastTcpDatagramProtocolError.AuthenticationFailed, error);
        Assert.False(FastTcpDatagramProtocol.TryOpen(frame, parts[2], FastTcpDatagramDirection.ServerToClient,
            out _, out error));
        Assert.Equal(FastTcpDatagramProtocolError.InvalidDirection, error);
        Assert.False(FastTcpDatagramProtocol.TryOpen(frame, keys.ServerToClientData.Span, FastTcpDatagramDirection.ClientToServer,
            out _, out error));
        Assert.Equal(FastTcpDatagramProtocolError.AuthenticationFailed, error);
        Assert.False(FastTcpDatagramProtocol.TryOpen(frame.AsSpan(0, frame.Length - 1), keys.ClientToServerData.Span,
            FastTcpDatagramDirection.ClientToServer, out _, out error));
        Assert.Equal(FastTcpDatagramProtocolError.InvalidLength, error);
        Assert.Throws<ArgumentOutOfRangeException>(() => FastTcpDatagramProtocol.Encode(
            FastTcpDatagramDirection.ClientToServer, FastTcpDatagramFrameType.Data, 0, 77, 0, payload, keys.ClientToServerData.Span));
        Assert.Throws<ArgumentException>(() => FastTcpDatagramProtocol.Encode(
            FastTcpDatagramDirection.ServerToClient, FastTcpDatagramFrameType.OpenUdp, 0, 0, 1, payload, keys.ServerToClientControl.Span));
    }

    [Fact]
    public void Protocol_MtuBudgetMatchesDesign()
    {
        Assert.Equal(1413, FastTcpDatagramProtocol.GetMaxPayloadBytes(1500, isIpv6: false, recordLook: true, tcpTimestamps: false));
        Assert.Equal(1418, FastTcpDatagramProtocol.GetMaxPayloadBytes(1500, isIpv6: false, recordLook: false, tcpTimestamps: false));
        Assert.Equal(1401, FastTcpDatagramProtocol.GetMaxPayloadBytes(1500, isIpv6: false, recordLook: true, tcpTimestamps: true));
        Assert.Equal(1393, FastTcpDatagramProtocol.GetMaxPayloadBytes(1500, isIpv6: true, recordLook: true, tcpTimestamps: false));
        Assert.Equal(1398, FastTcpDatagramProtocol.GetMaxPayloadBytes(1500, isIpv6: true, recordLook: false, tcpTimestamps: false));
        Assert.Equal(1381, FastTcpDatagramProtocol.GetMaxPayloadBytes(1500, isIpv6: true, recordLook: true, tcpTimestamps: true));
        Assert.Equal(1413, FastTcpDatagramProtocol.GetMaxPayloadBytes(9000, isIpv6: false, recordLook: true, tcpTimestamps: false));
        Assert.Equal(1455, FastTcpDatagramProtocol.GetMaxFrameBytes(1500, isIpv6: false, recordLook: true, tcpTimestamps: false));
        Assert.Throws<ArgumentOutOfRangeException>(() => FastTcpDatagramProtocol.GetMaxFrameBytes(575, false, false, false));
    }

    [Fact]
    public async Task TcpTlsFlowOnSameListener_CompletesWhileUdpTrafficSaturatesDatagramChannel()
    {
        using var pki = new FastTcpTestPki("localhost");
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("fasttcp-datagram-concurrency", TimeSpan.FromMinutes(10));
        string bearer = issued.RevealSecret();
        var udpConnector = new FakeUdpExitConnector { Echo = true };
        await using Harness harness = await StartAsync(new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = new AllowAllUdpAuthorizer(),
            UdpConnector = udpConnector,
        });
        CancellationToken token = harness.Cts.Token;
        ProtocolConfig clientProtocol = harness.AppearanceClient.CreateSessionProtocolConfig(TestProtocol);
        ProtocolConfig serverProtocol = harness.AppearanceServer.CreateSessionProtocolConfig(TestProtocol);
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
        FastTcpDatagramUdpFlow udp = await harness.Client.OpenUdpAsync(new UdpExitRequest(IPAddress.Parse("198.51.100.50"), 7100), token);
        byte[] floodPayload = RandomNumberGenerator.GetBytes(512);
        int sent = 0;
        using var floodCts = CancellationTokenSource.CreateLinkedTokenSource(token);
        Task flood = Task.Run(async () =>
        {
            try
            {
                while (!floodCts.IsCancellationRequested && sent < 20000)
                {
                    await udp.SendAsync(floodPayload, floodCts.Token).ConfigureAwait(false);
                    sent++;
                    if ((sent & 0x3F) == 0) await Task.Yield();
                }
            }
            catch (OperationCanceledException) { }
            catch (IOException) { }
        });
        Task<FastTcpRawTlsServerSession> acceptTask = harness.Listener.AcceptTlsAsync(serverTlsOptions, token);
        await using FastTcpRawTlsClientSession clientTls = await harness.Carrier.ConnectTlsAsync(clientTlsOptions, localPort: 0, token);
        await using FastTcpRawTlsServerSession serverTls = await acceptTask.WaitAsync(token);
        Assert.Equal(SslProtocols.Tls13, clientTls.Session.SslProtocol);
        byte[] tcpPayload = RandomNumberGenerator.GetBytes(64 * 1024);
        await clientTls.Session.WriteAsync(tcpPayload, token);
        await clientTls.Session.FlushAsync(token);
        byte[] echoed = await ReadExactAsync(serverTls.Session, tcpPayload.Length, token);
        Assert.Equal(tcpPayload, echoed);
        await serverTls.Session.WriteAsync(echoed, token);
        await serverTls.Session.FlushAsync(token);
        byte[] back = await ReadExactAsync(clientTls.Session, tcpPayload.Length, token);
        Assert.Equal(tcpPayload, back);
        floodCts.Cancel();
        try { await flood.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception) { }
        Assert.True(Volatile.Read(ref sent) > 0, "UDP flood ran concurrently with the reliable TLS/TCP flow.");
        Assert.True(harness.Server.GetStats().UdpAssociationsOpened >= 1);
        Assert.True(harness.Server.GetStats().DatagramsFromClient >= 1);
        await udp.DisposeAsync();
        await WaitUntilAsync(() => harness.Server.GetStats().ActiveAssociations == 0, "flood association released");
    }

    [Fact]
    public async Task NativeDatagramLoopbackBenchmark_ReportsLocalLatencyAndThroughput()
    {
        var udpConnector = new FakeUdpExitConnector { Echo = true };
        var icmpConnector = new FakeIcmpExitConnector
        {
            Handler = (payload, ct) => ValueTask.FromResult(new IcmpEchoReply(true, payload.ToArray())),
        };
        await using Harness rttHarness = await StartAsync(new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = new AllowAllUdpAuthorizer(),
            UdpConnector = udpConnector,
            IcmpAuthorizer = new AllowAllIcmpAuthorizer(),
            IcmpConnector = icmpConnector,
            MaxFramesPerSecondPerSession = 200000,
            MaxDatagramsPerSecondPerAssociation = 100000,
            MaxQueuedDatagramsPerAssociation = 4096,
        });
        CancellationToken token = rttHarness.Cts.Token;
        FastTcpDatagramUdpFlow rttUdp = await rttHarness.Client.OpenUdpAsync(new UdpExitRequest(IPAddress.Parse("198.51.100.90"), 8000), token);
        FastTcpDatagramIcmpFlow rttIcmp = await rttHarness.Client.OpenIcmpAsync(new IcmpExitRequest(IPAddress.Parse("198.51.100.91")), token);
        byte[] pingPayload = RandomNumberGenerator.GetBytes(64);
        for (int i = 0; i < 200; i++)
        {
            await rttUdp.SendAsync(pingPayload, token);
            Assert.NotNull(await ReceiveUdpAsync(rttUdp, token));
            Assert.NotNull(await rttIcmp.EchoAsync(pingPayload, token));
        }
        const int rttSamplesCount = 3000;
        double[] udpSamples = new double[rttSamplesCount];
        Stopwatch udpWatch = Stopwatch.StartNew();
        for (int i = 0; i < rttSamplesCount; i++)
        {
            long start = udpWatch.ElapsedTicks;
            await rttUdp.SendAsync(pingPayload, token);
            byte[]? reply = await ReceiveUdpAsync(rttUdp, token);
            Assert.NotNull(reply);
            udpSamples[i] = (udpWatch.ElapsedTicks - start) * 1000.0 / Stopwatch.Frequency;
        }
        double udpRate = rttSamplesCount / (udpWatch.Elapsed.TotalSeconds);
        Array.Sort(udpSamples);
        double udpP50 = udpSamples[rttSamplesCount / 2];
        double udpP99 = udpSamples[(int)(rttSamplesCount * 0.99)];

        const int icmpSamplesCount = 1500;
        double[] icmpSamples = new double[icmpSamplesCount];
        Stopwatch icmpWatch = Stopwatch.StartNew();
        for (int i = 0; i < icmpSamplesCount; i++)
        {
            long start = icmpWatch.ElapsedTicks;
            ReadOnlyMemory<byte>? reply = await rttIcmp.EchoAsync(pingPayload, token);
            Assert.NotNull(reply);
            icmpSamples[i] = (icmpWatch.ElapsedTicks - start) * 1000.0 / Stopwatch.Frequency;
        }
        double icmpRate = icmpSamplesCount / (icmpWatch.Elapsed.TotalSeconds);
        Array.Sort(icmpSamples);
        double icmpP50 = icmpSamples[icmpSamplesCount / 2];
        double icmpP99 = icmpSamples[(int)(icmpSamplesCount * 0.99)];
        await rttUdp.DisposeAsync();
        await rttIcmp.DisposeAsync();

        var bulkConnector = new FakeUdpExitConnector { Echo = false };
        await using Harness bulkHarness = await StartAsync(new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = new AllowAllUdpAuthorizer(),
            UdpConnector = bulkConnector,
            MaxFramesPerSecondPerSession = 500000,
            MaxDatagramsPerSecondPerAssociation = 250000,
            MaxQueuedDatagramsPerAssociation = 4096,
        });
        FastTcpDatagramUdpFlow bulk = await bulkHarness.Client.OpenUdpAsync(new UdpExitRequest(IPAddress.Parse("198.51.100.92"), 8001), bulkHarness.Cts.Token);
        const int bulkDatagrams = 12000;
        const int bulkPayloadBytes = 1200;
        byte[] bulkPayload = RandomNumberGenerator.GetBytes(bulkPayloadBytes);
        FakeUdpExitConnection bulkConnection = bulkConnector.Last!;
        FastTcpDatagramClientSessionStats clientBefore = bulkHarness.Client.GetStats();
        Stopwatch bulkWatch = Stopwatch.StartNew();
        for (int i = 0; i < bulkDatagrams; i++) await bulk.SendAsync(bulkPayload, bulkHarness.Cts.Token);
        long accepted = bulkHarness.Client.GetStats().FramesSent - clientBefore.FramesSent;
        long clientDropped = bulkHarness.Client.GetStats().DroppedSendQueueFull - clientBefore.DroppedSendQueueFull;
        await WaitUntilAsync(() =>
        {
            FastTcpDatagramServerStats current = bulkHarness.Server.GetStats();
            long delivered = Volatile.Read(ref bulkConnection.SentCount);
            return delivered == current.DatagramsFromClient - current.DroppedQueueFull
                && delivered == current.DatagramsFromClient
                && current.DatagramsFromClient + clientDropped >= accepted;
}, "fake exit drained every bulk datagram that was not dropped under parallel test load", timeoutMs: 30000);
        bulkWatch.Stop();
        double bulkSeconds = bulkWatch.Elapsed.TotalSeconds;
        FastTcpDatagramServerStats bulkStats = bulkHarness.Server.GetStats();
        FastTcpDatagramClientSessionStats clientStats = bulkHarness.Client.GetStats();
        long bulkDelivered = Volatile.Read(ref bulkConnection.SentCount);
        double bulkMiBPerSecond = bulkDelivered * (double)bulkPayloadBytes / (1024 * 1024) / bulkSeconds;
        double bulkDatagramsPerSecond = bulkDelivered / bulkSeconds;
        double bulkWireMbps = bulkDelivered * (double)(bulkPayloadBytes + 42 + 5 + 40) * 8.0 / 1_000_000.0 / bulkSeconds;
        string report =
            $"FastTCP native datagram local benchmark (InMemoryFastTcpPacketNetwork, Windows, default record-look MTU 1500, IPv4 payload cap 1413 B): " +
            $"UDP 64B request/echo RTT p50={udpP50:F3} ms p99={udpP99:F3} ms rate={udpRate:F0} roundtrips/s ({rttSamplesCount} samples); " +
            $"ICMP 64B echo RTT p50={icmpP50:F3} ms p99={icmpP99:F3} ms rate={icmpRate:F0} echoes/s ({icmpSamplesCount} samples); " +
            $"UDP one-way 1200B burst delivered {bulkDelivered}/{bulkDatagrams} datagrams (accepted={accepted}, clientDropped={clientDropped}) in {bulkSeconds:F3} s = {bulkMiBPerSecond:F1} MiB/s application payload, {bulkDatagramsPerSecond:F0} datagrams/s, ~{bulkWireMbps:F0} Mbps implied IPv4 wire; " +
            $"server datagramsFromClient={bulkStats.DatagramsFromClient}, datagramsFromExit={bulkStats.DatagramsFromExit}, droppedQueueFull={bulkStats.DroppedQueueFull}, droppedRateLimited={bulkStats.DroppedRateLimited}, droppedMalformed={bulkStats.DroppedMalformed}; " +
            $"client framesSent={clientStats.FramesSent}, framesReceived={clientStats.FramesReceived}, droppedSendQueueFull={clientStats.DroppedSendQueueFull}, rejectedFrames={clientStats.RejectedFrames}.";
        _output.WriteLine(report);
        Console.WriteLine(report);
        Assert.True(bulkDelivered > 0);
        Assert.Equal(bulkDelivered, bulkStats.DatagramsFromClient);
        await bulk.DisposeAsync();
    }

    [Fact]
    public async Task NativeDatagramSyntheticMatrixBenchmark_ReportsThroughputLatencyCpuAndQueue()
    {
        bool full = Environment.GetEnvironmentVariable("LINGRAN_UDP_BENCH") == "1";
        int count = full
            ? (int.TryParse(Environment.GetEnvironmentVariable("LINGRAN_UDP_BENCH_COUNT"), out int configured) && configured > 0 ? configured : 12000)
            : 2000;
        int[] sizes = [64, 512, 1200, 1400];
        const string Transport = "inmemory-fasttcp-packet-network";
        string? outputPath = Environment.GetEnvironmentVariable("LINGRAN_BENCH_OUTPUT");
        void Emit(string line)
        {
            _output.WriteLine(line);
            Console.WriteLine(line);
            if (!string.IsNullOrEmpty(outputPath))
            {
                string? directory = Path.GetDirectoryName(outputPath);
                if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
                File.AppendAllText(outputPath, line + Environment.NewLine);
            }
        }
        double Percentile(double[] sorted, double percentile)
        {
            if (sorted.Length == 0) return 0;
            int index = (int)Math.Ceiling(percentile * sorted.Length) - 1;
            return sorted[Math.Clamp(index, 0, sorted.Length - 1)];
        }
        Emit("META|protocol=fasttcp-datagram|transport=" + Transport + "|mode=" + (full ? "matrix" : "quick") + "|count=" + count
            + "|sizes=64,512,1200,1400|runtime=" + Environment.Version + "|cores=" + Environment.ProcessorCount
            + "|arch=" + RuntimeInformation.ProcessArchitecture + "|os=" + RuntimeInformation.OSDescription.Trim());
        Process process = Process.GetCurrentProcess();

        var sinkConnector = new FakeUdpExitConnector { Echo = false };
        await using Harness sinkHarness = await StartAsync(new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = new AllowAllUdpAuthorizer(),
            UdpConnector = sinkConnector,
            MaxFramesPerSecondPerSession = 2_000_000,
            MaxDatagramsPerSecondPerAssociation = 1_000_000,
            MaxQueuedDatagramsPerAssociation = 8192,
            MaxQueuedBytesPerAssociation = 16L << 20,
        });
        FastTcpDatagramUdpFlow sinkFlow = await sinkHarness.Client.OpenUdpAsync(
            new UdpExitRequest(IPAddress.Parse("198.51.100.120"), 9000), sinkHarness.Cts.Token);
        FakeUdpExitConnection sinkConnection = sinkConnector.Last!;
        byte[] sinkPayload = new byte[1400];
        for (int i = 0; i < 100; i++)
        {
            BinaryPrimitives.WriteInt32BigEndian(sinkPayload, i);
            await sinkFlow.SendAsync(sinkPayload, sinkHarness.Cts.Token);
        }
        await WaitUntilAsync(() => Volatile.Read(ref sinkConnection.SentCount) >= 100, "sink warmup delivered");

        async Task RunOneWayAsync(string label, Func<int, int> sizeFor, int datagrams)
        {
            byte[] payload = new byte[1400];
            FastTcpDatagramClientSessionStats clientBefore = sinkHarness.Client.GetStats();
            FastTcpDatagramServerStats serverBefore = sinkHarness.Server.GetStats();
            int sinkBefore = Volatile.Read(ref sinkConnection.SentCount);
            process.Refresh();
            TimeSpan cpuBefore = process.TotalProcessorTime;
            Stopwatch watch = Stopwatch.StartNew();
            for (int i = 0; i < datagrams; i++)
            {
                int size = sizeFor(i);
                BinaryPrimitives.WriteInt32BigEndian(payload, i);
                await sinkFlow.SendAsync(payload.AsMemory(0, size), sinkHarness.Cts.Token);
            }
            long sendTicks = watch.ElapsedTicks;
            int lastDelivered = Volatile.Read(ref sinkConnection.SentCount);
            long lastProgress = watch.ElapsedTicks;
            while (true)
            {
                await Task.Delay(2, sinkHarness.Cts.Token);
                int current = Volatile.Read(ref sinkConnection.SentCount);
                FastTcpDatagramClientSessionStats clientLive = sinkHarness.Client.GetStats();
                long acceptedLive = clientLive.FramesSent - clientBefore.FramesSent - (clientLive.DroppedSendQueueFull - clientBefore.DroppedSendQueueFull);
                if (current != lastDelivered)
                {
                    lastDelivered = current;
                    lastProgress = watch.ElapsedTicks;
                }
                else if (current - sinkBefore >= datagrams || (watch.ElapsedTicks - lastProgress) * 1000.0 / Stopwatch.Frequency >= 500.0
                    || acceptedLive <= current - sinkBefore && (watch.ElapsedTicks - lastProgress) * 1000.0 / Stopwatch.Frequency >= 100.0)
                {
                    break;
                }
            }
            watch.Stop();
            process.Refresh();
            TimeSpan cpu = process.TotalProcessorTime - cpuBefore;
            FastTcpDatagramClientSessionStats clientAfter = sinkHarness.Client.GetStats();
            FastTcpDatagramServerStats serverAfter = sinkHarness.Server.GetStats();
            long delivered = Volatile.Read(ref sinkConnection.SentCount) - sinkBefore;
            long sentBytes = 0;
            for (int i = 0; i < datagrams; i++) sentBytes += sizeFor(i);
            double seconds = watch.Elapsed.TotalSeconds;
            double sendSeconds = sendTicks / (double)Stopwatch.Frequency;
            long clientFramesSent = clientAfter.FramesSent - clientBefore.FramesSent;
            long clientDropped = clientAfter.DroppedSendQueueFull - clientBefore.DroppedSendQueueFull;
            double appMbps = sentBytes * 8.0 / 1_000_000.0 / seconds;
            double appMiBps = sentBytes / (1024.0 * 1024.0) / seconds;
            double wireMbps = (sentBytes + datagrams * 87.0) * 8.0 / 1_000_000.0 / seconds;
            Emit("BENCH|protocol=fasttcp-datagram|transport=" + Transport + "|mode=one-way-sink|payload=" + label
                + "|attempted=" + datagrams + "|delivered=" + delivered + "|loss=" + (datagrams - delivered)
                + "|seconds=" + seconds.ToString("F4", CultureInfo.InvariantCulture)
                + "|sendSeconds=" + sendSeconds.ToString("F4", CultureInfo.InvariantCulture)
                + "|appMiBps=" + appMiBps.ToString("F2", CultureInfo.InvariantCulture)
                + "|appMbps=" + appMbps.ToString("F2", CultureInfo.InvariantCulture)
                + "|wireEquivMbps=" + wireMbps.ToString("F2", CultureInfo.InvariantCulture)
                + "|cpuMs=" + cpu.TotalMilliseconds.ToString("F1", CultureInfo.InvariantCulture)
                + "|cores=" + (cpu.TotalSeconds / seconds).ToString("F2", CultureInfo.InvariantCulture)
                + "|clientFramesSent=" + clientFramesSent + "|clientSendDrops=" + clientDropped
                + "|clientRejectedFrames=" + (clientAfter.RejectedFrames - clientBefore.RejectedFrames)
                + "|serverFromClient=" + (serverAfter.DatagramsFromClient - serverBefore.DatagramsFromClient)
                + "|serverBytesFromClient=" + (serverAfter.BytesFromClient - serverBefore.BytesFromClient)
                + "|serverQueueDrops=" + (serverAfter.DroppedQueueFull - serverBefore.DroppedQueueFull)
                + "|serverRateLimited=" + (serverAfter.DroppedRateLimited - serverBefore.DroppedRateLimited)
                + "|serverMalformed=" + (serverAfter.DroppedMalformed - serverBefore.DroppedMalformed));
        }

        var echoConnector = new FakeUdpExitConnector { Echo = true };
        await using Harness echoHarness = await StartAsync(new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = new AllowAllUdpAuthorizer(),
            UdpConnector = echoConnector,
            MaxFramesPerSecondPerSession = 2_000_000,
            MaxDatagramsPerSecondPerAssociation = 1_000_000,
            MaxQueuedDatagramsPerAssociation = 8192,
            MaxQueuedBytesPerAssociation = 16L << 20,
        }, clientOptions: new FastTcpDatagramSessionOptions
        {
            ReceiveQueueCapacity = 32768,
            ReceiveQueueBytes = 256L << 20,
        });
        FastTcpDatagramUdpFlow echoFlow = await echoHarness.Client.OpenUdpAsync(
            new UdpExitRequest(IPAddress.Parse("198.51.100.121"), 9001), echoHarness.Cts.Token);
        byte[] warmup = new byte[64];
        for (int i = 0; i < 100; i++)
        {
            await echoFlow.SendAsync(warmup, echoHarness.Cts.Token);
            Assert.NotNull(await echoFlow.ReceiveAsync(echoHarness.Cts.Token));
        }

        async Task RunEchoAsync(string label, Func<int, int> sizeFor, int datagrams)
        {
            var buffers = new Dictionary<int, byte[]>();
            for (int i = 0; i < 4; i++)
            {
                int size = sizeFor(i);
                if (!buffers.ContainsKey(size)) buffers[size] = new byte[size];
            }
            var seen = new bool[datagrams];
            double[] latencies = new double[datagrams];
            int received = 0;
            FastTcpDatagramClientSessionStats clientBefore = echoHarness.Client.GetStats();
            FastTcpDatagramServerStats serverBefore = echoHarness.Server.GetStats();
            process.Refresh();
            TimeSpan cpuBefore = process.TotalProcessorTime;
            Stopwatch watch = Stopwatch.StartNew();
            for (int i = 0; i < datagrams; i++)
            {
                byte[] payload = buffers[sizeFor(i)];
                BinaryPrimitives.WriteInt32BigEndian(payload, i);
                BinaryPrimitives.WriteInt64BigEndian(payload.AsSpan(4, 8), Stopwatch.GetTimestamp());
                await echoFlow.SendAsync(payload, echoHarness.Cts.Token);
            }
            long sendTicks = watch.ElapsedTicks;
            using var idle = CancellationTokenSource.CreateLinkedTokenSource(echoHarness.Cts.Token);
            while (received < datagrams)
            {
                idle.CancelAfter(TimeSpan.FromMilliseconds(750));
                byte[]? reply;
                try { reply = await echoFlow.ReceiveAsync(idle.Token); }
                catch (OperationCanceledException) when (!echoHarness.Cts.IsCancellationRequested) { break; }
                if (reply is null) break;
                if (reply.Length >= 12)
                {
                    int id = BinaryPrimitives.ReadInt32BigEndian(reply.AsSpan(0, 4));
                    long sentAt = BinaryPrimitives.ReadInt64BigEndian(reply.AsSpan(4, 8));
                    if ((uint)id < (uint)datagrams && !seen[id])
                    {
                        seen[id] = true;
                        latencies[received] = (Stopwatch.GetTimestamp() - sentAt) * 1000.0 / Stopwatch.Frequency;
                    }
                }
                received++;
            }
            watch.Stop();
            process.Refresh();
            TimeSpan cpu = process.TotalProcessorTime - cpuBefore;
            FastTcpDatagramClientSessionStats clientAfter = echoHarness.Client.GetStats();
            FastTcpDatagramServerStats serverAfter = echoHarness.Server.GetStats();
            double seconds = watch.Elapsed.TotalSeconds;
            double sendSeconds = sendTicks / (double)Stopwatch.Frequency;
            long unique = 0;
            for (int i = 0; i < datagrams; i++) if (seen[i]) unique++;
            double[] sorted = latencies[..received];
            Array.Sort(sorted);
            long receivedBytes = 0;
            for (int i = 0; i < datagrams; i++) if (seen[i]) receivedBytes += sizeFor(i);
            double oneWayMbps = receivedBytes * 8.0 / 1_000_000.0 / seconds;
            double oneWayMiBps = receivedBytes / (1024.0 * 1024.0) / seconds;
            double wireMbps = (2.0 * receivedBytes + 2.0 * unique * 87.0) * 8.0 / 1_000_000.0 / seconds;
            Emit("BENCH|protocol=fasttcp-datagram|transport=" + Transport + "|mode=echo-bidirectional|payload=" + label
                + "|attempted=" + datagrams + "|delivered=" + unique + "|loss=" + (datagrams - unique)
                + "|seconds=" + seconds.ToString("F4", CultureInfo.InvariantCulture)
                + "|sendSeconds=" + sendSeconds.ToString("F4", CultureInfo.InvariantCulture)
                + "|appMiBps=" + oneWayMiBps.ToString("F2", CultureInfo.InvariantCulture)
                + "|appMbps=" + oneWayMbps.ToString("F2", CultureInfo.InvariantCulture)
                + "|bidirectionalPayloadMbps=" + (2.0 * oneWayMbps).ToString("F2", CultureInfo.InvariantCulture)
                + "|wireEquivMbps=" + wireMbps.ToString("F2", CultureInfo.InvariantCulture)
                + "|p50ms=" + Percentile(sorted, 0.50).ToString("F3", CultureInfo.InvariantCulture)
                + "|p95ms=" + Percentile(sorted, 0.95).ToString("F3", CultureInfo.InvariantCulture)
                + "|cpuMs=" + cpu.TotalMilliseconds.ToString("F1", CultureInfo.InvariantCulture)
                + "|cores=" + (cpu.TotalSeconds / seconds).ToString("F2", CultureInfo.InvariantCulture)
                + "|clientFramesSent=" + (clientAfter.FramesSent - clientBefore.FramesSent)
                + "|clientFramesReceived=" + (clientAfter.FramesReceived - clientBefore.FramesReceived)
                + "|clientSendDrops=" + (clientAfter.DroppedSendQueueFull - clientBefore.DroppedSendQueueFull)
                + "|clientRejectedFrames=" + (clientAfter.RejectedFrames - clientBefore.RejectedFrames)
                + "|serverFromClient=" + (serverAfter.DatagramsFromClient - serverBefore.DatagramsFromClient)
                + "|serverFromExit=" + (serverAfter.DatagramsFromExit - serverBefore.DatagramsFromExit)
                + "|serverQueueDrops=" + (serverAfter.DroppedQueueFull - serverBefore.DroppedQueueFull)
                + "|serverRateLimited=" + (serverAfter.DroppedRateLimited - serverBefore.DroppedRateLimited)
                + "|serverMalformed=" + (serverAfter.DroppedMalformed - serverBefore.DroppedMalformed));
        }

        if (full)
        {
            await RunOneWayAsync("64", static _ => 64, count);
            await RunOneWayAsync("512", static _ => 512, count);
            await RunOneWayAsync("1200", static _ => 1200, count);
            await RunOneWayAsync("1400", static _ => 1400, count);
            await RunOneWayAsync("mixed", i => sizes[i % sizes.Length], count);
            await RunEchoAsync("64", static _ => 64, count);
            await RunEchoAsync("512", static _ => 512, count);
            await RunEchoAsync("1200", static _ => 1200, count);
            await RunEchoAsync("1400", static _ => 1400, count);
            await RunEchoAsync("mixed", i => sizes[i % sizes.Length], count);
        }
        else
        {
            await RunOneWayAsync("1200", static _ => 1200, count);
            await RunEchoAsync("512", static _ => 512, count);
            await RunEchoAsync("mixed", i => sizes[i % sizes.Length], count);
        }
        await sinkFlow.DisposeAsync();
        await echoFlow.DisposeAsync();
    }

    private static async Task<byte[]> ReadExactAsync(StreamCoreTlsSession session, int length, CancellationToken token)
    {
        byte[] buffer = new byte[length];
        int got = 0;
        while (got < length)
        {
            int read = await session.ReadAsync(buffer.AsMemory(got), token);
            Assert.True(read > 0, "TLS session ended before the expected payload arrived.");
            got += read;
        }
        return buffer;
    }
}
