using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Crypto;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Protocol.Tests;

public sealed partial class CliServerProductTests
{
    [Theory]
    [InlineData(false, "random")]
    [InlineData(true, "random")]
    [InlineData(true, "tls")]
    public async Task TunClient_ObfuscatedUdp_InteroperatesWithUnifiedGateway(bool named, string style)
    {
        using var dir = new TempDir();
        ServerConfigFile config = named
            ? LatestTestConfig(peers: NamedPeerFixtures(), password: null)
            : LatestTestConfig();
        string password = named ? AlicePeerPassword : LatestTestPassword;
        IPAddress source = IPAddress.Parse(named ? "10.111.222.5" : "10.111.222.1");
        IPAddress gatewayAddress = IPAddress.Parse("10.111.222.2");
        const string environmentName = "TSUBASA_TUN_FRONT_OBFS_PASSWORD";
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
        await gateway.StartAsync(timeout.Token);
        string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName);
        var arguments = new List<string>
        {
            "--profile", profilePath, "--transport", "udp", "--ipv6", "off", "--obfs-prefix", style,
        };
        if (named) arguments.AddRange(["--address", source.ToString()]);
        using TunPreparedOptions prepared = await TunCommand.PrepareAsync(
            TunCommand.Parse(arguments.ToArray()), timeout.Token,
            _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
            name => name == environmentName ? password : null);
        await using TunCarrierSession carried = await TunCarrierSession.ConnectAsync(prepared, timeout.Token);
        Assert.Equal("udp", carried.Transport);
        Assert.Equal(style == "tls" ? "obfs-tls" : "obfs-random", carried.Front);
        Assert.Single(carried.Client.GetActivePaths());
        await AssertEchoRoundTripAsync(carried.Client, source, gatewayAddress, "obfs-" + style, timeout.Token);
        await carried.AddAdditionalUdpPathsAsync(3, timeout.Token);
        Assert.True(carried.Client.GetActivePaths().Count >= 3);
        await AssertEchoRoundTripAsync(carried.Client, source, gatewayAddress, "obfs-paths", timeout.Token);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TunClient_QuicLook_InteroperatesWithUnifiedGatewayAndNamedKeyring(bool named)
    {
        using var dir = new TempDir();
        ServerConfigFile config = named
            ? LatestTestConfig(peers: NamedPeerFixtures(), password: null)
            : LatestTestConfig();
        string password = named ? AlicePeerPassword : LatestTestPassword;
        IPAddress source = IPAddress.Parse(named ? "10.111.222.5" : "10.111.222.1");
        IPAddress gatewayAddress = IPAddress.Parse("10.111.222.2");
        const string environmentName = "TSUBASA_TUN_FRONT_LOOK_PASSWORD";
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
        await gateway.StartAsync(timeout.Token);
        string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName);
        var arguments = new List<string>
        {
            "--profile", profilePath, "--transport", "udp", "--ipv6", "off", "--look-name", "example.test",
        };
        if (named) arguments.AddRange(["--address", source.ToString()]);
        using TunPreparedOptions prepared = await TunCommand.PrepareAsync(
            TunCommand.Parse(arguments.ToArray()), timeout.Token,
            _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
            name => name == environmentName ? password : null);
        await using TunCarrierSession carried = await TunCarrierSession.ConnectAsync(prepared, timeout.Token);
        Assert.Equal("udp", carried.Transport);
        Assert.Equal("look-quic", carried.Front);
        await AssertEchoRoundTripAsync(carried.Client, source, gatewayAddress, "look-" + named, timeout.Token);
        TunCliOptions invalidPaths = TunCommand.Parse(new[]
        {
            "--profile", profilePath, "--transport", "udp", "--look-name", "example.test", "--paths", "2",
        });
        CommandLineException error = await Assert.ThrowsAsync<CommandLineException>(async () =>
        {
            using TunPreparedOptions _ = await TunCommand.PrepareAsync(invalidPaths, timeout.Token,
                _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
                name => name == environmentName ? password : null);
        });
        Assert.Contains("Look uses one look path", error.Message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UnifiedFakeTcpListener_ServesPlainCarriersAndTlsLookWithNamedOrSharedKeys(bool named)
    {
        if (!FakeTcpCapabilities.Probe(AddressFamily.InterNetwork).Supported) return;
        int port = GetUnusedUdpPort();
        ServerConfigFile config = LatestTestConfig(
            peers: named ? NamedPeerFixtures() : null,
            password: named ? null : LatestTestPassword,
            transport: "faketcp",
            listenPort: port);
        using var dir = new TempDir();
        const string environmentName = "TSUBASA_TUN_FAKETCP_LOOK_PASSWORD";
        string plainPassword = named ? BobPeerPassword : LatestTestPassword;
        string lookPassword = named ? AlicePeerPassword : LatestTestPassword;
        IPAddress plainV4 = IPAddress.Parse(named ? "10.111.222.9" : "10.111.222.1");
        IPAddress plainV6 = IPAddress.Parse(named ? "fd74:7375:6261::9" : "fd74:7375:6261::1");
        // Keep the Look client in a usable /30: .3 is the broadcast address of 10.111.222.0/30.
        IPAddress lookV4 = IPAddress.Parse("10.111.222.5");
        IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
        IPAddress gatewayV6 = IPAddress.Parse("fd74:7375:6261::2");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(55));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        await using var gateway = new LatestLayer3Gateway(config.ListenEndpoint, config, credentials);
        await gateway.StartAsync(timeout.Token);
        Assert.Equal(port, gateway.LocalEndPoint.Port);
        byte[] plainPsk = PasswordKeyDerivation.DerivePsk(plainPassword);
        try
        {
            FakeTcpDatagramCarrier carrier = await FakeTcpDatagramCarrier.ConnectAsync(gateway.LocalEndPoint, plainPsk,
                new FakeTcpDatagramCarrierOptions { DialTimeout = TimeSpan.FromSeconds(8) }, timeout.Token);
            await using var plain = new UdpTransportClient(carrier, gateway.LocalEndPoint,
                RawClientOptions(plainPsk, config, new InnerPrefix(plainV4, 32), new InnerPrefix(plainV6, 128)),
                TransportCarrierKind.FakeTcp);
            await plain.StartAsync(timeout.Token);

            string profilePath = SaveLatestTunProfile(dir, port, environmentName);
            var arguments = new List<string>
            {
                "--profile", profilePath, "--transport", "faketcp", "--ipv6", "off", "--look-name", "example.test",
                "--address", lookV4.ToString(),
            };
            using TunPreparedOptions prepared = await TunCommand.PrepareAsync(
                TunCommand.Parse(arguments.ToArray()), timeout.Token,
                _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
                name => name == environmentName ? lookPassword : null);
            Assert.Equal(lookV4, prepared.HostOptions.TunnelAddress);
            await using TunCarrierSession carried = await TunCarrierSession.ConnectAsync(prepared, timeout.Token);
            Assert.Equal("faketcp", carried.Transport);
            Assert.Equal("look-tls", carried.Front);
            await WaitUntilCliAsync(() => gateway.ActiveSessionCount == 2, "plain and TLS Look fake-TCP sessions");

            await AssertEchoRoundTripAsync(plain, plainV4, gatewayV4, "plain-faketcp-v4", timeout.Token);
            await AssertEchoRoundTripAsync(plain, plainV6, gatewayV6, "plain-faketcp-v6", timeout.Token);
            await AssertEchoRoundTripAsync(carried.Client, lookV4, gatewayV4, "tls-look-faketcp-v4", timeout.Token);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainPsk);
        }
    }

    [Fact]
    public async Task ReplayCarrier_PreservesClassificationDatagramsAndClosedOrdering()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var inner = new ManualReplayInnerCarrier();
        await using var replay = new ReplayDatagramCarrier(inner);
        await replay.SendAsync(Encoding.UTF8.GetBytes("up"));
        inner.Receive("one");
        inner.Receive("two");
        ReadOnlyMemory<byte> peek = await replay.PeekAsync(timeout.Token);
        Assert.Equal("one", Encoding.UTF8.GetString(peek.Span));
        var received = new List<string>();
        var closed = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        replay.DatagramReceived += datagram => received.Add(Encoding.UTF8.GetString(datagram.Span));
        replay.Closed += error => closed.TrySetResult(error);
        inner.Close();
        Exception? terminal = await closed.Task.WaitAsync(timeout.Token);
        Assert.Null(terminal);
        Assert.Equal(new[] { "one", "two" }, received);
        Assert.Equal("up", Encoding.UTF8.GetString(Assert.Single(inner.Sent)));
    }

    [Fact]
    public async Task ReplayCarrier_DeliversLaterDatagramsOnTheSenderThread_AndSendsInline()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var inner = new InlineReplayInnerCarrier();
        await using var replay = new ReplayDatagramCarrier(inner);
        inner.Receive("first");
        ReadOnlyMemory<byte> peek = await replay.PeekAsync(timeout.Token);
        Assert.Equal("first", Encoding.UTF8.GetString(peek.Span));
        var delivered = new List<(string Text, int Thread)>();
        var firstDelivered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondDelivered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        replay.DatagramReceived += datagram =>
        {
            lock (delivered)
            {
                delivered.Add((Encoding.UTF8.GetString(datagram.Span), Environment.CurrentManagedThreadId));
                if (delivered.Count == 1) firstDelivered.TrySetResult();
                else if (delivered.Count == 2) secondDelivered.TrySetResult();
            }
        };
        await firstDelivered.Task.WaitAsync(timeout.Token);
        inner.Receive("second");
        await secondDelivered.Task.WaitAsync(timeout.Token);
        int senderThread = Environment.CurrentManagedThreadId;
        inner.Receive("third");
        lock (delivered)
        {
            Assert.Equal(3, delivered.Count);
            Assert.Equal(senderThread, delivered[2].Thread);
            Assert.Equal(new[] { "first", "second", "third" }, delivered.Select(x => x.Text).ToArray());
        }
        Assert.True(replay.TrySend(Encoding.UTF8.GetBytes("inline")));
        Assert.Equal("inline", Encoding.UTF8.GetString(inner.Sent[^1]));
        var closed = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        replay.Closed += error => closed.TrySetResult(error);
        inner.Close();
        Assert.Null(await closed.Task.WaitAsync(timeout.Token));
    }

    private sealed class InlineReplayInnerCarrier : ITransportDatagramCarrier, ITransportCarrierInfo, ISynchronousDatagramCarrier
    {
        private bool _open = true;
        public List<byte[]> Sent { get; } = new();
        public string Name => "inline-manual";
        public bool IsOpen => _open;
        public IPEndPoint LocalEndPoint => new(IPAddress.Loopback, 1);
        public IPEndPoint? RemoteEndPoint => new(IPAddress.Loopback, 2);
        public TransportCarrierKind Kind => TransportCarrierKind.Other;
        public event Action<ReadOnlyMemory<byte>>? DatagramReceived;
        public event Action<Exception?>? Closed;
        public bool TrySend(ReadOnlyMemory<byte> wire)
        {
            if (!_open) return false;
            Sent.Add(wire.ToArray());
            return true;
        }
        public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
        {
            Sent.Add(wire.ToArray());
            return ValueTask.CompletedTask;
        }
        public void Receive(string text) => DatagramReceived?.Invoke(Encoding.UTF8.GetBytes(text));
        public void Close()
        {
            _open = false;
            Closed?.Invoke(null);
        }
        public ValueTask DisposeAsync()
        {
            _open = false;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class ManualReplayInnerCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
    {
        private bool _open = true;
        public List<byte[]> Sent { get; } = new();
        public string Name => "manual";
        public bool IsOpen => _open;
        public IPEndPoint LocalEndPoint => new(IPAddress.Loopback, 1);
        public IPEndPoint? RemoteEndPoint => new(IPAddress.Loopback, 2);
        public TransportCarrierKind Kind => TransportCarrierKind.Other;
        public event Action<ReadOnlyMemory<byte>>? DatagramReceived;
        public event Action<Exception?>? Closed;
        public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
        {
            Sent.Add(wire.ToArray());
            return ValueTask.CompletedTask;
        }
        public void Receive(string text) => DatagramReceived?.Invoke(Encoding.UTF8.GetBytes(text));
        public void Close()
        {
            _open = false;
            Closed?.Invoke(null);
        }
        public ValueTask DisposeAsync()
        {
            _open = false;
            return ValueTask.CompletedTask;
        }
    }
}
