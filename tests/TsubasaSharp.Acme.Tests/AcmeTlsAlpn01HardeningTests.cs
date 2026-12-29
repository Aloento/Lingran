using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Acme.Hosting;
using Xunit;

namespace TsubasaSharp.Acme.Tests;

public sealed class AcmeTlsAlpn01HardeningTests
{
    [Fact]
    public async Task TlsAlpn01Server_TransientAcceptSocketErrors_BackOffAndContinue()
    {
        using AcmeChallengeRegistry registry = CreateRegistry();
        int failuresRemaining = 3;
        ConcurrentQueue<TimeSpan> observedDelays = new();
        AcmeTlsAlpn01ServerOptions options = CreateOptions(
            initialBackoff: TimeSpan.FromMilliseconds(25),
            maxBackoff: TimeSpan.FromMilliseconds(100));
        await using AcmeTlsAlpn01Server server = new(
            registry,
            IPAddress.Loopback,
            options,
            (listener, token) =>
            {
                if (Interlocked.Decrement(ref failuresRemaining) >= 0)
                {
                    throw new SocketException((int)SocketError.ConnectionReset);
                }

                return listener.AcceptTcpClientAsync(token);
            },
            (delay, _) =>
            {
                observedDelays.Enqueue(delay);
                return Task.CompletedTask;
            });

        await server.StartAsync();
        await WaitUntilAsync(
            () => server.Metrics.AcceptTransientErrors == 3 && observedDelays.Count == 3,
            "three transient accept errors and their backoff delays");
        Assert.True(server.IsRunning);
        Assert.Equal(
            [TimeSpan.FromMilliseconds(25), TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(100)],
            observedDelays.ToArray());
        await AssertHandshakeSucceedsAsync(server, registry, server.Endpoint!);

        await server.StopAsync();
        AcmeTlsAlpn01ServerMetrics metrics = server.Metrics;
        Assert.Equal(3, metrics.AcceptTransientErrors);
        Assert.Equal(0, metrics.FatalAcceptErrors);
        Assert.Equal(1, metrics.CompletedHandshakes);
        Assert.False(server.IsRunning);
    }

    [Fact]
    public async Task TlsAlpn01Server_UnexpectedAcceptError_FaultsServiceAndCanRestart()
    {
        using AcmeChallengeRegistry registry = CreateRegistry();
        int failuresRemaining = 1;
        await using AcmeTlsAlpn01Server server = new(
            registry,
            IPAddress.Loopback,
            CreateOptions(),
            (listener, token) =>
            {
                if (Interlocked.Exchange(ref failuresRemaining, 0) == 1)
                {
                    throw new InvalidOperationException("synthetic fatal accept failure");
                }

                return listener.AcceptTcpClientAsync(token);
            },
            static (_, _) => Task.CompletedTask);

        await server.StartAsync();
        await WaitUntilAsync(() => !server.IsRunning && server.Metrics.FatalAcceptErrors == 1, "fatal accept failure to stop the listener");
        Assert.Null(server.Endpoint);
        Assert.Equal(0, server.Metrics.AcceptedConnections);
        await server.StopAsync();

        await server.StartAsync();
        Assert.True(server.IsRunning);
        Assert.NotNull(server.Endpoint);
        await AssertHandshakeSucceedsAsync(server, registry, server.Endpoint!);
        await server.StopAsync();
        Assert.False(server.IsRunning);
        Assert.Null(server.Endpoint);
        Assert.Equal(1, server.Metrics.FatalAcceptErrors);
    }

    [Fact]
    public async Task TlsAlpn01Server_StopDuringTransientAcceptBackoff_CancelsWithoutFatalError()
    {
        using AcmeChallengeRegistry registry = CreateRegistry();
        await using AcmeTlsAlpn01Server server = new(
            registry,
            IPAddress.Loopback,
            CreateOptions(),
            (_, _) => ValueTask.FromException<TcpClient>(new SocketException((int)SocketError.TryAgain)),
            static async (_, token) => await Task.Delay(Timeout.InfiniteTimeSpan, token));

        await server.StartAsync();
        await WaitUntilAsync(() => server.Metrics.AcceptTransientErrors >= 1, "accept to enter transient-error backoff");
        await server.StopAsync().WaitAsync(TimeSpan.FromSeconds(3));
        AcmeTlsAlpn01ServerMetrics metrics = server.Metrics;
        Assert.False(server.IsRunning);
        Assert.Null(server.Endpoint);
        Assert.Equal(0, metrics.ActiveHandshakes);
        Assert.Equal(0, metrics.FatalAcceptErrors);
        Assert.True(metrics.AcceptTransientErrors >= 1);
    }

    [Fact]
    public async Task TlsAlpn01Server_GlobalConcurrencySaturation_RejectsNewConnectionAndRecoversAfterRelease()
    {
        using AcmeChallengeRegistry registry = CreateRegistry();
        AcmeTlsAlpn01ServerOptions options = CreateOptions(maxConcurrent: 1, maxPerSource: 4);
        await using AcmeTlsAlpn01Server server = new(registry, IPAddress.Loopback, options);
        await server.StartAsync();
        IPEndPoint endpoint = server.Endpoint!;

        using TcpClient first = await ConnectRawAsync(endpoint);
        await WaitUntilAsync(() => server.Metrics.ActiveHandshakes == 1, "first stalled handshake to occupy the only slot");
        using TcpClient second = await ConnectRawAsync(endpoint);
        await WaitUntilAsync(() => server.Metrics.RejectedAtConcurrencyLimit == 1, "second connection to be rejected at the global limit");
        await AssertClosedByPeerAsync(second);
        Assert.Equal(0, server.Metrics.RejectedAtPerSourceLimit);
        Assert.Equal(1, server.Metrics.ActiveHandshakes);
        Assert.True(server.IsRunning);

        first.Dispose();
        await WaitUntilAsync(() => server.Metrics.ActiveHandshakes == 0, "disconnected stalled handshake to release its slot");
        Assert.True(server.IsRunning);
        await AssertHandshakeSucceedsAsync(server, registry, endpoint);

        AcmeTlsAlpn01ServerMetrics metrics = server.Metrics;
        Assert.Equal(1, metrics.RejectedAtConcurrencyLimit);
        Assert.Equal(0, metrics.RejectedAtPerSourceLimit);
        Assert.Equal(0, metrics.ActiveHandshakes);
        Assert.Equal(1, metrics.CompletedHandshakes);
        Assert.True(metrics.FailedHandshakes >= 1);
        await server.StopAsync();
    }

    [Fact]
    public async Task TlsAlpn01Server_PerSourceLimit_RejectsSecondLoopbackConnection_WhileOtherSourceUsesFreeSlot()
    {
        if (!Socket.OSSupportsIPv6)
            return;

        using AcmeChallengeRegistry registry = CreateRegistry();
        AcmeTlsAlpn01ServerOptions options = CreateOptions(maxConcurrent: 2, maxPerSource: 1);

        // A dual-stack loopback listener gives the two clients distinct real source addresses
        // (127.0.0.1 and ::1) on macOS as well as Windows/Linux; macOS does not alias 127.0.0.2.
        using var listener = new TcpListener(IPAddress.IPv6Any, 0);
        listener.Server.DualMode = true;
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        IPEndPoint ipv4Endpoint = new(IPAddress.Loopback, port);
        IPEndPoint ipv6Endpoint = new(IPAddress.IPv6Loopback, port);

        await using var server = new AcmeTlsAlpn01Server(
            registry,
            IPAddress.Loopback,
            options,
            (_, token) => listener.AcceptTcpClientAsync(token),
            static (_, _) => Task.CompletedTask);
        await server.StartAsync();

        using TcpClient first = await ConnectRawAsync(ipv4Endpoint);
        await WaitUntilAsync(() => server.Metrics.ActiveHandshakes == 1, "first loopback handshake to occupy its source quota");
        using TcpClient second = await ConnectRawAsync(ipv4Endpoint);
        await WaitUntilAsync(() => server.Metrics.RejectedAtPerSourceLimit == 1, "second loopback connection to be rejected by the per-source limit");
        await AssertClosedByPeerAsync(second);
        Assert.Equal(0, server.Metrics.RejectedAtConcurrencyLimit);
        Assert.Equal(1, server.Metrics.ActiveHandshakes);

        using TcpClient otherSource = await ConnectRawAsync(ipv6Endpoint);
        await WaitUntilAsync(() => server.Metrics.ActiveHandshakes == 2, "a second source to use the remaining global slot");
        Assert.Equal(1, server.Metrics.RejectedAtPerSourceLimit);
        Assert.Equal(0, server.Metrics.RejectedAtConcurrencyLimit);
        Assert.True(server.IsRunning);

        first.Dispose();
        otherSource.Dispose();
        await WaitUntilAsync(() => server.Metrics.ActiveHandshakes == 0, "both stalled handshakes to release their slots");
        await AssertHandshakeSucceedsAsync(server, registry, ipv4Endpoint);
        AcmeTlsAlpn01ServerMetrics metrics = server.Metrics;
        Assert.Equal(1, metrics.RejectedAtPerSourceLimit);
        Assert.Equal(0, metrics.RejectedAtConcurrencyLimit);
        Assert.Equal(0, metrics.ActiveHandshakes);
        Assert.Equal(1, metrics.CompletedHandshakes);
        await server.StopAsync();
    }

    [Fact]
    public async Task TlsAlpn01Server_HandshakeTimeout_ReleasesStalledConnectionSlot()
    {
        using AcmeChallengeRegistry registry = CreateRegistry();
        // The active slot is a short-lived observation. Keep the handshake lease long enough
        // that a loaded runner can observe it before the timeout releases the slot, while still
        // waiting on the real server timeout rather than a test-controlled cancellation.
        AcmeTlsAlpn01ServerOptions options = CreateOptions(maxConcurrent: 1, maxPerSource: 1, handshakeTimeout: TimeSpan.FromSeconds(2));
        await using AcmeTlsAlpn01Server server = new(registry, IPAddress.Loopback, options);
        await server.StartAsync();
        IPEndPoint endpoint = server.Endpoint!;

        using TcpClient stalled = await ConnectRawAsync(endpoint);
        await WaitUntilAsync(() => server.Metrics.ActiveHandshakes == 1, "stalled handshake to occupy the slot", timeoutMilliseconds: 10000);
        await WaitUntilAsync(
            () => server.Metrics.ActiveHandshakes == 0 && server.Metrics.FailedHandshakes >= 1,
            "handshake timeout to cancel the stalled connection and release the slot",
            timeoutMilliseconds: 10000);
        Assert.True(server.IsRunning);
        await AssertHandshakeSucceedsAsync(server, registry, endpoint);
        Assert.Equal(1, server.Metrics.CompletedHandshakes);
        Assert.True(server.Metrics.FailedHandshakes >= 1);
        await server.StopAsync();
    }

    [Fact]
    public async Task TlsAlpn01Server_StopAsync_CancelsStalledHandshakesAndReleasesResources()
    {
        using AcmeChallengeRegistry registry = CreateRegistry();
        AcmeTlsAlpn01ServerOptions options = CreateOptions(maxConcurrent: 2, maxPerSource: 2, handshakeTimeout: TimeSpan.FromSeconds(30));
        await using AcmeTlsAlpn01Server server = new(registry, IPAddress.Loopback, options);
        await server.StartAsync();
        IPEndPoint endpoint = server.Endpoint!;
        using TcpClient first = await ConnectRawAsync(endpoint);
        using TcpClient second = await ConnectRawAsync(endpoint);
        await WaitUntilAsync(() => server.Metrics.ActiveHandshakes == 2, "two stalled handshakes to be active");

        Stopwatch elapsed = Stopwatch.StartNew();
        await server.StopAsync().WaitAsync(TimeSpan.FromSeconds(3));
        elapsed.Stop();
        Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(3), $"StopAsync took {elapsed.Elapsed}.");
        Assert.False(server.IsRunning);
        Assert.Null(server.Endpoint);
        Assert.Equal(0, server.Metrics.ActiveHandshakes);
        Assert.True(server.Metrics.FailedHandshakes >= 2);
        await AssertClosedByPeerAsync(first);
        await AssertClosedByPeerAsync(second);
        await server.StopAsync();
    }

    [Fact]
    public async Task TlsAlpn01Server_DisposeAsync_CancelsStalledHandshakeAndStopsService()
    {
        using AcmeChallengeRegistry registry = CreateRegistry();
        AcmeTlsAlpn01ServerOptions options = CreateOptions(maxConcurrent: 1, maxPerSource: 1, handshakeTimeout: TimeSpan.FromSeconds(30));
        AcmeTlsAlpn01Server server = new(registry, IPAddress.Loopback, options);
        await server.StartAsync();
        IPEndPoint endpoint = server.Endpoint!;
        using TcpClient stalled = await ConnectRawAsync(endpoint);
        await WaitUntilAsync(() => server.Metrics.ActiveHandshakes == 1, "stalled handshake to be active");

        Stopwatch elapsed = Stopwatch.StartNew();
        await server.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        elapsed.Stop();
        Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(3), $"DisposeAsync took {elapsed.Elapsed}.");
        Assert.False(server.IsRunning);
        Assert.Null(server.Endpoint);
        Assert.Equal(0, server.Metrics.ActiveHandshakes);
        Assert.True(server.Metrics.FailedHandshakes >= 1);
        await AssertClosedByPeerAsync(stalled);
        await server.StopAsync();
    }

    [Fact]
    public async Task TlsAlpn01Server_RepeatedHandshakes_AreAllAccountedForBeforeNextConnection()
    {
        const int HandshakeCount = 64;
        using AcmeChallengeRegistry registry = CreateRegistry();
        await using AcmeTlsAlpn01Server server = new(registry, IPAddress.Loopback, CreateOptions());
        await server.StartAsync();
        IPEndPoint endpoint = server.Endpoint!;

        for (int i = 1; i <= HandshakeCount; i++)
        {
            await AssertHandshakeSucceedsAsync(server, registry, endpoint, expectedCompletedHandshakes: i);
        }

        AcmeTlsAlpn01ServerMetrics metrics = server.Metrics;
        Assert.Equal(HandshakeCount, metrics.CompletedHandshakes);
        Assert.Equal(0, metrics.ActiveHandshakes);
        Assert.Equal(0, metrics.FailedHandshakes);
        Assert.Equal(0, metrics.RejectedAtConcurrencyLimit);
        Assert.Equal(0, metrics.RejectedAtPerSourceLimit);
        Assert.Equal(HandshakeCount, metrics.AcceptedConnections);
        await server.StopAsync();
        Assert.Equal(HandshakeCount, server.Metrics.CompletedHandshakes);
        Assert.Equal(0, server.Metrics.ActiveHandshakes);
    }

    [Fact]
    public void TlsAlpn01Server_Options_RejectInvalidLimitsAndTimeouts()
    {
        using AcmeChallengeRegistry registry = CreateRegistry();
        Assert.Throws<ArgumentOutOfRangeException>(() => new AcmeTlsAlpn01Server(registry, IPAddress.Loopback, new AcmeTlsAlpn01ServerOptions { MaxConcurrentHandshakes = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AcmeTlsAlpn01Server(registry, IPAddress.Loopback, new AcmeTlsAlpn01ServerOptions { MaxConnectionsPerSource = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AcmeTlsAlpn01Server(registry, IPAddress.Loopback, new AcmeTlsAlpn01ServerOptions { HandshakeTimeout = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AcmeTlsAlpn01Server(registry, IPAddress.Loopback, new AcmeTlsAlpn01ServerOptions { InitialAcceptErrorBackoff = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AcmeTlsAlpn01Server(registry, IPAddress.Loopback, new AcmeTlsAlpn01ServerOptions { InitialAcceptErrorBackoff = TimeSpan.FromSeconds(2), MaxAcceptErrorBackoff = TimeSpan.FromSeconds(1) }));
    }

    private static AcmeChallengeRegistry CreateRegistry()
    {
        AcmeChallengeRegistry registry = new();
        _ = registry.AddTlsAlpn01("example.com", "key-auth-synthetic");
        return registry;
    }

    private static AcmeTlsAlpn01ServerOptions CreateOptions(
        int maxConcurrent = 4,
        int maxPerSource = 2,
        TimeSpan? handshakeTimeout = null,
        TimeSpan? initialBackoff = null,
        TimeSpan? maxBackoff = null) => new()
        {
            MaxConcurrentHandshakes = maxConcurrent,
            MaxConnectionsPerSource = maxPerSource,
            HandshakeTimeout = handshakeTimeout ?? TimeSpan.FromSeconds(5),
            InitialAcceptErrorBackoff = initialBackoff ?? TimeSpan.FromMilliseconds(1),
            MaxAcceptErrorBackoff = maxBackoff ?? TimeSpan.FromMilliseconds(4),
        };

    private static async Task AssertHandshakeSucceedsAsync(
        AcmeTlsAlpn01Server server,
        AcmeChallengeRegistry registry,
        IPEndPoint endpoint,
        int expectedCompletedHandshakes = 1)
    {
        Assert.True(registry.TryGetValidationCertificate("example.com", out X509Certificate2? expectedCertificate));
        using TcpClient tcp = new();
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
        await tcp.ConnectAsync(endpoint, timeout.Token);
        using SslStream ssl = new(tcp.GetStream(), leaveInnerStreamOpen: false, (_, _, _, _) => true);
        await ssl.AuthenticateAsClientAsync(
            new SslClientAuthenticationOptions
            {
                TargetHost = "example.com",
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ApplicationProtocols = [new SslApplicationProtocol("acme-tls/1")],
            },
            timeout.Token);
        Assert.Equal("acme-tls/1", ssl.NegotiatedApplicationProtocol.ToString());
        Assert.NotNull(ssl.RemoteCertificate);
        using X509Certificate2 actual = X509CertificateLoader.LoadCertificate(ssl.RemoteCertificate.GetRawCertData());
        Assert.Equal(expectedCertificate!.RawData, actual.RawData);

        // A client handshake can return as soon as it has processed the server Finished message,
        // before the server-side AuthenticateAsServerAsync continuation increments
        // CompletedHandshakes and releases its active slot. Both are server-side observations, so
        // wait for that work to finish before callers inspect or stop the listener.
        await WaitUntilAsync(
            () =>
            {
                AcmeTlsAlpn01ServerMetrics settled = server.Metrics;
                return settled.CompletedHandshakes == expectedCompletedHandshakes && settled.ActiveHandshakes == 0;
            },
            $"the server to record {expectedCompletedHandshakes} completed handshake(s) and release the active slot");
    }

    private static async Task<TcpClient> ConnectRawAsync(IPEndPoint endpoint, IPAddress? localAddress = null)
    {
        TcpClient client = localAddress is null
            ? new TcpClient(endpoint.AddressFamily)
            : new TcpClient(new IPEndPoint(localAddress, 0));
        try
        {
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            await client.ConnectAsync(endpoint, timeout.Token);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static async Task AssertClosedByPeerAsync(TcpClient client)
    {
        NetworkStream stream = client.GetStream();
        byte[] buffer = new byte[1];
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(3));
        try
        {
            int read = await stream.ReadAsync(buffer, timeout.Token);
            Assert.Equal(0, read);
        }
        catch (IOException)
        {
            // A reset from the listener is also a prompt close.
        }
        catch (SocketException)
        {
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string description, int timeoutMilliseconds = 5000)
    {
        Stopwatch elapsed = Stopwatch.StartNew();
        while (!condition())
        {
            if (elapsed.ElapsedMilliseconds >= timeoutMilliseconds)
            {
                throw new Xunit.Sdk.XunitException($"Timed out after {timeoutMilliseconds} ms waiting for {description}.");
            }

            await Task.Delay(10);
        }
    }
}
