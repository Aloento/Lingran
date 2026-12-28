using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Dns.Host.Tests;

public sealed class DnsHostLifecycleTests
{
    [Fact]
    public async Task StartBindsBothStubs_SecondStartRejected_DisposeReleasesPorts()
    {
        await using var upstream = new LocalUdpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.10", 45)));
        DnsConfig config = HostConfig.One(HostConfig.Udp(upstream.Port));
        DnsHostCreateResult created = DnsHost.Create(config, new DnsHostOptions
        {
            Port = 0,
            EnableTcp = true,
            AllowedClients = [IpPrefix.Parse("127.0.0.0/8")],
        });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;

        Assert.Equal(DnsHostState.Created, host.GetStatus().State);
        Assert.Null(host.UdpEndPoint);
        Assert.Null(host.TcpEndPoint);

        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);
        Assert.NotNull(started.UdpEndPoint);
        Assert.NotNull(started.TcpEndPoint);
        Assert.Equal(host.UdpEndPoint, started.UdpEndPoint);
        Assert.Equal(host.TcpEndPoint, started.TcpEndPoint);
        Assert.True(IPAddress.IsLoopback(started.UdpEndPoint!.Address));
        Assert.True(IPAddress.IsLoopback(started.TcpEndPoint!.Address));
        Assert.True(started.UdpEndPoint.Port > 0);
        Assert.True(started.TcpEndPoint.Port > 0);
        Assert.Equal(DnsHostState.Running, host.GetStatus().State);
        DnsHostPoolStatus pool = Assert.Single(host.GetStatus().Pools);
        Assert.Equal("pool", pool.PoolId);
        Assert.Equal([DnsUpstreamKind.Udp], pool.UpstreamKinds);
        Assert.Equal(1, pool.UpstreamCount);
        Assert.Equal(1, pool.ActiveUpstreamCount);
        Assert.Null(host.GetStatus().LastError);

        var udpReply = await HostStub.UdpQueryAsync(started.UdpEndPoint, TestDns.Query("one.lifecycle.test.invalid", id: 0x1111));
        Assert.Equal((ushort)0x1111, udpReply.Response.Id);
        Assert.True(udpReply.Response.IsResponse);
        Assert.Equal(DnsRcode.NoError, udpReply.Response.Rcode);
        Assert.Equal(IPAddress.Parse("203.0.113.10"), HostReply.Address(udpReply.Response));
        Assert.Equal(45u, Assert.Single(udpReply.Response.Answers).Ttl);

        var tcpReply = await HostStub.TcpQueryAsync(started.TcpEndPoint, TestDns.Query("two.lifecycle.test.invalid", id: 0x1112));
        Assert.Equal((ushort)0x1112, tcpReply.Response.Id);
        Assert.Equal(DnsRcode.NoError, tcpReply.Response.Rcode);
        Assert.Equal(IPAddress.Parse("203.0.113.10"), HostReply.Address(tcpReply.Response));
        Assert.Equal(45u, Assert.Single(tcpReply.Response.Answers).Ttl);
        Assert.Equal(2, upstream.QueryCount);
        Assert.Empty(upstream.ServerErrors);

        DnsHostStartResult second = await host.StartAsync();
        Assert.False(second.Succeeded);
        Assert.Equal(DnsHostErrorCodes.AlreadyStarted, second.Error?.Code);
        Assert.Equal(started.UdpEndPoint, second.UdpEndPoint);
        Assert.Equal(started.TcpEndPoint, second.TcpEndPoint);
        Assert.Equal(DnsHostState.Running, host.GetStatus().State);

        IPEndPoint udpEndpoint = started.UdpEndPoint;
        IPEndPoint tcpEndpoint = started.TcpEndPoint;
        await host.DisposeAsync();
        Assert.Equal(DnsHostState.Stopped, host.GetStatus().State);
        Assert.Null(host.UdpEndPoint);
        Assert.Null(host.TcpEndPoint);
        Assert.Null(host.GetStatus().UdpEndPoint);
        Assert.Null(host.GetStatus().TcpEndPoint);

        using (var reboundUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, udpEndpoint.Port)))
        {
            Assert.Equal(udpEndpoint.Port, ((IPEndPoint)reboundUdp.Client.LocalEndPoint!).Port);
        }
        var reboundTcp = new TcpListener(IPAddress.Loopback, tcpEndpoint.Port);
        reboundTcp.Start();
        reboundTcp.Stop();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => host.StartAsync());
        await host.DisposeAsync();
    }

    [Fact]
    public async Task PreCancelledStart_DoesNotBind_AndCanBeRetried()
    {
        await using var upstream = new LocalUdpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.11", 30)));
        await using DnsHost host = DnsHost.Create(HostConfig.One(HostConfig.Udp(upstream.Port))).Host!;
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => host.StartAsync(cancelled.Token));
        DnsHostStatus status = host.GetStatus();
        Assert.Equal(DnsHostState.Created, status.State);
        Assert.Null(status.UdpEndPoint);
        Assert.Null(host.UdpEndPoint);
        Assert.Equal(0, upstream.QueryCount);

        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);
        var reply = await HostStub.UdpQueryAsync(started.UdpEndPoint!, TestDns.Query("retry.test.invalid"));
        Assert.Equal(DnsRcode.NoError, reply.Response.Rcode);
        Assert.Equal(1, upstream.QueryCount);
    }

    [Fact]
    public async Task InvalidOptions_ReturnTypedErrors_AndNeverBindTheListenPort()
    {
        await using var upstream = new LocalUdpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.12")));
        DnsConfig config = HostConfig.One(HostConfig.Udp(upstream.Port));
        int port = LoopbackPort.GetUnusedDualLoopbackPort();

        AssertRejected(DnsHost.Create(config, new DnsHostOptions { Port = port, EnableUdp = false, EnableTcp = false }), DnsHostErrorCodes.InvalidOptions);
        AssertRejected(DnsHost.Create(config, new DnsHostOptions { Port = port, MaxUdpResponseBytes = 511 }), DnsHostErrorCodes.InvalidOptions);
        AssertRejected(DnsHost.Create(config, new DnsHostOptions { Port = port, QueryTimeout = TimeSpan.Zero }), DnsHostErrorCodes.InvalidOptions);
        AssertRejected(DnsHost.Create(config, new DnsHostOptions
        {
            Port = port,
            PoolOptions = new Dictionary<string, DnsHostPoolOptions> { ["missing"] = new() },
        }), DnsHostErrorCodes.InvalidOptions);
        AssertRejected(DnsHost.Create(config, new DnsHostOptions
        {
            Port = port,
            PoolOptions = new Dictionary<string, DnsHostPoolOptions> { ["pool"] = new() { FailureThreshold = 0 } },
        }), DnsHostErrorCodes.InvalidOptions);
        AssertRejected(DnsHost.Create(config, new DnsHostOptions { Port = port, ListenAddress = IPAddress.Parse("192.0.2.10") }), DnsHostErrorCodes.InvalidOptions);
        AssertRejected(DnsHost.Create(config, new DnsHostOptions { Port = port, TrustRoots = new X509Certificate2Collection() }), DnsHostErrorCodes.InvalidOptions);
        AssertRejected(DnsHost.Create(config, new DnsHostOptions
        {
            Port = port,
            BootstrapAddresses = new Dictionary<string, IReadOnlyList<IPAddress>> { ["unused.test.invalid"] = [IPAddress.Any] },
        }), DnsHostErrorCodes.InvalidOptions);
        AssertRejected(DnsHost.Create(config, new DnsHostOptions
        {
            Port = port,
            Routing = new DnsHostRoutingOptions
            {
                Routes = [new DnsPoolRouteRule(DnsDomainMatchKind.ExactDomain, "route.test.invalid", "missing")],
            },
        }), DnsHostErrorCodes.InvalidRouting);

        using (var probeUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port)))
        {
            var probeTcp = new TcpListener(IPAddress.Loopback, port);
            probeTcp.Start();
            probeTcp.Stop();
        }
        Assert.Equal(0, upstream.QueryCount);
    }

    [Fact]
    public async Task SystemModeIsTypedUnsupported_AndDoHBootstrapMustBeExplicit()
    {
        int port = LoopbackPort.GetUnusedDualLoopbackPort();
        AssertRejected(DnsHost.Create(HostConfig.System(), new DnsHostOptions { Port = port }), DnsHostErrorCodes.SystemModeUnsupported);

        DnsConfig doh = HostConfig.One(HostConfig.Doh("https://doh.test.invalid:443/dns-query"));
        var trustRoots = new X509Certificate2Collection(TlsTestMaterial.Instance.TrustedRoot);
        AssertRejected(DnsHost.Create(doh, new DnsHostOptions { Port = port, TrustRoots = trustRoots }), DnsHostErrorCodes.BootstrapRequired);

        DnsHostCreateResult created = DnsHost.Create(doh, new DnsHostOptions
        {
            Port = port,
            TrustRoots = new X509Certificate2Collection(TlsTestMaterial.Instance.TrustedRoot),
            BootstrapAddresses = new Dictionary<string, IReadOnlyList<IPAddress>> { ["doh.test.invalid"] = [IPAddress.Loopback] },
        });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using (DnsHost host = created.Host!)
        {
            Assert.Equal(DnsHostState.Created, host.GetStatus().State);
            Assert.Null(host.UdpEndPoint);
        }

        using (var probeUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port)))
        {
            var probeTcp = new TcpListener(IPAddress.Loopback, port);
            probeTcp.Start();
            probeTcp.Stop();
        }
    }

    [Fact]
    public async Task EmptyAllowedClients_AdmitsNobody_AndStillStarts()
    {
        await using var upstream = new LocalUdpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.13")));
        DnsHostCreateResult created = DnsHost.Create(HostConfig.One(HostConfig.Udp(upstream.Port)), new DnsHostOptions { AllowedClients = [] });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);

        using var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            HostStub.UdpQueryAsync(started.UdpEndPoint!, TestDns.Query("denied.test.invalid"), timeout.Token));
        Assert.Equal(0, upstream.QueryCount);
        Assert.Equal(DnsHostState.Running, host.GetStatus().State);
        await host.DisposeAsync();
    }

    [Fact]
    public async Task BindFailure_IsFaulted_NotRestartable_ThenDisposeStops()
    {
        await using var upstream = new LocalUdpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.14")));
        var blocker = new TcpListener(IPAddress.Loopback, 0);
        blocker.Start();
        try
        {
            int port = ((IPEndPoint)blocker.LocalEndpoint).Port;
            DnsHostCreateResult created = DnsHost.Create(HostConfig.One(HostConfig.Udp(upstream.Port)), new DnsHostOptions
            {
                Port = port,
                EnableUdp = false,
                EnableTcp = true,
                AllowedClients = [IpPrefix.Parse("127.0.0.0/8")],
            });
            Assert.True(created.Succeeded, created.Error?.Message);
            await using DnsHost host = created.Host!;

            DnsHostStartResult result = await host.StartAsync();
            Assert.False(result.Succeeded);
            Assert.Equal(DnsHostErrorCodes.BindFailed, result.Error?.Code);
            Assert.Null(result.UdpEndPoint);
            Assert.Null(result.TcpEndPoint);
            Assert.Equal(DnsHostState.Faulted, host.GetStatus().State);
            Assert.Equal(DnsHostErrorCodes.BindFailed, host.GetStatus().LastError?.Code);
            Assert.Null(host.TcpEndPoint);

            DnsHostStartResult again = await host.StartAsync();
            Assert.False(again.Succeeded);
            Assert.Equal(DnsHostErrorCodes.NotStartable, again.Error?.Code);
            Assert.Null(again.TcpEndPoint);
            await host.DisposeAsync();
            Assert.Equal(DnsHostState.Stopped, host.GetStatus().State);
        }
        finally
        {
            blocker.Stop();
        }
    }

    [Fact]
    public void InvalidFakeIpOptions_AreTypedBeforeBinding()
    {
        using var upstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int upstreamPort = ((IPEndPoint)upstream.Client.LocalEndPoint!).Port;
        DnsConfig enabled = HostConfig.One(HostConfig.Udp(upstreamPort), fakeIpEnabled: true, fakeIpPrefixes: ["198.18.0.0/15"]);
        var validFakeIp = new DnsHostFakeIpOptions
        {
            SessionId = "session-a",
            Rules = [new FakeIpDomainRule(DnsDomainMatchKind.ExactDomain, "fake.test.invalid")],
        };

        AssertRejected(DnsHost.Create(enabled), DnsHostErrorCodes.FakeIpOptionsRequired);
        AssertRejected(DnsHost.Create(enabled, new DnsHostOptions { FakeIp = new DnsHostFakeIpOptions { SessionId = "session-a" } }), DnsHostErrorCodes.FakeIpRulesRequired);
        AssertRejected(DnsHost.Create(enabled, new DnsHostOptions
        {
            FakeIp = new DnsHostFakeIpOptions { SessionId = " ", Rules = validFakeIp.Rules },
        }), DnsHostErrorCodes.InvalidFakeIpOptions);
        AssertRejected(DnsHost.Create(enabled, new DnsHostOptions
        {
            FakeIp = new DnsHostFakeIpOptions
            {
                SessionId = "session-a",
                Rules = [new FakeIpDomainRule(DnsDomainMatchKind.ExactDomain, "not a valid domain")],
            },
        }), DnsHostErrorCodes.InvalidFakeIpRules);
        AssertRejected(DnsHost.Create(enabled, new DnsHostOptions
        {
            FakeIp = new DnsHostFakeIpOptions { SessionId = "session-a", Rules = validFakeIp.Rules, LeaseTtl = TimeSpan.Zero },
        }), DnsHostErrorCodes.InvalidFakeIpOptions);

        DnsConfig disabled = HostConfig.One(HostConfig.Udp(upstreamPort));
        AssertRejected(DnsHost.Create(disabled, new DnsHostOptions { FakeIp = validFakeIp }), DnsHostErrorCodes.FakeIpOptionsNotAllowed);

        DnsConfig protectedPrefix = HostConfig.One(HostConfig.Udp(upstreamPort), fakeIpEnabled: true, fakeIpPrefixes: ["10.0.0.0/8"]);
        AssertRejected(DnsHost.Create(protectedPrefix, new DnsHostOptions { FakeIp = validFakeIp }), DnsHostErrorCodes.InvalidDnsConfig);

        DnsConfig multipleV4 = HostConfig.One(HostConfig.Udp(upstreamPort), fakeIpEnabled: true, fakeIpPrefixes: ["198.18.0.0/16", "198.19.0.0/16"]);
        AssertRejected(DnsHost.Create(multipleV4, new DnsHostOptions { FakeIp = validFakeIp }), DnsHostErrorCodes.UnsupportedFakeIpPrefixes);
    }

    [Fact]
    public async Task Dispose_CancelsInFlightResolution_AndDrainsBeforeClosing()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var upstream = new LocalUdpDnsServer(async (query, ct) =>
        {
            entered.TrySetResult();
            await release.Task.WaitAsync(ct);
            return TestDns.AnswerA(query, "203.0.113.99");
        });
        DnsHostCreateResult created = DnsHost.Create(HostConfig.One(HostConfig.Udp(upstream.Port)));
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);
        using var queryTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task<(DnsMessage Response, byte[] Wire)> inFlight =
            HostStub.UdpQueryAsync(started.UdpEndPoint!, TestDns.Query("inflight.test.invalid"), queryTimeout.Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        await host.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(DnsHostState.Stopped, host.GetStatus().State);
        Assert.Equal(0, Assert.Single(host.GetStatus().Pools).ActiveQueries);
        Assert.Null(host.UdpEndPoint);
        Assert.Equal(DnsHostState.Stopped, host.GetStatus().State);
        queryTimeout.Cancel();
        try
        {
            var reply = await inFlight;
            Assert.Equal(DnsRcode.ServerFailure, reply.Response.Rcode);
        }
        catch (OperationCanceledException)
        {
            // The listener can close before it sends a cancellation-derived SERVFAIL.
        }
        release.TrySetResult();
        await Task.Delay(50);
    }

    private static void AssertRejected(DnsHostCreateResult result, string code)
    {
        Assert.False(result.Succeeded);
        Assert.Null(result.Host);
        Assert.NotNull(result.Error);
        Assert.Equal(code, result.Error!.Code);
        Assert.False(string.IsNullOrWhiteSpace(result.Error.Message));
    }
}
