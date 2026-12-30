using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.SplitTun;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Platform;

namespace TsubasaSharp.L3.Hosts.Tests;

public sealed class L3TunHostFailedStartTests
{
    private sealed class StubTun : ITunDevice
    {
        public string? InterfaceName => "tsl3c0";
        public int DisposeCount { get; private set; }
        public bool Disposed => DisposeCount != 0;
        public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            return 0;
        }
        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public ValueTask DisposeAsync() { DisposeCount++; return ValueTask.CompletedTask; }
    }

    private sealed class FlakyPlatform : IL3ClientTunPlatform
    {
        public int ApplyCount { get; private set; }
        public int RollbackCount { get; private set; }
        public int DisposeCount { get; private set; }
        public bool ApplyFails { get; set; } = true;
        public int RollbackFailuresRemaining { get; set; }
        public int DisposeFailuresRemaining { get; set; }
        public ValueTask ApplyAsync(L3LeaseSnapshot lease, PlatformTunPlan plan, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ApplyCount++;
            return ApplyFails ? ValueTask.FromException(new IOException("injected partial apply failure")) : ValueTask.CompletedTask;
        }
        public ValueTask RollbackAsync(CancellationToken cancellationToken = default)
        {
            RollbackCount++;
            if (RollbackFailuresRemaining > 0)
            {
                RollbackFailuresRemaining--;
                return ValueTask.FromException(new IOException("injected rollback failure"));
            }
            return ValueTask.CompletedTask;
        }
        public ValueTask DisposeAsync()
        {
            DisposeCount++;
            if (DisposeFailuresRemaining > 0)
            {
                DisposeFailuresRemaining--;
                return ValueTask.FromException(new IOException("injected platform dispose failure"));
            }
            return ValueTask.CompletedTask;
        }
    }

    private static L3LeaseSnapshot Lease() => new(
        LeaseId: 1,
        L3LeaseState.Reserved,
        L3AddressFamilies.All,
        L3Protocol.DefaultMtu,
        60,
        // privacy-scan: allow-next-line ip.cgnat reason="synthetic shared-address L3 lease fixture for failed-start rollback test; not an endpoint"
        IPAddress.Parse("100.64.0.2"),
        IPAddress.Parse("fd00::2"),
        TimeSpan.Zero,
        TimeSpan.FromSeconds(60));

    private static L3TunHostOptions Options(FlakyPlatform platform, StubTun tun)
    {
        using RSA rsa = RSA.Create(2048);
        using X509Certificate2 root = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
        return new L3TunHostOptions
        {
            RemoteEndPoint = new IPEndPoint(IPAddress.Parse("203.0.113.10"), 4433),
            ServerName = "localhost",
            TrustRoots = [root],
            BearerToken = new string('A', 43),
            Capture = CaptureConfiguration.FullTunnel,
            StateDirectory = Path.Combine(Path.GetTempPath(), "tsl3-host-retain-" + Guid.NewGuid().ToString("N")),
            LocalInterfaces = [new LocalInterface(IPAddress.Parse("198.51.100.10"), 24)],
            OpenTunDevice = _ => tun,
            CreatePlatform = _ => platform,
        };
    }

    [Fact]
    public async Task Failed_start_surfaces_retained_host_when_rollback_fails_twice_and_stop_can_retry()
    {
        var tun = new StubTun();
        var platform = new FlakyPlatform { RollbackFailuresRemaining = 2 };
        L3TunHostOptions options = Options(platform, tun);

        L3TunHostStartException startFailure = await Assert.ThrowsAsync<L3TunHostStartException>(() =>
            L3TunHost.StartAsyncForTesting(options, async (host, cancellationToken) =>
            {
                L3LeaseSnapshot lease = Lease();
                await host.ConfirmLeaseForTestingAsync(lease, cancellationToken);
                return lease;
            }));

        Assert.Equal("l3.rollback_failed", startFailure.Code);
        L3TunHost retained = startFailure.RetainedHost;
        Assert.Same(retained, startFailure.RetainedHost);
        Assert.Equal(L3TunHostState.Faulted, retained.State);
        Assert.Equal("l3.rollback_failed", retained.LastErrorCode);
        Assert.True(retained.PlatformApplied);
        Assert.Equal(1, platform.ApplyCount);
        Assert.Equal(2, platform.RollbackCount);
        Assert.Equal(0, platform.DisposeCount);
        Assert.False(tun.Disposed);
        Assert.IsType<AggregateException>(startFailure.InnerException);

        platform.RollbackFailuresRemaining = 1;
        L3TunHostException retryFailure = await Assert.ThrowsAsync<L3TunHostException>(() => retained.StopAsync().AsTask());
        Assert.Equal("l3.rollback_failed", retryFailure.Code);
        Assert.Equal(3, platform.RollbackCount);
        Assert.Equal(L3TunHostState.Faulted, retained.State);
        Assert.True(retained.PlatformApplied);
        Assert.Equal(0, platform.DisposeCount);
        Assert.False(tun.Disposed);

        await retained.StopAsync();
        Assert.Equal(4, platform.RollbackCount);
        Assert.Equal(1, platform.DisposeCount);
        Assert.Equal(1, tun.DisposeCount);
        Assert.Equal(L3TunHostState.Stopped, retained.State);
        Assert.False(retained.PlatformApplied);
        await retained.DisposeAsync();
        Assert.Equal(1, platform.DisposeCount);
        Assert.Equal(1, tun.DisposeCount);
    }

    [Fact]
    public async Task Failed_start_disposes_resources_and_rethrows_when_cleanup_rollback_retry_succeeds()
    {
        var tun = new StubTun();
        var platform = new FlakyPlatform { RollbackFailuresRemaining = 1 };
        L3TunHostOptions options = Options(platform, tun);

        L3TunHostException startFailure = await Assert.ThrowsAsync<L3TunHostException>(() =>
            L3TunHost.StartAsyncForTesting(options, async (host, cancellationToken) =>
            {
                L3LeaseSnapshot lease = Lease();
                await host.ConfirmLeaseForTestingAsync(lease, cancellationToken);
                return lease;
            }));

        Assert.IsNotType<L3TunHostStartException>(startFailure);
        Assert.Equal("l3.rollback_failed", startFailure.Code);
        Assert.Equal(2, platform.RollbackCount);
        Assert.Equal(1, platform.DisposeCount);
        Assert.True(tun.Disposed);
    }

    [Fact]
    public async Task Failed_start_surfaces_retained_host_on_dispose_failure_and_stop_can_retry_disposal()
    {
        var tun = new StubTun();
        var platform = new FlakyPlatform { RollbackFailuresRemaining = 0, DisposeFailuresRemaining = 1 };
        L3TunHostOptions options = Options(platform, tun);

        L3TunHostStartException startFailure = await Assert.ThrowsAsync<L3TunHostStartException>(() =>
            L3TunHost.StartAsyncForTesting(options, async (host, cancellationToken) =>
            {
                L3LeaseSnapshot lease = Lease();
                await host.ConfirmLeaseForTestingAsync(lease, cancellationToken);
                return lease;
            }));

        Assert.Equal("l3.start_cleanup_failed", startFailure.Code);
        L3TunHost retained = startFailure.RetainedHost;
        Assert.Equal(L3TunHostState.Faulted, retained.State);
        Assert.Equal("l3.start_cleanup_failed", retained.LastErrorCode);
        Assert.False(retained.PlatformApplied);
        Assert.Equal(1, platform.DisposeCount);
        Assert.False(tun.Disposed);

        await retained.StopAsync();
        Assert.Equal(2, platform.DisposeCount);
        Assert.True(tun.Disposed);
        Assert.Equal(L3TunHostState.Stopped, retained.State);
    }
}
