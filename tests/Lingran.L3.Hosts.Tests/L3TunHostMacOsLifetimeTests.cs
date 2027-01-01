// privacy-scan: allow-file ip.public ip.private ip.linklocal ip.cgnat reason="Documentation address fixtures for deterministic macOS host lifetime tests; no network probing or real hosts."
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lingran.Client.Net;
using Lingran.L3;
using Lingran.L3.Hosts;
using Lingran.SplitTun;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Platform;
using Lingran.SplitTun.Routing;

namespace Lingran.L3.Hosts.Tests;

public sealed class L3TunHostMacOsLifetimeTests : IDisposable
{
    private readonly List<string> _tempDirectories = [];

    private sealed class FakeTun : ITunDevice
    {
        public string? InterfaceName => "utun4";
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

    private sealed class FakePlatform : IL3ClientTunPlatform
    {
        public int ApplyCount { get; private set; }
        public int RollbackCount { get; private set; }
        public int DisposeCount { get; private set; }
        public int RollbackFailuresRemaining { get; set; }
        public bool Applied { get; private set; }
        public Exception? ApplyFailure { get; set; }
        public ValueTask ApplyAsync(L3LeaseSnapshot lease, PlatformTunPlan plan, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ApplyCount++;
            Applied = true;
            if (ApplyFailure is not null)
                throw ApplyFailure;
            return ValueTask.CompletedTask;
        }
        public ValueTask RollbackAsync(CancellationToken cancellationToken = default)
        {
            RollbackCount++;
            if (RollbackFailuresRemaining > 0)
            {
                RollbackFailuresRemaining--;
                throw new L3TunHostException("l3.rollback_failed", "injected rollback failure");
            }
            Applied = false;
            return ValueTask.CompletedTask;
        }
        public ValueTask DisposeAsync() { DisposeCount++; return ValueTask.CompletedTask; }
    }

    public void Dispose()
    {
        foreach (string directory in _tempDirectories)
        {
            try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private static X509Certificate2 CreateTrustRoot()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=L3 host lifetime test", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private L3TunHostOptions Options(FakeTun tun, Func<L3ClientPlatformRequest, IL3ClientTunPlatform> createPlatform, X509Certificate2 root, ushort requestedMtu = 1500)
    {
        string state = Path.Combine(Path.GetTempPath(), "lingran-l3-host-unit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(state);
        _tempDirectories.Add(state);
        return new L3TunHostOptions
        {
            RemoteEndPoint = new IPEndPoint(IPAddress.Parse("198.51.100.10"), 4433),
            ServerName = "localhost",
            TrustRoots = [root],
            BearerToken = new string('A', 43),
            Capture = CaptureConfiguration.Split(IpPrefix.Parse("198.18.0.0/24")),
            StateDirectory = state,
            RequestedMtu = requestedMtu,
            LocalInterfaces = [],
            OpenTunDevice = _ => tun,
            CreatePlatform = createPlatform,
        };
    }

    private static L3LeaseSnapshot AcceptedLease()
        => new(7, L3LeaseState.Active, L3AddressFamilies.IPv4, 1380, 300,
            IPAddress.Parse("10.77.0.1"), IPAddress.IPv6Any, TimeSpan.Zero, TimeSpan.FromMinutes(5));

    [Fact]
    public async Task Start_WhenOfferMtuExceedsRequested_RejectsBeforePlatformApplyAndReleasesOwnedState()
    {
        using X509Certificate2 root = CreateTrustRoot();
        var tun = new FakeTun();
        var platform = new FakePlatform();
        L3TunHostOptions options = Options(tun, _ => platform, root, requestedMtu: 1400);
        L3LeaseSnapshot lease = AcceptedLease() with { Mtu = 1401 };

        L3TunHostException error = await Assert.ThrowsAsync<L3TunHostException>(() =>
            L3TunHost.StartAsyncForTesting(options, async (host, cancellationToken) =>
            {
                await host.ConfirmLeaseForTestingAsync(lease, cancellationToken).ConfigureAwait(false);
                return lease;
            }));

        Assert.Equal("l3.offer_mtu_invalid", error.Code);
        Assert.Equal(0, platform.ApplyCount);
        Assert.Equal(0, platform.RollbackCount);
        Assert.Equal(1, platform.DisposeCount);
        Assert.Equal(1, tun.DisposeCount);
        Assert.False(platform.Applied);
    }

    [Fact]
    public async Task Start_WhenApplyCompensationKeepsFailing_RetainsTunAndPlatformUntilRollbackCompletes()
    {
        using X509Certificate2 root = CreateTrustRoot();
        var tun = new FakeTun();
        var platform = new FakePlatform
        {
            RollbackFailuresRemaining = 10,
            ApplyFailure = new L3TunHostException("l3.rollback_failed", "injected failed compensation"),
        };
        L3TunHostOptions options = Options(tun, _ => platform, root);
        L3LeaseSnapshot lease = AcceptedLease();

        L3TunHostStartException error = await Assert.ThrowsAsync<L3TunHostStartException>(() =>
            L3TunHost.StartAsyncForTesting(options, async (host, cancellationToken) =>
            {
                await host.ConfirmLeaseForTestingAsync(lease, cancellationToken).ConfigureAwait(false);
                return lease;
            }));

        Assert.Equal("l3.rollback_failed", error.Code);
        L3TunHost retained = error.RetainedHost;
        Assert.Equal(L3TunHostState.Faulted, retained.State);
        Assert.Equal("l3.rollback_failed", retained.LastErrorCode);
        Assert.True(retained.PlatformApplied);
        Assert.Equal(1, platform.ApplyCount);
        Assert.Equal(2, platform.RollbackCount);
        Assert.True(platform.Applied);
        Assert.Equal(0, platform.DisposeCount);
        Assert.Equal(0, tun.DisposeCount);
        Assert.False(tun.Disposed);

        platform.RollbackFailuresRemaining = 0;
        await retained.StopAsync();
        Assert.False(platform.Applied);
        Assert.Equal(1, platform.DisposeCount);
        Assert.Equal(1, tun.DisposeCount);
        Assert.Equal(L3TunHostState.Stopped, retained.State);
        Assert.False(retained.PlatformApplied);
    }

    [Fact]
    public async Task Start_WhenRollbackRetrySucceeds_DisposesTunOnlyAfterCompensationCompletes()
    {
        using X509Certificate2 root = CreateTrustRoot();
        var tun = new FakeTun();
        var platform = new FakePlatform
        {
            RollbackFailuresRemaining = 1,
            ApplyFailure = new L3TunHostException("l3.rollback_failed", "injected failed compensation"),
        };
        L3TunHostOptions options = Options(tun, _ => platform, root);
        L3LeaseSnapshot lease = AcceptedLease();

        L3TunHostException error = await Assert.ThrowsAsync<L3TunHostException>(() =>
            L3TunHost.StartAsyncForTesting(options, async (host, cancellationToken) =>
            {
                await host.ConfirmLeaseForTestingAsync(lease, cancellationToken).ConfigureAwait(false);
                return lease;
            }));

        Assert.Equal("l3.rollback_failed", error.Code);
        Assert.Equal(1, platform.ApplyCount);
        Assert.Equal(2, platform.RollbackCount);
        Assert.False(platform.Applied);
        Assert.Equal(1, platform.DisposeCount);
        Assert.Equal(1, tun.DisposeCount);
        Assert.True(tun.Disposed);
    }

    [Fact]
    public async Task Start_WhenApplyFailedAfterItsOwnCompensation_StillAttemptsPlatformRollbackBeforeDisposingTun()
    {
        using X509Certificate2 root = CreateTrustRoot();
        var tun = new FakeTun();
        var platform = new FakePlatform
        {
            ApplyFailure = new L3TunHostException("l3.platform_apply_failed", "injected apply failure after internal compensation"),
        };
        L3TunHostOptions options = Options(tun, _ => platform, root);
        L3LeaseSnapshot lease = AcceptedLease();

        L3TunHostException error = await Assert.ThrowsAsync<L3TunHostException>(() =>
            L3TunHost.StartAsyncForTesting(options, async (host, cancellationToken) =>
            {
                await host.ConfirmLeaseForTestingAsync(lease, cancellationToken).ConfigureAwait(false);
                return lease;
            }));

        Assert.Equal("l3.platform_apply_failed", error.Code);
        Assert.Equal(1, platform.ApplyCount);
        Assert.Equal(1, platform.RollbackCount);
        Assert.False(platform.Applied);
        Assert.Equal(1, platform.DisposeCount);
        Assert.Equal(1, tun.DisposeCount);
        Assert.True(tun.Disposed);
    }

    [Fact]
    public async Task Start_WithMacPlatform_WhenApplyCompensationFailsOnce_RetriesSamePlatformThenDisposesTun()
    {
        using X509Certificate2 root = CreateTrustRoot();
        var system = new FakeMacOsSystem();
        string baseline = system.RouteSnapshotKey();
        var tun = new FakeTun();
        MacOsL3ClientTunPlatform? created = null;
        L3TunHostOptions options = Options(tun, request =>
        {
            Assert.Equal("utun4", request.InterfaceName);
            created = MacOsL3ClientTunPlatform.CreateForTesting(
                request, system, FakeMacOsSystem.RoutePath, FakeMacOsSystem.IfconfigPath, FakeMacOsSystem.NetstatPath);
            return created;
        }, root);
        int failedCompensation = 0;
        system.Interceptor = (executable, arguments) =>
        {
            if (executable != FakeMacOsSystem.RoutePath) return null;
            if (arguments.Contains("add") && arguments.Contains("198.18.0.0/24"))
                return new L3CommandResult(1, string.Empty, "injected apply failure");
            if (arguments.Contains("delete") && Interlocked.Exchange(ref failedCompensation, 1) == 0)
                return new L3CommandResult(1, string.Empty, "injected first compensation failure");
            return null;
        };
        L3LeaseSnapshot lease = AcceptedLease();

        L3TunHostException error = await Assert.ThrowsAsync<L3TunHostException>(() =>
            L3TunHost.StartAsyncForTesting(options, async (host, cancellationToken) =>
            {
                await host.ConfirmLeaseForTestingAsync(lease, cancellationToken).ConfigureAwait(false);
                return lease;
            }));

        Assert.Equal("l3.rollback_failed", error.Code);
        Assert.NotNull(created);
        Assert.Equal(1, Volatile.Read(ref failedCompensation));
        Assert.Equal(baseline, system.RouteSnapshotKey());
        Assert.Empty(system.Interfaces[FakeMacOsSystem.Iface].Addresses);
        Assert.Equal(1500, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
        Assert.Equal(1, tun.DisposeCount);
        string journalFile = Assert.Single(Directory.GetFiles(Path.Combine(options.StateDirectory, "journals"), "*.json"));
        Assert.Contains("\"Status\":\"RolledBack\"", await File.ReadAllTextAsync(journalFile));
    }

    [Fact]
    public async Task Start_WithMacPlatform_WhenCompensationKeepsFailing_RetainsTunAndPlatform_ThenSamePlatformRetryRestores()
    {
        using X509Certificate2 root = CreateTrustRoot();
        var system = new FakeMacOsSystem();
        string baseline = system.RouteSnapshotKey();
        var tun = new FakeTun();
        MacOsL3ClientTunPlatform? created = null;
        L3TunHostOptions options = Options(tun, request =>
        {
            Assert.Equal("utun4", request.InterfaceName);
            created = MacOsL3ClientTunPlatform.CreateForTesting(
                request, system, FakeMacOsSystem.RoutePath, FakeMacOsSystem.IfconfigPath, FakeMacOsSystem.NetstatPath);
            return created;
        }, root);
        system.Interceptor = (executable, arguments) =>
        {
            if (executable != FakeMacOsSystem.RoutePath) return null;
            if (arguments.Contains("add") && arguments.Contains("198.18.0.0/24"))
                return new L3CommandResult(1, string.Empty, "injected apply failure");
            if (arguments.Contains("delete"))
                return new L3CommandResult(1, string.Empty, "injected persistent compensation failure");
            return null;
        };
        L3LeaseSnapshot lease = AcceptedLease();

        L3TunHostStartException error = await Assert.ThrowsAsync<L3TunHostStartException>(() =>
            L3TunHost.StartAsyncForTesting(options, async (host, cancellationToken) =>
            {
                await host.ConfirmLeaseForTestingAsync(lease, cancellationToken).ConfigureAwait(false);
                return lease;
            }));

        Assert.Equal("l3.rollback_failed", error.Code);
        L3TunHost retained = error.RetainedHost;
        Assert.Equal(L3TunHostState.Faulted, retained.State);
        Assert.Equal("l3.rollback_failed", retained.LastErrorCode);
        Assert.True(retained.PlatformApplied);
        Assert.NotNull(created);
        Assert.NotEqual(baseline, system.RouteSnapshotKey());
        Assert.NotEmpty(system.Interfaces[FakeMacOsSystem.Iface].Addresses);
        Assert.Equal(0, tun.DisposeCount);
        string journalFile = Assert.Single(Directory.GetFiles(Path.Combine(options.StateDirectory, "journals"), "*.json"));
        Assert.Contains("\"Status\":\"RollbackFailed\"", await File.ReadAllTextAsync(journalFile));

        // The failed start surfaces the retained host. With the OS failure cleared, StopAsync retries rollback
        // on the same platform instance and only then disposes the TUN/platform.
        system.Interceptor = null;
        await retained.StopAsync();
        Assert.Equal(L3TunHostState.Stopped, retained.State);
        Assert.False(retained.PlatformApplied);
        Assert.Equal(baseline, system.RouteSnapshotKey());
        Assert.Empty(system.Interfaces[FakeMacOsSystem.Iface].Addresses);
        Assert.Equal(1500, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
        Assert.Equal(1, tun.DisposeCount);
        Assert.Contains("\"Status\":\"RolledBack\"", await File.ReadAllTextAsync(journalFile));
        await retained.DisposeAsync();
        Assert.Equal(1, tun.DisposeCount);
    }
}
