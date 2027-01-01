using Lingran.Auth;
using Lingran.Config;
using Meziantou.Framework.MsQuic;

namespace Lingran.QuicStreams.Tests;

public sealed class BbrInflightGuardTests
{
    private static MsQuicNetworkStatistics Network(long bandwidthBytesPerSecond, long postedBytes = 0, TimeSpan? smoothedRtt = null) => new()
    {
        BandwidthBytesPerSecond = bandwidthBytesPerSecond,
        PostedBytes = postedBytes,
        SmoothedRoundTripTime = smoothedRtt ?? TimeSpan.FromMilliseconds(120),
    };

    private static MsQuicConnectionStatistics Statistics(TimeSpan minRtt) => new()
    {
        MinRoundTripTime = minRtt,
        SmoothedRoundTripTime = minRtt,
    };

    private static BbrInflightGuard CreateGuard(
        Func<MsQuicNetworkStatistics> network,
        Func<MsQuicConnectionStatistics>? statistics = null,
        double gain = 1.5,
        long minimumBytes = QuicStreamProtocol.BbrInflightGuardMinimumBytes,
        long maximumBytes = QuicStreamProtocol.BbrInflightGuardMaximumBytes,
        long activationBdpBytes = QuicStreamProtocol.BbrInflightGuardActivationBdpBytes) =>
        new(network, statistics ?? (() => Statistics(TimeSpan.FromMilliseconds(120))), gain, minimumBytes, maximumBytes,
            activationBdpBytes, TimeSpan.FromMinutes(10), TimeSpan.FromMinutes(10));

    [Fact]
    public void Target_uses_bandwidth_times_minimum_rtt_and_clamps_to_bounds()
    {
        const long minimum = 256 * 1024;
        const long maximum = 256L * 1024 * 1024;
        Assert.Equal(2_250_000, BbrInflightGuard.ComputeTargetBytes(12_500_000, TimeSpan.FromMilliseconds(120), 1.5, minimum, maximum));
        Assert.Equal(minimum, BbrInflightGuard.ComputeTargetBytes(100_000, TimeSpan.FromMilliseconds(1), 1.0, minimum, maximum));
        Assert.Equal(maximum, BbrInflightGuard.ComputeTargetBytes(100_000_000, TimeSpan.FromSeconds(10), 2.0, minimum, maximum));
        Assert.Equal(maximum, BbrInflightGuard.ComputeTargetBytes(0, TimeSpan.FromMilliseconds(120), 1.5, minimum, maximum));
        Assert.Equal(maximum, BbrInflightGuard.ComputeTargetBytes(-1, TimeSpan.FromMilliseconds(120), 1.5, minimum, maximum));
        Assert.Equal(maximum, BbrInflightGuard.ComputeTargetBytes(12_500_000, TimeSpan.Zero, 1.5, minimum, maximum));
        Assert.Equal(maximum, BbrInflightGuard.ComputeTargetBytes(12_500_000, TimeSpan.FromMilliseconds(-1), 1.5, minimum, maximum));
    }

    [Fact]
    public void Activation_requires_the_estimated_bdp_to_reach_the_threshold()
    {
        const long activation = 512 * 1024;
        Assert.False(BbrInflightGuard.ShouldThrottle(12_500_000, TimeSpan.FromMilliseconds(20), activation));
        Assert.True(BbrInflightGuard.ShouldThrottle(12_500_000, TimeSpan.FromMilliseconds(120), activation));
        Assert.True(BbrInflightGuard.ShouldThrottle(1_000_000, TimeSpan.FromSeconds(0.524288), activation));
        Assert.False(BbrInflightGuard.ShouldThrottle(1_000_000, TimeSpan.FromMilliseconds(524.287), activation));
        Assert.False(BbrInflightGuard.ShouldThrottle(0, TimeSpan.FromMilliseconds(120), activation));
        Assert.False(BbrInflightGuard.ShouldThrottle(12_500_000, TimeSpan.Zero, activation));
    }

    [Fact]
    public async Task Guard_fails_open_when_the_native_estimate_is_unavailable()
    {
        foreach (Func<MsQuicNetworkStatistics> unavailable in new Func<MsQuicNetworkStatistics>[]
        {
            () => throw new ObjectDisposedException("connection"),
            () => throw new InvalidOperationException("estimate not available"),
        })
        {
            var guard = CreateGuard(unavailable);
            ValueTask<BbrInflightGuard.Lease> pending = guard.AcquireAsync(64 * 1024, CancellationToken.None);
            Assert.True(pending.IsCompletedSuccessfully);
            BbrInflightGuard.Lease lease = await pending;
            lease.Commit();
            lease.Dispose();
        }
    }

    [Fact]
    public async Task Guard_does_not_throttle_below_the_activation_bdp_even_with_a_backlog()
    {
        var guard = CreateGuard(
            () => Network(12_500_000, postedBytes: 100L * 1024 * 1024, smoothedRtt: TimeSpan.FromMilliseconds(20)),
            () => Statistics(TimeSpan.FromMilliseconds(20)));
        ValueTask<BbrInflightGuard.Lease> pending = guard.AcquireAsync(1024 * 1024, CancellationToken.None);
        Assert.True(pending.IsCompletedSuccessfully);
        BbrInflightGuard.Lease lease = await pending;
        lease.Dispose();
    }

    [Fact]
    public async Task Guard_throttles_above_the_activation_bdp_and_accounts_for_committed_writes()
    {
        var guard = CreateGuard(() => Network(12_500_000, postedBytes: 0));
        // 100 Mbps * 120 ms * 1.5 = 2,250,000 bytes.
        BbrInflightGuard.Lease first = await guard.AcquireAsync(2_000_000, CancellationToken.None);

        using (var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(30)))
        {
            ValueTask<BbrInflightGuard.Lease> blocked = guard.AcquireAsync(1_000_000, cancel.Token);
            Assert.False(blocked.IsCompleted);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await blocked);
        }

        first.Commit();
        first.Dispose();
        using (var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(30)))
        {
            ValueTask<BbrInflightGuard.Lease> stillBlocked = guard.AcquireAsync(1_000_000, cancel.Token);
            Assert.False(stillBlocked.IsCompleted);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await stillBlocked);
        }
    }

    [Fact]
    public async Task Failed_or_uncommitted_write_releases_its_reservation()
    {
        var guard = CreateGuard(() => Network(12_500_000, postedBytes: 0));
        BbrInflightGuard.Lease first = await guard.AcquireAsync(2_000_000, CancellationToken.None);
        first.Dispose();

        ValueTask<BbrInflightGuard.Lease> second = guard.AcquireAsync(1_000_000, CancellationToken.None);
        Assert.True(second.IsCompletedSuccessfully);
        (await second).Dispose();
    }

    [Fact]
    public async Task Single_write_larger_than_the_target_is_allowed_and_reserved()
    {
        // 5 MB/s * 120 ms * 1.5 = 900,000 bytes, below the 2,000,000-byte write.
        var guard = CreateGuard(() => Network(5_000_000, postedBytes: 0));
        BbrInflightGuard.Lease oversized = await guard.AcquireAsync(2_000_000, CancellationToken.None);
        using (var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(30)))
        {
            ValueTask<BbrInflightGuard.Lease> next = guard.AcquireAsync(16 * 1024, cancel.Token);
            Assert.False(next.IsCompleted);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await next);
        }
        oversized.Dispose();
    }

    [Fact]
    public void Constructor_validates_its_bounds_and_intervals()
    {
        Func<MsQuicNetworkStatistics> network = () => Network(1);
        Func<MsQuicConnectionStatistics> stats = () => Statistics(TimeSpan.FromMilliseconds(1));
        Assert.Throws<ArgumentNullException>(() => new BbrInflightGuard(null!, stats, 1.5, 0, 1, 0, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1)));
        Assert.Throws<ArgumentNullException>(() => new BbrInflightGuard(network, null!, 1.5, 0, 1, 0, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new BbrInflightGuard(network, stats, 0.99, 0, 1, 0, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new BbrInflightGuard(network, stats, 2.01, 0, 1, 0, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new BbrInflightGuard(network, stats, 1.5, 2, 1, 0, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new BbrInflightGuard(network, stats, 1.5, 0, 1, 2, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new BbrInflightGuard(network, stats, 1.5, 0, 1, 0, TimeSpan.Zero, TimeSpan.FromSeconds(1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new BbrInflightGuard(network, stats, 1.5, 0, 1, 0, TimeSpan.FromSeconds(1), TimeSpan.Zero));
    }
}

public sealed class BbrInflightGainOptionsTests
{
    private static QuicStreamServerOptions Server() => new()
    {
        Authenticator = new BearerTokenService(new InMemoryBearerTokenStore()),
    };

    [Fact]
    public void Client_options_enable_the_guard_by_default_only_for_legacy_v0_bbr()
    {
        var options = new QuicStreamClientOptions();
        Assert.Null(options.BbrInflightGain);
        Assert.Equal(1.5, options.EffectiveBbrInflightGain);
        options.Validate();

        var disabled = new QuicStreamClientOptions { BbrInflightGain = 0 };
        Assert.Equal(0, disabled.BbrInflightGain);
        Assert.Null(disabled.EffectiveBbrInflightGain);
        disabled.Validate();

        foreach (double gain in new[] { 1.0, 1.25, 2.0 })
        {
            var tuned = new QuicStreamClientOptions { BbrInflightGain = gain };
            Assert.Equal(gain, tuned.EffectiveBbrInflightGain);
            tuned.Validate();
        }

        var cubic = new QuicStreamClientOptions { CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic };
        Assert.Null(cubic.EffectiveBbrInflightGain);
        cubic.Validate();
        new QuicStreamClientOptions { CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic, BbrInflightGain = 0 }.Validate();
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions
        {
            CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic,
            BbrInflightGain = 1.25,
        }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions
        {
            CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic,
            BbrInflightGain = 1.25,
        }.Validate());

        var http3 = new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit };
        Assert.Null(http3.EffectiveBbrInflightGain);
        http3.Validate();
        new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, BbrInflightGain = 0 }.Validate();
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions
        {
            Profile = QuicStreamProfile.Http3Exit,
            BbrInflightGain = 1.25,
        }.Validate());
    }

    [Fact]
    public void Server_options_enable_the_guard_by_default_and_reject_invalid_or_inapplicable_gain()
    {
        QuicStreamServerOptions options = Server();
        Assert.Null(options.BbrInflightGain);
        Assert.Equal(1.5, options.EffectiveBbrInflightGain);
        options.Validate(requireCertificate: false);

        QuicStreamServerOptions disabled = Server() with { BbrInflightGain = 0 };
        Assert.Null(disabled.EffectiveBbrInflightGain);
        disabled.Validate(requireCertificate: false);

        QuicStreamServerOptions tuned = Server() with { BbrInflightGain = 1.25 };
        Assert.Equal(1.25, tuned.EffectiveBbrInflightGain);
        tuned.Validate(requireCertificate: false);
        QuicStreamServerOptions copied = tuned.WithCertificateSource(_ => throw new InvalidOperationException("not called"));
        Assert.Equal(1.25, copied.BbrInflightGain);
        Assert.Equal(1.25, copied.EffectiveBbrInflightGain);

        QuicStreamServerOptions cubic = Server() with { CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic };
        Assert.Null(cubic.EffectiveBbrInflightGain);
        cubic.Validate(requireCertificate: false);
        QuicStreamServerOptions cubicDisabled = cubic with { BbrInflightGain = 0 };
        cubicDisabled.Validate(requireCertificate: false);
        Assert.Throws<ArgumentException>(() => (cubic with { BbrInflightGain = 1.25 }).Validate(requireCertificate: false));

        QuicStreamServerOptions http3 = Server() with { Profile = QuicStreamProfile.Http3Exit };
        Assert.Null(http3.EffectiveBbrInflightGain);
        http3.Validate(requireCertificate: false);
        (http3 with { BbrInflightGain = 0 }).Validate(requireCertificate: false);
        Assert.Throws<ArgumentException>(() => (http3 with { BbrInflightGain = 1.25 }).Validate(requireCertificate: false));
    }

    [Fact]
    public void Out_of_range_gain_values_are_rejected_by_both_options_types()
    {
        foreach (double gain in new[] { -1.0, 0.5, 0.999, 2.001, double.NaN, double.PositiveInfinity, double.NegativeInfinity })
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions { BbrInflightGain = gain }.Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => (Server() with { BbrInflightGain = gain }).Validate(requireCertificate: false));
        }
    }
}
